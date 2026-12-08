package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"llmapi-logger/internal/storage"
)

// withPgxConn runs fn directly on the pinned native *pgx.Conn underlying
// store.writerConn without releasing or reconnecting the session, preserving
// the session advisory lock (AcquireWriterLock) and fencing semantics.
func (store *Store) withPgxConn(ctx context.Context, fn func(*pgx.Conn) error) error {
	if store.fenced.Load() {
		return ErrWriterFenced
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return store.writerConn.Raw(func(driverConn any) error {
		sc, ok := driverConn.(*stdlib.Conn)
		if !ok || sc == nil || sc.Conn() == nil {
			return errors.New("postgres writer: pinned connection is not a pgx stdlib connection")
		}
		return fn(sc.Conn())
	})
}

func (store *Store) checkAndFenceWriter() {
	pingCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if store.writerConn.PingContext(pingCtx) != nil {
		store.fenced.Store(true)
	}
}

// isNativePgxOp reports whether request can execute inside the native pgx/v5
// zero-SAVEPOINT cross-audit bulk UNNEST fast path.
func isNativePgxOp(request writeRequest) bool {
	switch request.kind {
	case writeBeginAudit:
		record := request.data.(AuditRecord)
		return storage.EffectiveCaptureVersion(record.CaptureVersion) == CaptureVersion3
	case writeCommitAndFinalize:
		return true
	case writeCommitAudit:
		commit := request.data.(*commitWrite)
		return storage.EffectiveCaptureVersion(commit.CaptureVersion) == CaptureVersion3
	case writeClaimPendingParse:
		return true
	case writeSaveAnalysis, writeSaveAnalysisBatch:
		return true
	case writeUpsertTokenLink, writeUpsertTokenLinkBatch:
		return true
	case writeSaveProjectIdentityBatch:
		return true
	default:
		return false
	}
}

// isOptimisticSafe reports whether request has no irreversible side effects
// on rollback and can run inside a zero-SAVEPOINT flat SQL transaction with
// fallback to per-op SAVEPOINT isolation on isolatable errors.
func isOptimisticSafe(kind writeKind) bool {
	switch kind {
	case writeBeginAudit,
		writeStartStage,
		writeStartBody,
		writeAddHeaders,
		writeAddChunk,
		writeFinishStage,
		writeFinishAudit,
		writeCheckpoint,
		writeCommitAudit,
		writeCommitAndFinalize,
		writeClaimPendingParse,
		writeSaveParsedResult,
		writeSaveParsedAudit,
		writeInsertAuditGaps,
		writeUpsertTokenLink,
		writeUpsertTokenLinkBatch,
		writeRetryCallerLookup,
		writeUpdateTokenLinkBilling,
		writeSaveAnalysis,
		writeSaveAnalysisBatch,
		writeSaveProjectIdentityBatch:
		return true
	default:
		return false
	}
}

// batchRollbackState saves caller-visible output structs that may be updated
// in-place during an optimistic batch attempt so they can be restored cleanly
// if the optimistic tx rolls back and replays with per-op isolation.
type batchRollbackState struct {
	tailSnap     integrityTailSnapshot
	finishes     map[int]AuditFinish
	commitFins   map[int]AuditFinish
	finalizeFins map[int]AuditFinish
}

func captureBatchRollbackState(store *Store, batch []writeRequest) batchRollbackState {
	state := batchRollbackState{}
	if store.caches != nil {
		state.tailSnap = store.caches.integrity.Snapshot()
	}
	for i, req := range batch {
		switch req.kind {
		case writeFinishAudit:
			if state.finishes == nil {
				state.finishes = make(map[int]AuditFinish)
			}
			state.finishes[i] = cloneAuditFinish(*req.data.(*AuditFinish))
		case writeCommitAudit:
			if state.commitFins == nil {
				state.commitFins = make(map[int]AuditFinish)
			}
			state.commitFins[i] = cloneAuditFinish(req.data.(*commitWrite).Finish)
		case writeCommitAndFinalize:
			if state.finalizeFins == nil {
				state.finalizeFins = make(map[int]AuditFinish)
			}
			state.finalizeFins[i] = cloneAuditFinish(req.data.(*commitAndFinalizeWrite).Finish)
		}
	}
	return state
}

func restoreBatchRollbackState(store *Store, batch []writeRequest, state batchRollbackState) {
	if store.caches != nil {
		store.caches.integrity.Restore(state.tailSnap)
	}
	for i, req := range batch {
		if req.inboundLost != nil {
			*req.inboundLost = false
		}
		if req.kind == writeClaimPendingParse {
			req.data.(*parseClaim).Claimed = false
		}
		if fin, ok := state.finishes[i]; ok {
			*req.data.(*AuditFinish) = fin
		}
		if fin, ok := state.commitFins[i]; ok {
			req.data.(*commitWrite).Finish = fin
		}
		if fin, ok := state.finalizeFins[i]; ok {
			req.data.(*commitAndFinalizeWrite).Finish = fin
		}
	}
}

// txCommitError marks a failure raised by COMMIT itself (e.g. a deferred
// constraint trigger or serialization failure). Such errors cannot be isolated
// by per-operation SAVEPOINTs and must not be replayed in commitBatchIsolated.
type txCommitError struct{ err error }

func (e txCommitError) Error() string { return e.err.Error() }
func (e txCommitError) Unwrap() error { return e.err }

// commitBatchFast executes batch with zero SAVEPOINTs:
//   - If all ops are native pgx v3/derived bulk ops -> runs in ONE native
//     *pgx.Conn transaction with cross-audit UNNEST + pgx.Batch pipelining.
//   - Else if all ops are optimistic-safe -> runs in ONE flat *sql.Tx with
//     zero SAVEPOINTs.
//   - If an isolatable error occurs -> rolls back, restores rollback state,
//     and replays via commitBatchIsolated (exact per-op SAVEPOINT isolation).
//   - Non-optimistic ops (closures, policy, archive, maintenance) go straight
//     to commitBatchIsolated.
func (store *Store) commitBatch(batch []writeRequest) ([]error, bool, error) {
	if len(batch) == 0 {
		return nil, false, nil
	}
	if len(batch) == 1 && batch[0].policy != nil {
		return store.commitBatchIsolated(batch)
	}

	allNative := true
	allOpt := true
	for _, req := range batch {
		if !isNativePgxOp(req) {
			allNative = false
		}
		if !isOptimisticSafe(req.kind) {
			allOpt = false
			break
		}
	}

	if allNative && !store.hasAnyPendingRecoveryForBatch(batch) && !store.recoveryOverflow.Load() {
		saved := captureBatchRollbackState(store, batch)
		results, wrote, err := store.commitBatchNativePgx(batch)
		if err == nil {
			return results, wrote, nil
		}
		restoreBatchRollbackState(store, batch, saved)
		var integrityFailure storedObjectIntegrityError
		if errors.As(err, &integrityFailure) {
			store.payloadState.Store(integrityPayloadsFailed)
		}
		var commitErr txCommitError
		if !errors.As(err, &commitErr) && canIsolateWriteError(err) {
			return store.commitBatchIsolated(batch)
		}
		return nil, false, err
	}

	if allOpt {
		saved := captureBatchRollbackState(store, batch)
		results, wrote, err := store.commitBatchFlatSQL(batch)
		if err == nil {
			return results, wrote, nil
		}
		restoreBatchRollbackState(store, batch, saved)
		var integrityFailure storedObjectIntegrityError
		if errors.As(err, &integrityFailure) {
			store.payloadState.Store(integrityPayloadsFailed)
		}
		var commitErr txCommitError
		if !errors.As(err, &commitErr) && canIsolateWriteError(err) {
			return store.commitBatchIsolated(batch)
		}
		return nil, false, err
	}

	return store.commitBatchIsolated(batch)
}

func (store *Store) hasAnyPendingRecoveryForBatch(batch []writeRequest) bool {
	if store.recoveryPending.Load() == 0 {
		return false
	}
	store.recoveryMu.Lock()
	defer store.recoveryMu.Unlock()
	if len(store.recoveries) == 0 {
		return false
	}
	for _, req := range batch {
		switch req.kind {
		case writeCommitAudit:
			if _, ok := store.recoveries[req.data.(*commitWrite).Finish.AuditID]; ok {
				return true
			}
		case writeCommitAndFinalize:
			if _, ok := store.recoveries[req.data.(*commitAndFinalizeWrite).Finish.AuditID]; ok {
				return true
			}
		}
	}
	return false
}

// commitBatchFlatSQL runs a batch of optimistic-safe operations in ONE flat
// *sql.Tx with ZERO SAVEPOINTs.
func (store *Store) commitBatchFlatSQL(batch []writeRequest) ([]error, bool, error) {
	ctx := context.Background()
	transaction, err := store.beginWrite(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("postgres writer: begin batch: %w", err)
	}
	defer transaction.Rollback()
	for _, request := range batch {
		if err := store.applyWrite(transaction, request); err != nil {
			return nil, false, err
		}
	}
	if err := transaction.Commit(); err != nil {
		return nil, false, txCommitError{fmt.Errorf("postgres writer: commit batch: %w", err)}
	}
	store.applySQLBatchCacheEffects(batch, nil)
	return make([]error, len(batch)), transaction.mutations > 0, nil
}

// commitBatchNativePgx runs a batch of v3 capture/finalize and derived ops
// directly on the pinned *pgx.Conn in ONE zero-SAVEPOINT transaction using
// cross-audit UNNEST + ONE shared pgx.Batch pipelining all phases in 1 RTT.
func (store *Store) commitBatchNativePgx(batch []writeRequest) ([]error, bool, error) {
	ctx := context.Background()
	var (
		mutations         int64
		overlay           *turnParentOverlay
		stagedContents    []cachedContentMeta
		stagedBinaries    []cachedBinaryMeta
		stagedDetailNodes [][]byte
		stagedSessions    []stagedInsightsSession
		stagedAuditMetas  []AnalysisAuditMeta
		addedInflightIDs  []string
		deleteInflightIDs []string
		stagedFreshIDs    []string
		consumedFreshIDs  []string
		evictDetailNodes  [][]byte
		committed         bool
		needFenceCheck    bool
	)
	if store.caches != nil {
		overlay = store.caches.turns.NewOverlay()
	}

	err := store.withPgxConn(ctx, func(conn *pgx.Conn) error {
		tx, err := conn.Begin(context.Background())
		if err != nil {
			needFenceCheck = true
			return fmt.Errorf("postgres writer: begin pgx batch: %w", err)
		}
		defer func() {
			if !committed {
				_ = tx.Rollback(context.Background())
			}
		}()

		// Phase-partition the entire native pgx batch by causal op class so
		// interleaved concurrent ops coalesce into ONE cross-audit UNNEST per
		// table in ONE shared pgx.Batch RTT.
		var (
			begins     []writeRequest
			finalizes  []*commitAndFinalizeWrite
			commits    []*commitWrite
			claims     []*parseClaim
			analyses   []AnalysisRow
			projects   []storage.ProjectIdentityRow
			tokenLinks []TokenLink
		)
		for _, r := range batch {
			switch r.kind {
			case writeBeginAudit:
				begins = append(begins, r)
			case writeCommitAndFinalize:
				finalizes = append(finalizes, r.data.(*commitAndFinalizeWrite))
			case writeCommitAudit:
				commits = append(commits, r.data.(*commitWrite))
			case writeClaimPendingParse:
				claims = append(claims, r.data.(*parseClaim))
			case writeSaveAnalysis:
				analyses = append(analyses, r.data.(AnalysisRow))
			case writeSaveAnalysisBatch:
				analyses = append(analyses, r.data.([]AnalysisRow)...)
			case writeSaveProjectIdentityBatch:
				projects = append(projects, r.data.([]storage.ProjectIdentityRow)...)
			case writeUpsertTokenLink:
				tokenLinks = append(tokenLinks, r.data.(TokenLink))
			case writeUpsertTokenLinkBatch:
				tokenLinks = append(tokenLinks, r.data.([]TokenLink)...)
			default:
				return fmt.Errorf("postgres writer: unexpected native pgx op %d", r.kind)
			}
		}

		// Same-batch BeginAudit + Commit cancellation & exact inflight tracking:
		// If audit X has a single BeginAudit(X) AND a Commit(X) with Record in
		// the same batch, skip both INSERT and DELETE on audit_inflight (0 WAL!).
		// Also skip DELETE for deferred available-mode audits never in inflightIDs.
		finalizingWithRec := make(map[string]struct{}, len(finalizes)+len(commits))
		for _, item := range finalizes {
			finalizingWithRec[item.Finish.AuditID] = struct{}{}
		}
		for _, item := range commits {
			if item.Record != nil {
				finalizingWithRec[item.Finish.AuditID] = struct{}{}
			}
		}
		beginCounts := make(map[string]int, len(begins))
		for _, r := range begins {
			beginCounts[r.data.(AuditRecord).AuditID]++
		}
		keptBegins := begins[:0]
		if len(begins) > 0 {
			if store.recoveryOverflow.Load() {
				return ErrRecoveryOverflow
			}
			keptBegins = make([]writeRequest, 0, len(begins))
			for _, r := range begins {
				id := r.data.(AuditRecord).AuditID
				if beginCounts[id] == 1 {
					if _, cancelled := finalizingWithRec[id]; cancelled {
						continue
					}
				}
				keptBegins = append(keptBegins, r)
				addedInflightIDs = append(addedInflightIDs, id)
			}
		}

		// Collect only IDs that actually exist in audit_inflight (either prior
		// to this batch or inserted by keptBegins for a Record-less commit).
		keptBeginSet := make(map[string]struct{}, len(addedInflightIDs))
		for _, id := range addedInflightIDs {
			keptBeginSet[id] = struct{}{}
		}
		checkDeleteInflight := func(id string) {
			if _, ok := store.inflightIDs[id]; ok {
				deleteInflightIDs = append(deleteInflightIDs, id)
				return
			}
			if _, ok := keptBeginSet[id]; ok {
				deleteInflightIDs = append(deleteInflightIDs, id)
			}
		}
		for _, item := range finalizes {
			checkDeleteInflight(item.Finish.AuditID)
			stagedFreshIDs = append(stagedFreshIDs, item.Finish.AuditID)
		}
		for _, item := range commits {
			checkDeleteInflight(item.Finish.AuditID)
			stagedFreshIDs = append(stagedFreshIDs, item.Finish.AuditID)
		}

		wb := &pgx.Batch{}
		var rowChecks []batchRowCheck
		var obsoleteRoots [][]byte

		// Phase 1: audit_inflight INSERTs (strict / non-cancelled begins only)
		if len(keptBegins) > 0 {
			queueBulkBeginAuditsV3Pgx(wb, keptBegins)
		}
		// Single consolidated audit_inflight DELETE (0 statements in available mode!)
		if len(deleteInflightIDs) > 0 {
			wb.Queue(`DELETE FROM audit_inflight WHERE audit_id = ANY($1::text[])`, deleteInflightIDs)
		}

		// Phase 2: CommitAndFinalizeAudit
		if len(finalizes) > 0 {
			_, newC, newB, err := queueBulkCommitAndFinalizeV3Pgx(ctx, tx, store, finalizes, overlay, wb, &stagedAuditMetas)
			if err != nil {
				return err
			}
			stagedContents = append(stagedContents, newC...)
			stagedBinaries = append(stagedBinaries, newB...)
		}

		// Phase 3: v3 CommitAudit (fallback / abnormal)
		if len(commits) > 0 {
			needFlushForInflight := false
			if len(keptBegins) > 0 {
				for _, item := range commits {
					if item.Record == nil {
						if _, ok := keptBeginSet[item.Finish.AuditID]; ok {
							needFlushForInflight = true
							break
						}
					}
				}
			}
			if needFlushForInflight && wb.Len() > 0 {
				n, err := sendPgxBatchAndDrainChecked(ctx, tx, wb, rowChecks)
				if err != nil {
					return err
				}
				mutations += n
				wb = &pgx.Batch{}
				rowChecks = nil
			}
			if _, err := queueBulkCommitV3Pgx(ctx, tx, store, commits, wb, &stagedAuditMetas); err != nil {
				return err
			}
		}

		// Phase 4: ClaimPendingParse (rare fallback only; flush wb first if commits preceded)
		if len(claims) > 0 {
			if wb.Len() > 0 {
				n, err := sendPgxBatchAndDrainChecked(ctx, tx, wb, rowChecks)
				if err != nil {
					return err
				}
				mutations += n
				wb = &pgx.Batch{}
				rowChecks = nil
			}
			n, err := bulkClaimPendingParsesPgx(ctx, tx, claims)
			if err != nil {
				return err
			}
			mutations += n
		}

		// Build lookup maps for Phase 5 fresh-analysis fast path & session caching.
		var freshInBatch map[string]struct{}
		var auditMetaByID map[string]AnalysisAuditMeta
		if len(analyses) > 0 {
			if len(stagedFreshIDs) > 0 {
				freshInBatch = make(map[string]struct{}, len(stagedFreshIDs))
				for _, id := range stagedFreshIDs {
					freshInBatch[id] = struct{}{}
				}
			}
			if len(stagedAuditMetas) > 0 {
				auditMetaByID = make(map[string]AnalysisAuditMeta, len(stagedAuditMetas))
				for _, m := range stagedAuditMetas {
					auditMetaByID[m.AuditID] = m
				}
			}
			consumedSet := make(map[string]struct{}, len(analyses))
			if err := forEachDedupeWave(analyses, func(r AnalysisRow) string { return r.AuditID }, func(wave []AnalysisRow) error {
				allFresh := true
				var checkCache []string
				for _, r := range wave {
					if _, already := consumedSet[r.AuditID]; already {
						allFresh = false
						break
					}
					if _, ok := freshInBatch[r.AuditID]; ok {
						continue
					}
					checkCache = append(checkCache, r.AuditID)
				}
				if allFresh && len(checkCache) > 0 {
					if store.caches == nil || !store.caches.insights.AllFreshUnanalyzed(checkCache) {
						allFresh = false
					}
				}
				_, nodes, sess, err := queueBulkSaveAnalysisPgx(ctx, tx, store, wave, allFresh, auditMetaByID, wb, &obsoleteRoots)
				if err != nil {
					return err
				}
				stagedDetailNodes = append(stagedDetailNodes, nodes...)
				stagedSessions = append(stagedSessions, sess...)
				for _, r := range wave {
					consumedSet[r.AuditID] = struct{}{}
					consumedFreshIDs = append(consumedFreshIDs, r.AuditID)
				}
				return nil
			}); err != nil {
				return err
			}
		}

		if len(projects) > 0 {
			if err := forEachDedupeWave(projects, func(r storage.ProjectIdentityRow) string { return r.AuditID }, func(wave []storage.ProjectIdentityRow) error {
				queueBulkSaveProjectIdentitiesPgx(wb, wave)
				return nil
			}); err != nil {
				return err
			}
		}

		if len(tokenLinks) > 0 {
			if err := forEachDedupeWave(tokenLinks, func(r TokenLink) string { return r.AuditID }, func(wave []TokenLink) error {
				queueBulkUpsertTokenLinksPgx(wb, wave, &rowChecks)
				return nil
			}); err != nil {
				return err
			}
		}

		// Execute the ENTIRE pipelined pgx.Batch in ONE network roundtrip!
		if wb.Len() > 0 {
			n, err := sendPgxBatchAndDrainChecked(ctx, tx, wb, rowChecks)
			if err != nil {
				return err
			}
			mutations += n
		}

		// Prune replaced detail chains (rare re-analysis only, after wb flushed).
		if len(obsoleteRoots) > 0 {
			if err := pruneAnalysisDetailChainsPgx(ctx, tx, obsoleteRoots); err != nil {
				return err
			}
			evictDetailNodes = obsoleteRoots
		}

		if err := tx.Commit(context.Background()); err != nil {
			needFenceCheck = true
			return txCommitError{fmt.Errorf("postgres writer: commit pgx batch: %w", err)}
		}
		committed = true
		return nil
	})
	if needFenceCheck {
		// Must run strictly AFTER withPgxConn returns so database/sql.(*Conn)
		// has released its mutex before PingContext re-acquires it.
		store.checkAndFenceWriter()
	}
	if err != nil {
		return nil, false, err
	}

	// Commit staged metadata into single-writer caches ONLY after tx.Commit succeeded.
	for _, id := range addedInflightIDs {
		store.inflightIDs[id] = struct{}{}
	}
	for _, id := range deleteInflightIDs {
		delete(store.inflightIDs, id)
	}
	if store.caches != nil {
		if overlay != nil {
			overlay.Commit()
		}
		if len(stagedContents) > 0 && store.caches.objects.PutContents(stagedContents) {
			store.objectsMayExistInDB.Store(true)
		}
		if len(stagedBinaries) > 0 && store.caches.objects.PutBinaries(stagedBinaries) {
			store.objectsMayExistInDB.Store(true)
		}
		if len(stagedDetailNodes) > 0 {
			store.caches.insights.PutDetailNodes(stagedDetailNodes)
		}
		if len(evictDetailNodes) > 0 {
			store.caches.insights.EvictDetailNodes(evictDetailNodes)
		}
		if len(stagedAuditMetas) > 0 {
			store.caches.insights.PutAuditMeta(stagedAuditMetas)
		}
		if len(stagedFreshIDs) > 0 {
			store.caches.insights.MarkFreshUnanalyzed(stagedFreshIDs)
		}
		if len(consumedFreshIDs) > 0 {
			store.caches.insights.ConsumeFreshUnanalyzed(consumedFreshIDs)
		}
		for _, s := range stagedSessions {
			store.caches.insights.PutSession(s.apiKeyFPR, s.sessionID, s.meta)
		}
	}
	if len(evictDetailNodes) > 0 {
		store.notifyAnalysisPruned()
	}

	return make([]error, len(batch)), mutations > 0, nil
}

// commitBatchIsolated is the exact per-operation SAVEPOINT fallback path used
// when an optimistic batch encounters an isolatable error (or for policy,
// maintenance, archive, and closure writes).
func (store *Store) commitBatchIsolated(batch []writeRequest) ([]error, bool, error) {
	ctx := context.Background()
	if len(batch) == 1 && batch[0].policy != nil {
		operation := batch[0].policy
		if !operation.state.CompareAndSwap(0, 1) {
			return []error{operation.ctx.Err()}, false, nil
		}
		ctx = operation.ctx
	}
	var tailSnap integrityTailSnapshot
	if store.caches != nil {
		tailSnap = store.caches.integrity.Snapshot()
	}
	transaction, err := store.beginWrite(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("postgres writer: begin batch: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = transaction.Rollback()
			if store.caches != nil {
				store.caches.integrity.Restore(tailSnap)
			}
		}
	}()
	results := make([]error, len(batch))
	wrote := false
	// Savepoint bookkeeping runs on a live context, like BEGIN, ROLLBACK and
	// COMMIT. Only the operation itself observes the policy deadline: pgx
	// reports a context that is already done when a statement reaches it as
	// driver.ErrBadConn, which would hide the deadline from the caller.
	bookkeeping := context.Background()
	for index, request := range batch {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		var opTailSnap integrityTailSnapshot
		if store.caches != nil {
			opTailSnap = store.caches.integrity.Snapshot()
		}
		if _, err := transaction.ExecContext(bookkeeping, "SAVEPOINT writer_operation"); err != nil {
			return nil, false, fmt.Errorf("postgres writer: savepoint: %w", err)
		}
		before := transaction.mutations
		results[index] = store.applyWrite(transaction, request)
		if results[index] != nil && ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		if results[index] != nil {
			var integrityFailure storedObjectIntegrityError
			if errors.As(results[index], &integrityFailure) {
				// Detection remains valid even if this operation rolls back.
				// Isolate its write failure, but latch readiness unhealthy.
				store.payloadState.Store(integrityPayloadsFailed)
			}
			if !canIsolateWriteError(results[index]) {
				return nil, false, results[index]
			}
			if _, err := transaction.ExecContext(bookkeeping, "ROLLBACK TO writer_operation"); err != nil {
				return nil, false, fmt.Errorf("postgres writer: rollback operation: %w", err)
			}
			if store.caches != nil {
				store.caches.integrity.Restore(opTailSnap)
			}
			transaction.mutations = before
			if err := markCaptureWriteFailed(transaction, request); err != nil {
				return nil, false, err
			}
		}
		wrote = wrote || transaction.mutations > before
		if _, err := transaction.ExecContext(bookkeeping, "RELEASE writer_operation"); err != nil {
			return nil, false, fmt.Errorf("postgres writer: release operation: %w", err)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if err := transaction.Commit(); err != nil {
		return nil, false, txCommitError{fmt.Errorf("postgres writer: commit batch: %w", err)}
	}
	committed = true
	store.applySQLBatchCacheEffects(batch, results)
	return results, wrote, nil
}

// applySQLBatchCacheEffects updates single-writer caches strictly AFTER a SQL
// transaction has committed, so rolled-back ops never pollute caches.
func (store *Store) applySQLBatchCacheEffects(batch []writeRequest, results []error) {
	for i, req := range batch {
		if results != nil && results[i] != nil {
			continue
		}
		switch req.kind {
		case writeBeginAudit:
			rec := req.data.(AuditRecord)
			if storage.EffectiveCaptureVersion(rec.CaptureVersion) == CaptureVersion3 {
				store.inflightIDs[rec.AuditID] = struct{}{}
			}
		case writeCommitAudit:
			commit := req.data.(*commitWrite)
			if storage.EffectiveCaptureVersion(commit.CaptureVersion) == CaptureVersion3 {
				delete(store.inflightIDs, commit.Finish.AuditID)
				if store.caches != nil {
					store.caches.insights.MarkFreshUnanalyzed([]string{commit.Finish.AuditID})
				}
			}
		case writeCommitAndFinalize:
			item := req.data.(*commitAndFinalizeWrite)
			delete(store.inflightIDs, item.Finish.AuditID)
			if store.caches != nil {
				if item.Parsed != nil && item.Parsed.Turn != nil {
					store.caches.turns.Invalidate()
					store.objectsMayExistInDB.Store(true)
				}
				store.caches.insights.MarkFreshUnanalyzed([]string{item.Finish.AuditID})
			}
		case writeSaveParsedAudit:
			parsed := req.data.(ParsedAudit)
			if store.caches != nil {
				store.caches.insights.EvictAuditMeta(parsed.Result.AuditID)
			}
			if store.caches != nil && parsed.Turn != nil {
				store.caches.turns.Invalidate()
				// Do NOT cache prepared obj.DataEnc / bin.DataEnc digests here:
				// insertContentObjects / insertBinaryObjects preserve the first
				// persisted ciphertext via ON CONFLICT DO NOTHING, so a parallel
				// or duplicate SaveParsedAudit carries a different random AES-GCM
				// nonce whose DataDigest does not match PG's stored data_enc.
				// Marking objectsMayExistInDB=true leaves any already-cached true
				// digest intact and forces subsequent native commits to load the
				// persisted sha256(data_enc) from PG before signing and caching.
				store.objectsMayExistInDB.Store(true)
			}
		case writeSaveAnalysis:
			if store.caches != nil {
				row := req.data.(AnalysisRow)
				store.caches.insights.ConsumeFreshUnanalyzed([]string{row.AuditID})
			}
			store.notifyAnalysisPruned()
		case writeSaveAnalysisBatch:
			if store.caches != nil {
				rows := req.data.([]AnalysisRow)
				ids := make([]string, len(rows))
				for k, r := range rows {
					ids[k] = r.AuditID
				}
				store.caches.insights.ConsumeFreshUnanalyzed(ids)
			}
			store.notifyAnalysisPruned()
		case writeRestoreStagedChunks:
			w := req.data.(*stagedRestoreWrite)
			delete(store.inflightIDs, w.restore.AuditID)
		case writeRecoverInterruptedAudits:
			clear(store.inflightIDs)
		case writeDeleteExpired:
			if store.caches != nil {
				store.caches.objects.Invalidate()
				store.caches.turns.Invalidate()
				store.caches.insights.Invalidate()
			}
			store.objectsMayExistInDB.Store(true)
			if req.data.(*retentionRequest).Result.DeletedAudits > 0 {
				store.notifyAnalysisPruned()
			}
		case writeRemoveArchived:
			if store.caches != nil {
				store.caches.objects.Invalidate()
				store.caches.turns.Invalidate()
				store.caches.insights.Invalidate()
			}
			store.objectsMayExistInDB.Store(true)
			removedAny := false
			for _, outcome := range req.data.(*archiveRemovalRequest).Result.Outcomes {
				if outcome.Outcome == storage.ArchiveRemovalRemoved {
					removedAny = true
					break
				}
			}
			if removedAny {
				store.notifyAnalysisPruned()
			}
		}
	}
}

func sendPgxBatchAndDrainChecked(ctx context.Context, tx pgx.Tx, b *pgx.Batch, checks []batchRowCheck) (int64, error) {
	if b.Len() == 0 {
		return 0, nil
	}
	var checkMap map[int]batchRowCheck
	if len(checks) > 0 {
		checkMap = make(map[int]batchRowCheck, len(checks))
		for _, c := range checks {
			checkMap[c.batchIdx] = c
		}
	}
	br := tx.SendBatch(ctx, b)
	var total int64
	var firstErr error
	for i := 0; i < b.Len(); i++ {
		tag, err := br.Exec()
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		total += tag.RowsAffected()
		if chk, ok := checkMap[i]; ok && tag.RowsAffected() != chk.wantRows && firstErr == nil {
			firstErr = fmt.Errorf("%s: %w", chk.errMsg, sql.ErrNoRows)
		}
	}
	if closeErr := br.Close(); closeErr != nil && firstErr == nil {
		firstErr = closeErr
	}
	return total, firstErr
}

// sqlRowAffected converts a pgconn.CommandTag into row count safely.
func sendPgxBatchAndDrain(ctx context.Context, tx pgx.Tx, b *pgx.Batch) (int64, error) {
	return sendPgxBatchAndDrainChecked(ctx, tx, b, nil)
}

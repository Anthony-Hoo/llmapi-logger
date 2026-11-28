package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"

	"llmapi-logger/internal/storage"
)

const (
	captureRecoveryInterval = 5 * time.Second
	captureRecoveryLimit    = 1024
	captureRecoveryBatch    = 16
)

// A failed transaction cannot persist its own failure marker. Keep only the
// identities and observation bounds needed to mark retained evidence honestly.
// No Header values, raw bytes, ciphertext or timeline payloads are retained.
type captureRecovery struct {
	version uint64
	marked  bool
	stages  [4]captureStageLoss
	finish  *AuditFinish
	barrier uint64
	// staged refers to the staged chunks of a commit that failed for good
	// (storage.StagedChunkHolder): file positions, never ciphertext.
	staged storage.StagedChunkHolder
}

type captureStageLoss struct {
	affected bool
	headers  bool
	chunk    bool
	observed int64
}

var captureStageNames = [...]string{StageRequestReceived, StageRequestSent, StageResponseReceived, StageResponseSent}

func (store *Store) rememberFailedWrite(request writeRequest, barrier uint64) {
	store.recoveryMu.Lock()
	defer store.recoveryMu.Unlock()
	if store.recoveries == nil {
		store.recoveries = make(map[string]captureRecovery)
	}
	remember := func(id, stage string, headers, chunk bool, observed int64, finish *AuditFinish) {
		entry, exists := store.recoveries[id]
		if !exists && len(store.recoveries) >= captureRecoveryLimit {
			// Never evict an unknown capture fault and later claim complete.
			// Startup recovery reconciles all open audits after a restart.
			store.recoveryOverflow.Store(true)
			return
		}
		entry.version++
		entry.marked = false
		for index, name := range captureStageNames {
			if stage != name {
				continue
			}
			loss := &entry.stages[index]
			loss.affected = true
			loss.headers = loss.headers || headers
			loss.chunk = loss.chunk || chunk
			loss.observed = max(loss.observed, observed)
		}
		if finish != nil {
			owned := cloneAuditFinish(*finish)
			entry.finish = &owned
			entry.barrier = max(entry.barrier, barrier)
		}
		store.recoveries[id] = entry
	}
	switch request.kind {
	case writeStartStage:
		v := request.data.(HTTPStage)
		remember(v.AuditID, v.Stage, false, false, 0, nil)
	case writeStartBody:
		v := request.data.(BodyStream)
		remember(v.AuditID, v.Stage, false, false, v.ObservedLength, nil)
	case writeAddHeaders:
		for _, v := range request.data.([]HTTPHeader) {
			remember(v.AuditID, v.Stage, true, false, 0, nil)
		}
	case writeAddChunk:
		v := request.data.(BodyChunk)
		remember(v.AuditID, v.Stage, false, true, v.Offset+int64(v.PlaintextLength), nil)
	case writeFinishStage:
		v := request.data.(StageFinish)
		var observed int64
		if v.Body != nil {
			observed = v.Body.ObservedLength
		}
		remember(v.AuditID, v.Stage, false, false, observed, nil)
	case writeFinishAudit:
		v := request.data.(*AuditFinish)
		remember(v.AuditID, "", false, false, 0, v)
	case writeCheckpoint:
		// What the StartStage, StartBody, AddHeaders and AddChunk operations
		// the checkpoint replaces would have recorded together (B.8).
		v := request.data.(*checkpointWrite)
		for _, stage := range v.Stages {
			remember(v.AuditID, stage.Stage, false, false, 0, nil)
		}
		for _, body := range v.Bodies {
			remember(v.AuditID, body.Stage, false, false, body.ObservedLength, nil)
		}
		for _, header := range v.Headers {
			remember(v.AuditID, header.Stage, true, false, 0, nil)
		}
		if v.HeaderBlock != nil {
			// Version 2: the lost block held the Headers of the stages this
			// checkpoint inserts.
			for _, stage := range v.Stages {
				remember(v.AuditID, stage.Stage, true, false, 0, nil)
			}
		}
		for index, bound := range v.chunkBounds() {
			if bound >= 0 {
				remember(v.AuditID, captureStageNames[index], false, true, bound, nil)
			}
		}
	case writeCommitAudit:
		// A whole commit lost in a failed batch: what its FinishStage,
		// AddHeaders, AddChunk and FinishAudit would have recorded. Only the
		// last attempt gets here (runWriter); a queue-full or operation-level
		// failure records the outcome alone, as FinishAudit does.
		v := request.data.(*commitWrite)
		for _, stage := range v.Stages {
			var observed int64
			if stage.Body != nil {
				observed = stage.Body.ObservedLength
			}
			remember(v.Finish.AuditID, stage.Stage.Stage, false, false, observed, nil)
		}
		for _, header := range v.Headers {
			remember(v.Finish.AuditID, header.Stage, true, false, 0, nil)
		}
		if v.HeaderBlock != nil {
			// Version 2: the stored block is the last checkpoint's. It may
			// lack the trailers of any stage written before, and the store
			// cannot open it to tell which, so every such stage is marked.
			for _, stage := range v.Stages {
				if stage.StageWritten {
					remember(v.Finish.AuditID, stage.Stage.Stage, true, false, 0, nil)
				}
			}
		}
		for index, bound := range v.chunkBounds() {
			if bound >= 0 {
				remember(v.Finish.AuditID, captureStageNames[index], false, true, bound, nil)
			}
		}
		remember(v.Finish.AuditID, "", false, false, 0, &v.Finish)
		if holder, ok := v.Chunks.(storage.StagedChunkHolder); ok {
			if entry, exists := store.recoveries[v.Finish.AuditID]; exists {
				entry.staged = holder
				store.recoveries[v.Finish.AuditID] = entry
			}
		}
	}
	store.recoveryPending.Store(int32(len(store.recoveries)))
	// Queue-full finalization is not seen by the writer until it is woken.
	if request.kind == writeFinishAudit && request.sequence > barrier {
		select {
		case store.recoveryWake <- struct{}{}:
		default:
		}
	}
}

// Called only by the single writer, including when no new traffic arrives.
// Each entry has its own savepoint; one irreparable audit cannot undo recovery
// of another audit. Deferred finalizations never pass their queue barrier.
func (store *Store) recoverCaptureWrites() {
	if store.recoveryPending.Load() == 0 {
		return
	}
	store.recoveryMu.Lock()
	entries := make(map[string]captureRecovery, len(store.recoveries))
	ids := make([]string, 0, len(store.recoveries))
	for id, entry := range store.recoveries {
		if entry.marked && (entry.finish == nil || entry.barrier > store.processedSequence) {
			continue
		}
		entries[id] = entry
		ids = append(ids, id)
	}
	store.recoveryMu.Unlock()
	if len(ids) == 0 {
		return
	}
	sort.Strings(ids)
	// Rotate past irreparable entries instead of starving later recoveries.
	start := sort.SearchStrings(ids, store.recoveryCursor)
	for start < len(ids) && ids[start] <= store.recoveryCursor {
		start++
	}
	selected := make([]string, 0, min(len(ids), captureRecoveryBatch))
	for i := 0; i < min(len(ids), captureRecoveryBatch); i++ {
		selected = append(selected, ids[(start+i)%len(ids)])
	}
	ids = selected
	store.recoveryCursor = ids[len(ids)-1]
	// Bound transaction size rather than repeatedly timing out a large audit
	// before it can ever finish. PostgreSQL statement and lock timeouts still apply.
	tx, err := store.beginWrite(context.Background())
	if err != nil {
		store.recoveryFailed(err)
		return
	}
	defer tx.Rollback()
	done := make(map[string]bool)
	wrote := false
	for _, id := range ids {
		if _, err := tx.Exec("SAVEPOINT capture_recovery"); err != nil {
			store.recoveryFailed(err)
			return
		}
		entry := entries[id]
		before := tx.mutations
		finished, err := store.recoverCaptureEntry(tx, id, entry)
		if err != nil {
			store.recoveryFailed(err)
			if !canIsolateWriteError(err) {
				return
			}
			if _, err := tx.Exec("ROLLBACK TO capture_recovery"); err != nil {
				store.recoveryFailed(err)
				return
			}
			tx.mutations = before
		} else {
			done[id] = finished
			wrote = wrote || tx.mutations > before
		}
		if _, err := tx.Exec("RELEASE capture_recovery"); err != nil {
			store.recoveryFailed(err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		store.recoveryFailed(err)
		return
	}
	store.recoveryMu.Lock()
	completed := 0
	var releases []storage.StagedChunkHolder
	for id, finished := range done {
		entry, exists := store.recoveries[id]
		if !exists || entry.version != entries[id].version {
			continue
		}
		if finished {
			delete(store.recoveries, id)
			completed++
			if entry.staged != nil && !store.stagedNotRecovered[id] {
				releases = append(releases, entry.staged)
			}
			delete(store.stagedNotRecovered, id)
		} else {
			entry.marked = true
			store.recoveries[id] = entry
		}
	}
	store.recoveryPending.Store(int32(len(store.recoveries)))
	store.recoveryMu.Unlock()
	// The staged chunks are committed with the finalization: their staging
	// files can go.
	for _, holder := range releases {
		holder.ReleaseStaged()
	}
	if wrote {
		store.healthy.Store(true)
	}
	if completed > 0 && store.logger != nil {
		store.logger.Info("audit capture recovery completed", "recovered_entries", completed)
	}
}

func (store *Store) forgetFinishedRecovery(id string) {
	store.recoveryMu.Lock()
	defer store.recoveryMu.Unlock()
	delete(store.recoveries, id)
	store.recoveryPending.Store(int32(len(store.recoveries)))
}

func (store *Store) recoveryFailed(err error) {
	store.healthy.Store(false)
	if store.logger != nil {
		store.logger.Warn("audit capture recovery failed", "error_category", "capture_recovery_failed",
			"storage_error", ErrorClass(err), "pending_recoveries", store.recoveryPending.Load())
	}
}

func (store *Store) recoverCaptureEntry(tx dbTransaction, id string, entry captureRecovery) (bool, error) {
	var ended sql.NullInt64
	if err := tx.QueryRow("SELECT ended_at_ns FROM audit_records WHERE audit_id=$1", id).Scan(&ended); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return true, nil
		}
		return false, err
	}
	// An uncertain acknowledgement may accompany a committed outcome. Never
	// modify signed evidence, parse results or caller state a second time.
	if ended.Valid {
		return true, nil
	}
	if !entry.marked {
		if _, err := tx.Exec(`UPDATE audit_records SET capture_status='failed', error_code='capture_write_failed'
WHERE audit_id=$1 AND ended_at_ns IS NULL`, id); err != nil {
			return false, err
		}
		for index, loss := range entry.stages {
			if !loss.affected {
				continue
			}
			code := "capture_storage_failed"
			if loss.headers {
				code = "capture_headers_failed"
			}
			if _, err := tx.Exec(`UPDATE http_stages SET state='partial',
error_code=CASE WHEN error_code='capture_headers_failed' THEN error_code ELSE $1 END
WHERE audit_id=$2 AND stage=$3`, code, id, captureStageNames[index]); err != nil {
				return false, err
			}
			if _, err := tx.Exec(`UPDATE body_streams SET observed_length=GREATEST(observed_length, $1),
error_code=CASE WHEN $2 THEN 'capture_chunk_missing' ELSE error_code END
WHERE audit_id=$3 AND stage=$4`, loss.observed, loss.chunk, id, captureStageNames[index]); err != nil {
				return false, err
			}
		}
	}
	if entry.finish == nil {
		return true, nil
	}
	if entry.barrier > store.processedSequence {
		return false, nil
	}
	if entry.staged != nil {
		if err := store.insertRecoveredStaged(tx, id, entry.staged); err != nil {
			return false, err
		}
	}
	finish := cloneAuditFinish(*entry.finish)
	if err := finishAudit(tx, &finish, store.integrity.Load(), legacyDedup); err != nil {
		return false, fmt.Errorf("postgres: recover finalization: %w", err)
	}
	return true, nil
}

// holdStaged attaches the staged chunks of a commit that failed for good to
// the audit's recovery entry, when the commit's chunk source has any
// (storage.StagedChunkHolder). Without an entry (recovery overflow) the
// staging file stays for the next start's import.
func (store *Store) holdStaged(auditID string, source ChunkSource) {
	holder, ok := source.(storage.StagedChunkHolder)
	if !ok {
		return
	}
	store.recoveryMu.Lock()
	defer store.recoveryMu.Unlock()
	if entry, exists := store.recoveries[auditID]; exists {
		entry.staged = holder
		store.recoveries[auditID] = entry
	}
}

// insertRecoveredStaged inserts the staged chunks of a failed final commit
// under their body rows, before the audit is finalized as failed, so that
// finalizeIncompleteCapture accounts for them like any stored chunk. Only
// chunks that continue a body's stored chunks are inserted. When that fails
// on its own (a rejected chunk), the audit is finalized without them; when
// some chunks have no place (a stage without a body row, a chunk that does
// not continue the stored ones), the audit is finalized with the others. In
// both cases the staging file is kept, so the next start keeps it as an
// orphan.
func (store *Store) insertRecoveredStaged(tx dbTransaction, auditID string, holder storage.StagedChunkHolder) error {
	if _, err := tx.Exec("SAVEPOINT capture_staged"); err != nil {
		return err
	}
	result, err := insertStagedChunks(tx, auditID, holder.StagedChunks())
	if err != nil {
		if !canIsolateWriteError(err) {
			return err
		}
		if _, rollbackErr := tx.Exec("ROLLBACK TO capture_staged"); rollbackErr != nil {
			return rollbackErr
		}
	}
	if err != nil || result.Incomplete() {
		if store.stagedNotRecovered == nil {
			store.stagedNotRecovered = make(map[string]bool)
		}
		store.stagedNotRecovered[auditID] = true
		if store.logger != nil {
			attributes := []any{"audit_id", auditID, "error_category", "staged_recovery_failed"}
			switch {
			case err != nil:
				attributes = append(attributes, "storage_error", ErrorClass(err))
			case len(result.Discontinuous) != 0:
				attributes = append(attributes, "reason", "discontinuous_chunks")
			default:
				attributes = append(attributes, "reason", "no_body_row")
			}
			store.logger.Warn("audit staged chunks not recovered", attributes...)
		}
	}
	_, err = tx.Exec("RELEASE capture_staged")
	return err
}

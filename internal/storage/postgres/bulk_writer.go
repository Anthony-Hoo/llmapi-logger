package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"llmapi-logger/internal/auditmodel"
	"llmapi-logger/internal/bodycodec"
	"llmapi-logger/internal/captureblock"
	"llmapi-logger/internal/security"
	"llmapi-logger/internal/storage"
)

// SupportsCaptureV3 reports that this store understands capture version 3
// (audit_inflight, audit_capture_blocks, turns.refs_bin, inline response
// envelopes, content_objects.v3_ref_count, and CommitAndFinalizeAudit).
func (store *Store) SupportsCaptureV3() bool { return true }

// SupportsZSTD reports that this store accepts zstd / zstd_h1 / zstd_j1
// compressed payloads (migration 009).
func (store *Store) SupportsZSTD() bool { return true }

// LookupAuditObjectMeta implements auditmodel.ObjectMetaLookup against the
// single-writer zero-plaintext metadata cache. Cache hits return verified
// non-ciphertext metadata in nanoseconds; misses are simply omitted so
// PrepareWithMetaLookup falls back to LookupAuditObjects only for unseen hashes.
func (store *Store) LookupAuditObjectMeta(_ context.Context, contentHashes, binaryHashes [][]byte) (map[string]auditmodel.StoredContentMeta, map[string]auditmodel.StoredBinaryMeta, error) {
	if store == nil || store.caches == nil || store.isClosed() {
		return nil, nil, nil
	}
	cOut, bOut := store.caches.objects.LookupMeta(contentHashes, binaryHashes)
	return cOut, bOut, nil
}

// LookupInsightsSessionMeta returns zero-plaintext cached metadata for the
// latest analyzed audit in (apiKeyFPR, sessionID), if present in memory.
func (store *Store) LookupInsightsSessionMeta(apiKeyFPR []byte, sessionID string) (InsightsSessionMeta, bool) {
	if store == nil || store.caches == nil || store.isClosed() {
		return InsightsSessionMeta{}, false
	}
	return store.caches.insights.GetSession(apiKeyFPR, sessionID)
}

type commitAndFinalizeWrite struct {
	CommitAndFinalize
}

func (w *commitAndFinalizeWrite) finishRequest(sequence uint64) writeRequest {
	finish := cloneAuditFinish(w.Finish)
	return writeRequest{kind: writeFinishAudit, data: &finish, sequence: sequence}
}

type stagedInsightsSession struct {
	apiKeyFPR []byte
	sessionID string
	meta      InsightsSessionMeta
}

// CommitAndFinalizeAudit atomically persists a completed capture version 3
// audit together with its capture block, optional retained raw body chunks,
// optional parsed summary + verified turn graph, and a single audit_finalized
// (or capture_finalized when Parsed is nil) integrity event.
func (store *Store) CommitAndFinalizeAudit(ctx context.Context, req CommitAndFinalize) (AuditFinish, error) {
	req.Record.Defaults()
	req.Record.CaptureVersion = CaptureVersion3
	req.Finish.Defaults()
	if err := validateCommitRecordFields(req.Record); err != nil {
		return AuditFinish{}, err
	}
	if err := validateAuditFinish(req.Finish); err != nil {
		return AuditFinish{}, err
	}
	if err := storage.ValidateCommitAndFinalize(req); err != nil {
		return AuditFinish{}, err
	}
	if req.Parsed != nil {
		if err := validateParsedResult(req.Parsed.Result); err != nil {
			return AuditFinish{}, err
		}
		if req.Parsed.Turn != nil {
			if err := validatePreparedTurn(*req.Parsed.Turn); err != nil {
				return AuditFinish{}, err
			}
		}
	}
	owned := cloneCommitAndFinalize(req)
	payload := max(req.PayloadBytes, chunkPayloadBytes(req.Chunks))
	if err := store.submitSync(ctx, writeRequest{kind: writeCommitAndFinalize, data: owned, payloadBytes: payload}); err != nil {
		return AuditFinish{}, err
	}
	return owned.Finish, nil
}

// SaveAnalysisBatch upserts a slice of derived analysis rows in one bulk
// writer operation.
func (store *Store) SaveAnalysisBatch(ctx context.Context, rows []AnalysisRow) error {
	if len(rows) == 0 {
		return nil
	}
	owned := make([]AnalysisRow, len(rows))
	for i, row := range rows {
		if err := validateAnalysisRow(row); err != nil {
			return fmt.Errorf("analysis row %d: %w", i, err)
		}
		owned[i] = cloneAnalysisRow(row)
	}
	return store.submitSync(ctx, writeRequest{kind: writeSaveAnalysisBatch, data: owned})
}

// UpsertTokenLinkBatch persists a batch of NewAPI caller token links in one
// bulk writer operation.
func (store *Store) UpsertTokenLinkBatch(ctx context.Context, links []TokenLink) error {
	if len(links) == 0 {
		return nil
	}
	owned := make([]TokenLink, len(links))
	for i, link := range links {
		if err := validateTokenLink(link); err != nil {
			return fmt.Errorf("token link %d: %w", i, err)
		}
		owned[i] = cloneTokenLink(link)
	}
	return store.submitSync(ctx, writeRequest{kind: writeUpsertTokenLinkBatch, data: owned})
}

// SaveProjectIdentityBatch upserts a batch of audit project identity rows in
// one bulk writer operation.
func (store *Store) SaveProjectIdentityBatch(ctx context.Context, rows []storage.ProjectIdentityRow) error {
	if len(rows) == 0 {
		return nil
	}
	owned := make([]storage.ProjectIdentityRow, len(rows))
	for i, row := range rows {
		if err := validateProjectIdentityRow(row); err != nil {
			return fmt.Errorf("project identity row %d: %w", i, err)
		}
		owned[i] = cloneProjectIdentityRow(row)
	}
	return store.submitSync(ctx, writeRequest{kind: writeSaveProjectIdentityBatch, data: owned})
}

func validateCommitRecordFields(record AuditRecord) error {
	if record.AuditID == "" || record.RouteID == "" || record.Protocol == "" || record.ParserName == "" || record.Method == "" || record.Path == "" {
		return errors.New("postgres: audit record has empty required field")
	}
	if record.StartedAtNS == 0 {
		return errors.New("postgres: audit started_at_ns is required")
	}
	if record.Mode != "available" && record.Mode != "strict" {
		return fmt.Errorf("postgres: invalid audit mode %q", record.Mode)
	}
	if len(record.APIKeyFPR) != 0 && len(record.APIKeyFPR) != APIKeyFingerprintSize {
		return fmt.Errorf("postgres: api key fingerprint must be %d bytes", APIKeyFingerprintSize)
	}
	return nil
}

func cloneCaptureBlock(block CaptureBlock) CaptureBlock {
	out := CaptureBlock{
		MetaBin:     bytes.Clone(block.MetaBin),
		SealedComp:  block.SealedComp,
		SealedLen:   block.SealedLen,
		SealedEnc:   bytes.Clone(block.SealedEnc),
		TimelineEnc: bytes.Clone(block.TimelineEnc),
	}
	if block.TimelineComp != nil {
		v := *block.TimelineComp
		out.TimelineComp = &v
	}
	if block.TimelineLen != nil {
		v := *block.TimelineLen
		out.TimelineLen = &v
	}
	return out
}

func cloneCommitAndFinalize(req CommitAndFinalize) *commitAndFinalizeWrite {
	out := &commitAndFinalizeWrite{
		CommitAndFinalize: CommitAndFinalize{
			Record:                         cloneAuditRecord(req.Record),
			Finish:                         cloneAuditFinish(req.Finish),
			CaptureBlock:                   cloneCaptureBlock(req.CaptureBlock),
			Chunks:                         req.Chunks,
			FinalAttempt:                   req.FinalAttempt,
			PayloadBytes:                   req.PayloadBytes,
			InlineResponseEnvelopeMaxBytes: req.InlineResponseEnvelopeMaxBytes,
		},
	}
	if req.Parsed != nil {
		p := cloneParsedAudit(*req.Parsed)
		out.Parsed = &p
	}
	return out
}

// v3TurnObjectRefCounts computes the exact reference count contribution of one
// v3 turn to content_objects.v3_ref_count:
//   - request_envelope_hash (+1)
//   - response_envelope_hash (+1 iff NOT stored inline)
//   - every object_hash inside turns.refs_bin (+1 per occurrence)
//
// Used identically by writers (increment), retention/archive deletion
// (decrement), and retention checkpointing (delta), so counts never drift.
func v3TurnObjectRefCounts(reqEnvHash, respEnvHash []byte, inlineRespEnv bool, refsBin []byte) (map[[32]byte]int32, error) {
	counts := make(map[[32]byte]int32, 8)
	addHash := func(h []byte) error {
		if len(h) != 32 {
			return errors.New("postgres: invalid 32-byte object hash for v3_ref_count")
		}
		var k [32]byte
		copy(k[:], h)
		counts[k]++
		return nil
	}
	if err := addHash(reqEnvHash); err != nil {
		return nil, err
	}
	if !inlineRespEnv {
		if err := addHash(respEnvHash); err != nil {
			return nil, err
		}
	}
	if len(refsBin) > 0 {
		hashes, err := auditmodel.RefsBinObjectHashes(refsBin)
		if err != nil {
			return nil, err
		}
		for _, h := range hashes {
			if err := addHash(h); err != nil {
				return nil, err
			}
		}
	}
	return counts, nil
}

// ============================================================================
// Native pgx/v5 Bulk UNNEST + pgx.Batch Executors
// ============================================================================

// queueBulkBeginAuditsV3Pgx queues N capture v3 strict-admission rows into
// audit_inflight onto the shared pgx.Batch with a single UNNEST statement.
func queueBulkBeginAuditsV3Pgx(b *pgx.Batch, run []writeRequest) {
	if len(run) == 0 {
		return
	}
	n := len(run)
	ids := make([]string, n)
	started := make([]int64, n)
	payloads := make([][]byte, n)
	for i, req := range run {
		rec := req.data.(AuditRecord)
		ids[i] = rec.AuditID
		started[i] = rec.StartedAtNS
		payloads[i] = encodeInflightPayload(rec)
	}
	b.Queue(`
INSERT INTO audit_inflight (audit_id, started_at_ns, payload_bin)
SELECT * FROM UNNEST($1::text[], $2::bigint[], $3::bytea[])`,
		ids, started, payloads)
}

func extractV3AuditMeta(rec AuditRecord, fin AuditFinish, blk CaptureBlock, convID *string) AnalysisAuditMeta {
	ended := fin.EndedAtNS
	meta := AnalysisAuditMeta{
		AuditID:        fin.AuditID,
		StartedAtNS:    rec.StartedAtNS,
		EndedAtNS:      &ended,
		APIKeyFPR:      cloneBytes(rec.APIKeyFPR),
		ConversationID: cloneString(convID),
	}
	if len(blk.TimelineEnc) > 0 && len(blk.MetaBin) > 0 {
		if decoded, err := captureblock.DecodeMeta(fin.AuditID, rec.StartedAtNS, blk.MetaBin); err == nil {
			sourceStage := StageResponseReceived
			for _, b := range decoded.Bodies {
				if b.Stage == StageResponseReceived && b.SourceStage != "" {
					sourceStage = b.SourceStage
					break
				}
			}
			for _, tl := range decoded.Timelines {
				if tl.Stage == sourceStage {
					meta.FirstEventAtNS = cloneInt64(tl.FirstEventAtNS)
					meta.LastEventAtNS = cloneInt64(tl.LastEventAtNS)
					break
				}
			}
		}
	}
	return meta
}

func callerStatusForFinish(finish AuditFinish) string {
	if finish.NewAPIRequestID != nil && *finish.NewAPIRequestID != "" {
		return CallerPending
	}
	return CallerNone
}

func resolveIntegrityTailPgx(ctx context.Context, tx pgx.Tx, caches *writerCaches) ([]byte, error) {
	if caches != nil {
		if mac, ok := caches.integrity.Get(); ok {
			return mac, nil
		}
	}
	var prev []byte
	err := tx.QueryRow(ctx, `SELECT event_mac FROM integrity_events ORDER BY sequence DESC LIMIT 1`).Scan(&prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("postgres integrity: read previous event: %w", err)
	}
	if caches != nil {
		caches.integrity.Seed(prev)
	}
	return prev, nil
}

// queueBulkCommitV3Pgx queues capture v3 AuditCommit ops (fallback for unparsed
// / abnormal / rejected v3 audits) onto the shared pgx.Batch b.
func queueBulkCommitV3Pgx(ctx context.Context, tx pgx.Tx, store *Store, items []*commitWrite, b *pgx.Batch, auditMetas *[]AnalysisAuditMeta) (int64, error) {
	n := len(items)
	// Load any missing Record metadata from audit_inflight in one query.
	needInflight := make([]string, 0)
	for _, item := range items {
		if item.Record == nil {
			needInflight = append(needInflight, item.Finish.AuditID)
		}
	}
	inflightRecords := make(map[string]AuditRecord, len(needInflight))
	if len(needInflight) > 0 {
		rows, err := tx.Query(ctx, `SELECT audit_id, started_at_ns, payload_bin FROM audit_inflight WHERE audit_id = ANY($1::text[])`, needInflight)
		if err != nil {
			return 0, fmt.Errorf("postgres writer: read v3 inflight: %w", err)
		}
		for rows.Next() {
			var id string
			var started int64
			var payload []byte
			if err := rows.Scan(&id, &started, &payload); err != nil {
				rows.Close()
				return 0, err
			}
			rec, err := decodeInflightPayload(id, started, payload)
			if err != nil {
				rows.Close()
				return 0, err
			}
			inflightRecords[id] = rec
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return 0, err
		}
	}

	var (
		allIDs          = make([]string, n)
		startedAt       = make([]int64, n)
		endedAt         = make([]int64, n)
		routeID         = make([]string, n)
		protocol        = make([]string, n)
		parserName      = make([]string, n)
		method          = make([]string, n)
		path            = make([]string, n)
		mode            = make([]string, n)
		statusCode      = make([]*int, n)
		ttftNS          = make([]*int64, n)
		forwardStatus   = make([]string, n)
		captureStatus   = make([]string, n)
		parseStatus     = make([]string, n)
		blockedBy       = make([]*string, n)
		blockCode       = make([]*string, n)
		errorCode       = make([]*string, n)
		newAPIRequestID = make([]*string, n)
		callerStatus    = make([]string, n)
		apiKeyFPR       = make([][]byte, n)
		userAgentEnc    = make([][]byte, n)

		metaBins     = make([][]byte, n)
		sealedComp   = make([]int16, n)
		sealedLen    = make([]int32, n)
		sealedEnc    = make([][]byte, n)
		timelineComp = make([]*int16, n)
		timelineLen  = make([]*int32, n)
		timelineEnc  = make([][]byte, n)

		resolvedRecords = make([]AuditRecord, n)
		chunks          []BodyChunk
	)

	for i, item := range items {
		var rec AuditRecord
		if item.Record != nil {
			rec = *item.Record
		} else {
			var ok bool
			rec, ok = inflightRecords[item.Finish.AuditID]
			if !ok {
				return 0, fmt.Errorf("postgres writer: missing audit_inflight row for v3 commit: %w", sql.ErrNoRows)
			}
		}
		resolvedRecords[i] = rec
		fin := item.Finish
		allIDs[i] = fin.AuditID
		startedAt[i] = rec.StartedAtNS
		endedAt[i] = fin.EndedAtNS
		routeID[i] = rec.RouteID
		protocol[i] = rec.Protocol
		parserName[i] = rec.ParserName
		method[i] = rec.Method
		path[i] = rec.Path
		mode[i] = rec.Mode
		statusCode[i] = fin.StatusCode
		ttftNS[i] = fin.TTFTNS
		forwardStatus[i] = fin.ForwardStatus
		captureStatus[i] = fin.CaptureStatus
		parseStatus[i] = fin.ParseStatus
		blockedBy[i] = fin.BlockedBy
		blockCode[i] = fin.BlockCode
		errorCode[i] = fin.ErrorCode
		newAPIRequestID[i] = fin.NewAPIRequestID
		callerStatus[i] = callerStatusForFinish(fin)
		apiKeyFPR[i] = nullableByteSlice(rec.APIKeyFPR)
		userAgentEnc[i] = nullableByteSlice(rec.UserAgentEnc)

		blk := *item.CaptureBlock
		metaBins[i] = blk.MetaBin
		sealedComp[i] = blk.SealedComp
		sealedLen[i] = blk.SealedLen
		sealedEnc[i] = blk.SealedEnc
		timelineComp[i] = blk.TimelineComp
		timelineLen[i] = blk.TimelineLen
		timelineEnc[i] = nullableByteSlice(blk.TimelineEnc)

		if item.Chunks != nil {
			if err := item.Chunks.Each(func(ch BodyChunk) error {
				ch.Defaults()
				if err := storage.ValidateOwnedChunk(fin.AuditID, ch); err != nil {
					return localWriteError(err.Error())
				}
				chunks = append(chunks, ch)
				return nil
			}); err != nil {
				return 0, err
			}
		}
	}

	b.Queue(`
INSERT INTO audit_records (
    audit_id, started_at_ns, ended_at_ns, route_id, protocol, parser_name,
    method, path, request_uri_enc, mode, status_code, ttft_ns, forward_status,
    capture_status, parse_status, blocked_by, block_code, error_code,
    newapi_request_id, caller_status, caller_attempts, caller_next_at_ns,
    caller_updated_at_ns, api_key_fpr, capture_version, user_agent_enc
)
SELECT audit_id, started_at_ns, ended_at_ns, route_id, protocol, parser_name,
       method, path, NULL, mode, status_code, ttft_ns, forward_status,
       capture_status, parse_status, blocked_by, block_code, error_code,
       newapi_request_id, caller_status, 0,
       CASE WHEN newapi_request_id IS NULL THEN NULL ELSE ended_at_ns END,
       CASE WHEN newapi_request_id IS NULL THEN NULL ELSE ended_at_ns END,
       api_key_fpr, 3, user_agent_enc
FROM UNNEST(
    $1::text[], $2::bigint[], $3::bigint[], $4::text[], $5::text[], $6::text[],
    $7::text[], $8::text[], $9::text[], $10::bigint[], $11::bigint[], $12::text[],
    $13::text[], $14::text[], $15::text[], $16::text[], $17::text[],
    $18::text[], $19::text[], $20::bytea[], $21::bytea[]
) AS u(
    audit_id, started_at_ns, ended_at_ns, route_id, protocol, parser_name,
    method, path, mode, status_code, ttft_ns, forward_status,
    capture_status, parse_status, blocked_by, block_code, error_code,
    newapi_request_id, caller_status, api_key_fpr, user_agent_enc
)`,
		allIDs, startedAt, endedAt, routeID, protocol, parserName,
		method, path, mode, statusCode, ttftNS, forwardStatus,
		captureStatus, parseStatus, blockedBy, blockCode, errorCode,
		newAPIRequestID, callerStatus, apiKeyFPR, userAgentEnc)

	b.Queue(`
INSERT INTO audit_capture_blocks (
    audit_id, meta_bin, sealed_comp, sealed_len, sealed_enc,
    timeline_comp, timeline_len, timeline_enc
)
SELECT * FROM UNNEST(
    $1::text[], $2::bytea[], $3::smallint[], $4::int[], $5::bytea[],
    $6::smallint[], $7::int[], $8::bytea[]
)`,
		allIDs, metaBins, sealedComp, sealedLen, sealedEnc,
		timelineComp, timelineLen, timelineEnc)

	queueBulkBodyChunks(b, chunks)

	if signer := store.integrity.Load(); signer != nil {
		prevMAC, err := resolveIntegrityTailPgx(ctx, tx, store.caches)
		if err != nil {
			return 0, err
		}
		evAuditIDs := make([]string, n)
		evTypes := make([]string, n)
		evPrevMACs := make([][]byte, n)
		evDigests := make([][]byte, n)
		evMACs := make([][]byte, n)
		evCreated := make([]int64, n)
		for i, item := range items {
			digest, err := capturePayloadDigestV3InMem(resolvedRecords[i], item.Finish, *item.CaptureBlock)
			if err != nil {
				return 0, err
			}
			mac, err := signer.MAC(prevMAC, item.Finish.AuditID, integrityCaptureFinalized, digest, item.Finish.EndedAtNS)
			if err != nil {
				return 0, fmt.Errorf("postgres integrity: sign v3 capture event: %w", err)
			}
			evAuditIDs[i] = item.Finish.AuditID
			evTypes[i] = integrityCaptureFinalized
			evPrevMACs[i] = nullableByteSlice(prevMAC)
			evDigests[i] = digest
			evMACs[i] = mac
			evCreated[i] = item.Finish.EndedAtNS
			prevMAC = mac
		}
		if store.caches != nil {
			store.caches.integrity.Advance(prevMAC)
		}
		b.Queue(`
INSERT INTO integrity_events (
    audit_id, event_type, previous_mac, payload_digest, event_mac, created_at_ns
)
SELECT * FROM UNNEST($1::text[], $2::text[], $3::bytea[], $4::bytea[], $5::bytea[], $6::bigint[])`,
			evAuditIDs, evTypes, evPrevMACs, evDigests, evMACs, evCreated)
	}

	// Do not cache AnalysisAuditMeta here: CommitAudit writes an unparsed audit
	// (ConversationID=nil) whose SaveParsedAudit may later attach a turn &
	// ConversationID. Finalized audits cache meta in queueBulkCommitAndFinalizeV3Pgx.
	_ = auditMetas
	return 0, nil
}

func queueBulkBodyChunks(b *pgx.Batch, chunks []BodyChunk) {
	if len(chunks) == 0 {
		return
	}
	m := len(chunks)
	cAuditIDs := make([]string, m)
	cStages := make([]string, m)
	cSeqs := make([]int64, m)
	cOffsets := make([]int64, m)
	cPlain := make([]int64, m)
	cEncLen := make([]int64, m)
	cObs := make([]int64, m)
	cComp := make([]string, m)
	cData := make([][]byte, m)
	for i, ch := range chunks {
		cAuditIDs[i] = ch.AuditID
		cStages[i] = ch.Stage
		cSeqs[i] = ch.Seq
		cOffsets[i] = ch.Offset
		cPlain[i] = int64(ch.PlaintextLength)
		cEncLen[i] = int64(ch.EncodedLength)
		cObs[i] = ch.ObservedAtNS
		cComp[i] = ch.Compression
		cData[i] = ch.DataEnc
	}
	b.Queue(`
INSERT INTO body_chunks (
    audit_id, stage, seq, "offset", plaintext_length,
    encoded_length, observed_at_ns, compression, data_enc
)
SELECT * FROM UNNEST(
    $1::text[], $2::text[], $3::bigint[], $4::bigint[], $5::bigint[],
    $6::bigint[], $7::bigint[], $8::text[], $9::bytea[]
)`,
		cAuditIDs, cStages, cSeqs, cOffsets, cPlain, cEncLen, cObs, cComp, cData)
}

// ============================================================================
// Hero Fast Path: bulkCommitAndFinalizeV3Pgx
// ============================================================================

type preparedV3TurnRow struct {
	itemIdx        int
	turn           auditmodel.PreparedTurn
	conversationID string
	parentTurnID   *string
	parentBase     string
	linkReason     string
	linkConfidence int
	refsBin        []byte
	inlineEnv      inlineEnvelopeInfo
	inlineEnvComp  *int16
	inlineEnvLen   *int32
	inlineEnvEnc   []byte
	contentHashes  [][32]byte // all stored content_objects referenced (excl. inline resp env)
	binaryHashes   [][32]byte
}

func queueBulkCommitAndFinalizeV3Pgx(
	ctx context.Context,
	tx pgx.Tx,
	store *Store,
	items []*commitAndFinalizeWrite,
	overlay *turnParentOverlay,
	b *pgx.Batch,
	auditMetas *[]AnalysisAuditMeta,
) (int64, []cachedContentMeta, []cachedBinaryMeta, error) {
	n := len(items)

	// 1. Collect all objects & binary objects across the entire batch of N audits,
	//    resolving cache hits vs cold-DB checks in at most ONE batched SELECT.
	batchContent := make(map[[32]byte]cachedContentMeta, n*4)
	batchBinary := make(map[[32]byte]cachedBinaryMeta, n)
	newContentObjs := make(map[[32]byte]auditmodel.ContentObject, n*4)
	newBinaryObjs := make(map[[32]byte]auditmodel.BinaryObject, n)
	var coldContentLookup [][]byte
	var coldBinaryLookup [][]byte
	coldContentSeen := make(map[[32]byte]struct{})
	coldBinarySeen := make(map[[32]byte]struct{})

	// First pass: identify inline response envelopes vs stored objects.
	inlineDecisions := make([]bool, n)
	respEnvObjs := make([]*auditmodel.ContentObject, n)
	for i, item := range items {
		if item.Parsed == nil || item.Parsed.Turn == nil {
			continue
		}
		turn := item.Parsed.Turn
		inlineMax := item.InlineResponseEnvelopeMaxBytes
		if inlineMax <= 0 {
			inlineMax = storage.DefaultInlineResponseEnvelopeMaxBytes
		}
		// Check if response_envelope_hash is also referenced elsewhere in this turn.
		usedElsewhere := bytes.Equal(turn.RequestEnvelopeHash, turn.ResponseEnvelopeHash)
		if !usedElsewhere {
			for _, ref := range turn.RequestRefs {
				if bytes.Equal(ref.ObjectHash, turn.ResponseEnvelopeHash) {
					usedElsewhere = true
					break
				}
			}
		}
		if !usedElsewhere {
			for _, ref := range turn.ResponseRefs {
				if bytes.Equal(ref.ObjectHash, turn.ResponseEnvelopeHash) {
					usedElsewhere = true
					break
				}
			}
		}
		for idx := range turn.Objects {
			obj := &turn.Objects[idx]
			if bytes.Equal(obj.Hash, turn.ResponseEnvelopeHash) {
				respEnvObjs[i] = obj
				if !usedElsewhere && !obj.Reused && len(obj.DataEnc) > 0 && len(obj.DataEnc) <= inlineMax &&
					len(obj.BinaryRefs) == 0 && len(obj.ExternalRefs) == 0 {
					var h [32]byte
					copy(h[:], obj.Hash)
					_, inCache := store.caches.objects.GetContent(h)
					_, inBatch := newContentObjs[h]
					if !inCache && !inBatch {
						inlineDecisions[i] = true
					}
				}
				break
			}
		}

		// Register all non-inlined objects & binaries.
		for _, obj := range turn.Objects {
			if inlineDecisions[i] && bytes.Equal(obj.Hash, turn.ResponseEnvelopeHash) {
				continue
			}
			var h [32]byte
			copy(h[:], obj.Hash)
			if existing, ok := batchContent[h]; ok {
				if err := verifyCachedContentIdentity(existing, obj); err != nil {
					return 0, nil, nil, err
				}
				continue
			}
			if cached, ok := store.caches.objects.GetContent(h); ok {
				if err := verifyCachedContentIdentity(cached, obj); err != nil {
					return 0, nil, nil, err
				}
				batchContent[h] = cached
				continue
			}
			if obj.Reused || len(obj.DataEnc) == 0 {
				// Reused object was evicted from cache before writer ran: must check DB.
				if _, seen := coldContentSeen[h]; !seen {
					coldContentSeen[h] = struct{}{}
					coldContentLookup = append(coldContentLookup, bytes.Clone(h[:]))
				}
				continue
			}
			// Not in cache; if DB may have pre-existing rows, check DB to preserve existing DataDigest.
			if store.objectsMayExistInDB.Load() {
				if _, seen := coldContentSeen[h]; !seen {
					coldContentSeen[h] = struct{}{}
					coldContentLookup = append(coldContentLookup, bytes.Clone(h[:]))
				}
			}
			newContentObjs[h] = obj
			batchContent[h] = cachedContentFromPrepared(obj)
		}

		for _, bin := range turn.Binaries {
			var h [32]byte
			copy(h[:], bin.Hash)
			if existing, ok := batchBinary[h]; ok {
				if err := verifyCachedBinaryIdentity(existing, bin); err != nil {
					return 0, nil, nil, err
				}
				continue
			}
			if cached, ok := store.caches.objects.GetBinary(h); ok {
				if err := verifyCachedBinaryIdentity(cached, bin); err != nil {
					return 0, nil, nil, err
				}
				batchBinary[h] = cached
				continue
			}
			if bin.Reused || len(bin.DataEnc) == 0 {
				if _, seen := coldBinarySeen[h]; !seen {
					coldBinarySeen[h] = struct{}{}
					coldBinaryLookup = append(coldBinaryLookup, bytes.Clone(h[:]))
				}
				continue
			}
			if store.objectsMayExistInDB.Load() {
				if _, seen := coldBinarySeen[h]; !seen {
					coldBinarySeen[h] = struct{}{}
					coldBinaryLookup = append(coldBinaryLookup, bytes.Clone(h[:]))
				}
			}
			newBinaryObjs[h] = bin
			batchBinary[h] = cachedBinaryFromPrepared(bin)
		}
	}

	// Single batched cold-miss DB lookup (0 queries on steady-state warm cache!).
	if len(coldContentLookup) > 0 {
		if err := loadColdContentMetaPgx(ctx, tx, coldContentLookup, batchContent, newContentObjs); err != nil {
			return 0, nil, nil, err
		}
	}
	if len(coldBinaryLookup) > 0 {
		if err := loadColdBinaryMetaPgx(ctx, tx, coldBinaryLookup, batchBinary, newBinaryObjs); err != nil {
			return 0, nil, nil, err
		}
	}

	// Verify every Reused object actually exists in batchContent / batchBinary.
	for i, item := range items {
		if item.Parsed == nil || item.Parsed.Turn == nil {
			continue
		}
		turn := item.Parsed.Turn
		for _, obj := range turn.Objects {
			if inlineDecisions[i] && bytes.Equal(obj.Hash, turn.ResponseEnvelopeHash) {
				continue
			}
			var h [32]byte
			copy(h[:], obj.Hash)
			meta, ok := batchContent[h]
			if !ok {
				return 0, nil, nil, localWriteError("postgres writer: reused content object missing from store")
			}
			if err := verifyCachedContentIdentity(meta, obj); err != nil {
				return 0, nil, nil, err
			}
		}
		for _, bin := range turn.Binaries {
			var h [32]byte
			copy(h[:], bin.Hash)
			meta, ok := batchBinary[h]
			if !ok {
				return 0, nil, nil, localWriteError("postgres writer: reused binary object missing from store")
			}
			if err := verifyCachedBinaryIdentity(meta, bin); err != nil {
				return 0, nil, nil, err
			}
		}
	}

	// 2. Resolve turn parents, build refs_bin, verify deltas in RAM, and compute
	//    exact v3_ref_count deltas across the entire batch!
	var (
		preparedTurns   = make([]preparedV3TurnRow, 0, n)
		refCountDeltas  = make(map[[32]byte]int32, len(batchContent))
		newConvs        = make(map[string]struct{ protocol string; keyHash []byte; createdAt int64 })
		parsedIndices   = make([]int, 0, n)
		turnByItemIdx   = make(map[int]int, n)
	)

	for i, item := range items {
		if item.Parsed == nil {
			continue
		}
		parsedIndices = append(parsedIndices, i)
		if item.Parsed.Turn == nil {
			continue
		}
		turn := *item.Parsed.Turn
		parent, err := chooseTurnParentPgx(ctx, tx, overlay, turn)
		if err != nil {
			return 0, nil, nil, err
		}
		conversationID, isNewConv, err := resolveConversationForTurnPgx(ctx, tx, overlay, turn, parent, newConvs)
		if err != nil {
			return 0, nil, nil, err
		}
		if isNewConv {
			newConvs[conversationID] = struct {
				protocol  string
				keyHash   []byte
				createdAt int64
			}{protocol: turn.Protocol, keyHash: nullableByteSlice(turn.ConversationKeyHash), createdAt: turn.CreatedAtNS}
		}

		var (
			base           []auditmodel.ObjectRef
			parentTurnID   *string
			parentBase     = "root"
			linkReason     = "root"
			linkConfidence = 100
			chainDepth     = 1
			chainRows      = 0
		)
		if parent != nil {
			base = parent.Base
			tid := parent.TurnID
			parentTurnID = &tid
			parentBase = parent.BaseKind
			linkReason = parent.Reason
			linkConfidence = parent.Confidence
			chainDepth = parent.chainDepth + 1
			chainRows = parent.chainRows
		}
		if chainDepth > maxAncestorHeaders {
			return 0, nil, nil, localWriteError("postgres writer: ancestor header limit exceeded")
		}
		if len(turn.RequestRefs) > maxAncestorReferenceRows {
			return 0, nil, nil, localWriteError("postgres writer: reconstructed reference limit exceeded")
		}
		ops := auditmodel.BuildDelta(base, turn.RequestRefs)
		chainRows += len(ops)
		if parent != nil && parent.BaseKind == "post_turn" {
			chainRows += len(parent.parentResponseRefs)
		}
		if chainRows > maxAncestorReferenceRows {
			return 0, nil, nil, localWriteError("postgres writer: ancestor reference limit exceeded")
		}

		// Verify delta round-trip in RAM (zero SQL roundtrips!).
		reconstructed, err := auditmodel.ApplyDelta(base, ops)
		if err != nil || len(reconstructed) != len(turn.RequestRefs) || !bytes.Equal(auditmodel.SequenceHash(reconstructed), turn.RequestSequenceHash) {
			return 0, nil, nil, localWriteError("postgres writer: persisted request sequence failed reconstruction")
		}
		refsBin, err := auditmodel.EncodeTurnRefs(ops, turn.ResponseRefs)
		if err != nil {
			return 0, nil, nil, localWriteError("postgres writer: encode turns.refs_bin failed")
		}

		var inlineInfo inlineEnvelopeInfo
		var inlineComp *int16
		var inlineLen *int32
		var inlineEnc []byte
		if inlineDecisions[i] && respEnvObjs[i] != nil {
			obj := respEnvObjs[i]
			code, err := bodycodec.CompressionCode(obj.Compression)
			if err != nil {
				return 0, nil, nil, localWriteError(err.Error())
			}
			pl := int32(obj.PlaintextLength)
			inlineComp = &code
			inlineLen = &pl
			inlineEnc = obj.DataEnc
			inlineInfo = inlineEnvelopeInfo{
				Present: true,
				Comp:    code,
				Len:     pl,
				Digest:  sha256OrNil(obj.DataEnc),
			}
		}

		turnRefDeltas, err := v3TurnObjectRefCounts(turn.RequestEnvelopeHash, turn.ResponseEnvelopeHash, inlineInfo.Present, refsBin)
		if err != nil {
			return 0, nil, nil, err
		}
		for h, delta := range turnRefDeltas {
			refCountDeltas[h] += delta
		}

		// Collect distinct content & binary hashes for this turn's integrity digest.
		seenC := make(map[[32]byte]struct{}, len(turn.RequestRefs)+len(turn.ResponseRefs)+2)
		var turnCHashes [][32]byte
		addTurnC := func(h []byte) {
			var k [32]byte
			copy(k[:], h)
			if _, ok := seenC[k]; ok {
				return
			}
			seenC[k] = struct{}{}
			turnCHashes = append(turnCHashes, k)
		}
		addTurnC(turn.RequestEnvelopeHash)
		if !inlineInfo.Present {
			addTurnC(turn.ResponseEnvelopeHash)
		}
		for _, ref := range turn.RequestRefs {
			addTurnC(ref.ObjectHash)
		}
		for _, ref := range turn.ResponseRefs {
			addTurnC(ref.ObjectHash)
		}

		// Ensure all referenced content objects (including ones inherited from parent turns!)
		// are in batchContent for the integrity digest.
		var missingInherited [][]byte
		for _, h := range turnCHashes {
			if _, ok := batchContent[h]; !ok {
				if cached, ok := store.caches.objects.GetContent(h); ok {
					batchContent[h] = cached
				} else {
					missingInherited = append(missingInherited, bytes.Clone(h[:]))
				}
			}
		}
		if len(missingInherited) > 0 {
			if err := loadColdContentMetaPgx(ctx, tx, missingInherited, batchContent, nil); err != nil {
				return 0, nil, nil, err
			}
		}

		seenB := make(map[[32]byte]struct{})
		var turnBHashes [][32]byte
		var missingBin [][]byte
		for _, ch := range turnCHashes {
			if meta, ok := batchContent[ch]; ok {
				for _, bref := range meta.BinaryRefs {
					if _, dup := seenB[bref.BinaryHash]; dup {
						continue
					}
					seenB[bref.BinaryHash] = struct{}{}
					turnBHashes = append(turnBHashes, bref.BinaryHash)
					if _, has := batchBinary[bref.BinaryHash]; !has {
						if cached, ok := store.caches.objects.GetBinary(bref.BinaryHash); ok {
							batchBinary[bref.BinaryHash] = cached
						} else {
							missingBin = append(missingBin, bytes.Clone(bref.BinaryHash[:]))
						}
					}
				}
			}
		}
		if len(missingBin) > 0 {
			if err := loadColdBinaryMetaPgx(ctx, tx, missingBin, batchBinary, nil); err != nil {
				return 0, nil, nil, err
			}
		}

		turnByItemIdx[i] = len(preparedTurns)
		preparedTurns = append(preparedTurns, preparedV3TurnRow{
			itemIdx:        i,
			turn:           turn,
			conversationID: conversationID,
			parentTurnID:   parentTurnID,
			parentBase:     parentBase,
			linkReason:     linkReason,
			linkConfidence: linkConfidence,
			refsBin:        refsBin,
			inlineEnv:      inlineInfo,
			inlineEnvComp:  inlineComp,
			inlineEnvLen:   inlineLen,
			inlineEnvEnc:   inlineEnc,
			contentHashes:  turnCHashes,
			binaryHashes:   turnBHashes,
		})

		// Update overlay immediately so later turns in this same batch can chain onto this turn!
		if overlay != nil {
			entry := &turnParentEntry{
				TurnID:         turn.AuditID,
				ConversationID: conversationID,
				Protocol:       turn.Protocol,
				ResponseID:     turn.ResponseID,
				CreatedAtNS:    turn.CreatedAtNS,
				RequestRefs:    cloneObjectRefs(turn.RequestRefs),
				ResponseRefs:   cloneObjectRefs(turn.ResponseRefs),
				ChainDepth:     chainDepth,
				ChainRows:      chainRows,
			}
			copy(entry.RequestSeqHash[:], turn.RequestSequenceHash)
			if len(turn.ConversationKeyHash) == 32 {
				entry.HasKeyHash = true
				copy(entry.KeyHash[:], turn.ConversationKeyHash)
			}
			pID := ""
			if parentTurnID != nil {
				pID = *parentTurnID
			}
			overlay.AddTurn(entry, pID)
		}
	}

	// 3. Queue all UNNEST statements for the entire batch onto the shared pgx.Batch b!
	var (
		allIDs          = make([]string, n)
		startedAt       = make([]int64, n)
		endedAt         = make([]int64, n)
		routeID         = make([]string, n)
		protocol        = make([]string, n)
		parserName      = make([]string, n)
		method          = make([]string, n)
		path            = make([]string, n)
		mode            = make([]string, n)
		statusCode      = make([]*int, n)
		ttftNS          = make([]*int64, n)
		forwardStatus   = make([]string, n)
		captureStatus   = make([]string, n)
		parseStatus     = make([]string, n)
		blockedBy       = make([]*string, n)
		blockCode       = make([]*string, n)
		errorCode       = make([]*string, n)
		newAPIRequestID = make([]*string, n)
		callerStatus    = make([]string, n)
		apiKeyFPR       = make([][]byte, n)
		userAgentEnc    = make([][]byte, n)

		metaBins     = make([][]byte, n)
		sealedComp   = make([]int16, n)
		sealedLen    = make([]int32, n)
		sealedEnc    = make([][]byte, n)
		timelineComp = make([]*int16, n)
		timelineLen  = make([]*int32, n)
		timelineEnc  = make([][]byte, n)

		chunks []BodyChunk
	)

	for i, item := range items {
		rec := item.Record
		fin := item.Finish
		allIDs[i] = fin.AuditID
		startedAt[i] = rec.StartedAtNS
		endedAt[i] = fin.EndedAtNS
		routeID[i] = rec.RouteID
		protocol[i] = rec.Protocol
		parserName[i] = rec.ParserName
		method[i] = rec.Method
		path[i] = rec.Path
		mode[i] = rec.Mode
		statusCode[i] = fin.StatusCode
		ttftNS[i] = fin.TTFTNS
		forwardStatus[i] = fin.ForwardStatus
		captureStatus[i] = fin.CaptureStatus
		if item.Parsed != nil {
			parseStatus[i] = item.Parsed.Result.Status
			item.Finish.ParseStatus = item.Parsed.Result.Status
		} else {
			parseStatus[i] = fin.ParseStatus
		}
		blockedBy[i] = fin.BlockedBy
		blockCode[i] = fin.BlockCode
		errorCode[i] = fin.ErrorCode
		newAPIRequestID[i] = fin.NewAPIRequestID
		callerStatus[i] = callerStatusForFinish(fin)
		apiKeyFPR[i] = nullableByteSlice(rec.APIKeyFPR)
		userAgentEnc[i] = nullableByteSlice(rec.UserAgentEnc)

		blk := item.CaptureBlock
		metaBins[i] = blk.MetaBin
		sealedComp[i] = blk.SealedComp
		sealedLen[i] = blk.SealedLen
		sealedEnc[i] = blk.SealedEnc
		timelineComp[i] = blk.TimelineComp
		timelineLen[i] = blk.TimelineLen
		timelineEnc[i] = nullableByteSlice(blk.TimelineEnc)

		if item.Chunks != nil {
			if err := item.Chunks.Each(func(ch BodyChunk) error {
				ch.Defaults()
				if err := storage.ValidateOwnedChunk(fin.AuditID, ch); err != nil {
					return localWriteError(err.Error())
				}
				chunks = append(chunks, ch)
				return nil
			}); err != nil {
				return 0, nil, nil, err
			}
		}
	}

	b.Queue(`
INSERT INTO audit_records (
    audit_id, started_at_ns, ended_at_ns, route_id, protocol, parser_name,
    method, path, request_uri_enc, mode, status_code, ttft_ns, forward_status,
    capture_status, parse_status, blocked_by, block_code, error_code,
    newapi_request_id, caller_status, caller_attempts, caller_next_at_ns,
    caller_updated_at_ns, api_key_fpr, capture_version, user_agent_enc
)
SELECT audit_id, started_at_ns, ended_at_ns, route_id, protocol, parser_name,
       method, path, NULL, mode, status_code, ttft_ns, forward_status,
       capture_status, parse_status, blocked_by, block_code, error_code,
       newapi_request_id, caller_status, 0,
       CASE WHEN newapi_request_id IS NULL THEN NULL ELSE ended_at_ns END,
       CASE WHEN newapi_request_id IS NULL THEN NULL ELSE ended_at_ns END,
       api_key_fpr, 3, user_agent_enc
FROM UNNEST(
    $1::text[], $2::bigint[], $3::bigint[], $4::text[], $5::text[], $6::text[],
    $7::text[], $8::text[], $9::text[], $10::bigint[], $11::bigint[], $12::text[],
    $13::text[], $14::text[], $15::text[], $16::text[], $17::text[],
    $18::text[], $19::text[], $20::bytea[], $21::bytea[]
) AS u(
    audit_id, started_at_ns, ended_at_ns, route_id, protocol, parser_name,
    method, path, mode, status_code, ttft_ns, forward_status,
    capture_status, parse_status, blocked_by, block_code, error_code,
    newapi_request_id, caller_status, api_key_fpr, user_agent_enc
)`,
		allIDs, startedAt, endedAt, routeID, protocol, parserName,
		method, path, mode, statusCode, ttftNS, forwardStatus,
		captureStatus, parseStatus, blockedBy, blockCode, errorCode,
		newAPIRequestID, callerStatus, apiKeyFPR, userAgentEnc)

	b.Queue(`
INSERT INTO audit_capture_blocks (
    audit_id, meta_bin, sealed_comp, sealed_len, sealed_enc,
    timeline_comp, timeline_len, timeline_enc
)
SELECT * FROM UNNEST(
    $1::text[], $2::bytea[], $3::smallint[], $4::int[], $5::bytea[],
    $6::smallint[], $7::int[], $8::bytea[]
)`,
		allIDs, metaBins, sealedComp, sealedLen, sealedEnc,
		timelineComp, timelineLen, timelineEnc)

	queueBulkBodyChunks(b, chunks)

	// Bulk parsed_results
	if len(parsedIndices) > 0 {
		m := len(parsedIndices)
		prAuditID := make([]string, m)
		prName := make([]string, m)
		prVer := make([]string, m)
		prStatus := make([]string, m)
		prReqModel := make([]*string, m)
		prRespModel := make([]*string, m)
		prReqStream := make([]*int64, m)
		prObsStream := make([]*int64, m)
		prRespID := make([]*string, m)
		prIn := make([]*int64, m)
		prOut := make([]*int64, m)
		prTotal := make([]*int64, m)
		prErrType := make([]*string, m)
		prErrCode := make([]*string, m)
		prErrClass := make([]*string, m)
		prMsgCnt := make([]*int64, m)
		prToolCnt := make([]*int64, m)
		prHasTool := make([]*int64, m)
		prJSON := make([][]byte, m)
		prAt := make([]int64, m)
		for k, idx := range parsedIndices {
			r := items[idx].Parsed.Result
			prAuditID[k] = r.AuditID
			prName[k] = r.ParserName
			prVer[k] = r.ParserVersion
			prStatus[k] = r.Status
			prReqModel[k] = r.RequestModel
			prRespModel[k] = r.ResponseModel
			prReqStream[k] = boolToInt64Ptr(r.RequestedStream)
			prObsStream[k] = boolToInt64Ptr(r.ObservedStream)
			prRespID[k] = r.ResponseID
			prIn[k] = r.UsageInput
			prOut[k] = r.UsageOutput
			prTotal[k] = r.UsageTotal
			prErrType[k] = r.ErrorType
			prErrCode[k] = r.ErrorCode
			prErrClass[k] = r.UpstreamErrorClass
			prMsgCnt[k] = intPtrToInt64Ptr(r.MessageCount)
			prToolCnt[k] = intPtrToInt64Ptr(r.ToolCallCount)
			prHasTool[k] = boolToInt64Ptr(r.HasToolCall)
			prJSON[k] = nullableByteSlice(r.ParsedJSONEnc)
			prAt[k] = r.ParsedAtNS
		}
		b.Queue(`
INSERT INTO parsed_results (
    audit_id, parser_name, parser_version, status,
    request_model, response_model, requested_stream, observed_stream,
    response_id, usage_input, usage_output, usage_total,
    error_type, error_code, upstream_error_class,
    message_count, tool_call_count, has_tool_call,
    parsed_json_enc, parsed_at_ns
)
SELECT * FROM UNNEST(
    $1::text[], $2::text[], $3::text[], $4::text[],
    $5::text[], $6::text[], $7::bigint[], $8::bigint[],
    $9::text[], $10::bigint[], $11::bigint[], $12::bigint[],
    $13::text[], $14::text[], $15::text[],
    $16::bigint[], $17::bigint[], $18::bigint[],
    $19::bytea[], $20::bigint[]
)`,
			prAuditID, prName, prVer, prStatus,
			prReqModel, prRespModel, prReqStream, prObsStream,
			prRespID, prIn, prOut, prTotal,
			prErrType, prErrCode, prErrClass,
			prMsgCnt, prToolCnt, prHasTool,
			prJSON, prAt)
	}

	// Bulk binary_objects, content_objects, HOT v3_ref_count updates, refs, conversations, turns.
	var stagedContents []cachedContentMeta
	var stagedBinaries []cachedBinaryMeta
	// Also stage persisted metadata loaded from PG during cold lookup so subsequent
	// native commits hit objectMetaCache with PG's exact stored DataDigest.
	for _, rawH := range coldContentLookup {
		var h [32]byte
		copy(h[:], rawH)
		if _, isNew := newContentObjs[h]; !isNew {
			if m, ok := batchContent[h]; ok {
				stagedContents = append(stagedContents, m)
			}
		}
	}
	for _, rawH := range coldBinaryLookup {
		var h [32]byte
		copy(h[:], rawH)
		if _, isNew := newBinaryObjs[h]; !isNew {
			if m, ok := batchBinary[h]; ok {
				stagedBinaries = append(stagedBinaries, m)
			}
		}
	}

	if len(newBinaryObjs) > 0 {
		m := len(newBinaryObjs)
		bh := make([][]byte, 0, m)
		bmt := make([]string, 0, m)
		bcomp := make([]string, 0, m)
		bpl := make([]int64, 0, m)
		bel := make([]int64, 0, m)
		bdata := make([][]byte, 0, m)
		bcr := make([]int64, 0, m)
		createdAt := items[0].Record.StartedAtNS
		for h, obj := range newBinaryObjs {
			bh = append(bh, bytes.Clone(h[:]))
			bmt = append(bmt, obj.MediaType)
			bcomp = append(bcomp, obj.Compression)
			bpl = append(bpl, obj.PlaintextLength)
			bel = append(bel, obj.EncodedLength)
			bdata = append(bdata, obj.DataEnc)
			bcr = append(bcr, createdAt)
			stagedBinaries = append(stagedBinaries, batchBinary[h])
		}
		b.Queue(`
INSERT INTO binary_objects (
    binary_hash, media_type, compression, plaintext_length,
    encoded_length, data_enc, created_at_ns
)
SELECT * FROM UNNEST($1::bytea[], $2::text[], $3::text[], $4::bigint[], $5::bigint[], $6::bytea[], $7::bigint[])
ON CONFLICT(binary_hash) DO NOTHING`,
			bh, bmt, bcomp, bpl, bel, bdata, bcr)
	}

	if len(newContentObjs) > 0 {
		m := len(newContentObjs)
		ch := make([][]byte, 0, m)
		csh := make([][]byte, 0, m)
		ck := make([]string, 0, m)
		ccomp := make([]string, 0, m)
		cpl := make([]int64, 0, m)
		cel := make([]int64, 0, m)
		cdata := make([][]byte, 0, m)
		ccr := make([]int64, 0, m)
		cref := make([]int32, 0, m)

		var brObj [][]byte
		var brPtr []string
		var brBin [][]byte
		var brMT []string
		var brEnc []string

		var erObj [][]byte
		var erPtr []string
		var erKind []string
		var erValHash [][]byte
		var erValEnc [][]byte

		createdAt := items[0].Record.StartedAtNS
		for h, obj := range newContentObjs {
			delta := refCountDeltas[h]
			delete(refCountDeltas, h) // Applied directly in INSERT!
			ch = append(ch, bytes.Clone(h[:]))
			csh = append(csh, obj.SemanticHash)
			ck = append(ck, obj.Kind)
			ccomp = append(ccomp, obj.Compression)
			cpl = append(cpl, obj.PlaintextLength)
			cel = append(cel, obj.EncodedLength)
			cdata = append(cdata, obj.DataEnc)
			ccr = append(ccr, createdAt)
			cref = append(cref, delta)
			stagedContents = append(stagedContents, batchContent[h])

			for _, br := range obj.BinaryRefs {
				brObj = append(brObj, bytes.Clone(h[:]))
				brPtr = append(brPtr, br.JSONPointer)
				brBin = append(brBin, br.BinaryHash)
				brMT = append(brMT, br.MediaType)
				brEnc = append(brEnc, br.Encoding)
			}
			for _, er := range obj.ExternalRefs {
				erObj = append(erObj, bytes.Clone(h[:]))
				erPtr = append(erPtr, er.JSONPointer)
				erKind = append(erKind, er.Kind)
				erValHash = append(erValHash, er.ValueHash)
				erValEnc = append(erValEnc, er.ValueEnc)
			}
		}
		b.Queue(`
INSERT INTO content_objects (
    object_hash, semantic_hash, kind, compression, plaintext_length,
    encoded_length, data_enc, created_at_ns, v3_ref_count
)
SELECT * FROM UNNEST(
    $1::bytea[], $2::bytea[], $3::text[], $4::text[], $5::bigint[],
    $6::bigint[], $7::bytea[], $8::bigint[], $9::int[]
)
ON CONFLICT(object_hash) DO UPDATE
SET v3_ref_count = content_objects.v3_ref_count + EXCLUDED.v3_ref_count`,
			ch, csh, ck, ccomp, cpl, cel, cdata, ccr, cref)

		if len(brObj) > 0 {
			b.Queue(`
INSERT INTO content_binary_refs (object_hash, json_pointer, binary_hash, media_type, encoding)
SELECT * FROM UNNEST($1::bytea[], $2::text[], $3::bytea[], $4::text[], $5::text[])
ON CONFLICT DO NOTHING`, brObj, brPtr, brBin, brMT, brEnc)
		}
		if len(erObj) > 0 {
			b.Queue(`
INSERT INTO content_external_refs (object_hash, json_pointer, ref_kind, value_hash, value_enc)
SELECT * FROM UNNEST($1::bytea[], $2::text[], $3::text[], $4::bytea[], $5::bytea[])
ON CONFLICT DO NOTHING`, erObj, erPtr, erKind, erValHash, erValEnc)
		}
	}

	// HOT-update v3_ref_count for reused content_objects (v3_ref_count is unindexed!).
	if len(refCountDeltas) > 0 {
		uh := make([][]byte, 0, len(refCountDeltas))
		ud := make([]int32, 0, len(refCountDeltas))
		for h, delta := range refCountDeltas {
			if delta <= 0 {
				continue
			}
			uh = append(uh, bytes.Clone(h[:]))
			ud = append(ud, delta)
		}
		if len(uh) > 0 {
			b.Queue(`
UPDATE content_objects AS c
SET v3_ref_count = c.v3_ref_count + u.delta
FROM UNNEST($1::bytea[], $2::int[]) AS u(h, delta)
WHERE c.object_hash = u.h`, uh, ud)
		}
	}

	if len(newConvs) > 0 {
		m := len(newConvs)
		cvID := make([]string, 0, m)
		cvProto := make([]string, 0, m)
		cvKey := make([][]byte, 0, m)
		cvCreated := make([]int64, 0, m)
		for id, c := range newConvs {
			cvID = append(cvID, id)
			cvProto = append(cvProto, c.protocol)
			cvKey = append(cvKey, c.keyHash)
			cvCreated = append(cvCreated, c.createdAt)
		}
		b.Queue(`
INSERT INTO conversations (conversation_id, protocol, key_hash, created_at_ns, updated_at_ns)
SELECT conversation_id, protocol, key_hash, created_at_ns, created_at_ns
FROM UNNEST($1::text[], $2::text[], $3::bytea[], $4::bigint[])
AS u(conversation_id, protocol, key_hash, created_at_ns)
ON CONFLICT(conversation_id) DO NOTHING`, cvID, cvProto, cvKey, cvCreated)
	}

	if len(preparedTurns) > 0 {
		m := len(preparedTurns)
		tID := make([]string, m)
		tConv := make([]string, m)
		tParent := make([]*string, m)
		tBase := make([]string, m)
		tReason := make([]string, m)
		tConf := make([]int64, m)
		tReqLay := make([]string, m)
		tRespLay := make([]string, m)
		tReqEnv := make([][]byte, m)
		tRespEnv := make([][]byte, m)
		tReqCnt := make([]int64, m)
		tRespCnt := make([]int64, m)
		tReqSeq := make([][]byte, m)
		tRespSeq := make([][]byte, m)
		tReqRec := make([][]byte, m)
		tRespRec := make([][]byte, m)
		tPrevResp := make([]*string, m)
		tRespID := make([]*string, m)
		tCreated := make([]int64, m)
		tRefsBin := make([][]byte, m)
		tEnvComp := make([]*int16, m)
		tEnvLen := make([]*int32, m)
		tEnvEnc := make([][]byte, m)

		for k, pt := range preparedTurns {
			t := pt.turn
			tID[k] = t.AuditID
			tConv[k] = pt.conversationID
			tParent[k] = pt.parentTurnID
			tBase[k] = pt.parentBase
			tReason[k] = pt.linkReason
			tConf[k] = int64(pt.linkConfidence)
			tReqLay[k] = t.RequestLayout
			tRespLay[k] = t.ResponseLayout
			tReqEnv[k] = t.RequestEnvelopeHash
			tRespEnv[k] = t.ResponseEnvelopeHash
			tReqCnt[k] = int64(len(t.RequestRefs))
			tRespCnt[k] = int64(len(t.ResponseRefs))
			tReqSeq[k] = t.RequestSequenceHash
			tRespSeq[k] = t.ResponseSequenceHash
			tReqRec[k] = t.RequestReconstructionHash
			tRespRec[k] = t.ResponseReconstructionHash
			if t.PreviousResponseID != "" {
				v := t.PreviousResponseID
				tPrevResp[k] = &v
			}
			if t.ResponseID != "" {
				v := t.ResponseID
				tRespID[k] = &v
			}
			tCreated[k] = t.CreatedAtNS
			tRefsBin[k] = pt.refsBin
			tEnvComp[k] = pt.inlineEnvComp
			tEnvLen[k] = pt.inlineEnvLen
			tEnvEnc[k] = nullableByteSlice(pt.inlineEnvEnc)
		}

		b.Queue(`
INSERT INTO turns (
    turn_id, audit_id, conversation_id, parent_turn_id, parent_base,
    link_reason, link_confidence, request_layout, response_layout,
    request_envelope_hash, response_envelope_hash,
    request_item_count, response_item_count,
    request_sequence_hash, response_sequence_hash,
    request_reconstruction_hash, response_reconstruction_hash,
    reconstruction_status, previous_response_id, response_id, created_at_ns,
    refs_bin, response_envelope_comp, response_envelope_len, response_envelope_enc
)
SELECT turn_id, turn_id, conversation_id, parent_turn_id, parent_base,
       link_reason, link_confidence, request_layout, response_layout,
       request_envelope_hash, response_envelope_hash,
       request_item_count, response_item_count,
       request_sequence_hash, response_sequence_hash,
       request_reconstruction_hash, response_reconstruction_hash,
       'verified', previous_response_id, response_id, created_at_ns,
       refs_bin, response_envelope_comp, response_envelope_len, response_envelope_enc
FROM UNNEST(
    $1::text[], $2::text[], $3::text[], $4::text[],
    $5::text[], $6::bigint[], $7::text[], $8::text[],
    $9::bytea[], $10::bytea[],
    $11::bigint[], $12::bigint[],
    $13::bytea[], $14::bytea[],
    $15::bytea[], $16::bytea[],
    $17::text[], $18::text[], $19::bigint[],
    $20::bytea[], $21::smallint[], $22::int[], $23::bytea[]
) AS u(
    turn_id, conversation_id, parent_turn_id, parent_base,
    link_reason, link_confidence, request_layout, response_layout,
    request_envelope_hash, response_envelope_hash,
    request_item_count, response_item_count,
    request_sequence_hash, response_sequence_hash,
    request_reconstruction_hash, response_reconstruction_hash,
    previous_response_id, response_id, created_at_ns,
    refs_bin, response_envelope_comp, response_envelope_len, response_envelope_enc
)`,
			tID, tConv, tParent, tBase,
			tReason, tConf, tReqLay, tRespLay,
			tReqEnv, tRespEnv,
			tReqCnt, tRespCnt,
			tReqSeq, tRespSeq,
			tReqRec, tRespRec,
			tPrevResp, tRespID, tCreated,
			tRefsBin, tEnvComp, tEnvLen, tEnvEnc)
	}

	// 4. Bulk integrity_events (1 single 'audit_finalized' per parsed audit, or
	//    'capture_finalized' per unparsed audit — computed 100% in RAM!).
	if signer := store.integrity.Load(); signer != nil {
		prevMAC, err := resolveIntegrityTailPgx(ctx, tx, store.caches)
		if err != nil {
			return 0, nil, nil, err
		}
		evAuditIDs := make([]string, n)
		evTypes := make([]string, n)
		evPrevMACs := make([][]byte, n)
		evDigests := make([][]byte, n)
		evMACs := make([][]byte, n)
		evCreated := make([]int64, n)

		for i, item := range items {
			var (
				evType    string
				digest    []byte
				createdAt int64
				err       error
			)
			if item.Parsed != nil {
				evType = integrityAuditFinalized
				createdAt = max(item.Finish.EndedAtNS, item.Parsed.Result.ParsedAtNS)
				var convID string
				var inlineEnv inlineEnvelopeInfo
				var cMetas []cachedContentMeta
				var bMetas []cachedBinaryMeta
				if ptIdx, hasTurn := turnByItemIdx[i]; hasTurn {
					pt := preparedTurns[ptIdx]
					convID = pt.conversationID
					inlineEnv = pt.inlineEnv
					cMetas = make([]cachedContentMeta, 0, len(pt.contentHashes))
					for _, h := range pt.contentHashes {
						cMetas = append(cMetas, batchContent[h])
					}
					bMetas = make([]cachedBinaryMeta, 0, len(pt.binaryHashes))
					for _, h := range pt.binaryHashes {
						bMetas = append(bMetas, batchBinary[h])
					}
				}
				digest, err = auditFinalizedPayloadDigestV3InMem(
					item.Record, item.Finish, item.CaptureBlock, *item.Parsed,
					convID, inlineEnv, cMetas, bMetas,
				)
			} else {
				evType = integrityCaptureFinalized
				createdAt = item.Finish.EndedAtNS
				digest, err = capturePayloadDigestV3InMem(item.Record, item.Finish, item.CaptureBlock)
			}
			if err != nil {
				return 0, nil, nil, err
			}
			mac, err := signer.MAC(prevMAC, item.Finish.AuditID, evType, digest, createdAt)
			if err != nil {
				return 0, nil, nil, fmt.Errorf("postgres integrity: sign v3 event: %w", err)
			}
			evAuditIDs[i] = item.Finish.AuditID
			evTypes[i] = evType
			evPrevMACs[i] = nullableByteSlice(prevMAC)
			evDigests[i] = digest
			evMACs[i] = mac
			evCreated[i] = createdAt
			prevMAC = mac
		}
		if store.caches != nil {
			store.caches.integrity.Advance(prevMAC)
		}
		b.Queue(`
INSERT INTO integrity_events (
    audit_id, event_type, previous_mac, payload_digest, event_mac, created_at_ns
)
SELECT * FROM UNNEST($1::text[], $2::text[], $3::bytea[], $4::bytea[], $5::bytea[], $6::bigint[])`,
			evAuditIDs, evTypes, evPrevMACs, evDigests, evMACs, evCreated)
	}

	if auditMetas != nil {
		for i, item := range items {
			var convID *string
			if ptIdx, hasTurn := turnByItemIdx[i]; hasTurn {
				cid := preparedTurns[ptIdx].conversationID
				convID = &cid
			}
			*auditMetas = append(*auditMetas, extractV3AuditMeta(item.Record, item.Finish, item.CaptureBlock, convID))
		}
	}
	return 0, stagedContents, stagedBinaries, nil
}

// ============================================================================
// Cold-Miss Metadata Loaders & Identity Checks
// ============================================================================

func verifyCachedContentIdentity(existing cachedContentMeta, obj auditmodel.ContentObject) error {
	if !bytes.Equal(existing.SemanticHash[:], obj.SemanticHash) || existing.Kind != obj.Kind || existing.PlaintextLength != obj.PlaintextLength {
		return storedObjectIntegrityError("postgres writer: content object identity collision or corruption")
	}
	return nil
}

func verifyCachedBinaryIdentity(existing cachedBinaryMeta, obj auditmodel.BinaryObject) error {
	if existing.MediaType != obj.MediaType || existing.PlaintextLength != obj.PlaintextLength {
		return storedObjectIntegrityError("postgres writer: binary object identity collision or corruption")
	}
	return nil
}

func loadColdContentMetaPgx(
	ctx context.Context,
	tx pgx.Tx,
	hashes [][]byte,
	batchContent map[[32]byte]cachedContentMeta,
	newContentObjs map[[32]byte]auditmodel.ContentObject,
) error {
	rows, err := tx.Query(ctx, `
SELECT object_hash, semantic_hash, kind, compression, plaintext_length, encoded_length, sha256(data_enc)
FROM content_objects
WHERE object_hash = ANY($1::bytea[])`, hashes)
	if err != nil {
		return fmt.Errorf("postgres writer: cold content lookup: %w", err)
	}
	var foundHashes [][]byte
	for rows.Next() {
		var oh, sh, dd []byte
		var kind, comp string
		var pl, el int64
		if err := rows.Scan(&oh, &sh, &kind, &comp, &pl, &el, &dd); err != nil {
			rows.Close()
			return err
		}
		var m cachedContentMeta
		copy(m.Hash[:], oh)
		copy(m.SemanticHash[:], sh)
		m.Kind = kind
		m.Compression = comp
		m.PlaintextLength = pl
		m.EncodedLength = el
		copy(m.DataDigest[:], dd)
		m.RefsKnown = true
		if newContentObjs != nil {
			if prepared, ok := newContentObjs[m.Hash]; ok {
				if err := verifyCachedContentIdentity(m, prepared); err != nil {
					rows.Close()
					return err
				}
				delete(newContentObjs, m.Hash) // Already exists in PG; preserve stored ciphertext/DataDigest!
			}
		}
		batchContent[m.Hash] = m
		foundHashes = append(foundHashes, oh)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(foundHashes) == 0 {
		return nil
	}
	// Load binary_refs and external_refs for found existing objects so in-mem digest matches DB bit-for-bit.
	bRows, err := tx.Query(ctx, `
SELECT object_hash, json_pointer, binary_hash, media_type, encoding
FROM content_binary_refs
WHERE object_hash = ANY($1::bytea[])
ORDER BY object_hash, json_pointer, binary_hash`, foundHashes)
	if err != nil {
		return fmt.Errorf("postgres writer: cold binary_refs lookup: %w", err)
	}
	for bRows.Next() {
		var oh, bh []byte
		var ptr, mt, enc string
		if err := bRows.Scan(&oh, &ptr, &bh, &mt, &enc); err != nil {
			bRows.Close()
			return err
		}
		var hk, bhk [32]byte
		copy(hk[:], oh)
		copy(bhk[:], bh)
		m := batchContent[hk]
		m.BinaryRefs = append(m.BinaryRefs, cachedBinaryRef{JSONPointer: ptr, BinaryHash: bhk, MediaType: mt, Encoding: enc})
		batchContent[hk] = m
	}
	bRows.Close()
	if err := bRows.Err(); err != nil {
		return err
	}

	eRows, err := tx.Query(ctx, `
SELECT object_hash, json_pointer, ref_kind, value_hash,
       CASE WHEN octet_length(value_enc) > 0 THEN sha256(value_enc) END
FROM content_external_refs
WHERE object_hash = ANY($1::bytea[])
ORDER BY object_hash, json_pointer, ref_kind`, foundHashes)
	if err != nil {
		return fmt.Errorf("postgres writer: cold external_refs lookup: %w", err)
	}
	for eRows.Next() {
		var oh, vh, vd []byte
		var ptr, rk string
		if err := eRows.Scan(&oh, &ptr, &rk, &vh, &vd); err != nil {
			eRows.Close()
			return err
		}
		var hk, vhk, vdk [32]byte
		copy(hk[:], oh)
		copy(vhk[:], vh)
		copy(vdk[:], vd)
		m := batchContent[hk]
		m.ExternalRefs = append(m.ExternalRefs, cachedExternalRef{JSONPointer: ptr, Kind: rk, ValueHash: vhk, ValueEncDigest: vdk})
		batchContent[hk] = m
	}
	eRows.Close()
	return eRows.Err()
}

func loadColdBinaryMetaPgx(
	ctx context.Context,
	tx pgx.Tx,
	hashes [][]byte,
	batchBinary map[[32]byte]cachedBinaryMeta,
	newBinaryObjs map[[32]byte]auditmodel.BinaryObject,
) error {
	rows, err := tx.Query(ctx, `
SELECT binary_hash, media_type, compression, plaintext_length, encoded_length, sha256(data_enc)
FROM binary_objects
WHERE binary_hash = ANY($1::bytea[])`, hashes)
	if err != nil {
		return fmt.Errorf("postgres writer: cold binary lookup: %w", err)
	}
	for rows.Next() {
		var bh, dd []byte
		var mt, comp string
		var pl, el int64
		if err := rows.Scan(&bh, &mt, &comp, &pl, &el, &dd); err != nil {
			rows.Close()
			return err
		}
		var m cachedBinaryMeta
		copy(m.Hash[:], bh)
		m.MediaType = mt
		m.Compression = comp
		m.PlaintextLength = pl
		m.EncodedLength = el
		copy(m.DataDigest[:], dd)
		if newBinaryObjs != nil {
			if prepared, ok := newBinaryObjs[m.Hash]; ok {
				if err := verifyCachedBinaryIdentity(m, prepared); err != nil {
					rows.Close()
					return err
				}
				delete(newBinaryObjs, m.Hash)
			}
		}
		batchBinary[m.Hash] = m
	}
	rows.Close()
	return rows.Err()
}

// ============================================================================
// Cached Turn Parent Selection on Native pgx.Tx (0 SQL on Warm Cache!)
// ============================================================================

type cachedTurnParent struct {
	TurnID             string
	ConversationID     string
	BaseKind           string
	Reason             string
	Confidence         int
	Base               []auditmodel.ObjectRef
	cost               int
	chainDepth         int
	chainRows          int
	parentResponseRefs []auditmodel.ObjectRef
}

func chooseTurnParentPgx(ctx context.Context, tx pgx.Tx, overlay *turnParentOverlay, turn auditmodel.PreparedTurn) (*cachedTurnParent, error) {
	if turn.PreviousResponseID != "" {
		var entry *turnParentEntry
		if overlay != nil {
			entry, _ = overlay.GetByResponseID(turn.Protocol, turn.PreviousResponseID)
		}
		if entry == nil && (overlay == nil || !overlay.KnownEmptyDB()) {
			var err error
			entry, err = loadTurnEntryByResponseIDPgx(ctx, tx, turn.Protocol, turn.PreviousResponseID)
			if err != nil {
				return nil, err
			}
			if entry != nil && overlay != nil {
				overlay.RecordWarmEntry(entry)
			}
		}
		if entry != nil {
			return evaluateCachedCandidate(ctx, tx, overlay, turn, entry, "previous_response_id", 100, linkForced)
		}
	}

	if len(turn.ConversationKeyHash) == 32 {
		var ckHash [32]byte
		copy(ckHash[:], turn.ConversationKeyHash)
		var candidates []*turnParentEntry
		var hit bool
		if overlay != nil {
			candidates, hit = overlay.ConvKeyCandidates(turn.Protocol, ckHash, turn.CreatedAtNS)
		}
		if !hit {
			if overlay != nil && !overlay.IsConvKeyWarmed(convKey{turn.Protocol, ckHash}) {
				newest, err := loadLatestConvKeyCandidatesPgx(ctx, tx, turn.Protocol, turn.ConversationKeyHash)
				if err != nil {
					return nil, err
				}
				overlay.RecordWarmConvKey(convKey{turn.Protocol, ckHash}, newest)
				candidates, hit = overlay.ConvKeyCandidates(turn.Protocol, ckHash, turn.CreatedAtNS)
			}
			if !hit {
				var err error
				candidates, err = loadConvKeyCandidatesPgx(ctx, tx, turn.Protocol, turn.ConversationKeyHash, turn.CreatedAtNS)
				if err != nil {
					return nil, err
				}
				if overlay != nil {
					candidates = overlay.MergeConvKeyCandidates(convKey{turn.Protocol, ckHash}, candidates, turn.CreatedAtNS)
				}
			}
		}
		if turn.ServerManagedContext {
			if len(candidates) == 0 {
				return nil, nil
			}
			return evaluateCachedCandidate(ctx, tx, overlay, turn, candidates[0], "conversation_key", 95, linkForced)
		}
		return bestCachedParent(ctx, tx, overlay, turn, candidates, linkConversationKey)
	}

	var candidates []*turnParentEntry
	var hit bool
	if overlay != nil {
		candidates, hit = overlay.ProtocolCandidates(turn.Protocol, turn.CreatedAtNS)
	}
	if !hit {
		if overlay != nil && !overlay.IsProtocolWarmed(turn.Protocol) {
			newest, err := loadLatestProtocolCandidatesPgx(ctx, tx, turn.Protocol)
			if err != nil {
				return nil, err
			}
			overlay.RecordWarmProtocol(turn.Protocol, newest)
			candidates, hit = overlay.ProtocolCandidates(turn.Protocol, turn.CreatedAtNS)
		}
		if !hit {
			var err error
			candidates, err = loadProtocolCandidatesPgx(ctx, tx, turn.Protocol, turn.CreatedAtNS)
			if err != nil {
				return nil, err
			}
			if overlay != nil {
				candidates = overlay.MergeProtocolCandidates(turn.Protocol, candidates, turn.CreatedAtNS)
			}
		}
	}
	return bestCachedParent(ctx, tx, overlay, turn, candidates, linkInferred)
}

func bestCachedParent(ctx context.Context, tx pgx.Tx, overlay *turnParentOverlay, turn auditmodel.PreparedTurn, candidates []*turnParentEntry, mode linkMode) (*cachedTurnParent, error) {
	var best *cachedTurnParent
	for _, entry := range candidates {
		evaluated, err := evaluateCachedCandidate(ctx, tx, overlay, turn, entry, "", 0, mode)
		if err != nil {
			return nil, err
		}
		if evaluated != nil && (best == nil || evaluated.cost < best.cost) {
			best = evaluated
		}
	}
	return best, nil
}

func evaluateCachedCandidate(
	ctx context.Context,
	tx pgx.Tx,
	overlay *turnParentOverlay,
	turn auditmodel.PreparedTurn,
	entry *turnParentEntry,
	forcedReason string,
	forcedConfidence int,
	mode linkMode,
) (*cachedTurnParent, error) {
	request := entry.RequestRefs
	response := entry.ResponseRefs
	post := make([]auditmodel.ObjectRef, 0, len(request)+len(response))
	post = append(post, request...)
	post = append(post, response...)

	requestCost := auditmodel.DeltaCost(auditmodel.BuildDelta(request, turn.RequestRefs))
	postCost := auditmodel.DeltaCost(auditmodel.BuildDelta(post, turn.RequestRefs))
	baseKind := "post_turn"
	base := post
	cost := postCost
	if requestCost <= postCost {
		baseKind = "request"
		base = request
		cost = requestCost
	}
	reason := forcedReason
	confidence := forcedConfidence
	if mode != linkForced {
		accepted, inferredReason, inferredConfidence := strongContextRelationship(request, response, turn.RequestRefs)
		if !accepted {
			return nil, nil
		}
		reason, confidence = inferredReason, inferredConfidence
		if mode == linkConversationKey {
			reason, confidence = "conversation_key", 95
		}
	}
	if reason == "" {
		reason = "context_edit"
	}

	var reqSeqHash [32]byte
	copy(reqSeqHash[:], turn.RequestSequenceHash)
	var childCount int
	var hasSibling bool
	known := false
	if overlay != nil {
		childCount, hasSibling, known = overlay.ChildStats(entry.TurnID, reqSeqHash)
	}
	if !known {
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM turns WHERE parent_turn_id = $1`, entry.TurnID).Scan(&childCount); err != nil {
			return nil, err
		}
		if childCount > 0 {
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM turns WHERE parent_turn_id = $1 AND request_sequence_hash = $2)`, entry.TurnID, turn.RequestSequenceHash).Scan(&hasSibling); err != nil {
				return nil, err
			}
		}
	}
	retry := sameRefSequence(request, turn.RequestRefs) || (!sameRefSequence(request, turn.RequestRefs) && childCount > 0 && hasSibling)
	if retry {
		reason = "retry"
		confidence = max(confidence, 90)
	} else if childCount > 0 {
		reason = "branch"
	}
	return &cachedTurnParent{
		TurnID:             entry.TurnID,
		ConversationID:     entry.ConversationID,
		BaseKind:           baseKind,
		Reason:             reason,
		Confidence:         confidence,
		Base:               cloneObjectRefs(base),
		cost:               cost,
		chainDepth:         entry.ChainDepth,
		chainRows:          entry.ChainRows,
		parentResponseRefs: response,
	}, nil
}

func resolveConversationForTurnPgx(
	ctx context.Context,
	tx pgx.Tx,
	overlay *turnParentOverlay,
	turn auditmodel.PreparedTurn,
	parent *cachedTurnParent,
	newConvs map[string]struct{ protocol string; keyHash []byte; createdAt int64 },
) (string, bool, error) {
	if parent != nil {
		return parent.ConversationID, false, nil
	}
	conversationID := "conv_" + turn.AuditID
	if len(turn.ConversationKeyHash) == 32 {
		conversationID = "conv_" + hex.EncodeToString(turn.ConversationKeyHash)
	}
	if existing, ok := newConvs[conversationID]; ok {
		if existing.protocol != turn.Protocol || !bytes.Equal(existing.keyHash, turn.ConversationKeyHash) {
			return "", false, localWriteError("postgres writer: conversation identity collision")
		}
		return conversationID, false, nil
	}
	if len(turn.ConversationKeyHash) == 32 {
		if overlay != nil && overlay.KnownEmptyDB() && !overlay.HasKnownConvID(conversationID) {
			return conversationID, true, nil
		}
		var proto string
		var keyHash []byte
		err := tx.QueryRow(ctx, `SELECT protocol, key_hash FROM conversations WHERE conversation_id = $1`, conversationID).Scan(&proto, &keyHash)
		if err == nil {
			if proto != turn.Protocol || !bytes.Equal(keyHash, turn.ConversationKeyHash) {
				return "", false, localWriteError("postgres writer: conversation identity collision")
			}
			return conversationID, false, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return "", false, err
		}
	}
	return conversationID, true, nil
}

func loadTurnEntryByResponseIDPgx(ctx context.Context, tx pgx.Tx, protocol, responseID string) (*turnParentEntry, error) {
	var turnID, convID string
	var createdAt int64
	var keyHash []byte
	err := tx.QueryRow(ctx, `
SELECT t.turn_id, t.conversation_id, t.created_at_ns, c.key_hash
FROM turns AS t
JOIN conversations AS c ON c.conversation_id = t.conversation_id
WHERE c.protocol = $1 AND t.response_id = $2
ORDER BY t.created_at_ns DESC, t.turn_id DESC LIMIT 1`, protocol, responseID).Scan(&turnID, &convID, &createdAt, &keyHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	entries, err := hydrateTurnEntriesBatchPgx(ctx, tx, protocol, []rawTurnCandidate{{
		turnID:    turnID,
		convID:    convID,
		respID:    responseID,
		createdAt: createdAt,
		keyHash:   keyHash,
	}})
	if err != nil || len(entries) == 0 {
		return nil, err
	}
	return entries[0], nil
}

func loadLatestConvKeyCandidatesPgx(ctx context.Context, tx pgx.Tx, protocol string, keyHash []byte) ([]*turnParentEntry, error) {
	return loadCandidateListPgx(ctx, tx, `
SELECT t.turn_id, t.conversation_id, t.created_at_ns, c.key_hash, COALESCE(t.response_id, '')
FROM turns AS t
JOIN conversations AS c ON c.conversation_id = t.conversation_id
WHERE c.protocol = $1 AND c.key_hash = $2
ORDER BY t.created_at_ns DESC, t.turn_id DESC
LIMIT $3`, protocol, protocol, keyHash, parentCandidateLimit)
}

func loadConvKeyCandidatesPgx(ctx context.Context, tx pgx.Tx, protocol string, keyHash []byte, beforeNS int64) ([]*turnParentEntry, error) {
	return loadCandidateListPgx(ctx, tx, `
SELECT t.turn_id, t.conversation_id, t.created_at_ns, c.key_hash, COALESCE(t.response_id, '')
FROM turns AS t
JOIN conversations AS c ON c.conversation_id = t.conversation_id
WHERE c.protocol = $1 AND c.key_hash = $2 AND t.created_at_ns < $3
ORDER BY t.created_at_ns DESC, t.turn_id DESC
LIMIT $4`, protocol, protocol, keyHash, beforeNS, parentCandidateLimit)
}

func loadLatestProtocolCandidatesPgx(ctx context.Context, tx pgx.Tx, protocol string) ([]*turnParentEntry, error) {
	return loadCandidateListPgx(ctx, tx, `
SELECT t.turn_id, t.conversation_id, t.created_at_ns, c.key_hash, COALESCE(t.response_id, '')
FROM turns AS t
JOIN conversations AS c ON c.conversation_id = t.conversation_id
WHERE c.protocol = $1
ORDER BY t.created_at_ns DESC, t.turn_id DESC
LIMIT $2`, protocol, protocol, parentCandidateLimit)
}

func loadProtocolCandidatesPgx(ctx context.Context, tx pgx.Tx, protocol string, beforeNS int64) ([]*turnParentEntry, error) {
	return loadCandidateListPgx(ctx, tx, `
SELECT t.turn_id, t.conversation_id, t.created_at_ns, c.key_hash, COALESCE(t.response_id, '')
FROM turns AS t
JOIN conversations AS c ON c.conversation_id = t.conversation_id
WHERE c.protocol = $1 AND t.created_at_ns < $2
ORDER BY t.created_at_ns DESC, t.turn_id DESC
LIMIT $3`, protocol, protocol, beforeNS, parentCandidateLimit)
}

type rawTurnCandidate struct {
	turnID, convID, respID string
	createdAt              int64
	keyHash                []byte
}

func loadCandidateListPgx(ctx context.Context, tx pgx.Tx, query, protocol string, args ...any) ([]*turnParentEntry, error) {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var raw []rawTurnCandidate
	for rows.Next() {
		var item rawTurnCandidate
		if err := rows.Scan(&item.turnID, &item.convID, &item.createdAt, &item.keyHash, &item.respID); err != nil {
			rows.Close()
			return nil, err
		}
		raw = append(raw, item)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return hydrateTurnEntriesBatchPgx(ctx, tx, protocol, raw)
}

type hydratedAncNode struct {
	turnID     string
	parentID   *string
	parentBase string
	reqCount   int
	reqSeqHash []byte
	refsBin    []byte
}

type hydratedTurnState struct {
	reqRefs    []auditmodel.ObjectRef
	respRefs   []auditmodel.ObjectRef
	chainDepth int
	chainRows  int
}

// reconstructHydratedDAG reconstructs all requested seed turns in topological
// root-to-leaf DFS order, releasing each non-seed ancestor's reconstructed
// RequestRefs/ResponseRefs from memo as soon as its last loaded child finishes
// ApplyDelta. This bounds peak live histories to O(active frontier + seeds)
// instead of O(total ancestors).
func reconstructHydratedDAG(
	nodes map[string]hydratedAncNode,
	seedSet map[string]struct{},
	legacyOps map[string][]auditmodel.ContextOp,
	legacyResp map[string][]auditmodel.ObjectRef,
) (map[string]hydratedTurnState, int, error) {
	// 1. Validate reachability & acyclicity from seeds and build the pruned
	//    root-to-leaf forest with exact remainingChildren refcounts.
	state := make(map[string]uint8, len(nodes)) // 0=unseen, 1=visiting, 2=done
	children := make(map[string][]string, len(nodes))
	remainingChildren := make(map[string]int, len(nodes))
	var roots []string
	var path []string

	for seedID := range seedSet {
		if state[seedID] == 2 {
			continue
		}
		path = path[:0]
		cur := seedID
		for cur != "" {
			if state[cur] == 2 {
				break
			}
			if state[cur] == 1 {
				return nil, 0, localWriteError("postgres writer: cycle in turn parent chain")
			}
			node, ok := nodes[cur]
			if !ok {
				return nil, 0, pgx.ErrNoRows
			}
			state[cur] = 1
			path = append(path, cur)
			if len(path) > maxAncestorHeaders {
				return nil, 0, localWriteError("postgres writer: ancestor header limit exceeded")
			}
			if node.parentID == nil {
				break
			}
			cur = *node.parentID
		}
		for _, id := range path {
			state[id] = 2
			node := nodes[id]
			if node.parentID == nil {
				roots = append(roots, id)
			} else {
				pid := *node.parentID
				children[pid] = append(children[pid], id)
				remainingChildren[pid]++
			}
		}
	}

	// 2. Iterative LIFO DFS from roots: each distinct ancestor is decoded and
	//    applied once, and non-seed ancestors are evicted from memo as soon as
	//    their last child is reconstructed.
	memo := make(map[string]hydratedTurnState, len(seedSet)+4)
	peakMemo := 0
	stack := make([]string, 0, len(roots)+16)
	stack = append(stack, roots...)

	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		node := nodes[id]
		var ops []auditmodel.ContextOp
		var nodeResp []auditmodel.ObjectRef
		if len(node.refsBin) > 0 {
			var err error
			ops, nodeResp, err = auditmodel.DecodeTurnRefsWithLimit(node.refsBin, maxAncestorReferenceRows, maxAncestorReferenceRows)
			if err != nil {
				return nil, peakMemo, err
			}
		} else {
			ops = legacyOps[id]
			nodeResp = legacyResp[id]
		}
		// Release raw delta bytes once decoded.
		node.refsBin = nil
		nodes[id] = node
		delete(legacyOps, id)
		delete(legacyResp, id)

		var base []auditmodel.ObjectRef
		parentDepth := 0
		parentRows := 0
		if node.parentID != nil {
			pid := *node.parentID
			pm := memo[pid]
			parentDepth = pm.chainDepth
			parentRows = pm.chainRows
			switch node.parentBase {
			case "request":
				base = pm.reqRefs
			case "post_turn":
				base = append(cloneObjectRefs(pm.reqRefs), pm.respRefs...)
				parentRows += len(pm.respRefs)
			}
		}
		depth := parentDepth + 1
		if depth > maxAncestorHeaders {
			return nil, peakMemo, localWriteError("postgres writer: ancestor header limit exceeded")
		}
		reqRefs, err := auditmodel.ApplyDelta(base, ops)
		if err != nil {
			return nil, peakMemo, err
		}
		memo[id] = hydratedTurnState{
			reqRefs:    reqRefs,
			respRefs:   nodeResp,
			chainDepth: depth,
			chainRows:  parentRows + len(ops),
		}
		if len(memo) > peakMemo {
			peakMemo = len(memo)
		}

		// Evict parent from memo as soon as all of its loaded children have consumed it.
		if node.parentID != nil {
			pid := *node.parentID
			remainingChildren[pid]--
			if remainingChildren[pid] == 0 {
				if _, isSeed := seedSet[pid]; !isSeed {
					delete(memo, pid)
				}
			}
		}

		if kids := children[id]; len(kids) > 0 {
			stack = append(stack, kids...)
			delete(children, id)
		}
	}

	return memo, peakMemo, nil
}

// hydrateTurnEntriesBatchPgx hydrates up to parentCandidateLimit seed turns in
// 2 SQL queries (1 recursive CTE for all distinct ancestors + 1 batched child
// stats query, plus at most 2 batched legacy queries ONLY if any ancestor has
// refs_bin IS NULL) and reconstructs RequestRefs/ResponseRefs once per distinct
// ancestor while evicting non-seed intermediates as soon as their children finish.
func hydrateTurnEntriesBatchPgx(ctx context.Context, tx pgx.Tx, protocol string, seeds []rawTurnCandidate) ([]*turnParentEntry, error) {
	if len(seeds) == 0 {
		return nil, nil
	}
	seedIDs := make([]string, len(seeds))
	seedSet := make(map[string]struct{}, len(seeds))
	for i, s := range seeds {
		seedIDs[i] = s.turnID
		seedSet[s.turnID] = struct{}{}
	}

	// 1. Single recursive CTE fetching all distinct ancestors across all seeds.
	//    UNION deduplicates by primary key (turn_id) at each step so shared
	//    prefixes on deep chains are visited once and cycles terminate cleanly.
	aRows, err := tx.Query(ctx, `
WITH RECURSIVE anc AS (
    SELECT t.turn_id, t.parent_turn_id, t.parent_base, t.request_item_count, t.request_sequence_hash, t.refs_bin
    FROM turns AS t
    WHERE t.turn_id = ANY($1::text[])
    UNION
    SELECT p.turn_id, p.parent_turn_id, p.parent_base, p.request_item_count, p.request_sequence_hash, p.refs_bin
    FROM turns AS p
    JOIN anc AS a ON p.turn_id = a.parent_turn_id
)
SELECT turn_id, parent_turn_id, parent_base, request_item_count, request_sequence_hash, refs_bin
FROM anc`, seedIDs)
	if err != nil {
		return nil, err
	}
	nodes := make(map[string]hydratedAncNode, len(seeds)*2)
	var legacyOpIDs []string
	legacyPostTurnParents := make(map[string]struct{})
	for aRows.Next() {
		var n hydratedAncNode
		if err := aRows.Scan(&n.turnID, &n.parentID, &n.parentBase, &n.reqCount, &n.reqSeqHash, &n.refsBin); err != nil {
			aRows.Close()
			return nil, err
		}
		nodes[n.turnID] = n
		if len(n.refsBin) == 0 {
			legacyOpIDs = append(legacyOpIDs, n.turnID)
		}
		if n.parentID != nil && n.parentBase == "post_turn" {
			legacyPostTurnParents[*n.parentID] = struct{}{}
		}
	}
	aRows.Close()
	if err := aRows.Err(); err != nil {
		return nil, err
	}

	// 2. Single batched query for child counts & sibling request_sequence_hashes of all seeds.
	type childStats struct {
		count int
		seqs  map[[32]byte]struct{}
	}
	childrenByParent := make(map[string]*childStats, len(seeds))
	cRows, err := tx.Query(ctx, `
SELECT parent_turn_id, request_sequence_hash
FROM turns
WHERE parent_turn_id = ANY($1::text[])`, seedIDs)
	if err != nil {
		return nil, err
	}
	for cRows.Next() {
		var parentID string
		var h []byte
		if err := cRows.Scan(&parentID, &h); err != nil {
			cRows.Close()
			return nil, err
		}
		cs := childrenByParent[parentID]
		if cs == nil {
			cs = &childStats{}
			childrenByParent[parentID] = cs
		}
		cs.count++
		if len(h) == 32 {
			if cs.seqs == nil {
				cs.seqs = make(map[[32]byte]struct{}, 4)
			}
			var k [32]byte
			copy(k[:], h)
			cs.seqs[k] = struct{}{}
		}
	}
	cRows.Close()
	if err := cRows.Err(); err != nil {
		return nil, err
	}

	// 3. Optional batched legacy v1/v2 loaders (0 queries on pure v3 databases).
	var legacyOps map[string][]auditmodel.ContextOp
	var legacyResp map[string][]auditmodel.ObjectRef
	if len(legacyOpIDs) > 0 {
		var err error
		legacyOps, err = loadLegacyContextOpsBatchPgx(ctx, tx, legacyOpIDs)
		if err != nil {
			return nil, err
		}
		var legacyRespIDs []string
		for _, id := range legacyOpIDs {
			_, isSeed := seedSet[id]
			_, neededByChild := legacyPostTurnParents[id]
			if isSeed || neededByChild {
				legacyRespIDs = append(legacyRespIDs, id)
			}
		}
		if len(legacyRespIDs) > 0 {
			legacyResp, err = loadLegacyResponseRefsBatchPgx(ctx, tx, legacyRespIDs)
			if err != nil {
				return nil, err
			}
		}
	}

	// 4. Bounded-frontier DAG reconstruction: evicts non-seed ancestors from
	//    memo immediately after their last child finishes ApplyDelta.
	memo, _, err := reconstructHydratedDAG(nodes, seedSet, legacyOps, legacyResp)
	if err != nil {
		return nil, err
	}

	out := make([]*turnParentEntry, 0, len(seeds))
	for _, r := range seeds {
		st, ok := memo[r.turnID]
		if !ok {
			return nil, pgx.ErrNoRows
		}
		entry := &turnParentEntry{
			TurnID:         r.turnID,
			ConversationID: r.convID,
			Protocol:       protocol,
			ResponseID:     r.respID,
			CreatedAtNS:    r.createdAt,
			RequestRefs:    st.reqRefs,
			ResponseRefs:   st.respRefs,
			ChainDepth:     st.chainDepth,
			ChainRows:      st.chainRows,
		}
		if cs := childrenByParent[r.turnID]; cs != nil {
			entry.ChildCount = cs.count
			entry.ChildSeqHashes = cs.seqs
		}
		if node, ok := nodes[r.turnID]; ok && len(node.reqSeqHash) == 32 {
			copy(entry.RequestSeqHash[:], node.reqSeqHash)
		}
		if len(r.keyHash) == 32 {
			entry.HasKeyHash = true
			copy(entry.KeyHash[:], r.keyHash)
		}
		out = append(out, entry)
	}
	return out, nil
}

func loadLegacyContextOpsBatchPgx(ctx context.Context, tx pgx.Tx, turnIDs []string) (map[string][]auditmodel.ContextOp, error) {
	rows, err := tx.Query(ctx, `
SELECT turn_id, operation, item_count, slot, object_hash, semantic_hash
FROM turn_context_ops
WHERE turn_id = ANY($1::text[])
ORDER BY turn_id, op_index`, turnIDs)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]auditmodel.ContextOp, len(turnIDs))
	for rows.Next() {
		var turnID, op string
		var count int
		var slot *string
		var objHash, semHash []byte
		if err := rows.Scan(&turnID, &op, &count, &slot, &objHash, &semHash); err != nil {
			rows.Close()
			return nil, err
		}
		item := auditmodel.ContextOp{Operation: op, Count: count}
		if slot != nil {
			item.Ref = &auditmodel.ObjectRef{Slot: *slot, ObjectHash: objHash, SemanticHash: semHash}
		}
		out[turnID] = append(out[turnID], item)
	}
	rows.Close()
	return out, rows.Err()
}

func loadLegacyResponseRefsBatchPgx(ctx context.Context, tx pgx.Tx, turnIDs []string) (map[string][]auditmodel.ObjectRef, error) {
	rows, err := tx.Query(ctx, `
SELECT turn_id, slot, object_hash, semantic_hash
FROM turn_response_items
WHERE turn_id = ANY($1::text[])
ORDER BY turn_id, ordinal`, turnIDs)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]auditmodel.ObjectRef, len(turnIDs))
	for rows.Next() {
		var turnID string
		var ref auditmodel.ObjectRef
		if err := rows.Scan(&turnID, &ref.Slot, &ref.ObjectHash, &ref.SemanticHash); err != nil {
			rows.Close()
			return nil, err
		}
		out[turnID] = append(out[turnID], ref)
	}
	rows.Close()
	return out, rows.Err()
}

// ============================================================================
// Decoupled Bulk Derived-Write Executors (Analysis, TokenLinks, ProjectIdentity)
// ============================================================================

func mergeAnalysisDetailObjects(prev, next []storage.AnalysisDetailObject) []storage.AnalysisDetailObject {
	if len(prev) == 0 {
		return next
	}
	if len(next) == 0 {
		return prev
	}
	merged := make([]storage.AnalysisDetailObject, 0, len(prev)+len(next))
	seen := make(map[string]struct{}, len(prev)+len(next))
	for _, obj := range prev {
		key := string(obj.Hash)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		merged = append(merged, obj)
	}
	for _, obj := range next {
		key := string(obj.Hash)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		merged = append(merged, obj)
	}
	return merged
}

func queueBulkSaveAnalysisPgx(
	ctx context.Context,
	tx pgx.Tx,
	store *Store,
	rows []AnalysisRow,
	allFresh bool,
	auditMetaByID map[string]AnalysisAuditMeta,
	b *pgx.Batch,
	obsoleteRootsOut *[][]byte,
) (int64, [][]byte, []stagedInsightsSession, error) {
	if len(rows) == 0 {
		return 0, nil, nil, nil
	}
	// Validate every input row and collect all detail objects in topological
	// batch order BEFORE deduplicating audit_analysis rows by audit_id, so
	// earlier discarded rows' DetailObjects are preserved (and merged into the
	// retained row) when a later row omitted nodes it assumed were persisted.
	for _, r := range rows {
		if len(r.DetailRoot) != 0 && len(r.DetailRoot) != 32 || len(r.DetailObjects) > maxAnalysisDetailNodes {
			return 0, nil, nil, localWriteError("postgres: invalid analysis detail root")
		}
		if len(r.DetailObjects) != 0 && len(r.DetailRoot) != 32 {
			return 0, nil, nil, localWriteError("postgres: unrooted analysis detail objects")
		}
	}

	// Deduplicate by audit_id keeping last write's scalar/hint fields in batch
	// order while unioning earlier rows' DetailObjects (earlier first, deduped
	// by Hash) so UNNEST ON CONFLICT never hits duplicate keys or drops nodes.
	dedupIdx := make(map[string]int, len(rows))
	ordered := make([]AnalysisRow, 0, len(rows))
	for _, r := range rows {
		if pos, ok := dedupIdx[r.AuditID]; ok {
			merged := r
			merged.DetailObjects = mergeAnalysisDetailObjects(ordered[pos].DetailObjects, r.DetailObjects)
			ordered[pos] = merged
		} else {
			dedupIdx[r.AuditID] = len(ordered)
			ordered = append(ordered, r)
		}
	}
	rows = ordered
	n := len(rows)

	auditIDs := make([]string, n)
	for i, r := range rows {
		auditIDs[i] = r.AuditID
	}

	// Check previous detail_roots ONLY when at least one audit may have been
	// analyzed before (brand-new first-time audits skip this query & DELETE!).
	prevRoots := make(map[string][]byte)
	if !allFresh {
		pRows, err := tx.Query(ctx, `SELECT audit_id, detail_root FROM audit_analysis WHERE audit_id = ANY($1::text[]) AND detail_root IS NOT NULL`, auditIDs)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("postgres writer: read previous analysis roots: %w", err)
		}
		for pRows.Next() {
			var id string
			var root []byte
			if err := pRows.Scan(&id, &root); err != nil {
				pRows.Close()
				return 0, nil, nil, err
			}
			prevRoots[id] = root
		}
		pRows.Close()
		if err := pRows.Err(); err != nil {
			return 0, nil, nil, err
		}
	}

	// Collect brand-new analysis_detail_objects across all rows (filtering via insightsLinkCache!).
	var (
		dnHashes  [][]byte
		dnParents [][]byte
		dnEncs    [][]byte
		seenNodes = make(map[[32]byte]struct{})
	)
	for _, r := range rows {
		for _, node := range r.DetailObjects {
			if len(node.Hash) != 32 || len(node.ParentHash) != 0 && len(node.ParentHash) != 32 || len(node.PayloadEnc) == 0 || bytes.Equal(node.Hash, node.ParentHash) {
				return 0, nil, nil, localWriteError("postgres: invalid analysis detail object")
			}
			var k [32]byte
			copy(k[:], node.Hash)
			if _, ok := seenNodes[k]; ok {
				continue
			}
			if store.caches != nil && store.caches.insights.HasDetailNode(node.Hash) {
				continue
			}
			seenNodes[k] = struct{}{}
			dnHashes = append(dnHashes, node.Hash)
			dnParents = append(dnParents, nullableByteSlice(node.ParentHash))
			dnEncs = append(dnEncs, node.PayloadEnc)
		}
	}

	if len(dnHashes) > 0 {
		b.Queue(`
INSERT INTO analysis_detail_objects (hash, parent_hash, payload_enc)
SELECT * FROM UNNEST($1::bytea[], $2::bytea[], $3::bytea[])
ON CONFLICT (hash) DO NOTHING`, dnHashes, dnParents, dnEncs)
	}

	// Bulk upsert audit_analysis
	var (
		aVer      = make([]int64, n)
		aAt       = make([]int64, n)
		aProto    = make([]string, n)
		aModel    = make([]*string, n)
		aStart    = make([]int64, n)
		aUncached = make([]*int64, n)
		aCRead    = make([]*int64, n)
		aCWrite   = make([]*int64, n)
		aOut      = make([]*int64, n)
		aReas     = make([]*int64, n)
		aMaxOut   = make([]*int64, n)
		aEstSys   = make([]int64, n)
		aEstTool  = make([]int64, n)
		aEstUser  = make([]int64, n)
		aEstInj   = make([]int64, n)
		aEstAsst  = make([]int64, n)
		aEstReas  = make([]int64, n)
		aEstTR    = make([]int64, n)
		aEstMed   = make([]int64, n)
		aItems    = make([]int64, n)
		aTDefs    = make([]int64, n)
		aTRes     = make([]int64, n)
		aMed      = make([]int64, n)
		aStop     = make([]*string, n)
		aRKinds   = make([]int64, n)
		aRTC      = make([]int64, n)
		aTKCounts = make([]string, n)
		aSessID   = make([]*string, n)
		aSessLink = make([]*string, n)
		aPrevID   = make([]*string, n)
		aTurnSt   = make([]int64, n)
		aAppended = make([]*int64, n)
		aRemoved  = make([]*int64, n)
		aEvFlags  = make([]int64, n)
		aSysFPR   = make([][]byte, n)
		aToolFPR  = make([][]byte, n)
		aFirstEv  = make([]*int64, n)
		aGenNS    = make([]*int64, n)
		aAClient  = make([]*string, n)
		aARole    = make([]*string, n)
		aANode    = make([][]byte, n)
		aAParent  = make([][]byte, n)
		aARoot    = make([][]byte, n)
		aALinkSrc = make([]*string, n)
		aALinkCfg = make([]*int64, n)
		aDetEnc   = make([][]byte, n)
		aDetRoot  = make([][]byte, n)

		hintAuditIDs  []string
		hintFPRs      [][]byte
		hintCreated   []int64
		obsoleteRoots [][]byte
	)

	for i, r := range rows {
		tk := r.ToolKindCounts
		if tk == "" {
			tk = "{}"
		}
		aVer[i] = int64(r.AnalysisVersion)
		aAt[i] = r.AnalyzedAtNS
		aProto[i] = r.Protocol
		aModel[i] = r.Model
		aStart[i] = r.StartedAtNS
		aUncached[i] = r.UncachedInput
		aCRead[i] = r.CacheRead
		aCWrite[i] = r.CacheWrite
		aOut[i] = r.Output
		aReas[i] = r.Reasoning
		aMaxOut[i] = r.MaxOutputTokens
		aEstSys[i] = r.EstSystem
		aEstTool[i] = r.EstTools
		aEstUser[i] = r.EstUser
		aEstInj[i] = r.EstInjected
		aEstAsst[i] = r.EstAssistant
		aEstReas[i] = r.EstReasoning
		aEstTR[i] = r.EstToolResult
		aEstMed[i] = r.EstMedia
		aItems[i] = int64(r.Items)
		aTDefs[i] = int64(r.ToolDefs)
		aTRes[i] = int64(r.ToolResults)
		aMed[i] = int64(r.Media)
		aStop[i] = r.StopReason
		aRKinds[i] = int64(r.RespKinds)
		aRTC[i] = int64(r.RespToolCalls)
		aTKCounts[i] = tk
		aSessID[i] = r.AnalysisSessionID
		aSessLink[i] = r.SessionLink
		aPrevID[i] = r.PrevAuditID
		aTurnSt[i] = int64(boolInteger(r.TurnStart))
		aAppended[i] = intPtrToInt64Ptr(r.AppendedItems)
		aRemoved[i] = intPtrToInt64Ptr(r.RemovedItems)
		aEvFlags[i] = int64(r.EventFlags)
		aSysFPR[i] = nullableByteSlice(r.SystemFPR)
		aToolFPR[i] = nullableByteSlice(r.ToolsFPR)
		aFirstEv[i] = r.FirstEventNS
		aGenNS[i] = r.GenerationNS
		aAClient[i] = r.AgentClient
		aARole[i] = r.AgentRole
		aANode[i] = nullableByteSlice(r.AgentNodeFPR)
		aAParent[i] = nullableByteSlice(r.AgentParentFPR)
		aARoot[i] = nullableByteSlice(r.AgentRootFPR)
		aALinkSrc[i] = r.AgentLinkSource
		if r.AgentLinkConfidence != nil {
			v := int64(*r.AgentLinkConfidence)
			aALinkCfg[i] = &v
		}
		aDetEnc[i] = nullableByteSlice(r.DetailEnc)
		aDetRoot[i] = nullableByteSlice(r.DetailRoot)

		if prev, ok := prevRoots[r.AuditID]; ok && len(prev) > 0 && !bytes.Equal(prev, r.DetailRoot) {
			obsoleteRoots = append(obsoleteRoots, prev)
		}
		for _, hint := range r.SpawnHints {
			hintAuditIDs = append(hintAuditIDs, r.AuditID)
			hintFPRs = append(hintFPRs, hint)
			hintCreated = append(hintCreated, r.StartedAtNS)
		}
	}

	b.Queue(`
INSERT INTO audit_analysis (
    audit_id, analysis_version, analyzed_at_ns, protocol, model, started_at_ns,
    u_uncached_input, u_cache_read, u_cache_write, u_output, u_reasoning, max_output_tokens,
    est_system, est_tools, est_user, est_injected, est_assistant, est_reasoning,
    est_tool_result, est_media, n_items, n_tool_defs, n_tool_results, n_media,
    stop_reason, resp_kinds, resp_tool_calls, tool_kind_counts,
    analysis_session_id, session_link, prev_audit_id, turn_start,
    appended_items, removed_items, event_flags, system_fpr, tools_fpr,
    first_event_ns, generation_ns,
    agent_client, agent_role, agent_node_fpr, agent_parent_fpr, agent_root_fpr,
    agent_link_source, agent_link_confidence, detail_enc, detail_root
)
SELECT * FROM UNNEST(
    $1::text[], $2::bigint[], $3::bigint[], $4::text[], $5::text[], $6::bigint[],
    $7::bigint[], $8::bigint[], $9::bigint[], $10::bigint[], $11::bigint[], $12::bigint[],
    $13::bigint[], $14::bigint[], $15::bigint[], $16::bigint[], $17::bigint[], $18::bigint[],
    $19::bigint[], $20::bigint[], $21::bigint[], $22::bigint[], $23::bigint[], $24::bigint[],
    $25::text[], $26::bigint[], $27::bigint[], $28::text[],
    $29::text[], $30::text[], $31::text[], $32::bigint[],
    $33::bigint[], $34::bigint[], $35::bigint[], $36::bytea[], $37::bytea[],
    $38::bigint[], $39::bigint[],
    $40::text[], $41::text[], $42::bytea[], $43::bytea[], $44::bytea[],
    $45::text[], $46::bigint[], $47::bytea[], $48::bytea[]
)
ON CONFLICT(audit_id) DO UPDATE SET
    analysis_version = excluded.analysis_version,
    analyzed_at_ns = excluded.analyzed_at_ns,
    protocol = excluded.protocol,
    model = excluded.model,
    started_at_ns = excluded.started_at_ns,
    u_uncached_input = excluded.u_uncached_input,
    u_cache_read = excluded.u_cache_read,
    u_cache_write = excluded.u_cache_write,
    u_output = excluded.u_output,
    u_reasoning = excluded.u_reasoning,
    max_output_tokens = excluded.max_output_tokens,
    est_system = excluded.est_system,
    est_tools = excluded.est_tools,
    est_user = excluded.est_user,
    est_injected = excluded.est_injected,
    est_assistant = excluded.est_assistant,
    est_reasoning = excluded.est_reasoning,
    est_tool_result = excluded.est_tool_result,
    est_media = excluded.est_media,
    n_items = excluded.n_items,
    n_tool_defs = excluded.n_tool_defs,
    n_tool_results = excluded.n_tool_results,
    n_media = excluded.n_media,
    stop_reason = excluded.stop_reason,
    resp_kinds = excluded.resp_kinds,
    resp_tool_calls = excluded.resp_tool_calls,
    tool_kind_counts = excluded.tool_kind_counts,
    analysis_session_id = excluded.analysis_session_id,
    session_link = excluded.session_link,
    prev_audit_id = excluded.prev_audit_id,
    turn_start = excluded.turn_start,
    appended_items = excluded.appended_items,
    removed_items = excluded.removed_items,
    event_flags = excluded.event_flags,
    system_fpr = excluded.system_fpr,
    tools_fpr = excluded.tools_fpr,
    first_event_ns = excluded.first_event_ns,
    generation_ns = excluded.generation_ns,
    agent_client = excluded.agent_client,
    agent_role = excluded.agent_role,
    agent_node_fpr = excluded.agent_node_fpr,
    agent_parent_fpr = excluded.agent_parent_fpr,
    agent_root_fpr = excluded.agent_root_fpr,
    agent_link_source = excluded.agent_link_source,
    agent_link_confidence = excluded.agent_link_confidence,
    detail_enc = excluded.detail_enc,
    detail_root = excluded.detail_root`,
		auditIDs, aVer, aAt, aProto, aModel, aStart,
		aUncached, aCRead, aCWrite, aOut, aReas, aMaxOut,
		aEstSys, aEstTool, aEstUser, aEstInj, aEstAsst, aEstReas,
		aEstTR, aEstMed, aItems, aTDefs, aTRes, aMed,
		aStop, aRKinds, aRTC, aTKCounts,
		aSessID, aSessLink, aPrevID, aTurnSt,
		aAppended, aRemoved, aEvFlags, aSysFPR, aToolFPR,
		aFirstEv, aGenNS,
		aAClient, aARole, aANode, aAParent, aARoot,
		aALinkSrc, aALinkCfg, aDetEnc, aDetRoot)

	if !allFresh {
		b.Queue(`DELETE FROM agent_spawn_hints WHERE audit_id = ANY($1::text[])`, auditIDs)
	}
	if len(hintAuditIDs) > 0 {
		b.Queue(`
INSERT INTO agent_spawn_hints (audit_id, hint_fpr, created_at_ns)
SELECT * FROM UNNEST($1::text[], $2::bytea[], $3::bigint[])
ON CONFLICT DO NOTHING`, hintAuditIDs, hintFPRs, hintCreated)
	}

	if obsoleteRootsOut != nil && len(obsoleteRoots) > 0 {
		*obsoleteRootsOut = append(*obsoleteRootsOut, obsoleteRoots...)
	}

	var sessions []stagedInsightsSession
	for _, r := range rows {
		if r.AnalysisSessionID == nil || *r.AnalysisSessionID == "" {
			continue
		}
		var apiKeyFPR []byte
		if meta, ok := auditMetaByID[r.AuditID]; ok {
			apiKeyFPR = meta.APIKeyFPR
		} else if store.caches != nil {
			if meta, ok := store.caches.insights.GetAuditMeta(r.AuditID); ok {
				apiKeyFPR = meta.APIKeyFPR
			}
		}
		if len(apiKeyFPR) == AnalysisFingerprintSize {
			sessions = append(sessions, stagedInsightsSession{
				apiKeyFPR: apiKeyFPR,
				sessionID: *r.AnalysisSessionID,
				meta: InsightsSessionMeta{
					AuditID:      r.AuditID,
					StartedAtNS:  r.StartedAtNS,
					DetailRoot:   r.DetailRoot,
					AgentNodeFPR: r.AgentNodeFPR,
					AgentRootFPR: r.AgentRootFPR,
				},
			})
		}
	}
	return 0, dnHashes, sessions, nil
}

func pruneAnalysisDetailChainsPgx(ctx context.Context, tx pgx.Tx, roots [][]byte) error {
	for _, root := range roots {
		current := root
		for len(current) == 32 {
			var parent []byte
			err := tx.QueryRow(ctx, `
DELETE FROM analysis_detail_objects AS o
WHERE o.hash = $1
  AND NOT EXISTS (SELECT 1 FROM audit_analysis AS a WHERE a.detail_root = o.hash)
  AND NOT EXISTS (SELECT 1 FROM analysis_detail_objects AS c WHERE c.parent_hash = o.hash)
RETURNING o.parent_hash`, current).Scan(&parent)
			if errors.Is(err, pgx.ErrNoRows) {
				break
			}
			if err != nil {
				return fmt.Errorf("postgres writer: prune analysis detail object: %w", err)
			}
			current = parent
		}
	}
	return nil
}

type batchRowCheck struct {
	batchIdx int
	wantRows int64
	errMsg   string
}

func queueBulkUpsertTokenLinksPgx(b *pgx.Batch, links []TokenLink, rowChecks *[]batchRowCheck) {
	if len(links) == 0 {
		return
	}
	n := len(links)
	auditIDs := make([]string, n)
	reqIDs := make([]string, n)
	userIDs := make([]int64, n)
	usernames := make([]string, n)
	tokenIDs := make([]int64, n)
	tokenNames := make([]string, n)
	linkedAt := make([]int64, n)
	attempts := make([]int64, n)
	billState := make([]string, n)
	quotas := make([]*int64, n)
	qpu := make([]*float64, n)
	bPrompt := make([]*int64, n)
	bComp := make([]*int64, n)

	for i, l := range links {
		auditIDs[i] = l.AuditID
		reqIDs[i] = l.NewAPIRequestID
		userIDs[i] = l.NewAPIUserID
		usernames[i] = l.Username
		tokenIDs[i] = l.NewAPITokenID
		tokenNames[i] = l.TokenName
		linkedAt[i] = l.LinkedAtNS
		attempts[i] = int64(l.Attempts)
		billState[i] = l.BillingState
		quotas[i] = l.Quota
		qpu[i] = l.QuotaPerUnit
		bPrompt[i] = l.BilledPromptTokens
		bComp[i] = l.BilledCompletionTokens
	}

	b.Queue(`
INSERT INTO token_links (
    audit_id, newapi_user_id, username, newapi_token_id, token_name, linked_at_ns,
    billing_state, quota, quota_per_unit, billed_prompt_tokens, billed_completion_tokens
)
SELECT * FROM UNNEST(
    $1::text[], $2::bigint[], $3::text[], $4::bigint[], $5::text[], $6::bigint[],
    $7::text[], $8::bigint[], $9::double precision[], $10::bigint[], $11::bigint[]
)
ON CONFLICT(audit_id) DO UPDATE SET
    newapi_user_id = excluded.newapi_user_id,
    username = excluded.username,
    newapi_token_id = excluded.newapi_token_id,
    token_name = excluded.token_name,
    linked_at_ns = excluded.linked_at_ns,
    billing_state = excluded.billing_state,
    quota = excluded.quota,
    quota_per_unit = excluded.quota_per_unit,
    billed_prompt_tokens = excluded.billed_prompt_tokens,
    billed_completion_tokens = excluded.billed_completion_tokens`,
		auditIDs, userIDs, usernames, tokenIDs, tokenNames, linkedAt,
		billState, quotas, qpu, bPrompt, bComp)

	checkIdx := b.Len()
	b.Queue(`
UPDATE audit_records AS a
SET caller_status = 'resolved',
    caller_attempts = u.attempts,
    caller_next_at_ns = NULL,
    caller_updated_at_ns = u.linked_at_ns
FROM UNNEST($1::text[], $2::text[], $3::bigint[], $4::bigint[])
AS u(audit_id, req_id, attempts, linked_at_ns)
WHERE a.audit_id = u.audit_id
  AND a.newapi_request_id = u.req_id
  AND a.caller_status = 'pending'`,
		auditIDs, reqIDs, attempts, linkedAt)
	if rowChecks != nil {
		*rowChecks = append(*rowChecks, batchRowCheck{
			batchIdx: checkIdx,
			wantRows: int64(n),
			errMsg:   "postgres writer: resolve caller lookup",
		})
	}
}

func queueBulkSaveProjectIdentitiesPgx(b *pgx.Batch, rows []storage.ProjectIdentityRow) {
	if len(rows) == 0 {
		return
	}
	n := len(rows)
	auditIDs := make([]string, n)
	versions := make([]int64, n)
	extracted := make([]int64, n)
	sources := make([]string, n)
	scanned := make([]int64, n)
	idFPR := make([][]byte, n)
	remFPR := make([][]byte, n)
	rootFPR := make([][]byte, n)
	cwdFPR := make([][]byte, n)
	idEnc := make([][]byte, n)

	for i, r := range rows {
		auditIDs[i] = r.AuditID
		versions[i] = int64(r.Version)
		extracted[i] = r.ExtractedAtNS
		sources[i] = r.Source
		scanned[i] = int64(boolInt(r.BodyScanned))
		idFPR[i] = nullableByteSlice(r.IdentityFPR)
		remFPR[i] = nullableByteSlice(r.RemoteFPR)
		rootFPR[i] = nullableByteSlice(r.RootFPR)
		cwdFPR[i] = nullableByteSlice(r.CwdFPR)
		idEnc[i] = nullableByteSlice(r.IdentityEnc)
	}

	b.Queue(`
INSERT INTO audit_project_identity (
    audit_id, identity_version, extracted_at_ns, source, body_scanned,
    identity_fpr, remote_fpr, repo_root_fpr, cwd_fpr, identity_enc
)
SELECT * FROM UNNEST(
    $1::text[], $2::bigint[], $3::bigint[], $4::text[], $5::bigint[],
    $6::bytea[], $7::bytea[], $8::bytea[], $9::bytea[], $10::bytea[]
)
ON CONFLICT (audit_id) DO UPDATE SET
    identity_version = EXCLUDED.identity_version,
    extracted_at_ns = EXCLUDED.extracted_at_ns,
    source = EXCLUDED.source,
    body_scanned = EXCLUDED.body_scanned,
    identity_fpr = EXCLUDED.identity_fpr,
    remote_fpr = EXCLUDED.remote_fpr,
    repo_root_fpr = EXCLUDED.repo_root_fpr,
    cwd_fpr = EXCLUDED.cwd_fpr,
    identity_enc = EXCLUDED.identity_enc`,
		auditIDs, versions, extracted, sources, scanned,
		idFPR, remFPR, rootFPR, cwdFPR, idEnc)
}

// forEachDedupeWave partitions items into minimal ordered waves where no two
// elements in the same wave share key(item), preventing PostgreSQL SQLSTATE
// 21000 ("ON CONFLICT DO UPDATE command cannot affect row a second time").
// Fast path when all keys are distinct invokes fn(items) once with zero extra slices.
func forEachDedupeWave[T any](items []T, key func(T) string, fn func([]T) error) error {
	if len(items) <= 1 {
		if len(items) == 0 {
			return nil
		}
		return fn(items)
	}
	seen := make(map[string]struct{}, len(items))
	start := 0
	for i, item := range items {
		k := key(item)
		if _, dup := seen[k]; dup {
			if err := fn(items[start:i]); err != nil {
				return err
			}
			clear(seen)
			start = i
		}
		seen[k] = struct{}{}
	}
	return fn(items[start:])
}

func bulkClaimPendingParsesPgx(ctx context.Context, tx pgx.Tx, claims []*parseClaim) (int64, error) {
	if len(claims) == 0 {
		return 0, nil
	}
	now := time.Now().UnixNano()
	ids := make([]string, len(claims))
	for i, c := range claims {
		if c == nil || c.AuditID == "" {
			return 0, localWriteError("postgres writer: invalid parse claim")
		}
		ids[i] = c.AuditID
	}
	rows, err := tx.Query(ctx, `
UPDATE audit_records
SET parse_status = 'processing'
WHERE audit_id = ANY($1::text[])
  AND ended_at_ns IS NOT NULL
  AND parse_status = 'pending'
  AND (parse_next_at_ns IS NULL OR parse_next_at_ns <= $2)
  AND forward_status <> 'rejected'
RETURNING audit_id`, ids, now)
	if err != nil {
		return 0, fmt.Errorf("postgres writer: bulk claim pending parses: %w", err)
	}
	defer rows.Close()
	claimed := make(map[string]bool, len(claims))
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return 0, fmt.Errorf("postgres writer: scan claimed parse: %w", err)
		}
		claimed[id] = true
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("postgres writer: bulk claim pending parses: %w", err)
	}
	var count int64
	for _, c := range claims {
		if claimed[c.AuditID] {
			c.Claimed = true
			delete(claimed, c.AuditID)
			count++
		} else {
			c.Claimed = false
		}
	}
	return count, nil
}

func nullableByteSlice(value []byte) []byte {
	if len(value) == 0 {
		return nil
	}
	return value
}

func intPtrToInt64Ptr(v *int) *int64 {
	if v == nil {
		return nil
	}
	n := int64(*v)
	return &n
}

func boolToInt64Ptr(v *bool) *int64 {
	if v == nil {
		return nil
	}
	var n int64
	if *v {
		n = 1
	}
	return &n
}

// ============================================================================
// Isolated SQL Fallback Executors for Capture v3 (used on SAVEPOINT replay)
// ============================================================================

func applyCommitV3SQL(transaction dbTransaction, commit *commitWrite, signer *security.IntegritySigner, caches *writerCaches) error {
	auditID := commit.Finish.AuditID
	var existingEnded sql.NullInt64
	err := transaction.QueryRow(`SELECT ended_at_ns FROM audit_records WHERE audit_id = $1 FOR UPDATE`, auditID).Scan(&existingEnded)
	if err == nil {
		if existingEnded.Valid {
			return loadFinishedOutcome(transaction, &commit.Finish)
		}
		return localWriteError("postgres writer: unexpected open audit_records row for v3 commit")
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("postgres writer: check v3 commit audit: %w", err)
	}

	var rec AuditRecord
	if commit.Record != nil {
		rec = *commit.Record
	} else {
		var startedAt int64
		var payload []byte
		if err := transaction.QueryRow(`SELECT started_at_ns, payload_bin FROM audit_inflight WHERE audit_id = $1`, auditID).Scan(&startedAt, &payload); err != nil {
			return fmt.Errorf("postgres writer: read v3 audit_inflight: %w", err)
		}
		rec, err = decodeInflightPayload(auditID, startedAt, payload)
		if err != nil {
			return err
		}
	}

	if _, err := transaction.Exec(`DELETE FROM audit_inflight WHERE audit_id = $1`, auditID); err != nil {
		return err
	}
	if err := insertFinalV3AuditRecordSQL(transaction, rec, commit.Finish, commit.Finish.ParseStatus); err != nil {
		return err
	}
	if err := insertV3CaptureBlockSQL(transaction, auditID, *commit.CaptureBlock); err != nil {
		return err
	}
	if commit.Chunks != nil {
		if err := insertV3ChunksSQL(transaction, auditID, commit.Chunks); err != nil {
			return err
		}
	}
	if signer != nil {
		digest, err := capturePayloadDigestV3InMem(rec, commit.Finish, *commit.CaptureBlock)
		if err != nil {
			return err
		}
		if err := appendIntegrityEventCached(transaction, caches, signer, auditID, integrityCaptureFinalized, digest, commit.Finish.EndedAtNS); err != nil {
			return err
		}
	}
	return nil
}

func applyCommitAndFinalizeV3SQL(transaction dbTransaction, item *commitAndFinalizeWrite, signer *security.IntegritySigner, caches *writerCaches) error {
	auditID := item.Finish.AuditID
	var existingEnded sql.NullInt64
	err := transaction.QueryRow(`SELECT ended_at_ns FROM audit_records WHERE audit_id = $1 FOR UPDATE`, auditID).Scan(&existingEnded)
	if err == nil {
		if existingEnded.Valid {
			return loadFinishedOutcome(transaction, &item.Finish)
		}
		return localWriteError("postgres writer: unexpected open audit_records row for v3 finalize")
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("postgres writer: check v3 finalize audit: %w", err)
	}

	if _, err := transaction.Exec(`DELETE FROM audit_inflight WHERE audit_id = $1`, auditID); err != nil {
		return err
	}
	parseStatus := item.Finish.ParseStatus
	if item.Parsed != nil {
		parseStatus = item.Parsed.Result.Status
		item.Finish.ParseStatus = parseStatus
	}
	if err := insertFinalV3AuditRecordSQL(transaction, item.Record, item.Finish, parseStatus); err != nil {
		return err
	}
	if err := insertV3CaptureBlockSQL(transaction, auditID, item.CaptureBlock); err != nil {
		return err
	}
	if item.Chunks != nil {
		if err := insertV3ChunksSQL(transaction, auditID, item.Chunks); err != nil {
			return err
		}
	}
	if item.Parsed != nil {
		if err := upsertParsedResult(transaction, item.Parsed.Result); err != nil {
			return err
		}
		if item.Parsed.Turn != nil {
			inlineMax := item.InlineResponseEnvelopeMaxBytes
			if inlineMax <= 0 {
				inlineMax = storage.DefaultInlineResponseEnvelopeMaxBytes
			}
			if _, err := persistTurnV3SQL(transaction, *item.Parsed.Turn, inlineMax); err != nil {
				return err
			}
		}
		if signer != nil {
			createdAt := max(item.Finish.EndedAtNS, item.Parsed.Result.ParsedAtNS)
			digest, err := auditFinalizedPayloadDigestV3(context.Background(), transaction, nil, auditID)
			if err != nil {
				return err
			}
			if err := appendIntegrityEventCached(transaction, caches, signer, auditID, integrityAuditFinalized, digest, createdAt); err != nil {
				return err
			}
		}
		return nil
	}
	if signer != nil {
		digest, err := capturePayloadDigestV3InMem(item.Record, item.Finish, item.CaptureBlock)
		if err != nil {
			return err
		}
		if err := appendIntegrityEventCached(transaction, caches, signer, auditID, integrityCaptureFinalized, digest, item.Finish.EndedAtNS); err != nil {
			return err
		}
	}
	return nil
}

func insertFinalV3AuditRecordSQL(transaction dbTransaction, rec AuditRecord, fin AuditFinish, parseStatus string) error {
	_, err := transaction.Exec(`
INSERT INTO audit_records (
    audit_id, started_at_ns, ended_at_ns, route_id, protocol, parser_name,
    method, path, request_uri_enc, mode, status_code, ttft_ns, forward_status,
    capture_status, parse_status, blocked_by, block_code, error_code,
    newapi_request_id, caller_status, caller_attempts, caller_next_at_ns,
    caller_updated_at_ns, api_key_fpr, capture_version, user_agent_enc
) VALUES (
    $1, $2, $3, $4, $5, $6,
    $7, $8, NULL, $9, $10, $11, $12,
    $13, $14, $15, $16, $17,
    $18, $19, 0,
    CASE WHEN $18::text IS NULL THEN NULL ELSE $3::bigint END,
    CASE WHEN $18::text IS NULL THEN NULL ELSE $3::bigint END,
    $20, 3, $21
)`,
		fin.AuditID, rec.StartedAtNS, fin.EndedAtNS, rec.RouteID, rec.Protocol, rec.ParserName,
		rec.Method, rec.Path, rec.Mode, fin.StatusCode, fin.TTFTNS, fin.ForwardStatus,
		fin.CaptureStatus, parseStatus, fin.BlockedBy, fin.BlockCode, fin.ErrorCode,
		fin.NewAPIRequestID, callerStatusForFinish(fin), nullableBytes(rec.APIKeyFPR), nullableBytes(rec.UserAgentEnc),
	)
	if err != nil {
		return fmt.Errorf("postgres writer: insert v3 audit_record: %w", err)
	}
	return nil
}

func insertV3CaptureBlockSQL(transaction dbTransaction, auditID string, block CaptureBlock) error {
	_, err := transaction.Exec(`
INSERT INTO audit_capture_blocks (
    audit_id, meta_bin, sealed_comp, sealed_len, sealed_enc,
    timeline_comp, timeline_len, timeline_enc
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		auditID, block.MetaBin, block.SealedComp, block.SealedLen, block.SealedEnc,
		block.TimelineComp, block.TimelineLen, nullableBytes(block.TimelineEnc),
	)
	if err != nil {
		return fmt.Errorf("postgres writer: insert v3 capture block: %w", err)
	}
	return nil
}

func insertV3ChunksSQL(transaction dbTransaction, auditID string, source ChunkSource) error {
	return source.Each(func(ch BodyChunk) error {
		ch.Defaults()
		if err := storage.ValidateOwnedChunk(auditID, ch); err != nil {
			return localWriteError(err.Error())
		}
		_, err := transaction.Exec(`
INSERT INTO body_chunks (
    audit_id, stage, seq, "offset", plaintext_length, encoded_length,
    observed_at_ns, compression, data_enc
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			ch.AuditID, ch.Stage, ch.Seq, ch.Offset, ch.PlaintextLength,
			ch.EncodedLength, ch.ObservedAtNS, ch.Compression, ch.DataEnc,
		)
		if err != nil {
			return fmt.Errorf("postgres writer: add v3 chunk: %w", err)
		}
		return nil
	})
}

// persistTurnV3SQL writes a v3 turn (turns.refs_bin + optional inline
// response_envelope_enc + content_objects.v3_ref_count) over dbTransaction
// (used by isolated fallback and 2-step CommitAudit(v3) + SaveParsedAudit).
func persistTurnV3SQL(transaction dbTransaction, turn auditmodel.PreparedTurn, inlineMaxBytes int) ([]auditmodel.ObjectRef, error) {
	if inlineMaxBytes <= 0 {
		inlineMaxBytes = storage.DefaultInlineResponseEnvelopeMaxBytes
	}
	usedElsewhere := bytes.Equal(turn.RequestEnvelopeHash, turn.ResponseEnvelopeHash)
	if !usedElsewhere {
		for _, ref := range turn.RequestRefs {
			if bytes.Equal(ref.ObjectHash, turn.ResponseEnvelopeHash) {
				usedElsewhere = true
				break
			}
		}
	}
	if !usedElsewhere {
		for _, ref := range turn.ResponseRefs {
			if bytes.Equal(ref.ObjectHash, turn.ResponseEnvelopeHash) {
				usedElsewhere = true
				break
			}
		}
	}
	var inlineComp *int16
	var inlineLen *int32
	var inlineEnc []byte
	inlineResp := false
	filteredObjects := make([]auditmodel.ContentObject, 0, len(turn.Objects))
	for _, obj := range turn.Objects {
		if !usedElsewhere && bytes.Equal(obj.Hash, turn.ResponseEnvelopeHash) &&
			!obj.Reused && len(obj.DataEnc) > 0 && len(obj.DataEnc) <= inlineMaxBytes &&
			len(obj.BinaryRefs) == 0 && len(obj.ExternalRefs) == 0 {
			code, err := bodycodec.CompressionCode(obj.Compression)
			if err != nil {
				return nil, localWriteError(err.Error())
			}
			pl := int32(obj.PlaintextLength)
			inlineComp = &code
			inlineLen = &pl
			inlineEnc = obj.DataEnc
			inlineResp = true
			continue
		}
		filteredObjects = append(filteredObjects, obj)
	}
	turnForInsert := turn
	turnForInsert.Objects = filteredObjects
	if err := insertBinaryObjects(transaction, turnForInsert); err != nil {
		return nil, err
	}
	if err := insertContentObjects(transaction, turnForInsert); err != nil {
		return nil, err
	}
	parent, chains, err := chooseTurnParent(transaction, turn)
	if err != nil {
		return nil, err
	}
	conversationID, err := ensureConversation(transaction, turn, parent)
	if err != nil {
		return nil, err
	}
	var (
		base           []auditmodel.ObjectRef
		parentTurnID   any
		parentBase     = "root"
		linkReason     = "root"
		linkConfidence = 100
	)
	if parent != nil {
		base = parent.Base
		parentTurnID = parent.TurnID
		parentBase = parent.BaseKind
		linkReason = parent.Reason
		linkConfidence = parent.Confidence
	}
	operations := auditmodel.BuildDelta(base, turn.RequestRefs)
	refsBin, err := auditmodel.EncodeTurnRefs(operations, turn.ResponseRefs)
	if err != nil {
		return nil, localWriteError("postgres writer: encode turns.refs_bin failed")
	}
	if _, err := transaction.Exec(`
INSERT INTO turns (
    turn_id, audit_id, conversation_id, parent_turn_id, parent_base,
    link_reason, link_confidence, request_layout, response_layout,
    request_envelope_hash, response_envelope_hash,
    request_item_count, response_item_count,
    request_sequence_hash, response_sequence_hash,
    request_reconstruction_hash, response_reconstruction_hash,
    reconstruction_status, previous_response_id, response_id, created_at_ns,
    refs_bin, response_envelope_comp, response_envelope_len, response_envelope_enc
) VALUES (
    $1, $2, $3, $4, $5,
    $6, $7, $8, $9,
    $10, $11,
    $12, $13,
    $14, $15,
    $16, $17,
    'verified', $18, $19, $20,
    $21, $22, $23, $24
)`,
		turn.AuditID, turn.AuditID, conversationID, parentTurnID, parentBase,
		linkReason, linkConfidence, turn.RequestLayout, turn.ResponseLayout,
		turn.RequestEnvelopeHash, turn.ResponseEnvelopeHash,
		len(turn.RequestRefs), len(turn.ResponseRefs),
		turn.RequestSequenceHash, turn.ResponseSequenceHash,
		turn.RequestReconstructionHash, turn.ResponseReconstructionHash,
		nullableString(turn.PreviousResponseID), nullableString(turn.ResponseID), turn.CreatedAtNS,
		refsBin, inlineComp, inlineLen, nullableBytes(inlineEnc),
	); err != nil {
		return nil, fmt.Errorf("postgres writer: insert v3 turn: %w", err)
	}

	// Increment content_objects.v3_ref_count for all referenced objects.
	refDeltas, err := v3TurnObjectRefCounts(turn.RequestEnvelopeHash, turn.ResponseEnvelopeHash, inlineResp, refsBin)
	if err != nil {
		return nil, err
	}
	for h, delta := range refDeltas {
		if _, err := transaction.Exec(`UPDATE content_objects SET v3_ref_count = v3_ref_count + $1 WHERE object_hash = $2`, delta, h[:]); err != nil {
			return nil, fmt.Errorf("postgres writer: increment v3_ref_count: %w", err)
		}
	}

	reconstructed, err := reloadPersistedRequestRefs(transaction, turn, parent, chains, len(operations))
	if err != nil {
		return nil, err
	}
	if len(reconstructed) != len(turn.RequestRefs) || !bytes.Equal(auditmodel.SequenceHash(reconstructed), turn.RequestSequenceHash) {
		return nil, localWriteError("postgres writer: persisted request sequence failed reconstruction")
	}
	response, err := loadResponseRefs(transaction, turn.AuditID)
	if err != nil {
		return nil, err
	}
	if len(response) != len(turn.ResponseRefs) || !bytes.Equal(auditmodel.SequenceHash(response), turn.ResponseSequenceHash) {
		return nil, localWriteError("postgres writer: persisted response sequence failed reconstruction")
	}
	return reconstructed, nil
}

// appendIntegrityEventCached uses integrityTailCache when available to avoid
// querying integrity_events ORDER BY sequence DESC LIMIT 1 on every event.
func appendIntegrityEventCached(transaction dbTransaction, caches *writerCaches, signer *security.IntegritySigner, auditID, eventType string, payloadDigest []byte, createdAtNS int64) error {
	if signer == nil {
		return nil
	}
	var previousMAC []byte
	var seeded bool
	if caches != nil {
		previousMAC, seeded = caches.integrity.Get()
	}
	if !seeded {
		err := transaction.QueryRow(`
SELECT event_mac
FROM integrity_events
ORDER BY sequence DESC
LIMIT 1`).Scan(&previousMAC)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("postgres integrity: read previous event: %w", err)
		}
		if caches != nil {
			caches.integrity.Seed(previousMAC)
		}
	}
	mac, err := signer.MAC(previousMAC, auditID, eventType, payloadDigest, createdAtNS)
	if err != nil {
		return fmt.Errorf("postgres integrity: sign event: %w", err)
	}
	if _, err := transaction.Exec(`
INSERT INTO integrity_events (
    audit_id, event_type, previous_mac, payload_digest, event_mac, created_at_ns
) VALUES ($1, $2, $3, $4, $5, $6)`,
		auditID, eventType, nullableBytes(previousMAC), payloadDigest, mac, createdAtNS,
	); err != nil {
		return fmt.Errorf("postgres integrity: insert event: %w", err)
	}
	if caches != nil {
		caches.integrity.Advance(mac)
	}
	return nil
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

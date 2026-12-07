package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"llmapi-logger/internal/captureblock"
	"llmapi-logger/internal/storage"
)

// stagedRestoreWrite is one RestoreStagedChunks operation; the writer fills
// in the result.
type stagedRestoreWrite struct {
	restore storage.StagedChunkRestore
	result  storage.StagedChunkRestoreResult
}

// RestoreStagedChunks inserts the chunks of one local staging file that the
// database does not have yet, in one writer operation, and says what it found
// (doc/design/issue-59-stage3-write-path.md F.7). It runs at start-up, before
// RecoverInterruptedAudits. A finalized audit is never changed. Repeating it
// is a no-op. It always gets a transaction of its own: a file may hold up to
// audit.staging.max_bytes of chunks.
func (store *Store) RestoreStagedChunks(ctx context.Context, restore storage.StagedChunkRestore) (storage.StagedChunkRestoreResult, error) {
	if restore.AuditID == "" {
		return storage.StagedChunkRestoreResult{}, errors.New("postgres: restore staged chunks: empty audit id")
	}
	write := &stagedRestoreWrite{restore: restore}
	if err := store.submitSync(ctx, writeRequest{kind: writeRestoreStagedChunks, data: write, payloadBytes: aloneWritePayloadBytes + 1}); err != nil {
		return storage.StagedChunkRestoreResult{}, err
	}
	return write.result, nil
}

func restoreStagedChunks(transaction dbTransaction, write *stagedRestoreWrite) error {
	auditID := write.restore.AuditID
	write.result = storage.StagedChunkRestoreResult{}
	var ended sql.NullInt64
	var captureVersion int
	var startedAtNS int64
	err := transaction.QueryRow("SELECT ended_at_ns, capture_version, started_at_ns FROM audit_records WHERE audit_id = $1", auditID).Scan(&ended, &captureVersion, &startedAtNS)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// Capture v3 in-flight audits live in audit_inflight until Commit or
		// RecoverInterruptedAudits. Promote into an open v3 audit_records row
		// so body_chunks FK succeeds and RecoverInterruptedAudits finalizes it
		// with all restored staged chunks intact.
		var inStarted int64
		var payload []byte
		inErr := transaction.QueryRow(`SELECT started_at_ns, payload_bin FROM audit_inflight WHERE audit_id = $1`, auditID).Scan(&inStarted, &payload)
		if errors.Is(inErr, sql.ErrNoRows) {
			write.result.Outcome = storage.StagedRestoreNoAudit
			return nil
		}
		if inErr != nil {
			return fmt.Errorf("postgres writer: read staged inflight audit: %w", inErr)
		}
		rec, decErr := decodeInflightPayload(auditID, inStarted, payload)
		if decErr != nil {
			return decErr
		}
		if err := promoteInflightToOpenAuditRecordSQL(transaction, rec); err != nil {
			return err
		}
		result, err := insertStagedChunksV3(transaction, auditID, write.restore.Chunks)
		if err != nil {
			return err
		}
		write.result = result
		return nil
	case err != nil:
		return fmt.Errorf("postgres writer: read staged audit: %w", err)
	case ended.Valid:
		// A finalized audit is never changed. Say what it lacks, so the
		// import keeps a file whose chunks never reached the database.
		plan, err := loadStagedRestorePlanForVersion(transaction, auditID, captureVersion, startedAtNS)
		if err != nil {
			return err
		}
		missing := 0
		if err := plan.Filter(write.restore.Chunks).Each(func(BodyChunk) error { missing++; return nil }); err != nil {
			return localWriteError("postgres writer: read staged chunks failed")
		}
		write.result = plan.Result()
		write.result.Outcome = storage.StagedRestoreFinalized
		write.result.Missing = missing
		return nil
	}
	if captureVersion == CaptureVersion3 {
		result, err := insertStagedChunksV3(transaction, auditID, write.restore.Chunks)
		if err != nil {
			return err
		}
		write.result = result
		return nil
	}
	result, err := insertStagedChunks(transaction, auditID, write.restore.Chunks)
	if err != nil {
		return err
	}
	write.result = result
	return nil
}

func promoteInflightToOpenAuditRecordSQL(transaction dbTransaction, rec AuditRecord) error {
	if _, err := transaction.Exec(`
INSERT INTO audit_records (
    audit_id, started_at_ns, ended_at_ns, route_id, protocol, parser_name,
    method, path, request_uri_enc, mode, status_code, ttft_ns, forward_status,
    capture_status, parse_status, blocked_by, block_code, error_code,
    newapi_request_id, caller_status, caller_attempts, caller_next_at_ns,
    caller_updated_at_ns, api_key_fpr, capture_version, user_agent_enc
) VALUES (
    $1, $2, NULL, $3, $4, $5,
    $6, $7, NULL, $8, NULL, NULL, 'in_progress',
    'pending', 'pending', NULL, NULL, NULL,
    NULL, 'none', 0, NULL,
    NULL, $9, 3, $10
)`,
		rec.AuditID, rec.StartedAtNS, rec.RouteID, rec.Protocol, rec.ParserName,
		rec.Method, rec.Path, rec.Mode, nullableBytes(rec.APIKeyFPR), nullableBytes(rec.UserAgentEnc),
	); err != nil {
		return fmt.Errorf("postgres writer: promote v3 inflight audit: %w", err)
	}
	if _, err := transaction.Exec(`DELETE FROM audit_inflight WHERE audit_id = $1`, rec.AuditID); err != nil {
		return fmt.Errorf("postgres writer: delete promoted v3 inflight audit: %w", err)
	}
	return nil
}

// insertStagedChunksV3 inserts staged chunks for an open capture v3 audit
// directly into body_chunks (v3 stores body metadata in audit_capture_blocks,
// not body_streams). Repeating it is idempotent via StoredChunkRun filtering.
func insertStagedChunksV3(transaction dbTransaction, auditID string, source ChunkSource) (storage.StagedChunkRestoreResult, error) {
	bodies := map[string]string{
		StageRequestReceived:  StageRequestReceived,
		StageRequestSent:      StageRequestSent,
		StageResponseReceived: StageResponseReceived,
		StageResponseSent:     StageResponseSent,
	}
	stored, err := loadStoredChunkRuns(transaction, auditID)
	if err != nil {
		return storage.StagedChunkRestoreResult{}, err
	}
	plan := storage.NewStagedRestorePlan(bodies, stored)
	if err := insertV3ChunksSQL(transaction, auditID, plan.Filter(source)); err != nil {
		return storage.StagedChunkRestoreResult{}, err
	}
	return plan.Result(), nil
}

// insertStagedChunks inserts, into an open audit, the staged chunks that
// continue each owning body's stored chunks (storage.StagedRestorePlan).
// The start-up import and the recovery of a failed final commit use it.
func insertStagedChunks(transaction dbTransaction, auditID string, source ChunkSource) (storage.StagedChunkRestoreResult, error) {
	plan, err := loadStagedRestorePlan(transaction, auditID)
	if err != nil {
		return storage.StagedChunkRestoreResult{}, err
	}
	if err := insertChunkRows(transaction, auditID, plan.Filter(source), nil); err != nil {
		return storage.StagedChunkRestoreResult{}, err
	}
	return plan.Result(), nil
}

// loadStagedRestorePlan reads which bodies own their chunks and how far each
// body's stored chunks go.
func loadStagedRestorePlan(transaction dbTransaction, auditID string) (*storage.StagedRestorePlan, error) {
	return loadStagedRestorePlanForVersion(transaction, auditID, CaptureVersion1, 0)
}

func loadStagedRestorePlanForVersion(transaction dbTransaction, auditID string, captureVersion int, startedAtNS int64) (*storage.StagedRestorePlan, error) {
	bodies := map[string]string{}
	if captureVersion == CaptureVersion3 {
		var metaBin []byte
		err := transaction.QueryRow(`SELECT meta_bin FROM audit_capture_blocks WHERE audit_id = $1`, auditID).Scan(&metaBin)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("postgres writer: read v3 staged capture block: %w", err)
		}
		if err == nil && len(metaBin) > 0 {
			meta, decErr := captureblock.DecodeMeta(auditID, startedAtNS, metaBin)
			if decErr != nil {
				return nil, fmt.Errorf("postgres writer: decode v3 staged capture meta: %w", decErr)
			}
			for _, body := range meta.Bodies {
				src := body.SourceStage
				if src == "" {
					src = body.Stage
				}
				bodies[body.Stage] = src
			}
		}
	} else {
		rows, err := transaction.Query("SELECT stage, source_stage FROM body_streams WHERE audit_id = $1", auditID)
		if err != nil {
			return nil, fmt.Errorf("postgres writer: list staged bodies: %w", err)
		}
		for rows.Next() {
			var stage, source string
			if err := rows.Scan(&stage, &source); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("postgres writer: scan staged body: %w", err)
			}
			bodies[stage] = source
		}
		if err := closeRows(rows); err != nil {
			return nil, fmt.Errorf("postgres writer: close staged bodies: %w", err)
		}
	}
	stored, err := loadStoredChunkRuns(transaction, auditID)
	if err != nil {
		return nil, err
	}
	return storage.NewStagedRestorePlan(bodies, stored), nil
}

func loadStoredChunkRuns(transaction dbTransaction, auditID string) (map[string]storage.StoredChunkRun, error) {
	stored := map[string]storage.StoredChunkRun{}
	rows, err := transaction.Query("SELECT stage, COUNT(*), COALESCE(SUM(plaintext_length), 0) FROM body_chunks WHERE audit_id = $1 GROUP BY stage", auditID)
	if err != nil {
		return nil, fmt.Errorf("postgres writer: list staged chunk runs: %w", err)
	}
	for rows.Next() {
		var stage string
		var run storage.StoredChunkRun
		if err := rows.Scan(&stage, &run.Next, &run.End); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("postgres writer: scan staged chunk run: %w", err)
		}
		stored[stage] = run
	}
	if err := closeRows(rows); err != nil {
		return nil, fmt.Errorf("postgres writer: close staged chunk runs: %w", err)
	}
	return stored, nil
}

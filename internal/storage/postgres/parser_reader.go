package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"llmapi-logger/internal/captureblock"
)

const maxParserReadLimit = 1000

// ListPendingParseIDs returns ended, non-rejected audits that still need
// parsing. Ordering is stable so a full queue eventually makes progress.
func (store *Store) ListPendingParseIDs(ctx context.Context, limit int) ([]string, error) {
	if ctx == nil {
		return nil, errors.New("postgres: nil context")
	}
	if store == nil || store.isClosed() {
		return nil, ErrClosed
	}
	if limit <= 0 || limit > maxParserReadLimit {
		return nil, fmt.Errorf("postgres: invalid pending parse limit %d", limit)
	}

	rows, err := store.readerDB.QueryContext(ctx, `
SELECT audit_id
FROM audit_records
WHERE ended_at_ns IS NOT NULL
  AND parse_status = 'pending'
  AND (parse_next_at_ns IS NULL OR parse_next_at_ns <= $1)
  AND forward_status <> 'rejected'
ORDER BY started_at_ns, audit_id
LIMIT $2`, time.Now().UnixNano(), limit)
	if err != nil {
		return nil, fmt.Errorf("postgres: list pending parses: %w", err)
	}
	defer rows.Close()

	ids := make([]string, 0, limit)
	for rows.Next() {
		var auditID string
		if err := rows.Scan(&auditID); err != nil {
			return nil, fmt.Errorf("postgres: scan pending parse: %w", err)
		}
		ids = append(ids, auditID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: iterate pending parses: %w", err)
	}
	return ids, nil
}

// LoadParserAudit returns only the immutable metadata needed to select and
// invoke a protocol parser.
func (store *Store) LoadParserAudit(ctx context.Context, auditID string) (ParserAudit, error) {
	if ctx == nil {
		return ParserAudit{}, errors.New("postgres: nil context")
	}
	if auditID == "" {
		return ParserAudit{}, errors.New("postgres: empty audit id")
	}
	if store == nil || store.isClosed() {
		return ParserAudit{}, ErrClosed
	}

	var audit ParserAudit
	err := store.readerDB.QueryRowContext(ctx, `
SELECT audit_id, protocol, parser_name, path, forward_status, capture_status, parse_status
FROM audit_records
WHERE audit_id = $1`, auditID).Scan(
		&audit.AuditID,
		&audit.Protocol,
		&audit.ParserName,
		&audit.Path,
		&audit.ForwardStatus,
		&audit.CaptureStatus,
		&audit.ParseStatus,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ParserAudit{}, sql.ErrNoRows
		}
		return ParserAudit{}, fmt.Errorf("postgres: load parser audit: %w", err)
	}
	return audit, nil
}

// LoadParserStage reads one canonical stage, its body aggregate, and only the
// encrypted headers required to decode JSON or SSE evidence.
func (store *Store) LoadParserStage(ctx context.Context, auditID, stageName string) (ParserStage, error) {
	if ctx == nil {
		return ParserStage{}, errors.New("postgres: nil context")
	}
	if auditID == "" || !validStage(stageName) {
		return ParserStage{}, errors.New("postgres: invalid parser stage identity")
	}
	if store == nil || store.isClosed() {
		return ParserStage{}, ErrClosed
	}

	transaction, err := store.readerDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return ParserStage{}, fmt.Errorf("postgres: begin parser stage read: %w", err)
	}
	defer transaction.Rollback()

	result := ParserStage{}
	var statusCode, contentLength, endedAt sql.NullInt64
	var errorCode, contentType, contentEncoding sql.NullString
	err = transaction.QueryRowContext(ctx, `
SELECT s.audit_id, s.stage, s.state, s.proto, s.method, s.host, s.status_code,
       s.content_length, s.started_at_ns, s.ended_at_ns, s.error_code,
       a.capture_version, s.content_type, s.content_encoding
FROM http_stages AS s
JOIN audit_records AS a ON a.audit_id = s.audit_id
WHERE s.audit_id = $1 AND s.stage = $2`, auditID, stageName).Scan(
		&result.Stage.AuditID,
		&result.Stage.Stage,
		&result.Stage.State,
		&result.Stage.Proto,
		&result.Stage.Method,
		&result.Stage.Host,
		&statusCode,
		&contentLength,
		&result.Stage.StartedAtNS,
		&endedAt,
		&errorCode,
		&result.CaptureVersion,
		&contentType,
		&contentEncoding,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			// Fallback for capture version 3 audits stored in audit_capture_blocks.
			var startedAt int64
			var metaBin []byte
			v3Err := transaction.QueryRowContext(ctx, `
SELECT a.started_at_ns, b.meta_bin
FROM audit_records AS a
JOIN audit_capture_blocks AS b ON b.audit_id = a.audit_id
WHERE a.audit_id = $1 AND a.capture_version = 3`, auditID).Scan(&startedAt, &metaBin)
			if errors.Is(v3Err, sql.ErrNoRows) {
				return ParserStage{}, sql.ErrNoRows
			}
			if v3Err != nil {
				return ParserStage{}, fmt.Errorf("postgres: load v3 parser stage: %w", v3Err)
			}
			meta, decErr := captureblock.DecodeMeta(auditID, startedAt, metaBin)
			if decErr != nil {
				return ParserStage{}, fmt.Errorf("postgres: decode v3 parser stage: %w", decErr)
			}
			foundStage := false
			for _, st := range meta.Stages {
				if st.Stage == stageName {
					result.Stage = st.ToHTTPStage(auditID)
					result.CaptureVersion = CaptureVersion3
					result.ContentType = cloneString(st.ContentType)
					result.ContentEncoding = cloneString(st.ContentEncoding)
					foundStage = true
					break
				}
			}
			if !foundStage {
				return ParserStage{}, sql.ErrNoRows
			}
			for _, b := range meta.Bodies {
				if b.Stage == stageName {
					bodyCopy := cloneBodyStream(b)
					result.Body = &bodyCopy
					break
				}
			}
			if err := transaction.Commit(); err != nil {
				return ParserStage{}, fmt.Errorf("postgres: commit v3 parser stage read: %w", err)
			}
			return result, nil
		}
		return ParserStage{}, fmt.Errorf("postgres: load parser stage: %w", err)
	}
	result.Stage.StatusCode = nullIntPointer(statusCode)
	result.Stage.ContentLength = nullInt64Pointer(contentLength)
	result.Stage.EndedAtNS = nullInt64Pointer(endedAt)
	result.Stage.ErrorCode = nullStringPointer(errorCode)
	if result.CaptureVersion == CaptureVersion2 {
		// Version 2 keeps the content headers on the stage row, so the
		// parser never opens the header block for them (C.6).
		result.ContentType = nullStringPointer(contentType)
		result.ContentEncoding = nullStringPointer(contentEncoding)
	}

	var body BodyStream
	var digest []byte
	var hashComplete, eofSeen, timelineComplete int
	var firstObserved, lastObserved sql.NullInt64
	var bodyError sql.NullString
	err = transaction.QueryRowContext(ctx, `
SELECT audit_id, stage, source_stage, observed_length, stored_length, sha256,
	   hash_complete, eof_seen, state, retention_state,
	   first_observed_at_ns, last_observed_at_ns, chunk_count,
	   stream_event_count, stream_timeline_complete, error_code
FROM body_streams
WHERE audit_id = $1 AND stage = $2`, auditID, stageName).Scan(
		&body.AuditID,
		&body.Stage,
		&body.SourceStage,
		&body.ObservedLength,
		&body.StoredLength,
		&digest,
		&hashComplete,
		&eofSeen,
		&body.State,
		&body.RetentionState,
		&firstObserved,
		&lastObserved,
		&body.ChunkCount,
		&body.StreamEventCount,
		&timelineComplete,
		&bodyError,
	)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return ParserStage{}, fmt.Errorf("postgres: load parser body: %w", err)
	}
	if err == nil {
		body.SHA256 = cloneBytes(digest)
		body.HashComplete = hashComplete != 0
		body.EOFSeen = eofSeen != 0
		body.FirstObservedAtNS = nullInt64Pointer(firstObserved)
		body.LastObservedAtNS = nullInt64Pointer(lastObserved)
		body.StreamTimelineComplete = timelineComplete != 0
		body.ErrorCode = nullStringPointer(bodyError)
		result.Body = &body
	}

	if result.CaptureVersion == CaptureVersion2 {
		if err := transaction.Commit(); err != nil {
			return ParserStage{}, fmt.Errorf("postgres: commit parser stage read: %w", err)
		}
		return result, nil
	}
	rows, err := transaction.QueryContext(ctx, `
SELECT audit_id, stage, kind, name, value_index, value_length, value_enc
FROM http_headers
WHERE audit_id = $1 AND stage = $2 AND kind = 'header'
  AND lower(name) IN ('content-type', 'content-encoding')
ORDER BY lower(name), value_index`, auditID, stageName)
	if err != nil {
		return ParserStage{}, fmt.Errorf("postgres: load parser headers: %w", err)
	}
	for rows.Next() {
		var header HTTPHeader
		if err := rows.Scan(
			&header.AuditID,
			&header.Stage,
			&header.Kind,
			&header.Name,
			&header.ValueIndex,
			&header.ValueLength,
			&header.ValueEnc,
		); err != nil {
			_ = rows.Close()
			return ParserStage{}, fmt.Errorf("postgres: scan parser header: %w", err)
		}
		header.ValueEnc = cloneBytes(header.ValueEnc)
		result.Headers = append(result.Headers, header)
	}
	if err := rows.Close(); err != nil {
		return ParserStage{}, fmt.Errorf("postgres: close parser headers: %w", err)
	}
	if err := rows.Err(); err != nil {
		return ParserStage{}, fmt.Errorf("postgres: iterate parser headers: %w", err)
	}
	if err := transaction.Commit(); err != nil {
		return ParserStage{}, fmt.Errorf("postgres: commit parser stage read: %w", err)
	}
	return result, nil
}

// maxParserHeaderNames bounds the allowlist so one lookup stays a single
// small IN query.
const maxParserHeaderNames = 128

// LoadParserRequestHeaders returns the still-encrypted inbound request headers
// whose names case-insensitively match the allowlist. Names keep their stored
// casing because the value AAD was bound to it at capture time. An empty
// allowlist reads nothing.
func (store *Store) LoadParserRequestHeaders(ctx context.Context, auditID string, names []string) ([]HeaderEvidence, error) {
	if ctx == nil {
		return nil, errors.New("postgres: nil context")
	}
	if auditID == "" {
		return nil, errors.New("postgres: empty audit id")
	}
	if store == nil || store.isClosed() {
		return nil, ErrClosed
	}
	seen := make(map[string]struct{}, len(names))
	arguments := []any{auditID, StageRequestReceived}
	for _, name := range names {
		lowered := strings.ToLower(strings.TrimSpace(name))
		if lowered == "" {
			continue
		}
		if _, duplicate := seen[lowered]; duplicate {
			continue
		}
		seen[lowered] = struct{}{}
		arguments = append(arguments, lowered)
	}
	if len(seen) == 0 {
		return []HeaderEvidence{}, nil
	}
	if len(seen) > maxParserHeaderNames {
		return nil, fmt.Errorf("postgres: parser header allowlist exceeds %d names", maxParserHeaderNames)
	}
	rows, err := store.readerDB.QueryContext(ctx, `
SELECT stage, kind, name, value_index, value_length, value_enc
FROM http_headers
WHERE audit_id = $1
  AND stage = $2
  AND kind = 'header'
  AND lower(name) IN (`+placeholders(len(seen), 2)+`)
ORDER BY lower(name), value_index`, arguments...)
	if err != nil {
		return nil, fmt.Errorf("postgres: load parser request headers: %w", err)
	}
	defer rows.Close()
	result := make([]HeaderEvidence, 0)
	for rows.Next() {
		var header HeaderEvidence
		if err := rows.Scan(&header.Stage, &header.Kind, &header.Name, &header.ValueIndex, &header.ValueLength, &header.ValueEnc); err != nil {
			return nil, fmt.Errorf("postgres: scan parser request header: %w", err)
		}
		header.ValueEnc = cloneBytes(header.ValueEnc)
		result = append(result, header)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: iterate parser request headers: %w", err)
	}
	return result, nil
}

// LoadParserHeaderSource returns what the parser needs to read the
// allowlisted inbound request headers of one audit, in the form
// headerblock.Expand reads. Version 1 filters in SQL as
// LoadParserRequestHeaders does and returns only those rows. Version 2 returns
// the whole block and the stage set: the block is one ciphertext, so the
// parser opens all of it in the process and filters there, which the
// maintainer accepted for this internal tool (design decision 2, module 09).
func (store *Store) LoadParserHeaderSource(ctx context.Context, auditID string, names []string) (HeaderSource, error) {
	if ctx == nil {
		return HeaderSource{}, errors.New("postgres: nil context")
	}
	if auditID == "" {
		return HeaderSource{}, errors.New("postgres: empty audit id")
	}
	if store == nil || store.isClosed() {
		return HeaderSource{}, ErrClosed
	}
	transaction, err := store.readerDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return HeaderSource{}, fmt.Errorf("postgres: begin parser header read: %w", err)
	}
	defer transaction.Rollback()
	var source HeaderSource
	var startedAtNS int64
	var captureStatus, forwardStatus string
	if err := transaction.QueryRowContext(ctx, `SELECT capture_version, started_at_ns, capture_status, forward_status FROM audit_records WHERE audit_id = $1`, auditID).Scan(&source.CaptureVersion, &startedAtNS, &captureStatus, &forwardStatus); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return HeaderSource{}, sql.ErrNoRows
		}
		return HeaderSource{}, fmt.Errorf("postgres: read parser capture version: %w", err)
	}
	source.CaptureFailed = captureStatus == CaptureFailed
	source.Interrupted = forwardStatus == ForwardInterrupted
	switch source.CaptureVersion {
	case CaptureVersion2:
		if source.Block, err = readHeaderBlockEvidence(ctx, transaction, auditID); err != nil {
			return HeaderSource{}, err
		}
		stages, err := readStages(ctx, transaction, auditID)
		if err != nil {
			return HeaderSource{}, err
		}
		source.StageSet = make([]string, 0, len(stages))
		for _, stage := range stages {
			source.StageSet = append(source.StageSet, stage.Stage)
		}
	case CaptureVersion3:
		block, err := readCaptureBlock(ctx, transaction, auditID)
		if err != nil {
			return HeaderSource{}, err
		}
		source.CaptureBlock = block
		if block != nil && len(block.MetaBin) > 0 {
			meta, err := captureblock.DecodeMeta(auditID, startedAtNS, block.MetaBin)
			if err != nil {
				return HeaderSource{}, fmt.Errorf("postgres: decode v3 capture meta: %w", err)
			}
			source.StageSet = make([]string, 0, len(meta.Stages))
			for _, stage := range meta.Stages {
				source.StageSet = append(source.StageSet, stage.Stage)
			}
		}
	}
	if err := transaction.Commit(); err != nil {
		return HeaderSource{}, fmt.Errorf("postgres: commit parser header read: %w", err)
	}
	if source.CaptureVersion == CaptureVersion1 {
		rows, err := store.LoadParserRequestHeaders(ctx, auditID, names)
		if err != nil {
			return HeaderSource{}, err
		}
		source.Rows = rows
	}
	return source, nil
}

// ReadParserChunks returns ciphertext chunks strictly after afterSeq, ordered
// by sequence number. Use -1 to start from the first chunk.
func (store *Store) ReadParserChunks(ctx context.Context, auditID, stageName string, afterSeq int64, limit int) ([]BodyChunk, error) {
	if ctx == nil {
		return nil, errors.New("postgres: nil context")
	}
	if auditID == "" || !validStage(stageName) || afterSeq < -1 || limit <= 0 || limit > maxParserReadLimit {
		return nil, errors.New("postgres: invalid parser chunk query")
	}
	if store == nil || store.isClosed() {
		return nil, ErrClosed
	}

	transaction, err := store.readerDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, err
	}
	defer transaction.Rollback()

	var sourceStage string
	if err := transaction.QueryRowContext(ctx, `SELECT source_stage FROM body_streams WHERE audit_id = $1 AND stage = $2`, auditID, stageName).Scan(&sourceStage); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("postgres: resolve parser chunk source: %w", err)
		}
		var captureVersion int
		var startedAtNS int64
		var metaBin []byte
		if v3Err := transaction.QueryRowContext(ctx, `
SELECT a.capture_version, a.started_at_ns, b.meta_bin
FROM audit_records AS a
JOIN audit_capture_blocks AS b ON b.audit_id = a.audit_id
WHERE a.audit_id = $1`, auditID).Scan(&captureVersion, &startedAtNS, &metaBin); v3Err != nil {
			return nil, fmt.Errorf("postgres: resolve parser chunk source: %w", err)
		}
		if captureVersion != CaptureVersion3 {
			return nil, fmt.Errorf("postgres: resolve parser chunk source: %w", err)
		}
		meta, decErr := captureblock.DecodeMeta(auditID, startedAtNS, metaBin)
		if decErr != nil {
			return nil, fmt.Errorf("postgres: decode v3 capture meta for chunks: %w", decErr)
		}
		found := false
		for _, body := range meta.Bodies {
			if body.Stage == stageName {
				sourceStage = body.SourceStage
				if sourceStage == "" {
					sourceStage = body.Stage
				}
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("postgres: resolve parser chunk source: %w", sql.ErrNoRows)
		}
	}
	rows, err := transaction.QueryContext(ctx, `
SELECT audit_id, stage, seq, "offset", plaintext_length, encoded_length,
       observed_at_ns, compression, data_enc
FROM body_chunks
WHERE audit_id = $1 AND stage = $2 AND seq > $3
ORDER BY seq
LIMIT $4`, auditID, sourceStage, afterSeq, limit)
	if err != nil {
		return nil, fmt.Errorf("postgres: read parser chunks: %w", err)
	}
	defer rows.Close()

	chunks := make([]BodyChunk, 0, limit)
	for rows.Next() {
		var chunk BodyChunk
		if err := rows.Scan(
			&chunk.AuditID,
			&chunk.Stage,
			&chunk.Seq,
			&chunk.Offset,
			&chunk.PlaintextLength,
			&chunk.EncodedLength,
			&chunk.ObservedAtNS,
			&chunk.Compression,
			&chunk.DataEnc,
		); err != nil {
			return nil, fmt.Errorf("postgres: scan parser chunk: %w", err)
		}
		chunk.DataEnc = cloneBytes(chunk.DataEnc)
		chunks = append(chunks, chunk)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: iterate parser chunks: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := transaction.Commit(); err != nil {
		return nil, err
	}
	return chunks, nil
}

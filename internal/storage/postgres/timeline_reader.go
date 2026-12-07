package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"llmapi-logger/internal/bodycodec"
	"llmapi-logger/internal/captureblock"
)

func (store *Store) QueryStreamTimeline(ctx context.Context, auditID, stage string) (StoredStreamTimeline, error) {
	if ctx == nil {
		return StoredStreamTimeline{}, errors.New("postgres: nil context")
	}
	if auditID == "" || !validStage(stage) {
		return StoredStreamTimeline{}, errors.New("postgres: invalid stream timeline identity")
	}
	if store == nil || store.isClosed() {
		return StoredStreamTimeline{}, ErrClosed
	}
	var result StoredStreamTimeline
	var first, last sql.NullInt64
	var complete int
	err := store.readerDB.QueryRowContext(ctx, `
SELECT t.audit_id, t.stage, b.observed_length, t.event_count,
       t.first_event_at_ns, t.last_event_at_ns, t.timeline_complete,
       t.compression, t.plaintext_length, t.timeline_enc
FROM body_streams AS b
JOIN stream_timelines AS t
  ON t.audit_id = b.audit_id AND t.stage = b.source_stage
WHERE b.audit_id = $1 AND b.stage = $2`, auditID, stage).Scan(
		&result.AuditID,
		&result.Stage,
		&result.ObservedLength,
		&result.EventCount,
		&first,
		&last,
		&complete,
		&result.Compression,
		&result.PlaintextLength,
		&result.DataEnc,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return store.queryStreamTimelineV3(ctx, auditID, stage)
		}
		return StoredStreamTimeline{}, fmt.Errorf("postgres: read stream timeline: %w", err)
	}
	result.FirstEventAtNS = nullInt64Pointer(first)
	result.LastEventAtNS = nullInt64Pointer(last)
	result.Complete = complete != 0
	result.DataEnc = cloneBytes(result.DataEnc)
	return result, nil
}

func (store *Store) queryStreamTimelineV3(ctx context.Context, auditID, stage string) (StoredStreamTimeline, error) {
	var startedAt int64
	var metaBin, tlEnc []byte
	var tlComp, tlLen sql.NullInt64
	err := store.readerDB.QueryRowContext(ctx, `
SELECT a.started_at_ns, b.meta_bin, b.timeline_comp, b.timeline_len, b.timeline_enc
FROM audit_records AS a
JOIN audit_capture_blocks AS b ON b.audit_id = a.audit_id
WHERE a.audit_id = $1 AND a.capture_version = 3`, auditID).Scan(&startedAt, &metaBin, &tlComp, &tlLen, &tlEnc)
	if err != nil {
		return StoredStreamTimeline{}, fmt.Errorf("postgres: read stream timeline: %w", err)
	}
	if !tlComp.Valid || !tlLen.Valid || len(tlEnc) == 0 {
		return StoredStreamTimeline{}, fmt.Errorf("postgres: read stream timeline: %w", sql.ErrNoRows)
	}
	meta, err := captureblock.DecodeMeta(auditID, startedAt, metaBin)
	if err != nil {
		return StoredStreamTimeline{}, fmt.Errorf("postgres: decode v3 timeline meta: %w", err)
	}
	sourceStage := stage
	var observedLen int64
	foundBody := false
	for _, b := range meta.Bodies {
		if b.Stage == stage {
			if b.SourceStage != "" {
				sourceStage = b.SourceStage
			}
			observedLen = b.ObservedLength
			foundBody = true
			break
		}
	}
	if !foundBody {
		return StoredStreamTimeline{}, fmt.Errorf("postgres: read stream timeline: %w", sql.ErrNoRows)
	}
	for _, tl := range meta.Timelines {
		if tl.Stage == sourceStage {
			compName, err := bodycodec.CompressionName(int16(tlComp.Int64))
			if err != nil {
				return StoredStreamTimeline{}, fmt.Errorf("postgres: invalid v3 timeline compression: %w", err)
			}
			return StoredStreamTimeline{
				AuditID:         auditID,
				Stage:           tl.Stage,
				ObservedLength:  observedLen,
				EventCount:      tl.EventCount,
				FirstEventAtNS:  cloneInt64(tl.FirstEventAtNS),
				LastEventAtNS:   cloneInt64(tl.LastEventAtNS),
				Complete:        tl.Complete,
				Compression:     compName,
				PlaintextLength: tlLen.Int64,
				DataEnc:         cloneBytes(tlEnc),
			}, nil
		}
	}
	return StoredStreamTimeline{}, fmt.Errorf("postgres: read stream timeline: %w", sql.ErrNoRows)
}

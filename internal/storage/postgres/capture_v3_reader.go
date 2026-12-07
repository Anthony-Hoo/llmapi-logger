package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"llmapi-logger/internal/captureblock"
)

func readCaptureBlock(ctx context.Context, q dbTransaction, auditID string) (*CaptureBlock, error) {
	var block CaptureBlock
	var tlComp, tlLen sql.NullInt64
	err := q.QueryRowContext(ctx, `
SELECT meta_bin, sealed_comp, sealed_len, sealed_enc,
       timeline_comp, timeline_len, timeline_enc
FROM audit_capture_blocks
WHERE audit_id = $1`, auditID).Scan(
		&block.MetaBin,
		&block.SealedComp,
		&block.SealedLen,
		&block.SealedEnc,
		&tlComp,
		&tlLen,
		&block.TimelineEnc,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("postgres: read capture block: %w", err)
	}
	block.MetaBin = cloneBytes(block.MetaBin)
	block.SealedEnc = cloneBytes(block.SealedEnc)
	if tlComp.Valid {
		v := int16(tlComp.Int64)
		block.TimelineComp = &v
	}
	if tlLen.Valid {
		v := int32(tlLen.Int64)
		block.TimelineLen = &v
	}
	block.TimelineEnc = cloneBytes(block.TimelineEnc)
	return &block, nil
}

func stagesFromCaptureMeta(auditID string, meta captureblock.Meta) []HTTPStage {
	if len(meta.Stages) == 0 {
		return nil
	}
	stages := make([]HTTPStage, 0, len(meta.Stages))
	for _, st := range meta.Stages {
		stages = append(stages, st.ToHTTPStage(auditID))
	}
	return stages
}

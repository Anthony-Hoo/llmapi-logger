package query

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"llmapi-logger/internal/bodycodec"
	"llmapi-logger/internal/captureblock"
	"llmapi-logger/internal/security"
	"llmapi-logger/internal/storage"
	"llmapi-logger/internal/streamtimeline"
)

const maxTimelinePoints = 100_000

func (service *Service) Timeline(ctx context.Context, auditID string, side Side) (StreamTimeline, error) {
	if ctx == nil {
		return StreamTimeline{}, invalid("nil context")
	}
	if err := validateAuditID(auditID); err != nil {
		return StreamTimeline{}, err
	}
	stage, _, err := service.selectRawBody(ctx, auditID, side)
	if errors.Is(err, sql.ErrNoRows) {
		return StreamTimeline{}, ErrNotFound
	}
	if err != nil {
		return StreamTimeline{}, err
	}
	stored, err := service.store.QueryStreamTimeline(ctx, auditID, stage)
	if errors.Is(err, sql.ErrNoRows) {
		return StreamTimeline{}, ErrNotFound
	}
	if err != nil {
		return StreamTimeline{}, fmt.Errorf("query: read stream timeline: %w", err)
	}
	if stored.EventCount <= 0 || stored.PlaintextLength <= 0 || len(stored.DataEnc) == 0 {
		return StreamTimeline{}, ErrIntegrity
	}
	plaintext, checked, err := service.openTimelinePayload(auditID, stored)
	if err != nil {
		return StreamTimeline{}, err
	}
	defer clear(plaintext)
	return timelineFromPlaintext(checked, plaintext)
}

// openTimelinePayload opens either a v1/v2 stream_timelines blob or a v3
// audit_capture_blocks.timeline_enc blob (single-stage or multi-stage bundle),
// strictly without touching headers or request URI (Module 09 boundary).
func (service *Service) openTimelinePayload(auditID string, stored storage.StoredStreamTimeline) ([]byte, storage.StoredStreamTimeline, error) {
	aad, err := security.AAD(auditID, "stream_timeline_v1", stored.Stage, stored.Compression)
	if err == nil {
		if encoded, decErr := service.cipher.Decrypt(aad, stored.DataEnc); decErr == nil {
			plaintext, decodeErr := bodycodec.Decode(encoded, stored.Compression, int(stored.PlaintextLength))
			clear(encoded)
			if decodeErr != nil {
				return nil, storage.StoredStreamTimeline{}, ErrIntegrity
			}
			return plaintext, stored, nil
		}
	}

	compCode, err := bodycodec.CompressionCode(stored.Compression)
	if err != nil || stored.PlaintextLength > captureblock.MaxPlaintextLength {
		return nil, storage.StoredStreamTimeline{}, ErrIntegrity
	}
	if plaintext, openErr := captureblock.OpenTimeline(service.cipher, auditID, stored.Stage, compCode, int32(stored.PlaintextLength), stored.DataEnc); openErr == nil {
		return plaintext, stored, nil
	}
	bundled, bundleErr := captureblock.OpenTimelines(service.cipher, auditID, compCode, int32(stored.PlaintextLength), stored.DataEnc)
	if bundleErr != nil {
		return nil, storage.StoredStreamTimeline{}, ErrIntegrity
	}
	var matched []byte
	for _, entry := range bundled {
		if entry.Stage == stored.Stage && matched == nil {
			matched = entry.Raw
		} else {
			clear(entry.Raw)
		}
	}
	if len(matched) == 0 {
		return nil, storage.StoredStreamTimeline{}, ErrIntegrity
	}
	checked := stored
	checked.PlaintextLength = int64(len(matched))
	return matched, checked, nil
}

// timelineFromPlaintext is Timeline after decryption and decompression: it
// decodes and checks the points against the stored timeline row. DataEnc and
// Compression of stored are not read, and plaintext is not kept.
func timelineFromPlaintext(stored storage.StoredStreamTimeline, plaintext []byte) (StreamTimeline, error) {
	if stored.EventCount <= 0 || stored.PlaintextLength <= 0 || int64(len(plaintext)) != stored.PlaintextLength {
		return StreamTimeline{}, ErrIntegrity
	}
	points, err := streamtimeline.Decode(plaintext, maxTimelinePoints)
	if err != nil || len(points) == 0 || len(points) > maxTimelinePoints || int64(len(points)) > stored.EventCount {
		return StreamTimeline{}, ErrIntegrity
	}
	if stored.Complete && (stored.EventCount > maxTimelinePoints || int64(len(points)) != stored.EventCount) {
		return StreamTimeline{}, ErrIntegrity
	}
	if !stored.Complete && stored.EventCount > int64(len(points)) && len(points) != maxTimelinePoints {
		return StreamTimeline{}, ErrIntegrity
	}
	if stored.FirstEventAtNS == nil || stored.LastEventAtNS == nil ||
		points[0].AtNS != *stored.FirstEventAtNS || points[len(points)-1].AtNS > *stored.LastEventAtNS ||
		points[len(points)-1].Offset > stored.ObservedLength {
		return StreamTimeline{}, ErrIntegrity
	}
	if stored.Complete && points[len(points)-1].AtNS != *stored.LastEventAtNS {
		return StreamTimeline{}, ErrIntegrity
	}
	result := StreamTimeline{
		Stage: stored.Stage, ObservedLength: stored.ObservedLength,
		EventCount: stored.EventCount, FirstEventAtNS: stored.FirstEventAtNS,
		LastEventAtNS: stored.LastEventAtNS, Complete: stored.Complete,
		Points: make([]TimelinePoint, 0, len(points)),
	}
	for _, point := range points {
		result.Points = append(result.Points, TimelinePoint{Offset: point.Offset, AtNS: point.AtNS})
	}
	return result, nil
}

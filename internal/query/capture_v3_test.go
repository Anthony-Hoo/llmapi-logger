package query

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net/http"
	"reflect"
	"strconv"
	"testing"

	"llmapi-logger/internal/bodycodec"
	"llmapi-logger/internal/captureblock"
	"llmapi-logger/internal/headerblock"
	"llmapi-logger/internal/security"
	"llmapi-logger/internal/storage"
	"llmapi-logger/internal/streamtimeline"
)

type v3FakeStore struct {
	listRow      storage.AuditListRow
	detail       storage.AuditQueryDetail
	rawMeta      map[string]storage.RawBodyMetadata
	chunks       map[string][]storage.BodyChunk
	timelines    map[string]storage.StoredStreamTimeline
	detailReads  int
	headerReads  int
}

func (s *v3FakeStore) Healthy() bool { return true }

func (s *v3FakeStore) ListAudits(context.Context, storage.AuditQueryFilter, storage.AuditQueryCursor, int) (storage.AuditListPage, error) {
	return storage.AuditListPage{Rows: []storage.AuditListRow{s.listRow}}, nil
}

func (s *v3FakeStore) QueryRequestHeaderEvidence(context.Context, string) ([]storage.HeaderEvidence, error) {
	s.headerReads++
	return nil, errors.New("v3 list must never query http_headers")
}

func (s *v3FakeStore) QueryAuditDetail(context.Context, string, *storage.AuditScope) (storage.AuditQueryDetail, error) {
	s.detailReads++
	return s.detail, nil
}

func (s *v3FakeStore) QueryAuditMetadata(context.Context, string, *storage.AuditScope) (storage.AuditQueryDetail, error) {
	return storage.AuditQueryDetail{
		Audit:  s.detail.Audit,
		Stages: s.detail.Stages,
		Bodies: s.detail.Bodies,
	}, nil
}

func (s *v3FakeStore) QueryAuditScope(context.Context, string) (storage.AuditScopeRow, error) {
	return storage.AuditScopeRow{}, nil
}

func (s *v3FakeStore) RawBodyMeta(_ context.Context, _ string, stage string) (storage.RawBodyMetadata, error) {
	m, ok := s.rawMeta[stage]
	if !ok {
		return storage.RawBodyMetadata{}, sql.ErrNoRows
	}
	return m, nil
}

func (s *v3FakeStore) StreamBodyChunks(_ context.Context, _ string, stage string, visit func(storage.BodyChunk) error) error {
	for _, ch := range s.chunks[stage] {
		if err := visit(ch); err != nil {
			return err
		}
	}
	return nil
}

func (s *v3FakeStore) QueryStreamTimeline(_ context.Context, _ string, stage string) (storage.StoredStreamTimeline, error) {
	tl, ok := s.timelines[stage]
	if !ok {
		return storage.StoredStreamTimeline{}, sql.ErrNoRows
	}
	return tl, nil
}

func TestCaptureV3ListGetMetadataRawZstdAndTimeline(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cipher := testCipher(t)
	const auditID = "aud_query_v3_001"
	const startedAt int64 = 1_762_070_400_000_000_000

	uaEnc, err := headerblock.SealUserAgent(cipher, auditID, []string{"ExampleCLI/2.0"})
	if err != nil {
		t.Fatal(err)
	}
	headerStages := []headerblock.Stage{
		{
			Name: storage.StageRequestReceived,
			Headers: headerblock.Snapshot(http.Header{
				"Content-Type": {"application/json"},
				"User-Agent":   {"ExampleCLI/2.0"},
			}),
		},
		{
			Name: storage.StageResponseReceived,
			Headers: headerblock.Snapshot(http.Header{
				"Content-Type": {"text/event-stream"},
			}),
		},
	}
	sealedComp, sealedLen, sealedEnc, err := captureblock.SealHeadersAndURI(cipher, auditID, []byte("/v1/messages?beta=true"), headerStages)
	if err != nil {
		t.Fatal(err)
	}

	// Build a zstd-compressed raw response body chunk.
	rawBody := bytes.Repeat([]byte("data: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"hello\"}}\n\n"), 20)
	rawSum := sha256.Sum256(rawBody)
	chunkComp, chunkEncoded, err := bodycodec.EncodeAdaptive(rawBody)
	if err != nil || chunkComp != bodycodec.CompressionZSTD {
		t.Fatalf("expected zstd chunk, got %q err=%v", chunkComp, err)
	}
	chunkAAD, err := security.AAD(auditID, "body_chunk_v2", storage.StageResponseReceived, strconv.Itoa(0), chunkComp)
	if err != nil {
		t.Fatal(err)
	}
	chunkEnc, err := cipher.Encrypt(chunkAAD, chunkEncoded)
	if err != nil {
		t.Fatal(err)
	}

	// Build both single-stage and multi-stage bundled v3 timelines.
	points := []streamtimeline.Point{
		{Offset: 64, AtNS: startedAt + 10_000_000},
		{Offset: 128, AtNS: startedAt + 25_000_000},
		{Offset: 256, AtNS: startedAt + 40_000_000},
	}
	rawTL, err := streamtimeline.Encode(points)
	if err != nil {
		t.Fatal(err)
	}
	tlCompCode, tlPlainLen, tlEnc, err := captureblock.SealTimeline(cipher, auditID, storage.StageResponseReceived, rawTL)
	if err != nil {
		t.Fatal(err)
	}
	tlCompName, err := bodycodec.CompressionName(tlCompCode)
	if err != nil {
		t.Fatal(err)
	}

	firstAt, lastAt := points[0].AtNS, points[len(points)-1].AtNS
	row := storage.AuditListRow{
		AuditID:        auditID,
		StartedAtNS:    startedAt,
		RouteID:        "anthropic-messages",
		Protocol:       "anthropic",
		ParserName:     "anthropic.messages",
		Method:         "POST",
		Path:           "/v1/messages",
		Mode:           "available",
		ForwardStatus:  storage.ForwardCompleted,
		CaptureStatus:  storage.CaptureComplete,
		ParseStatus:    storage.ParseOK,
		CallerStatus:   storage.CallerNone,
		CaptureVersion: storage.CaptureVersion3,
		UserAgentEnc:   uaEnc,
	}
	store := &v3FakeStore{
		listRow: row,
		detail: storage.AuditQueryDetail{
			Audit: row,
			Stages: []storage.HTTPStage{
				{AuditID: auditID, Stage: storage.StageRequestReceived, State: storage.StageStateComplete, Proto: "HTTP/1.1", Method: "POST", Host: "api.example.com", StartedAtNS: startedAt},
				{AuditID: auditID, Stage: storage.StageResponseReceived, State: storage.StageStateComplete, Proto: "HTTP/1.1", Method: "POST", Host: "api.example.com", StartedAtNS: startedAt + 5_000_000},
			},
			CaptureBlock: &storage.CaptureBlock{
				SealedComp: sealedComp,
				SealedLen:  sealedLen,
				SealedEnc:  sealedEnc,
			},
			ParsedResult: &storage.ParsedResultSummary{
				ParserName:    "anthropic.messages",
				ParserVersion: "2",
				Status:        storage.ParseOK,
				// Verified v3 turn omits redundant ParsedJSONEnc (nil).
				ParsedJSONEnc: nil,
				ParsedAtNS:    startedAt + 50_000_000,
			},
		},
		rawMeta: map[string]storage.RawBodyMetadata{
			storage.StageResponseReceived: {
				AuditID:        auditID,
				Stage:          storage.StageResponseReceived,
				SourceStage:    storage.StageResponseReceived,
				RetentionState: storage.RetentionFull,
				ObservedLength: int64(len(rawBody)),
				StoredLength:   int64(len(rawBody)),
				SHA256:         rawSum[:],
				HashComplete:   true,
				EOFSeen:        true,
				State:          storage.StageStateComplete,
			},
		},
		chunks: map[string][]storage.BodyChunk{
			storage.StageResponseReceived: {{
				AuditID:         auditID,
				Stage:           storage.StageResponseReceived,
				Seq:             0,
				Offset:          0,
				PlaintextLength: len(rawBody),
				EncodedLength:   len(chunkEncoded),
				ObservedAtNS:    startedAt + 10_000_000,
				Compression:     chunkComp,
				DataEnc:         chunkEnc,
			}},
		},
		timelines: map[string]storage.StoredStreamTimeline{
			storage.StageResponseReceived: {
				AuditID:         auditID,
				Stage:           storage.StageResponseReceived,
				ObservedLength:  int64(len(rawBody)),
				EventCount:      int64(len(points)),
				FirstEventAtNS:  &firstAt,
				LastEventAtNS:   &lastAt,
				Complete:        true,
				Compression:     tlCompName,
				PlaintextLength: int64(tlPlainLen),
				DataEnc:         tlEnc,
			},
		},
	}

	service, err := New(store, cipher)
	if err != nil {
		t.Fatal(err)
	}

	// 1. List with and without User-Agent filter: opens user_agent_enc without touching headers or capture blocks.
	page, err := service.List(ctx, Filter{UserAgent: "examplecli"}, Cursor{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Items[0].UserAgent == nil || *page.Items[0].UserAgent != "ExampleCLI/2.0" {
		t.Fatalf("v3 list User-Agent mismatch: %+v", page.Items)
	}
	if store.detailReads != 0 || store.headerReads != 0 {
		t.Fatalf("v3 List unexpectedly read detail (%d) or headers (%d)", store.detailReads, store.headerReads)
	}

	// 2. GetMetadata succeeds with zero decryption even if sealed_enc is tampered.
	savedEnc := bytes.Clone(store.detail.CaptureBlock.SealedEnc)
	store.detail.CaptureBlock.SealedEnc[0] ^= 0xFF
	metaDetail, err := service.GetMetadata(ctx, auditID, nil)
	if err != nil || len(metaDetail.Stages) != 2 {
		t.Fatalf("v3 GetMetadata failed: %v", err)
	}
	// 3. Timeline opens independently even while sealed_enc (headers) is corrupted (Module 09 boundary).
	gotTL, err := service.Timeline(ctx, auditID, SideResponse)
	if err != nil {
		t.Fatalf("v3 single-stage Timeline failed: %v", err)
	}
	if gotTL.EventCount != int64(len(points)) || len(gotTL.Points) != len(points) || gotTL.Points[2].Offset != 256 {
		t.Fatalf("v3 single-stage Timeline mismatch: %+v", gotTL)
	}
	// Also test multi-stage bundled SealTimelines opening for response_received.
	bundleCompCode, bundleLen, bundleEnc, err := captureblock.SealTimelines(cipher, auditID, []captureblock.StageTimeline{
		{Stage: storage.StageResponseReceived, Raw: rawTL},
		{Stage: storage.StageResponseSent, Raw: rawTL},
	})
	if err != nil {
		t.Fatal(err)
	}
	bundleCompName, _ := bodycodec.CompressionName(bundleCompCode)
	store.timelines[storage.StageResponseReceived] = storage.StoredStreamTimeline{
		AuditID:         auditID,
		Stage:           storage.StageResponseReceived,
		ObservedLength:  int64(len(rawBody)),
		EventCount:      int64(len(points)),
		FirstEventAtNS:  &firstAt,
		LastEventAtNS:   &lastAt,
		Complete:        true,
		Compression:     bundleCompName,
		PlaintextLength: int64(bundleLen),
		DataEnc:         bundleEnc,
	}
	gotBundledTL, err := service.Timeline(ctx, auditID, SideResponse)
	if err != nil || !reflect.DeepEqual(gotBundledTL, gotTL) {
		t.Fatalf("v3 bundled Timeline failed: got=%+v err=%v", gotBundledTL, err)
	}

	// 4. Get rejects tampered sealed_enc with ErrIntegrity, then succeeds once restored.
	if _, err := service.Get(ctx, auditID, nil); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("expected ErrIntegrity for tampered v3 sealed_enc, got %v", err)
	}
	store.detail.CaptureBlock.SealedEnc = savedEnc
	detail, err := service.Get(ctx, auditID, nil)
	if err != nil {
		t.Fatalf("v3 Get failed: %v", err)
	}
	if detail.RequestURI != "/v1/messages?beta=true" || len(detail.Headers) != 3 {
		t.Fatalf("v3 Get URI=%q headers=%+v", detail.RequestURI, detail.Headers)
	}

	// 5. Stage-set mismatch rejects with ErrIntegrity.
	store.detail.Stages = store.detail.Stages[:1]
	if _, err := service.Get(ctx, auditID, nil); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("expected ErrIntegrity for v3 stage-set mismatch, got %v", err)
	}

	// 6. StreamRaw decodes zstd chunk seamlessly and verifies SHA-256.
	var rawOut bytes.Buffer
	if err := service.StreamRaw(ctx, auditID, SideResponse, &rawOut); err != nil {
		t.Fatalf("v3 StreamRaw zstd failed: %v", err)
	}
	if !bytes.Equal(rawOut.Bytes(), rawBody) {
		t.Fatal("v3 StreamRaw zstd bytes mismatch")
	}
}

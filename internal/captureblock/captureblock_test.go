package captureblock

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"net/http"
	"reflect"
	"testing"

	"llmapi-logger/internal/bodycodec"
	"llmapi-logger/internal/headerblock"
	"llmapi-logger/internal/security"
	"llmapi-logger/internal/storage"
	"llmapi-logger/internal/streamtimeline"
)

func testCipher(t testing.TB) *security.AESGCM {
	t.Helper()
	key := make([]byte, security.KeySize)
	for i := range key {
		key[i] = byte(i + 1)
	}
	c, err := security.NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func realisticMeta(auditID string, startedAt int64) Meta {
	intPtr := func(v int) *int { return &v }
	i64Ptr := func(v int64) *int64 { return &v }
	strPtr := func(v string) *string { return &v }

	reqHash := sha256.Sum256([]byte(`{"model":"gpt-5.2","messages":[{"role":"user","content":"hello"}]}`))
	respHash := sha256.Sum256([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n"))

	return Meta{
		Stages: []StageMeta{
			{
				Stage:         storage.StageRequestReceived,
				State:         storage.StageStateComplete,
				Proto:         "HTTP/1.1",
				Method:        "POST",
				Host:          "api.example.com",
				ContentLength: i64Ptr(1420),
				StartedAtNS:   startedAt,
				EndedAtNS:     i64Ptr(startedAt + 2_500_000),
				ContentType:   strPtr("application/json"),
			},
			{
				Stage:         storage.StageRequestSent,
				State:         storage.StageStateComplete,
				Proto:         "HTTP/1.1",
				Method:        "POST",
				Host:          "newapi.example.internal:3000",
				ContentLength: i64Ptr(1420),
				StartedAtNS:   startedAt + 3_000_000,
				EndedAtNS:     i64Ptr(startedAt + 5_000_000),
				ContentType:   strPtr("application/json"),
			},
			{
				Stage:         storage.StageResponseReceived,
				State:         storage.StageStateComplete,
				Proto:         "HTTP/1.1",
				Method:        "POST",
				Host:          "newapi.example.internal:3000",
				StatusCode:    intPtr(200),
				ContentLength: i64Ptr(-1),
				StartedAtNS:   startedAt + 120_000_000,
				EndedAtNS:     i64Ptr(startedAt + 1_850_000_000),
				ContentType:   strPtr("text/event-stream; charset=utf-8"),
			},
			{
				Stage:         storage.StageResponseSent,
				State:         storage.StageStateComplete,
				Proto:         "HTTP/1.1",
				Method:        "POST",
				Host:          "api.example.com",
				StatusCode:    intPtr(200),
				ContentLength: i64Ptr(-1),
				StartedAtNS:   startedAt + 120_100_000,
				EndedAtNS:     i64Ptr(startedAt + 1_850_500_000),
				ContentType:   strPtr("text/event-stream; charset=utf-8"),
			},
		},
		Bodies: []storage.BodyStream{
			{
				AuditID:                auditID,
				Stage:                  storage.StageRequestReceived,
				SourceStage:            storage.StageRequestReceived,
				ObservedLength:         1420,
				StoredLength:           0,
				SHA256:                 reqHash[:],
				HashComplete:           true,
				EOFSeen:                true,
				State:                  storage.StageStateComplete,
				RetentionState:         storage.RetentionMetadata,
				FirstObservedAtNS:      i64Ptr(startedAt + 100_000),
				LastObservedAtNS:       i64Ptr(startedAt + 2_400_000),
				ChunkCount:             0,
				StreamEventCount:       0,
				StreamTimelineComplete: true,
			},
			{
				AuditID:                auditID,
				Stage:                  storage.StageRequestSent,
				SourceStage:            storage.StageRequestReceived,
				ObservedLength:         1420,
				StoredLength:           0,
				SHA256:                 reqHash[:],
				HashComplete:           true,
				EOFSeen:                true,
				State:                  storage.StageStateComplete,
				RetentionState:         storage.RetentionMetadata,
				FirstObservedAtNS:      i64Ptr(startedAt + 3_100_000),
				LastObservedAtNS:       i64Ptr(startedAt + 4_900_000),
				ChunkCount:             0,
				StreamEventCount:       0,
				StreamTimelineComplete: true,
			},
			{
				AuditID:                auditID,
				Stage:                  storage.StageResponseReceived,
				SourceStage:            storage.StageResponseReceived,
				ObservedLength:         8920,
				StoredLength:           0,
				SHA256:                 respHash[:],
				HashComplete:           true,
				EOFSeen:                true,
				State:                  storage.StageStateComplete,
				RetentionState:         storage.RetentionMetadata,
				FirstObservedAtNS:      i64Ptr(startedAt + 121_000_000),
				LastObservedAtNS:       i64Ptr(startedAt + 1_849_000_000),
				ChunkCount:             0,
				StreamEventCount:       42,
				StreamTimelineComplete: true,
			},
			{
				AuditID:                auditID,
				Stage:                  storage.StageResponseSent,
				SourceStage:            storage.StageResponseReceived,
				ObservedLength:         8920,
				StoredLength:           0,
				SHA256:                 respHash[:],
				HashComplete:           true,
				EOFSeen:                true,
				State:                  storage.StageStateComplete,
				RetentionState:         storage.RetentionMetadata,
				FirstObservedAtNS:      i64Ptr(startedAt + 121_200_000),
				LastObservedAtNS:       i64Ptr(startedAt + 1_850_200_000),
				ChunkCount:             0,
				StreamEventCount:       42,
				StreamTimelineComplete: true,
			},
		},
		Timelines: []TimelineMeta{
			{
				Stage:           storage.StageResponseReceived,
				EventCount:      42,
				FirstEventAtNS:  i64Ptr(startedAt + 121_000_000),
				LastEventAtNS:   i64Ptr(startedAt + 1_849_000_000),
				Complete:        true,
				Compression:     bodycodec.CompressionZSTD,
				PlaintextLength: 320,
			},
		},
	}
}

func realisticHeaderStages() []headerblock.Stage {
	inbound := http.Header{
		"Accept":                      {"application/json"},
		"Accept-Encoding":             {"gzip, deflate, br"},
		"Anthropic-Version":           {"2023-06-01"},
		"Authorization":               {"Bearer sk-example-placeholder-000000000000000000000000"},
		"Content-Length":              {"1420"},
		"Content-Type":                {"application/json"},
		"Host":                        {"api.example.com"},
		"User-Agent":                  {"ExampleSDK/1.42.0 (example-agent; runtime 22.11.0)"},
		"X-Forwarded-For":             {"192.0.2.10, 198.51.100.7"},
		"X-Forwarded-Proto":           {"https"},
		"X-Real-Ip":                   {"192.0.2.10"},
		"X-Stainless-Arch":            {"x64"},
		"X-Stainless-Lang":            {"js"},
		"X-Stainless-Os":              {"Linux"},
		"X-Stainless-Package-Version": {"0.60.0"},
		"X-Stainless-Runtime":         {"node"},
	}
	sent := inbound.Clone()
	sent["Accept-Encoding"] = []string{"identity"}
	sent["Host"] = []string{"newapi.example.internal:3000"}
	resp := http.Header{
		"Cache-Control":          {"no-cache"},
		"Content-Type":           {"text/event-stream; charset=utf-8"},
		"Date":                   {"Mon, 02 Nov 2026 08:00:00 GMT"},
		"Server":                 {"example-gateway"},
		"Vary":                   {"Origin", "Accept-Encoding"},
		"X-Accel-Buffering":      {"no"},
		"X-Content-Type-Options": {"nosniff"},
		"X-Oneapi-Request-Id":    {"20261102080000000000000000000001"},
	}
	return []headerblock.Stage{
		{Name: storage.StageRequestReceived, Headers: headerblock.Snapshot(inbound)},
		{Name: storage.StageRequestSent, Headers: headerblock.Snapshot(sent)},
		{Name: storage.StageResponseReceived, Headers: headerblock.Snapshot(resp)},
		{Name: storage.StageResponseSent, Headers: headerblock.Snapshot(resp.Clone())},
	}
}

func TestMetaEncodeDecodeAndSize(t *testing.T) {
	t.Parallel()
	const auditID = "aud_v3_meta_001"
	const startedAt int64 = 1_762_070_400_000_000_000
	want := realisticMeta(auditID, startedAt)

	encoded, err := EncodeMeta(startedAt, want)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("realistic 4-stage + 4-body + 1-timeline meta_bin = %d bytes", len(encoded))
	if len(encoded) > 320 {
		t.Fatalf("meta_bin unexpectedly large: %d bytes", len(encoded))
	}

	got, err := DecodeMeta(auditID, startedAt, encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DecodeMeta mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}

	// Test RewriteBodyRetention helper.
	updated, err := RewriteBodyRetention(auditID, startedAt, encoded, map[string]BodyRetentionUpdate{
		storage.StageResponseReceived: {RetentionState: storage.RetentionFull, StoredLength: 8920, ChunkCount: 3},
	})
	if err != nil {
		t.Fatal(err)
	}
	gotUpdated, err := DecodeMeta(auditID, startedAt, updated)
	if err != nil {
		t.Fatal(err)
	}
	if gotUpdated.Bodies[2].RetentionState != storage.RetentionFull || gotUpdated.Bodies[2].StoredLength != 8920 || gotUpdated.Bodies[2].ChunkCount != 3 {
		t.Fatalf("RewriteBodyRetention did not update response_received: %+v", gotUpdated.Bodies[2])
	}

	// Test corruption rejections.
	if _, err := DecodeMeta(auditID, startedAt, append(bytes.Clone(encoded), 0x00)); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("expected trailing byte rejection, got %v", err)
	}
	if _, err := DecodeMeta(auditID, startedAt, encoded[:len(encoded)-3]); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("expected truncated meta rejection, got %v", err)
	}
	badMagic := bytes.Clone(encoded)
	badMagic[0] = 'X'
	if _, err := DecodeMeta(auditID, startedAt, badMagic); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("expected bad magic rejection, got %v", err)
	}
}

func TestSealOpenHeadersAndURI(t *testing.T) {
	t.Parallel()
	c := testCipher(t)
	const auditID = "aud_v3_headers_001"
	uri := []byte("/v1/messages?beta=true")
	stages := realisticHeaderStages()

	compCode, plainLen, enc, err := SealHeadersAndURI(c, auditID, uri, stages)
	if err != nil {
		t.Fatal(err)
	}
	compName, _ := bodycodec.CompressionName(compCode)
	t.Logf("sealed headers+URI: plaintext=%d B, compression=%s, ciphertext=%d B", plainLen, compName, len(enc))
	if compCode != bodycodec.CompressionCodeZSTDH1 {
		t.Fatalf("expected zstd_h1 compression, got %s (%d)", compName, compCode)
	}

	gotURI, gotStages, err := OpenHeadersAndURI(c, auditID, compCode, plainLen, enc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotURI, uri) {
		t.Fatalf("URI = %q, want %q", gotURI, uri)
	}
	if !reflect.DeepEqual(headerblock.Flatten(gotStages), headerblock.Flatten(stages)) {
		t.Fatal("decoded stages differ from input")
	}

	// Nil URI vs empty URI distinction.
	for _, tc := range []struct {
		name string
		uri  []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
	} {
		cc, pl, e, err := SealHeadersAndURI(c, auditID, tc.uri, nil)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		gu, gs, err := OpenHeadersAndURI(c, auditID, cc, pl, e)
		if err != nil {
			t.Fatalf("%s open: %v", tc.name, err)
		}
		if (tc.uri == nil) != (gu == nil) || len(gu) != 0 || len(gs) != 0 {
			t.Fatalf("%s mismatch: uri=%#v stages=%v", tc.name, gu, gs)
		}
	}

	// Tamper & AAD rejections.
	if _, _, err := OpenHeadersAndURI(c, "aud_other", compCode, plainLen, enc); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("wrong audit id accepted: %v", err)
	}
	if _, _, err := OpenHeadersAndURI(c, auditID, bodycodec.CompressionCodeZSTD, plainLen, enc); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("wrong compression code accepted: %v", err)
	}
	if _, _, err := OpenHeadersAndURI(c, auditID, compCode, plainLen+1, enc); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("wrong plaintext length accepted: %v", err)
	}
	tampered := bytes.Clone(enc)
	tampered[len(tampered)-1] ^= 0xFF
	if _, _, err := OpenHeadersAndURI(c, auditID, compCode, plainLen, tampered); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("tampered ciphertext accepted: %v", err)
	}
}

func TestSealOpenTimelineAndBundle(t *testing.T) {
	t.Parallel()
	c := testCipher(t)
	const auditID = "aud_v3_timeline_001"
	const baseNS int64 = 1_762_070_400_000_000_000

	points := make([]streamtimeline.Point, 64)
	for i := range points {
		points[i] = streamtimeline.Point{
			Offset: int64((i + 1) * 140),
			AtNS:   baseNS + int64(i)*25_000_000,
		}
	}
	rawTL, err := streamtimeline.Encode(points)
	if err != nil {
		t.Fatal(err)
	}

	// Single-stage timeline seal/open (independent of headers!).
	cc, pl, enc, err := SealTimeline(c, auditID, storage.StageResponseReceived, rawTL)
	if err != nil {
		t.Fatal(err)
	}
	compName, _ := bodycodec.CompressionName(cc)
	t.Logf("single timeline: raw=%d B, compression=%s, ciphertext=%d B", pl, compName, len(enc))

	gotRaw, err := OpenTimeline(c, auditID, storage.StageResponseReceived, cc, pl, enc)
	if err != nil || !bytes.Equal(gotRaw, rawTL) {
		t.Fatalf("OpenTimeline failed: err=%v", err)
	}
	if _, err := OpenTimeline(c, auditID, storage.StageResponseSent, cc, pl, enc); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("expected stage AAD mismatch, got %v", err)
	}

	// Multi-stage timeline bundle seal/open.
	bundleIn := []StageTimeline{
		{Stage: storage.StageResponseReceived, Raw: rawTL},
		{Stage: storage.StageResponseSent, Raw: rawTL},
	}
	bcc, bpl, benc, err := SealTimelines(c, auditID, bundleIn)
	if err != nil {
		t.Fatal(err)
	}
	gotBundle, err := OpenTimelines(c, auditID, bcc, bpl, benc)
	if err != nil || !reflect.DeepEqual(gotBundle, bundleIn) {
		t.Fatalf("OpenTimelines mismatch: err=%v", err)
	}
	if _, err := OpenTimelines(c, "aud_other", bcc, bpl, benc); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("expected bundle audit AAD mismatch, got %v", err)
	}
}

func BenchmarkCaptureBlockEncodeMeta(b *testing.B) {
	const startedAt int64 = 1_762_070_400_000_000_000
	meta := realisticMeta("aud_bench", startedAt)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := EncodeMeta(startedAt, meta); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCaptureBlockDecodeMeta(b *testing.B) {
	const startedAt int64 = 1_762_070_400_000_000_000
	encoded, err := EncodeMeta(startedAt, realisticMeta("aud_bench", startedAt))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := DecodeMeta("aud_bench", startedAt, encoded); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCaptureBlockSealHeadersAndURI(b *testing.B) {
	c := testCipher(b)
	uri := []byte("/v1/messages?beta=true")
	stages := realisticHeaderStages()
	_, _, _, _ = SealHeadersAndURI(c, "aud_bench", uri, stages)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, _, err := SealHeadersAndURI(c, "aud_bench", uri, stages); err != nil {
			b.Fatal(err)
		}
	}
}

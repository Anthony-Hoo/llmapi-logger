package streamtimeline

import (
	"bytes"
	"reflect"
	"testing"

	"llmapi-logger/internal/bodycodec"
	"llmapi-logger/internal/security"
)

func testCipher(t testing.TB) *security.AESGCM {
	t.Helper()
	key := make([]byte, security.KeySize)
	for i := range key {
		key[i] = byte(i + 7)
	}
	c, err := security.NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTimelineRoundTripAndBounds(t *testing.T) {
	t.Parallel()
	want := []Point{{Offset: 12, AtNS: 100}, {Offset: 40, AtNS: 105}, {Offset: 99, AtNS: 105}}
	encoded, err := Encode(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(encoded, len(want))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("decoded = %+v, want %+v", got, want)
	}
	if _, err := Decode(encoded, len(want)-1); err == nil {
		t.Fatal("expected point limit rejection")
	}
	if _, err := Encode([]Point{{Offset: 1, AtNS: 2}, {Offset: 1, AtNS: 3}}); err == nil {
		t.Fatal("expected non-increasing offset rejection")
	}
}

func TestSealOpenZstdAndLegacyGzip(t *testing.T) {
	t.Parallel()
	c := testCipher(t)
	const auditID = "aud_tl_001"
	const stage = "response_received_from_newapi"
	points := make([]Point, 80)
	for i := range points {
		points[i] = Point{Offset: int64((i + 1) * 120), AtNS: 1_762_070_400_000_000_000 + int64(i)*15_000_000}
	}

	// New Zstd path.
	comp, plainLen, enc, err := EncodeAndSeal(c, auditID, stage, points)
	if err != nil {
		t.Fatal(err)
	}
	if comp != bodycodec.CompressionZSTD {
		t.Fatalf("expected zstd compression, got %q", comp)
	}
	got, err := OpenAndDecode(c, auditID, stage, comp, plainLen, enc, len(points))
	if err != nil || !reflect.DeepEqual(got, points) {
		t.Fatalf("OpenAndDecode zstd failed: err=%v", err)
	}

	// Legacy gzip path compatibility.
	raw, err := Encode(points)
	if err != nil {
		t.Fatal(err)
	}
	gzComp, gzEncoded, err := bodycodec.Encode(raw, "application/x-llmapi-stream-timeline")
	if err != nil || gzComp != bodycodec.CompressionGZIP {
		t.Fatalf("legacy gzip encode: comp=%q err=%v", gzComp, err)
	}
	aad, err := AAD(auditID, stage, gzComp)
	if err != nil {
		t.Fatal(err)
	}
	gzEnc, err := c.Encrypt(aad, gzEncoded)
	if err != nil {
		t.Fatal(err)
	}
	gotLegacy, err := Open(c, auditID, stage, gzComp, int64(len(raw)), gzEnc)
	if err != nil || !bytes.Equal(gotLegacy, raw) {
		t.Fatalf("Open legacy gzip failed: err=%v", err)
	}
	gotLegacyPts, err := OpenAndDecode(c, auditID, stage, gzComp, int64(len(raw)), gzEnc, len(points))
	if err != nil || !reflect.DeepEqual(gotLegacyPts, points) {
		t.Fatalf("OpenAndDecode legacy gzip failed: err=%v", err)
	}
}

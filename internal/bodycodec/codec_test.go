package bodycodec

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestEncodeCompressesJSONButNotPNG(t *testing.T) {
	t.Parallel()
	jsonBody := bytes.Repeat([]byte(`{"message":"compressible"}`), 4096)
	compression, encoded, err := Encode(jsonBody, "application/json")
	if err != nil {
		t.Fatal(err)
	}
	if compression != CompressionGZIP || len(encoded) >= len(jsonBody) {
		t.Fatalf("JSON compression = %q %d/%d", compression, len(encoded), len(jsonBody))
	}
	decoded, err := Decode(encoded, compression, len(jsonBody))
	if err != nil || !bytes.Equal(decoded, jsonBody) {
		t.Fatalf("Decode JSON: %v", err)
	}

	png := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{0x42}, 4096)...)
	compression, encoded, err = Encode(png, "image/png")
	if err != nil {
		t.Fatal(err)
	}
	if compression != CompressionNone || !bytes.Equal(encoded, png) {
		t.Fatalf("PNG was recompressed: %q", compression)
	}
}

func TestEncoderReuseIndependentStreamsAndRelease(t *testing.T) {
	t.Parallel()
	encoder := &Encoder{}
	var saved [][]byte
	values := [][]byte{bytes.Repeat([]byte("first synthetic body"), 100), bytes.Repeat([]byte("second"), 100), []byte("tiny"), bytes.Repeat([]byte("third"), 20000)}
	for _, plain := range values {
		compression, encoded, err := encoder.Encode(plain, "application/json")
		if err != nil {
			t.Fatal(err)
		}
		freshCompression, fresh, err := Encode(plain, "application/json")
		if err != nil {
			t.Fatal(err)
		}
		if compression != freshCompression || !bytes.Equal(encoded, fresh) {
			t.Fatal("reusing writer changed wire encoding")
		}
		saved = append(saved, encoded)
	}
	for i, encoded := range saved {
		compression := CompressionGZIP
		if len(values[i]) < 128 {
			compression = CompressionNone
		}
		plain, err := Decode(encoded, compression, len(values[i]))
		if err != nil || !bytes.Equal(plain, values[i]) {
			t.Fatalf("independent decode %d: %v", i, err)
		}
	}
	encoder.Release()
	if encoder.writer != nil {
		t.Fatal("release retained compressor")
	}
	if _, _, err := encoder.Encode(values[0], "text/plain"); err != nil {
		t.Fatal("cannot reuse released encoder")
	}
	encoder.Release()
}

func TestCompressionCodeRoundTrip(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		code int16
	}{
		{CompressionNone, CompressionCodeNone},
		{CompressionGZIP, CompressionCodeGZIP},
		{CompressionZSTD, CompressionCodeZSTD},
		{CompressionZSTDH1, CompressionCodeZSTDH1},
		{CompressionZSTDJ1, CompressionCodeZSTDJ1},
	}
	for _, tc := range cases {
		code, err := CompressionCode(tc.name)
		if err != nil || code != tc.code {
			t.Fatalf("CompressionCode(%q) = %d, %v; want %d", tc.name, code, err, tc.code)
		}
		name, err := CompressionName(tc.code)
		if err != nil || name != tc.name {
			t.Fatalf("CompressionName(%d) = %q, %v; want %q", tc.code, name, err, tc.name)
		}
		if !IsKnownCompression(tc.name) {
			t.Fatalf("IsKnownCompression(%q) = false", tc.name)
		}
	}
	if _, err := CompressionCode("lz4"); err == nil {
		t.Fatal("expected unknown compression name error")
	}
	if _, err := CompressionName(99); err == nil {
		t.Fatal("expected unknown compression code error")
	}
	if IsKnownCompression("lz4") {
		t.Fatal("expected IsKnownCompression(lz4) = false")
	}
}

func TestZstdAdaptiveAndDictRoundTrips(t *testing.T) {
	t.Parallel()

	// 1. Small payload (< 64B) stays uncompressed.
	tiny := []byte(`{"type":"text","text":"hi"}`)
	comp, enc, err := EncodeAdaptive(tiny)
	if err != nil || comp != CompressionNone || !bytes.Equal(enc, tiny) {
		t.Fatalf("tiny EncodeAdaptive = %q len=%d err=%v", comp, len(enc), err)
	}
	comp, enc, err = EncodeAdaptiveWithDict(tiny, CompressionZSTDJ1)
	if err != nil || comp != CompressionNone || !bytes.Equal(enc, tiny) {
		t.Fatalf("tiny EncodeAdaptiveWithDict = %q len=%d err=%v", comp, len(enc), err)
	}

	// 2. Already-compressed PNG magic skips Zstd.
	png := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{0x42}, 1024)...)
	comp, enc, err = EncodeAdaptive(png)
	if err != nil || comp != CompressionNone || !bytes.Equal(enc, png) {
		t.Fatalf("png EncodeAdaptive = %q err=%v", comp, err)
	}

	// 3. Realistic JSON payload compresses with zstd and even better with zstd_j1.
	jsonPayload := []byte(`{"protocol":"anthropic","parser":"anthropic_messages","request_model":"claude-sonnet-4-5","response_model":"claude-sonnet-4-5-20250929","requested_stream":true,"observed_stream":true,"response_id":"msg_01SyntheticCheck001","stop_reason":"tool_use","usage":{"input_tokens":12480,"output_tokens":340,"cache_creation_input_tokens":1024,"cache_read_input_tokens":8192},"message_count":14,"tool_call_count":2,"has_tool_call":true}`)
	compPlain, encPlain, err := EncodeAdaptive(jsonPayload)
	if err != nil || compPlain != CompressionZSTD {
		t.Fatalf("json EncodeAdaptive = %q err=%v", compPlain, err)
	}
	compJ1, encJ1, err := EncodeAdaptiveWithDict(jsonPayload, CompressionZSTDJ1)
	if err != nil || compJ1 != CompressionZSTDJ1 {
		t.Fatalf("json EncodeAdaptiveWithDict(zstd_j1) = %q err=%v", compJ1, err)
	}
	_, encGzip, err := Encode(jsonPayload, "application/json")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("JSON (%d B): gzip=%d B, zstd=%d B, zstd_j1=%d B", len(jsonPayload), len(encGzip), len(encPlain), len(encJ1))
	if len(encJ1) >= len(encPlain) {
		t.Fatalf("expected zstd_j1 (%d B) smaller than plain zstd (%d B) on synthetic LLM JSON", len(encJ1), len(encPlain))
	}
	for _, tc := range []struct {
		comp string
		data []byte
	}{
		{compPlain, encPlain},
		{compJ1, encJ1},
	} {
		dec, err := Decode(tc.data, tc.comp, len(jsonPayload))
		if err != nil || !bytes.Equal(dec, jsonPayload) {
			t.Fatalf("Decode(%s): err=%v match=%v", tc.comp, err, bytes.Equal(dec, jsonPayload))
		}
		decLim, err := DecodeLimit(tc.data, tc.comp, len(jsonPayload))
		if err != nil || !bytes.Equal(decLim, jsonPayload) {
			t.Fatalf("DecodeLimit(%s): err=%v", tc.comp, err)
		}
	}

	// 4. Realistic 4-stage header payload compresses much smaller with zstd_h1.
	hdrSamples := syntheticHeaderCorpus()
	hdrPayload := hdrSamples[0]
	compHdrZstd, encHdrZstd, err := EncodeAdaptive(hdrPayload)
	if err != nil || compHdrZstd != CompressionZSTD {
		t.Fatalf("hdr EncodeAdaptive = %q err=%v", compHdrZstd, err)
	}
	compHdrH1, encHdrH1, err := EncodeAdaptiveWithDict(hdrPayload, CompressionZSTDH1)
	if err != nil || compHdrH1 != CompressionZSTDH1 {
		t.Fatalf("hdr EncodeAdaptiveWithDict(zstd_h1) = %q err=%v", compHdrH1, err)
	}
	_, encHdrGzip, err := Encode(hdrPayload, "application/x-llmapi-header-block")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Headers (%d B): gzip=%d B, zstd=%d B, zstd_h1=%d B", len(hdrPayload), len(encHdrGzip), len(encHdrZstd), len(encHdrH1))
	if len(encHdrH1) >= len(encHdrZstd) {
		t.Fatalf("expected zstd_h1 (%d B) smaller than plain zstd (%d B) on synthetic headers", len(encHdrH1), len(encHdrZstd))
	}
	decHdr, err := Decode(encHdrH1, compHdrH1, len(hdrPayload))
	if err != nil || !bytes.Equal(decHdr, hdrPayload) {
		t.Fatalf("Decode(zstd_h1): err=%v", err)
	}

	// 5. Rejections: wrong expectedLength, wrong dictionary profile, limit exceeded.
	if _, err := Decode(encJ1, CompressionZSTDJ1, len(jsonPayload)-1); err == nil {
		t.Fatal("expected length mismatch rejection")
	}
	if _, err := Decode(encJ1, CompressionZSTDJ1, len(jsonPayload)+1); err == nil {
		t.Fatal("expected length mismatch rejection")
	}
	if _, err := Decode(encJ1, CompressionZSTD, len(jsonPayload)); err == nil {
		t.Fatal("expected dict mismatch rejection when decoding zstd_j1 as zstd")
	}
	if _, err := Decode(encJ1, CompressionZSTDH1, len(jsonPayload)); err == nil {
		t.Fatal("expected dict mismatch rejection when decoding zstd_j1 as zstd_h1")
	}
	if _, err := DecodeLimit(encJ1, CompressionZSTDJ1, len(jsonPayload)-1); err == nil {
		t.Fatal("expected DecodeLimit rejection when maxLength < plaintext")
	}
	if _, _, err := EncodeAdaptiveWithDict(jsonPayload, "unknown"); err == nil {
		t.Fatal("expected unsupported dict error")
	}
	if _, err := Decode([]byte{}, CompressionZSTD, 0); err == nil {
		t.Fatal("expected empty zstd frame rejection")
	}

	// 6. Verify 64-byte boundary & 12-byte savings rule.
	rep := bytes.Repeat([]byte("abcdefgh"), 8) // 64 bytes, highly compressible
	comp64, enc64, err := EncodeAdaptive(rep)
	if err != nil || comp64 != CompressionZSTD || len(enc64)+12 > len(rep) {
		t.Fatalf("64B compressible = %q len=%d err=%v", comp64, len(enc64), err)
	}
	// Pseudo-random 256 bytes should fall back to CompressionNone.
	incompressible := make([]byte, 256)
	var x uint64 = 0x9e3779b97f4a7c15
	for i := 0; i < len(incompressible); i += 8 {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		binary.LittleEndian.PutUint64(incompressible[i:], x)
	}
	compInc, encInc, err := EncodeAdaptive(incompressible)
	if err != nil || compInc != CompressionNone || !bytes.Equal(encInc, incompressible) {
		t.Fatalf("incompressible = %q len=%d err=%v", compInc, len(encInc), err)
	}
}

func BenchmarkBodyCodecGZIPHeaders(b *testing.B) {
	payload := syntheticHeaderCorpus()[0]
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, _, err := Encode(payload, "application/x-llmapi-header-block"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBodyCodecZstdPlainHeaders(b *testing.B) {
	payload := syntheticHeaderCorpus()[0]
	_, _, _ = EncodeAdaptive(payload)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := EncodeAdaptive(payload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBodyCodecZstdH1Headers(b *testing.B) {
	payload := syntheticHeaderCorpus()[0]
	_, _, _ = EncodeAdaptiveWithDict(payload, CompressionZSTDH1)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := EncodeAdaptiveWithDict(payload, CompressionZSTDH1); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBodyCodecZstdPlainJSON(b *testing.B) {
	payload := syntheticLLMJSONCorpus()[12]
	_, _, _ = EncodeAdaptive(payload)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := EncodeAdaptive(payload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBodyCodecZstdJ1JSON(b *testing.B) {
	payload := syntheticLLMJSONCorpus()[12]
	_, _, _ = EncodeAdaptiveWithDict(payload, CompressionZSTDJ1)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := EncodeAdaptiveWithDict(payload, CompressionZSTDJ1); err != nil {
			b.Fatal(err)
		}
	}
}

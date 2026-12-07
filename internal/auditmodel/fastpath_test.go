package auditmodel

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

func refSemanticProjection(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		result := make(map[string]any, len(typed))
		for key, child := range typed {
			switch key {
			case "id", "status", "created_at", "completed_at", "sequence_number":
				continue
			}
			result[key] = refSemanticProjection(child)
		}
		return result
	case []any:
		result := make([]any, len(typed))
		for index, child := range typed {
			result[index] = refSemanticProjection(child)
		}
		return result
	default:
		return typed
	}
}

func TestCanonicalJSONMatchesEncodingJSONBitForBit(t *testing.T) {
	t.Parallel()
	// Build a string containing every control byte 0x00..0x1f, HTML chars,
	// quotes, backslash, U+2028, U+2029, multi-byte UTF-8, and invalid UTF-8.
	var gnarly bytes.Buffer
	for b := byte(0); b < 0x25; b++ {
		gnarly.WriteByte(b)
	}
	gnarly.WriteString(`<>&&""\\/\u003c` + "\u2028\u2029中文🚀" + string([]byte{0xff, 0xfe, 0x80}))

	cases := []any{
		nil,
		true,
		false,
		"",
		gnarly.String(),
		json.Number("0"),
		json.Number("-123.45e+6"),
		json.Number(""),
		int(42),
		int64(-9007199254740993),
		float64(3.141592653589793),
		[]any(nil),
		[]any{},
		map[string]any(nil),
		map[string]any{},
		map[string]any{
			"z":               1,
			"a":               gnarly.String(),
			"id":              "resp_123",
			"status":          "completed",
			"created_at":      json.Number("1700000000"),
			"completed_at":    json.Number("1700000001"),
			"sequence_number": json.Number("7"),
			"nested": map[string]any{
				"id":     "inner",
				"arr":    []any{map[string]any{"status": "ok", "keep": "yes"}, nil, true},
				"empty":  map[string]any{},
				"k1":     "v1",
				"k2":     "v2",
				"k3":     "v3",
				"k4":     "v4",
				"k5":     "v5",
				"k6":     "v6",
				"k7":     "v7",
				"k8":     "v8",
				"k9":     "v9",
				"k10":    "v10",
				"k11":    "v11",
				"k12":    "v12",
				"k13":    "v13",
				"k14":    "v14",
				"k15":    "v15",
				"k16":    "v16",
				"k17":    "v17",
				"k18":    "v18",
			},
		},
		DecodedObject{
			SchemaVersion: SchemaVersion,
			Kind:          "user_message",
			Value: map[string]any{
				"role":    "user",
				"content": gnarly.String(),
			},
		},
	}

	for i, tc := range cases {
		want, err := json.Marshal(tc)
		if err != nil {
			t.Fatalf("case %d json.Marshal: %v", i, err)
		}
		got, err := CanonicalJSON(tc)
		if err != nil {
			t.Fatalf("case %d CanonicalJSON: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("case %d CanonicalJSON mismatch:\n got: %s\nwant: %s", i, got, want)
		}

		// Also verify streaming SemanticHash matches reference projection + json.Marshal.
		refProj := map[string]any{"kind": "test_kind", "value": refSemanticProjection(tc)}
		refBytes, err := json.Marshal(refProj)
		if err != nil {
			t.Fatalf("case %d ref semantic marshal: %v", i, err)
		}
		wantSem := ContentHash(refBytes)
		gotSem, err := SemanticHash("test_kind", tc)
		if err != nil {
			t.Fatalf("case %d SemanticHash: %v", i, err)
		}
		if !bytes.Equal(gotSem, wantSem) {
			t.Fatalf("case %d SemanticHash mismatch", i)
		}
	}
}

func TestPrepareWithMetaLookupSkipsEncryptionAndFallback(t *testing.T) {
	t.Parallel()
	turn := lookupTurn(8)
	cipher := &countingCipher{Cipher: testCipher(t)}
	initial, err := Prepare(turn, cipher)
	if err != nil {
		t.Fatalf("initial Prepare: %v", err)
	}
	contentMeta := make(map[string]StoredContentMeta, len(initial.Objects))
	for _, o := range initial.Objects {
		if len(o.DataDigest) != 32 {
			t.Fatalf("sealed object missing DataDigest")
		}
		contentMeta[hashHex(o.Hash)] = StoredContentMeta{
			Hash:            o.Hash,
			SemanticHash:    o.SemanticHash,
			Kind:            o.Kind,
			Compression:     o.Compression,
			PlaintextLength: o.PlaintextLength,
			EncodedLength:   o.EncodedLength,
			DataDigest:      o.DataDigest,
		}
	}
	binaryMeta := make(map[string]StoredBinaryMeta, len(initial.Binaries))
	for _, b := range initial.Binaries {
		if len(b.DataDigest) != 32 {
			t.Fatalf("sealed binary missing DataDigest")
		}
		binaryMeta[hashHex(b.Hash)] = StoredBinaryMeta{
			Hash:            b.Hash,
			MediaType:       b.MediaType,
			Compression:     b.Compression,
			PlaintextLength: b.PlaintextLength,
			EncodedLength:   b.EncodedLength,
			DataDigest:      b.DataDigest,
		}
	}

	cipher.encryptions = 0
	fallbackCalls := 0
	prepared, err := PrepareWithMetaLookup(
		turn,
		cipher,
		func(ch, bh [][]byte) (map[string]StoredContentMeta, map[string]StoredBinaryMeta, error) {
			return contentMeta, binaryMeta, nil
		},
		func(ch, bh [][]byte) ([]StoredContent, []StoredBinary, error) {
			fallbackCalls++
			return nil, nil, nil
		},
	)
	if err != nil {
		t.Fatalf("PrepareWithMetaLookup: %v", err)
	}
	if cipher.encryptions != 0 || fallbackCalls != 0 {
		t.Fatalf("encryptions=%d fallbackCalls=%d, want 0/0", cipher.encryptions, fallbackCalls)
	}
	for _, o := range prepared.Objects {
		if !o.Reused || len(o.DataEnc) != 0 || len(o.DataDigest) != 32 {
			t.Fatalf("reused object state unexpected: reused=%v encLen=%d digestLen=%d", o.Reused, len(o.DataEnc), len(o.DataDigest))
		}
	}
	for _, b := range prepared.Binaries {
		if !b.Reused || len(b.DataEnc) != 0 || len(b.DataDigest) != 32 {
			t.Fatalf("reused binary state unexpected: reused=%v encLen=%d digestLen=%d", b.Reused, len(b.DataEnc), len(b.DataDigest))
		}
	}
	if !bytes.Equal(prepared.RequestReconstructionHash, initial.RequestReconstructionHash) {
		t.Fatal("reconstruction hash mismatch on meta hit")
	}

	// Corrupt metadata must fail with ErrIntegrity.
	for k, v := range contentMeta {
		v.Kind = "corrupt"
		contentMeta[k] = v
		break
	}
	if _, err := PrepareWithMetaLookup(turn, cipher, func(_, _ [][]byte) (map[string]StoredContentMeta, map[string]StoredBinaryMeta, error) {
		return contentMeta, binaryMeta, nil
	}, nil); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("expected ErrIntegrity on corrupt meta, got %v", err)
	}
}

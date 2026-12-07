package streamtimeline

import (
	"errors"
	"fmt"

	"llmapi-logger/internal/bodycodec"
	"llmapi-logger/internal/security"
)

const (
	// AADPurpose is the AES-GCM purpose tag used by stored stream_timelines rows.
	AADPurpose = "stream_timeline_v1"
	// MaxPlaintextLength bounds one encoded timeline payload.
	MaxPlaintextLength = 16 << 20
)

// AAD builds the AES-GCM associated data for a sealed stream timeline.
func AAD(auditID, stage, compression string) ([]byte, error) {
	if auditID == "" || stage == "" {
		return nil, errors.New("streamtimeline: empty audit id or stage")
	}
	return security.AAD(auditID, AADPurpose, stage, compression)
}

// Seal adaptively compresses an encoded timeline using Zstd (falling back to
// none on tiny payloads) and encrypts it under the stream_timeline_v1 AAD.
func Seal(c security.Cipher, auditID, stage string, raw []byte) (compression string, plaintextLen int64, enc []byte, err error) {
	if c == nil {
		return "", 0, nil, errors.New("streamtimeline: nil cipher")
	}
	if len(raw) > MaxPlaintextLength {
		return "", 0, nil, errors.New("streamtimeline: payload exceeds limit")
	}
	compression, encoded, err := bodycodec.EncodeAdaptive(raw)
	if err != nil {
		return "", 0, nil, fmt.Errorf("streamtimeline: compress: %w", err)
	}
	defer clear(encoded)
	aad, err := AAD(auditID, stage, compression)
	if err != nil {
		return "", 0, nil, err
	}
	enc, err = c.Encrypt(aad, encoded)
	if err != nil {
		return "", 0, nil, fmt.Errorf("streamtimeline: encrypt: %w", err)
	}
	return compression, int64(len(raw)), enc, nil
}

// Open authenticates, decrypts, and decompresses a sealed stream timeline.
// Both legacy gzip/none rows and new zstd rows are decoded seamlessly.
func Open(c security.Cipher, auditID, stage, compression string, plaintextLen int64, enc []byte) ([]byte, error) {
	if c == nil {
		return nil, errors.New("streamtimeline: nil cipher")
	}
	if plaintextLen < 0 || plaintextLen > MaxPlaintextLength {
		return nil, errors.New("streamtimeline: invalid plaintext length")
	}
	if compression == "" {
		compression = bodycodec.CompressionNone
	}
	if !bodycodec.IsKnownCompression(compression) {
		return nil, fmt.Errorf("streamtimeline: unsupported compression %q", compression)
	}
	aad, err := AAD(auditID, stage, compression)
	if err != nil {
		return nil, err
	}
	encoded, err := c.Decrypt(aad, enc)
	if err != nil {
		return nil, fmt.Errorf("streamtimeline: decrypt: %w", err)
	}
	defer clear(encoded)
	plaintext, err := bodycodec.Decode(encoded, compression, int(plaintextLen))
	if err != nil {
		return nil, fmt.Errorf("streamtimeline: decompress: %w", err)
	}
	return plaintext, nil
}

// EncodeAndSeal encodes points and seals them with adaptive Zstd + AES-GCM.
func EncodeAndSeal(c security.Cipher, auditID, stage string, points []Point) (compression string, plaintextLen int64, enc []byte, err error) {
	raw, err := Encode(points)
	if err != nil {
		return "", 0, nil, err
	}
	defer clear(raw)
	return Seal(c, auditID, stage, raw)
}

// OpenAndDecode opens a sealed stream timeline (gzip, zstd, or none) and
// decodes its delta points.
func OpenAndDecode(c security.Cipher, auditID, stage, compression string, plaintextLen int64, enc []byte, maxPoints int) ([]Point, error) {
	raw, err := Open(c, auditID, stage, compression, plaintextLen, enc)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	return Decode(raw, maxPoints)
}

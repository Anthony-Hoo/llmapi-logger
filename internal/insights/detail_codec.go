package insights

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"llmapi-logger/internal/bodycodec"
	"llmapi-logger/internal/security"
)

// CipherDetailCodec encrypts Detail payloads with the audit cipher under AAD
// (audit_id, "analysis_detail", analysis_version).
type CipherDetailCodec struct {
	Cipher        security.Cipher
	Store         CompactDetailStore
	Fingerprinter Fingerprinter
}

func detailAAD(auditID string, version int) ([]byte, error) {
	return security.AAD(auditID, "analysis_detail", strconv.Itoa(version))
}

// SealDetail encrypts detail for the current AnalysisVersion using AID2+zstd.
// The plaintext JSON is cleared before returning.
func (codec CipherDetailCodec) SealDetail(auditID string, detail Detail) ([]byte, error) {
	if codec.Cipher == nil {
		return nil, errors.New("insights: nil detail cipher")
	}
	aad, err := detailAAD(auditID, AnalysisVersion)
	if err != nil {
		return nil, err
	}
	plaintext, err := json.Marshal(detail)
	if err != nil {
		return nil, fmt.Errorf("insights: encode detail: %w", err)
	}
	defer clear(plaintext)
	encoded, err := encodeDetailPayload(plaintext)
	if err != nil {
		return nil, err
	}
	defer clear(encoded)
	return codec.Cipher.Encrypt(aad, encoded)
}

// OpenDetail decrypts and decodes one stored detail blob.
func (codec CipherDetailCodec) OpenDetail(auditID string, version int, sealed []byte) (Detail, error) {
	return codec.OpenDetailContext(context.Background(), auditID, version, sealed)
}

// OpenDetailContext resolves compact nodes only for an explicitly requested
// detail. The caller must authorize the audit before invoking this method.
func (codec CipherDetailCodec) OpenDetailContext(ctx context.Context, auditID string, version int, sealed []byte) (Detail, error) {
	return codec.openDetail(ctx, auditID, version, sealed, true)
}

// OpenDetailMetadata reads per-response metadata without traversing the
// request history. Tree labels and summaries must use this path.
func (codec CipherDetailCodec) OpenDetailMetadata(ctx context.Context, auditID string, version int, sealed []byte) (Detail, error) {
	return codec.openDetail(ctx, auditID, version, sealed, false)
}

func (codec CipherDetailCodec) openDetail(ctx context.Context, auditID string, version int, sealed []byte, resolve bool) (Detail, error) {
	if ctx == nil {
		return Detail{}, errors.New("insights: nil detail context")
	}
	if err := ctx.Err(); err != nil {
		return Detail{}, err
	}
	if codec.Cipher == nil {
		return Detail{}, errors.New("insights: nil detail cipher")
	}
	if len(sealed) == 0 {
		return Detail{}, errors.New("insights: empty detail")
	}
	aad, err := detailAAD(auditID, version)
	if err != nil {
		return Detail{}, err
	}
	plaintext, err := codec.Cipher.Decrypt(aad, sealed)
	if err != nil {
		return Detail{}, fmt.Errorf("insights: decrypt detail: %w", err)
	}
	defer clear(plaintext)
	decoded, err := decodeDetailPayload(plaintext)
	if err != nil {
		return Detail{}, err
	}
	defer clear(decoded)

	// AID2 binary compact envelope (Schema 3).
	if bytes.HasPrefix(decoded, envelopeBinMagic[:]) {
		if !resolve {
			env, err := decodeCompactEnvelopeV3(decoded)
			if err != nil {
				return Detail{}, err
			}
			return env.detailMeta, nil
		}
		return codec.openCompactV3(ctx, decoded)
	}

	// Historical AID1 JSON compact envelope (Schema 2) or legacy standalone JSON.
	var schema struct {
		Schema int `json:"detail_schema"`
	}
	if err := json.Unmarshal(decoded, &schema); err != nil {
		return Detail{}, err
	}
	if schema.Schema != 0 {
		if !resolve {
			if schema.Schema != 2 {
				return Detail{}, errors.New("insights: unsupported detail schema")
			}
			var envelope compactDetailEnvelope
			if err := json.Unmarshal(decoded, &envelope); err != nil {
				return Detail{}, err
			}
			return envelope.Detail, nil
		}
		return codec.openCompact(ctx, decoded)
	}
	var detail Detail
	if err := json.Unmarshal(decoded, &detail); err != nil {
		return Detail{}, fmt.Errorf("insights: decode detail: %w", err)
	}
	return detail, nil
}

// The codec version is independent of the analysis vocabulary version. The
// header is inside AES-GCM, so neither compression metadata nor lengths are
// trusted before authentication. Historical headerless JSON and AID1 payloads
// remain 100% readable.
var (
	detailMagic   = []byte{'A', 'I', 'D', 1}
	detailMagicV2 = []byte{'A', 'I', 'D', 2}
)

const maxDetailPayload = 64 << 20

func encodeDetailPayload(plain []byte) ([]byte, error) {
	if len(plain) > maxDetailPayload {
		return nil, errors.New("insights: detail exceeds limit")
	}
	compression, encoded, err := bodycodec.EncodeAdaptive(plain)
	if err != nil {
		return nil, err
	}
	defer clear(encoded)
	compCode, err := bodycodec.CompressionCode(compression)
	if err != nil {
		return nil, err
	}
	result := make([]byte, 9, 9+len(encoded))
	copy(result, detailMagicV2)
	result[4] = byte(compCode)
	binary.BigEndian.PutUint32(result[5:9], uint32(len(plain)))
	return append(result, encoded...), nil
}

func decodeDetailPayload(encoded []byte) ([]byte, error) {
	if len(encoded) > maxDetailPayload+9 {
		return nil, errors.New("insights: detail exceeds limit")
	}
	if !bytes.HasPrefix(encoded, []byte("AID")) {
		return append([]byte(nil), encoded...), nil
	}
	if len(encoded) < 9 {
		return nil, errors.New("insights: unsupported detail codec")
	}
	size := int(binary.BigEndian.Uint32(encoded[5:9]))
	if size > maxDetailPayload {
		return nil, errors.New("insights: detail exceeds limit")
	}
	switch {
	case bytes.Equal(encoded[:4], detailMagic):
		compression := bodycodec.CompressionNone
		switch encoded[4] {
		case 0:
		case 1:
			compression = bodycodec.CompressionGZIP
		default:
			return nil, errors.New("insights: unsupported detail compression")
		}
		return bodycodec.Decode(encoded[9:], compression, size)
	case bytes.Equal(encoded[:4], detailMagicV2):
		compression, err := bodycodec.CompressionName(int16(encoded[4]))
		if err != nil {
			return nil, errors.New("insights: unsupported detail compression")
		}
		return bodycodec.Decode(encoded[9:], compression, size)
	default:
		return nil, errors.New("insights: unsupported detail codec")
	}
}

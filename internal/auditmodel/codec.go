package auditmodel

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"time"

	"llmapi-logger/internal/bodycodec"
	"llmapi-logger/internal/security"
)

func sealContent(cipher security.Cipher, hash []byte, kind string, plaintext []byte) (string, []byte, int64, error) {
	encoder := &contentEncoder{}
	defer encoder.release()
	return sealContentWithEncoder(cipher, encoder, hash, kind, plaintext)
}

func sealContentWithEncoder(cipher security.Cipher, encoder *contentEncoder, hash []byte, kind string, plaintext []byte) (string, []byte, int64, error) {
	compression, encoded, err := encoder.compress(plaintext)
	if err != nil {
		return "", nil, 0, err
	}
	defer clear(encoded)
	aad, err := security.AAD("content_object", hashHex(hash), kind, compression)
	if err != nil {
		return "", nil, 0, err
	}
	encrypted, err := cipher.Encrypt(aad, encoded)
	if err != nil {
		return "", nil, 0, fmt.Errorf("auditmodel: encrypt content object: %w", err)
	}
	return compression, encrypted, int64(len(encoded)), nil
}

func sealBinary(cipher security.Cipher, candidate binaryCandidate) (BinaryObject, error) {
	encoder := &contentEncoder{}
	defer encoder.release()
	return sealBinaryWithEncoder(cipher, encoder, candidate)
}

func sealBinaryWithEncoder(cipher security.Cipher, encoder *contentEncoder, candidate binaryCandidate) (BinaryObject, error) {
	compression := CompressionNone
	encoded := candidate.Data
	if shouldCompressBinary(candidate.MediaType, candidate.Data) {
		if encoder != nil && encoder.legacyGZIP {
			compressed, err := encoder.gzipBytes(candidate.Data)
			if err != nil {
				return BinaryObject{}, err
			}
			if worthwhileCompression(len(candidate.Data), len(compressed)) {
				compression = CompressionGZIP
				encoded = compressed
				defer clear(compressed)
			} else {
				clear(compressed)
			}
		} else {
			comp, compressed, err := bodycodec.EncodeAdaptive(candidate.Data)
			if err != nil {
				return BinaryObject{}, err
			}
			if comp != CompressionNone {
				compression = comp
				encoded = compressed
				defer clear(compressed)
			}
		}
	}
	aad, err := security.AAD("binary_object", hashHex(candidate.Hash), compression)
	if err != nil {
		return BinaryObject{}, err
	}
	encrypted, err := cipher.Encrypt(aad, encoded)
	if err != nil {
		return BinaryObject{}, fmt.Errorf("auditmodel: encrypt binary object: %w", err)
	}
	return BinaryObject{
		Hash: append([]byte(nil), candidate.Hash...),
		// The decoded bytes are the binary object's identity. The exact media
		// type remains occurrence metadata on BinaryReference, so alternate
		// but equivalent labels cannot defeat byte-level deduplication.
		MediaType:       "application/octet-stream",
		Compression:     compression,
		PlaintextLength: int64(len(candidate.Data)),
		EncodedLength:   int64(len(encoded)),
		DataEnc:         encrypted,
	}, nil
}

func compressContent(plaintext []byte) (string, []byte, error) {
	encoder := &contentEncoder{}
	defer encoder.release()
	return encoder.compress(plaintext)
}

// contentEncoder compresses canonical JSON content objects using pooled
// stateless zstd with the frozen LLM JSON dictionary (zstd_j1). When
// legacyGZIP is set, it falls back to gzip/none for legacy SQLite stores.
type contentEncoder struct {
	writer     *gzip.Writer
	legacyGZIP bool
}

func (encoder *contentEncoder) release() {
	if encoder.writer != nil {
		encoder.writer.Reset(io.Discard)
		encoder.writer = nil
	}
}

func (encoder *contentEncoder) compress(plaintext []byte) (string, []byte, error) {
	if encoder.legacyGZIP {
		if len(plaintext) < 128 {
			return CompressionNone, append([]byte(nil), plaintext...), nil
		}
		compressed, err := encoder.gzipBytes(plaintext)
		if err != nil {
			return "", nil, err
		}
		if !worthwhileCompression(len(plaintext), len(compressed)) {
			clear(compressed)
			return CompressionNone, append([]byte(nil), plaintext...), nil
		}
		return CompressionGZIP, compressed, nil
	}
	return bodycodec.EncodeAdaptiveWithDict(plaintext, bodycodec.CompressionZSTDJ1)
}

func gzipBytes(plaintext []byte) ([]byte, error) {
	encoder := &contentEncoder{}
	defer encoder.release()
	return encoder.gzipBytes(plaintext)
}

func (encoder *contentEncoder) gzipBytes(plaintext []byte) ([]byte, error) {
	var output bytes.Buffer
	if encoder.writer == nil {
		writer, err := gzip.NewWriterLevel(&output, gzip.BestSpeed)
		if err != nil {
			return nil, fmt.Errorf("auditmodel: create gzip writer: %w", err)
		}
		encoder.writer = writer
	} else {
		encoder.writer.Reset(&output)
	}
	writer := encoder.writer
	defer writer.Reset(io.Discard)
	writer.Header.ModTime = time.Unix(0, 0)
	writer.Header.OS = 255
	if _, err := writer.Write(plaintext); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("auditmodel: gzip object: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("auditmodel: close gzip object: %w", err)
	}
	return output.Bytes(), nil
}

func worthwhileCompression(plainLength, compressedLength int) bool {
	return plainLength >= 128 && compressedLength+32 < plainLength
}

func shouldCompressBinary(_ string, data []byte) bool {
	// Compression is selected from the bytes, not a caller-controlled media
	// label, so callers cannot influence compression with a forged MIME type.
	// Unknown formats may be trial-compressed, but are only retained compressed
	// when the size reduction is worthwhile.
	return !alreadyCompressedMagic(data)
}

func alreadyCompressedMagic(data []byte) bool {
	return bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")) ||
		bytes.HasPrefix(data, []byte("\xff\xd8\xff")) ||
		bytes.HasPrefix(data, []byte("GIF87a")) ||
		bytes.HasPrefix(data, []byte("GIF89a")) ||
		bytes.HasPrefix(data, []byte("PK\x03\x04")) ||
		bytes.HasPrefix(data, []byte("\x1f\x8b")) ||
		bytes.HasPrefix(data, []byte("\x28\xb5\x2f\xfd")) ||
		bytes.HasPrefix(data, []byte("%PDF-")) ||
		len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP"
}

func openContent(cipher security.Cipher, stored StoredContent) ([]byte, error) {
	return openContentWithDecoder(cipher, stored, &contentDecoder{})
}

func openContentWithDecoder(cipher security.Cipher, stored StoredContent, decoder *contentDecoder) ([]byte, error) {
	aad, err := security.AAD("content_object", hashHex(stored.Hash), stored.Kind, stored.Compression)
	if err != nil {
		return nil, ErrIntegrity
	}
	encoded, err := cipher.Decrypt(aad, stored.DataEnc)
	if err != nil {
		return nil, ErrIntegrity
	}
	if stored.EncodedLength > 0 && int64(len(encoded)) != stored.EncodedLength {
		clear(encoded)
		return nil, ErrIntegrity
	}
	plaintext, err := decoder.decompress(stored.Compression, encoded, stored.PlaintextLength)
	clear(encoded)
	if err != nil || int64(len(plaintext)) != stored.PlaintextLength || !EqualHash(ContentHash(plaintext), stored.Hash) {
		clear(plaintext)
		return nil, ErrIntegrity
	}
	return plaintext, nil
}

// OpenContent authenticates, decompresses and checks one stored content
// object as OpenObject does, and returns its canonical JSON text, the bytes
// its object_hash is taken over. The cold archive stores this text. The caller
// must clear the result.
func OpenContent(cipher security.Cipher, stored StoredContent) ([]byte, error) {
	if stored.EncodedLength < 0 || stored.PlaintextLength < 0 {
		return nil, ErrIntegrity
	}
	return openContent(cipher, stored)
}

func OpenObject(cipher security.Cipher, stored StoredContent) (DecodedObject, error) {
	if stored.EncodedLength < 0 || stored.PlaintextLength < 0 {
		return DecodedObject{}, ErrIntegrity
	}
	plaintext, err := openContent(cipher, stored)
	if err != nil {
		return DecodedObject{}, err
	}
	defer clear(plaintext)
	var object DecodedObject
	if err := DecodeJSON(plaintext, &object); err != nil || object.SchemaVersion != SchemaVersion || object.Kind != stored.Kind {
		return DecodedObject{}, ErrIntegrity
	}
	return object, nil
}

func OpenBinary(cipher security.Cipher, stored StoredBinary) ([]byte, error) {
	return openBinaryWithDecoder(cipher, stored, &contentDecoder{})
}

func openBinaryWithDecoder(cipher security.Cipher, stored StoredBinary, decoder *contentDecoder) ([]byte, error) {
	aad, err := security.AAD("binary_object", hashHex(stored.Hash), stored.Compression)
	if err != nil {
		return nil, ErrIntegrity
	}
	encoded, err := cipher.Decrypt(aad, stored.DataEnc)
	if err != nil {
		return nil, ErrIntegrity
	}
	if stored.EncodedLength > 0 && int64(len(encoded)) != stored.EncodedLength {
		clear(encoded)
		return nil, ErrIntegrity
	}
	plaintext, err := decoder.decompress(stored.Compression, encoded, stored.PlaintextLength)
	clear(encoded)
	if err != nil || int64(len(plaintext)) != stored.PlaintextLength || !EqualHash(BinaryHash(plaintext), stored.Hash) {
		clear(plaintext)
		return nil, ErrIntegrity
	}
	return plaintext, nil
}

func decompress(compression string, encoded []byte, expectedLength int64) ([]byte, error) {
	return (&contentDecoder{}).decompress(compression, encoded, expectedLength)
}

// Like contentEncoder, the decoder belongs to one operation, never a global
// pool. Reusing it avoids allocating a new flate window for every verified hit.
type contentDecoder struct {
	reader       *gzip.Reader
	verifyBuffer []byte
}

func (decoder *contentDecoder) decompress(compression string, encoded []byte, expectedLength int64) ([]byte, error) {
	switch compression {
	case CompressionNone:
		return append([]byte(nil), encoded...), nil
	case CompressionZSTD, CompressionZSTDH1, CompressionZSTDJ1:
		if expectedLength < 0 || expectedLength > int64(int(^uint(0)>>1)) {
			return nil, ErrIntegrity
		}
		plaintext, err := bodycodec.Decode(encoded, compression, int(expectedLength))
		if err != nil {
			return nil, ErrIntegrity
		}
		return plaintext, nil
	case CompressionGZIP:
		var err error
		if decoder.reader == nil {
			decoder.reader, err = gzip.NewReader(bytes.NewReader(encoded))
		} else {
			err = decoder.reader.Reset(bytes.NewReader(encoded))
		}
		if err != nil {
			return nil, err
		}
		reader := decoder.reader
		limit := expectedLength + 1
		if limit <= 0 {
			limit = 1
		}
		plaintext, readErr := io.ReadAll(io.LimitReader(reader, limit))
		closeErr := reader.Close()
		if readErr != nil || closeErr != nil {
			return nil, errorsJoin(readErr, closeErr)
		}
		if int64(len(plaintext)) > expectedLength {
			return nil, ErrIntegrity
		}
		return plaintext, nil
	default:
		return nil, ErrIntegrity
	}
}

func errorsJoin(values ...error) error {
	for _, value := range values {
		if value != nil {
			return value
		}
	}
	return nil
}

// verify compares a stored stream against the already hashed canonical bytes.
// This is a complete byte comparison, not a metadata-only cache hit. Reading
// through EOF also validates checksums and rejects trailing plaintext.
func (decoder *contentDecoder) verify(compression string, encoded, expected []byte) error {
	switch compression {
	case CompressionNone:
		if !bytes.Equal(encoded, expected) {
			return ErrIntegrity
		}
		return nil
	case CompressionZSTD, CompressionZSTDH1, CompressionZSTDJ1:
		decoded, err := bodycodec.Decode(encoded, compression, len(expected))
		if err != nil {
			return ErrIntegrity
		}
		equal := bytes.Equal(decoded, expected)
		clear(decoded)
		if !equal {
			return ErrIntegrity
		}
		return nil
	case CompressionGZIP:
		var err error
		if decoder.reader == nil {
			decoder.reader, err = gzip.NewReader(bytes.NewReader(encoded))
		} else {
			err = decoder.reader.Reset(bytes.NewReader(encoded))
		}
		if err != nil {
			return ErrIntegrity
		}
		if decoder.verifyBuffer == nil {
			decoder.verifyBuffer = make([]byte, 32*1024)
		}
		defer clear(decoder.verifyBuffer)
		offset := 0
		for {
			n, readErr := decoder.reader.Read(decoder.verifyBuffer)
			if n > len(expected)-offset || !bytes.Equal(decoder.verifyBuffer[:n], expected[offset:offset+n]) {
				_ = decoder.reader.Close()
				return ErrIntegrity
			}
			offset += n
			if readErr != nil {
				closeErr := decoder.reader.Close()
				if readErr != io.EOF || closeErr != nil || offset != len(expected) {
					return ErrIntegrity
				}
				return nil
			}
		}
	default:
		return ErrIntegrity
	}
}

func verifyStoredEncoding(cipher security.Cipher, decoder *contentDecoder, aad []byte, data []byte, compression string, encodedLength int64, expected []byte) error {
	encoded, err := cipher.Decrypt(aad, data)
	if err != nil {
		return ErrIntegrity
	}
	defer clear(encoded)
	if encodedLength < 0 || (encodedLength > 0 && int64(len(encoded)) != encodedLength) {
		return ErrIntegrity
	}
	return decoder.verify(compression, encoded, expected)
}

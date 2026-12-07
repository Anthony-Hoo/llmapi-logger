// Package bodycodec adaptively compresses transient/raw evidence chunks,
// structured audit payloads, headers, and timelines before authenticated
// encryption and restores them for parser/query/archive readers.
package bodycodec

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"mime"
	"strings"
	"time"
)

const (
	CompressionNone   = "none"
	CompressionGZIP   = "gzip"
	CompressionZSTD   = "zstd"
	CompressionZSTDH1 = "zstd_h1"
	CompressionZSTDJ1 = "zstd_j1"
)

const (
	CompressionCodeNone   int16 = 0
	CompressionCodeGZIP   int16 = 1
	CompressionCodeZSTD   int16 = 2
	CompressionCodeZSTDH1 int16 = 3
	CompressionCodeZSTDJ1 int16 = 4
)

// CompressionCode maps a canonical compression name to its compact int16 code.
func CompressionCode(comp string) (int16, error) {
	switch comp {
	case CompressionNone:
		return CompressionCodeNone, nil
	case CompressionGZIP:
		return CompressionCodeGZIP, nil
	case CompressionZSTD:
		return CompressionCodeZSTD, nil
	case CompressionZSTDH1:
		return CompressionCodeZSTDH1, nil
	case CompressionZSTDJ1:
		return CompressionCodeZSTDJ1, nil
	default:
		return 0, fmt.Errorf("bodycodec: unknown compression %q", comp)
	}
}

// CompressionName maps a compact int16 compression code to its canonical name.
func CompressionName(code int16) (string, error) {
	switch code {
	case CompressionCodeNone:
		return CompressionNone, nil
	case CompressionCodeGZIP:
		return CompressionGZIP, nil
	case CompressionCodeZSTD:
		return CompressionZSTD, nil
	case CompressionCodeZSTDH1:
		return CompressionZSTDH1, nil
	case CompressionCodeZSTDJ1:
		return CompressionZSTDJ1, nil
	default:
		return "", fmt.Errorf("bodycodec: unknown compression code %d", code)
	}
}

// IsKnownCompression reports whether comp is a supported compression identifier.
func IsKnownCompression(comp string) bool {
	_, err := CompressionCode(comp)
	return err == nil
}

func Encode(plaintext []byte, contentType string) (string, []byte, error) {
	encoder := &Encoder{}
	defer encoder.Release()
	return encoder.Encode(plaintext, contentType)
}

// Encoder reuses at most one gzip writer within one capture session. The zero
// value is ready to use. Callers serialize Encode/Release (Session uses its mu).
// It is deliberately not a global pool: Reset detaches output and creates an
// independent stream, but private flate buffers may retain plaintext until
// reuse or GC. Release drops those buffers; it does not promise secure erasure.
type Encoder struct{ writer *gzip.Writer }

func (encoder *Encoder) Release() {
	if encoder.writer != nil {
		encoder.writer.Reset(io.Discard)
		encoder.writer = nil
	}
}

func (encoder *Encoder) Encode(plaintext []byte, contentType string) (string, []byte, error) {
	if len(plaintext) < 128 || !compressible(contentType, plaintext) {
		return CompressionNone, append([]byte(nil), plaintext...), nil
	}
	var output bytes.Buffer
	if encoder.writer == nil {
		writer, err := gzip.NewWriterLevel(&output, gzip.BestSpeed)
		if err != nil {
			return "", nil, err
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
		return "", nil, err
	}
	if err := writer.Close(); err != nil {
		return "", nil, err
	}
	compressed := output.Bytes()
	if len(compressed)+32 >= len(plaintext) {
		clear(compressed)
		return CompressionNone, append([]byte(nil), plaintext...), nil
	}
	return CompressionGZIP, compressed, nil
}

// Decode restores plaintext compressed with any supported codec and verifies
// that the decoded byte count equals expectedLength exactly.
func Decode(encoded []byte, compression string, expectedLength int) ([]byte, error) {
	if expectedLength < 0 {
		return nil, errors.New("bodycodec: negative expected length")
	}
	switch compression {
	case CompressionNone:
		if len(encoded) != expectedLength {
			return nil, errors.New("bodycodec: uncompressed length mismatch")
		}
		return append([]byte(nil), encoded...), nil
	case CompressionGZIP:
		reader, err := gzip.NewReader(bytes.NewReader(encoded))
		if err != nil {
			return nil, fmt.Errorf("bodycodec: open gzip: %w", err)
		}
		plaintext, readErr := io.ReadAll(io.LimitReader(reader, int64(expectedLength)+1))
		closeErr := reader.Close()
		if readErr != nil || closeErr != nil {
			return nil, errors.Join(readErr, closeErr)
		}
		if len(plaintext) != expectedLength {
			return nil, errors.New("bodycodec: gzip length mismatch")
		}
		return plaintext, nil
	case CompressionZSTD, CompressionZSTDH1, CompressionZSTDJ1:
		return decodeZstdExact(encoded, compression, expectedLength)
	default:
		return nil, fmt.Errorf("bodycodec: unsupported compression %q", compression)
	}
}

// DecodeLimit restores plaintext compressed with any supported codec while
// enforcing a hard upper bound on decompressed output size.
func DecodeLimit(encoded []byte, compression string, maxLength int) ([]byte, error) {
	if maxLength < 0 {
		return nil, errors.New("bodycodec: negative max length")
	}
	switch compression {
	case CompressionNone:
		if len(encoded) > maxLength {
			return nil, errors.New("bodycodec: uncompressed payload exceeds limit")
		}
		return append([]byte(nil), encoded...), nil
	case CompressionGZIP:
		reader, err := gzip.NewReader(bytes.NewReader(encoded))
		if err != nil {
			return nil, fmt.Errorf("bodycodec: open gzip: %w", err)
		}
		plaintext, readErr := io.ReadAll(io.LimitReader(reader, int64(maxLength)+1))
		closeErr := reader.Close()
		if readErr != nil || closeErr != nil {
			return nil, errors.Join(readErr, closeErr)
		}
		if len(plaintext) > maxLength {
			return nil, errors.New("bodycodec: gzip payload exceeds limit")
		}
		return plaintext, nil
	case CompressionZSTD, CompressionZSTDH1, CompressionZSTDJ1:
		return decodeZstdLimit(encoded, compression, maxLength)
	default:
		return nil, fmt.Errorf("bodycodec: unsupported compression %q", compression)
	}
}

func compressible(contentType string, data []byte) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err == nil {
		mediaType = strings.ToLower(mediaType)
		if strings.HasPrefix(mediaType, "text/") || strings.Contains(mediaType, "json") || strings.Contains(mediaType, "xml") || strings.Contains(mediaType, "svg") {
			return true
		}
		if strings.HasPrefix(mediaType, "image/") || strings.HasPrefix(mediaType, "audio/") || strings.HasPrefix(mediaType, "video/") {
			return false
		}
		switch mediaType {
		case "application/zip", "application/gzip", "application/x-gzip", "application/zstd", "application/x-7z-compressed", "application/x-rar-compressed", "application/pdf":
			return false
		}
	}
	return !compressedMagic(data)
}

func compressedMagic(data []byte) bool {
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

package bodycodec

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"

	"github.com/klauspost/compress/zstd"
)

const (
	// zstdMinPlaintextBytes is the minimum payload size eligible for adaptive Zstd.
	zstdMinPlaintextBytes = 64
	// zstdMinSavingsBytes is the minimum byte savings required to keep Zstd output.
	zstdMinSavingsBytes = 12
	// zstdMaxFastDecodeSize bounds stateless DecodeAll memory; larger known-size
	// frames use a streaming LimitReader.
	zstdMaxFastDecodeSize = 64 << 20

	// Bounded window sizes prevent klauspost/compress/zstd from pre-allocating
	// multi-megabyte encoder history buffers per concurrent worker.
	zstdPlainWindowSize = 1 << 20 // 1 MiB
	zstdDictWindowSize  = 1 << 17 // 128 KiB
	zstdMaxConcurrency  = 4

	// DictIDHTTPHeadersV1 is the frozen RFC 8878 dictionary ID for zstd_h1.
	DictIDHTTPHeadersV1 uint32 = 0x4C484431 // "LHD1"
	// DictIDLLMJSONV1 is the frozen RFC 8878 dictionary ID for zstd_j1.
	DictIDLLMJSONV1 uint32 = 0x4C4A5331 // "LJS1"
)

//go:embed dicts/http_headers_v1.dict
var dictHTTPHeadersV1 []byte

//go:embed dicts/llm_json_v1.dict
var dictLLMJSONV1 []byte

type zstdCodecPair struct {
	once       sync.Once
	enc        *zstd.Encoder
	dec        *zstd.Decoder
	dictID     uint32
	dict       []byte
	windowSize int
	err        error
}

func zstdConcurrency() int {
	n := runtime.GOMAXPROCS(0)
	if n > zstdMaxConcurrency {
		n = zstdMaxConcurrency
	}
	if n < 1 {
		n = 1
	}
	return n
}

func (p *zstdCodecPair) init() error {
	p.once.Do(func() {
		conc := zstdConcurrency()
		win := p.windowSize
		if win <= 0 {
			win = zstdPlainWindowSize
		}
		encOpts := []zstd.EOption{
			zstd.WithEncoderLevel(zstd.SpeedDefault),
			zstd.WithLowerEncoderMem(true),
			zstd.WithWindowSize(win),
			zstd.WithEncoderConcurrency(conc),
			zstd.WithSingleSegment(true),
			zstd.WithEncoderCRC(false),
		}
		decOpts := []zstd.DOption{
			zstd.WithDecoderConcurrency(conc),
			zstd.WithDecoderLowmem(true),
			zstd.WithDecoderMaxMemory(zstdMaxFastDecodeSize),
		}
		if len(p.dict) > 0 {
			encOpts = append(encOpts, zstd.WithEncoderDict(p.dict))
			decOpts = append(decOpts, zstd.WithDecoderDicts(p.dict))
		}
		p.enc, p.err = zstd.NewWriter(nil, encOpts...)
		if p.err != nil {
			return
		}
		p.dec, p.err = zstd.NewReader(nil, decOpts...)
	})
	return p.err
}

var (
	zstdPlain = &zstdCodecPair{windowSize: zstdPlainWindowSize}
	zstdH1    = &zstdCodecPair{dictID: DictIDHTTPHeadersV1, dict: dictHTTPHeadersV1, windowSize: zstdDictWindowSize}
	zstdJ1    = &zstdCodecPair{dictID: DictIDLLMJSONV1, dict: dictLLMJSONV1, windowSize: zstdDictWindowSize}
)

func codecPairFor(compression string) (*zstdCodecPair, error) {
	switch compression {
	case CompressionZSTD:
		return zstdPlain, nil
	case CompressionZSTDH1:
		return zstdH1, nil
	case CompressionZSTDJ1:
		return zstdJ1, nil
	default:
		return nil, fmt.Errorf("bodycodec: unsupported zstd compression %q", compression)
	}
}

// EncodeAdaptive adaptively compresses raw with dictionary-less Zstd when
// len(raw) >= 64, the payload does not carry an already-compressed magic header,
// and Zstd saves at least 12 bytes. Otherwise it returns CompressionNone and a
// copy of raw.
func EncodeAdaptive(raw []byte) (string, []byte, error) {
	return encodeAdaptiveWithPair(raw, "", CompressionZSTD, zstdPlain)
}

// EncodeAdaptiveTyped is EncodeAdaptive with an HTTP Content-Type hint so
// already-compressed media types (such as image/png or application/pdf) skip
// compression immediately.
func EncodeAdaptiveTyped(raw []byte, contentType string) (string, []byte, error) {
	return encodeAdaptiveWithPair(raw, contentType, CompressionZSTD, zstdPlain)
}

// EncodeAdaptiveWithDict adaptively compresses raw using the requested Zstd
// profile (CompressionZSTD, CompressionZSTDH1, or CompressionZSTDJ1). Passing
// "" selects CompressionZSTD; passing CompressionNone returns an uncompressed
// copy. Payloads shorter than 64 bytes, already-compressed magic inputs, or
// payloads saving fewer than 12 bytes fall back to CompressionNone.
func EncodeAdaptiveWithDict(raw []byte, dictComp string) (string, []byte, error) {
	switch dictComp {
	case "", CompressionZSTD:
		return encodeAdaptiveWithPair(raw, "", CompressionZSTD, zstdPlain)
	case CompressionNone:
		return CompressionNone, append([]byte(nil), raw...), nil
	case CompressionZSTDH1:
		return encodeAdaptiveWithPair(raw, "", CompressionZSTDH1, zstdH1)
	case CompressionZSTDJ1:
		return encodeAdaptiveWithPair(raw, "", CompressionZSTDJ1, zstdJ1)
	default:
		return "", nil, fmt.Errorf("bodycodec: unsupported dictionary compression %q", dictComp)
	}
}

func encodeAdaptiveWithPair(raw []byte, contentType, comp string, pair *zstdCodecPair) (string, []byte, error) {
	if len(raw) < zstdMinPlaintextBytes {
		return CompressionNone, append([]byte(nil), raw...), nil
	}
	if contentType != "" {
		if !compressible(contentType, raw) {
			return CompressionNone, append([]byte(nil), raw...), nil
		}
	} else if compressedMagic(raw) {
		return CompressionNone, append([]byte(nil), raw...), nil
	}
	if err := pair.init(); err != nil {
		return "", nil, fmt.Errorf("bodycodec: init %s encoder: %w", comp, err)
	}
	dstCap := len(raw)
	if dstCap > 4096 {
		dstCap = dstCap/2 + 64
	}
	compressed := pair.enc.EncodeAll(raw, make([]byte, 0, dstCap))
	if len(compressed)+zstdMinSavingsBytes > len(raw) {
		clear(compressed)
		return CompressionNone, append([]byte(nil), raw...), nil
	}
	return comp, compressed, nil
}

func validateZstdHeader(encoded []byte, pair *zstdCodecPair) (zstd.Header, error) {
	if len(encoded) == 0 {
		return zstd.Header{}, errors.New("bodycodec: empty zstd frame")
	}
	var hdr zstd.Header
	if err := hdr.Decode(encoded); err != nil {
		return zstd.Header{}, fmt.Errorf("bodycodec: invalid zstd header: %w", err)
	}
	if hdr.Skippable {
		return zstd.Header{}, errors.New("bodycodec: unexpected skippable zstd frame")
	}
	if hdr.DictionaryID != 0 {
		if pair.dictID == 0 || hdr.DictionaryID != pair.dictID {
			return zstd.Header{}, fmt.Errorf("bodycodec: zstd dictionary id mismatch (%#x)", hdr.DictionaryID)
		}
	}
	return hdr, nil
}

func decodeZstdExact(encoded []byte, compression string, expectedLength int) ([]byte, error) {
	pair, err := codecPairFor(compression)
	if err != nil {
		return nil, err
	}
	if err := pair.init(); err != nil {
		return nil, fmt.Errorf("bodycodec: init %s decoder: %w", compression, err)
	}
	hdr, err := validateZstdHeader(encoded, pair)
	if err != nil {
		return nil, err
	}
	if hdr.HasFCS && hdr.FrameContentSize != uint64(expectedLength) {
		return nil, errors.New("bodycodec: zstd length mismatch")
	}
	if expectedLength <= zstdMaxFastDecodeSize {
		dst := make([]byte, 0, expectedLength)
		plaintext, err := pair.dec.DecodeAll(encoded, dst)
		if err != nil {
			clear(plaintext)
			return nil, fmt.Errorf("bodycodec: decode %s: %w", compression, err)
		}
		if len(plaintext) != expectedLength {
			clear(plaintext)
			return nil, errors.New("bodycodec: zstd length mismatch")
		}
		return plaintext, nil
	}
	return decodeZstdStream(encoded, pair, expectedLength, true)
}

func decodeZstdLimit(encoded []byte, compression string, maxLength int) ([]byte, error) {
	pair, err := codecPairFor(compression)
	if err != nil {
		return nil, err
	}
	if err := pair.init(); err != nil {
		return nil, fmt.Errorf("bodycodec: init %s decoder: %w", compression, err)
	}
	hdr, err := validateZstdHeader(encoded, pair)
	if err != nil {
		return nil, err
	}
	if hdr.HasFCS && hdr.FrameContentSize > uint64(maxLength) {
		return nil, errors.New("bodycodec: zstd payload exceeds limit")
	}
	if maxLength <= zstdMaxFastDecodeSize {
		var dst []byte
		if hdr.HasFCS {
			dst = make([]byte, 0, int(hdr.FrameContentSize))
		}
		plaintext, err := pair.dec.DecodeAll(encoded, dst)
		if err != nil {
			clear(plaintext)
			return nil, fmt.Errorf("bodycodec: decode %s: %w", compression, err)
		}
		if len(plaintext) > maxLength {
			clear(plaintext)
			return nil, errors.New("bodycodec: zstd payload exceeds limit")
		}
		return plaintext, nil
	}
	return decodeZstdStream(encoded, pair, maxLength, false)
}

func decodeZstdStream(encoded []byte, pair *zstdCodecPair, limit int, exact bool) ([]byte, error) {
	opts := []zstd.DOption{zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true)}
	if len(pair.dict) > 0 {
		opts = append(opts, zstd.WithDecoderDicts(pair.dict))
	}
	reader, err := zstd.NewReader(bytes.NewReader(encoded), opts...)
	if err != nil {
		return nil, fmt.Errorf("bodycodec: open zstd stream: %w", err)
	}
	defer reader.Close()
	plaintext, err := io.ReadAll(io.LimitReader(reader, int64(limit)+1))
	if err != nil {
		clear(plaintext)
		return nil, fmt.Errorf("bodycodec: read zstd stream: %w", err)
	}
	if exact {
		if len(plaintext) != limit {
			clear(plaintext)
			return nil, errors.New("bodycodec: zstd length mismatch")
		}
	} else if len(plaintext) > limit {
		clear(plaintext)
		return nil, errors.New("bodycodec: zstd payload exceeds limit")
	}
	return plaintext, nil
}

package captureblock

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"llmapi-logger/internal/bodycodec"
	"llmapi-logger/internal/headerblock"
	"llmapi-logger/internal/security"
)

const (
	sealedVersion    = 0x01
	timelinesVersion = 0x01

	sealedAADPurpose    = "capture_sealed_v3"
	timelineAADPurpose  = "capture_timeline_v3"
	timelinesAADPurpose = "capture_timelines_v3"
)

var (
	sealedMagic    = [4]byte{'L', 'L', 'C', 'S'}
	timelinesMagic = [4]byte{'L', 'L', 'C', 'T'}
)

// StageTimeline pairs a stage name with its encoded streamtimeline bytes for
// multi-stage timeline bundling.
type StageTimeline struct {
	Stage string
	Raw   []byte
}

// SealedAAD builds the AES-GCM associated data for sealed_enc (headers + URI).
func SealedAAD(auditID, compression string) ([]byte, error) {
	if auditID == "" {
		return nil, errors.New("captureblock: empty audit id")
	}
	return security.AAD(auditID, sealedAADPurpose, compression)
}

// TimelineAAD builds the AES-GCM associated data for a single-stage timeline_enc.
func TimelineAAD(auditID, stage, compression string) ([]byte, error) {
	if auditID == "" {
		return nil, errors.New("captureblock: empty audit id")
	}
	if _, ok := headerblock.StageCode(stage); !ok {
		return nil, fmt.Errorf("captureblock: unknown timeline stage %q", stage)
	}
	return security.AAD(auditID, timelineAADPurpose, stage, compression)
}

// TimelinesAAD builds the AES-GCM associated data for a bundled timeline_enc.
func TimelinesAAD(auditID, compression string) ([]byte, error) {
	if auditID == "" {
		return nil, errors.New("captureblock: empty audit id")
	}
	return security.AAD(auditID, timelinesAADPurpose, compression)
}

// EncodeHeadersAndURI packs the optional raw request URI and canonical header
// stages into one LLCS v1 plaintext buffer.
func EncodeHeadersAndURI(requestURI []byte, stages []headerblock.Stage) ([]byte, error) {
	headerPlain, err := headerblock.Encode(stages)
	if err != nil {
		return nil, err
	}
	defer clear(headerPlain)

	var flags byte
	uriLen := 0
	if requestURI != nil {
		flags |= 1 << 0
		uriLen = len(requestURI)
	}
	total := len(sealedMagic) + 2 + binary.MaxVarintLen64 + uriLen + len(headerPlain)
	if len(sealedMagic)+2+uriLen+len(headerPlain) > MaxPlaintextLength {
		return nil, errors.New("captureblock: sealed plaintext exceeds limit")
	}
	buf := make([]byte, 0, total)
	buf = append(buf, sealedMagic[:]...)
	buf = append(buf, sealedVersion, flags)
	if requestURI != nil {
		buf = binary.AppendUvarint(buf, uint64(len(requestURI)))
		buf = append(buf, requestURI...)
	}
	buf = append(buf, headerPlain...)
	if len(buf) > MaxPlaintextLength {
		clear(buf)
		return nil, errors.New("captureblock: sealed plaintext exceeds limit")
	}
	return buf, nil
}

// DecodeHeadersAndURI strictly parses an LLCS v1 plaintext back into the raw
// request URI (nil if absent) and decoded header stages.
func DecodeHeadersAndURI(plaintext []byte) (requestURI []byte, stages []headerblock.Stage, err error) {
	if len(plaintext) > MaxPlaintextLength {
		return nil, nil, fmt.Errorf("%w: sealed plaintext exceeds limit", ErrIntegrity)
	}
	if len(plaintext) < len(sealedMagic)+2 || !bytes.Equal(plaintext[:len(sealedMagic)], sealedMagic[:]) {
		return nil, nil, fmt.Errorf("%w: missing sealed magic", ErrIntegrity)
	}
	if plaintext[len(sealedMagic)] != sealedVersion {
		return nil, nil, fmt.Errorf("%w: unsupported sealed version", ErrIntegrity)
	}
	flags := plaintext[len(sealedMagic)+1]
	if flags&0xFE != 0 {
		return nil, nil, fmt.Errorf("%w: reserved sealed flags set", ErrIntegrity)
	}
	rest := plaintext[len(sealedMagic)+2:]
	if flags&(1<<0) != 0 {
		uriLen, n := binary.Uvarint(rest)
		if n <= 0 || uriLen > uint64(len(rest)-n) {
			return nil, nil, fmt.Errorf("%w: invalid request uri length", ErrIntegrity)
		}
		rest = rest[n:]
		uri := bytes.Clone(rest[:uriLen])
		if uri == nil {
			uri = []byte{}
		}
		requestURI = uri
		rest = rest[uriLen:]
	}
	stages, err = headerblock.Decode(rest)
	if err != nil {
		clear(requestURI)
		return nil, nil, fmt.Errorf("%w: invalid header payload", ErrIntegrity)
	}
	return requestURI, stages, nil
}

// SealHeadersAndURI encodes requestURI and all captured stage headers/trailers
// into one plaintext, compresses it with zstd_h1 (adaptive fallback to none),
// and seals it with a single AES-256-GCM operation.
func SealHeadersAndURI(c security.Cipher, auditID string, requestURI []byte, stages []headerblock.Stage) (compCode int16, plaintextLen int32, enc []byte, err error) {
	if c == nil {
		return 0, 0, nil, errors.New("captureblock: nil cipher")
	}
	plaintext, err := EncodeHeadersAndURI(requestURI, stages)
	if err != nil {
		return 0, 0, nil, err
	}
	defer clear(plaintext)

	compName, encoded, err := bodycodec.EncodeAdaptiveWithDict(plaintext, bodycodec.CompressionZSTDH1)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("captureblock: compress headers: %w", err)
	}
	defer clear(encoded)

	code, err := bodycodec.CompressionCode(compName)
	if err != nil {
		return 0, 0, nil, err
	}
	aad, err := SealedAAD(auditID, compName)
	if err != nil {
		return 0, 0, nil, err
	}
	enc, err = c.Encrypt(aad, encoded)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("captureblock: encrypt headers: %w", err)
	}
	return code, int32(len(plaintext)), enc, nil
}

// OpenHeadersAndURI authenticates, decrypts, decompresses, and strictly
// decodes sealed_enc back into requestURI and headerblock stages.
func OpenHeadersAndURI(c security.Cipher, auditID string, compCode int16, plaintextLen int32, enc []byte) (requestURI []byte, stages []headerblock.Stage, err error) {
	if c == nil {
		return nil, nil, errors.New("captureblock: nil cipher")
	}
	if plaintextLen < 0 || int(plaintextLen) > MaxPlaintextLength {
		return nil, nil, fmt.Errorf("%w: invalid sealed length", ErrIntegrity)
	}
	compName, err := bodycodec.CompressionName(compCode)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: unknown sealed compression", ErrIntegrity)
	}
	aad, err := SealedAAD(auditID, compName)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrIntegrity, err)
	}
	encoded, err := c.Decrypt(aad, enc)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: sealed block authentication failed", ErrIntegrity)
	}
	defer clear(encoded)

	plaintext, err := bodycodec.Decode(encoded, compName, int(plaintextLen))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: sealed block decompress failed", ErrIntegrity)
	}
	defer clear(plaintext)

	return DecodeHeadersAndURI(plaintext)
}

// SealTimeline compresses one stage's raw streamtimeline bytes with adaptive
// Zstd and seals them with an independent AES-256-GCM operation so timeline
// readers never need to decrypt headers or URI.
func SealTimeline(c security.Cipher, auditID, stage string, rawTimeline []byte) (compCode int16, plaintextLen int32, enc []byte, err error) {
	if c == nil {
		return 0, 0, nil, errors.New("captureblock: nil cipher")
	}
	if len(rawTimeline) > MaxPlaintextLength {
		return 0, 0, nil, errors.New("captureblock: timeline exceeds plaintext limit")
	}
	compName, encoded, err := bodycodec.EncodeAdaptive(rawTimeline)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("captureblock: compress timeline: %w", err)
	}
	defer clear(encoded)

	code, err := bodycodec.CompressionCode(compName)
	if err != nil {
		return 0, 0, nil, err
	}
	aad, err := TimelineAAD(auditID, stage, compName)
	if err != nil {
		return 0, 0, nil, err
	}
	enc, err = c.Encrypt(aad, encoded)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("captureblock: encrypt timeline: %w", err)
	}
	return code, int32(len(rawTimeline)), enc, nil
}

// OpenTimeline authenticates, decrypts, and decompresses a single-stage
// timeline_enc without touching headers or URI.
func OpenTimeline(c security.Cipher, auditID, stage string, compCode int16, plaintextLen int32, enc []byte) ([]byte, error) {
	if c == nil {
		return nil, errors.New("captureblock: nil cipher")
	}
	if plaintextLen < 0 || int(plaintextLen) > MaxPlaintextLength {
		return nil, fmt.Errorf("%w: invalid timeline length", ErrIntegrity)
	}
	compName, err := bodycodec.CompressionName(compCode)
	if err != nil {
		return nil, fmt.Errorf("%w: unknown timeline compression", ErrIntegrity)
	}
	aad, err := TimelineAAD(auditID, stage, compName)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIntegrity, err)
	}
	encoded, err := c.Decrypt(aad, enc)
	if err != nil {
		return nil, fmt.Errorf("%w: timeline authentication failed", ErrIntegrity)
	}
	defer clear(encoded)

	plaintext, err := bodycodec.Decode(encoded, compName, int(plaintextLen))
	if err != nil {
		return nil, fmt.Errorf("%w: timeline decompress failed", ErrIntegrity)
	}
	return plaintext, nil
}

// SealTimelines bundles 1..4 stage timelines into a single independently sealed
// timeline_enc column (useful when an audit observes divergent response
// timelines). Timelines must be in strictly increasing stage order.
func SealTimelines(c security.Cipher, auditID string, timelines []StageTimeline) (compCode int16, plaintextLen int32, enc []byte, err error) {
	if c == nil {
		return 0, 0, nil, errors.New("captureblock: nil cipher")
	}
	if len(timelines) == 0 || len(timelines) > 4 {
		return 0, 0, nil, errors.New("captureblock: timeline bundle requires 1 to 4 stages")
	}
	total := len(timelinesMagic) + 2
	prev := byte(0)
	for _, tl := range timelines {
		code, ok := headerblock.StageCode(tl.Stage)
		if !ok || code <= prev {
			return 0, 0, nil, errors.New("captureblock: timelines must be valid and strictly increasing")
		}
		prev = code
		total += 1 + binary.MaxVarintLen64 + len(tl.Raw)
		if total > MaxPlaintextLength {
			return 0, 0, nil, errors.New("captureblock: timeline bundle exceeds limit")
		}
	}
	plaintext := make([]byte, 0, total)
	plaintext = append(plaintext, timelinesMagic[:]...)
	plaintext = append(plaintext, timelinesVersion, byte(len(timelines)))
	for _, tl := range timelines {
		code, _ := headerblock.StageCode(tl.Stage)
		plaintext = append(plaintext, code)
		plaintext = binary.AppendUvarint(plaintext, uint64(len(tl.Raw)))
		plaintext = append(plaintext, tl.Raw...)
	}
	defer clear(plaintext)
	if len(plaintext) > MaxPlaintextLength {
		return 0, 0, nil, errors.New("captureblock: timeline bundle exceeds limit")
	}

	compName, encoded, err := bodycodec.EncodeAdaptive(plaintext)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("captureblock: compress timeline bundle: %w", err)
	}
	defer clear(encoded)

	code, err := bodycodec.CompressionCode(compName)
	if err != nil {
		return 0, 0, nil, err
	}
	aad, err := TimelinesAAD(auditID, compName)
	if err != nil {
		return 0, 0, nil, err
	}
	enc, err = c.Encrypt(aad, encoded)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("captureblock: encrypt timeline bundle: %w", err)
	}
	return code, int32(len(plaintext)), enc, nil
}

// OpenTimelines authenticates, decrypts, decompresses, and parses a bundled
// timeline_enc without touching headers or URI.
func OpenTimelines(c security.Cipher, auditID string, compCode int16, plaintextLen int32, enc []byte) ([]StageTimeline, error) {
	if c == nil {
		return nil, errors.New("captureblock: nil cipher")
	}
	if plaintextLen < 0 || int(plaintextLen) > MaxPlaintextLength {
		return nil, fmt.Errorf("%w: invalid timeline bundle length", ErrIntegrity)
	}
	compName, err := bodycodec.CompressionName(compCode)
	if err != nil {
		return nil, fmt.Errorf("%w: unknown timeline bundle compression", ErrIntegrity)
	}
	aad, err := TimelinesAAD(auditID, compName)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIntegrity, err)
	}
	encoded, err := c.Decrypt(aad, enc)
	if err != nil {
		return nil, fmt.Errorf("%w: timeline bundle authentication failed", ErrIntegrity)
	}
	defer clear(encoded)

	plaintext, err := bodycodec.Decode(encoded, compName, int(plaintextLen))
	if err != nil {
		return nil, fmt.Errorf("%w: timeline bundle decompress failed", ErrIntegrity)
	}
	defer clear(plaintext)

	if len(plaintext) < len(timelinesMagic)+2 || !bytes.Equal(plaintext[:len(timelinesMagic)], timelinesMagic[:]) {
		return nil, fmt.Errorf("%w: missing timeline bundle magic", ErrIntegrity)
	}
	if plaintext[len(timelinesMagic)] != timelinesVersion {
		return nil, fmt.Errorf("%w: unsupported timeline bundle version", ErrIntegrity)
	}
	count := plaintext[len(timelinesMagic)+1]
	if count == 0 || count > 4 {
		return nil, fmt.Errorf("%w: invalid timeline bundle count", ErrIntegrity)
	}
	rest := plaintext[len(timelinesMagic)+2:]
	out := make([]StageTimeline, 0, count)
	prev := byte(0)
	for i := 0; i < int(count); i++ {
		if len(rest) < 1 {
			return nil, fmt.Errorf("%w: truncated timeline bundle", ErrIntegrity)
		}
		code := rest[0]
		rest = rest[1:]
		stageName, ok := stageNameForCode(code)
		if !ok || code <= prev {
			return nil, fmt.Errorf("%w: invalid timeline bundle stage order", ErrIntegrity)
		}
		prev = code
		n, consumed := binary.Uvarint(rest)
		if consumed <= 0 || n > uint64(len(rest)-consumed) {
			return nil, fmt.Errorf("%w: invalid timeline bundle entry length", ErrIntegrity)
		}
		rest = rest[consumed:]
		raw := bytes.Clone(rest[:n])
		if raw == nil {
			raw = []byte{}
		}
		rest = rest[n:]
		out = append(out, StageTimeline{Stage: stageName, Raw: raw})
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: trailing bytes in timeline bundle", ErrIntegrity)
	}
	return out, nil
}

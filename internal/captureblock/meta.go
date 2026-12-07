// Package captureblock encodes and seals capture version 3 audit metadata,
// headers+URI, and stream timelines into compact single-row blocks.
//
// It intentionally separates unencrypted operational metadata (meta_bin,
// decoded directly by storage readers without holding a cipher) from
// authenticated-encrypted sensitive headers/URI (sealed_enc, compressed with
// zstd_h1) and independently sealed SSE stream timelines (timeline_enc, so
// timeline queries never decrypt headers).
package captureblock

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"llmapi-logger/internal/bodycodec"
	"llmapi-logger/internal/headerblock"
	"llmapi-logger/internal/storage"
)

const (
	metaVersion = 0x01
	// MaxMetaLength bounds the unencrypted meta_bin payload of one audit.
	MaxMetaLength = 1 << 20
	// maxInternedStrings bounds the string table inside meta_bin.
	maxInternedStrings = 256
	// MaxPlaintextLength bounds sealed header+URI and timeline plaintexts.
	MaxPlaintextLength = headerblock.MaxPlaintextLength
)

var metaMagic = [4]byte{'L', 'L', 'C', 'M'}

// ErrIntegrity reports malformed, truncated, non-canonical, or unauthenticated
// capture block data. Error messages never contain header/URI/body values.
var ErrIntegrity = errors.New("captureblock: integrity failure")

// Meta holds the unencrypted per-audit operational metadata stored in
// audit_capture_blocks.meta_bin: all observed stages, body stream aggregates,
// and stream timeline metadata (without ciphertext).
type Meta struct {
	Stages    []StageMeta
	Bodies    []storage.BodyStream
	Timelines []TimelineMeta
}

// StageMeta is one observed HTTP stage together with its v2/v3 content header
// projections.
type StageMeta struct {
	Stage           string
	State           string
	Proto           string
	Method          string
	Host            string
	StatusCode      *int
	ContentLength   *int64
	StartedAtNS     int64
	EndedAtNS       *int64
	ErrorCode       *string
	ContentType     *string
	ContentEncoding *string
}

// FromHTTPStage constructs a StageMeta from storage.HTTPStage and optional
// content header projections.
func FromHTTPStage(stage storage.HTTPStage, contentType, contentEncoding *string) StageMeta {
	return StageMeta{
		Stage:           stage.Stage,
		State:           stage.State,
		Proto:           stage.Proto,
		Method:          stage.Method,
		Host:            stage.Host,
		StatusCode:      cloneIntPtr(stage.StatusCode),
		ContentLength:   cloneInt64Ptr(stage.ContentLength),
		StartedAtNS:     stage.StartedAtNS,
		EndedAtNS:       cloneInt64Ptr(stage.EndedAtNS),
		ErrorCode:       cloneStringPtr(stage.ErrorCode),
		ContentType:     cloneStringPtr(contentType),
		ContentEncoding: cloneStringPtr(contentEncoding),
	}
}

// ToHTTPStage converts a StageMeta back into a storage.HTTPStage for auditID.
func (m StageMeta) ToHTTPStage(auditID string) storage.HTTPStage {
	return storage.HTTPStage{
		AuditID:       auditID,
		Stage:         m.Stage,
		State:         m.State,
		Proto:         m.Proto,
		Method:        m.Method,
		Host:          m.Host,
		StatusCode:    cloneIntPtr(m.StatusCode),
		ContentLength: cloneInt64Ptr(m.ContentLength),
		StartedAtNS:   m.StartedAtNS,
		EndedAtNS:     cloneInt64Ptr(m.EndedAtNS),
		ErrorCode:     cloneStringPtr(m.ErrorCode),
	}
}

// TimelineMeta stores the non-secret metadata of one stage's SSE timeline so
// storage readers can inspect event counts/timestamps without decrypting
// timeline_enc or headers.
type TimelineMeta struct {
	Stage           string
	EventCount      int64
	FirstEventAtNS  *int64
	LastEventAtNS   *int64
	Complete        bool
	Compression     string
	PlaintextLength int64
}

// BodyRetentionUpdate updates the mutable retention fields of one body stream
// inside meta_bin when raw chunks are released or kept.
type BodyRetentionUpdate struct {
	RetentionState string
	StoredLength   int64
	ChunkCount     int64
}

const (
	stageStateNotStarted byte = 0
	stageStateStreaming  byte = 1
	stageStateComplete   byte = 2
	stageStatePartial    byte = 3
	stageStateCustom     byte = 7

	retentionPending  byte = 0
	retentionMetadata byte = 1
	retentionFull     byte = 2
	retentionCustom   byte = 3
)

func encodeStageState(state string) (byte, bool) {
	switch state {
	case storage.StageStateNotStarted:
		return stageStateNotStarted, true
	case storage.StageStateStreaming:
		return stageStateStreaming, true
	case storage.StageStateComplete:
		return stageStateComplete, true
	case storage.StageStatePartial:
		return stageStatePartial, true
	default:
		return stageStateCustom, false
	}
}

func decodeStageState(code byte) (string, bool) {
	switch code {
	case stageStateNotStarted:
		return storage.StageStateNotStarted, true
	case stageStateStreaming:
		return storage.StageStateStreaming, true
	case stageStateComplete:
		return storage.StageStateComplete, true
	case stageStatePartial:
		return storage.StageStatePartial, true
	default:
		return "", false
	}
}

func encodeRetentionState(state string) (byte, bool) {
	switch state {
	case storage.RetentionPending:
		return retentionPending, true
	case storage.RetentionMetadata:
		return retentionMetadata, true
	case storage.RetentionFull:
		return retentionFull, true
	default:
		return retentionCustom, false
	}
}

func decodeRetentionState(code byte) (string, bool) {
	switch code {
	case retentionPending:
		return storage.RetentionPending, true
	case retentionMetadata:
		return storage.RetentionMetadata, true
	case retentionFull:
		return storage.RetentionFull, true
	default:
		return "", false
	}
}

var stageNamesByCode = [5]string{
	"",
	storage.StageRequestReceived,
	storage.StageRequestSent,
	storage.StageResponseReceived,
	storage.StageResponseSent,
}

func stageNameForCode(code byte) (string, bool) {
	if code < 1 || int(code) >= len(stageNamesByCode) {
		return "", false
	}
	return stageNamesByCode[code], true
}

type stringInterner struct {
	list  []string
	index map[string]uint64
}

func (s *stringInterner) add(val string) uint64 {
	if val == "" {
		return 0
	}
	if idx, ok := s.index[val]; ok {
		return idx
	}
	if s.index == nil {
		s.index = make(map[string]uint64, 8)
	}
	s.list = append(s.list, val)
	idx := uint64(len(s.list))
	s.index[val] = idx
	return idx
}

func (s *stringInterner) addPtr(val *string) uint64 {
	if val == nil {
		return 0
	}
	return s.add(*val)
}

// EncodeMeta encodes Meta into the compact binary meta_bin format using
// startedAtNS (audit_records.started_at_ns) as the timestamp delta anchor.
// Stages, Bodies, and Timelines must each be in strictly increasing stage order.
func EncodeMeta(startedAtNS int64, meta Meta) ([]byte, error) {
	if len(meta.Stages) > 4 || len(meta.Bodies) > 4 || len(meta.Timelines) > 4 {
		return nil, errors.New("captureblock: section exceeds 4 stages")
	}
	var intern stringInterner
	// Pre-intern all strings in deterministic order so the string table comes
	// first in the wire format and can be decoded in one sequential pass.
	prevStage := byte(0)
	for _, st := range meta.Stages {
		code, ok := headerblock.StageCode(st.Stage)
		if !ok {
			return nil, fmt.Errorf("captureblock: unknown stage %q", st.Stage)
		}
		if code <= prevStage {
			return nil, errors.New("captureblock: stages must be strictly increasing")
		}
		prevStage = code
		intern.add(st.Proto)
		intern.add(st.Method)
		intern.add(st.Host)
		if _, known := encodeStageState(st.State); !known {
			intern.add(st.State)
		}
		intern.addPtr(st.ErrorCode)
		intern.addPtr(st.ContentType)
		intern.addPtr(st.ContentEncoding)
	}

	// Track owning hashes by stage code so merged stages omit duplicate 32B hashes.
	bodyHashByCode := make(map[byte][]byte, len(meta.Bodies))
	prevBody := byte(0)
	for _, b := range meta.Bodies {
		code, ok := headerblock.StageCode(b.Stage)
		if !ok {
			return nil, fmt.Errorf("captureblock: unknown body stage %q", b.Stage)
		}
		if code <= prevBody {
			return nil, errors.New("captureblock: bodies must be strictly increasing")
		}
		prevBody = code
		srcStage := b.SourceStage
		if srcStage == "" {
			srcStage = b.Stage
		}
		if _, ok := headerblock.StageCode(srcStage); !ok {
			return nil, fmt.Errorf("captureblock: unknown body source stage %q", srcStage)
		}
		if b.ObservedLength < 0 || b.StoredLength < 0 || b.ChunkCount < 0 || b.StreamEventCount < 0 {
			return nil, errors.New("captureblock: negative body length or count")
		}
		if len(b.SHA256) != 0 && len(b.SHA256) != 32 {
			return nil, fmt.Errorf("captureblock: invalid body sha256 length %d", len(b.SHA256))
		}
		if len(b.SHA256) == 32 {
			bodyHashByCode[code] = b.SHA256
		}
		if _, known := encodeStageState(b.State); !known {
			intern.add(b.State)
		}
		if _, known := encodeRetentionState(b.RetentionState); !known {
			intern.add(b.RetentionState)
		}
		intern.addPtr(b.ErrorCode)
	}

	prevTL := byte(0)
	for _, tl := range meta.Timelines {
		code, ok := headerblock.StageCode(tl.Stage)
		if !ok {
			return nil, fmt.Errorf("captureblock: unknown timeline stage %q", tl.Stage)
		}
		if code <= prevTL {
			return nil, errors.New("captureblock: timelines must be strictly increasing")
		}
		prevTL = code
		if tl.EventCount < 0 || tl.PlaintextLength < 0 {
			return nil, errors.New("captureblock: negative timeline count or length")
		}
		comp := tl.Compression
		if comp == "" {
			comp = bodycodec.CompressionNone
		}
		if _, err := bodycodec.CompressionCode(comp); err != nil {
			return nil, fmt.Errorf("captureblock: timeline compression: %w", err)
		}
	}

	if len(intern.list) > maxInternedStrings {
		return nil, errors.New("captureblock: string table exceeds limit")
	}

	buf := make([]byte, 0, 256)
	buf = append(buf, metaMagic[:]...)
	buf = append(buf, metaVersion)

	// String table.
	buf = binary.AppendUvarint(buf, uint64(len(intern.list)))
	for _, s := range intern.list {
		buf = binary.AppendUvarint(buf, uint64(len(s)))
		buf = append(buf, s...)
	}

	// Stages section.
	buf = append(buf, byte(len(meta.Stages)))
	for _, st := range meta.Stages {
		stageCode, _ := headerblock.StageCode(st.Stage)
		stateCode, knownState := encodeStageState(st.State)
		hdr := (stageCode & 0x07) | ((stateCode & 0x07) << 3)
		if st.StatusCode != nil {
			hdr |= 1 << 6
		}
		if st.ContentLength != nil {
			hdr |= 1 << 7
		}
		var flags2 byte
		if st.EndedAtNS != nil {
			flags2 |= 1 << 0
		}
		if st.ErrorCode != nil {
			flags2 |= 1 << 1
		}
		if st.ContentType != nil {
			flags2 |= 1 << 2
		}
		if st.ContentEncoding != nil {
			flags2 |= 1 << 3
		}
		buf = append(buf, hdr, flags2)
		buf = binary.AppendUvarint(buf, intern.add(st.Proto))
		buf = binary.AppendUvarint(buf, intern.add(st.Method))
		buf = binary.AppendUvarint(buf, intern.add(st.Host))
		if !knownState {
			buf = binary.AppendUvarint(buf, intern.add(st.State))
		}
		if st.StatusCode != nil {
			buf = binary.AppendVarint(buf, int64(*st.StatusCode))
		}
		if st.ContentLength != nil {
			buf = binary.AppendVarint(buf, *st.ContentLength)
		}
		buf = binary.AppendVarint(buf, st.StartedAtNS-startedAtNS)
		if st.EndedAtNS != nil {
			buf = binary.AppendVarint(buf, *st.EndedAtNS-st.StartedAtNS)
		}
		if st.ErrorCode != nil {
			buf = binary.AppendUvarint(buf, intern.addPtr(st.ErrorCode))
		}
		if st.ContentType != nil {
			buf = binary.AppendUvarint(buf, intern.addPtr(st.ContentType))
		}
		if st.ContentEncoding != nil {
			buf = binary.AppendUvarint(buf, intern.addPtr(st.ContentEncoding))
		}
	}

	// Bodies section.
	buf = append(buf, byte(len(meta.Bodies)))
	for _, b := range meta.Bodies {
		stageCode, _ := headerblock.StageCode(b.Stage)
		srcStage := b.SourceStage
		if srcStage == "" {
			srcStage = b.Stage
		}
		srcCode, _ := headerblock.StageCode(srcStage)
		stateCode, knownState := encodeStageState(b.State)
		retCode, knownRet := encodeRetentionState(b.RetentionState)

		var hdr byte = (stageCode & 0x07) | ((srcCode & 0x07) << 3)
		if knownState {
			hdr |= (stateCode & 0x03) << 6
		}

		sameHashAsSource := false
		if len(b.SHA256) == 32 && srcCode != stageCode {
			if srcHash, ok := bodyHashByCode[srcCode]; ok && bytes.Equal(srcHash, b.SHA256) {
				sameHashAsSource = true
			}
		}

		var flags1 byte = retCode & 0x03
		if b.HashComplete {
			flags1 |= 1 << 2
		}
		if b.EOFSeen {
			flags1 |= 1 << 3
		}
		if b.StreamTimelineComplete {
			flags1 |= 1 << 4
		}
		if len(b.SHA256) == 32 {
			flags1 |= 1 << 5
		}
		if sameHashAsSource {
			flags1 |= 1 << 6
		}
		if !knownState {
			flags1 |= 1 << 7
		}

		var flags2 byte
		if b.FirstObservedAtNS != nil {
			flags2 |= 1 << 0
		}
		if b.LastObservedAtNS != nil {
			flags2 |= 1 << 1
		}
		if b.ErrorCode != nil {
			flags2 |= 1 << 2
		}
		if b.StoredLength != b.ObservedLength {
			flags2 |= 1 << 3
		}
		if b.ChunkCount != 0 {
			flags2 |= 1 << 4
		}
		if b.StreamEventCount != 0 {
			flags2 |= 1 << 5
		}

		buf = append(buf, hdr, flags1, flags2)
		buf = binary.AppendUvarint(buf, uint64(b.ObservedLength))
		if b.StoredLength != b.ObservedLength {
			buf = binary.AppendUvarint(buf, uint64(b.StoredLength))
		}
		if len(b.SHA256) == 32 && !sameHashAsSource {
			buf = append(buf, b.SHA256...)
		}
		if b.FirstObservedAtNS != nil {
			buf = binary.AppendVarint(buf, *b.FirstObservedAtNS-startedAtNS)
		}
		if b.LastObservedAtNS != nil {
			base := startedAtNS
			if b.FirstObservedAtNS != nil {
				base = *b.FirstObservedAtNS
			}
			buf = binary.AppendVarint(buf, *b.LastObservedAtNS-base)
		}
		if b.ChunkCount != 0 {
			buf = binary.AppendUvarint(buf, uint64(b.ChunkCount))
		}
		if b.StreamEventCount != 0 {
			buf = binary.AppendUvarint(buf, uint64(b.StreamEventCount))
		}
		if b.ErrorCode != nil {
			buf = binary.AppendUvarint(buf, intern.addPtr(b.ErrorCode))
		}
		if !knownRet {
			buf = binary.AppendUvarint(buf, intern.add(b.RetentionState))
		}
		if !knownState {
			buf = binary.AppendUvarint(buf, intern.add(b.State))
		}
	}

	// Timelines section.
	buf = append(buf, byte(len(meta.Timelines)))
	for _, tl := range meta.Timelines {
		stageCode, _ := headerblock.StageCode(tl.Stage)
		comp := tl.Compression
		if comp == "" {
			comp = bodycodec.CompressionNone
		}
		compCode, _ := bodycodec.CompressionCode(comp)
		var hdr byte = (stageCode & 0x07) | (byte(compCode&0x07) << 3)
		if tl.Complete {
			hdr |= 1 << 6
		}
		var flags byte
		if tl.FirstEventAtNS != nil {
			flags |= 1 << 0
		}
		if tl.LastEventAtNS != nil {
			flags |= 1 << 1
		}
		buf = append(buf, hdr, flags)
		buf = binary.AppendUvarint(buf, uint64(tl.EventCount))
		buf = binary.AppendUvarint(buf, uint64(tl.PlaintextLength))
		if tl.FirstEventAtNS != nil {
			buf = binary.AppendVarint(buf, *tl.FirstEventAtNS-startedAtNS)
		}
		if tl.LastEventAtNS != nil {
			base := startedAtNS
			if tl.FirstEventAtNS != nil {
				base = *tl.FirstEventAtNS
			}
			buf = binary.AppendVarint(buf, *tl.LastEventAtNS-base)
		}
	}

	if len(buf) > MaxMetaLength {
		return nil, errors.New("captureblock: encoded meta exceeds limit")
	}
	return buf, nil
}

// DecodeMeta decodes meta_bin back into Meta, populating AuditID on body rows
// and reversing timestamp deltas relative to startedAtNS.
func DecodeMeta(auditID string, startedAtNS int64, data []byte) (Meta, error) {
	if len(data) > MaxMetaLength {
		return Meta{}, fmt.Errorf("%w: meta exceeds limit", ErrIntegrity)
	}
	if len(data) < len(metaMagic)+1 || !bytes.Equal(data[:len(metaMagic)], metaMagic[:]) {
		return Meta{}, fmt.Errorf("%w: missing meta magic", ErrIntegrity)
	}
	if data[len(metaMagic)] != metaVersion {
		return Meta{}, fmt.Errorf("%w: unsupported meta version", ErrIntegrity)
	}
	r := metaReader{data: data[len(metaMagic)+1:]}

	// String table.
	strCount, err := r.uvarint()
	if err != nil {
		return Meta{}, err
	}
	if strCount > maxInternedStrings {
		return Meta{}, fmt.Errorf("%w: string table count over limit", ErrIntegrity)
	}
	stringsTable := make([]string, strCount)
	for i := range stringsTable {
		n, err := r.uvarint()
		if err != nil {
			return Meta{}, err
		}
		raw, err := r.take(n)
		if err != nil {
			return Meta{}, err
		}
		stringsTable[i] = string(raw)
	}
	resolveStr := func(idx uint64) (string, error) {
		if idx == 0 {
			return "", nil
		}
		if idx > uint64(len(stringsTable)) {
			return "", fmt.Errorf("%w: string index out of bounds", ErrIntegrity)
		}
		return stringsTable[idx-1], nil
	}

	// Stages.
	stageCount, err := r.byte()
	if err != nil {
		return Meta{}, err
	}
	if stageCount > 4 {
		return Meta{}, fmt.Errorf("%w: stage count over 4", ErrIntegrity)
	}
	var stages []StageMeta
	if stageCount > 0 {
		stages = make([]StageMeta, 0, stageCount)
	}
	prevStage := byte(0)
	for i := 0; i < int(stageCount); i++ {
		hdr, err := r.byte()
		if err != nil {
			return Meta{}, err
		}
		flags2, err := r.byte()
		if err != nil {
			return Meta{}, err
		}
		if flags2&0xF0 != 0 {
			return Meta{}, fmt.Errorf("%w: reserved stage flags set", ErrIntegrity)
		}
		stageCode := hdr & 0x07
		stageName, ok := stageNameForCode(stageCode)
		if !ok || stageCode <= prevStage {
			return Meta{}, fmt.Errorf("%w: invalid stage code order", ErrIntegrity)
		}
		prevStage = stageCode

		stateCode := (hdr >> 3) & 0x07
		hasStatus := hdr&(1<<6) != 0
		hasContentLen := hdr&(1<<7) != 0

		protoIdx, err := r.uvarint()
		if err != nil {
			return Meta{}, err
		}
		methodIdx, err := r.uvarint()
		if err != nil {
			return Meta{}, err
		}
		hostIdx, err := r.uvarint()
		if err != nil {
			return Meta{}, err
		}
		proto, err := resolveStr(protoIdx)
		if err != nil {
			return Meta{}, err
		}
		method, err := resolveStr(methodIdx)
		if err != nil {
			return Meta{}, err
		}
		host, err := resolveStr(hostIdx)
		if err != nil {
			return Meta{}, err
		}
		var state string
		if stateCode == stageStateCustom {
			idx, err := r.uvarint()
			if err != nil {
				return Meta{}, err
			}
			state, err = resolveStr(idx)
			if err != nil {
				return Meta{}, err
			}
		} else {
			var known bool
			state, known = decodeStageState(stateCode)
			if !known {
				return Meta{}, fmt.Errorf("%w: unknown stage state code", ErrIntegrity)
			}
		}

		st := StageMeta{
			Stage:  stageName,
			State:  state,
			Proto:  proto,
			Method: method,
			Host:   host,
		}
		if hasStatus {
			v, err := r.varint()
			if err != nil {
				return Meta{}, err
			}
			sc := int(v)
			st.StatusCode = &sc
		}
		if hasContentLen {
			v, err := r.varint()
			if err != nil {
				return Meta{}, err
			}
			st.ContentLength = &v
		}
		startedDelta, err := r.varint()
		if err != nil {
			return Meta{}, err
		}
		st.StartedAtNS = startedAtNS + startedDelta
		if flags2&(1<<0) != 0 {
			endDelta, err := r.varint()
			if err != nil {
				return Meta{}, err
			}
			end := st.StartedAtNS + endDelta
			st.EndedAtNS = &end
		}
		if flags2&(1<<1) != 0 {
			idx, err := r.uvarint()
			if err != nil {
				return Meta{}, err
			}
			s, err := resolveStr(idx)
			if err != nil {
				return Meta{}, err
			}
			st.ErrorCode = &s
		}
		if flags2&(1<<2) != 0 {
			idx, err := r.uvarint()
			if err != nil {
				return Meta{}, err
			}
			s, err := resolveStr(idx)
			if err != nil {
				return Meta{}, err
			}
			st.ContentType = &s
		}
		if flags2&(1<<3) != 0 {
			idx, err := r.uvarint()
			if err != nil {
				return Meta{}, err
			}
			s, err := resolveStr(idx)
			if err != nil {
				return Meta{}, err
			}
			st.ContentEncoding = &s
		}
		stages = append(stages, st)
	}

	// Bodies.
	bodyCount, err := r.byte()
	if err != nil {
		return Meta{}, err
	}
	if bodyCount > 4 {
		return Meta{}, fmt.Errorf("%w: body count over 4", ErrIntegrity)
	}
	var bodies []storage.BodyStream
	if bodyCount > 0 {
		bodies = make([]storage.BodyStream, 0, bodyCount)
	}
	type deferredHash struct {
		bodyIdx int
		srcCode byte
	}
	var pendingHashes []deferredHash
	hashByCode := make(map[byte][]byte, bodyCount)
	prevBody := byte(0)
	for i := 0; i < int(bodyCount); i++ {
		hdr, err := r.byte()
		if err != nil {
			return Meta{}, err
		}
		flags1, err := r.byte()
		if err != nil {
			return Meta{}, err
		}
		flags2, err := r.byte()
		if err != nil {
			return Meta{}, err
		}
		if flags2&0xC0 != 0 {
			return Meta{}, fmt.Errorf("%w: reserved body flags set", ErrIntegrity)
		}
		stageCode := hdr & 0x07
		srcCode := (hdr >> 3) & 0x07
		stageName, ok := stageNameForCode(stageCode)
		if !ok || stageCode <= prevBody {
			return Meta{}, fmt.Errorf("%w: invalid body stage code order", ErrIntegrity)
		}
		srcName, ok := stageNameForCode(srcCode)
		if !ok {
			return Meta{}, fmt.Errorf("%w: invalid body source stage code", ErrIntegrity)
		}
		prevBody = stageCode

		retCode := flags1 & 0x03
		hashComplete := flags1&(1<<2) != 0
		eofSeen := flags1&(1<<3) != 0
		tlComplete := flags1&(1<<4) != 0
		hasSHA256 := flags1&(1<<5) != 0
		sameHashAsSource := flags1&(1<<6) != 0
		customState := flags1&(1<<7) != 0

		obsLen, err := r.uvarint()
		if err != nil {
			return Meta{}, err
		}
		storedLen := obsLen
		if flags2&(1<<3) != 0 {
			storedLen, err = r.uvarint()
			if err != nil {
				return Meta{}, err
			}
		}
		var sha []byte
		if hasSHA256 && !sameHashAsSource {
			rawHash, err := r.take(32)
			if err != nil {
				return Meta{}, err
			}
			sha = bytes.Clone(rawHash)
			hashByCode[stageCode] = sha
		} else if sameHashAsSource {
			if !hasSHA256 || srcCode == stageCode {
				return Meta{}, fmt.Errorf("%w: invalid shared hash flag", ErrIntegrity)
			}
			pendingHashes = append(pendingHashes, deferredHash{bodyIdx: len(bodies), srcCode: srcCode})
		}

		var firstObs, lastObs *int64
		if flags2&(1<<0) != 0 {
			d, err := r.varint()
			if err != nil {
				return Meta{}, err
			}
			v := startedAtNS + d
			firstObs = &v
		}
		if flags2&(1<<1) != 0 {
			d, err := r.varint()
			if err != nil {
				return Meta{}, err
			}
			base := startedAtNS
			if firstObs != nil {
				base = *firstObs
			}
			v := base + d
			lastObs = &v
		}
		var chunkCount, streamEvents uint64
		if flags2&(1<<4) != 0 {
			chunkCount, err = r.uvarint()
			if err != nil {
				return Meta{}, err
			}
		}
		if flags2&(1<<5) != 0 {
			streamEvents, err = r.uvarint()
			if err != nil {
				return Meta{}, err
			}
		}
		var errCode *string
		if flags2&(1<<2) != 0 {
			idx, err := r.uvarint()
			if err != nil {
				return Meta{}, err
			}
			s, err := resolveStr(idx)
			if err != nil {
				return Meta{}, err
			}
			errCode = &s
		}

		var retention string
		if retCode == retentionCustom {
			idx, err := r.uvarint()
			if err != nil {
				return Meta{}, err
			}
			retention, err = resolveStr(idx)
			if err != nil {
				return Meta{}, err
			}
		} else {
			retention, _ = decodeRetentionState(retCode)
		}

		var state string
		if customState {
			idx, err := r.uvarint()
			if err != nil {
				return Meta{}, err
			}
			state, err = resolveStr(idx)
			if err != nil {
				return Meta{}, err
			}
		} else {
			stateCode := (hdr >> 6) & 0x03
			state, _ = decodeStageState(stateCode)
		}

		bodies = append(bodies, storage.BodyStream{
			AuditID:                auditID,
			Stage:                  stageName,
			SourceStage:            srcName,
			ObservedLength:         int64(obsLen),
			StoredLength:           int64(storedLen),
			SHA256:                 sha,
			HashComplete:           hashComplete,
			EOFSeen:                eofSeen,
			State:                  state,
			RetentionState:         retention,
			FirstObservedAtNS:      firstObs,
			LastObservedAtNS:       lastObs,
			ChunkCount:             int64(chunkCount),
			StreamEventCount:       int64(streamEvents),
			StreamTimelineComplete: tlComplete,
			ErrorCode:              errCode,
		})
	}
	for _, pending := range pendingHashes {
		srcHash, ok := hashByCode[pending.srcCode]
		if !ok || len(srcHash) != 32 {
			return Meta{}, fmt.Errorf("%w: missing source body sha256", ErrIntegrity)
		}
		bodies[pending.bodyIdx].SHA256 = bytes.Clone(srcHash)
	}

	// Timelines.
	tlCount, err := r.byte()
	if err != nil {
		return Meta{}, err
	}
	if tlCount > 4 {
		return Meta{}, fmt.Errorf("%w: timeline count over 4", ErrIntegrity)
	}
	var timelines []TimelineMeta
	if tlCount > 0 {
		timelines = make([]TimelineMeta, 0, tlCount)
	}
	prevTL := byte(0)
	for i := 0; i < int(tlCount); i++ {
		hdr, err := r.byte()
		if err != nil {
			return Meta{}, err
		}
		flags, err := r.byte()
		if err != nil {
			return Meta{}, err
		}
		if hdr&(1<<7) != 0 || flags&0xFC != 0 {
			return Meta{}, fmt.Errorf("%w: reserved timeline flags set", ErrIntegrity)
		}
		stageCode := hdr & 0x07
		stageName, ok := stageNameForCode(stageCode)
		if !ok || stageCode <= prevTL {
			return Meta{}, fmt.Errorf("%w: invalid timeline stage code order", ErrIntegrity)
		}
		prevTL = stageCode
		compCode := int16((hdr >> 3) & 0x07)
		compName, err := bodycodec.CompressionName(compCode)
		if err != nil {
			return Meta{}, fmt.Errorf("%w: unknown timeline compression code", ErrIntegrity)
		}
		complete := hdr&(1<<6) != 0
		eventCount, err := r.uvarint()
		if err != nil {
			return Meta{}, err
		}
		plainLen, err := r.uvarint()
		if err != nil {
			return Meta{}, err
		}
		var firstAt, lastAt *int64
		if flags&(1<<0) != 0 {
			d, err := r.varint()
			if err != nil {
				return Meta{}, err
			}
			v := startedAtNS + d
			firstAt = &v
		}
		if flags&(1<<1) != 0 {
			d, err := r.varint()
			if err != nil {
				return Meta{}, err
			}
			base := startedAtNS
			if firstAt != nil {
				base = *firstAt
			}
			v := base + d
			lastAt = &v
		}
		timelines = append(timelines, TimelineMeta{
			Stage:           stageName,
			EventCount:      int64(eventCount),
			FirstEventAtNS:  firstAt,
			LastEventAtNS:   lastAt,
			Complete:        complete,
			Compression:     compName,
			PlaintextLength: int64(plainLen),
		})
	}

	if len(r.data) != 0 {
		return Meta{}, fmt.Errorf("%w: trailing bytes in meta", ErrIntegrity)
	}
	return Meta{Stages: stages, Bodies: bodies, Timelines: timelines}, nil
}

// RewriteBodyRetention decodes metaBin, applies retention/stored-length updates
// by stage name, and re-encodes metaBin.
func RewriteBodyRetention(auditID string, startedAtNS int64, metaBin []byte, updates map[string]BodyRetentionUpdate) ([]byte, error) {
	if len(updates) == 0 {
		return bytes.Clone(metaBin), nil
	}
	meta, err := DecodeMeta(auditID, startedAtNS, metaBin)
	if err != nil {
		return nil, err
	}
	for i := range meta.Bodies {
		if upd, ok := updates[meta.Bodies[i].Stage]; ok {
			meta.Bodies[i].RetentionState = upd.RetentionState
			meta.Bodies[i].StoredLength = upd.StoredLength
			meta.Bodies[i].ChunkCount = upd.ChunkCount
		}
	}
	return EncodeMeta(startedAtNS, meta)
}

type metaReader struct{ data []byte }

func (r *metaReader) byte() (byte, error) {
	if len(r.data) < 1 {
		return 0, fmt.Errorf("%w: truncated meta byte", ErrIntegrity)
	}
	v := r.data[0]
	r.data = r.data[1:]
	return v, nil
}

func (r *metaReader) uvarint() (uint64, error) {
	v, n := binary.Uvarint(r.data)
	if n <= 0 {
		return 0, fmt.Errorf("%w: invalid meta uvarint", ErrIntegrity)
	}
	r.data = r.data[n:]
	return v, nil
}

func (r *metaReader) varint() (int64, error) {
	v, n := binary.Varint(r.data)
	if n <= 0 {
		return 0, fmt.Errorf("%w: invalid meta varint", ErrIntegrity)
	}
	r.data = r.data[n:]
	return v, nil
}

func (r *metaReader) take(n uint64) ([]byte, error) {
	if n > uint64(len(r.data)) {
		return nil, fmt.Errorf("%w: meta slice beyond end", ErrIntegrity)
	}
	out := r.data[:n]
	r.data = r.data[n:]
	return out, nil
}

func cloneIntPtr(v *int) *int {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}

func cloneInt64Ptr(v *int64) *int64 {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}

func cloneStringPtr(v *string) *string {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}

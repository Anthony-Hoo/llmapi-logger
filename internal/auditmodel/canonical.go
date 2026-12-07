package auditmodel

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"sync"
	"unicode/utf8"
)

const (
	contentHashDomain        = "llmapi-logger/content/v1\x00"
	binaryHashDomain         = "llmapi-logger/binary/v1\x00"
	sequenceHashDomain       = "llmapi-logger/sequence/v1\x00"
	reconstructionHashDomain = "llmapi-logger/rebuild/v1\x00"
	conversationKeyDomain    = "llmapi-logger/conversation-key/v1\x00"
	externalRefDomain        = "llmapi-logger/external-ref/v1\x00"
)

const maxPooledCanonBuf = 1 << 20 // 1 MiB cap to avoid retaining huge buffers in sync.Pool

var canonBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 0, 4096)
		return &buf
	},
}

func getCanonBuf() *[]byte {
	bp := canonBufPool.Get().(*[]byte)
	*bp = (*bp)[:0]
	return bp
}

func putCanonBuf(bp *[]byte) {
	if bp == nil {
		return
	}
	clear(*bp)
	if cap(*bp) > maxPooledCanonBuf {
		return
	}
	*bp = (*bp)[:0]
	canonBufPool.Put(bp)
}

// DecodeJSON preserves JSON number spellings and rejects trailing values.
func DecodeJSON(data []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); errors.Is(err, io.EOF) {
		return nil
	} else if err != nil {
		return fmt.Errorf("auditmodel: inspect trailing JSON: %w", err)
	}
	return errors.New("auditmodel: trailing JSON value")
}

// CanonicalJSON produces deterministic canonical JSON bit-for-bit identical to
// encoding/json.Marshal, using a fast direct encoder for JSON DOM types.
func CanonicalJSON(value any) ([]byte, error) {
	bp := getCanonBuf()
	encoded, err := appendCanonicalJSON(*bp, value, false)
	if err != nil {
		*bp = encoded
		putCanonBuf(bp)
		return nil, fmt.Errorf("auditmodel: canonical JSON: %w", err)
	}
	out := make([]byte, len(encoded))
	copy(out, encoded)
	*bp = encoded
	putCanonBuf(bp)
	return out, nil
}

// CanonicalDigests computes both sha256(CanonicalJSON(value)) and
// ReconstructionHash(CanonicalJSON(value)) using a pooled buffer without
// retaining an intermediate canonical []byte allocation.
func CanonicalDigests(value any) (rawSHA256, rebuildHash []byte, err error) {
	bp := getCanonBuf()
	encoded, err := appendCanonicalJSON(*bp, value, false)
	if err != nil {
		*bp = encoded
		putCanonBuf(bp)
		return nil, nil, fmt.Errorf("auditmodel: canonical JSON: %w", err)
	}
	raw := sha256.Sum256(encoded)
	rebuild := ReconstructionHash(encoded)
	*bp = encoded
	putCanonBuf(bp)
	return raw[:], rebuild, nil
}

// CanonicalSHA256 computes sha256(CanonicalJSON(value)) using a pooled buffer.
func CanonicalSHA256(value any) ([]byte, error) {
	bp := getCanonBuf()
	encoded, err := appendCanonicalJSON(*bp, value, false)
	if err != nil {
		*bp = encoded
		putCanonBuf(bp)
		return nil, fmt.Errorf("auditmodel: canonical JSON: %w", err)
	}
	sum := sha256.Sum256(encoded)
	*bp = encoded
	putCanonBuf(bp)
	return sum[:], nil
}

func isVolatileSemanticKey(key string) bool {
	switch key {
	case "id", "status", "created_at", "completed_at", "sequence_number":
		return true
	default:
		return false
	}
}

func appendCanonicalJSON(dst []byte, value any, skipVolatile bool) ([]byte, error) {
	switch typed := value.(type) {
	case nil:
		return append(dst, "null"...), nil
	case bool:
		if typed {
			return append(dst, "true"...), nil
		}
		return append(dst, "false"...), nil
	case string:
		return appendJSONString(dst, typed), nil
	case json.Number:
		s := string(typed)
		if s == "" {
			return append(dst, '0'), nil
		}
		if !isValidJSONNumber(s) {
			return dst, fmt.Errorf("json: invalid number literal %q", s)
		}
		return append(dst, s...), nil
	case int:
		return strconv.AppendInt(dst, int64(typed), 10), nil
	case int64:
		return strconv.AppendInt(dst, typed, 10), nil
	case []any:
		if typed == nil {
			if skipVolatile {
				return append(dst, "[]"...), nil
			}
			return append(dst, "null"...), nil
		}
		dst = append(dst, '[')
		for i, child := range typed {
			if i > 0 {
				dst = append(dst, ',')
			}
			var err error
			dst, err = appendCanonicalJSON(dst, child, skipVolatile)
			if err != nil {
				return dst, err
			}
		}
		return append(dst, ']'), nil
	case map[string]any:
		if typed == nil {
			if skipVolatile {
				return append(dst, "{}"...), nil
			}
			return append(dst, "null"...), nil
		}
		n := len(typed)
		if n == 0 {
			return append(dst, "{}"...), nil
		}
		var stackKeys [16]string
		var keys []string
		if n <= len(stackKeys) {
			keys = stackKeys[:0]
		} else {
			keys = make([]string, 0, n)
		}
		for k := range typed {
			if skipVolatile && isVolatileSemanticKey(k) {
				continue
			}
			keys = append(keys, k)
		}
		slices.Sort(keys)
		dst = append(dst, '{')
		for i, k := range keys {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = appendJSONString(dst, k)
			dst = append(dst, ':')
			var err error
			dst, err = appendCanonicalJSON(dst, typed[k], skipVolatile)
			if err != nil {
				return dst, err
			}
		}
		return append(dst, '}'), nil
	case DecodedObject:
		dst = append(dst, `{"schema_version":`...)
		dst = strconv.AppendInt(dst, int64(typed.SchemaVersion), 10)
		dst = append(dst, `,"kind":`...)
		dst = appendJSONString(dst, typed.Kind)
		dst = append(dst, `,"value":`...)
		var err error
		dst, err = appendCanonicalJSON(dst, typed.Value, skipVolatile)
		if err != nil {
			return dst, err
		}
		return append(dst, '}'), nil
	default:
		encoded, err := json.Marshal(typed)
		if err != nil {
			return dst, err
		}
		return append(dst, encoded...), nil
	}
}

const hexDigits = "0123456789abcdef"

// safeJSONByte marks ASCII bytes that encoding/json.Marshal emits verbatim
// without escaping. Using a single 256-byte lookup table avoids 7 chained
// comparisons per byte in the hot canonicalization loop.
var safeJSONByte = [256]bool{
	0x20: true, 0x21: true, 0x23: true, 0x24: true, 0x25: true, 0x27: true,
	0x28: true, 0x29: true, 0x2a: true, 0x2b: true, 0x2c: true, 0x2d: true,
	0x2e: true, 0x2f: true, 0x30: true, 0x31: true, 0x32: true, 0x33: true,
	0x34: true, 0x35: true, 0x36: true, 0x37: true, 0x38: true, 0x39: true,
	0x3a: true, 0x3b: true, 0x3d: true, 0x3f: true, 0x40: true, 0x41: true,
	0x42: true, 0x43: true, 0x44: true, 0x45: true, 0x46: true, 0x47: true,
	0x48: true, 0x49: true, 0x4a: true, 0x4b: true, 0x4c: true, 0x4d: true,
	0x4e: true, 0x4f: true, 0x50: true, 0x51: true, 0x52: true, 0x53: true,
	0x54: true, 0x55: true, 0x56: true, 0x57: true, 0x58: true, 0x59: true,
	0x5a: true, 0x5b: true, 0x5d: true, 0x5e: true, 0x5f: true, 0x60: true,
	0x61: true, 0x62: true, 0x63: true, 0x64: true, 0x65: true, 0x66: true,
	0x67: true, 0x68: true, 0x69: true, 0x6a: true, 0x6b: true, 0x6c: true,
	0x6d: true, 0x6e: true, 0x6f: true, 0x70: true, 0x71: true, 0x72: true,
	0x73: true, 0x74: true, 0x75: true, 0x76: true, 0x77: true, 0x78: true,
	0x79: true, 0x7a: true, 0x7b: true, 0x7c: true, 0x7d: true, 0x7e: true,
	0x7f: true,
}

// appendJSONString matches encoding/json.Marshal string escaping bit-for-bit
// (HTML-safe: escapes <, >, &, control chars, U+2028, U+2029, invalid UTF-8).
func appendJSONString(dst []byte, s string) []byte {
	dst = append(dst, '"')
	start := 0
	n := len(s)
	for i := 0; i < n; {
		// Unrolled fast scan across clean ASCII runs using the 256-byte table.
		for i+4 <= n && safeJSONByte[s[i]] && safeJSONByte[s[i+1]] && safeJSONByte[s[i+2]] && safeJSONByte[s[i+3]] {
			i += 4
		}
		for i < n && safeJSONByte[s[i]] {
			i++
		}
		if i >= n {
			break
		}
		b := s[i]
		if b < utf8.RuneSelf {
			if start < i {
				dst = append(dst, s[start:i]...)
			}
			switch b {
			case '\\', '"':
				dst = append(dst, '\\', b)
			case '\b':
				dst = append(dst, '\\', 'b')
			case '\f':
				dst = append(dst, '\\', 'f')
			case '\n':
				dst = append(dst, '\\', 'n')
			case '\r':
				dst = append(dst, '\\', 'r')
			case '\t':
				dst = append(dst, '\\', 't')
			default:
				dst = append(dst, '\\', 'u', '0', '0', hexDigits[b>>4], hexDigits[b&0xF])
			}
			i++
			start = i
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			if start < i {
				dst = append(dst, s[start:i]...)
			}
			dst = append(dst, 0xef, 0xbf, 0xbd)
			i += size
			start = i
			continue
		}
		if r == '\u2028' || r == '\u2029' {
			if start < i {
				dst = append(dst, s[start:i]...)
			}
			dst = append(dst, `\u202`...)
			dst = append(dst, hexDigits[r&0xF])
			i += size
			start = i
			continue
		}
		i += size
	}
	if start < n {
		dst = append(dst, s[start:]...)
	}
	return append(dst, '"')
}

// isValidJSONNumber mirrors encoding/json.isValidNumber.
func isValidJSONNumber(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == '-' {
		s = s[1:]
		if s == "" {
			return false
		}
	}
	switch {
	default:
		return false
	case s[0] == '0':
		s = s[1:]
	case '1' <= s[0] && s[0] <= '9':
		s = s[1:]
		for len(s) > 0 && '0' <= s[0] && s[0] <= '9' {
			s = s[1:]
		}
	}
	if len(s) >= 2 && s[0] == '.' && '0' <= s[1] && s[1] <= '9' {
		s = s[2:]
		for len(s) > 0 && '0' <= s[0] && s[0] <= '9' {
			s = s[1:]
		}
	}
	if len(s) >= 2 && (s[0] == 'e' || s[0] == 'E') {
		s = s[1:]
		if s[0] == '+' || s[0] == '-' {
			s = s[1:]
			if s == "" {
				return false
			}
		}
		for len(s) > 0 && '0' <= s[0] && s[0] <= '9' {
			s = s[1:]
		}
	}
	return s == ""
}

func ContentHash(canonical []byte) []byte {
	digest := sha256.New()
	_, _ = digest.Write([]byte(contentHashDomain))
	_, _ = digest.Write(canonical)
	return digest.Sum(nil)
}

func BinaryHash(data []byte) []byte {
	digest := sha256.New()
	_, _ = digest.Write([]byte(binaryHashDomain))
	_, _ = digest.Write(data)
	return digest.Sum(nil)
}

func ReconstructionHash(canonical []byte) []byte {
	digest := sha256.New()
	_, _ = digest.Write([]byte(reconstructionHashDomain))
	_, _ = digest.Write(canonical)
	return digest.Sum(nil)
}

func ConversationKeyHash(value string) []byte {
	if value == "" {
		return nil
	}
	digest := sha256.New()
	_, _ = digest.Write([]byte(conversationKeyDomain))
	_, _ = digest.Write([]byte(value))
	return digest.Sum(nil)
}

func ExternalValueHash(kind, value string) []byte {
	digest := sha256.New()
	_, _ = digest.Write([]byte(externalRefDomain))
	_, _ = digest.Write([]byte(kind))
	_, _ = digest.Write([]byte{0})
	_, _ = digest.Write([]byte(value))
	return digest.Sum(nil)
}

func SequenceHash(refs []ObjectRef) []byte {
	digest := sha256.New()
	_, _ = digest.Write([]byte(sequenceHashDomain))
	var length [8]byte
	for _, ref := range refs {
		putUint64(length[:], uint64(len(ref.Slot)))
		_, _ = digest.Write(length[:])
		_, _ = digest.Write([]byte(ref.Slot))
		putUint64(length[:], uint64(len(ref.ObjectHash)))
		_, _ = digest.Write(length[:])
		_, _ = digest.Write(ref.ObjectHash)
	}
	return digest.Sum(nil)
}

func EqualHash(left, right []byte) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare(left, right) == 1
}

func hashHex(value []byte) string { return hex.EncodeToString(value) }

func putUint64(destination []byte, value uint64) {
	for index := 7; index >= 0; index-- {
		destination[index] = byte(value)
		value >>= 8
	}
}

// ShallowCloneMap copies only the top-level key/value entries of src.
func ShallowCloneMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// CloneJSON returns an independent copy of a JSON value. Standard JSON DOM
// nodes (map[string]any, []any, primitives, json.Number) are copied directly
// without JSON marshal/unmarshal; non-DOM Go structs fall back to JSON
// round-trip on that leaf only.
func CloneJSON(value any) (any, error) {
	switch typed := value.(type) {
	case nil, bool, string, json.Number, float64, int, int64:
		return typed, nil
	case map[string]any:
		if typed == nil {
			return nil, nil
		}
		dst := make(map[string]any, len(typed))
		for k, v := range typed {
			cloned, err := CloneJSON(v)
			if err != nil {
				return nil, err
			}
			dst[k] = cloned
		}
		return dst, nil
	case []any:
		if typed == nil {
			return nil, nil
		}
		dst := make([]any, len(typed))
		for i, v := range typed {
			cloned, err := CloneJSON(v)
			if err != nil {
				return nil, err
			}
			dst[i] = cloned
		}
		return dst, nil
	default:
		encoded, err := CanonicalJSON(typed)
		if err != nil {
			return nil, err
		}
		var cloned any
		if err := DecodeJSON(encoded, &cloned); err != nil {
			return nil, err
		}
		return cloned, nil
	}
}

// CheckReservedMarkers is called before a normalizer inserts internal markers.
func CheckReservedMarkers(value any) error {
	switch typed := value.(type) {
	case map[string]any:
		if _, exists := typed[ItemMarkerKey]; exists {
			return ErrReservedMarker
		}
		if _, exists := typed[BinaryMarkerKey]; exists {
			return ErrReservedMarker
		}
		for _, child := range typed {
			if err := CheckReservedMarkers(child); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range typed {
			if err := CheckReservedMarkers(child); err != nil {
				return err
			}
		}
	}
	return nil
}

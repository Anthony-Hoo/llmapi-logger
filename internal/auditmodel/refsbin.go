package auditmodel

import (
	"encoding/binary"
	"fmt"
)

// RefsBinVersion is the current binary format version for packed turn
// context operations and response item references (turns.refs_bin).
const RefsBinVersion byte = 1

const (
	refsOpRetain byte = 1
	refsOpDelete byte = 2
	refsOpInsert byte = 3
)

const (
	slotCodeCustom            byte = 0
	slotCodeMessages          byte = 1
	slotCodeInput             byte = 2
	slotCodeInstructions      byte = 3
	slotCodePrompt            byte = 4
	slotCodeOutput            byte = 5
	slotCodeChoice            byte = 6
	slotCodeAggregate         byte = 7
	slotCodeSystem            byte = 8
	slotCodeContent           byte = 9
	slotCodeContents          byte = 10
	slotCodeSystemInstruction byte = 11
	slotCodeTools             byte = 12
)

func slotToCode(slot string) byte {
	switch slot {
	case SlotMessages:
		return slotCodeMessages
	case SlotInput:
		return slotCodeInput
	case SlotInstructions:
		return slotCodeInstructions
	case SlotPrompt:
		return slotCodePrompt
	case SlotOutput:
		return slotCodeOutput
	case SlotChoice:
		return slotCodeChoice
	case SlotAggregate:
		return slotCodeAggregate
	case SlotSystem:
		return slotCodeSystem
	case SlotContent:
		return slotCodeContent
	case SlotContents:
		return slotCodeContents
	case SlotSystemInstruction:
		return slotCodeSystemInstruction
	case SlotTools:
		return slotCodeTools
	default:
		return slotCodeCustom
	}
}

func codeToSlot(code byte) (string, bool) {
	switch code {
	case slotCodeMessages:
		return SlotMessages, true
	case slotCodeInput:
		return SlotInput, true
	case slotCodeInstructions:
		return SlotInstructions, true
	case slotCodePrompt:
		return SlotPrompt, true
	case slotCodeOutput:
		return SlotOutput, true
	case slotCodeChoice:
		return SlotChoice, true
	case slotCodeAggregate:
		return SlotAggregate, true
	case slotCodeSystem:
		return SlotSystem, true
	case slotCodeContent:
		return SlotContent, true
	case slotCodeContents:
		return SlotContents, true
	case slotCodeSystemInstruction:
		return SlotSystemInstruction, true
	case slotCodeTools:
		return SlotTools, true
	default:
		return "", false
	}
}

func appendEncodedSlot(dst []byte, slot string) ([]byte, error) {
	if slot == "" {
		return nil, fmt.Errorf("%w: empty slot name", ErrInvalidModel)
	}
	code := slotToCode(slot)
	dst = append(dst, code)
	if code == slotCodeCustom {
		dst = binary.AppendUvarint(dst, uint64(len(slot)))
		dst = append(dst, slot...)
	}
	return dst, nil
}

func readEncodedSlot(data []byte) (string, []byte, error) {
	if len(data) == 0 {
		return "", nil, fmt.Errorf("%w: truncated slot", ErrReconstruction)
	}
	code := data[0]
	data = data[1:]
	if code != slotCodeCustom {
		slot, ok := codeToSlot(code)
		if !ok {
			return "", nil, fmt.Errorf("%w: unknown slot code %d", ErrReconstruction, code)
		}
		return slot, data, nil
	}
	length, n := binary.Uvarint(data)
	if n <= 0 || length == 0 || length > uint64(len(data)-n) {
		return "", nil, fmt.Errorf("%w: invalid custom slot length", ErrReconstruction)
	}
	data = data[n:]
	slot := string(data[:length])
	return slot, data[length:], nil
}

// EncodeTurnRefs encodes a turn's context delta operations and response item
// references into the compact versioned binary format stored in turns.refs_bin.
//
// Format (version 1):
//
//	version(1B=1) | uvarint(op_count) | uvarint(resp_count)
//	op_count × (
//	    0x01 | uvarint(count)                          -- retain
//	  | 0x02 | uvarint(count)                          -- delete
//	  | 0x03 | slot | object_hash[32] | sem_hash[32]   -- insert
//	)
//	resp_count × (
//	    slot | object_hash[32] | sem_hash[32]
//	)
func EncodeTurnRefs(ops []ContextOp, resp []ObjectRef) ([]byte, error) {
	est := 1 + 10 + 10 + len(resp)*65
	for _, op := range ops {
		if op.Operation == OperationInsert {
			est += 66
		} else {
			est += 4
		}
	}
	buf := make([]byte, 0, est)
	buf = append(buf, RefsBinVersion)
	buf = binary.AppendUvarint(buf, uint64(len(ops)))
	buf = binary.AppendUvarint(buf, uint64(len(resp)))

	for index, op := range ops {
		switch op.Operation {
		case OperationRetain:
			if op.Count <= 0 || op.Ref != nil {
				return nil, fmt.Errorf("%w: invalid retain op at %d", ErrInvalidModel, index)
			}
			buf = append(buf, refsOpRetain)
			buf = binary.AppendUvarint(buf, uint64(op.Count))
		case OperationDelete:
			if op.Count <= 0 || op.Ref != nil {
				return nil, fmt.Errorf("%w: invalid delete op at %d", ErrInvalidModel, index)
			}
			buf = append(buf, refsOpDelete)
			buf = binary.AppendUvarint(buf, uint64(op.Count))
		case OperationInsert:
			if op.Count != 1 || op.Ref == nil || len(op.Ref.ObjectHash) != 32 || len(op.Ref.SemanticHash) != 32 {
				return nil, fmt.Errorf("%w: invalid insert op at %d", ErrInvalidModel, index)
			}
			buf = append(buf, refsOpInsert)
			var err error
			buf, err = appendEncodedSlot(buf, op.Ref.Slot)
			if err != nil {
				return nil, err
			}
			buf = append(buf, op.Ref.ObjectHash...)
			buf = append(buf, op.Ref.SemanticHash...)
		default:
			return nil, fmt.Errorf("%w: unknown context op %q", ErrInvalidModel, op.Operation)
		}
	}

	for index, ref := range resp {
		if len(ref.ObjectHash) != 32 || len(ref.SemanticHash) != 32 {
			return nil, fmt.Errorf("%w: invalid response ref at %d", ErrInvalidModel, index)
		}
		var err error
		buf, err = appendEncodedSlot(buf, ref.Slot)
		if err != nil {
			return nil, err
		}
		buf = append(buf, ref.ObjectHash...)
		buf = append(buf, ref.SemanticHash...)
	}
	return buf, nil
}

// DecodeTurnRefs decodes turns.refs_bin into context operations and response
// item references. Returned hash slices reference freshly owned memory or
// sub-slices of a single contiguous hash slab so callers never alias data.
func DecodeTurnRefs(data []byte) ([]ContextOp, []ObjectRef, error) {
	return DecodeTurnRefsWithLimit(data, 0, 0)
}

// DecodeTurnRefsWithLimit decodes turns.refs_bin with optional upper bounds on
// op_count and resp_count (0 means unbounded).
func DecodeTurnRefsWithLimit(data []byte, maxOps, maxResp int) ([]ContextOp, []ObjectRef, error) {
	if len(data) < 3 {
		return nil, nil, fmt.Errorf("%w: refs_bin too short", ErrReconstruction)
	}
	if data[0] != RefsBinVersion {
		return nil, nil, fmt.Errorf("%w: unsupported refs_bin version %d", ErrReconstruction, data[0])
	}
	rem := data[1:]
	opCountU, n := binary.Uvarint(rem)
	if n <= 0 {
		return nil, nil, fmt.Errorf("%w: invalid refs_bin op_count", ErrReconstruction)
	}
	rem = rem[n:]
	respCountU, n := binary.Uvarint(rem)
	if n <= 0 {
		return nil, nil, fmt.Errorf("%w: invalid refs_bin resp_count", ErrReconstruction)
	}
	rem = rem[n:]

	// Sanity check counts against remaining byte length (each op >= 2 bytes, each resp >= 65 bytes).
	if opCountU > uint64(len(rem)/2) || respCountU > uint64(len(rem)/65) {
		return nil, nil, fmt.Errorf("%w: refs_bin counts exceed payload size", ErrReconstruction)
	}
	opCount := int(opCountU)
	respCount := int(respCountU)
	if maxOps > 0 && opCount > maxOps {
		return nil, nil, fmt.Errorf("%w: refs_bin op_count %d exceeds limit %d", ErrReconstruction, opCount, maxOps)
	}
	if maxResp > 0 && respCount > maxResp {
		return nil, nil, fmt.Errorf("%w: refs_bin resp_count %d exceeds limit %d", ErrReconstruction, respCount, maxResp)
	}

	var ops []ContextOp
	if opCount > 0 {
		ops = make([]ContextOp, opCount)
	}
	for i := 0; i < opCount; i++ {
		if len(rem) == 0 {
			return nil, nil, fmt.Errorf("%w: truncated refs_bin op %d", ErrReconstruction, i)
		}
		tag := rem[0]
		rem = rem[1:]
		switch tag {
		case refsOpRetain, refsOpDelete:
			countU, cLen := binary.Uvarint(rem)
			if cLen <= 0 || countU == 0 || countU > uint64(int(^uint(0)>>1)) {
				return nil, nil, fmt.Errorf("%w: invalid refs_bin count at op %d", ErrReconstruction, i)
			}
			rem = rem[cLen:]
			opName := OperationRetain
			if tag == refsOpDelete {
				opName = OperationDelete
			}
			ops[i] = ContextOp{Operation: opName, Count: int(countU)}
		case refsOpInsert:
			slot, next, err := readEncodedSlot(rem)
			if err != nil {
				return nil, nil, err
			}
			if len(next) < 64 {
				return nil, nil, fmt.Errorf("%w: truncated refs_bin insert hashes at op %d", ErrReconstruction, i)
			}
			slab := make([]byte, 64)
			copy(slab, next[:64])
			rem = next[64:]
			ops[i] = ContextOp{
				Operation: OperationInsert,
				Count:     1,
				Ref: &ObjectRef{
					Slot:         slot,
					ObjectHash:   slab[:32:32],
					SemanticHash: slab[32:64:64],
				},
			}
		default:
			return nil, nil, fmt.Errorf("%w: unknown refs_bin op tag %d", ErrReconstruction, tag)
		}
	}

	var resp []ObjectRef
	if respCount > 0 {
		resp = make([]ObjectRef, respCount)
		slab := make([]byte, respCount*64)
		for i := 0; i < respCount; i++ {
			slot, next, err := readEncodedSlot(rem)
			if err != nil {
				return nil, nil, err
			}
			if len(next) < 64 {
				return nil, nil, fmt.Errorf("%w: truncated refs_bin response ref %d", ErrReconstruction, i)
			}
			dst := slab[i*64 : (i+1)*64]
			copy(dst, next[:64])
			rem = next[64:]
			resp[i] = ObjectRef{
				Slot:         slot,
				ObjectHash:   dst[:32:32],
				SemanticHash: dst[32:64:64],
			}
		}
	}

	if len(rem) != 0 {
		return nil, nil, fmt.Errorf("%w: refs_bin has %d trailing bytes", ErrReconstruction, len(rem))
	}
	return ops, resp, nil
}

// RefsBinObjectHashes extracts every 32-byte object_hash referenced by
// turns.refs_bin (both insert context ops and response items), preserving
// encounter order without allocating ObjectRef or ContextOp slices.
func RefsBinObjectHashes(data []byte) ([][]byte, error) {
	if len(data) < 3 {
		return nil, fmt.Errorf("%w: refs_bin too short", ErrReconstruction)
	}
	if data[0] != RefsBinVersion {
		return nil, fmt.Errorf("%w: unsupported refs_bin version %d", ErrReconstruction, data[0])
	}
	rem := data[1:]
	opCountU, n := binary.Uvarint(rem)
	if n <= 0 {
		return nil, fmt.Errorf("%w: invalid refs_bin op_count", ErrReconstruction)
	}
	rem = rem[n:]
	respCountU, n := binary.Uvarint(rem)
	if n <= 0 {
		return nil, fmt.Errorf("%w: invalid refs_bin resp_count", ErrReconstruction)
	}
	rem = rem[n:]
	if opCountU > uint64(len(rem)/2) || respCountU > uint64(len(rem)/65) {
		return nil, fmt.Errorf("%w: refs_bin counts exceed payload size", ErrReconstruction)
	}

	var hashes [][]byte
	for i := uint64(0); i < opCountU; i++ {
		if len(rem) == 0 {
			return nil, fmt.Errorf("%w: truncated refs_bin op %d", ErrReconstruction, i)
		}
		tag := rem[0]
		rem = rem[1:]
		switch tag {
		case refsOpRetain, refsOpDelete:
			countU, cLen := binary.Uvarint(rem)
			if cLen <= 0 || countU == 0 {
				return nil, fmt.Errorf("%w: invalid refs_bin count", ErrReconstruction)
			}
			rem = rem[cLen:]
		case refsOpInsert:
			_, next, err := readEncodedSlot(rem)
			if err != nil {
				return nil, err
			}
			if len(next) < 64 {
				return nil, fmt.Errorf("%w: truncated refs_bin insert hashes", ErrReconstruction)
			}
			h := make([]byte, 32)
			copy(h, next[:32])
			hashes = append(hashes, h)
			rem = next[64:]
		default:
			return nil, fmt.Errorf("%w: unknown refs_bin op tag %d", ErrReconstruction, tag)
		}
	}
	for i := uint64(0); i < respCountU; i++ {
		_, next, err := readEncodedSlot(rem)
		if err != nil {
			return nil, err
		}
		if len(next) < 64 {
			return nil, fmt.Errorf("%w: truncated refs_bin response ref", ErrReconstruction)
		}
		h := make([]byte, 32)
		copy(h, next[:32])
		hashes = append(hashes, h)
		rem = next[64:]
	}
	if len(rem) != 0 {
		return nil, fmt.Errorf("%w: refs_bin trailing bytes", ErrReconstruction)
	}
	return hashes, nil
}

package auditmodel

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"
)

func testHash32(tag string) []byte {
	sum := sha256.Sum256([]byte(tag))
	return sum[:]
}

func TestEncodeDecodeTurnRefsRoundTrip(t *testing.T) {
	allSlots := []string{
		SlotMessages, SlotInput, SlotInstructions, SlotPrompt,
		SlotOutput, SlotChoice, SlotAggregate, SlotSystem,
		SlotContent, SlotContents, SlotSystemInstruction, SlotTools,
		"custom_future_slot",
	}
	ops := make([]ContextOp, 0, len(allSlots)+3)
	ops = append(ops, ContextOp{Operation: OperationRetain, Count: 42})
	ops = append(ops, ContextOp{Operation: OperationDelete, Count: 3})
	for i, slot := range allSlots {
		ref := ObjectRef{
			Slot:         slot,
			ObjectHash:   testHash32("op-obj-" + slot),
			SemanticHash: testHash32("op-sem-" + slot),
		}
		ops = append(ops, ContextOp{Operation: OperationInsert, Count: 1, Ref: &ref})
		if i == 5 {
			ops = append(ops, ContextOp{Operation: OperationRetain, Count: 130})
		}
	}
	resp := []ObjectRef{
		{Slot: SlotChoice, ObjectHash: testHash32("resp-1"), SemanticHash: testHash32("resp-s1")},
		{Slot: SlotTools, ObjectHash: testHash32("resp-2"), SemanticHash: testHash32("resp-s2")},
		{Slot: "custom_resp", ObjectHash: testHash32("resp-3"), SemanticHash: testHash32("resp-s3")},
	}

	encoded, err := EncodeTurnRefs(ops, resp)
	if err != nil {
		t.Fatalf("EncodeTurnRefs: %v", err)
	}

	gotOps, gotResp, err := DecodeTurnRefs(encoded)
	if err != nil {
		t.Fatalf("DecodeTurnRefs: %v", err)
	}
	if len(gotOps) != len(ops) {
		t.Fatalf("op count mismatch: got %d want %d", len(gotOps), len(ops))
	}
	for i := range ops {
		if gotOps[i].Operation != ops[i].Operation || gotOps[i].Count != ops[i].Count {
			t.Fatalf("op %d mismatch: got %+v want %+v", i, gotOps[i], ops[i])
		}
		if (gotOps[i].Ref == nil) != (ops[i].Ref == nil) {
			t.Fatalf("op %d ref nil mismatch", i)
		}
		if ops[i].Ref != nil {
			if gotOps[i].Ref.Slot != ops[i].Ref.Slot ||
				!bytes.Equal(gotOps[i].Ref.ObjectHash, ops[i].Ref.ObjectHash) ||
				!bytes.Equal(gotOps[i].Ref.SemanticHash, ops[i].Ref.SemanticHash) {
				t.Fatalf("op %d ref mismatch: got %+v want %+v", i, gotOps[i].Ref, ops[i].Ref)
			}
		}
	}
	if len(gotResp) != len(resp) {
		t.Fatalf("resp count mismatch: got %d want %d", len(gotResp), len(resp))
	}
	for i := range resp {
		if gotResp[i].Slot != resp[i].Slot ||
			!bytes.Equal(gotResp[i].ObjectHash, resp[i].ObjectHash) ||
			!bytes.Equal(gotResp[i].SemanticHash, resp[i].SemanticHash) {
			t.Fatalf("resp %d mismatch", i)
		}
	}

	hashes, err := RefsBinObjectHashes(encoded)
	if err != nil {
		t.Fatalf("RefsBinObjectHashes: %v", err)
	}
	if len(hashes) != len(allSlots)+len(resp) {
		t.Fatalf("hash count mismatch: got %d want %d", len(hashes), len(allSlots)+len(resp))
	}
	for i, slot := range allSlots {
		if !bytes.Equal(hashes[i], testHash32("op-obj-"+slot)) {
			t.Fatalf("hash %d mismatch", i)
		}
	}
	for i := range resp {
		if !bytes.Equal(hashes[len(allSlots)+i], resp[i].ObjectHash) {
			t.Fatalf("resp hash %d mismatch", i)
		}
	}
}

func TestEncodeDecodeTurnRefsEmptyAndCompact(t *testing.T) {
	encoded, err := EncodeTurnRefs(nil, nil)
	if err != nil {
		t.Fatalf("EncodeTurnRefs empty: %v", err)
	}
	if len(encoded) != 3 {
		t.Fatalf("empty encoded size: got %d want 3", len(encoded))
	}
	ops, resp, err := DecodeTurnRefs(encoded)
	if err != nil || len(ops) != 0 || len(resp) != 0 {
		t.Fatalf("DecodeTurnRefs empty: ops=%v resp=%v err=%v", ops, resp, err)
	}

	// Typical continuation turn: retain 180, insert 2 messages, retain 40 tools, 1 response.
	contOps := []ContextOp{
		{Operation: OperationRetain, Count: 180},
		{Operation: OperationInsert, Count: 1, Ref: &ObjectRef{Slot: SlotMessages, ObjectHash: testHash32("m1"), SemanticHash: testHash32("ms1")}},
		{Operation: OperationInsert, Count: 1, Ref: &ObjectRef{Slot: SlotMessages, ObjectHash: testHash32("m2"), SemanticHash: testHash32("ms2")}},
		{Operation: OperationRetain, Count: 40},
	}
	contResp := []ObjectRef{
		{Slot: SlotChoice, ObjectHash: testHash32("r1"), SemanticHash: testHash32("rs1")},
	}
	contBin, err := EncodeTurnRefs(contOps, contResp)
	if err != nil {
		t.Fatalf("EncodeTurnRefs continuation: %v", err)
	}
	// 3 header + 3 retain(180) + 66*2 inserts + 2 retain(40) + 65 resp = 205 bytes!
	if len(contBin) != 205 {
		t.Fatalf("continuation size: got %d want 205", len(contBin))
	}
}

func TestDecodeTurnRefsErrors(t *testing.T) {
	valid, err := EncodeTurnRefs(
		[]ContextOp{{Operation: OperationRetain, Count: 5}},
		[]ObjectRef{{Slot: SlotOutput, ObjectHash: testHash32("o1"), SemanticHash: testHash32("os1")}},
	)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"short", []byte{1, 0}},
		{"bad_version", []byte{2, 0, 0}},
		{"trailing", append(append([]byte(nil), valid...), 0)},
		{"truncated", valid[:len(valid)-1]},
		{"bad_tag", []byte{1, 1, 0, 9, 1}},
		{"bad_slot_code", append([]byte{1, 0, 1, 99}, make([]byte, 64)...)},
		{"zero_retain", []byte{1, 1, 0, 1, 0}},
	}
	for _, tc := range cases {
		if _, _, err := DecodeTurnRefs(tc.data); !errors.Is(err, ErrReconstruction) {
			t.Errorf("%s: expected ErrReconstruction, got %v", tc.name, err)
		}
	}
	if _, _, err := DecodeTurnRefsWithLimit(valid, 0, 1); err != nil {
		t.Fatalf("within limit failed: %v", err)
	}
	if _, _, err := DecodeTurnRefsWithLimit(valid, 1, 1); err != nil {
		t.Fatalf("exact limit failed: %v", err)
	}
	if _, _, err := DecodeTurnRefsWithLimit(valid, 1, 0); err != nil {
		t.Fatalf("unbounded resp failed: %v", err)
	}
	// Limit exceeded
	twoOps, _ := EncodeTurnRefs([]ContextOp{{Operation: OperationRetain, Count: 1}, {Operation: OperationDelete, Count: 1}}, nil)
	if _, _, err := DecodeTurnRefsWithLimit(twoOps, 1, 1); !errors.Is(err, ErrReconstruction) {
		t.Fatalf("expected limit error, got %v", err)
	}
}

package auditmodel

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// TestHashDomainOutputsArePinned fixes the output of every domain-separated
// hash in canonical.go for one fixed input each. Each hash is
// SHA-256(domain || input), where the domain is a versioned prefix such as
// "llmapi-logger/content/v1\x00". These digests are content addresses and
// lookup keys already written to the database (content objects, binary
// objects, turn sequences, reconstruction checks, conversation keys and
// external references), so the domain prefixes and input framing are part of
// the storage format: if any output changes, every stored hash of that kind
// stops matching and deduplication, lookup and verification break silently.
//
// The expected values are literals computed once and must never be edited to
// make the test pass. A new hash construction gets a new domain or version
// string next to the old one instead.
func TestHashDomainOutputsArePinned(t *testing.T) {
	t.Parallel()
	canonical := []byte(`{"role":"user","content":"hello"}`)
	objectA := bytes.Repeat([]byte{0x11}, 32)
	objectB := bytes.Repeat([]byte{0x22}, 32)

	cases := []struct {
		name string
		got  []byte
		want string
	}{
		{"ContentHash (llmapi-logger/content/v1)", ContentHash(canonical), "c78dd19bb96bcf40a006df386bc5067fef9d76ed78d9638a38af1e293056f15f"},
		{"BinaryHash (llmapi-logger/binary/v1)", BinaryHash(canonical), "38671f9c2e1f667de8a4251b05d08ff503ec92d253bea46b40accde25d2c91a1"},
		{"ReconstructionHash (llmapi-logger/rebuild/v1)", ReconstructionHash(canonical), "c24d694070529ad248f54a4b0cf03eb110fe5b26fabcb0e518ee2db0d0d12f58"},
		{"SequenceHash (llmapi-logger/sequence/v1)", SequenceHash([]ObjectRef{
			{Slot: "input/0", ObjectHash: objectA},
			{Slot: "output/0", ObjectHash: objectB},
		}), "3737edec81ef59e0faf581c3b05e555d9ce9606a5f9640cb0b21975da326a996"},
		{"SequenceHash of no refs (llmapi-logger/sequence/v1)", SequenceHash(nil), "ac86f656fb515b06068042c5e890d664149f72d51098fa500bf018e5a2dfcb79"},
		{"ConversationKeyHash (llmapi-logger/conversation-key/v1)", ConversationKeyHash("conv-0001"), "14b90f9d44819844fd149ab6087cb4df0fc2a71c25b1336cdb4f77a1b2ac5d8a"},
		{"ExternalValueHash (llmapi-logger/external-ref/v1)", ExternalValueHash("file_id", "file-abc123"), "c1b785f6bc163c10daaef940786f531880da409b9c8131e1b56c6d0fee50ff57"},
	}
	for _, tc := range cases {
		if got := hex.EncodeToString(tc.got); got != tc.want {
			t.Errorf("%s = %s, want pinned %s: this hash is a stored format, so changing its domain prefix or input framing makes existing stored hashes stop matching; restore the old construction and add a new domain or version string for the new one", tc.name, got, tc.want)
		}
	}

	// The same bytes hashed as a content object and as a binary object must
	// get different addresses, or a binary payload could alias a JSON object.
	if bytes.Equal(ContentHash(canonical), BinaryHash(canonical)) {
		t.Error("ContentHash and BinaryHash agree on the same input: each hash kind must keep its own domain string so content and binary objects can never share an address")
	}
}

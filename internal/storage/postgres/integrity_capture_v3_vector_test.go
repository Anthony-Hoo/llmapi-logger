package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"llmapi-logger/internal/captureblock"
)

// The fixed test vectors of the version 3 capture payload digest.
//
// The digest is stored in capture_finalized and audit_finalized integrity
// events and re-derived from the rows by payload verification and archive
// re-verification. Its preimage is a released format: if the encoding of any
// field, its order or the domain string changes, every version 3 audit
// already written fails verification. A deliberate change needs a new domain
// version (capture-payload/v4) with the old encoder kept for existing rows;
// never update these constants to match changed output.
//
// Fixture "vector-v3": audit "vector-v3" started at 1000 and ended at 2000,
// route "chat", protocol "openai", parser "openai.chat_completions", POST
// "/v1/chat/completions", mode "available", forward "completed", capture
// "complete", status 200, TTFT 50, no block or error, NewAPI request "req-1",
// User-Agent ciphertext "ua-ciphertext"; a complete request stage and a
// partial response stage; sealed block compression 3, length 321, ciphertext
// "sealed-ciphertext"; a complete request body with an empty source stage
// (falls back to its own stage) and a partial response body with no hash.
//
// Fixture "vector-v3-bare": a client-cancelled audit with no User-Agent, no
// status, TTFT or NewAPI request, one partial request stage and no bodies.
const (
	captureV3VectorDigest     = "051a58389789f97ef17a2e9e7d2b30e29c2717c887ea2a278538a62118e9cb38"
	captureV3BareVectorDigest = "053504661cb37638bec136e208b91c9ea4046ae9f67ba682f265817d12c5c92b"
)

type captureV3Vector struct {
	name     string
	record   AuditRecord
	finish   AuditFinish
	meta     captureblock.Meta
	block    CaptureBlock
	preimage []byte
	want     string
}

func captureV3Vectors() []captureV3Vector {
	intPtr := func(value int) *int { return &value }
	int64Ptr := func(value int64) *int64 { return &value }
	stringPtr := func(value string) *string { return &value }

	full := captureV3Vector{
		name: "vector-v3",
		record: AuditRecord{
			AuditID: "vector-v3", StartedAtNS: 1000, RouteID: "chat", Protocol: "openai",
			ParserName: "openai.chat_completions", Method: "POST", Path: "/v1/chat/completions",
			Mode: "available", UserAgentEnc: []byte("ua-ciphertext"),
		},
		finish: AuditFinish{
			AuditID: "vector-v3", EndedAtNS: 2000, StatusCode: intPtr(200), TTFTNS: int64Ptr(50),
			ForwardStatus: "completed", CaptureStatus: "complete", NewAPIRequestID: stringPtr("req-1"),
		},
		meta: captureblock.Meta{
			Stages: []captureblock.StageMeta{
				{
					Stage: "request_for_newapi_received_from_nginx", State: "complete", Proto: "HTTP/1.1",
					Method: "POST", Host: "proxy.example.com", ContentLength: int64Ptr(17),
					StartedAtNS: 1001, EndedAtNS: int64Ptr(1500), ContentType: stringPtr("application/json"),
				},
				{
					Stage: "response_received_from_newapi", State: "partial", Proto: "HTTP/1.1",
					StatusCode: intPtr(200), StartedAtNS: 1600, EndedAtNS: int64Ptr(1900),
					ErrorCode: stringPtr("process_exit"), ContentType: stringPtr("text/event-stream"),
					ContentEncoding: stringPtr("gzip"),
				},
			},
			Bodies: []BodyStream{
				{
					Stage: "request_for_newapi_received_from_nginx", ObservedLength: 17, StoredLength: 17,
					SHA256: bytes.Repeat([]byte{0x11}, 32), HashComplete: true, EOFSeen: true,
					State: "complete", RetentionState: "full",
					FirstObservedAtNS: int64Ptr(1100), LastObservedAtNS: int64Ptr(1200),
				},
				{
					Stage: "response_received_from_newapi", SourceStage: "response_received_from_newapi",
					ObservedLength: 64, State: "partial", RetentionState: "metadata",
					ErrorCode: stringPtr("process_exit"),
				},
			},
		},
		block: CaptureBlock{SealedComp: 3, SealedLen: 321, SealedEnc: []byte("sealed-ciphertext")},
		want:  captureV3VectorDigest,
	}
	var p vectorPreimage
	p.WriteString("llmapi-logger/capture-payload/v3\x00")
	p.s("vector-v3")
	p.i(1000)
	p.i(2000)
	for _, value := range []string{"chat", "openai", "openai.chat_completions", "POST", "/v1/chat/completions", "available", "completed", "complete"} {
		p.s(value)
	}
	p.i(200)     // status_code
	p.i(50)      // ttft_ns
	p.null()     // blocked_by
	p.null()     // block_code
	p.null()     // error_code
	p.s("req-1") // newapi_request_id
	p.hashOf("ua-ciphertext")
	p.s("stage")
	for _, value := range []string{"request_for_newapi_received_from_nginx", "complete", "HTTP/1.1", "POST", "proxy.example.com"} {
		p.s(value)
	}
	p.null() // status_code
	p.i(17)
	p.i(1001)
	p.i(1500)
	p.null() // error_code
	p.s("application/json")
	p.null() // content_encoding
	p.s("stage")
	for _, value := range []string{"response_received_from_newapi", "partial", "HTTP/1.1", "", ""} {
		p.s(value)
	}
	p.i(200)
	p.null() // content_length
	p.i(1600)
	p.i(1900)
	p.s("process_exit")
	p.s("text/event-stream")
	p.s("gzip")
	p.s("sealed")
	p.i(3)
	p.i(321)
	p.hashOf("sealed-ciphertext")
	p.s("body")
	p.s("request_for_newapi_received_from_nginx")
	p.s("request_for_newapi_received_from_nginx") // empty source stage falls back to the stage
	p.i(17)
	p.f(bytes.Repeat([]byte{0x11}, 32))
	p.i(1)
	p.i(1)
	p.s("complete")
	p.i(1100)
	p.i(1200)
	p.null()
	p.s("body")
	p.s("response_received_from_newapi")
	p.s("response_received_from_newapi")
	p.i(64)
	p.null() // sha256
	p.i(0)
	p.i(0)
	p.s("partial")
	p.null()
	p.null()
	p.s("process_exit")
	full.preimage = bytes.Clone(p.Bytes())

	bare := captureV3Vector{
		name: "vector-v3-bare",
		record: AuditRecord{
			AuditID: "vector-v3-bare", StartedAtNS: 1000, RouteID: "chat", Protocol: "openai",
			ParserName: "openai.chat_completions", Method: "POST", Path: "/v1/chat/completions",
			Mode: "available",
		},
		finish: AuditFinish{
			AuditID: "vector-v3-bare", EndedAtNS: 1500, ForwardStatus: "client_cancelled",
			CaptureStatus: "partial", ErrorCode: stringPtr("client_cancelled"),
		},
		meta: captureblock.Meta{
			Stages: []captureblock.StageMeta{{
				Stage: "request_for_newapi_received_from_nginx", State: "partial", Proto: "HTTP/2.0",
				Method: "GET", Host: "proxy.example.com", ContentLength: int64Ptr(-1),
				StartedAtNS: 1001, EndedAtNS: int64Ptr(1400), ErrorCode: stringPtr("client_cancelled"),
			}},
		},
		block: CaptureBlock{SealedComp: 0, SealedLen: 40, SealedEnc: []byte("bare-sealed-ciphertext")},
		want:  captureV3BareVectorDigest,
	}
	var b vectorPreimage
	b.WriteString("llmapi-logger/capture-payload/v3\x00")
	b.s("vector-v3-bare")
	b.i(1000)
	b.i(1500)
	for _, value := range []string{"chat", "openai", "openai.chat_completions", "POST", "/v1/chat/completions", "available", "client_cancelled", "partial"} {
		b.s(value)
	}
	b.null() // status_code
	b.null() // ttft_ns
	b.null() // blocked_by
	b.null() // block_code
	b.s("client_cancelled")
	b.null() // newapi_request_id
	b.null() // user_agent_enc
	b.s("stage")
	for _, value := range []string{"request_for_newapi_received_from_nginx", "partial", "HTTP/2.0", "GET", "proxy.example.com"} {
		b.s(value)
	}
	b.null() // status_code
	b.i(-1)
	b.i(1001)
	b.i(1400)
	b.s("client_cancelled")
	b.null() // content_type
	b.null() // content_encoding
	b.s("sealed")
	b.i(0)
	b.i(40)
	b.hashOf("bare-sealed-ciphertext")
	bare.preimage = bytes.Clone(b.Bytes())
	return []captureV3Vector{full, bare}
}

// The version 3 capture digest that the write path computes in memory (and
// that the PostgreSQL re-derivation shares through encodeCapturePayloadV3 and
// the meta_bin codec) equals the hand-built preimage and the fixed vector.
func TestCapturePayloadDigestV3Vector(t *testing.T) {
	for _, vector := range captureV3Vectors() {
		metaBin, err := captureblock.EncodeMeta(vector.record.StartedAtNS, vector.meta)
		if err != nil {
			t.Fatalf("%s: encode meta: %v", vector.name, err)
		}
		block := vector.block
		block.MetaBin = metaBin
		got, err := capturePayloadDigestV3InMem(vector.record, vector.finish, block)
		if err != nil {
			t.Fatalf("%s: %v", vector.name, err)
		}
		preimageSum := sha256.Sum256(vector.preimage)
		if hex.EncodeToString(preimageSum[:]) != vector.want {
			t.Errorf("%s: the hand-built preimage hashes to %x, but the pinned vector is %s: the test fixture and the constant disagree; fix the fixture, never the constant.", vector.name, preimageSum, vector.want)
		}
		if hex.EncodeToString(got) != vector.want {
			t.Errorf("%s: capture payload digest v3 = %x, pinned %s: the v3 preimage is a released format that existing integrity events were signed over, so it must stay byte for byte; revert the encoding change, or introduce capture-payload/v4 and keep v3 for existing audits.", vector.name, got, vector.want)
		}
	}
}

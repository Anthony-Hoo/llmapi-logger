package openai

import (
	"bytes"
	"context"
	"testing"

	"llmapi-logger/internal/auditmodel"
	base "llmapi-logger/internal/parser"
	"llmapi-logger/internal/security"
)

func testToolsCipher(t *testing.T) security.Cipher {
	t.Helper()
	cipher, err := security.NewAESGCM(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return cipher
}

func TestChatRequestSplitsToolsV2AndDeduplicates(t *testing.T) {
	t.Parallel()
	parser, err := New(ChatCompletions)
	if err != nil {
		t.Fatal(err)
	}
	cipher := testToolsCipher(t)

	body1 := `{"model":"gpt-example","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"read_file","parameters":{"type":"object"}}},{"type":"function","function":{"name":"write_file","parameters":{"type":"object"}}}]}`
	body2 := `{"model":"gpt-example","messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"ok"}],"tools":[{"type":"function","function":{"name":"read_file","parameters":{"type":"object"}}},{"type":"function","function":{"name":"search","parameters":{"type":"object"}}}]}`

	prep := func(id, req string) (auditmodel.Turn, auditmodel.PreparedTurn) {
		input := base.Input{
			AuditID:  id,
			Protocol: "openai",
			Endpoint: "/v1/chat/completions",
			Request:  base.BodySource{Present: true, Complete: true, ContentType: "application/json", Data: []byte(req)},
		}
		res := parser.Parse(context.Background(), input)
		if res.Status != base.StatusOK {
			t.Fatalf("parse status=%s err=%s", res.Status, res.ErrorCode)
		}
		turn, err := parser.NormalizeAudit(context.Background(), input, res)
		if err != nil {
			t.Fatal(err)
		}
		turn.CreatedAtNS = 1
		prepared, err := auditmodel.Prepare(turn, cipher)
		if err != nil {
			t.Fatal(err)
		}
		return turn, prepared
	}

	turn1, prep1 := prep("chat-1", body1)
	if turn1.RequestLayout != auditmodel.LayoutOpenAIChatRequestTools {
		t.Fatalf("layout = %s, want %s", turn1.RequestLayout, auditmodel.LayoutOpenAIChatRequestTools)
	}
	if _, exists := turn1.RequestEnvelope.(map[string]any)["tools"]; exists {
		t.Fatal("tools must be removed from envelope")
	}
	if len(turn1.RequestItems) != 3 || turn1.RequestItems[1].Slot != auditmodel.SlotTools || turn1.RequestItems[2].Slot != auditmodel.SlotTools {
		t.Fatalf("unexpected items: %+v", turn1.RequestItems)
	}

	_, prep2 := prep("chat-2", body2)
	if !bytes.Equal(prep1.RequestEnvelopeHash, prep2.RequestEnvelopeHash) {
		t.Fatal("changing one tool should not change request envelope hash")
	}
	// Tool 0 ("read_file") is identical across both turns.
	if !bytes.Equal(prep1.RequestRefs[1].ObjectHash, prep2.RequestRefs[2].ObjectHash) {
		t.Fatal("unchanged tool did not reuse object hash across turns")
	}
	// Tool 1 ("write_file" vs "search") differs.
	if bytes.Equal(prep1.RequestRefs[2].ObjectHash, prep2.RequestRefs[3].ObjectHash) {
		t.Fatal("modified tool should have a distinct object hash")
	}

	// Empty tools stays on v1 layout.
	emptyTurn, _ := prep("chat-empty", `{"model":"gpt-example","messages":[{"role":"user","content":"hi"}],"tools":[]}`)
	if emptyTurn.RequestLayout != auditmodel.LayoutOpenAIChatRequest {
		t.Fatalf("empty tools layout = %s, want v1", emptyTurn.RequestLayout)
	}
}

func TestResponsesRequestAndStreamEchoSharePerToolObjects(t *testing.T) {
	t.Parallel()
	parser, err := New(Responses)
	if err != nil {
		t.Fatal(err)
	}
	cipher := testToolsCipher(t)

	toolsJSON := `[{"type":"function","name":"lookup","parameters":{"type":"object"}},{"type":"function","name":"edit","parameters":{"type":"object"}}]`
	reqBody := `{"model":"gpt-example","instructions":"be brief","input":[{"role":"user","content":"hello"}],"tools":` + toolsJSON + `,"stream":true}`
	respSSE := "event: response.completed\ndata: {\"type\":\"response.completed\",\"sequence_number\":1,\"response\":{\"id\":\"resp_1\",\"object\":\"response\",\"status\":\"completed\",\"model\":\"gpt-example\",\"instructions\":\"be brief\",\"tools\":" + toolsJSON + ",\"output\":[{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"done\"}]}]}}\n\n"

	input := base.Input{
		AuditID:  "resp-tools-1",
		Protocol: "openai",
		Endpoint: "/v1/responses",
		Request:  base.BodySource{Present: true, Complete: true, ContentType: "application/json", Data: []byte(reqBody)},
		Response: base.BodySource{Present: true, Complete: true, ContentType: "text/event-stream", Data: []byte(respSSE)},
	}
	res := parser.Parse(context.Background(), input)
	if res.Status != base.StatusOK {
		t.Fatalf("parse status=%s err=%s", res.Status, res.ErrorCode)
	}
	turn, err := parser.NormalizeAudit(context.Background(), input, res)
	if err != nil {
		t.Fatal(err)
	}
	if turn.RequestLayout != auditmodel.LayoutOpenAIResponsesRequestArrayTools {
		t.Fatalf("request layout = %s", turn.RequestLayout)
	}
	turn.CreatedAtNS = 1
	prepared, err := auditmodel.Prepare(turn, cipher)
	if err != nil {
		t.Fatal(err)
	}

	reqToolHashes := make([][]byte, 0, 2)
	for _, ref := range prepared.RequestRefs {
		if ref.Slot == auditmodel.SlotTools {
			reqToolHashes = append(reqToolHashes, ref.ObjectHash)
		}
	}
	respToolHashes := make([][]byte, 0, 2)
	for _, ref := range prepared.ResponseRefs {
		if ref.Slot == auditmodel.SlotTools {
			respToolHashes = append(respToolHashes, ref.ObjectHash)
		}
	}
	if len(reqToolHashes) != 2 || len(respToolHashes) != 2 {
		t.Fatalf("tool ref counts req=%d resp=%d", len(reqToolHashes), len(respToolHashes))
	}
	for i := range reqToolHashes {
		if !bytes.Equal(reqToolHashes[i], respToolHashes[i]) {
			t.Fatalf("echoed response tool %d did not deduplicate with request tool", i)
		}
	}

	// Single and None input variants with tools.
	for _, tc := range []struct {
		name   string
		req    string
		layout string
	}{
		{"single", `{"model":"gpt-example","input":"hi","tools":` + toolsJSON + `}`, auditmodel.LayoutOpenAIResponsesRequestSingleTools},
		{"none", `{"model":"gpt-example","previous_response_id":"resp_0","tools":` + toolsJSON + `}`, auditmodel.LayoutOpenAIResponsesRequestNoneTools},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := base.Input{
				AuditID:  "resp-" + tc.name,
				Protocol: "openai",
				Endpoint: "/v1/responses",
				Request:  base.BodySource{Present: true, Complete: true, ContentType: "application/json", Data: []byte(tc.req)},
			}
			r := parser.Parse(context.Background(), in)
			tr, err := parser.NormalizeAudit(context.Background(), in, r)
			if err != nil {
				t.Fatal(err)
			}
			if tr.RequestLayout != tc.layout {
				t.Fatalf("layout = %s, want %s", tr.RequestLayout, tc.layout)
			}
			tr.CreatedAtNS = 1
			if _, err := auditmodel.Prepare(tr, cipher); err != nil {
				t.Fatal(err)
			}
		})
	}
}

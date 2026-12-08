package insights

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"llmapi-logger/internal/conversation"
)

var updateAnalysisGolden = flag.Bool("update-analysis", false, "rewrite testdata/analysis_golden.json")

const analysisGoldenPath = "testdata/analysis_golden.json"

// analysisGolden is the pinned analyzer output of the protocol fixtures and
// the AnalysisVersion it was generated under.
type analysisGolden struct {
	AnalysisVersion int                   `json:"analysis_version"`
	Cases           []analysisGoldenCase  `json:"cases"`
	Agents          []analysisGoldenAgent `json:"agents"`
}

type analysisGoldenCase struct {
	Name     string          `json:"name"`
	Analysis json.RawMessage `json:"analysis"`
	Detail   goldenDetail    `json:"detail"`
}

// goldenDetail is the encrypted detail reduced to one reviewable line per
// item, tool and file operation; summaries and item fingerprints are digested.
type goldenDetail struct {
	Items     []string `json:"items"`
	Tools     []string `json:"tools"`
	FileOps   []string `json:"file_ops"`
	Summaries string   `json:"summaries"`
	ItemFPRs  string   `json:"item_fprs"`
	Truncated bool     `json:"truncated,omitempty"`
}

type analysisGoldenAgent struct {
	Name     string        `json:"name"`
	Identity AgentIdentity `json:"identity"`
}

// TestAnalysisOutputIsPinnedToVersion pins what Analyze and IdentifyAgent
// produce for the protocol fixtures under testdata, with the built-in
// vocabulary and a fixed fingerprinter, to insights.AnalysisVersion.
//
// Rule: whenever the same captured evidence would yield a different stored
// analysis (plaintext row fields or encrypted detail, including a change to
// the built-in vocabulary), AnalysisVersion must be bumped. The backfill only
// recomputes rows whose analysis_version is older than the current one, so an
// unbumped change leaves old rows computed by the old logic next to new rows
// computed by the new one, and aggregates silently mix the two.
//
// A diff with an unchanged AnalysisVersion fails; after a bump the golden is
// regenerated with: go test ./internal/insights -run TestAnalysisOutputIsPinnedToVersion -update-analysis
func TestAnalysisOutputIsPinnedToVersion(t *testing.T) {
	got := buildAnalysisGolden(t)
	encoded, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	encoded = append(encoded, '\n')
	if *updateAnalysisGolden {
		if err := os.WriteFile(analysisGoldenPath, encoded, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	const regenerate = "go test ./internal/insights -run TestAnalysisOutputIsPinnedToVersion -update-analysis"
	raw, err := os.ReadFile(analysisGoldenPath)
	if err != nil {
		t.Fatalf("read %s: %v; create it with: %s", analysisGoldenPath, err, regenerate)
	}
	raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	var want analysisGolden
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatalf("decode %s: %v; regenerate it with: %s", analysisGoldenPath, err, regenerate)
	}
	if want.AnalysisVersion != AnalysisVersion {
		t.Fatalf("%s was generated for insights.AnalysisVersion %d but the constant is now %d; "+
			"if the bump is intended, regenerate the golden with: %s", analysisGoldenPath, want.AnalysisVersion, AnalysisVersion, regenerate)
	}
	if !bytes.Equal(raw, encoded) {
		t.Fatalf("analysis output changed for the same evidence but insights.AnalysisVersion is still %d:\n%s\n"+
			"Bump the version constant insights.AnalysisVersion (internal/insights/types.go) so the backfill recomputes old rows, "+
			"then regenerate the golden with: %s", AnalysisVersion, goldenLineDiff(string(raw), string(encoded)), regenerate)
	}
}

func buildAnalysisGolden(t *testing.T) analysisGolden {
	t.Helper()
	read := func(name string) []byte {
		// Fixtures may be checked out with CRLF; the golden must not depend on it.
		data, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	}
	respond := func(parts ...conversation.Part) *conversation.Conversation {
		conv := conversation.New()
		conv.Append(conversation.Message{Role: conversation.RoleAssistant, Phase: conversation.PhaseResponse, Content: parts})
		return conv
	}
	call := func(name, args string) conversation.Part {
		return conversation.Part{Type: conversation.PartToolCall, Name: name, Arguments: args}
	}
	first, last := int64(1_000), int64(5_000)
	input, cached, output := int64(120), int64(30), int64(17)
	usage := Usage{UncachedInput: &input, CacheRead: &cached, Output: &output}
	cases := []struct {
		name  string
		input Input
	}{
		{"openai_chat", Input{Protocol: "openai", Endpoint: "chat_completions", Request: read("openai_chat.json"), RequestModel: "gpt-test",
			Response: read("openai_chat_stream.sse"), ResponseIsStream: true, Conversation: respond(conversation.Text("Hello")),
			Usage: usage, FirstEventNS: &first, LastEventNS: &last}},
		{"openai_responses", Input{Protocol: "openai", Endpoint: "responses", Request: read("openai_responses.json"), ResponseModel: "gpt-resp",
			Response: read("responses_stream.sse"), ResponseIsStream: true, Conversation: respond(call("shell", `{"cmd":["ls"]}`))}},
		{"openai_completions", Input{Protocol: "openai", Endpoint: "completions", Request: read("openai_completions.json")}},
		{"anthropic_claude_code", Input{Protocol: "anthropic", Endpoint: "messages", Request: read("anthropic_claude_code.json"), RequestModel: "claude-test",
			Response: read("anthropic_stream.sse"), ResponseIsStream: true,
			Conversation: respond(conversation.Reasoning("hm"), call("Edit", `{"file_path":"a.go","old_string":"a\nb","new_string":"c"}`))}},
		{"gemini_generate", Input{Protocol: "gemini", Endpoint: "generateContent", Request: read("gemini_generate.json"), RequestModel: "gemini-test",
			Response: []byte(`{"candidates":[{"finishReason":"STOP"}]}`), Conversation: respond(call("get_weather", "{}"))}},
		{"gemini_stream", Input{Protocol: "gemini", Endpoint: "streamGenerateContent", Request: read("gemini_generate.json"),
			Response: read("gemini_stream.json"), ResponseIsStream: true}},
	}
	golden := analysisGolden{AnalysisVersion: AnalysisVersion}
	for _, tc := range cases {
		analysis, err := Analyze(tc.input, nil, testFingerprinter{})
		if err != nil {
			t.Fatalf("%s: Analyze: %v", tc.name, err)
		}
		detail := analysis.Detail
		// Every Analysis field except Detail, which is pinned in reduced form below.
		var fields map[string]json.RawMessage
		if encoded, err := json.Marshal(analysis); err != nil {
			t.Fatal(err)
		} else if err := json.Unmarshal(encoded, &fields); err != nil {
			t.Fatal(err)
		}
		delete(fields, "Detail")
		row, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		reduced := goldenDetail{Items: []string{}, Tools: []string{}, FileOps: []string{}, Truncated: detail.Truncated}
		var summaries strings.Builder
		for _, item := range detail.Items {
			reduced.Items = append(reduced.Items, fmt.Sprintf("%d %s/%s role=%s tokens=%d label=%q", item.Index, item.Category, item.Kind, item.Role, item.Tokens, item.Label))
			summaries.WriteString(item.Summary)
			summaries.WriteByte(0)
		}
		for _, tool := range detail.Tools {
			reduced.Tools = append(reduced.Tools, fmt.Sprintf("%s tokens=%d source=%s", tool.Name, tool.Tokens, tool.Source))
		}
		for _, op := range detail.FileOps {
			reduced.FileOps = append(reduced.FileOps, fmt.Sprintf("%s %s %q +%d -%d", op.Tool, op.Op, op.Path, op.AddedLines, op.RemovedLines))
		}
		reduced.Summaries = goldenDigest([]byte(summaries.String()))
		reduced.ItemFPRs = goldenDigest([]byte(strings.Join(detail.ItemFPRs, ",")))
		golden.Cases = append(golden.Cases, analysisGoldenCase{Name: tc.name, Analysis: row, Detail: reduced})
	}
	chat := []byte(`{"messages":[{"role":"user","content":"hello"}]}`)
	agents := []struct {
		name    string
		headers http.Header
	}{
		{"codex_subagent", headerSet("User-Agent", "codex_cli_rs/0.1", "session-id", "root-a", "thread-id", "child-b",
			"x-codex-parent-thread-id", "root-a", "x-openai-subagent", "collab_spawn")},
		{"claude_code_agent", headerSet("User-Agent", "claude-cli/2.1.90", "X-Claude-Code-Session-Id", "cc-root", "X-Claude-Code-Agent-Id", "cc-agent")},
		{"unknown_client", headerSet("User-Agent", "curl/8.0")},
	}
	for _, agent := range agents {
		identity := IdentifyAgent(Input{Protocol: "openai", Endpoint: "chat_completions", Request: chat, Headers: agent.headers}, nil)
		golden.Agents = append(golden.Agents, analysisGoldenAgent{Name: agent.name, Identity: identity})
	}
	return golden
}

func goldenDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:8])
}

// goldenLineDiff lists the lines only one side has, at most 40 of them.
func goldenLineDiff(want, got string) string {
	count := func(text string) map[string]int {
		lines := map[string]int{}
		for _, line := range strings.Split(text, "\n") {
			lines[strings.TrimSpace(line)]++
		}
		return lines
	}
	wantLines, gotLines := count(want), count(got)
	var report []string
	for _, line := range strings.Split(want, "\n") {
		if key := strings.TrimSpace(line); gotLines[key] < wantLines[key] {
			report = append(report, "- "+key)
		}
	}
	for _, line := range strings.Split(got, "\n") {
		if key := strings.TrimSpace(line); wantLines[key] < gotLines[key] {
			report = append(report, "+ "+key)
		}
	}
	if len(report) > 40 {
		report = append(report[:40], fmt.Sprintf("... %d more", len(report)-40))
	}
	return strings.Join(report, "\n")
}

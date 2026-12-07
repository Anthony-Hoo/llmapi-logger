package bodycodec

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/klauspost/compress/dict"
	"github.com/klauspost/compress/zstd"
)

var updateDicts = flag.Bool("update-dicts", false, "regenerate frozen zstd dictionaries from synthetic fixtures")

// Pinned SHA-256 digests of the frozen embedded dictionaries.
// Once frozen, dictionaries must never change because historical zstd_h1 and
// zstd_j1 payloads in PostgreSQL and cold archives depend on exact bytes.
const (
	frozenHTTPHeadersV1SHA256 = "9eb86dc7d70983286ef5e4b8552af7e32e36f7858a722001a8b58e4c642056b5"
	frozenLLMJSONV1SHA256     = "7db57a70523df7096e568dc4b0db480b6d74896d53f6620937f2c9d901c9b432"
)

func TestFrozenDicts(t *testing.T) {
	if *updateDicts {
		h1, err := buildSyntheticHTTPHeadersDict()
		if err != nil {
			t.Fatalf("build http_headers_v1.dict: %v", err)
		}
		j1, err := buildSyntheticLLMJSONDict()
		if err != nil {
			t.Fatalf("build llm_json_v1.dict: %v", err)
		}
		if err := os.WriteFile(filepath.Join("dicts", "http_headers_v1.dict"), h1, 0o644); err != nil {
			t.Fatalf("write http_headers_v1.dict: %v", err)
		}
		if err := os.WriteFile(filepath.Join("dicts", "llm_json_v1.dict"), j1, 0o644); err != nil {
			t.Fatalf("write llm_json_v1.dict: %v", err)
		}
		h1Sum := sha256.Sum256(h1)
		j1Sum := sha256.Sum256(j1)
		t.Logf("generated http_headers_v1.dict: %d bytes, sha256=%s", len(h1), hex.EncodeToString(h1Sum[:]))
		t.Logf("generated llm_json_v1.dict: %d bytes, sha256=%s", len(j1), hex.EncodeToString(j1Sum[:]))
		return
	}

	if len(dictHTTPHeadersV1) == 0 || len(dictLLMJSONV1) == 0 {
		t.Fatal("embedded dictionaries are empty")
	}
	h1Sum := sha256.Sum256(dictHTTPHeadersV1)
	j1Sum := sha256.Sum256(dictLLMJSONV1)
	if frozenHTTPHeadersV1SHA256 != "" && hex.EncodeToString(h1Sum[:]) != frozenHTTPHeadersV1SHA256 {
		t.Fatalf("http_headers_v1.dict sha256 = %s, want %s", hex.EncodeToString(h1Sum[:]), frozenHTTPHeadersV1SHA256)
	}
	if frozenLLMJSONV1SHA256 != "" && hex.EncodeToString(j1Sum[:]) != frozenLLMJSONV1SHA256 {
		t.Fatalf("llm_json_v1.dict sha256 = %s, want %s", hex.EncodeToString(j1Sum[:]), frozenLLMJSONV1SHA256)
	}
	// Verify both embedded dictionaries initialize encoders and decoders cleanly.
	if err := zstdH1.init(); err != nil {
		t.Fatalf("init zstd_h1: %v", err)
	}
	if err := zstdJ1.init(); err != nil {
		t.Fatalf("init zstd_j1: %v", err)
	}
}

func TestZstdBoundedMemoryUnderConcurrency(t *testing.T) {
	// Exercise all 3 codec pairs concurrently across 32 goroutines and verify
	// retained Go heap stays bounded (regression test for #30 §5.2).
	hdr := syntheticHeaderCorpus()[0]
	js := syntheticLLMJSONCorpus()[12]
	large := bytes.Repeat(js, 256) // ~100 KB

	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				if c, enc, err := EncodeAdaptiveWithDict(hdr, CompressionZSTDH1); err != nil {
					t.Errorf("h1 encode: %v", err)
					return
				} else if _, err := Decode(enc, c, len(hdr)); err != nil {
					t.Errorf("h1 decode: %v", err)
					return
				}
				if c, enc, err := EncodeAdaptiveWithDict(js, CompressionZSTDJ1); err != nil {
					t.Errorf("j1 encode: %v", err)
					return
				} else if _, err := Decode(enc, c, len(js)); err != nil {
					t.Errorf("j1 decode: %v", err)
					return
				}
				if c, enc, err := EncodeAdaptive(large); err != nil {
					t.Errorf("plain encode: %v", err)
					return
				} else if _, err := Decode(enc, c, len(large)); err != nil {
					t.Errorf("plain decode: %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("after 32-goroutine zstd burst: HeapAlloc=%.1f MB, HeapInuse=%.1f MB, Sys=%.1f MB",
		float64(ms.HeapAlloc)/(1<<20), float64(ms.HeapInuse)/(1<<20), float64(ms.Sys)/(1<<20))
	if ms.HeapInuse > 128<<20 {
		t.Fatalf("zstd codecs retained excessive heap: HeapInuse = %.1f MB (want <= 128 MB)", float64(ms.HeapInuse)/(1<<20))
	}
}

func buildSyntheticHTTPHeadersDict() ([]byte, error) {
	samples := syntheticHeaderCorpus()
	return dict.BuildZstdDict(samples, dict.Options{
		MaxDictSize:    24 * 1024,
		HashBytes:      4,
		ZstdDictID:     DictIDHTTPHeadersV1,
		ZstdDictCompat: true,
		ZstdLevel:      zstd.SpeedDefault,
	})
}

func buildSyntheticLLMJSONDict() ([]byte, error) {
	samples := syntheticLLMJSONCorpus()
	return dict.BuildZstdDict(samples, dict.Options{
		MaxDictSize:    32 * 1024,
		HashBytes:      4,
		ZstdDictID:     DictIDLLMJSONV1,
		ZstdDictCompat: true,
		ZstdLevel:      zstd.SpeedDefault,
	})
}

// syntheticHeaderCorpus generates strictly synthetic, public-safe captureblock
// sealed payloads (LLCS\x01 + request_uri + LLHB\x01 stages) covering OpenAI,
// Anthropic, and Gemini proxy traffic.
func syntheticHeaderCorpus() [][]byte {
	uris := []string{
		"/v1/chat/completions",
		"/v1/responses",
		"/v1/messages",
		"/v1/messages?beta=true",
		"/v1/messages/count_tokens",
		"/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse",
		"/v1beta/models/gemini-2.5-flash:generateContent",
		"/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse",
		"/v1/embeddings",
		"/v1/completions",
		"/v1/images/generations",
		"/v1/audio/transcriptions",
	}
	userAgents := []string{
		"OpenAI/Python 1.95.0",
		"OpenAI/JS 4.104.0",
		"OpenAI/Go 1.12.0",
		"Anthropic/JS 0.60.0",
		"Anthropic/Python 0.52.0",
		"claude-cli/1.0.50 (external, cli)",
		"codex_cli_rs/0.20.0 (Linux; x86_64)",
		"opencode/0.9.0 (darwin; arm64)",
		"google-genai-sdk/1.15.0 gl-python/3.12.0",
		"ExampleSDK/1.42.0 (example-agent; runtime 22.11.0)",
		"python-httpx/0.28.1",
		"undici/6.21.0",
		"curl/8.7.1",
		"Go-http-client/1.1",
	}
	respCTs := []string{
		"text/event-stream; charset=utf-8",
		"text/event-stream",
		"application/json",
		"application/json; charset=utf-8",
	}
	hosts := []string{
		"api.example.com",
		"llm.example.com",
		"gateway.example.net",
		"proxy.example.org",
	}
	betas := []string{
		"prompt-caching-2024-07-31,interleaved-thinking-2025-05-14",
		"claude-code-20250219,interleaved-thinking-2025-05-14,fine-grained-tool-streaming-2025-05-14",
		"extended-cache-ttl-2025-04-11,output-128k-2025-02-19",
		"responses=v1,assistants=v2",
	}
	var samples [][]byte
	for i := 0; i < 160; i++ {
		uri := uris[i%len(uris)]
		ua := userAgents[i%len(userAgents)]
		respCT := respCTs[i%len(respCTs)]
		host := hosts[i%len(hosts)]

		inbound := map[string][]string{
			"Accept":                      {"application/json"},
			"Accept-Encoding":             {"gzip, deflate, br, zstd"},
			"Accept-Language":             {"en-US,en;q=0.9"},
			"Authorization":               {fmt.Sprintf("Bearer sk-example-placeholder-%08x", i)},
			"Cache-Control":               {"no-cache"},
			"Connection":                  {"keep-alive"},
			"Content-Length":              {fmt.Sprintf("%d", 1024+i*731)},
			"Content-Type":                {"application/json"},
			"Host":                        {host},
			"Origin":                      {"https://app.example.com"},
			"Referer":                     {"https://app.example.com/chat"},
			"User-Agent":                  {ua},
			"X-Forwarded-For":             {fmt.Sprintf("192.0.2.%d, 198.51.100.%d", 1+(i%200), 1+(i%50))},
			"X-Forwarded-Host":            {host},
			"X-Forwarded-Port":            {"443"},
			"X-Forwarded-Proto":           {"https"},
			"X-Real-Ip":                   {fmt.Sprintf("192.0.2.%d", 1+(i%200))},
			"X-Request-Id":                {fmt.Sprintf("req_example_%06d", i)},
			"X-Stainless-Arch":            {"x64"},
			"X-Stainless-Lang":            {"js"},
			"X-Stainless-Os":              {"Linux"},
			"X-Stainless-Package-Version": {"0.60.0"},
			"X-Stainless-Retry-Count":     {"0"},
			"X-Stainless-Runtime":         {"node"},
			"X-Stainless-Runtime-Version": {"v22.11.0"},
			"X-Stainless-Timeout":         {"600"},
			"X-Title":                     {"Example Coding Agent"},
			"Http-Referer":                {"https://app.example.com"},
		}
		if i%2 == 0 {
			inbound["Accept"] = []string{"text/event-stream"}
			inbound["X-Stainless-Lang"] = []string{"python"}
			inbound["X-Stainless-Runtime"] = []string{"CPython"}
			inbound["X-Stainless-Runtime-Version"] = []string{"3.12.8"}
		}
		if i%3 == 0 {
			inbound["Anthropic-Version"] = []string{"2023-06-01"}
			inbound["Anthropic-Beta"] = []string{betas[i%len(betas)]}
			inbound["Anthropic-Dangerous-Direct-Browser-Access"] = []string{"true"}
			inbound["X-Api-Key"] = []string{fmt.Sprintf("sk-ant-example-%08x", i)}
			inbound["X-Claude-Code-Session-Id"] = []string{fmt.Sprintf("sess_example_%06d", i%16)}
			inbound["X-Claude-Code-Agent-Id"] = []string{fmt.Sprintf("agent_example_%04d", i%8)}
		}
		if i%4 == 0 {
			inbound["X-Goog-Api-Key"] = []string{fmt.Sprintf("AIzaExampleKey%08x", i)}
			inbound["X-Goog-Api-Client"] = []string{"google-genai-sdk/1.15.0 gl-python/3.12.0"}
			inbound["X-Client-Data"] = []string{"example-client-data"}
		}
		if i%5 == 0 {
			inbound["Openai-Beta"] = []string{betas[3]}
			inbound["Openai-Organization"] = []string{"org-example000000"}
			inbound["Openai-Project"] = []string{"proj_example000000"}
			inbound["Session_id"] = []string{fmt.Sprintf("codex_sess_%06d", i%12)}
			inbound["Originator"] = []string{"codex_cli_rs"}
		}

		sent := make(map[string][]string, len(inbound)+2)
		for k, v := range inbound {
			sent[k] = v
		}
		sent["Accept-Encoding"] = []string{"identity"}
		sent["Host"] = []string{"newapi.example.internal:3000"}

		resp := map[string][]string{
			"Access-Control-Allow-Origin":     {"*"},
			"Access-Control-Expose-Headers":   {"X-Request-Id, X-Oneapi-Request-Id"},
			"Cache-Control":                   {"no-cache, no-store, must-revalidate"},
			"Cf-Cache-Status":                 {"DYNAMIC"},
			"Cf-Ray":                          {fmt.Sprintf("8f1234567890%04x-SJC", i)},
			"Connection":                      {"keep-alive"},
			"Content-Type":                    {respCT},
			"Date":                            {fmt.Sprintf("Mon, 02 Nov 2026 08:%02d:%02d GMT", i%60, (i*7)%60)},
			"Openai-Organization":             {"org-example000000"},
			"Openai-Processing-Ms":            {fmt.Sprintf("%d", 120+i*15)},
			"Openai-Version":                  {"2020-10-01"},
			"Request-Id":                      {fmt.Sprintf("req_01Example%08x", i)},
			"Server":                          {"example-gateway"},
			"Strict-Transport-Security":       {"max-age=31536000; includeSubDomains; preload"},
			"Transfer-Encoding":               {"chunked"},
			"Vary":                            {"Origin", "Accept-Encoding", "Access-Control-Request-Method", "Access-Control-Request-Headers"},
			"Via":                             {"1.1 example-proxy"},
			"X-Accel-Buffering":               {"no"},
			"X-Content-Type-Options":          {"nosniff"},
			"X-Frame-Options":                 {"DENY"},
			"X-Oneapi-Request-Id":             {fmt.Sprintf("202611020800000000000000%08x", i)},
			"X-Ratelimit-Limit-Requests":      {"5000"},
			"X-Ratelimit-Limit-Tokens":        {"4000000"},
			"X-Ratelimit-Remaining-Requests":  {fmt.Sprintf("%d", 4999-i)},
			"X-Ratelimit-Remaining-Tokens":    {fmt.Sprintf("%d", 3950000-i*1200)},
			"X-Ratelimit-Reset-Requests":      {"12ms"},
			"X-Ratelimit-Reset-Tokens":        {"1s"},
			"Anthropic-Ratelimit-Requests-Limit":     {"4000"},
			"Anthropic-Ratelimit-Requests-Remaining": {fmt.Sprintf("%d", 3999-i)},
			"Anthropic-Ratelimit-Tokens-Limit":       {"2000000"},
			"Anthropic-Ratelimit-Tokens-Remaining":   {fmt.Sprintf("%d", 1980000-i*900)},
		}

		var trailers map[string][]string
		if i%6 == 0 {
			trailers = map[string][]string{"X-Stream-Status": {"completed"}, "Grpc-Status": {"0"}}
		}
		llhb := encodeSyntheticLLHB([4]map[string][]string{inbound, sent, resp, resp}, trailers)
		llcs := make([]byte, 0, 6+len(uri)+len(llhb))
		llcs = append(llcs, 'L', 'L', 'C', 'S', 0x01, 0x01)
		llcs = binary.AppendUvarint(llcs, uint64(len(uri)))
		llcs = append(llcs, uri...)
		llcs = append(llcs, llhb...)
		samples = append(samples, llcs)
		if i%3 == 0 {
			samples = append(samples, llhb)
		}
	}
	return samples
}

func encodeSyntheticLLHB(stages [4]map[string][]string, respSentTrailers map[string][]string) []byte {
	var buf bytes.Buffer
	buf.WriteString("LLHB")
	buf.WriteByte(0x01)
	for idx, hdrs := range stages {
		buf.WriteByte(byte(idx + 1))
		appendLLHBKind(&buf, hdrs)
		if idx == 3 {
			appendLLHBKind(&buf, respSentTrailers)
		} else {
			appendLLHBKind(&buf, nil)
		}
	}
	return buf.Bytes()
}

func appendLLHBKind(buf *bytes.Buffer, fields map[string][]string) {
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	sort.Strings(names)
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], uint32(len(names)))
	buf.Write(u32[:])
	for _, name := range names {
		vals := fields[name]
		binary.BigEndian.PutUint32(u32[:], uint32(len(name)))
		buf.Write(u32[:])
		buf.WriteString(name)
		binary.BigEndian.PutUint32(u32[:], uint32(len(vals)))
		buf.Write(u32[:])
		for _, v := range vals {
			binary.BigEndian.PutUint32(u32[:], uint32(len(v)))
			buf.Write(u32[:])
			buf.WriteString(v)
		}
	}
}

func syntheticLLMJSONCorpus() [][]byte {
	baseSamples := []string{
		// Canonical content objects (text, thinking, tool_use, tool_result, image, binary_ref)
		`{"type":"text","text":"You are a helpful coding assistant. Follow instructions carefully, inspect source files before editing, run unit tests, and keep responses concise."}`,
		`{"type":"thinking","thinking":"Let me inspect the repository structure, check the schema migrations, and read the relevant Go packages before making changes.","signature":"EqoBCkgIARgCIkDexampleSignature000000000000000000000000000000000000"}`,
		`{"type":"redacted_thinking","data":"exampleRedactedThinkingPayload0000000000000000"}`,
		`{"type":"tool_use","id":"toolu_01ExampleToolUse0001","name":"read_file","input":{"path":"internal/storage/postgres/store.go","start_line":1,"end_line":200}}`,
		`{"type":"tool_use","id":"call_ExampleToolCall0002","name":"edit_file","input":{"path":"internal/bodycodec/codec.go","target":"return CompressionNone","replacement":"return CompressionZSTD"}}`,
		`{"type":"tool_use","id":"call_ExampleToolCall0003","name":"run_command","input":{"command":"go test -count=1 ./internal/...","cwd":"/workspace/project","timeout_ms":30000}}`,
		`{"type":"tool_use","id":"call_ExampleToolCall0004","name":"grep_search","input":{"query":"EncodeAdaptive","path":"internal/","includes":["*.go"]}}`,
		`{"type":"tool_use","id":"call_ExampleToolCall0005","name":"find_by_name","input":{"pattern":"*_test.go","search_directory":"internal/storage"}}`,
		`{"type":"tool_result","tool_use_id":"toolu_01ExampleToolUse0001","content":[{"type":"text","text":"package postgres\n\nimport (\n\t\"context\"\n\t\"database/sql\"\n\t\"errors\"\n\t\"fmt\"\n)\n"}],"is_error":false}`,
		`{"type":"tool_result","tool_use_id":"call_ExampleToolCall0003","content":"ok  \tllmapi-logger/internal/bodycodec\t0.142s\nPASS\n","is_error":false}`,
		`{"type":"tool_result","tool_use_id":"call_ExampleToolCall0004","content":"error: exit status 1: undefined identifier","is_error":true}`,
		`{"type":"image","source":{"type":"base64","media_type":"image/png","data":{"$binary_ref":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","media_type":"image/png","encoding":"base64"}}}`,
		// Parsed result JSON summaries
		`{"protocol":"openai","parser":"openai.chat_completions","request_model":"gpt-5.2","response_model":"gpt-5.2-2026-01-15","requested_stream":true,"observed_stream":true,"response_id":"chatcmpl-example0001","finish_reason":"tool_calls","usage":{"input_tokens":14280,"output_tokens":412,"total_tokens":14692,"cached_tokens":12000,"reasoning_tokens":180},"message_count":18,"tool_call_count":2,"has_tool_call":true}`,
		`{"protocol":"openai","parser":"openai.responses","request_model":"gpt-5.2-codex","response_model":"gpt-5.2-codex","requested_stream":true,"observed_stream":true,"response_id":"resp_example0001","status":"completed","usage":{"input_tokens":22400,"output_tokens":860,"total_tokens":23260,"cached_tokens":18432,"reasoning_tokens":320},"message_count":24,"tool_call_count":3,"has_tool_call":true}`,
		`{"protocol":"anthropic","parser":"anthropic.messages","request_model":"claude-sonnet-4-5","response_model":"claude-sonnet-4-5-20250929","requested_stream":true,"observed_stream":true,"response_id":"msg_01ExampleResponse0001","stop_reason":"end_turn","usage":{"input_tokens":8420,"output_tokens":690,"cache_creation_input_tokens":2048,"cache_read_input_tokens":6144},"message_count":12,"tool_call_count":1,"has_tool_call":true}`,
		`{"protocol":"gemini","parser":"gemini.generate_content","request_model":"gemini-2.5-pro","response_model":"gemini-2.5-pro","requested_stream":true,"observed_stream":true,"response_id":"resp_gemini_example_0001","finish_reason":"STOP","usage":{"promptTokenCount":9200,"candidatesTokenCount":540,"thoughtsTokenCount":310,"totalTokenCount":10050,"cachedContentTokenCount":4096},"message_count":9,"tool_call_count":0,"has_tool_call":false}`,
		// OpenAI Chat Completions envelopes, messages, deltas, response envelopes
		`{"model":"gpt-5.2","stream":true,"stream_options":{"include_usage":true},"temperature":0.2,"top_p":0.95,"max_completion_tokens":8192,"tool_choice":"auto","parallel_tool_calls":true,"reasoning_effort":"medium","prompt_cache_key":"cache-key-example","response_format":{"type":"json_schema","json_schema":{"name":"result","strict":true,"schema":{"type":"object","properties":{"summary":{"type":"string"},"ok":{"type":"boolean"}},"required":["summary","ok"],"additionalProperties":false}}}}`,
		`{"role":"developer","content":"Always verify file paths, keep diffs minimal, and avoid introducing unrelated changes."}`,
		`{"role":"user","content":[{"type":"text","text":"Check the migration script and verify all foreign key and index definitions."},{"type":"image_url","image_url":{"url":"https://example.com/diagram.png","detail":"auto"}}]}`,
		`{"role":"assistant","content":null,"reasoning_content":"Inspecting the table definition and checking partial index predicates.","tool_calls":[{"id":"call_001","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"migrations/009_storage_v3.sql\",\"start_line\":1,\"end_line\":120}"}}]}`,
		`{"role":"tool","tool_call_id":"call_001","content":"CREATE TABLE IF NOT EXISTS example (audit_id TEXT PRIMARY KEY, created_at_ns BIGINT NOT NULL);"}`,
		`{"id":"chatcmpl-example0001","object":"chat.completion","created":1762070400,"model":"gpt-5.2","system_fingerprint":"fp_example0001","service_tier":"default","choices":[{"index":0,"message":{"$item":0},"logprobs":null,"finish_reason":"stop"}],"usage":{"prompt_tokens":4096,"completion_tokens":256,"total_tokens":4352,"prompt_tokens_details":{"cached_tokens":3072,"audio_tokens":0},"completion_tokens_details":{"reasoning_tokens":64,"audio_tokens":0,"accepted_prediction_tokens":0,"rejected_prediction_tokens":0}}}`,
		`{"id":"chatcmpl-example0001","object":"chat.completion.chunk","created":1762070400,"model":"gpt-5.2","choices":[{"index":0,"delta":{"role":"assistant","content":"The migration looks consistent.","reasoning_content":"Checking table constraints..."},"finish_reason":null}]}`,
		// OpenAI Responses envelopes, items, stream events
		`{"id":"resp_example0001","object":"response","created_at":1762070400,"status":"completed","incomplete_details":null,"instructions":"Be concise and accurate.","max_output_tokens":16384,"model":"gpt-5.2","parallel_tool_calls":true,"previous_response_id":"resp_example0000","reasoning":{"effort":"high","summary":"detailed"},"store":true,"temperature":1.0,"text":{"format":{"type":"text"}},"tool_choice":"auto","truncation":"disabled","metadata":{"session_id":"sess_example_001"},"output":[{"$item":0},{"$item":1}],"usage":{"input_tokens":2048,"input_tokens_details":{"cached_tokens":1024},"output_tokens":310,"output_tokens_details":{"reasoning_tokens":96},"total_tokens":2358}}`,
		`{"type":"message","id":"msg_example001","role":"user","status":"completed","content":[{"type":"input_text","text":"Summarize the storage benchmark results and list top WAL contributors."}]}`,
		`{"type":"reasoning","id":"rs_example001","summary":[{"type":"summary_text","text":"Comparing latency, WAL bytes per audit, and compacted table sizes."}]}`,
		`{"type":"function_call","id":"fc_example001","call_id":"call_001","name":"read_file","arguments":"{\"path\":\"README.md\",\"start_line\":1,\"end_line\":80}","status":"completed"}`,
		`{"type":"function_call_output","call_id":"call_001","output":"ok: read 80 lines without errors"}`,
		`{"type":"response.output_text.delta","item_id":"msg_example002","output_index":0,"content_index":0,"delta":"Storage overhead dropped substantially."}`,
		`{"type":"response.function_call_arguments.delta","item_id":"fc_example001","output_index":1,"delta":"{\"path\":\"internal/bodycodec/zstd.go\"}"}`,
		// Anthropic Messages envelopes, content blocks, SSE events
		`{"model":"claude-sonnet-4-5","max_tokens":16384,"stream":true,"temperature":1,"thinking":{"type":"enabled","budget_tokens":4096},"metadata":{"user_id":"user_example_account_session_sess_001"},"tool_choice":{"type":"auto","disable_parallel_tool_use":false},"system":[{"type":"text","text":"You are an automated software engineering assistant.","cache_control":{"type":"ephemeral"}}]}`,
		`{"id":"msg_01Example0001","type":"message","role":"assistant","model":"claude-sonnet-4-5-20250929","content":[{"$item":0},{"$item":1}],"stop_reason":"tool_use","stop_sequence":null,"usage":{"input_tokens":1200,"cache_creation_input_tokens":512,"cache_read_input_tokens":8192,"output_tokens":345,"service_tier":"standard"}}`,
		`{"role":"user","content":[{"type":"text","text":"Inspect the query layer and verify capture version 3 compatibility.","cache_control":{"type":"ephemeral"}}]}`,
		`{"role":"assistant","content":[{"type":"thinking","thinking":"I should inspect the reader methods and test cases first."},{"type":"tool_use","id":"toolu_01","name":"read_file","input":{"path":"internal/query/service.go"}}]}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"All checks passed."}}`,
		`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"path\":\"internal/bodycodec/codec.go\"}"}}`,
		`{"type":"content_block_delta","index":2,"delta":{"type":"thinking_delta","thinking":"Verifying backward compatibility."}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":345}}`,
		`{"type":"message_stop"}`,
		// Gemini GenerateContent envelopes & responses
		`{"systemInstruction":{"role":"user","parts":[{"text":"Answer clearly in markdown and cite file paths."}]},"generationConfig":{"temperature":0.1,"topP":0.95,"topK":40,"maxOutputTokens":8192,"candidateCount":1,"thinkingConfig":{"includeThoughts":true,"thinkingBudget":2048}},"safetySettings":[{"category":"HARM_CATEGORY_HARASSMENT","threshold":"BLOCK_NONE"},{"category":"HARM_CATEGORY_HATE_SPEECH","threshold":"BLOCK_NONE"}]}`,
		`{"role":"user","parts":[{"text":"Analyze the PostgreSQL schema and index utilization."}]}`,
		`{"role":"model","parts":[{"thought":true,"text":"Reviewing table definitions, partial indexes, and TOAST usage."},{"functionCall":{"name":"read_file","args":{"path":"internal/storage/postgres/migrations/009_storage_v3.sql"}}}]}`,
		`{"role":"user","parts":[{"functionResponse":{"name":"read_file","response":{"output":"CREATE INDEX IF NOT EXISTS idx_example ON audit_records (started_at_ns DESC);"}}}]}`,
		`{"candidates":[{"content":{"role":"model","parts":[{"$item":0}]},"finishReason":"STOP","index":0,"avgLogprobs":-0.142}],"usageMetadata":{"promptTokenCount":3200,"candidatesTokenCount":180,"thoughtsTokenCount":120,"totalTokenCount":3500,"cachedContentTokenCount":2000,"promptTokensDetails":[{"modality":"TEXT","tokenCount":3200}],"candidatesTokensDetails":[{"modality":"TEXT","tokenCount":180}]},"modelVersion":"gemini-2.5-pro","responseId":"resp_gemini_001"}`,
		// Error payloads
		`{"error":{"message":"Rate limit exceeded for model","type":"rate_limit_error","param":null,"code":"rate_limit_exceeded"}}`,
		`{"error":{"message":"Invalid request parameter: max_tokens exceeds limit","type":"invalid_request_error","param":"max_tokens","code":"invalid_value"}}`,
		`{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`,
		`{"error":{"code":429,"message":"Resource has been exhausted.","status":"RESOURCE_EXHAUSTED"}}`,
	}

	// Rich synthetic coding-agent tool schemas (OpenAI function, Anthropic input_schema, Gemini functionDeclarations).
	toolDefs := []struct {
		name, desc string
		props      string
		req        string
	}{
		{"read_file", "Read a line range from a text file in the workspace.", `"path":{"type":"string","description":"Workspace-relative or absolute file path"},"start_line":{"type":"integer","description":"1-based start line"},"end_line":{"type":"integer","description":"1-based inclusive end line"}`, `"path"`},
		{"write_file", "Create or overwrite a file with the specified content.", `"path":{"type":"string","description":"Target file path"},"content":{"type":"string","description":"Full file content to write"},"overwrite":{"type":"boolean","description":"Whether to overwrite an existing file"}`, `"path","content"`},
		{"edit_file", "Replace an exact text target in an existing file.", `"path":{"type":"string","description":"Path of the file to edit"},"target":{"type":"string","description":"Exact existing text to match"},"replacement":{"type":"string","description":"Replacement text"}`, `"path","target","replacement"`},
		{"multi_edit", "Apply several non-overlapping edits to one file atomically.", `"path":{"type":"string"},"edits":{"type":"array","items":{"type":"object","properties":{"target":{"type":"string"},"replacement":{"type":"string"}},"required":["target","replacement"]}}`, `"path","edits"`},
		{"delete_file", "Remove a file from the workspace.", `"path":{"type":"string","description":"File path to delete"}`, `"path"`},
		{"list_dir", "List files and subdirectories in a directory.", `"path":{"type":"string","description":"Directory path"},"recursive":{"type":"boolean","description":"List entries recursively"}`, `"path"`},
		{"glob", "Find files matching a glob pattern.", `"pattern":{"type":"string","description":"Glob pattern such as **/*.go"},"cwd":{"type":"string","description":"Base directory"}`, `"pattern"`},
		{"grep_search", "Search files matching a literal or regular expression pattern.", `"query":{"type":"string","description":"Search pattern"},"path":{"type":"string","description":"Directory or file to search"},"case_insensitive":{"type":"boolean"},"includes":{"type":"array","items":{"type":"string"}},"max_results":{"type":"integer"}`, `"query"`},
		{"run_command", "Execute a shell command in the workspace.", `"command":{"type":"string","description":"Shell command line to run"},"working_directory":{"type":"string","description":"Working directory"},"timeout_seconds":{"type":"integer","description":"Execution timeout in seconds"}`, `"command"`},
		{"bash", "Run a bash command and return stdout, stderr, and exit code.", `"command":{"type":"string"},"description":{"type":"string"},"timeout":{"type":"integer"}`, `"command"`},
		{"git_status", "Inspect modified, staged, and untracked files in git.", `"short":{"type":"boolean"},"pathspec":{"type":"array","items":{"type":"string"}}`, ``},
		{"git_diff", "Show unified diff for working tree or staged changes.", `"staged":{"type":"boolean"},"paths":{"type":"array","items":{"type":"string"}},"context_lines":{"type":"integer"}`, ``},
		{"apply_patch", "Apply a unified diff patch to workspace files.", `"patch":{"type":"string","description":"Unified diff patch text"},"strip":{"type":"integer"}`, `"patch"`},
		{"web_search", "Search public web documentation for a query.", `"query":{"type":"string","description":"Search query string"},"limit":{"type":"integer"}`, `"query"`},
		{"fetch_url", "Fetch a public HTTP URL and return extracted text.", `"url":{"type":"string","description":"HTTPS URL to fetch"},"max_bytes":{"type":"integer"}`, `"url"`},
		{"todo_write", "Update the structured task checklist for the session.", `"items":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string"},"title":{"type":"string"},"status":{"type":"string","enum":["pending","in_progress","completed"]}},"required":["id","title","status"]}}`, `"items"`},
		{"lsp_diagnostics", "Query language server compiler and lint diagnostics.", `"path":{"type":"string"},"severity":{"type":"string","enum":["error","warning","info"]}`, `"path"`},
		{"ask_user", "Ask the user a clarifying question with options.", `"question":{"type":"string"},"options":{"type":"array","items":{"type":"string"}},"multi_select":{"type":"boolean"}`, `"question","options"`},
	}

	var samples [][]byte
	for _, s := range baseSamples {
		samples = append(samples, []byte(s))
	}
	for _, td := range toolDefs {
		reqField := ""
		if td.req != "" {
			reqField = fmt.Sprintf(`,"required":[%s]`, td.req)
		}
		openaiTool := fmt.Sprintf(`{"type":"function","function":{"name":%q,"description":%q,"parameters":{"type":"object","properties":{%s}%s,"additionalProperties":false}}}`, td.name, td.desc, td.props, reqField)
		anthTool := fmt.Sprintf(`{"name":%q,"description":%q,"input_schema":{"type":"object","properties":{%s}%s,"additionalProperties":false}}`, td.name, td.desc, td.props, reqField)
		gemTool := fmt.Sprintf(`{"name":%q,"description":%q,"parameters":{"type":"OBJECT","properties":{%s}%s}}`, td.name, td.desc, td.props, reqField)
		samples = append(samples, []byte(openaiTool), []byte(anthTool), []byte(gemTool))
	}

	// Add multi-sample combinations to give BuildZstdDict rich frequency weights.
	for i := 0; i < 4; i++ {
		for idx, s := range baseSamples {
			samples = append(samples, []byte(fmt.Sprintf(`{"turn":%d,"index":%d,"object":%s}`, i, idx, s)))
		}
		var toolList []string
		for _, td := range toolDefs {
			toolList = append(toolList, fmt.Sprintf(`{"type":"function","name":%q,"description":%q,"parameters":{"type":"object","properties":{%s}}}`, td.name, td.desc, td.props))
		}
		samples = append(samples, []byte(`{"tools":[`+strings.Join(toolList, ",")+`]}`))
	}
	return samples
}

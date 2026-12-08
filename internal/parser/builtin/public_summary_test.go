package builtin_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"testing"

	base "llmapi-logger/internal/parser"
	"llmapi-logger/internal/parser/builtin"
	"llmapi-logger/internal/protofixture"
)

// canaryMark starts every planted canary. Fixture prose is built from a fixed
// lower-case syllable list and never contains it.
const canaryMark = "zzcanary_"

// canaryPattern reads the payload kind back out of a leaked canary.
var canaryPattern = regexp.MustCompile(canaryMark + `([a-z_]+?)_zz`)

func canary(kind string) string { return canaryMark + kind + "_zz" }

// proseKeys are the JSON keys whose string value is payload text in at least
// one built-in protocol: message and system text, reasoning, tool names, tool
// results, prompts and provider error messages. A string at one of these keys
// gets a canary naming the key; an array of strings gets one on each element.
var proseKeys = map[string]bool{
	"text": true, "thinking": true, "content": true, "refusal": true, "message": true,
	"instructions": true, "system": true, "prompt": true, "input": true, "output": true,
	"delta": true, "name": true,
}

// plantValue walks one decoded JSON document and plants canaries in its
// payload text. eventType is the root "type" of an SSE event, which tells a
// Responses text delta from an argument fragment.
func plantValue(value any, eventType string) any {
	switch typed := value.(type) {
	case map[string]any:
		for key, field := range typed {
			typed[key] = plantField(key, field, eventType)
		}
	case []any:
		for index, item := range typed {
			typed[index] = plantValue(item, eventType)
		}
	}
	return value
}

func plantField(key string, field any, eventType string) any {
	switch key {
	case "arguments":
		// A complete argument document gets a canary in every string; a
		// stream fragment is seeded by plantFragment.
		if text, ok := field.(string); ok {
			var decoded any
			if decodeStrict([]byte(text), &decoded) != nil {
				return plantFragment(key, field)
			}
			if _, container := decoded.(map[string]any); !container {
				return field
			}
			encoded, err := encodeJSON(plantLeaves(decoded, "arguments"))
			if err != nil {
				return field
			}
			return string(encoded)
		}
	case "partial_json":
		return plantFragment(key, field)
	case "input", "args":
		// Anthropic tool_use input and Gemini functionCall args are argument
		// objects: every string in them is payload.
		if object, ok := field.(map[string]any); ok {
			return plantLeaves(object, "arguments")
		}
	case "delta":
		if strings.Contains(eventType, "arguments") {
			return plantFragment(key, field)
		}
	}
	if proseKeys[key] {
		switch typed := field.(type) {
		case string:
			if typed != "" {
				return canary(key) + typed
			}
			return field
		case []any:
			for index, item := range typed {
				if text, ok := item.(string); ok && text != "" {
					typed[index] = canary(key) + text
				} else {
					typed[index] = plantValue(item, eventType)
				}
			}
			return typed
		}
	}
	return plantValue(field, eventType)
}

// fragmentOpensObject matches a streamed piece of an argument document that
// starts with an object and its first key.
var fragmentOpensObject = regexp.MustCompile(`^\s*\{\s*"`)

// fragmentCanaries counts the seeded stream fragments per JSON key, so the
// test can tell that every streamed form was exercised.
var fragmentCanaries = map[string]int{}

// plantFragment seeds one streamed piece of a tool argument document
// (Anthropic partial_json, Chat Completions arguments, Responses argument
// delta). A canary cannot go just anywhere in a piece, since it could land
// outside a string literal; a piece that opens an object takes an extra first
// member instead, which keeps the joined document valid JSON wherever the
// stream is cut. Other pieces are left as they are.
func plantFragment(key string, field any) any {
	text, ok := field.(string)
	if !ok || !fragmentOpensObject.MatchString(text) {
		return field
	}
	open := strings.IndexByte(text, '{')
	fragmentCanaries[key]++
	mark := canary("argument_fragment")
	return text[:open+1] + `"` + mark + `":"` + mark + `",` + text[open+1:]
}

// plantLeaves puts a canary in front of every non-empty string of an argument
// value, keys left as they are.
func plantLeaves(value any, kind string) any {
	switch typed := value.(type) {
	case map[string]any:
		for key, field := range typed {
			typed[key] = plantLeaves(field, kind)
		}
	case []any:
		for index, item := range typed {
			typed[index] = plantLeaves(item, kind)
		}
	case string:
		if typed != "" {
			return canary(kind) + typed
		}
	}
	return value
}

func decodeStrict(data []byte, target *any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

func encodeJSON(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buffer.Bytes(), "\n"), nil
}

// plantDocument rewrites one JSON document, or reports false when data is not
// one (an SSE body, a cut event, an empty body).
func plantDocument(data []byte) ([]byte, bool) {
	var decoded any
	if decodeStrict(data, &decoded) != nil {
		return nil, false
	}
	eventType := ""
	if root, ok := decoded.(map[string]any); ok {
		eventType, _ = root["type"].(string)
	}
	encoded, err := encodeJSON(plantValue(decoded, eventType))
	if err != nil {
		return nil, false
	}
	return encoded, true
}

// plantBody rewrites a JSON body as one document and an SSE body event by
// event, keeping the line endings. A line that is not complete JSON (the cut
// tail of a broken stream, [DONE]) is kept byte for byte.
func plantBody(data []byte) []byte {
	if len(data) == 0 {
		return data
	}
	if planted, ok := plantDocument(data); ok {
		return planted
	}
	lines := bytes.SplitAfter(data, []byte("\n"))
	for index, line := range lines {
		content := bytes.TrimRight(line, "\r\n")
		ending := line[len(content):]
		payload, found := bytes.CutPrefix(content, []byte("data:"))
		if !found {
			continue
		}
		if planted, ok := plantDocument(bytes.TrimSpace(payload)); ok {
			lines[index] = append(append([]byte("data: "), planted...), ending...)
		}
	}
	return bytes.Join(lines, nil)
}

// payloadCases are every exchange of the fixture catalogue, broken streams
// included, plus the hand-made cases that reach the parsers the catalogue has
// no protocol for.
func payloadCases(t *testing.T) []normalizeCase {
	t.Helper()
	var cases []normalizeCase
	for _, value := range protofixture.Catalog() {
		exchanges, err := protofixture.Build(value, protofixture.Options{Seed: 42})
		if err != nil {
			t.Fatalf("%s: %v", value, err)
		}
		for index, exchange := range exchanges {
			path := exchange.Path
			if parsed, err := url.Parse(path); err == nil {
				path = parsed.Path
			}
			status := exchange.Response.Status
			cases = append(cases, normalizeCase{
				label:  fmt.Sprintf("%s#%d", value, index),
				parser: exchange.ParserName,
				input: base.Input{
					AuditID: "apx_canary", Protocol: exchange.Protocol.Family(), Endpoint: path, StatusCode: &status,
					Request:  base.BodySource{Present: true, Complete: true, ContentType: exchange.RequestHeader.Get("Content-Type"), Data: exchange.RequestBody},
					Response: base.BodySource{Present: true, Complete: exchange.Response.CutAt == 0, ContentType: exchange.Response.Header.Get("Content-Type"), Data: exchange.Response.Seen()},
				},
			})
		}
	}
	cases = append(cases, handCases()...)
	return append(cases, handStreams()...)
}

// publicSummary is the part of a parse result that leaves the parser in
// plaintext: the parsed_results columns, the list and detail summaries and the
// insights usage. Conversation and ParsedJSON are encrypted before they are
// stored, and Exchange never leaves memory.
func publicSummary(result base.Result) []byte {
	result.Conversation, result.ParsedJSON, result.Exchange = nil, nil, nil
	encoded, _ := json.Marshal(result)
	return encoded
}

func leakedKinds(data []byte) []string {
	seen := map[string]bool{}
	for _, match := range canaryPattern.FindAllSubmatch(data, -1) {
		seen[string(match[1])] = true
	}
	kinds := make([]string, 0, len(seen))
	for kind := range seen {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	return kinds
}

// TestPublicSummaryCarriesNoPayloadText plants a canary in the payload text of
// every exchange of every built-in parser (message and system text, reasoning,
// tool names and arguments, tool results, provider error messages, on both the
// request and the response side) and requires that none reaches the public
// part of the parse result or the log. Those fields are stored unencrypted in
// parsed_results, listed in the UI and exported, and logs are kept in plain
// files, so payload text there would bypass the encryption and the retention
// release of the audited bodies. A parser registered later is covered
// automatically and must be given at least one exchange carrying payload.
//
// It swaps the default slog logger, so it must not run in parallel.
func TestPublicSummaryCarriesNoPayloadText(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	mark := []byte(canaryMark)
	planted := map[string]int{}
	clear(fragmentCanaries)
	for _, test := range payloadCases(t) {
		adapter, ok := builtin.Registry().Lookup(test.parser)
		if !ok {
			t.Fatalf("%s: no adapter %q", test.label, test.parser)
		}
		baseline := adapter.Parser.Parse(context.Background(), test.input)
		input := test.input
		input.Request.Data = plantBody(test.input.Request.Data)
		input.Response.Data = plantBody(test.input.Response.Data)
		if !bytes.Contains(input.Request.Data, mark) && !bytes.Contains(input.Response.Data, mark) {
			continue
		}
		result := adapter.Parser.Parse(context.Background(), input)
		if result.Status != baseline.Status || result.ErrorCode != baseline.ErrorCode {
			t.Errorf("%s: planting canaries changed the parse from %s/%q to %s/%q; fix plantBody in this test so the exchange stays valid, or the check does not cover it",
				test.label, baseline.Status, baseline.ErrorCode, result.Status, result.ErrorCode)
			continue
		}
		planted[test.parser]++
		if summary := publicSummary(result); bytes.Contains(summary, mark) {
			t.Errorf("%s: parser %q copied payload text (%s) into a public Result field: %s\n"+
				"Public summary fields are stored and shown in plaintext; keep them to models, ids, counts, usage and stable codes, and put payload text only in Conversation or ParsedJSON, which are encrypted.",
				test.label, test.parser, strings.Join(leakedKinds(summary), ", "), summary)
		}
	}
	for _, name := range builtin.Registry().Names() {
		if planted[name] == 0 {
			t.Errorf("parser %q has no exchange with planted payload text; add one to the fixture catalogue or to handCases so its public summary is checked", name)
		}
	}
	for _, key := range []string{"partial_json", "arguments", "delta"} {
		if fragmentCanaries[key] == 0 {
			t.Errorf("no streamed tool-argument fragment at JSON key %q was seeded with a canary; the fixtures no longer stream arguments in that form, or plantFragment no longer matches them, so streamed tool arguments are not checked", key)
		}
	}
	if bytes.Contains(logs.Bytes(), mark) {
		var offending []string
		for _, line := range strings.Split(logs.String(), "\n") {
			if strings.Contains(line, canaryMark) && len(offending) < 3 {
				offending = append(offending, line[:min(len(line), 400)])
			}
		}
		t.Errorf("parsing logged payload text (%s), first lines:\n%s\nLogs are plaintext and outlive the encrypted bodies; log ids, sizes and stable codes, never message, reasoning, tool or error text.",
			strings.Join(leakedKinds(logs.Bytes()), ", "), strings.Join(offending, "\n"))
	}
	t.Logf("exchanges with planted payload per parser: %v; seeded argument fragments per key: %v", planted, fragmentCanaries)
}

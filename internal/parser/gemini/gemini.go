package gemini

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"llmapi-logger/internal/insights"
	base "llmapi-logger/internal/parser"
	"llmapi-logger/internal/parser/policyclass"
	"llmapi-logger/internal/parser/protocolutil"
	"llmapi-logger/internal/parser/streamevidence"
)

const (
	GenerateContent       = "gemini.generate_content"
	StreamGenerateContent = "gemini.stream_generate_content"
	// version 3 adds the content-addressed normalizer, reads a stream's
	// conversation from its folded body and requires a finish reason (or a
	// prompt block) for a stream to parse as ok.
	version = "3"
)

type Parser struct {
	name string
}

func New(name string) (*Parser, error) {
	if name != GenerateContent && name != StreamGenerateContent {
		return nil, fmt.Errorf("gemini parser: unsupported name %q", name)
	}
	return &Parser{name: name}, nil
}

func (implementation *Parser) Name() string { return implementation.name }
func (*Parser) Version() string             { return version }

func (implementation *Parser) Parse(_ context.Context, input base.Input) base.Result {
	exchange := &base.ParsedExchange{}
	result := base.Result{Status: base.StatusOK, Exchange: exchange}
	parsedSides := 0
	partial := false

	requestedStream := implementation.name == StreamGenerateContent
	result.RequestedStream = protocolutil.BoolPointer(requestedStream)
	result.RequestModel = modelFromEndpoint(input.Endpoint)

	if input.Request.Present {
		root, err := protocolutil.Object(input.Request.Data)
		if err != nil {
			partial = true
		} else {
			parsedSides++
			exchange.RequestRoot = root
			parseRequest(root, &result)
		}
	}
	if input.Response.Present {
		if base.LooksLikeSSE(input.Response.ContentType, input.Response.Data) {
			if err := parseStream(input.Response.Data, &result, exchange); err != nil {
				partial = true
			} else {
				parsedSides++
			}
		} else if looksLikeJSONArray(input.Response.Data) {
			// streamGenerateContent without alt=sse answers with one JSON array of
			// the same chunk objects an SSE stream would carry.
			if err := parseArrayStream(input.Response.Data, &result, exchange); err != nil {
				partial = true
			} else {
				parsedSides++
			}
		} else {
			root, err := protocolutil.Object(input.Response.Data)
			if err != nil {
				partial = true
			} else {
				parsedSides++
				observed := false
				result.ObservedStream = &observed
				exchange.ResponseRoot = root
				exchange.ResponseParsed = true
				parseResponse(root, &result)
				appendResponseConversation(root, &result)
			}
		}
	}

	if parsedSides == 0 {
		result.Status = base.StatusError
		result.ErrorCode = "invalid_json"
	} else if partial {
		result.Status = base.StatusPartial
		if result.ErrorCode == "" {
			result.ErrorCode = "invalid_event"
		}
	}
	result.ParsedJSON = protocolutil.MarshalSafe(map[string]any{
		"protocol":        "gemini",
		"endpoint":        implementation.name,
		"status":          result.Status,
		"message_count":   result.MessageCount,
		"tool_call_count": result.ToolCallCount,
		"has_tool_call":   result.HasToolCall,
	})
	return result
}

func parseRequest(root map[string]any, result *base.Result) {
	contents := protocolutil.Slice(root["contents"])
	result.MessageCount = protocolutil.IntPointer(len(contents))
	toolCount := 0
	for _, contentValue := range contents {
		content := protocolutil.Map(contentValue)
		toolCount += countFunctionCalls(content)
	}
	result.ToolCallCount = protocolutil.IntPointer(toolCount)
	result.HasToolCall = protocolutil.BoolPointer(toolCount > 0)
	appendRequestConversation(root, result)
}

func parseResponse(root map[string]any, result *base.Result) {
	if value := protocolutil.String(root["modelVersion"]); value != "" {
		result.ResponseModel = value
	}
	if value := protocolutil.String(root["responseId"]); value != "" {
		result.ResponseID = value
	}
	usage := protocolutil.Map(root["usageMetadata"])
	if usage != nil {
		result.Usage.Input = protocolutil.Int64(usage["promptTokenCount"])
		result.Usage.Output = protocolutil.Int64(usage["candidatesTokenCount"])
		result.Usage.Total = protocolutil.Int64(usage["totalTokenCount"])
		result.Normalized = normalizeUsage(usage)
	}
	if errorObject := protocolutil.Map(root["error"]); errorObject != nil {
		result.ErrorType = protocolutil.String(errorObject["status"])
		result.ErrorCode = protocolutil.String(errorObject["code"])
		applyUpstreamErrorClass(result, errorObject)
	}
	// A prompt-level safety block still arrives as HTTP 200, so the stable
	// content_filter class comes from promptFeedback instead of an error body.
	if feedback := protocolutil.Map(root["promptFeedback"]); feedback != nil {
		if reason := protocolutil.String(feedback["blockReason"]); reason != "" && reason != "BLOCK_REASON_UNSPECIFIED" {
			result.UpstreamErrorClass = policyclass.Merge(result.UpstreamErrorClass, policyclass.ClassContentFilter)
		}
	}
	toolCount := 0
	for _, candidateValue := range protocolutil.Slice(root["candidates"]) {
		candidate := protocolutil.Map(candidateValue)
		toolCount += countFunctionCalls(protocolutil.Map(candidate["content"]))
		if protocolutil.String(candidate["finishReason"]) == "SAFETY" {
			result.UpstreamErrorClass = policyclass.Merge(result.UpstreamErrorClass, policyclass.ClassContentFilter)
		}
	}
	mergeToolCount(result, toolCount)
}

func parseStream(data []byte, result *base.Result, exchange *base.ParsedExchange) error {
	events, tailClosed := base.DecodeSSEWithStatus(data)
	if len(events) == 0 {
		return errEmptySSE
	}
	decoded, markerErr := streamevidence.DecodeEvents(events)
	observed := true
	result.ObservedStream = &observed
	valid, malformed := accumulateStreamDecoded(decoded, result)
	if !valid {
		return errors.New("gemini parser: no valid SSE event")
	}
	fold := foldStreamDecoded(decoded, markerErr)
	switch {
	case malformed:
		markPartial(result, "invalid_sse_event")
	case !tailClosed:
		markPartial(result, "unterminated_sse_event")
	default:
		checkComplete(fold, result)
	}
	if exchange != nil {
		exchange.StreamState = &cachedStream{events: events, fold: fold}
		exchange.ResponseRoot = fold.body
		exchange.StopReason = fold.stopReason
		exchange.ResponseParsed = true
	}
	// The conversation is read from the folded body, so a stream and the same
	// answer without streaming yield the same conversation.
	appendResponseConversation(fold.body, result)
	return nil
}

// checkComplete marks a stream that did not end as a Gemini stream ends
// (streamFold.complete) as partial, so it is never verified and its raw is
// never released. A stream ended by an error object is partial too: the
// answer stopped with an error, as an Anthropic error event does.
func checkComplete(fold streamFold, result *base.Result) {
	switch {
	case fold.errored:
		markPartial(result, "stream_error")
	case !fold.complete():
		markPartial(result, "missing_finish_reason")
	}
}

func markPartial(result *base.Result, code string) {
	result.Status = base.StatusPartial
	if result.ErrorCode == "" {
		result.ErrorCode = code
	}
}

// accumulateStreamDecoded folds every decoded chunk object into result, so the
// last usage snapshot wins and tool calls add up. It reports whether any chunk
// was valid and whether any chunk failed object decoding.
func accumulateStreamDecoded(decoded []streamevidence.Event, result *base.Result) (valid bool, malformed bool) {
	for _, event := range decoded {
		if event.Object == nil {
			malformed = true
			continue
		}
		valid = true
		parseResponse(event.Object, result)
	}
	return valid, malformed
}

func looksLikeJSONArray(data []byte) bool {
	trimmed := bytes.TrimLeft(data, " \t\r\n\ufeff")
	return len(trimmed) > 0 && trimmed[0] == '['
}

// parseArrayStream handles a streamGenerateContent response delivered as a JSON
// array. Each element is treated exactly like one SSE event, so the result
// matches an equivalent SSE stream.
func parseArrayStream(data []byte, result *base.Result, exchange *base.ParsedExchange) error {
	events, err := arrayEvents(data)
	if err != nil {
		return err
	}
	decoded, markerErr := streamevidence.DecodeEvents(events)
	observed := true
	result.ObservedStream = &observed
	valid, malformed := accumulateStreamDecoded(decoded, result)
	if !valid {
		return errors.New("gemini parser: no valid JSON array element")
	}
	fold := foldStreamDecoded(decoded, markerErr)
	if malformed {
		markPartial(result, "invalid_event")
	} else {
		checkComplete(fold, result)
	}
	if exchange != nil {
		exchange.StreamState = &cachedStream{events: events, fold: fold}
		exchange.ResponseRoot = fold.body
		exchange.StopReason = fold.stopReason
		exchange.ResponseParsed = true
	}
	appendResponseConversation(fold.body, result)
	return nil
}

type rawElement = json.RawMessage

// normalizeUsage splits promptTokenCount, which includes cached content, into
// exclusive buckets. candidatesTokenCount excludes thinking, so output adds
// thoughtsTokenCount back. toolUsePromptTokenCount counts the results of
// server-side tools (for example Google Search) that are fed back as input and
// is not part of promptTokenCount, so it joins the uncached bucket. Gemini does
// not report cache writes.
func normalizeUsage(usage map[string]any) insights.Usage {
	prompt := protocolutil.Int64(usage["promptTokenCount"])
	cached := protocolutil.Int64(usage["cachedContentTokenCount"])
	toolUse := protocolutil.Int64(usage["toolUsePromptTokenCount"])
	thoughts := protocolutil.Int64(usage["thoughtsTokenCount"])
	if toolUse != nil {
		toolUse = protocolutil.Int64Pointer(max(*toolUse, 0))
	}
	normalized := insights.Usage{
		UncachedInput: protocolutil.SumReported(protocolutil.NonNegativeDifference(prompt, cached), toolUse),
		CacheRead:     cached,
		Output:        protocolutil.SumReported(protocolutil.Int64(usage["candidatesTokenCount"]), thoughts),
		Reasoning:     thoughts,
	}
	if prompt != nil {
		normalized.CacheWrite = protocolutil.Int64Pointer(0)
	}
	return normalized
}

// applyUpstreamErrorClass records a policy class only when it does not replace
// an already more specific class derived from another parse path.
func applyUpstreamErrorClass(result *base.Result, errorObject map[string]any) {
	result.UpstreamErrorClass = policyclass.Merge(result.UpstreamErrorClass, policyclass.Classify(errorObject))
}

func countFunctionCalls(content map[string]any) int {
	if content == nil {
		return 0
	}
	count := 0
	for _, partValue := range protocolutil.Slice(content["parts"]) {
		part := protocolutil.Map(partValue)
		if protocolutil.Map(part["functionCall"]) != nil {
			count++
		}
	}
	return count
}

func mergeToolCount(result *base.Result, increment int) {
	current := 0
	if result.ToolCallCount != nil {
		current = *result.ToolCallCount
	}
	current += increment
	result.ToolCallCount = protocolutil.IntPointer(current)
	result.HasToolCall = protocolutil.BoolPointer(current > 0)
}

func modelFromEndpoint(endpoint string) string {
	marker := "/models/"
	start := strings.Index(endpoint, marker)
	if start < 0 {
		return ""
	}
	modelAndOperation := endpoint[start+len(marker):]
	end := strings.LastIndex(modelAndOperation, ":")
	if end <= 0 {
		return ""
	}
	model, err := url.PathUnescape(modelAndOperation[:end])
	if err != nil {
		return ""
	}
	return model
}

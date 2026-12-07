package openai

import (
	"context"
	"errors"
	"fmt"

	"llmapi-logger/internal/auditmodel"
	"llmapi-logger/internal/conversation"
	base "llmapi-logger/internal/parser"
	"llmapi-logger/internal/parser/protocolutil"
	"llmapi-logger/internal/parser/streamevidence"
)

func (implementation *Parser) NormalizeAudit(_ context.Context, input base.Input, result base.Result) (auditmodel.Turn, error) {
	if implementation == nil {
		return auditmodel.Turn{}, errors.New("openai normalizer: nil parser")
	}
	turn := auditmodel.Turn{
		AuditID:        input.AuditID,
		Protocol:       input.Protocol,
		ParserName:     implementation.name,
		ResponseID:     result.ResponseID,
		RequestLayout:  auditmodel.LayoutNone,
		ResponseLayout: auditmodel.LayoutNone,
	}
	if input.Request.Present {
		var root map[string]any
		if result.Exchange != nil && result.Exchange.RequestRoot != nil {
			root = result.Exchange.RequestRoot
		} else if err := auditmodel.DecodeJSON(input.Request.Data, &root); err != nil || root == nil {
			return auditmodel.Turn{}, fmt.Errorf("openai normalizer: request JSON: %w", err)
		}
		if err := auditmodel.CheckReservedMarkers(root); err != nil {
			return auditmodel.Turn{}, err
		}
		request, err := implementation.normalizeRequest(root)
		if err != nil {
			return auditmodel.Turn{}, err
		}
		turn.RequestLayout = request.layout
		turn.RequestEnvelope = request.envelope
		turn.RequestItems = request.items
		turn.RequestOriginal = request.original
		turn.PreviousResponseID = protocolutil.String(root["previous_response_id"])
		turn.ConversationKey = conversationKey(root)
		turn.ServerManagedContext = serverManagedConversation(root)
	}
	if input.Response.Present {
		if base.LooksLikeSSE(input.Response.ContentType, input.Response.Data) {
			var cached *cachedStream
			if result.Exchange != nil {
				cached, _ = result.Exchange.StreamState.(*cachedStream)
			}
			response, err := implementation.normalizeStreamResponse(input.Response.Data, result, cached)
			if err != nil {
				return auditmodel.Turn{}, err
			}
			turn.ResponseLayout = response.layout
			turn.ResponseEnvelope = response.envelope
			turn.ResponseItems = response.items
			turn.ResponseOriginal = response.original
		} else {
			var root map[string]any
			if result.Exchange != nil && result.Exchange.ResponseRoot != nil {
				root = result.Exchange.ResponseRoot
			} else if err := auditmodel.DecodeJSON(input.Response.Data, &root); err != nil || root == nil {
				return auditmodel.Turn{}, fmt.Errorf("openai normalizer: response JSON: %w", err)
			}
			if err := auditmodel.CheckReservedMarkers(root); err != nil {
				return auditmodel.Turn{}, err
			}
			response, err := implementation.normalizeJSONResponse(root)
			if err != nil {
				return auditmodel.Turn{}, err
			}
			turn.ResponseLayout = response.layout
			turn.ResponseEnvelope = response.envelope
			turn.ResponseItems = response.items
			turn.ResponseOriginal = response.original
		}
	}
	if turn.RequestEnvelope == nil {
		turn.RequestEnvelope = nil
		turn.RequestOriginal = nil
	}
	if turn.ResponseEnvelope == nil {
		turn.ResponseEnvelope = nil
		turn.ResponseOriginal = nil
	}
	return turn, nil
}

type normalizedSide struct {
	layout   string
	envelope any
	items    []auditmodel.Item
	original any
}

func (implementation *Parser) normalizeRequest(root map[string]any) (normalizedSide, error) {
	original := root
	envelope := auditmodel.ShallowCloneMap(root)
	items := make([]auditmodel.Item, 0)
	switch implementation.name {
	case ChatCompletions:
		values, exists := envelope["messages"]
		if !exists {
			return normalizedSide{}, errors.New("openai normalizer: chat request has no messages")
		}
		messages, ok := values.([]any)
		if !ok {
			return normalizedSide{}, errors.New("openai normalizer: chat messages is not an array")
		}
		for _, value := range messages {
			items = append(items, auditmodel.Item{
				Slot: auditmodel.SlotMessages, Kind: itemKind(protocolutil.Map(value), "message"), Value: value,
				Display: displayForChatMessage(protocolutil.Map(value), conversation.PhaseRequest, conversation.DirectionClientToUpstream),
			})
		}
		delete(envelope, "messages")
		layout := auditmodel.LayoutOpenAIChatRequest
		if tools, ok := envelope[auditmodel.SlotTools].([]any); ok && len(tools) > 0 {
			delete(envelope, auditmodel.SlotTools)
			for _, tool := range tools {
				items = append(items, auditmodel.Item{Slot: auditmodel.SlotTools, Kind: "tool", Value: tool})
			}
			layout = auditmodel.LayoutOpenAIChatRequestTools
		}
		return normalizedSide{layout: layout, envelope: envelope, items: items, original: original}, nil
	case Responses, ResponsesCompact:
		if instructions, exists := envelope["instructions"]; exists && instructions != nil {
			items = append(items, auditmodel.Item{
				Slot: auditmodel.SlotInstructions, Kind: "instructions", Value: instructions,
				Display: displayForInstructions(instructions),
			})
			delete(envelope, "instructions")
		}
		inputValue, exists := envelope["input"]
		layout := auditmodel.LayoutOpenAIResponsesRequestNone
		if exists {
			delete(envelope, "input")
			if values, ok := inputValue.([]any); ok {
				layout = auditmodel.LayoutOpenAIResponsesRequestArray
				for _, value := range values {
					items = append(items, responseInputItem(value))
				}
			} else {
				layout = auditmodel.LayoutOpenAIResponsesRequestSingle
				items = append(items, responseInputItem(inputValue))
			}
		}
		if tools, ok := envelope[auditmodel.SlotTools].([]any); ok && len(tools) > 0 {
			delete(envelope, auditmodel.SlotTools)
			for _, tool := range tools {
				items = append(items, auditmodel.Item{Slot: auditmodel.SlotTools, Kind: "tool", Value: tool})
			}
			switch layout {
			case auditmodel.LayoutOpenAIResponsesRequestArray:
				layout = auditmodel.LayoutOpenAIResponsesRequestArrayTools
			case auditmodel.LayoutOpenAIResponsesRequestSingle:
				layout = auditmodel.LayoutOpenAIResponsesRequestSingleTools
			default:
				layout = auditmodel.LayoutOpenAIResponsesRequestNoneTools
			}
		}
		return normalizedSide{layout: layout, envelope: envelope, items: items, original: original}, nil
	case Completions:
		prompt, exists := envelope["prompt"]
		if !exists {
			return normalizedSide{}, errors.New("openai normalizer: completion request has no prompt")
		}
		delete(envelope, "prompt")
		layout := auditmodel.LayoutOpenAICompletionsPromptSingle
		if values, ok := prompt.([]any); ok {
			layout = auditmodel.LayoutOpenAICompletionsPromptArray
			for _, value := range values {
				items = append(items, auditmodel.Item{Slot: auditmodel.SlotPrompt, Kind: "prompt", Value: value, Display: displayForPrompt(value)})
			}
		} else {
			items = append(items, auditmodel.Item{Slot: auditmodel.SlotPrompt, Kind: "prompt", Value: prompt, Display: displayForPrompt(prompt)})
		}
		return normalizedSide{layout: layout, envelope: envelope, items: items, original: original}, nil
	default:
		return normalizedSide{}, errors.New("openai normalizer: unsupported parser")
	}
}

func (implementation *Parser) normalizeJSONResponse(root map[string]any) (normalizedSide, error) {
	original := root
	envelope := auditmodel.ShallowCloneMap(root)
	items := make([]auditmodel.Item, 0)
	switch implementation.name {
	case ChatCompletions:
		if choices, ok := envelope["choices"].([]any); ok {
			clonedChoices := make([]any, len(choices))
			copy(clonedChoices, choices)
			mutated := false
			for i, choiceValue := range choices {
				choice := protocolutil.Map(choiceValue)
				if choice == nil {
					continue
				}
				message, exists := choice["message"]
				if !exists {
					continue
				}
				index := len(items)
				items = append(items, auditmodel.Item{
					Slot: auditmodel.SlotChoice, Kind: itemKind(protocolutil.Map(message), "message"), Value: message,
					Display: displayForChatMessage(protocolutil.Map(message), conversation.PhaseResponse, conversation.DirectionUpstreamToClient),
				})
				clonedChoice := auditmodel.ShallowCloneMap(choice)
				clonedChoice["message"] = auditmodel.ItemMarker(index)
				clonedChoices[i] = clonedChoice
				mutated = true
			}
			if mutated {
				envelope["choices"] = clonedChoices
			}
		}
	case Completions:
		if choices, ok := envelope["choices"].([]any); ok {
			clonedChoices := make([]any, len(choices))
			copy(clonedChoices, choices)
			mutated := false
			for i, choiceValue := range choices {
				choice := protocolutil.Map(choiceValue)
				if choice == nil {
					continue
				}
				text, exists := choice["text"]
				if !exists {
					continue
				}
				index := len(items)
				items = append(items, auditmodel.Item{Slot: auditmodel.SlotChoice, Kind: "completion", Value: text, Display: displayForPrompt(text)})
				clonedChoice := auditmodel.ShallowCloneMap(choice)
				clonedChoice["text"] = auditmodel.ItemMarker(index)
				clonedChoices[i] = clonedChoice
				mutated = true
			}
			if mutated {
				envelope["choices"] = clonedChoices
			}
		}
	case Responses, ResponsesCompact:
		output, exists := envelope["output"]
		if exists {
			values, ok := output.([]any)
			if !ok {
				return normalizedSide{}, errors.New("openai normalizer: response output is not an array")
			}
			markers := make([]any, 0, len(values))
			for _, value := range values {
				index := len(items)
				item := protocolutil.Map(value)
				items = append(items, auditmodel.Item{
					Slot: auditmodel.SlotOutput, Kind: itemKind(item, "output_item"), Value: value,
					Display: displayForResponsesItem(item, conversation.PhaseResponse, conversation.DirectionUpstreamToClient),
				})
				markers = append(markers, auditmodel.ItemMarker(index))
			}
			envelope["output"] = markers
		}
	default:
		return normalizedSide{}, errors.New("openai normalizer: unsupported response parser")
	}
	return normalizedSide{layout: auditmodel.LayoutMarkerEnvelope, envelope: envelope, items: items, original: original}, nil
}

// normalizeStreamResponse stores a stream as the compact description of its
// events, its summary, the residue (whatever the events carry that the
// folded body does not) and, under the aggregate key, the folded non-stream
// body split exactly as normalizeJSONResponse splits a non-stream response,
// so a streamed answer and the same answer without streaming share their
// item objects, and the next request shares them as it does for a
// non-stream answer. A Responses body also stores its echoed instructions
// and tools as items, which repeat on every turn of a conversation.
func (implementation *Parser) normalizeStreamResponse(data []byte, result base.Result, cached *cachedStream) (normalizedSide, error) {
	var events []base.SSEEvent
	var fold streamFold
	if cached != nil {
		events = cached.events
		fold = cached.fold
	} else {
		events, _ = base.DecodeSSEWithStatus(data)
		if len(events) == 0 {
			return normalizedSide{}, errors.New("openai normalizer: empty SSE")
		}
		fold = foldStream(events, implementation.name)
	}
	if len(events) == 0 {
		return normalizedSide{}, errors.New("openai normalizer: empty SSE")
	}
	if fold.problem != nil {
		return normalizedSide{}, fold.problem
	}
	residue, err := fold.residue.Entries()
	if err != nil {
		return normalizedSide{}, err
	}
	split, err := implementation.normalizeJSONResponse(fold.body)
	if err != nil {
		return normalizedSide{}, err
	}
	body, ok := split.envelope.(map[string]any)
	if !ok {
		return normalizedSide{}, errors.New("openai normalizer: folded body is not an object")
	}
	items := split.items
	if implementation.name == Responses || implementation.name == ResponsesCompact {
		if value, exists := body["instructions"]; exists && value != nil {
			item := auditmodel.Item{
				Slot:    auditmodel.SlotInstructions,
				Kind:    "instructions",
				Value:   value,
				Display: displayForInstructions(value),
			}
			body["instructions"] = auditmodel.ItemMarker(len(items))
			items = append(items, item)
		}
		if value, exists := body["tools"]; exists && value != nil {
			if tools, ok := value.([]any); ok && len(tools) > 0 {
				markers := make([]any, 0, len(tools))
				for _, tool := range tools {
					markers = append(markers, auditmodel.ItemMarker(len(items)))
					items = append(items, auditmodel.Item{Slot: auditmodel.SlotTools, Kind: "tool", Value: tool})
				}
				body["tools"] = markers
			} else {
				item := auditmodel.Item{Slot: auditmodel.SlotTools, Kind: "tools", Value: value}
				body["tools"] = auditmodel.ItemMarker(len(items))
				items = append(items, item)
			}
		}
	}
	fields := map[string]any{
		"format": "sse",
		"events": streamevidence.Describe(events),
		"summary": map[string]any{
			"response_id":      result.ResponseID,
			"usage":            result.Usage,
			"normalized_usage": result.Normalized,
			"stop_reason":      fold.stopReason,
			"error_type":       result.ErrorType,
			"error_code":       result.ErrorCode,
		},
	}
	if len(residue) > 0 {
		fields["residue"] = residue
	}
	baseFields, err := cloneMap(fields)
	if err != nil {
		return normalizedSide{}, err
	}
	original := auditmodel.ShallowCloneMap(baseFields)
	original[auditmodel.SlotAggregate] = split.original
	envelope := baseFields
	envelope[auditmodel.SlotAggregate] = body
	return normalizedSide{layout: auditmodel.LayoutOpenAIStreamResponseV2, envelope: envelope, items: items, original: original}, nil
}
func responseInputItem(value any) auditmodel.Item {
	if text, ok := value.(string); ok {
		return auditmodel.Item{
			Slot: auditmodel.SlotInput, Kind: "message", Value: text,
			Display: []auditmodel.DisplayMessage{{Role: conversation.RoleUser, Content: []auditmodel.DisplayPart{{Type: conversation.PartText, Text: text}}}},
		}
	}
	item := protocolutil.Map(value)
	return auditmodel.Item{
		Slot: auditmodel.SlotInput, Kind: itemKind(item, "input_item"), Value: value,
		Display: displayForResponsesItem(item, conversation.PhaseRequest, conversation.DirectionClientToUpstream),
	}
}

func displayForChatMessage(message map[string]any, phase, direction string) []auditmodel.DisplayMessage {
	temporary := base.Result{}
	appendChatMessage(message, phase, direction, &temporary)
	return displayFromResult(temporary)
}

func displayForResponsesItem(item map[string]any, phase, direction string) []auditmodel.DisplayMessage {
	temporary := base.Result{}
	appendResponsesItem(item, phase, direction, &temporary)
	return displayFromResult(temporary)
}

func displayForInstructions(value any) []auditmodel.DisplayMessage {
	text := conversation.ValueString(value)
	if text == "" {
		return nil
	}
	return []auditmodel.DisplayMessage{{Role: conversation.RoleDeveloper, Content: []auditmodel.DisplayPart{{Type: conversation.PartText, Text: text}}}}
}

func displayForPrompt(value any) []auditmodel.DisplayMessage {
	text := conversation.ValueString(value)
	if text == "" {
		return nil
	}
	return []auditmodel.DisplayMessage{{Role: conversation.RoleUser, Content: []auditmodel.DisplayPart{{Type: conversation.PartText, Text: text}}}}
}

func displayFromResult(result base.Result) []auditmodel.DisplayMessage {
	if result.Conversation == nil {
		return nil
	}
	display := make([]auditmodel.DisplayMessage, 0, len(result.Conversation.Messages))
	for _, message := range result.Conversation.Messages {
		display = append(display, auditmodel.DisplayFromConversation(message))
	}
	return display
}

func itemKind(value map[string]any, fallback string) string {
	if typeName := protocolutil.String(value["type"]); typeName != "" {
		return typeName
	}
	if role := protocolutil.String(value["role"]); role != "" {
		return role + "_message"
	}
	return fallback
}

func conversationKey(root map[string]any) string {
	if key := managedConversationKey(root); key != "" {
		return key
	}
	for _, key := range []string{"prompt_cache_key", "thread_id"} {
		if value := protocolutil.String(root[key]); value != "" {
			return key + "\x00" + value
		}
	}
	metadata := protocolutil.Map(root["metadata"])
	for _, key := range []string{"conversation_id", "thread_id", "session_id", "chat_id"} {
		if value := protocolutil.String(metadata[key]); value != "" {
			return "metadata." + key + "\x00" + value
		}
	}
	return ""
}

// managedConversationKey returns the key of a provider-side conversation,
// whose stored items the provider prepends, so the request holds only the new
// input. It outranks prompt_cache_key, thread_id and metadata ids, which only
// group requests whose clients resend the context themselves: several provider
// conversations may share one cache key.
func managedConversationKey(root map[string]any) string {
	if value := protocolutil.String(root["conversation_id"]); value != "" {
		return "conversation_id\x00" + value
	}
	value := root["conversation"]
	if text := protocolutil.String(value); text != "" {
		return "conversation\x00" + text
	}
	if id := protocolutil.String(protocolutil.Map(value)["id"]); id != "" {
		return "conversation.id\x00" + id
	}
	return ""
}

func serverManagedConversation(root map[string]any) bool {
	return managedConversationKey(root) != ""
}

func cloneMap(value map[string]any) (map[string]any, error) {
	cloned, err := auditmodel.CloneJSON(value)
	if err != nil {
		return nil, err
	}
	result, ok := cloned.(map[string]any)
	if !ok {
		return nil, errors.New("openai normalizer: cloned value is not an object")
	}
	return result, nil
}

var _ base.AuditNormalizer = (*Parser)(nil)

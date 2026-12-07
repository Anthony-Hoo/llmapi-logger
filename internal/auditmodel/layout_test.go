package auditmodel

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
)

// TestLayoutNamesArePinned lists every stored layout name. The names are part
// of the stored format: rows written with them must keep rebuilding, so a
// rename or removal fails here.
func TestLayoutNamesArePinned(t *testing.T) {
	t.Parallel()
	want := []string{
		"anthropic.messages.request.system_array",
		"anthropic.messages.request.system_array.tools.v2",
		"anthropic.messages.request.system_none",
		"anthropic.messages.request.system_none.tools.v2",
		"anthropic.messages.request.system_single",
		"anthropic.messages.request.system_single.tools.v2",
		"anthropic.stream.response",
		"gemini.generate_content.request.system_none",
		"gemini.generate_content.request.system_none.tools.v2",
		"gemini.generate_content.request.system_single",
		"gemini.generate_content.request.system_single.tools.v2",
		"gemini.stream.response",
		"marker_envelope",
		"none",
		"openai.chat.request.messages",
		"openai.chat.request.messages.tools.v2",
		"openai.completions.request.prompt_array",
		"openai.completions.request.prompt_single",
		"openai.responses.request.input_array",
		"openai.responses.request.input_array.tools.v2",
		"openai.responses.request.input_none",
		"openai.responses.request.input_none.tools.v2",
		"openai.responses.request.input_single",
		"openai.responses.request.input_single.tools.v2",
		"openai.stream.response",
		"openai.stream.response.v2",
	}
	if got := LayoutNames(); !slices.Equal(got, want) {
		t.Fatalf("layout names = %q, want %q", got, want)
	}
	var streams []string
	for _, name := range want {
		if StreamLayout(name) {
			streams = append(streams, name)
		}
	}
	if wantStreams := []string{"anthropic.stream.response", "gemini.stream.response", "openai.stream.response", "openai.stream.response.v2"}; !slices.Equal(streams, wantStreams) {
		t.Fatalf("stream layouts = %q, want %q", streams, wantStreams)
	}
	if KnownLayout("openai.unknown") || StreamLayout("openai.unknown") {
		t.Fatal("an unknown layout is reported as known")
	}
}

// assembleLegacy is the switch Assemble replaced, kept verbatim so the table
// can be proved equivalent on every layout.
func assembleLegacy(layout string, envelope any, items []Item) (any, error) {
	cloned, err := CloneJSON(envelope)
	if err != nil {
		return nil, err
	}
	values := make([]any, len(items))
	for index, item := range items {
		values[index], err = CloneJSON(item.Value)
		if err != nil {
			return nil, err
		}
	}

	root, _ := cloned.(map[string]any)
	switch layout {
	case LayoutNone:
		return cloned, nil
	case LayoutOpenAIChatRequest, LayoutOpenAIChatRequestTools:
		if root == nil {
			return nil, ErrReconstruction
		}
		root[SlotMessages] = valuesForSlot(items, values, SlotMessages)
		if layout == LayoutOpenAIChatRequestTools {
			root[SlotTools] = valuesForSlot(items, values, SlotTools)
		}
		return root, nil
	case LayoutOpenAIResponsesRequestArray, LayoutOpenAIResponsesRequestSingle, LayoutOpenAIResponsesRequestNone,
		LayoutOpenAIResponsesRequestArrayTools, LayoutOpenAIResponsesRequestSingleTools, LayoutOpenAIResponsesRequestNoneTools:
		if root == nil {
			return nil, ErrReconstruction
		}
		instructions := valuesForSlot(items, values, SlotInstructions)
		if len(instructions) > 1 {
			return nil, ErrReconstruction
		}
		if len(instructions) == 1 {
			root[SlotInstructions] = instructions[0]
		}
		inputs := valuesForSlot(items, values, SlotInput)
		switch layout {
		case LayoutOpenAIResponsesRequestArray, LayoutOpenAIResponsesRequestArrayTools:
			root[SlotInput] = inputs
		case LayoutOpenAIResponsesRequestSingle, LayoutOpenAIResponsesRequestSingleTools:
			if len(inputs) != 1 {
				return nil, ErrReconstruction
			}
			root[SlotInput] = inputs[0]
		case LayoutOpenAIResponsesRequestNone, LayoutOpenAIResponsesRequestNoneTools:
			if len(inputs) != 0 {
				return nil, ErrReconstruction
			}
		}
		if layout == LayoutOpenAIResponsesRequestArrayTools || layout == LayoutOpenAIResponsesRequestSingleTools || layout == LayoutOpenAIResponsesRequestNoneTools {
			root[SlotTools] = valuesForSlot(items, values, SlotTools)
		}
		return root, nil
	case LayoutOpenAICompletionsPromptArray, LayoutOpenAICompletionsPromptSingle:
		if root == nil {
			return nil, ErrReconstruction
		}
		prompts := valuesForSlot(items, values, SlotPrompt)
		if layout == LayoutOpenAICompletionsPromptArray {
			root[SlotPrompt] = prompts
			return root, nil
		}
		if len(prompts) != 1 {
			return nil, ErrReconstruction
		}
		root[SlotPrompt] = prompts[0]
		return root, nil
	case LayoutAnthropicMessagesRequestSystemNone, LayoutAnthropicMessagesRequestSystemSingle, LayoutAnthropicMessagesRequestSystemArray,
		LayoutAnthropicMessagesRequestSystemNoneTools, LayoutAnthropicMessagesRequestSystemSingleTools, LayoutAnthropicMessagesRequestSystemArrayTools:
		if root == nil {
			return nil, ErrReconstruction
		}
		root[SlotMessages] = valuesForSlot(items, values, SlotMessages)
		system := valuesForSlot(items, values, SlotSystem)
		switch layout {
		case LayoutAnthropicMessagesRequestSystemArray, LayoutAnthropicMessagesRequestSystemArrayTools:
			root[SlotSystem] = system
		case LayoutAnthropicMessagesRequestSystemSingle, LayoutAnthropicMessagesRequestSystemSingleTools:
			if len(system) != 1 {
				return nil, ErrReconstruction
			}
			root[SlotSystem] = system[0]
		case LayoutAnthropicMessagesRequestSystemNone, LayoutAnthropicMessagesRequestSystemNoneTools:
			if len(system) != 0 {
				return nil, ErrReconstruction
			}
		}
		if layout == LayoutAnthropicMessagesRequestSystemNoneTools || layout == LayoutAnthropicMessagesRequestSystemSingleTools || layout == LayoutAnthropicMessagesRequestSystemArrayTools {
			root[SlotTools] = valuesForSlot(items, values, SlotTools)
		}
		return root, nil
	case LayoutGeminiRequestSystemNone, LayoutGeminiRequestSystemSingle,
		LayoutGeminiRequestSystemNoneTools, LayoutGeminiRequestSystemSingleTools:
		// Added after the switch was replaced, in its style, so the table rows
		// of the Gemini request layouts are held to the same check.
		if root == nil {
			return nil, ErrReconstruction
		}
		root[SlotContents] = valuesForSlot(items, values, SlotContents)
		system := valuesForSlot(items, values, SlotSystemInstruction)
		switch layout {
		case LayoutGeminiRequestSystemSingle, LayoutGeminiRequestSystemSingleTools:
			if len(system) != 1 {
				return nil, ErrReconstruction
			}
			root[SlotSystemInstruction] = system[0]
		case LayoutGeminiRequestSystemNone, LayoutGeminiRequestSystemNoneTools:
			if len(system) != 0 {
				return nil, ErrReconstruction
			}
		}
		if layout == LayoutGeminiRequestSystemNoneTools || layout == LayoutGeminiRequestSystemSingleTools {
			root[SlotTools] = valuesForSlot(items, values, SlotTools)
		}
		return root, nil
	case LayoutMarkerEnvelope:
		return replaceItemMarkers(cloned, values)
	case LayoutOpenAIStreamResponse:
		if root == nil {
			return nil, ErrReconstruction
		}
		root[SlotAggregate] = valuesForSlot(items, values, SlotAggregate)
		return root, nil
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedLayout, layout)
	}
}

// aggregateIsBody are the stream layouts whose aggregate became the folded
// provider body, split by item markers, after the switch was replaced; the
// switch never knew them in that form, so TestStreamBodyLayoutsAssembleMarkers
// covers them instead.
var aggregateIsBody = map[string]bool{
	LayoutAnthropicStreamResponse: true,
	LayoutOpenAIStreamResponseV2:  true,
	LayoutGeminiStreamResponse:    true,
}

func TestStreamBodyLayoutsAssembleMarkers(t *testing.T) {
	t.Parallel()
	envelope := func() any {
		return map[string]any{"format": "sse", "residue": []any{}, SlotAggregate: map[string]any{
			"output": []any{ItemMarker(0)}, "tools": ItemMarker(1), "id": "x"}}
	}
	items := []Item{{Slot: SlotOutput, Kind: "message", Value: map[string]any{"text": "hi"}}, {Slot: SlotTools, Kind: "tools", Value: []any{"t"}}}
	for layout := range aggregateIsBody {
		if !StreamLayout(layout) {
			t.Fatalf("%s is not a stream layout", layout)
		}
		got, err := Assemble(layout, envelope(), items)
		want := map[string]any{"format": "sse", "residue": []any{}, SlotAggregate: map[string]any{
			"output": []any{map[string]any{"text": "hi"}}, "tools": []any{"t"}, "id": "x"}}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: assemble = %#v, %v", layout, got, err)
		}
		for _, broken := range [][]Item{items[:1], nil} {
			if _, err := Assemble(layout, envelope(), broken); !errors.Is(err, ErrReconstruction) {
				t.Fatalf("%s with a missing item: error = %v", layout, err)
			}
		}
		for name, value := range map[string]func() any{"nil": func() any { return nil }, "string": func() any { return "s" }} {
			got, err := Assemble(layout, value(), nil)
			want, wantErr := Assemble(LayoutMarkerEnvelope, value(), nil)
			if !reflect.DeepEqual(got, want) || (err == nil) != (wantErr == nil) {
				t.Fatalf("%s %s envelope differs from marker_envelope", layout, name)
			}
		}
	}
}

// TestAssembleMatchesLegacySwitch runs the table and the old switch over every
// layout (plus an unknown one) with each envelope shape and 0, 1 or 2 items in
// every slot, and requires the same value and the same error.
func TestAssembleMatchesLegacySwitch(t *testing.T) {
	t.Parallel()
	allSlots := []string{SlotInstructions, SlotMessages, SlotInput, SlotPrompt, SlotOutput, SlotChoice, SlotAggregate, SlotSystem, SlotContent,
		SlotContents, SlotSystemInstruction, SlotTools}
	envelopes := map[string]func() any{
		"object": func() any { return map[string]any{"model": "model-example", "kept": []any{"a"}} },
		"markers": func() any {
			return map[string]any{"output": []any{ItemMarker(0), ItemMarker(1)}, "first": ItemMarker(0)}
		},
		"nil":    func() any { return nil },
		"string": func() any { return "not an object" },
		"array":  func() any { return []any{ItemMarker(0)} },
	}
	layoutNames := append(LayoutNames(), "openai.unknown", "")
	cases := 0
	for _, layout := range layoutNames {
		if aggregateIsBody[layout] {
			continue
		}
		for envelopeName, envelope := range envelopes {
			// Two slots with 0, 1 or 2 items each, interleaved, covers every
			// pair of slots a layout reads and items in slots it ignores.
			for _, first := range allSlots {
				for _, second := range allSlots {
					for firstCount := range 3 {
						for secondCount := range 3 {
							var items []Item
							for index := range max(firstCount, secondCount) {
								if index < firstCount {
									items = append(items, Item{Slot: first, Kind: "kind", Value: map[string]any{"slot": first, "index": index}})
								}
								if index < secondCount {
									items = append(items, Item{Slot: second, Kind: "kind", Value: []any{second, index}})
								}
							}
							cases++
							name := fmt.Sprintf("%s/%s/%s=%d/%s=%d", layout, envelopeName, first, firstCount, second, secondCount)
							got, gotErr := Assemble(layout, envelope(), items)
							want, wantErr := assembleLegacy(layout, envelope(), items)
							if (gotErr == nil) != (wantErr == nil) || (gotErr != nil && gotErr.Error() != wantErr.Error()) {
								t.Fatalf("%s: error = %v, want %v", name, gotErr, wantErr)
							}
							for _, sentinel := range []error{ErrReconstruction, ErrUnsupportedLayout} {
								if errors.Is(gotErr, sentinel) != errors.Is(wantErr, sentinel) {
									t.Fatalf("%s: errors.Is(%v) differs: %v vs %v", name, sentinel, gotErr, wantErr)
								}
							}
							if !reflect.DeepEqual(got, want) {
								t.Fatalf("%s: value = %#v, want %#v", name, got, want)
							}
						}
					}
				}
			}
		}
	}
	if cases == 0 {
		t.Fatal("no cases ran")
	}
}

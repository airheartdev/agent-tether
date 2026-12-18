package agenttether

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/google/uuid"
)

type record map[string]any
type eventStream struct {
	strings.Builder
	seq int
	err error
}

func (s *eventStream) send(kind string, data record) {
	if s.err != nil {
		return
	}
	data["type"] = kind
	if strings.HasPrefix(kind, "response.") {
		data["sequence_number"] = s.seq
		s.seq++
	}
	b, err := json.Marshal(data)
	if err != nil {
		s.err = err
		return
	}
	fmt.Fprintf(&s.Builder, "event: %s\ndata: %s\n\n", kind, b)
}
func tokens(n *int) int {
	if n == nil {
		return 0
	}
	return *n
}
func (c *wireCodec) Encode(a Answer) (json.RawMessage, error) {
	var s eventStream
	id := strings.ReplaceAll(uuid.NewString(), "-", "")
	usage := record{"input_tokens": tokens(a.Usage.Input), "output_tokens": tokens(a.Usage.Output)}
	if c.policy.ID == "claude" {
		s.send("message_start", record{"message": record{"id": "msg_" + id, "type": "message", "role": "assistant", "content": []any{}, "model": c.label, "stop_reason": nil, "stop_sequence": nil, "usage": usage}})
		index := 0
		block := func(start, delta record) {
			s.send("content_block_start", record{"index": index, "content_block": start})
			s.send("content_block_delta", record{"index": index, "delta": delta})
			s.send("content_block_stop", record{"index": index})
			index++
		}
		if a.Text != "" {
			block(record{"type": "text", "text": ""}, record{"type": "text_delta", "text": a.Text})
		}
		reason := "end_turn"
		if k := a.Call; k != nil {
			block(record{"type": "tool_use", "id": k.ID, "name": c.ToolName(k.Name), "input": record{}}, record{"type": "input_json_delta", "partial_json": string(k.Arguments)})
			reason = "tool_use"
		}
		s.send("message_delta", record{"delta": record{"stop_reason": reason, "stop_sequence": nil}, "usage": usage})
		s.send("message_stop", record{})
	} else {
		var output []record
		response := record{"id": "resp_" + id, "object": "response", "model": "gpt-4.1", "status": "in_progress", "output": []any{}}
		s.send("response.created", record{"response": response})
		if a.Text != "" {
			item := record{"id": "msg_" + id, "role": "assistant", "type": "message", "content": []any{}}
			s.send("response.output_item.added", record{"output_index": 0, "item": item})
			s.send("response.output_text.delta", record{"output_index": 0, "content_index": 0, "item_id": item["id"], "delta": a.Text})
			item["content"] = []record{{"type": "output_text", "text": a.Text, "annotations": []any{}}}
			s.send("response.output_item.done", record{"output_index": 0, "item": item})
			output = append(output, item)
		}
		if k := a.Call; k != nil {
			item := record{"id": "fc_" + id, "type": "function_call", "namespace": "mcp__tools", "name": k.Name, "arguments": string(k.Arguments), "call_id": k.ID}
			for _, kind := range []string{"response.output_item.added", "response.output_item.done"} {
				s.send(kind, record{"output_index": len(output), "item": item})
			}
			output = append(output, item)
		}
		response["output"] = output
		response["status"] = "completed"
		usage["total_tokens"] = tokens(a.Usage.Input) + tokens(a.Usage.Output)
		response["usage"] = usage
		s.send("response.completed", record{"response": response})
	}
	if s.err != nil {
		return nil, fmt.Errorf("encode event stream: %w", s.err)
	}
	return json.Marshal(s.String())
}

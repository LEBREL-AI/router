package router

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

// streamWatchLine bounds what the watch keeps of one line; a longer event is relayed all the same and not read.
const streamWatchLine = 1 << 20

// streamWatch follows a chat completion stream while its bytes are relayed as they come, to know at the end
// whether the model finished its answer, whether the stream said itself that it failed, or whether it was cut.
type streamWatch struct {
	line  []byte
	long  bool
	whole bool
	told  bool
}

func (watch *streamWatch) Write(p []byte) (int, error) {
	written := len(p)
	for len(p) > 0 {
		end := bytes.IndexByte(p, '\n')
		part := p
		if end >= 0 {
			part = p[:end]
		}
		if watch.long || len(watch.line)+len(part) > streamWatchLine {
			watch.long, watch.line = true, nil
		} else {
			watch.line = append(watch.line, part...)
		}
		if end < 0 {
			break
		}
		if !watch.long {
			watch.read(watch.line)
		}
		watch.long, watch.line = false, watch.line[:0]
		p = p[end+1:]
	}
	return written, nil
}

func (watch *streamWatch) read(line []byte) {
	payload, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("data:"))
	if !ok {
		return
	}
	payload = bytes.TrimSpace(payload)
	if bytes.Equal(payload, []byte("[DONE]")) {
		watch.whole = true
		return
	}
	var event struct {
		Error   json.RawMessage `json:"error"`
		Choices []struct {
			FinishReason json.RawMessage `json:"finish_reason"`
		} `json:"choices"`
	}
	if json.Unmarshal(payload, &event) != nil {
		return
	}
	if named(event.Error) {
		watch.told = true
	}
	for _, choice := range event.Choices {
		if textOf(choice.FinishReason) != "" {
			watch.whole = true
		}
	}
}

// cut is whether the stream ended with neither the end of its answer nor an error of its own. A last line that
// came without its line break is read first.
func (watch *streamWatch) cut() bool {
	if !watch.long && len(watch.line) > 0 {
		watch.read(watch.line)
		watch.line = nil
	}
	return !watch.whole && !watch.told
}

// named is whether a JSON field is there with a value.
func named(raw json.RawMessage) bool {
	return len(raw) > 0 && !bytes.Equal(raw, []byte("null"))
}

// brokenEvent is whether a stream's last line, which came without its line break, is half an event.
func brokenEvent(line []byte) bool {
	if len(line) == 0 || line[len(line)-1] == '\n' {
		return false
	}
	payload, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("data:"))
	if !ok {
		return false
	}
	payload = bytes.TrimSpace(payload)
	return !bytes.Equal(payload, []byte("[DONE]")) && !json.Valid(payload)
}

// customerLeft is whether the customer of a routed answer went away before it ended; a shutdown's cut, which cancels
// the same context, is not that: the customer is still there to be told.
func customerLeft(response *http.Response) bool {
	if response.Request == nil {
		return false
	}
	customer := customerOf(response.Request.Context())
	return customer.Err() != nil && !errors.Is(context.Cause(customer), errShutdownCut)
}

// writeStreamCut says inside a chat completion stream that the answer ended before its end: the error event the
// OpenAI SDKs raise, with no [DONE] after it. Its status and headers are long gone, and a stream that merely stops
// reads to a client as an answer that was whole. The blank lines close whatever event the cut left open.
func writeStreamCut(w http.ResponseWriter) {
	event, err := json.Marshal(map[string]any{"error": map[string]any{
		"message": "the answer was cut before it was complete; retry the request", "type": "server_error", "param": nil, "code": "incomplete_stream"}})
	if err != nil {
		return
	}
	if _, err := io.WriteString(w, "\n\ndata: "+string(event)+"\n\n"); err != nil {
		return
	}
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
}

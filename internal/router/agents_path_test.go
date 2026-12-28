package router

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// What coding agents meet on the way to a model: the level of reasoning they ask for, a sign of life while it reasons,
// and a cut answer told as one.

func agentPost(t *testing.T, h *harness, path, body string) *http.Response {
	t.Helper()
	request, _ := http.NewRequest(http.MethodPost, h.server.URL+path, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+testKey)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { response.Body.Close() })
	if response.StatusCode != 200 {
		raw, _ := io.ReadAll(response.Body)
		t.Fatalf("%s: %d %s", path, response.StatusCode, raw)
	}
	return response
}

func agentHarness(t *testing.T, heartbeat time.Duration) (*harness, *fakeEdge) {
	t.Helper()
	edge := newFakeEdge(t, "lebrel/test-uncensored", func() time.Time { return time.Unix(1_900_000_000, 0) })
	return newHarnessWith(t, editionRoute(edge), "", func(s *Settings) {
		s.EdgeProxySecret, s.DirectClients, s.FormatHeartbeat = "edge-secret", true, heartbeat
	}), edge
}

func TestTheEditionThinksAtTheLevelTheAgentAsksFor(t *testing.T) {
	h, edge := agentHarness(t, 0)
	for _, c := range []struct {
		path, fields string
		thinking     any
		effort       any
	}{
		{anthropicMessagesPath, `"thinking":{"type":"adaptive"},"output_config":{"effort":"low"}`, nil, "low"},
		{anthropicMessagesPath, `"output_config":{"effort":"medium"}`, nil, "medium"},
		{anthropicMessagesPath, `"output_config":{"effort":"high"}`, nil, "high"},
		{anthropicMessagesPath, `"output_config":{"effort":"xhigh"}`, nil, "xhigh"},
		{anthropicMessagesPath, `"output_config":{"effort":"max"}`, nil, "max"},
		{responsesPath, `"reasoning":{"effort":"minimal"}`, nil, "minimal"},
		{responsesPath, `"reasoning":{"effort":"low","summary":"auto"}`, nil, "low"},
		{responsesPath, `"reasoning":{"effort":"medium"}`, nil, "medium"},
		{responsesPath, `"reasoning":{"effort":"high"}`, nil, "high"},
		{responsesPath, `"reasoning":{"effort":"xhigh"}`, nil, "xhigh"},
		// no thinking said in the format's own words wins over any level
		{anthropicMessagesPath, `"thinking":{"type":"disabled"},"output_config":{"effort":"low"}`, false, nil},
		{responsesPath, `"reasoning":{"effort":"none"}`, false, nil},
		// nothing said, or a level the edition does not have: served as before, never refused
		{anthropicMessagesPath, `"thinking":{"type":"adaptive"}`, true, nil},
		{anthropicMessagesPath, `"thinking":{"type":"enabled","budget_tokens":2048}`, true, nil},
		{anthropicMessagesPath, `"output_config":{"effort":"ultra"}`, true, nil},
		{anthropicMessagesPath, `"output_config":{"effort":3}`, true, nil},
		{anthropicMessagesPath, `"output_config":null`, true, nil},
		{responsesPath, `"reasoning":{"summary":"auto"}`, true, nil},
		{responsesPath, `"reasoning":{"effort":"ultra"}`, true, nil},
		{responsesPath, `"reasoning":{"effort":null}`, true, nil},
		{responsesPath, `"reasoning":null`, true, nil},
	} {
		body := `{"model":"lebrel/test-uncensored","max_tokens":64,"messages":[{"role":"user","content":"hi"}],` + c.fields + `}`
		if c.path == responsesPath {
			body = `{"model":"lebrel/test-uncensored","input":"hi",` + c.fields + `}`
		}
		_, _ = io.ReadAll(agentPost(t, h, c.path, body).Body)
		seen := edge.requests()
		got := seen[len(seen)-1].body
		if got["thinking"] != c.thinking || got["reasoning_effort"] != c.effort {
			t.Errorf("%s %s: thinking %v, reasoning_effort %v", c.path, c.fields, got["thinking"], got["reasoning_effort"])
		}
	}
}

func TestARoutedModelIsAskedNoLevelItWasNotAskedBefore(t *testing.T) {
	up := newFakeUpstream(t, okJSON(`{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15}`))
	h := newHarnessWith(t, routeFor(upstream("deepseek/api", up.server.URL, 1)), board, func(s *Settings) { s.EdgeProxySecret, s.DirectClients = "edge-secret", true })
	_, _ = io.ReadAll(agentPost(t, h, anthropicMessagesPath, `{"model":"deepseek/deepseek-v4.1-flash","max_tokens":64,"messages":[{"role":"user","content":"hi"}],"output_config":{"effort":"low"}}`).Body)
	_, _ = io.ReadAll(agentPost(t, h, responsesPath, `{"model":"deepseek/deepseek-v4.1-flash","input":"hi","reasoning":{"effort":"low"}}`).Body)
	for _, seen := range up.requests {
		if seen.body["reasoning_effort"] != nil || seen.body["thinking"] != nil {
			t.Fatalf("a routed model was sent a level: %v", seen.body)
		}
	}
}

func reasoningThenHello(pause time.Duration) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		say := func(text string) {
			_, _ = io.WriteString(w, text)
			w.(http.Flusher).Flush()
		}
		for i := 0; i < 3; i++ {
			time.Sleep(pause)
			say(": keep-alive\n\n")
		}
		for i := 0; i < 3; i++ {
			time.Sleep(pause)
			say("data: {\"id\":\"s\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"private thought\"},\"finish_reason\":null}]}\n\n")
		}
		say("data: {\"id\":\"s\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"},\"finish_reason\":null}]}\n\n")
		say("data: {\"id\":\"s\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\" world\"},\"finish_reason\":\"stop\"}]}\n\n")
		say("data: {\"id\":\"s\",\"choices\":[],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":3,\"total_tokens\":15}}\n\ndata: [DONE]\n\n")
	}
}

func TestATranslatedStreamIsHeardWhileTheModelReasons(t *testing.T) {
	for _, c := range []struct {
		path, body, beat, last string
	}{
		{anthropicMessagesPath, `{"model":"lebrel/test-uncensored","max_tokens":64,"stream":true,"messages":[{"role":"user","content":"hi"}]}`, "ping", "message_stop"},
		{responsesPath, `{"model":"lebrel/test-uncensored","input":"hi","stream":true}`, "response.in_progress", "response.completed"},
	} {
		count := func(heartbeat, pause time.Duration) (beats int, text string) {
			h, edge := agentHarness(t, heartbeat)
			edge.streams = reasoningThenHello(pause)
			raw, _ := io.ReadAll(agentPost(t, h, c.path, c.body).Body)
			if strings.Contains(string(raw), "private thought") {
				t.Fatalf("%s: the reasoning itself was passed on: %s", c.path, raw)
			}
			events := readSSE(t, strings.NewReader(string(raw)))
			if events[len(events)-1].Name != c.last {
				t.Fatalf("%s ended in %q", c.path, events[len(events)-1].Name)
			}
			for i, event := range events {
				if event.Name == c.beat {
					beats++
				}
				if c.path == responsesPath && event.Data["sequence_number"] != float64(i+1) {
					t.Fatalf("%s: event %d has sequence %v", c.path, i+1, event.Data["sequence_number"])
				}
				switch delta := event.Data["delta"].(type) {
				case string:
					text += delta
				case map[string]any:
					if part, ok := delta["text"].(string); ok {
						text += part
					}
				}
			}
			return beats, text
		}
		usual := 0
		if c.path == responsesPath {
			usual = 1 // the format says once that the response is in progress
		}
		// An answer that comes at once is the one it always was.
		if beats, text := count(0, 0); beats != usual || text != "hello world" {
			t.Fatalf("%s at once: %d beats, %q", c.path, beats, text)
		}
		// One that keeps the client waiting is heard: the runtime's keep-alives and its reasoning, one beat for each
		// but the first, which opens the stream.
		if beats, text := count(20*time.Millisecond, 50*time.Millisecond); beats != usual+5 || text != "hello world" {
			t.Fatalf("%s after a while: %d beats, %q", c.path, beats, text)
		}
	}
}

func TestASilentStreamIsNeverMadeToLookAlive(t *testing.T) {
	h, edge := agentHarness(t, time.Millisecond)
	edge.streams = func(w http.ResponseWriter) {
		w.(http.Flusher).Flush()
		time.Sleep(150 * time.Millisecond)
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}
	for _, event := range readSSE(t, agentPost(t, h, anthropicMessagesPath, `{"model":"lebrel/test-uncensored","max_tokens":64,"stream":true,"messages":[{"role":"user","content":"hi"}]}`).Body) {
		if event.Name == "ping" {
			t.Fatal("a ping with nothing behind it")
		}
	}
}

const (
	cutHello  = "data: {\"id\":\"s\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"partial\"},\"finish_reason\":null}]}\n\n"
	cutFinish = "data: {\"id\":\"s\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"length\"}]}\n\n"
	cutError  = "event: error\ndata: {\"error\":{\"type\":\"upstream_error\",\"code\":\"upstream_error\",\"message\":\"no\"}}\n\n"
	cutHalf   = "data: {\"id\":\"s\",\"choices\":[{\"index\":0,\"del"
)

// A cut answer says so inside the stream, for our own model and for a lab's; a whole one, or one that said itself that
// it failed, reaches the client byte for byte as it came.
func TestACutChatStreamSaysItWasCut(t *testing.T) {
	const told = `"code":"incomplete_stream"`
	write := func(text string, hangUp bool) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			_, _ = io.WriteString(w, text)
			w.(http.Flusher).Flush()
			if hangUp {
				time.Sleep(20 * time.Millisecond)
				panic(http.ErrAbortHandler)
			}
		}
	}
	h, edge := agentHarness(t, 0)
	var lab func(http.ResponseWriter)
	up := newFakeUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		lab(w)
	})
	routed := newHarnessWith(t, routeFor(upstream("deepseek/api", up.server.URL, 1)), board, func(s *Settings) { s.EdgeProxySecret, s.DirectClients = "edge-secret", true })
	for _, c := range []struct {
		name, text string
		hangUp     bool
		cut        bool
	}{
		{"the connection dropped", cutHello, true, true},
		{"it merely stopped", cutHello, false, true},
		{"it dropped before a word", ": keep-alive\n\n", true, true},
		{"it dropped inside an event", cutHello + cutHalf, true, true},
		{"whole", cutHello + cutFinish + "data: [DONE]\n\n", false, false},
		{"whole, dropped after its end", cutHello + cutFinish + "data: [DONE]\n\n", true, false},
		{"finished, its marker lost", cutHello + cutFinish, true, false},
		{"it said itself that it failed", cutHello + cutError, false, false},
	} {
		edge.streams, lab = write(c.text, c.hangUp), write(c.text, c.hangUp)
		for _, way := range []struct {
			name, model string
			h           *harness
		}{{"ours", "lebrel/test-uncensored", h}, {"routed", "deepseek/deepseek-v4.1-flash", routed}} {
			raw, err := io.ReadAll(agentPost(t, way.h, completionPath, `{"model":"`+way.model+`","stream":true,"max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`).Body)
			got := string(raw)
			if err != nil {
				t.Fatalf("%s, %s: %v", way.name, c.name, err)
			}
			if !c.cut {
				if got != c.text {
					t.Errorf("%s, %s: the answer was changed: %q", way.name, c.name, got)
				}
				continue
			}
			if strings.Count(got, told) != 1 || strings.Contains(got, "[DONE]") || !strings.HasSuffix(got, "}\n\n") {
				t.Errorf("%s, %s: %q", way.name, c.name, got)
				continue
			}
			// the last event stands by itself, in the shape the OpenAI SDKs raise
			events := strings.Split(strings.TrimSpace(got), "\n\n")
			var last struct {
				Error struct{ Message, Type, Code string }
			}
			if json.Unmarshal([]byte(strings.TrimPrefix(strings.TrimSpace(events[len(events)-1]), "data: ")), &last) != nil || last.Error.Message == "" || last.Error.Type != "server_error" {
				t.Errorf("%s, %s: last event %q", way.name, c.name, events[len(events)-1])
			}
			if way.name == "routed" && strings.Contains(got, `"del`+"\n") {
				t.Errorf("%s, %s: half an event was passed on: %q", way.name, c.name, got)
			}
		}
		// The coding agents' formats end in their own error event, and never as a whole answer.
		if c.cut {
			for path, body := range map[string]string{
				anthropicMessagesPath: `{"model":"%s","max_tokens":64,"stream":true,"messages":[{"role":"user","content":"hi"}]}`,
				responsesPath:         `{"model":"%s","input":"hi","stream":true}`,
			} {
				for model, way := range map[string]*harness{"lebrel/test-uncensored": h, "deepseek/deepseek-v4.1-flash": routed} {
					events := readSSE(t, agentPost(t, way, path, fmt.Sprintf(body, model)).Body)
					errors := 0
					for _, event := range events {
						if event.Name == "error" {
							errors++
						}
						if event.Name == "message_stop" || event.Name == "response.completed" {
							t.Errorf("%s %s, %s: told as whole", model, path, c.name)
						}
					}
					if errors != 1 || events[len(events)-1].Name != "error" {
						t.Errorf("%s %s, %s: %d errors, last %q", model, path, c.name, errors, events[len(events)-1].Name)
					}
				}
			}
		}
	}
}

func TestTheStreamWatchReadsAnEndHoweverItIsSplit(t *testing.T) {
	inText := "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"data: [DONE] \\\"finish_reason\\\":\\\"stop\\\" {\\\"error\\\":1}\"},\"finish_reason\":null}]}\n\n"
	for _, c := range []struct {
		text string
		cut  bool
	}{
		{cutHello, true}, {inText, true}, {cutHalf, true}, {"", true}, {": keep-alive\n\n", true}, {"data: {\"error\":null,\"choices\":[]}\n\n", true},
		{"data: [DONE]\n\n", false}, {"data:[DONE]\r\n\r\n", false}, {"data: [DONE]", false}, {inText + cutFinish, false}, {cutHello + cutError, false},
		{"data: {\"choices\": [{\"finish_reason\": \"tool_calls\"}]}\n", false},
		{"data: {\"x\":\"" + strings.Repeat("a", streamWatchLine) + "\"}\n\ndata: [DONE]\n\n", false},
	} {
		for _, size := range []int{1, 2, 7, 64, 1 << 21} {
			if size < 64 && len(c.text) > 1<<16 {
				continue
			}
			var watch streamWatch
			for text := c.text; len(text) > 0; {
				n := min(size, len(text))
				if written, err := watch.Write([]byte(text[:n])); written != n || err != nil {
					t.Fatal(written, err)
				}
				text = text[n:]
			}
			if watch.cut() != c.cut {
				t.Errorf("in pieces of %d, %.60q: cut %v", size, c.text, !c.cut)
			}
		}
	}
}

// A lab may write past its [DONE] (a blank line, a comment). The Messages and Responses streams stop reading at the
// end of the answer, and the answer they had whole is charged by its usage, as a chat client's is, never at the maximum.
func TestWhatALabWritesPastTheEndIsNotCharged(t *testing.T) {
	var past []string
	up := newFakeUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for _, piece := range append([]string{
			`data: {"id":"s","choices":[{"index":0,"delta":{"role":"assistant","content":"hello"},"finish_reason":null}]}` + "\n\n",
			`data: {"id":"s","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}` + "\n\n",
			`data: {"id":"s","choices":[],"usage":{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15}}` + "\n\n",
			"data: [DONE]\n\n",
		}, past...) {
			_, _ = io.WriteString(w, piece)
			w.(http.Flusher).Flush()
		}
	})
	h := newHarnessWith(t, routeFor(upstream("deepseek/api", up.server.URL, 1)), board, func(s *Settings) { s.EdgeProxySecret, s.DirectClients = "edge-secret", true })
	charged := func(path, body string) int64 {
		before := h.balance(t)
		response := agentPost(t, h, path, body)
		if _, err := io.ReadAll(response.Body); err != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d, %v", path, response.StatusCode, err)
		}
		requestID := response.Header.Get("X-Request-ID")
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if _, settled := h.receipts.Get(requestID); settled {
				return before - h.balance(t)
			}
		}
		t.Fatalf("%s: never settled", path)
		return 0
	}
	const chat = `{"model":"deepseek/deepseek-v4.1-flash","stream":true,"max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`
	want := charged("/v1/chat/completions", chat)
	for _, past = range [][]string{nil, {"\n"}, {"\n\n"}, {": bye\n\n"}, {": bye\n", "\n", ": bye\n\n"}} {
		for path, body := range map[string]string{
			"/v1/chat/completions": chat, "/v1/messages": chat,
			"/v1/responses": `{"model":"deepseek/deepseek-v4.1-flash","stream":true,"max_output_tokens":64,"input":"hi"}`,
		} {
			if got := charged(path, body); got != want {
				t.Errorf("%s with %q past the end was charged %d, want %d", path, past, got, want)
			}
		}
	}
}

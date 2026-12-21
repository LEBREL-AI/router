package router

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

func openRouterUpstream(name, url string, priority int) Upstream {
	u := upstream(name, url, priority)
	u.Model = "deepseek/deepseek-v4.1-flash-1017"
	u.UsageFormat = "openai"
	u.Dialect = "openrouter"
	u.Body = map[string]any{"provider": map[string]any{"order": []any{"deepseek"}, "allow_fallbacks": false}}
	return u
}

func bodyFor(t *testing.T, client string, u Upstream) map[string]any {
	t.Helper()
	raw, err := upstreamBody([]byte(client), &u)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	return payload
}

func reasoningEnabled(t *testing.T, payload map[string]any) (bool, bool) {
	t.Helper()
	reasoning, ok := payload["reasoning"].(map[string]any)
	if !ok {
		return false, false
	}
	enabled, ok := reasoning["enabled"].(bool)
	return enabled, ok
}

// A client of a DeepSeek route writes what DeepSeek documents; through OpenRouter the switch
// arrives as OpenRouter's own, and the lab-native key never reaches the relay.
func TestOpenRouterDialectMapsTheLabsReasoningSwitchesOntoReasoning(t *testing.T) {
	u := openRouterUpstream("openrouter/deepseek", "https://openrouter.ai/api", 1)
	cases := []struct {
		name    string
		client  string
		enabled bool
		mapped  bool
	}{
		{"deepseek thinking disabled", `{"model":"deepseek/deepseek-v4.1-flash","messages":[],"thinking":{"type":"disabled"}}`, false, true},
		{"deepseek thinking enabled", `{"model":"deepseek/deepseek-v4.1-flash","messages":[],"thinking":{"type":"enabled"}}`, true, true},
		{"alibaba enable_thinking false", `{"model":"qwen/qwen3.8-max","messages":[],"enable_thinking":false}`, false, true},
		{"alibaba enable_thinking true", `{"model":"qwen/qwen3.8-max","messages":[],"enable_thinking":true}`, true, true},
		{"no switch at all", `{"model":"deepseek/deepseek-v4.1-flash","messages":[]}`, false, false},
		{"an unknown thinking type", `{"model":"deepseek/deepseek-v4.1-flash","messages":[],"thinking":{"type":"auto"}}`, false, false},
	}
	for _, c := range cases {
		payload := bodyFor(t, c.client, u)
		if _, present := payload["thinking"]; present {
			t.Fatalf("%s: thinking reached the relay: %v", c.name, payload)
		}
		if _, present := payload["enable_thinking"]; present {
			t.Fatalf("%s: enable_thinking reached the relay: %v", c.name, payload)
		}
		enabled, mapped := reasoningEnabled(t, payload)
		if mapped != c.mapped || (mapped && enabled != c.enabled) {
			t.Fatalf("%s: reasoning mapped=%v enabled=%v, want mapped=%v enabled=%v (%v)", c.name, mapped, enabled, c.mapped, c.enabled, payload)
		}
		if payload["model"] != "deepseek/deepseek-v4.1-flash-1017" || payload["provider"] == nil {
			t.Fatalf("%s: model or provider pin lost: %v", c.name, payload)
		}
	}
}

// A client that already speaks OpenRouter's dialect is not second-guessed: its reasoning object
// stays, the lab-native key still goes.
func TestOpenRouterDialectKeepsTheClientsOwnReasoning(t *testing.T) {
	u := openRouterUpstream("openrouter/deepseek", "https://openrouter.ai/api", 1)
	payload := bodyFor(t, `{"model":"deepseek/deepseek-v4.1-flash","messages":[],"thinking":{"type":"disabled"},"reasoning":{"effort":"low"}}`, u)
	reasoning, _ := payload["reasoning"].(map[string]any)
	if reasoning["effort"] != "low" || reasoning["enabled"] != nil {
		t.Fatalf("client's reasoning rewritten: %v", payload)
	}
	if _, present := payload["thinking"]; present {
		t.Fatalf("thinking reached the relay: %v", payload)
	}
}

// The labs' own APIs keep receiving the client's fields untouched.
func TestPlainDialectForwardsTheLabsFieldsAsTheyAre(t *testing.T) {
	u := upstream("deepseek/api", "https://api.deepseek.com", 1)
	payload := bodyFor(t, `{"model":"deepseek/deepseek-v4.1-flash","messages":[],"thinking":{"type":"disabled"}}`, u)
	thinking, _ := payload["thinking"].(map[string]any)
	if thinking["type"] != "disabled" {
		t.Fatalf("thinking rewritten for the lab's own API: %v", payload)
	}
	if _, present := payload["reasoning"]; present {
		t.Fatalf("reasoning invented for the lab's own API: %v", payload)
	}
}

func TestUnknownDialectIsRefused(t *testing.T) {
	u := upstream("deepseek/api", "https://api.deepseek.com", 1)
	u.Dialect = "anthropic"
	config := Config{Routes: []Route{routeFor(u)}}
	if err := config.Validate(); err == nil {
		t.Fatal("an unknown dialect was accepted")
	}
	u.Dialect = "openrouter"
	config = Config{Routes: []Route{routeFor(u)}}
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
}

// OpenRouter refusing Lebrel's credential or credit, or finding no endpoint for the model Lebrel
// named (a regional filter on the account, a model retired), is an outage of that upstream for the
// customer: the request goes to the lab's own API behind it, and the receipt says so.
func TestCredentialOrCreditRefusalFailsOverToTheNextUpstream(t *testing.T) {
	for _, status := range []int{401, 402, 403} {
		refusing := newFakeUpstream(t, func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, `{"error":{"message":"insufficient credits"}}`, status)
		})
		lab := newFakeUpstream(t, okJSON(`{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15}`))
		h := newHarness(t, routeFor(openRouterUpstream("openrouter/deepseek", refusing.server.URL, 1), upstream("deepseek/api", lab.server.URL, 2)), board)
		response := h.post(t, `{"model":"deepseek/deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`, testKey)
		io.Copy(io.Discard, response.Body)
		if response.StatusCode != 200 || response.Header.Get(upstreamHeader) != "deepseek/api" {
			t.Fatalf("%d: status %d upstream %q", status, response.StatusCode, response.Header.Get(upstreamHeader))
		}
		if len(refusing.requests) != 1 || len(lab.requests) != 1 {
			t.Fatalf("%d: calls: refusing=%d lab=%d", status, len(refusing.requests), len(lab.requests))
		}
	}
}

// A 4xx that is the client's own (a bad request the lab refused) is still passed through, never
// retried on another upstream.
func TestAClientsBadRequestIsNotRetriedElsewhere(t *testing.T) {
	refusing := newFakeUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":{"message":"bad request"}}`, 400)
	})
	lab := newFakeUpstream(t, okJSON(`{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15}`))
	h := newHarness(t, routeFor(openRouterUpstream("openrouter/deepseek", refusing.server.URL, 1), upstream("deepseek/api", lab.server.URL, 2)), board)
	response := h.post(t, `{"model":"deepseek/deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`, testKey)
	io.Copy(io.Discard, response.Body)
	if response.StatusCode != 400 || len(lab.requests) != 0 {
		t.Fatalf("status %d, lab calls %d", response.StatusCode, len(lab.requests))
	}
}

// With no upstream left, a refusal of Lebrel's credential or credit is told as Lebrel's outage, in
// Lebrel's words, and nothing is charged: the relay's "insufficient credits" never reaches a customer
// as if it were theirs.
func TestCredentialRefusalWithNoUpstreamLeftIsLebrelsOutage(t *testing.T) {
	refusing := newFakeUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":{"message":"insufficient credits"}}`, 402)
	})
	h := newHarness(t, routeFor(openRouterUpstream("openrouter/alibaba", refusing.server.URL, 1)), board)
	before := h.balance(t)
	response := h.post(t, `{"model":"deepseek/deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`, testKey)
	raw, _ := io.ReadAll(response.Body)
	if response.StatusCode != 502 || !strings.Contains(string(raw), "upstream_unavailable") || strings.Contains(string(raw), "insufficient credits") {
		t.Fatalf("status %d body %s", response.StatusCode, raw)
	}
	if after := h.balance(t); after != before {
		t.Fatalf("charged %d for a refused request", before-after)
	}
}

// An endpoint that cannot reason less than always (Alibaba's qwen3.8-max) turns a client's "off"
// into the lowest effort, which is what the endpoint offers; "on" stays on.
func TestAFixedReasoningEndpointTurnsOffIntoTheLowestEffort(t *testing.T) {
	u := openRouterUpstream("openrouter/alibaba", "https://openrouter.ai/api", 1)
	u.Model = "qwen/qwen3.8-max-0902"
	u.ReasoningFixed = true
	off := bodyFor(t, `{"model":"qwen/qwen3.8-max","messages":[],"enable_thinking":false}`, u)
	reasoning, _ := off["reasoning"].(map[string]any)
	if reasoning["effort"] != "low" || reasoning["enabled"] != nil {
		t.Fatalf("off not turned into the lowest effort: %v", off)
	}
	on := bodyFor(t, `{"model":"qwen/qwen3.8-max","messages":[],"enable_thinking":true}`, u)
	if enabled, mapped := reasoningEnabled(t, on); !mapped || !enabled {
		t.Fatalf("on rewritten: %v", on)
	}
	silent := bodyFor(t, `{"model":"qwen/qwen3.8-max","messages":[]}`, u)
	if _, present := silent["reasoning"]; present {
		t.Fatalf("reasoning invented for a client that said nothing: %v", silent)
	}
}

// An upstream that does not take a request field (Alibaba's copy of DeepSeek V4 Pro refuses logprobs)
// is skipped for a request that asks for it and serves every other request; the skip is neither a
// failure nor a fallback, so nobody is alerted, and a field sent as false asks for nothing.
func TestAnUpstreamThatDoesNotTakeAFieldIsSkippedForRequestsThatAskForIt(t *testing.T) {
	copyOfTheModel := newFakeUpstream(t, okJSON(`{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15}`))
	lab := newFakeUpstream(t, okJSON(`{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15}`))
	first := upstream("alibaba/model-studio", copyOfTheModel.server.URL, 1)
	first.Unsupported = []string{"logprobs", "top_logprobs"}
	var mu sync.Mutex
	var alerts []string
	h := newHarnessWith(t, routeFor(first, upstream("deepseek/api", lab.server.URL, 2)), board, func(s *Settings) {
		s.Alert = func(text string) { mu.Lock(); alerts = append(alerts, text); mu.Unlock() }
	})

	served := func(body string) string {
		t.Helper()
		response := h.post(t, body, testKey)
		io.Copy(io.Discard, response.Body)
		if response.StatusCode != 200 {
			t.Fatalf("status %d for %s", response.StatusCode, body)
		}
		return response.Header.Get(upstreamHeader)
	}
	if got := served(`{"model":"deepseek/deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`); got != "alibaba/model-studio" {
		t.Fatalf("a plain request was served by %q", got)
	}
	if got := served(`{"model":"deepseek/deepseek-v4.1-flash","logprobs":true,"top_logprobs":5,"messages":[{"role":"user","content":"hi"}]}`); got != "deepseek/api" {
		t.Fatalf("a request for token probabilities was served by %q", got)
	}
	if got := served(`{"model":"deepseek/deepseek-v4.1-flash","logprobs":false,"top_logprobs":null,"messages":[{"role":"user","content":"hi"}]}`); got != "alibaba/model-studio" {
		t.Fatalf("logprobs false asks for nothing, yet %q served", got)
	}
	// The key written with an escape is the same key: the request is normalized before it is searched.
	if got := served(`{"model":"deepseek/deepseek-v4.1-flash","\u006cogprobs":true,"messages":[{"role":"user","content":"hi"}]}`); got != "deepseek/api" {
		t.Fatalf("an escaped logprobs key was served by %q", got)
	}
	// A value that only looks like the field inside a message is not the field.
	if got := served(`{"model":"deepseek/deepseek-v4.1-flash","messages":[{"role":"user","content":"\"logprobs\":true"}]}`); got != "alibaba/model-studio" {
		t.Fatalf("a message that mentions logprobs was served by %q", got)
	}
	if len(copyOfTheModel.requests) != 3 || len(lab.requests) != 2 {
		t.Fatalf("calls: first=%d lab=%d", len(copyOfTheModel.requests), len(lab.requests))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(alerts) != 0 {
		t.Fatalf("a skipped upstream alerted the operator: %v", alerts)
	}
}

// The last upstream of a route may not refuse fields: nothing would be left to take the request.
func TestTheLastUpstreamCannotListUnsupportedFields(t *testing.T) {
	last := upstream("deepseek/api", "https://example.invalid/v1", 2)
	last.Unsupported = []string{"logprobs"}
	route := routeFor(upstream("alibaba/model-studio", "https://example.invalid/v1", 1), last)
	if err := route.validate(); err == nil || !strings.Contains(err.Error(), "last upstream") {
		t.Fatalf("validate: %v", err)
	}
	for bad, want := range map[string]string{"log probs": "request field names", "a<b": "request field names", "a\\b": "request field names",
		"max_tokens": "the router writes or every request carries", "model": "the router writes or every request carries"} {
		first := upstream("alibaba/model-studio", "https://example.invalid/v1", 1)
		first.Unsupported = []string{bad}
		named := routeFor(first, upstream("deepseek/api", "https://example.invalid/v1", 2))
		if err := named.validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("unsupported %q: %v", bad, err)
		}
	}
	sends := upstream("alibaba/model-studio", "https://example.invalid/v1", 1)
	sends.Unsupported = []string{"logprobs"}
	sends.Defaults = map[string]any{"logprobs": true}
	own := routeFor(sends, upstream("deepseek/api", "https://example.invalid/v1", 2))
	if err := own.validate(); err == nil || !strings.Contains(err.Error(), "its own defaults send") {
		t.Fatalf("an upstream that sends what it lists as unsupported: %v", err)
	}
	forces := upstream("alibaba/model-studio", "https://example.invalid/v1", 1)
	forces.Unsupported = []string{"logprobs"}
	forces.Body = map[string]any{"logprobs": true}
	forced := routeFor(forces, upstream("deepseek/api", "https://example.invalid/v1", 2))
	if err := forced.validate(); err == nil || !strings.Contains(err.Error(), "its own body sends") {
		t.Fatalf("an upstream whose body sends what it lists as unsupported: %v", err)
	}
	cannotStream := upstream("alibaba/model-studio", "https://example.invalid/v1", 1)
	cannotStream.Unsupported = []string{"stream"}
	fine := routeFor(cannotStream, upstream("deepseek/api", "https://example.invalid/v1", 2))
	if err := fine.validate(); err != nil {
		t.Fatalf("an upstream that cannot stream may say so: %v", err)
	}
}

// A request only the later upstreams take, and they are down: the customer gets their failure, nothing
// is charged, and the operator's alert says the first upstream was not asked instead of counting it as down.
func TestASkippedUpstreamIsNotCountedAsDownWhenTheOthersFail(t *testing.T) {
	copyOfTheModel := newFakeUpstream(t, okJSON(`{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15}`))
	down := newFakeUpstream(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	alsoDown := newFakeUpstream(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	first := upstream("alibaba/model-studio", copyOfTheModel.server.URL, 1)
	first.Unsupported = []string{"logprobs", "top_logprobs"}
	var mu sync.Mutex
	var alerts []string
	h := newHarnessWith(t, routeFor(first, upstream("openrouter/deepseek", down.server.URL, 2), upstream("deepseek/api", alsoDown.server.URL, 3)), board, func(s *Settings) {
		s.Alert = func(text string) { mu.Lock(); alerts = append(alerts, text); mu.Unlock() }
	})
	before := h.balance(t)
	response := h.post(t, `{"model":"deepseek/deepseek-v4.1-flash","logprobs":true,"messages":[{"role":"user","content":"hi"}]}`, testKey)
	io.Copy(io.Discard, response.Body)
	if response.StatusCode < 500 {
		t.Fatalf("status %d", response.StatusCode)
	}
	if len(copyOfTheModel.requests) != 0 || len(down.requests) != 1 || len(alsoDown.requests) != 1 {
		t.Fatalf("calls: skipped=%d second=%d third=%d", len(copyOfTheModel.requests), len(down.requests), len(alsoDown.requests))
	}
	if after := h.balance(t); after != before {
		t.Fatalf("charged %d for a request nobody served", before-after)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(alerts) != 1 || !strings.Contains(alerts[0], "openrouter/deepseek (HTTP 503)") || !strings.Contains(alerts[0], "deepseek/api (HTTP 503)") ||
		!strings.Contains(alerts[0], "sin preguntar a alibaba/model-studio (no admite logprobs)") {
		t.Fatalf("the alert must name the two that failed and the one not asked: %q", alerts)
	}
}

// The routes file the release ships loads and validates, and every lab's own API has one upstream name
// per model: the watch's board is keyed by that name, so a shared one would lend a model another's verdict.
func TestTheProductionRoutesFileLoads(t *testing.T) {
	t.Setenv("ALIBABA_MODEL_STUDIO_BASE_URL", "https://dashscope-intl.aliyuncs.com/compatible-mode/v1")
	t.Setenv("LEBREL_EDGE_ORIGIN", "")
	config, err := LoadConfig("../../routes.production.json")
	if err != nil {
		t.Fatal(err)
	}
	owners := map[string]string{}
	routed := 0
	for _, route := range config.Routes {
		if route.Kind == routeKindEdition {
			continue
		}
		routed++
		if _, err := route.BillingContractHash(); err != nil {
			t.Fatalf("%s: %v", route.ModelID, err)
		}
		for _, u := range route.Upstreams {
			if strings.HasPrefix(u.Name, "alibaba/") || strings.HasPrefix(u.Name, "openrouter/") {
				continue // a cloud or a relay serving several models: the board has no row under these names
			}
			if other, taken := owners[u.Name]; taken {
				t.Fatalf("upstream name %q serves both %s and %s", u.Name, other, route.ModelID)
			}
			owners[u.Name] = route.ModelID
		}
	}
	if routed != 10 {
		t.Fatalf("%d routed models in the production file, 10 expected", routed)
	}
}

package router

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lebrel-router/internal/auth"
)

// editionAsk is one small edition request, as an API client sends it.
const editionAsk = `{"model":"lebrel/test-uncensored","messages":[{"role":"user","content":"hi"}],"max_tokens":8}`

// editionKeyHoldsMany lets the test key hold many requests at once (the harness's key holds four).
func editionKeyHoldsMany(s *Settings) {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	s.Auth = auth.NewHMACAuthenticator(secret, []auth.Record{{AccountID: "acct_test_000001", Digest: auth.Digest(secret, testKey), Concurrency: 256, AccountConcurrency: 256}})
}

// askEdition sends one edition request and returns its status and body.
func askEdition(t *testing.T, h *harness) (int, string) {
	t.Helper()
	response := h.post(t, editionAsk, testKey)
	raw, _ := io.ReadAll(response.Body)
	response.Body.Close()
	return response.StatusCode, string(raw)
}

// waitEditionFetch waits until no fetch of the edition's document is under way (one started behind a request
// the kept key served goes on after the request).
func waitEditionFetch(t *testing.T, h *harness) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		h.router.editions.mu.Lock()
		busy := len(h.router.editions.fetching)
		h.router.editions.mu.Unlock()
		if busy == 0 {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("a fetch of the edition's document never ended")
}

// readEditionHealth reads /healthz/edition with the token and returns the edition's record.
func readEditionHealth(t *testing.T, h *harness, token string) (int, map[string]any) {
	t.Helper()
	request, _ := http.NewRequest(http.MethodGet, h.server.URL+editionHealthPath, nil)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return response.StatusCode, nil
	}
	body := decodeJSON(t, string(raw))
	editions, _ := body["editions"].(map[string]any)
	record, _ := editions["lebrel/test-uncensored"].(map[string]any)
	return response.StatusCode, record
}

// shortIDs keeps the first eight characters of each key id, for messages.
func shortIDs(ids []string) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id
		if len(id) > 8 {
			out[i] = id[:8]
		}
	}
	return out
}

// 28 Nov 2026: the runtime signs a new encryption document every 30 seconds by its clock; this machine's
// clock ran behind it, so a document signed in the last seconds looked as if it came from the future and was
// refused, and every request that found no kept key was answered 503 until a document old enough came.
// Before the change, with one request a second: 45 s behind = 4 of 1,200 refused, 55 s = 14, 5 min = all.
func TestTheEditionIsServedWhenThisMachinesClockIsBehindTheRuntimes(t *testing.T) {
	var runtimeClock atomic.Int64
	runtimeClock.Store(1_900_000_000)
	signedAt := func() time.Time { return time.Unix(runtimeClock.Load()/30*30, 0) }
	edge := newFakeEdge(t, "lebrel/test-uncensored", signedAt)
	var faults []string
	for _, behind := range []time.Duration{45 * time.Second, 55 * time.Second, 4 * time.Minute} {
		h := newHarnessWith(t, editionRoute(edge), "", func(s *Settings) {
			s.EdgeProxySecret, s.DirectClients = "edge-secret", true
			s.Now = func() time.Time { return time.Unix(runtimeClock.Load(), 0).Add(-behind) }
			s.HealthToken = "health-token"
		})
		edge.mu.Lock()
		before := edge.metadataHits
		edge.mu.Unlock()
		refused, first := 0, ""
		// twenty minutes of requests, one a second
		for i := 0; i < 1200; i++ {
			runtimeClock.Add(1)
			if status, body := askEdition(t, h); status != 200 {
				if refused == 0 {
					first = body
				}
				refused++
			}
		}
		waitEditionFetch(t, h)
		edge.mu.Lock()
		fetched := edge.metadataHits - before
		edge.mu.Unlock()
		if refused != 0 || fetched > 8 {
			faults = append(faults, fmt.Sprintf("clock %s behind: %d of 1200 requests refused, the document fetched %d times in twenty minutes; the first refusal: %s", behind, refused, fetched, first))
		}
		// What monitors read says whose clock is off: the edge's clock (its Date) is ahead of this machine's by
		// about the difference (the edge here dates its answer with the runtime's last document, up to 30 s back).
		if _, record := readEditionHealth(t, h, "health-token"); record == nil || record["edge_clock_ahead_seconds"] == nil ||
			record["edge_clock_ahead_seconds"].(float64) > behind.Seconds() || record["edge_clock_ahead_seconds"].(float64) < behind.Seconds()-31 {
			faults = append(faults, fmt.Sprintf("clock %s behind: the health record says %v", behind, record))
		}
	}
	if len(faults) != 0 {
		t.Fatal(strings.Join(faults, "\n"))
	}
}

// Every request that needs a new document shares ONE fetch of it, not one each (on 28 Nov the document was
// fetched up to 170 times a minute; before the change 40 requests with no key fetched it 40 times).
func TestManyRequestsThatNeedTheKeyShareOneFetch(t *testing.T) {
	var clock atomic.Int64
	clock.Store(1_900_000_000)
	now := func() time.Time { return time.Unix(clock.Load(), 0) }
	edge := newFakeEdge(t, "lebrel/test-uncensored", now)
	h := newHarnessWith(t, editionRoute(edge), "", func(s *Settings) {
		s.EdgeProxySecret, s.DirectClients = "edge-secret", true
		s.Now = now
		editionKeyHoldsMany(s)
	})
	edge.mu.Lock()
	edge.metadataDelay = 300 * time.Millisecond
	edge.mu.Unlock()
	burst := func() (failed int32) {
		var wg sync.WaitGroup
		var failures atomic.Int32
		for i := 0; i < 40; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				response := h.post(t, editionAsk, testKey)
				_, _ = io.Copy(io.Discard, response.Body)
				response.Body.Close()
				if response.StatusCode != http.StatusOK {
					failures.Add(1)
				}
			}()
		}
		wg.Wait()
		return failures.Load()
	}
	// A router that has just started holds no key: forty requests at once.
	if failed := burst(); failed != 0 {
		t.Fatalf("%d of 40 first requests failed", failed)
	}
	edge.mu.Lock()
	fetched := edge.metadataHits
	edge.mu.Unlock()
	if fetched != 1 {
		t.Fatalf("40 requests with no key fetched the document %d times", fetched)
	}
	// Its document has ended: forty requests at once again, all waiting for the one new document.
	clock.Add(int64(encryptionMetadataLifetime/time.Second) + 1)
	if failed := burst(); failed != 0 {
		t.Fatalf("%d of 40 requests failed after the document ended", failed)
	}
	waitEditionFetch(t, h)
	edge.mu.Lock()
	fetched = edge.metadataHits
	edge.mu.Unlock()
	if fetched != 2 {
		t.Fatalf("40 requests after the document ended fetched it %d more times", fetched-1)
	}
}

// After a quiet spell past its document's end, the first request is encrypted to the key of a NEW document, not
// first to the kept one: the runtime may have renewed its key meanwhile, and a refused first attempt would pass
// the edge's line twice.
func TestAfterAQuietSpellTheFirstRequestGoesToTheRuntimesCurrentKey(t *testing.T) {
	for _, quiet := range []time.Duration{6 * time.Minute, 15 * time.Minute} {
		var clock atomic.Int64
		clock.Store(1_900_000_000)
		now := func() time.Time { return time.Unix(clock.Load(), 0) }
		edge := newFakeEdge(t, "lebrel/test-uncensored", now)
		h := newHarnessWith(t, editionRoute(edge), "", func(s *Settings) { s.EdgeProxySecret, s.DirectClients = "edge-secret", true; s.Now = now })
		if status, body := askEdition(t, h); status != 200 {
			t.Fatalf("first request: %d %s", status, body)
		}
		renewed, err := NewEncryption(bytes.Repeat([]byte{8}, 32), "edge-test")
		if err != nil {
			t.Fatal(err)
		}
		edge.mu.Lock()
		edge.encryption, edge.attemptKeys = renewed, nil // the runtime renewed its key; the edge serves its document at once
		edge.mu.Unlock()
		clock.Add(int64(quiet / time.Second))
		if status, body := askEdition(t, h); status != 200 {
			t.Fatalf("after %s quiet: %d %s", quiet, status, body)
		}
		if attempts := edge.attempts(); len(attempts) != 1 || attempts[0] != renewed.KeyID() {
			t.Fatalf("after %s quiet the request reached the edge encrypted to %v (the new key is %s)", quiet, shortIDs(attempts), renewed.KeyID()[:8])
		}
	}
}

// When the edge cannot give a new document (it does not reach the runtime, or what it gives is refused), the
// key verified last stands in for five minutes past its document's end, as long as the runtime itself goes on
// taking a key after its last document, and no longer. What failed, and why, is told to monitors.
func TestTheLastKeyStandsInWhileNoNewDocumentCanBeHad(t *testing.T) {
	var clock atomic.Int64
	start := int64(1_900_000_000)
	clock.Store(start)
	now := func() time.Time { return time.Unix(clock.Load(), 0) }
	edge := newFakeEdge(t, "lebrel/test-uncensored", now)
	h := newHarnessWith(t, editionRoute(edge), "", func(s *Settings) {
		s.EdgeProxySecret, s.DirectClients = "edge-secret", true
		s.Now = now
		s.HealthToken = "health-token"
	})
	if status, body := askEdition(t, h); status != 200 {
		t.Fatalf("first request: %d %s", status, body)
	}
	other, _ := NewSigner(bytes.Repeat([]byte{4}, 32), "other")
	documentEnds := start + int64(encryptionMetadataLifetime/time.Second)
	lastStoodIn := documentEnds + int64(editionKeyStale/time.Second) - 1
	for i := 1; i <= 24; i++ { // twelve minutes, a request every thirty seconds
		clock.Add(30)
		edge.mu.Lock()
		if i%2 == 0 {
			edge.metadataStatus, edge.metadataSigner = 503, nil // the edge does not reach the runtime
		} else {
			edge.metadataStatus, edge.metadataSigner = 0, other // a document signed by another key
		}
		edge.mu.Unlock()
		status, body := askEdition(t, h)
		waitEditionFetch(t, h)
		if clock.Load() <= lastStoodIn && status != 200 {
			t.Fatalf("at +%ds, within five minutes of the document's end: %d %s", clock.Load()-start, status, body)
		}
		if clock.Load() > lastStoodIn && (status != 503 || !strings.Contains(body, `"encryption_unavailable"`)) {
			t.Fatalf("at +%ds, past them: %d %s", clock.Load()-start, status, body)
		}
	}
	// Monitors see what happened; without the token, or on an instance with no token, nothing.
	if status, _ := readEditionHealth(t, h, ""); status != http.StatusUnauthorized {
		t.Fatalf("health without the token: %d", status)
	}
	if status, _ := readEditionHealth(t, h, "wrong-token!"); status != http.StatusUnauthorized {
		t.Fatalf("health with a wrong token: %d", status)
	}
	status, record := readEditionHealth(t, h, "health-token")
	if status != 200 || record == nil {
		t.Fatalf("health: %d %v", status, record)
	}
	failures, _ := record["failures"].(map[string]any)
	if failures["edge answered HTTP 503"] == nil || failures["the configuration is not signed by the runtime's key"] == nil || record["served_past_document"].(float64) != 10 || len(record["key_id"].(string)) != 16 {
		t.Fatalf("health record: %v", record)
	}
	if record["last_failure"] == nil || record["edge_clock_ahead_seconds"] == nil || record["issued_ahead_seconds"] == nil {
		t.Fatalf("health record lacks the last failure or the clocks: %v", record)
	}
	// The edge gives a good document again: the next request is served with the key it names.
	edge.mu.Lock()
	edge.metadataStatus, edge.metadataSigner = 0, nil
	edge.mu.Unlock()
	if status, body := askEdition(t, h); status != 200 {
		t.Fatalf("once the document is good again: %d %s", status, body)
	}
	// An instance with no health token answers nothing there.
	quiet := newHarnessWith(t, editionRoute(edge), "", func(s *Settings) { s.EdgeProxySecret, s.DirectClients = "edge-secret", true; s.Now = now })
	if status, _ := readEditionHealth(t, quiet, "health-token"); status != http.StatusNotFound {
		t.Fatalf("health on an instance without a token: %d", status)
	}
}

// A key the edge (or the runtime behind it) refuses is dropped: the request is tried once with a new document,
// and while none can be had requests are refused, never sent to the refused key again, though a kept key may
// otherwise stand in.
func TestAKeyTheEdgeRefusedNeverStandsIn(t *testing.T) {
	var clock atomic.Int64
	clock.Store(1_900_000_000)
	now := func() time.Time { return time.Unix(clock.Load(), 0) }
	edge := newFakeEdge(t, "lebrel/test-uncensored", now)
	h := newHarnessWith(t, editionRoute(edge), "", func(s *Settings) {
		s.EdgeProxySecret, s.DirectClients = "edge-secret", true
		s.Now = now
		s.HealthToken = "health-token"
	})
	if status, body := askEdition(t, h); status != 200 {
		t.Fatalf("first request: %d %s", status, body)
	}
	old := edge.encryptionNow().KeyID()
	// The runtime starts again with a new key, and for a while the edge cannot give its document.
	restarted, err := NewEncryption(bytes.Repeat([]byte{8}, 32), "edge-test")
	if err != nil {
		t.Fatal(err)
	}
	edge.mu.Lock()
	edge.encryption, edge.metadataStatus, edge.attemptKeys = restarted, 503, nil
	edge.mu.Unlock()
	for i := 0; i < 3; i++ {
		clock.Add(10)
		if status, body := askEdition(t, h); status != 503 || !strings.Contains(body, `"encryption_unavailable"`) {
			t.Fatalf("request %d after the refusal: %d %s", i, status, body)
		}
	}
	if attempts := edge.attempts(); len(attempts) != 1 || attempts[0] != old {
		t.Fatalf("after the refusal the edge saw %v (the refused key is %s): only its one refused attempt may reach it", shortIDs(attempts), old[:8])
	}
	// The document comes back: the request goes through on the new key.
	edge.mu.Lock()
	edge.metadataStatus = 0
	edge.mu.Unlock()
	if status, body := askEdition(t, h); status != 200 {
		t.Fatalf("with the new document: %d %s", status, body)
	}
	if attempts := edge.attempts(); attempts[len(attempts)-1] != restarted.KeyID() {
		t.Fatalf("the edge saw %v", shortIDs(attempts))
	}
	if _, record := readEditionHealth(t, h, "health-token"); record == nil || record["refused_keys"].(float64) != 1 || record["key_id"] != restarted.KeyID()[:16] {
		t.Fatalf("health after the refusal: %v", record)
	}
}

// A fetch begun before a refusal may bring the refused key back (a document signed just before the runtime
// restarted): its document is not kept, and the retry fetches one of its own.
func TestAFetchBegunBeforeARefusalDoesNotBringTheRefusedKeyBack(t *testing.T) {
	var clock atomic.Int64
	clock.Store(1_900_000_000)
	now := func() time.Time { return time.Unix(clock.Load(), 0) }
	edge := newFakeEdge(t, "lebrel/test-uncensored", now)
	h := newHarnessWith(t, editionRoute(edge), "", func(s *Settings) { s.EdgeProxySecret, s.DirectClients = "edge-secret", true; s.Now = now })
	if status, body := askEdition(t, h); status != 200 {
		t.Fatalf("first request: %d %s", status, body)
	}
	old := edge.encryptionNow().KeyID()
	clock.Add(280) // the document's last 30 s
	edge.mu.Lock()
	edge.signedFirst, edge.metadataDelay = true, 2*time.Second // the document is signed, then takes 2 s to come
	edge.mu.Unlock()
	if status, body := askEdition(t, h); status != 200 { // served by the kept key; starts the fetch behind it
		t.Fatalf("in the document's last seconds: %d %s", status, body)
	}
	restarted, err := NewEncryption(bytes.Repeat([]byte{8}, 32), "edge-test")
	if err != nil {
		t.Fatal(err)
	}
	edge.mu.Lock()
	edge.encryption, edge.attemptKeys = restarted, nil // the runtime restarts with a new key
	edge.mu.Unlock()
	if status, body := askEdition(t, h); status != 200 {
		t.Fatalf("after the restart: %d %s", status, body)
	}
	edge.mu.Lock()
	edge.signedFirst, edge.metadataDelay = false, 0
	edge.mu.Unlock()
	waitEditionFetch(t, h)
	if status, body := askEdition(t, h); status != 200 {
		t.Fatalf("next: %d %s", status, body)
	}
	if attempts := edge.attempts(); len(attempts) != 3 || attempts[0] != old || attempts[1] != restarted.KeyID() || attempts[2] != restarted.KeyID() {
		t.Fatalf("the edge saw %v (old %s, new %s): the old key once, refused, then the new one", shortIDs(attempts), old[:8], restarted.KeyID()[:8])
	}
}

// This machine's clock AHEAD of the runtime's: a document arrives with little of its validity left by this
// clock. Under five minutes ahead the requests are served and the fetches spaced (before: one per request);
// more than that cannot be helped without trusting the edge's clock (a document that looks ended cannot be
// told from an old one replayed), and monitors see it.
func TestThisMachinesClockAheadOfTheRuntimes(t *testing.T) {
	for _, ahead := range []time.Duration{285 * time.Second, 310 * time.Second} {
		var runtimeClock atomic.Int64
		runtimeClock.Store(1_900_000_000)
		edge := newFakeEdge(t, "lebrel/test-uncensored", func() time.Time { return time.Unix(runtimeClock.Load(), 0) })
		h := newHarnessWith(t, editionRoute(edge), "", func(s *Settings) {
			s.EdgeProxySecret, s.DirectClients = "edge-secret", true
			s.Now = func() time.Time { return time.Unix(runtimeClock.Load(), 0).Add(ahead) }
			s.HealthToken = "health-token"
		})
		refused := 0
		for i := 0; i < 300; i++ {
			runtimeClock.Add(1)
			if status, _ := askEdition(t, h); status != 200 {
				refused++
			}
			waitEditionFetch(t, h)
		}
		edge.mu.Lock()
		fetched := edge.metadataHits
		edge.mu.Unlock()
		_, record := readEditionHealth(t, h, "health-token")
		switch ahead {
		case 285 * time.Second:
			if refused != 0 || fetched > 160 {
				t.Fatalf("clock %s ahead: %d of 300 requests refused, the document fetched %d times", ahead, refused, fetched)
			}
		default:
			if refused != 300 || record == nil || record["last_failure"] != "document expired" || record["edge_clock_ahead_seconds"].(float64) > -ahead.Seconds()+1 || record["edge_clock_ahead_seconds"].(float64) < -ahead.Seconds()-1 {
				t.Fatalf("clock %s ahead: %d of 300 refused; health %v", ahead, refused, record)
			}
		}
	}
}

// A shutdown that cuts a request while it waits for the key tells the client to retry, as a cut call does.
func TestAShutdownWhileTheKeyIsFetchedTellsTheClientToRetry(t *testing.T) {
	now := func() time.Time { return time.Unix(1_900_000_000, 0) }
	edge := newFakeEdge(t, "lebrel/test-uncensored", now)
	h := newHarnessWith(t, editionRoute(edge), "", func(s *Settings) { s.EdgeProxySecret, s.DirectClients = "edge-secret", true; s.Now = now })
	edge.mu.Lock()
	edge.metadataDelay = 2 * time.Second
	edge.mu.Unlock()
	answered := make(chan *http.Response, 1)
	go func() { answered <- h.post(t, editionAsk, testKey) }()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		h.router.editions.mu.Lock()
		busy := len(h.router.editions.fetching)
		h.router.editions.mu.Unlock()
		if busy != 0 {
			break
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h.router.CutStreams(ctx)
	response := <-answered
	raw, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(raw), "router_restarting") || response.Header.Get("Retry-After") == "" {
		t.Fatalf("cut while the key was fetched: %d %q %s", response.StatusCode, response.Header.Get("Retry-After"), raw)
	}
}

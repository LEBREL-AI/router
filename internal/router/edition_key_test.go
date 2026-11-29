package router

import (
	"bytes"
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

// 28 Nov 2026: the runtime signs a new encryption document every 30 seconds by its clock; this machine's
// clock ran behind it, so a document signed in the last seconds looked as if it came from the future and was
// refused, and every request that found no kept key was answered 503 until a document old enough came.
func TestTheEditionIsServedWhenThisMachinesClockIsBehindTheRuntimes(t *testing.T) {
	var runtimeClock atomic.Int64
	runtimeClock.Store(1_900_000_000)
	signedAt := func() time.Time { return time.Unix(runtimeClock.Load()/30*30, 0) }
	edge := newFakeEdge(t, "lebrel/test-uncensored", signedAt)
	var faults []string
	for _, behind := range []time.Duration{45 * time.Second, 55 * time.Second, 5 * time.Minute} {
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

// Every request that needs the key when there is none to use waits for ONE fetch of the document, not one each
// (on 28 Nov the document was fetched up to 170 times in a minute).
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
	// Its document has ended: forty requests at once again.
	clock.Add(int64(encryptionMetadataLifetime/time.Second) + 1)
	if failed := burst(); failed != 0 {
		t.Fatalf("%d of 40 requests failed after the document ended", failed)
	}
	time.Sleep(500 * time.Millisecond) // a fetch started behind the requests has reached the edge by now
	edge.mu.Lock()
	fetched = edge.metadataHits
	edge.mu.Unlock()
	if fetched != 2 {
		t.Fatalf("40 requests after the document ended fetched it %d more times", fetched-1)
	}
}

// waitEditionFetch waits until no fetch of the edition's document is under way (one started behind a request
// that was served with the kept key goes on after the request).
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

// When the edge cannot give a new document (it does not reach the runtime, or what it gives is refused), the
// key verified last goes on serving for an hour past its document's end; after that the request is refused.
// What failed, and why, is told to monitors.
func TestTheLastKeyServesWhileNoNewDocumentCanBeHad(t *testing.T) {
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
	lastServed := start + int64((encryptionMetadataLifetime+editionKeyStale)/time.Second) - 1
	for minute := 1; minute <= 70; minute++ {
		clock.Add(60)
		edge.mu.Lock()
		if minute%2 == 0 {
			edge.metadataStatus, edge.metadataSigner = 503, nil // the edge does not reach the runtime
		} else {
			edge.metadataStatus, edge.metadataSigner = 0, other // a document signed by another key
		}
		edge.mu.Unlock()
		status, body := askEdition(t, h)
		waitEditionFetch(t, h)
		if clock.Load() <= lastServed && status != 200 {
			t.Fatalf("minute %d, within the hour after the document: %d %s", minute, status, body)
		}
		if clock.Load() > lastServed && (status != 503 || !strings.Contains(body, `"encryption_unavailable"`)) {
			t.Fatalf("minute %d, past the hour: %d %s", minute, status, body)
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
	if failures["edge answered HTTP 503"] == nil || failures["the configuration is not signed by the runtime's key"] == nil || record["served_past_document"].(float64) < 50 || len(record["key_id"].(string)) != 16 {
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

// A key the edge (or the runtime behind it) refuses is dropped for good: the request is tried once with a new
// document, and when none can be had it is refused, never sent again to the refused key, even within the hour
// a kept key may serve.
func TestAKeyTheEdgeRefusedIsNeverUsedAgain(t *testing.T) {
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
	// The runtime starts again with a new key, and for a while the edge cannot give its document.
	restarted, err := NewEncryption(bytes.Repeat([]byte{8}, 32), "edge-test")
	if err != nil {
		t.Fatal(err)
	}
	edge.mu.Lock()
	edge.encryption, edge.metadataStatus = restarted, 503
	before := len(edge.seen)
	edge.mu.Unlock()
	for i := 0; i < 3; i++ {
		clock.Add(10)
		if status, body := askEdition(t, h); status != 503 || !strings.Contains(body, `"encryption_unavailable"`) {
			t.Fatalf("request %d after the refusal: %d %s", i, status, body)
		}
	}
	if seen := len(edge.requests()); seen != before {
		t.Fatalf("the runtime decrypted %d requests sent to the refused key", seen-before)
	}
	// The document comes back: the request goes through on the new key.
	edge.mu.Lock()
	edge.metadataStatus = 0
	edge.mu.Unlock()
	if status, body := askEdition(t, h); status != 200 {
		t.Fatalf("with the new document: %d %s", status, body)
	}
	if _, record := readEditionHealth(t, h, "health-token"); record == nil || record["refused_keys"].(float64) != 1 {
		t.Fatalf("health after the refusal: %v", record)
	}
}

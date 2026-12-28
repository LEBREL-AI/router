package router

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/tinfoilsh/encrypted-http-body-protocol/identity"
	"github.com/tinfoilsh/encrypted-http-body-protocol/protocol"
)

// An edition route is a Lebrel edition (the uncensored model on its own GPUs) served through this
// router to ordinary API clients: the router does here, inside the attested machine, what the
// local proxy did on the customer's machine. The request arrives in plaintext over the router's own
// TLS, is encrypted to the runtime's published key (checked against the pinned signing key, as the
// encrypted client checks it), and goes to Lebrel's edge exactly as the proxy's did: the edge admits
// and bills it without reading it, the runtime decrypts it, and the answer comes back encrypted to
// this process, which hands it to the client in plaintext over the same TLS connection. The edge and
// everything between see ciphertext; the plaintext exists only here and on the GPU that runs the
// model. Nothing changes for the runtime or the edge.

const (
	routeKindEdition = "edition"
	// editionMetadataMax bounds the runtime's signed encryption document.
	editionMetadataMax = 64 << 10
	// editionRequestMax is what the edge accepts as ciphertext: 32 MB, the router's own request limit, for
	// requests that carry images (Anthropic's API takes 32 MB too).
	editionRequestMax = 32 << 20
	// editionHeaderTime is how long the edge may hold a request in line before answering.
	editionHeaderTime = 180 * time.Second
	// editionKeyRefresh is how long before its document's end a kept key is fetched again; the key keeps
	// serving meanwhile.
	editionKeyRefresh = 30 * time.Second
	// editionKeyStale is how long past its document's end the last verified key may stand in while no new
	// document can be had (the edge does not answer, or what it answers is refused): as long as the runtime
	// itself goes on taking a key after the last document that named it (that document's end plus five
	// minutes), and no longer, so an edge that withholds documents cannot keep the router on a key the
	// runtime has replaced. A key refused is dropped at once (forgetEditionKey).
	editionKeyStale = 5 * time.Minute
	// editionKeyWait is how long a request past its document's end waits for the new document before the
	// kept key stands in.
	editionKeyWait = 3 * time.Second
	// editionFetchSpacing is the least time between two fetches of the document while a kept key can serve.
	editionFetchSpacing = 2 * time.Second
	// editionKeyFetchTime bounds one fetch of the document.
	editionKeyFetchTime = 12 * time.Second
	// editionClockAhead is how far past this machine's clock a document may say it was issued (as long as a
	// document lives). The document is the runtime's own (its signature is checked), so a runtime clock
	// ahead of this machine's, or this machine's behind, is no reason to refuse it: on 28 Nov 2026 this
	// machine's clock behind the runtime's refused the documents signed in their last seconds, and the
	// edition answered 503 for hours. A clock AHEAD of the runtime's cannot be helped this way (a document
	// that looks ended cannot be told from an old one an edge replays): /healthz/edition shows it.
	editionClockAhead      = 5 * time.Minute
	editionRequestIDHeader = "X-Lebrel-Request-Id"
	editionKeyIDHeader     = "X-Lebrel-Encryption-Key-Id"
	editionTierHeader      = "X-Lebrel-Service-Tier"
)

var (
	hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// EditionConfig says where an edition route sends its encrypted requests and whose key signs the
// runtime's encryption document.
type EditionConfig struct {
	// Origin is Lebrel's edge (https://api.lebrel.ai), which admits and bills the request as it does
	// the local proxy's; OriginEnv names an environment variable that overrides it (local development).
	Origin    string `json:"origin"`
	OriginEnv string `json:"origin_env,omitempty"`
	// SigningKeyB64 is the runtime's receipt-signing public key, base64 (the key the encrypted client pins).
	SigningKeyB64 string `json:"signing_key_b64"`
}

// Endpoint is the origin the requests go to: the environment's when OriginEnv names one, else Origin.
func (e EditionConfig) Endpoint() string {
	if e.OriginEnv != "" {
		if value := strings.TrimSpace(envValue(e.OriginEnv)); value != "" {
			return strings.TrimRight(value, "/")
		}
	}
	return strings.TrimRight(e.Origin, "/")
}

func (e EditionConfig) SigningKey() (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(e.SigningKeyB64))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("signing_key_b64 must be the base64 of a 32-byte Ed25519 public key")
	}
	return ed25519.PublicKey(raw), nil
}

// documentTimeError is a document refused for its time by this machine's clock; issued is the time the
// document says it was issued (its signature is checked before), so a monitor sees how the clocks stand.
type documentTimeError struct {
	issued time.Time
	future bool
}

func (e documentTimeError) Error() string {
	if e.future {
		return "document issued in the future"
	}
	return "document expired"
}

// editionKey is the runtime's encryption key as its signed document declares it, verified: issued and
// expires are the document's.
type editionKey struct {
	identity *identity.Identity
	keyID    string
	issued   time.Time
	expires  time.Time
}

// verifyEditionMetadata checks the runtime's signed encryption document as the encrypted client does
// (lebrel-encrypted, verify_metadata): the envelope, the signature by the pinned key, the exact set of
// fields, the model, a validity of at most ten minutes that has not ended by now, the key id as the
// digest of the HPKE configuration, and a configuration that re-marshals to itself. One difference: a
// document may say it was issued up to editionClockAhead past this machine's clock (the client allows
// thirty seconds), since a document signed by the runtime is not made false by a clock that differs.
func verifyEditionMetadata(raw []byte, signingKey ed25519.PublicKey, now time.Time, modelID string) (*editionKey, error) {
	if len(raw) > editionMetadataMax || len(signingKey) != ed25519.PublicKeySize {
		return nil, errors.New("invalid configuration size")
	}
	var outer struct {
		Version   json.Number `json:"version"`
		Payload   string      `json:"payload"`
		Signature string      `json:"signature"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&outer); err != nil || outer.Version.String() != "1" {
		return nil, errors.New("unsupported envelope")
	}
	payload, err := base64.StdEncoding.DecodeString(outer.Payload)
	if err != nil || len(payload) > editionMetadataMax {
		return nil, errors.New("invalid signed payload")
	}
	signature, err := base64.StdEncoding.DecodeString(outer.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return nil, errors.New("invalid signed payload")
	}
	if !ed25519.Verify(signingKey, payload, signature) {
		return nil, errors.New("the configuration is not signed by the runtime's key")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return nil, errors.New("invalid configuration fields")
	}
	required := []string{"expiresAt", "hpkeConfig", "issuedAt", "keyId", "modelId", "serverInstanceId", "signingKeyId", "version"}
	if len(fields) != len(required) {
		return nil, errors.New("invalid configuration fields")
	}
	for _, name := range required {
		if _, present := fields[name]; !present {
			return nil, errors.New("invalid configuration fields")
		}
	}
	var version, issued, expires json.Number
	var model, keyID, signingKeyID, instance, configB64 string
	for name, into := range map[string]any{"version": &version, "issuedAt": &issued, "expiresAt": &expires, "modelId": &model, "keyId": &keyID, "signingKeyId": &signingKeyID, "serverInstanceId": &instance, "hpkeConfig": &configB64} {
		if err := json.Unmarshal(fields[name], into); err != nil {
			return nil, errors.New("invalid configuration fields")
		}
	}
	if version.String() != "1" || model != modelID {
		return nil, errors.New("wrong model or version")
	}
	issuedAt, err1 := issued.Int64()
	expiresAt, err2 := expires.Int64()
	if err1 != nil || err2 != nil || expiresAt-issuedAt <= 0 || expiresAt-issuedAt > 600 {
		return nil, errors.New("invalid validity interval")
	}
	if issuedAt > now.Add(editionClockAhead).Unix() {
		return nil, documentTimeError{issued: time.Unix(issuedAt, 0), future: true}
	}
	if expiresAt <= now.Unix() {
		return nil, documentTimeError{issued: time.Unix(issuedAt, 0)}
	}
	if !hex64.MatchString(keyID) {
		return nil, errors.New("invalid key identifier")
	}
	if digest := sha256.Sum256(signingKey); signingKeyID != hex.EncodeToString(digest[:]) {
		return nil, errors.New("wrong signing key identifier")
	}
	if !hex32.MatchString(instance) {
		return nil, errors.New("invalid server instance identifier")
	}
	config, err := base64.StdEncoding.DecodeString(configB64)
	if err != nil {
		return nil, errors.New("invalid configuration")
	}
	if digest := sha256.Sum256(config); hex.EncodeToString(digest[:]) != keyID {
		return nil, errors.New("configuration digest mismatch")
	}
	id, err := identity.UnmarshalPublicConfig(config)
	if err != nil {
		return nil, errors.New("invalid HPKE configuration")
	}
	canonical, err := id.MarshalConfig()
	if err != nil || !bytes.Equal(canonical, config) {
		return nil, errors.New("non-canonical HPKE configuration")
	}
	return &editionKey{identity: id, keyID: keyID, issued: time.Unix(issuedAt, 0), expires: time.Unix(expiresAt, 0)}, nil
}

// editionKeys keeps each edition route's last verified key, the one fetch of its document under way, the
// earliest moment the next fetch may start while a kept key can serve, and what is known of those fetches.
type editionKeys struct {
	mu        sync.Mutex
	keys      map[string]*editionKey
	fetching  map[string]*editionFetch
	nextFetch map[string]time.Time
	health    map[string]*editionKeyHealth
}

// editionFetch is one fetch of a route's document, shared by every request that waits for it; key and err
// are written before done is closed. A fetch begun before a refusal is stale: what it brings is not kept.
type editionFetch struct {
	done  chan struct{}
	stale bool
	key   *editionKey
	err   error
}

// editionKeyHealth is what this instance knows of one edition's key and of its fetches of the key's
// document, for monitors (/healthz/edition): counts, moments and fixed reasons, nothing of a request.
type editionKeyHealth struct {
	KeyID              string           `json:"key_id,omitempty"`
	DocumentEndsAt     int64            `json:"document_ends_at,omitempty"`
	VerifiedAt         int64            `json:"verified_at,omitempty"`
	Fetches            int64            `json:"fetches"`
	Failures           map[string]int64 `json:"failures"`
	LastFailure        string           `json:"last_failure,omitempty"`
	LastFailureAt      int64            `json:"last_failure_at,omitempty"`
	ServedPastDocument int64            `json:"served_past_document"`
	RefusedKeys        int64            `json:"refused_keys"`
	// IssuedAheadSeconds is the issue time of the last document that came (kept, or refused for its time)
	// minus this machine's clock then: a few seconds behind normally, as the runtime signs a document every
	// thirty seconds. EdgeClockAheadSeconds is the edge's Date minus this machine's clock at the edge's last
	// answer. Together they tell whose clock is off.
	IssuedAheadSeconds    *int64 `json:"issued_ahead_seconds,omitempty"`
	EdgeClockAheadSeconds *int64 `json:"edge_clock_ahead_seconds,omitempty"`
}

// editionKey is the key to encrypt a request to. While its document holds, the kept one; in the document's
// last editionKeyRefresh, the kept one while ONE fetch runs behind it. Past the document's end, the new
// document is waited for (every request that needs it shares the one fetch); the kept key stands in only
// when that document cannot be had in editionKeyWait, or a fetch has just been tried, and only up to
// editionKeyStale past its document's end. A request with no key to use waits for the fetch. Before 1.4.7
// every request fetched the document for itself and a refused document cost the request: on 28 Nov 2026
// the document was fetched up to 170 times a minute and the requests caught meanwhile were answered 503.
func (s *Server) editionKey(ctx context.Context, route *Route) (*editionKey, error) {
	now := s.settings.Now()
	s.editions.mu.Lock()
	kept := s.editions.keys[route.ModelID]
	if kept != nil && now.Before(kept.expires.Add(-editionKeyRefresh)) {
		s.editions.mu.Unlock()
		return kept, nil
	}
	fetch := s.editions.fetching[route.ModelID]
	spaced := !now.Before(s.editions.nextFetch[route.ModelID])
	if kept != nil && now.Before(kept.expires) {
		if fetch == nil && spaced {
			s.startEditionFetchLocked(route, now)
		}
		s.editions.mu.Unlock()
		return kept, nil
	}
	usable := kept != nil && now.Before(kept.expires.Add(editionKeyStale))
	if fetch == nil {
		if usable && !spaced {
			s.editionHealthLocked(route.ModelID).ServedPastDocument++
			s.editions.mu.Unlock()
			return kept, nil
		}
		fetch = s.startEditionFetchLocked(route, now)
	}
	s.editions.mu.Unlock()
	if usable {
		wait := time.NewTimer(editionKeyWait)
		defer wait.Stop()
		select {
		case <-fetch.done:
			if fetch.err == nil {
				return fetch.key, nil
			}
		case <-wait.C:
		case <-ctx.Done():
			return nil, fmt.Errorf("the request ended while the edition's encryption document was fetched: %w", context.Cause(ctx))
		}
		// no new document: the kept key stands in, unless it was refused meanwhile
		s.editions.mu.Lock()
		still := s.editions.keys[route.ModelID] == kept
		if still {
			s.editionHealthLocked(route.ModelID).ServedPastDocument++
		}
		s.editions.mu.Unlock()
		if still {
			return kept, nil
		}
	}
	select {
	case <-fetch.done:
		return fetch.key, fetch.err
	case <-ctx.Done():
		return nil, fmt.Errorf("the request ended while the edition's encryption document was fetched: %w", context.Cause(ctx))
	}
}

// startEditionFetchLocked starts the one fetch of the route's document; s.editions.mu is held.
func (s *Server) startEditionFetchLocked(route *Route, now time.Time) *editionFetch {
	if s.editions.fetching == nil {
		s.editions.fetching = map[string]*editionFetch{}
	}
	if s.editions.nextFetch == nil {
		s.editions.nextFetch = map[string]time.Time{}
	}
	fetch := &editionFetch{done: make(chan struct{})}
	s.editions.fetching[route.ModelID] = fetch
	s.editions.nextFetch[route.ModelID] = now.Add(editionFetchSpacing)
	go s.runEditionFetch(route, fetch)
	return fetch
}

// runEditionFetch fetches and verifies the route's document once, on its own time (the request that started
// it may leave; the others wait for it), keeps the key it names unless a refusal made the fetch stale, and
// writes down how it went.
func (s *Server) runEditionFetch(route *Route, fetch *editionFetch) {
	ctx, cancel := context.WithTimeout(context.Background(), editionKeyFetchTime)
	defer cancel()
	key, edgeDate, reason, err := s.fetchEditionDocumentGuarded(ctx, route)
	now := s.settings.Now()
	s.editions.mu.Lock()
	health := s.editionHealthLocked(route.ModelID)
	health.Fetches++
	if !edgeDate.IsZero() {
		ahead := int64(edgeDate.Sub(now) / time.Second)
		health.EdgeClockAheadSeconds = &ahead
	}
	var timing documentTimeError
	switch {
	case err == nil:
		ahead := int64(key.issued.Sub(now) / time.Second)
		health.IssuedAheadSeconds = &ahead
		if !fetch.stale {
			if s.editions.keys == nil {
				s.editions.keys = map[string]*editionKey{}
			}
			s.editions.keys[route.ModelID] = key
			health.KeyID, health.DocumentEndsAt, health.VerifiedAt = key.keyID[:16], key.expires.Unix(), now.Unix()
		}
	case errors.As(err, &timing):
		ahead := int64(timing.issued.Sub(now) / time.Second)
		health.IssuedAheadSeconds = &ahead
		fallthrough
	default:
		health.Failures[reason]++
		health.LastFailure, health.LastFailureAt = reason, now.Unix()
	}
	if s.editions.fetching[route.ModelID] == fetch {
		delete(s.editions.fetching, route.ModelID)
	}
	s.editions.mu.Unlock()
	if err != nil {
		s.settings.Logger.Printf("model=%s edition key: %v", route.ModelID, err)
	}
	fetch.key, fetch.err = key, err
	close(fetch.done)
}

// fetchEditionDocumentGuarded is fetchEditionDocument with a panic turned into a failed fetch, so a fetch
// that runs on its own goroutine can never take the process down.
func (s *Server) fetchEditionDocumentGuarded(ctx context.Context, route *Route) (key *editionKey, edgeDate time.Time, reason string, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			key, reason, err = nil, "fetch failed unexpectedly", fmt.Errorf("the edition's encryption document fetch failed unexpectedly: %v", recovered)
		}
	}()
	return s.fetchEditionDocument(ctx, route)
}

// fetchEditionDocument reads and verifies the route's document; reason names a failure in a few fixed words
// (for /healthz/edition), and edgeDate is the edge's Date when it answered.
func (s *Server) fetchEditionDocument(ctx context.Context, route *Route) (key *editionKey, edgeDate time.Time, reason string, err error) {
	signingKey, err := route.Edition.SigningKey()
	if err != nil {
		return nil, time.Time{}, "no signing key", err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, route.Edition.Endpoint()+EncryptionMetadataPath, nil)
	if err != nil {
		return nil, time.Time{}, "no request", err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("User-Agent", userAgent)
	response, err := s.settings.HTTPClient.Do(request)
	if err != nil {
		return nil, time.Time{}, "edge not reached", fmt.Errorf("the edition's encryption document could not be fetched: %w", err)
	}
	defer response.Body.Close()
	edgeDate, _ = http.ParseTime(response.Header.Get("Date"))
	if response.StatusCode != http.StatusOK {
		return nil, edgeDate, fmt.Sprintf("edge answered HTTP %d", response.StatusCode), fmt.Errorf("the edition's encryption document answered HTTP %d", response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, editionMetadataMax+1))
	if err != nil {
		return nil, edgeDate, "document cut", fmt.Errorf("the edition's encryption document was cut: %w", err)
	}
	key, err = verifyEditionMetadata(raw, signingKey, s.settings.Now(), route.ModelID)
	if err != nil {
		return nil, edgeDate, err.Error(), fmt.Errorf("the edition's encryption document could not be verified: %w", err)
	}
	return key, edgeDate, "", nil
}

// forgetEditionKey drops a key the edge or the runtime refused: it does not stand in again, a fetch begun
// before the refusal is made stale (it may bring that key back), and the next request waits for a new
// document of its own.
func (s *Server) forgetEditionKey(modelID, keyID string) {
	s.editions.mu.Lock()
	defer s.editions.mu.Unlock()
	if kept := s.editions.keys[modelID]; kept != nil && kept.keyID == keyID {
		delete(s.editions.keys, modelID)
		delete(s.editions.nextFetch, modelID)
		if fetch := s.editions.fetching[modelID]; fetch != nil {
			fetch.stale = true
			delete(s.editions.fetching, modelID)
		}
		health := s.editionHealthLocked(modelID)
		health.RefusedKeys++
		health.KeyID, health.DocumentEndsAt = "", 0
	}
}

// editionHealthLocked is the route's record, made on first use; s.editions.mu is held.
func (s *Server) editionHealthLocked(modelID string) *editionKeyHealth {
	if s.editions.health == nil {
		s.editions.health = map[string]*editionKeyHealth{}
	}
	health := s.editions.health[modelID]
	if health == nil {
		health = &editionKeyHealth{Failures: map[string]int64{}}
		s.editions.health[modelID] = health
	}
	return health
}

// editionHealthSnapshot is a copy of every route's record.
func (s *Server) editionHealthSnapshot() map[string]editionKeyHealth {
	s.editions.mu.Lock()
	defer s.editions.mu.Unlock()
	out := make(map[string]editionKeyHealth, len(s.editions.health))
	for modelID, health := range s.editions.health {
		copied := *health
		copied.Failures = make(map[string]int64, len(health.Failures))
		for reason, count := range health.Failures {
			copied.Failures[reason] = count
		}
		if health.IssuedAheadSeconds != nil {
			value := *health.IssuedAheadSeconds
			copied.IssuedAheadSeconds = &value
		}
		if health.EdgeClockAheadSeconds != nil {
			value := *health.EdgeClockAheadSeconds
			copied.EdgeClockAheadSeconds = &value
		}
		out[modelID] = copied
	}
	return out
}

// editionResponseHeaders are the answer's headers handed to the client as they came: the receipt and
// what goes with it; nothing of the encryption itself, which ends here.
var editionResponseHeaders = []string{receiptHeader, contentRetentionHeader, "Retry-After"}

// handleEditionCompletion serves an edition route's completion: the plaintext request the client
// sent over the router's TLS is encrypted to the runtime's key and sent to the edge as the local
// proxy sent it; the encrypted answer is decrypted here and streamed back. The customer's key goes
// along as the edge expects it; the edge authenticates, admits and bills the request, so the router
// bills nothing for it and the receipt is the runtime's.
func (s *Server) handleEditionCompletion(ctx context.Context, w http.ResponseWriter, r *http.Request, route *Route, original []byte, requestID string) {
	decoder := json.NewDecoder(bytes.NewReader(original))
	decoder.UseNumber()
	var payload map[string]any
	if err := decoder.Decode(&payload); err != nil || payload == nil {
		s.writeError(w, http.StatusBadRequest, "invalid_request_error", "the request body must be a JSON object")
		return
	}
	stream := payload["stream"] == true
	grace := cutWriteGrace
	if !stream {
		grace = cutBufferedWriteGrace
	}
	defer s.boundWritesOnCut(w, grace)()
	// The request reaches the runtime as the client sent it, so the receipt's prompt digest is the digest
	// of the client's own bytes. Only `service_tier` (the OpenAI parameter asking for the priority tier)
	// is taken out when present: it travels beside the ciphertext as the edge reads it, never inside it.
	priority := false
	body := bytes.TrimSpace(original)
	if tier, present := payload["service_tier"]; present {
		if value, ok := tier.(string); ok {
			priority = value == "priority"
		}
		delete(payload, "service_tier")
		var plaintext bytes.Buffer
		encoder := json.NewEncoder(&plaintext)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(payload); err != nil {
			s.writeError(w, http.StatusBadRequest, "invalid_request_error", "the request could not be encoded")
			return
		}
		body = bytes.TrimRight(plaintext.Bytes(), "\n")
	}
	if len(body)+20 > editionRequestMax {
		s.writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body is too large")
		return
	}
	accept := "application/json"
	if stream {
		accept = "text/event-stream"
	}
	// One retry when the edge says the key the router encrypted to is no longer the runtime's.
	for attempt := 0; attempt < 2; attempt++ {
		key, err := s.editionKey(ctx, route)
		if err != nil {
			if r.Context().Err() != nil {
				return // the client left while the key was fetched
			}
			if errors.Is(context.Cause(ctx), errShutdownCut) {
				// a shutdown cut the wait for the key with the client still there: told to retry
				w.Header().Set("Retry-After", "1")
				s.writeError(w, http.StatusServiceUnavailable, "router_restarting", "the router is restarting; retry")
				return
			}
			s.settings.Logger.Printf("request=%s model=%s edition key: %v", requestID, route.ModelID, err)
			s.writeError(w, http.StatusServiceUnavailable, "encryption_unavailable", "the edition's encryption key is unavailable")
			return
		}
		callCtx, endCall := context.WithCancelCause(ctx)
		upstream, err := http.NewRequestWithContext(callCtx, http.MethodPost, route.Edition.Endpoint()+completionPath, io.NopCloser(bytes.NewReader(body)))
		if err != nil {
			endCall(nil)
			s.writeError(w, http.StatusInternalServerError, "internal_error", "the request could not be built")
			return
		}
		sealed, err := key.identity.EncryptRequestWithContext(upstream)
		if err != nil || sealed == nil {
			endCall(nil)
			s.writeError(w, http.StatusBadGateway, "encryption_failed", "the request could not be encrypted")
			return
		}
		// the edge takes a sized body: the ciphertext is buffered (it is bounded) and sent with its length
		ciphertext, err := io.ReadAll(io.LimitReader(upstream.Body, editionRequestMax+1))
		if err != nil || len(ciphertext) > editionRequestMax {
			endCall(nil)
			s.writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body is too large")
			return
		}
		upstream.Body = io.NopCloser(bytes.NewReader(ciphertext))
		upstream.ContentLength = int64(len(ciphertext))
		upstream.TransferEncoding = nil
		upstream.Header.Del("Transfer-Encoding")
		upstream.Header.Set("Authorization", r.Header.Get("Authorization"))
		upstream.Header.Set("Content-Type", "application/octet-stream")
		upstream.Header.Set("Accept", accept)
		upstream.Header.Set("Accept-Encoding", "identity")
		upstream.Header.Set("User-Agent", userAgent)
		upstream.Header.Set(editionKeyIDHeader, key.keyID)
		editionRequestID := randomHex(16)
		upstream.Header.Set(editionRequestIDHeader, editionRequestID)
		if priority {
			upstream.Header.Set(editionTierHeader, "priority")
		}
		var callMu sync.Mutex
		answered := false
		silence := time.AfterFunc(editionHeaderTime, func() {
			callMu.Lock()
			defer callMu.Unlock()
			if !answered {
				endCall(errUpstreamSilent)
			}
		})
		response, err := s.settings.HTTPClient.Do(upstream)
		callMu.Lock()
		answered = true
		callMu.Unlock()
		silence.Stop()
		if err != nil {
			endCall(nil)
			if ctx.Err() != nil {
				if errors.Is(context.Cause(ctx), errShutdownCut) && r.Context().Err() == nil {
					// A shutdown cut the call before the edge answered, with the client still there: told to retry.
					w.Header().Set("Retry-After", "1")
					s.writeError(w, http.StatusServiceUnavailable, "router_restarting", "the router is restarting; retry")
				}
				return
			}
			s.settings.Logger.Printf("request=%s model=%s edition transport error", requestID, route.ModelID)
			s.writeError(w, http.StatusBadGateway, "upstream_unavailable", "the edition could not be reached")
			return
		}
		nonce := response.Header.Get(protocol.ResponseNonceHeader)
		if nonce == "" {
			// Before decryption the edge may answer in plaintext: its own refusals (a wrong key, no credit,
			// a full line, a key that rotated). Relayed by status and code, its body never trusted beyond that.
			raw, _ := io.ReadAll(io.LimitReader(response.Body, 64<<10))
			response.Body.Close()
			endCall(nil)
			code, message := plaintextEdgeError(raw)
			if response.StatusCode >= 200 && response.StatusCode <= 299 {
				s.writeError(w, http.StatusBadGateway, "encryption_response_invalid", "the edition answered in plaintext")
				return
			}
			// Once more, with the key fetched again, when the one the router encrypted to is no longer the
			// runtime's: the edge says so in its own words, or the runtime refuses the ciphertext itself (a
			// problem document, 422) after a restart gave it a new key.
			rotated := code == "encryption_key_rotated" || code == "encryption_required" ||
				response.StatusCode == http.StatusUnprocessableEntity || strings.HasPrefix(response.Header.Get("Content-Type"), "application/problem+json")
			if attempt == 0 && rotated {
				// that key is not the runtime's any more: dropped for good, and the next request waits for a new one
				s.forgetEditionKey(route.ModelID, key.keyID)
				continue
			}
			if retry := response.Header.Get("Retry-After"); retry != "" {
				w.Header().Set("Retry-After", retry)
			}
			s.writeError(w, response.StatusCode, code, message)
			return
		}
		if response.Header.Get(editionKeyIDHeader) != key.keyID {
			response.Body.Close()
			endCall(nil)
			s.writeError(w, http.StatusBadGateway, "encryption_response_invalid", "the answer is not encrypted to this request")
			return
		}
		if err := sealed.DecryptResponse(response); err != nil {
			response.Body.Close()
			endCall(nil)
			s.writeError(w, http.StatusBadGateway, "encryption_response_invalid", "the answer could not be decrypted")
			return
		}
		for _, name := range editionResponseHeaders {
			if value := response.Header.Get(name); value != "" {
				w.Header().Set(name, value)
			}
		}
		// One id for the answer and its receipt, whichever header a client reads.
		w.Header().Set(editionRequestIDHeader, editionRequestID)
		w.Header().Set("X-Request-ID", editionRequestID)
		w.Header().Set("Content-Type", contentTypeOr(response, accept))
		w.Header().Set("X-Lebrel-Encryption", "router-to-runtime")
		w.WriteHeader(response.StatusCode)
		flusher, _ := w.(http.Flusher)
		buffer := make([]byte, 32<<10)
		var watch streamWatch
		clientGone := false
		for {
			n, readErr := response.Body.Read(buffer)
			if n > 0 {
				if _, writeErr := w.Write(buffer[:n]); writeErr != nil {
					clientGone = true
					break
				}
				if flusher != nil {
					flusher.Flush()
				}
				if stream {
					_, _ = watch.Write(buffer[:n])
				}
			}
			if readErr != nil {
				if readErr != io.EOF {
					s.settings.Logger.Printf("request=%s model=%s edition answer cut: decryption or transport failed", requestID, route.ModelID)
				}
				break
			}
		}
		if stream && !clientGone && r.Context().Err() == nil && response.StatusCode == http.StatusOK && strings.HasPrefix(w.Header().Get("Content-Type"), "text/event-stream") && watch.cut() {
			s.settings.Logger.Printf("request=%s model=%s edition answer ended before its end: the client is told", requestID, route.ModelID)
			writeStreamCut(w)
		}
		response.Body.Close()
		endCall(nil)
		return
	}
}

// plaintextEdgeError reads the code and message of an edge refusal ({"error": {"code", "message"}}),
// or names it as unencrypted when the body is anything else.
func plaintextEdgeError(raw []byte) (code, message string) {
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &body) == nil && body.Error.Code != "" && len(body.Error.Code) <= 64 && !strings.ContainsAny(body.Error.Code, " \r\n") {
		message = body.Error.Message
		if len(message) > 300 || strings.ContainsAny(message, "\r\n") {
			message = strings.ReplaceAll(body.Error.Code, "_", " ")
		}
		return body.Error.Code, message
	}
	// The runtime's own refusal (vLLM: {"object":"error","message":…,"code":400}, or {"error":{"message":…,"type":…}}
	// with a numeric code): its message kept, under a code that says where it came from.
	var loose struct {
		Message string `json:"message"`
		Error   struct {
			Message string `json:"message"`
			Type    string `json:"type"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &loose) == nil {
		text := loose.Error.Message
		if text == "" {
			text = loose.Message
		}
		if text != "" && len(text) <= 300 && !strings.ContainsAny(text, "\r\n") {
			return "upstream_error", text
		}
	}
	return "unencrypted_transport_error", "the edge refused the request"
}

// editionRoute is the edition this router serves, when it serves one.
func (s *Server) editionRoute() *Route {
	for _, route := range s.routes {
		if route.Kind == routeKindEdition {
			return route
		}
	}
	return nil
}

// editionDocument relays one of the edition's public documents from the edge: the runtime's receipt
// of an answer (filed under the request id the router sent along and handed to the client as
// X-Lebrel-Request-Id) or its serving manifest. Public, bounded, never cached.
func (s *Server) editionDocument(w http.ResponseWriter, r *http.Request, route *Route, path, notFound string) {
	if strings.HasPrefix(path, "/v1/receipts/") && !regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`).MatchString(strings.TrimPrefix(path, "/v1/receipts/")) {
		s.writeError(w, http.StatusNotFound, notFound, "no such document")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, route.Edition.Endpoint()+path, nil)
	if err != nil {
		s.writeError(w, http.StatusNotFound, notFound, "no such document")
		return
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("User-Agent", userAgent)
	response, err := s.settings.HTTPClient.Do(request)
	if err != nil {
		s.writeError(w, http.StatusBadGateway, "document_unavailable", "the document could not be fetched")
		return
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, editionMetadataMax+1))
	if err != nil || len(raw) > editionMetadataMax {
		s.writeError(w, http.StatusBadGateway, "document_unavailable", "the document could not be fetched")
		return
	}
	if response.StatusCode != http.StatusOK {
		s.writeError(w, http.StatusNotFound, notFound, "no such document (receipts expire)")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(raw)
}

package router

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"lebrel-router/internal/auth"
	"lebrel-router/internal/dstack"
	"lebrel-router/internal/ledger"
	"lebrel-router/internal/limit"
	"lebrel-router/internal/meter"
	"lebrel-router/internal/model"
	"lebrel-router/internal/settle"
)

const (
	completionPath         = "/v1/chat/completions"
	settlementHealthPath   = "/healthz/settlements"
	editionHealthPath      = "/healthz/edition"
	defaultMaxRequestBytes = 32 << 20
	maxUpstreamBodyBytes   = 64 << 20
	maxErrorBodyBytes      = 1 << 20
	maxReceiptBytes        = 1 << 20
	streamBufferBytes      = 32 << 10
	defaultManifestWindow  = time.Hour
	defaultAcceptTimeout   = 3 * time.Second
	defaultAlertAge        = 5 * time.Second
	defaultAbandonAfter    = 10 * time.Second
	// just under the 15 s between the keep-alives of the runtime, so that each of them is passed on
	defaultFormatHeartbeat = 14 * time.Second
	peerReceiptTimeout     = 2 * time.Second
	// a peer's published key is taken as read for this long, and read again at most this often
	peerKeyFor              = 10 * time.Minute
	peerKeyAgain            = 5 * time.Second
	userAgent               = "lebrel-router/0.1"
	receiptHeader           = "Proof-Of-Edition-Receipt"
	verificationHeader      = "X-Lebrel-Verification"
	upstreamHeader          = "X-Lebrel-Upstream"
	contentRetentionHeader  = "X-Lebrel-Content-Retention"
	edgeAuthorizationHeader = "X-Lebrel-Edge-Authorization"
	// a receipt lookup between instances: answered from the instance's own store only
	receiptPeerHeader = "X-Lebrel-Receipt-Peer"
	// once a shutdown cuts an answer, its writes have this long: a customer who stopped reading
	// cannot hold the handler, and with it the answer's settlement, past the cut; a whole answer
	// being written (already settled exactly) gets longer
	cutWriteGrace         = time.Second
	cutBufferedWriteGrace = 5 * time.Second
)

// errShutdownCut is the cause a shutdown's cut gives the contexts of the answers it cuts.
var errShutdownCut = errors.New("the router is shutting down")

// An upstream that refuses Lebrel's own credential or credit (401, 402, 403), or that has no endpoint
// for the model Lebrel named (404: the router sets the model, never the customer), is, for the
// customer, an upstream that is down: the next one goes, exactly as after a timeout or a 5xx.
var retryStatuses = map[int]bool{401: true, 402: true, 403: true, 404: true, 408: true, 425: true, 429: true, 500: true, 502: true, 503: true, 504: true}

// credentialStatuses are the refusals that are Lebrel's own at an upstream (its credential, its
// credit, the model it named), never the customer's: with no upstream left they are told as Lebrel's
// outage, in Lebrel's words.
var credentialStatuses = map[int]bool{401: true, 402: true, 403: true, 404: true}

type Settings struct {
	Routes       Config
	Auth         auth.Authenticator
	Ledger       ledger.Ledger
	Limiter      limit.ConcurrencyLimiter
	Signer       *Signer
	Receipts     *ReceiptStore
	Verification *Verification
	// Settlements owes the control plane every acceptance and settlement until acknowledged;
	// New creates a memory-only queue when none is given.
	Settlements *settle.Queue
	// AcceptTimeout bounds the acceptance call made before the first byte (default 3 s); past it
	// the acceptance is owed through Settlements and the answer goes on.
	AcceptTimeout time.Duration
	// AlertAge is the backlog age /healthz/settlements calls lagging (default 5 s).
	AlertAge time.Duration
	// HealthToken opens /healthz/settlements to monitors (Authorization: Bearer); without it the
	// endpoint does not exist. Its own secret, never the edge's, which admits completions.
	HealthToken string
	// ReceiptPeers are the base URLs of the other instances behind the same address: a receipt this
	// instance does not hold is asked of them, and served only if it carries this router's signature.
	ReceiptPeers    []string
	PeerClient      *http.Client
	BoardURL        string
	EdgeProxySecret string
	// EdgeProxyToken is the edge's header value itself (what DeriveEdgeProxyToken gives), for a
	// machine that must verify the edge without holding the platform's control secret: the attested
	// ones. One of the two, never both.
	EdgeProxyToken string
	// DirectClients admits completions without the edge header: the machine terminates TLS itself and
	// serves ordinary API clients, and the key is checked here as always. No ceiling by address:
	// limits are by key and by account, as published; the only thing counted per address is a wrong
	// key, by the control plane, so guessing stays slow. DirectHosts are the names (lowercase, no
	// port) direct clients may call the machine by; under any other name a direct call is refused as
	// misdirected, so the service exists only at its published address (empty: any name).
	// ClientAddress says where a direct client's address comes from, for the control plane's count
	// of wrong keys: "connection" (the router terminates TLS itself and nothing proxies in front),
	// "header" (ClientIPHeader, honoured only when the connection comes from TrustedIngress and read
	// from its last entry, the one that ingress wrote), or "none" (an ingress or a provider's gateway
	// hides it, as dstack's TCP ingress behind Phala's gateway does: no address is told, and wrong
	// keys are counted for nobody rather than for every client at once). "" is "none".
	DirectClients bool
	DirectHosts   []string
	// DirectOnlyTLS refuses a direct client that did not come over this process's own TLS listener
	// (a plaintext call under a published name, through a gateway that ended TLS elsewhere): where
	// TLS ends here, that is the guarantee a direct client is given.
	DirectOnlyTLS  bool
	ClientAddress  string
	ClientIPHeader string
	TrustedIngress []netip.Prefix
	// Alert hands the operator an alert (the notifier's Notify); nil only logs. AbandonAfter is how
	// long a customer must have waited for the first upstream's answer before their leaving counts
	// as a route in trouble (default 10 s): many of those are an outage no upstream error shows.
	Alert        func(string)
	AbandonAfter time.Duration
	// FormatHeartbeat is how long a streamed Messages or Responses answer may go without an event before a sign
	// of life of the inner stream is passed on as one (default 14 s; format.go).
	FormatHeartbeat time.Duration
	// Patience is how long, and how, a request waits for a route whose upstreams all refuse for the
	// moment before the customer is told (patience.go).
	Patience        Patience
	MaxRequestBytes int64
	ManifestWindow  time.Duration
	HTTPClient      *http.Client
	Now             func() time.Time
	Logger          *log.Logger
	// Attester is the confidential VM's guest agent when the router runs in one: it serves the
	// quote at /.well-known/attestation bound to the receipt-signing key. Nil outside a VM.
	Attester dstack.Attester
	// KeySource names where the receipt-signing seed came from: "vm-kms" or "env".
	KeySource string
	// Encryption is the router's HPKE identity when it accepts end-to-end encrypted requests
	// (inside the attested VM); nil means plaintext only.
	Encryption *Encryption
}

// peerKeyRead is a peer's published receipt key and when it was last asked for; no key: it has
// never been read. mu makes it one read at a time.
type peerKeyRead struct {
	mu   sync.Mutex
	key  ed25519.PublicKey
	read time.Time
}

type Server struct {
	settings  Settings
	routes    map[string]*Route
	slugs     map[string]*Route
	hashes    map[string]string
	edgeToken string
	mu        sync.Mutex
	manifests map[string]cachedManifest
	// attestations caches the last quote asked without a nonce.
	attestations attestationCache

	// shutdown: the completions being answered, the switch that cuts them once the budget is spent,
	// and the reservations it cut
	active atomic.Int64
	cutCtx context.Context
	cutAll context.CancelFunc
	cutMu  sync.Mutex
	cutIDs []string
	// alerts throttles the operator's alerts per subject (a route's fallbacks, a route's outage)
	alertMu sync.Mutex
	alerts  map[string]alertState
	// editions holds each edition route's verified encryption key (edition.go)
	editions editionKeys
	// peerKeys holds the receipt key each peer publishes, as last read (signedByPeer)
	peerMu   sync.Mutex
	peerKeys map[string]*peerKeyRead
	// leftOut counts the request fields that were not forwarded (fields.go).
	leftOut leftOutFields
	// heldWhole are the accounts whose prompts are held at a token a byte (handleCompletion).
	heldWhole heldWhole
	// fetchAllowance is what each account has had fetched by address lately (media.go).
	fetchAllowance fetchAllowance
	// pauses holds what each upstream of each route said about its limit (patience.go); the map is
	// built once and only read afterwards
	pauses map[string]*pause
	// waiting counts, per route, the requests waiting to ask it again (Patience.Waiting); built once
	waiting map[string]*atomic.Int64
	// mediaClient fetches images and documents a request gives by address (media.go); mediaFetch, when set,
	// stands in for it (tests)
	mediaClient *http.Client
	mediaFetch  func(ctx context.Context, address string) ([]byte, string, error)
}

type cachedManifest struct {
	document SignedDocument
	identity string
	expires  time.Time
}

func DeriveEdgeProxyToken(secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte("lebrel-edge-proxy-v1"))
	return hex.EncodeToString(mac.Sum(nil))
}

func New(settings Settings) (*Server, error) {
	if settings.Auth == nil || settings.Ledger == nil || settings.Signer == nil || settings.Receipts == nil {
		return nil, errors.New("auth, ledger, signer and receipts are required")
	}
	if settings.Limiter == nil {
		settings.Limiter = limit.NewInMemory()
	}
	if settings.Verification == nil {
		settings.Verification = NewVerification("")
	}
	if settings.MaxRequestBytes <= 0 {
		settings.MaxRequestBytes = defaultMaxRequestBytes
	}
	if settings.ManifestWindow <= 0 {
		settings.ManifestWindow = defaultManifestWindow
	}
	if settings.AcceptTimeout <= 0 {
		settings.AcceptTimeout = defaultAcceptTimeout
	}
	if settings.AlertAge <= 0 {
		settings.AlertAge = defaultAlertAge
	}
	if settings.AbandonAfter <= 0 {
		settings.AbandonAfter = defaultAbandonAfter
	}
	if settings.FormatHeartbeat <= 0 {
		settings.FormatHeartbeat = defaultFormatHeartbeat
	}
	settings.Patience = settings.Patience.withDefaults()
	if settings.PeerClient == nil {
		settings.PeerClient = &http.Client{Timeout: peerReceiptTimeout, Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 8, IdleConnTimeout: 90 * time.Second},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	if settings.HTTPClient == nil {
		// A lab's API speaks HTTP/2 and carries every stream on a few connections; one that speaks
		// HTTP/1.1 needs a connection per stream, and the idle pool keeps them for the next request
		// instead of opening (and leaving in TIME_WAIT) one per request.
		settings.HTTPClient = &http.Client{Transport: &http.Transport{
			// each call is bounded by its upstream's timeout_seconds (callUpstreams); no cap of the transport's own
			Proxy: nil, TLSHandshakeTimeout: 15 * time.Second,
			MaxIdleConnsPerHost: 1024, IdleConnTimeout: 90 * time.Second, DisableCompression: true,
		}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	if settings.Now == nil {
		settings.Now = time.Now
	}
	if settings.Logger == nil {
		settings.Logger = log.Default()
	}
	if settings.Settlements == nil {
		queue, err := settle.New("", settings.Ledger, settle.Options{Logger: settings.Logger, Now: settings.Now})
		if err != nil {
			return nil, err
		}
		settings.Settlements = queue
	}
	if err := settings.Routes.Validate(); err != nil {
		return nil, err
	}
	for i, host := range settings.DirectHosts {
		settings.DirectHosts[i] = normaliseHost(host)
	}
	server := &Server{settings: settings, routes: map[string]*Route{}, slugs: map[string]*Route{}, hashes: map[string]string{}, alerts: map[string]alertState{}, manifests: map[string]cachedManifest{}, pauses: map[string]*pause{}, waiting: map[string]*atomic.Int64{}, mediaClient: newMediaClient()}
	server.cutCtx, server.cutAll = context.WithCancel(context.Background())
	for i := range settings.Routes.Routes {
		route := &settings.Routes.Routes[i]
		if route.Kind == routeKindEdition {
			// billed by the edge, no contract of the router's own
			server.routes[route.ModelID] = route
			server.slugs[route.Slug()] = route
			continue
		}
		hash, err := route.BillingContractHash()
		if err != nil {
			return nil, fmt.Errorf("route %q: %w", route.ModelID, err)
		}
		sort.SliceStable(route.Upstreams, func(a, b int) bool { return route.Upstreams[a].Priority < route.Upstreams[b].Priority })
		server.routes[route.ModelID] = route
		server.slugs[route.Slug()] = route
		server.hashes[route.ModelID] = hash
		server.waiting[route.ModelID] = &atomic.Int64{}
		for _, u := range route.Upstreams {
			server.pauses[pauseKey(route, u.Name)] = &pause{}
			if u.APIKeyEnv != "" && u.APIKey() == "" {
				settings.Logger.Printf("route=%s upstream=%s warning: %s is not set, upstream will fail", route.ModelID, u.Name, u.APIKeyEnv)
			}
		}
	}
	switch settings.ClientAddress {
	case "", clientAddressNone, clientAddressConnection:
		if settings.ClientIPHeader != "" || len(settings.TrustedIngress) > 0 {
			return nil, errors.New("CLIENT_IP_HEADER and CLIENT_IP_HEADER_FROM only go with CLIENT_ADDRESS=header")
		}
	case clientAddressHeader:
		if settings.ClientIPHeader == "" || len(settings.TrustedIngress) == 0 {
			return nil, errors.New("CLIENT_ADDRESS=header needs CLIENT_IP_HEADER and CLIENT_IP_HEADER_FROM (the addresses of the ingress that sets it)")
		}
	default:
		return nil, fmt.Errorf("CLIENT_ADDRESS must be none, connection or header, not %q", settings.ClientAddress)
	}
	switch {
	case settings.EdgeProxySecret != "" && settings.EdgeProxyToken != "":
		return nil, errors.New("EDGE_PROXY_SECRET and EDGE_PROXY_TOKEN exclude each other")
	case settings.EdgeProxySecret != "":
		server.edgeToken = DeriveEdgeProxyToken(settings.EdgeProxySecret)
	case settings.EdgeProxyToken != "":
		token := strings.TrimPrefix(strings.TrimSpace(settings.EdgeProxyToken), "v1=")
		if len(token) != 64 || strings.Trim(token, "0123456789abcdef") != "" {
			return nil, errors.New("EDGE_PROXY_TOKEN must be the 64 hex characters of the edge's header (after v1=)")
		}
		server.edgeToken = token
	}
	if settings.DirectClients && server.edgeToken == "" {
		// without a token every call would pass as the edge's: no 421, no client address
		return nil, errors.New("DIRECT_CLIENTS needs EDGE_PROXY_SECRET or EDGE_PROXY_TOKEN, which tell the platform's edge apart from a direct client")
	}
	if settings.Encryption != nil {
		settings.Encryption.SetRotationHook(server.attestations.invalidate)
	}
	return server, nil
}

// ServeHTTP accepts the OpenAI paths at the root and under /m/{slug}/ so the platform
// edge can give every model its own base URL and readiness probe.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	var scoped *Route
	if strings.HasPrefix(path, "/m/") {
		rest := strings.TrimPrefix(path, "/m/")
		slug, tail, _ := strings.Cut(rest, "/")
		route, ok := s.slugs[slug]
		if !ok {
			s.writeError(w, http.StatusNotFound, "model_not_found", "unknown model path")
			return
		}
		scoped = route
		path = "/" + tail
	}
	// A tool that adds /v1 to a base URL that already ends in it: the doubled prefix is one.
	if strings.HasPrefix(path, "/v1/v1/") {
		path = strings.TrimPrefix(path, "/v1")
	}
	if publicDocumentPath(path) {
		// Manifests, receipts and the listing are public documents: browsers verify them at lebrel.ai/verify.
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		h.Set("Access-Control-Allow-Headers", "Accept, Content-Type")
		h.Set("Access-Control-Max-Age", "86400")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	_, _, formatted := formatPath(path)
	if (path == completionPath || path == imageGenerationPath || formatted) && s.settings.DirectClients {
		// Browsers and tools call the machine directly: the same CORS the platform's edge offers.
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("Access-Control-Allow-Methods", "POST, OPTIONS")
		h.Set("Access-Control-Allow-Headers", allowedRequestHeaders(r))
		h.Set("Access-Control-Expose-Headers", "X-Request-ID, Proof-Of-Edition-Receipt, X-Lebrel-Upstream, X-Lebrel-Verification, X-Lebrel-Request-Id, X-Lebrel-Encryption, X-Lebrel-Content-Retention, Retry-After")
		h.Set("Access-Control-Max-Age", "86400")
		h.Add("Vary", "Access-Control-Request-Headers")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	if format, count, ok := formatPath(path); ok {
		s.handleFormatted(w, r, scoped, format, count)
		return
	}
	switch {
	case path == completionPath && r.Header.Get("Ehbp-Encapsulated-Key") != "":
		s.handleEncryptedCompletion(w, r, scoped)
	case path == completionPath:
		s.handleCompletion(w, r, scoped)
	case path == imageGenerationPath && scoped == nil:
		s.handleEditionImage(w, r)
	case path == imageManifestPath && scoped == nil:
		s.handleImageManifest(w, r)
	case path == "/readyz":
		s.handleReady(w, r, scoped)
	case path == settlementHealthPath && scoped == nil:
		s.handleSettlementHealth(w, r)
	case path == editionHealthPath && scoped == nil:
		s.handleEditionHealth(w, r)
	case path == "/.well-known/proof-of-edition":
		s.handleManifest(w, r, scoped)
	case path == AttestationPath:
		// The machine's attestation is the same for every route it serves; a route path answers it too.
		s.handleAttestation(w, r)
	case path == EncryptionMetadataPath:
		s.handleEncryptionMetadata(w, r, scoped)
	case strings.HasPrefix(path, "/v1/receipts/"):
		s.handleReceipt(w, r, strings.TrimPrefix(path, "/v1/receipts/"))
	case path == "/v1/models":
		s.handleModels(w, r, scoped)
	default:
		s.writeError(w, http.StatusNotFound, "not_found", "unknown path")
	}
}

func (s *Server) privacyHeaders(w http.ResponseWriter, requestID string) {
	h := w.Header()
	h.Set("X-Request-ID", requestID)
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	h.Set(contentRetentionHeader, "none")
}

func (s *Server) validEdge(r *http.Request) bool {
	if s.edgeToken == "" {
		return true
	}
	received := strings.TrimPrefix(r.Header.Get(edgeAuthorizationHeader), "v1=")
	return len(received) == len(s.edgeToken) && hmac.Equal([]byte(received), []byte(s.edgeToken))
}

// corsAllowedHeaders is the preflight's answer when the browser names no headers of its own.
const corsAllowedHeaders = "Authorization, Content-Type, Accept, X-Lebrel-Model, Ehbp-Encapsulated-Key"

// allowedRequestHeaders answers a preflight with the headers the browser asks for, when they are
// plain header names (the OpenAI SDK in a browser sends its own x-stainless-* set, which a fixed
// list would refuse), else the known list. Authentication is a bearer token, never a cookie, so
// allowing a page's headers gives it nothing it could not send from a server.
func allowedRequestHeaders(r *http.Request) string {
	asked := strings.TrimSpace(r.Header.Get("Access-Control-Request-Headers"))
	if asked == "" || len(asked) > 1024 {
		return corsAllowedHeaders
	}
	for _, c := range asked {
		if !(c == ',' || c == ' ' || c == '-' || c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return corsAllowedHeaders
		}
	}
	return asked
}

// Where a direct client's address comes from (Settings.ClientAddress).
const (
	clientAddressNone       = "none"
	clientAddressConnection = "connection"
	clientAddressHeader     = "header"
)

// admit lets a completion through on the edge's word or, for direct clients, as it is when it came
// by one of the machine's published names: the key is checked by the handler, and limits are by key
// and account. It writes the refusal itself.
func (s *Server) admit(w http.ResponseWriter, r *http.Request) bool {
	if s.validEdge(r) {
		return true
	}
	if !s.settings.DirectClients {
		s.writeError(w, http.StatusUnauthorized, "edge_unauthorized", "missing edge authorization")
		return false
	}
	if !s.directHost(r.Host) {
		// the machine's bare address, a provider's gateway hostname: not where the service is published
		s.writeError(w, http.StatusMisdirectedRequest, "misdirected_request", "this name does not serve API clients directly")
		return false
	}
	if s.settings.DirectOnlyTLS && r.TLS == nil {
		// the published name on a plaintext connection (a gateway ended TLS elsewhere): not the connection promised
		s.writeError(w, http.StatusMisdirectedRequest, "misdirected_request", "API clients are served over this machine's own TLS listener")
		return false
	}
	return true
}

// DirectOnlyTLS sets whether direct clients are served over this process's TLS listener only.
func (s *Server) DirectOnlyTLS(only bool) {
	s.settings.DirectOnlyTLS = only
}

// normaliseHost is a host name as compared: without a port, brackets, a trailing dot or case.
func normaliseHost(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
}

// directHost says whether direct clients are served under the name the request came by.
func (s *Server) directHost(host string) bool {
	if len(s.settings.DirectHosts) == 0 {
		return true
	}
	host = normaliseHost(host)
	for _, allowed := range s.settings.DirectHosts {
		if host == allowed {
			return true
		}
	}
	return false
}

// clientIP is the address the control plane's wrong-key throttle counts for a direct client, as
// Settings.ClientAddress says it is known: the connection's own, or the last address a trusted
// ingress wrote in ClientIPHeader (a client may write the header too: its entries sit before). ""
// when it is not known: then no address is told and the wrong key is counted for nobody.
func (s *Server) clientIP(r *http.Request) string {
	connection := r.RemoteAddr
	if host, _, err := net.SplitHostPort(connection); err == nil {
		connection = host
	}
	switch s.settings.ClientAddress {
	case clientAddressConnection:
		return connection
	case clientAddressHeader:
		if !s.fromTrustedIngress(connection) {
			return ""
		}
		values := r.Header.Values(s.settings.ClientIPHeader)
		if len(values) == 0 {
			return ""
		}
		entries := strings.Split(values[len(values)-1], ",")
		return strings.TrimSpace(entries[len(entries)-1])
	}
	return ""
}

func (s *Server) fromTrustedIngress(address string) bool {
	addr, err := netip.ParseAddr(strings.Trim(address, "[]"))
	if err != nil {
		return false
	}
	addr = addr.Unmap().WithZone("")
	for _, prefix := range s.settings.TrustedIngress {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// authContext marks a direct client's request with its address, for the control plane's count of
// wrong keys; a request the edge admitted was counted there already and carries nothing.
func (s *Server) authContext(ctx context.Context, r *http.Request) context.Context {
	if !s.settings.DirectClients || s.validEdge(r) {
		return ctx
	}
	return auth.WithClientActor(ctx, auth.ActorForAddress(s.clientIP(r)))
}

func newRequestID() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		panic(err)
	}
	return "req_" + hex.EncodeToString(raw[:])
}

func (s *Server) writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": message, "type": code, "code": code}})
}

// ---- readiness, manifests, receipts, models ----

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request, scoped *Route) {
	if r.Method != http.MethodGet {
		s.writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET only")
		return
	}
	if !s.validEdge(r) {
		s.writeError(w, http.StatusUnauthorized, "edge_unauthorized", "missing edge authorization")
		return
	}
	response := map[string]any{"status": "ready"}
	if scoped != nil {
		response["models"] = []string{scoped.ModelID}
		response["billingContractHash"] = s.hashes[scoped.ModelID]
	} else {
		ids := make([]string, 0, len(s.routes))
		for id := range s.routes {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		response["models"] = ids
		hashes := make(map[string]string, len(ids))
		for _, id := range ids {
			if hash, billed := s.hashes[id]; billed {
				hashes[id] = hash
			}
		}
		response["billingContractHashes"] = hashes
	}
	loadedAt, err := s.settings.Verification.Health()
	verification := map[string]any{"source": s.settings.Verification.Source(), "loaded_at": loadedAt.Unix()}
	if err != nil {
		verification["error"] = err.Error()
	}
	response["verification"] = verification
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(response)
}

// handleSettlementHealth is this instance's backlog for monitors: 200 while the oldest owed
// settlement is under the alert age, 503 once it is older. It never touches /readyz, which the
// platform reads to list the models: a slow ledger must not take the routes offline. It answers only
// to HealthToken, and not at all when none is set.
func (s *Server) handleSettlementHealth(w http.ResponseWriter, r *http.Request) {
	if s.settings.HealthToken == "" {
		s.writeError(w, http.StatusNotFound, "not_found", "unknown path")
		return
	}
	if r.Method != http.MethodGet {
		s.writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET only")
		return
	}
	received := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if len(received) != len(s.settings.HealthToken) || !hmac.Equal([]byte(received), []byte(s.settings.HealthToken)) {
		s.writeError(w, http.StatusUnauthorized, "unauthorized", "missing or wrong health token")
		return
	}
	health := s.settings.Settlements.Health(s.settings.AlertAge)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if health.Status != "ok" {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"instance_id": s.settings.Signer.InstanceID, "signing_key_id": s.settings.Signer.KeyID, "settlements": health, "fields_left_out": s.leftOut.snapshot()})
}

// handleEditionHealth is what this instance knows of the edition's key, for monitors: the key in use and
// when its document ends, the fetches of the document and the reason of each one that failed, the requests
// served with the kept key past its document's end, the keys refused, and how this machine's clock stands
// against the edge's and the runtime's. Like /healthz/settlements it answers only to HealthToken, and not at
// all when none is set; it never says anything of a request.
func (s *Server) handleEditionHealth(w http.ResponseWriter, r *http.Request) {
	if s.settings.HealthToken == "" {
		s.writeError(w, http.StatusNotFound, "not_found", "unknown path")
		return
	}
	if r.Method != http.MethodGet {
		s.writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET only")
		return
	}
	received := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if len(received) != len(s.settings.HealthToken) || !hmac.Equal([]byte(received), []byte(s.settings.HealthToken)) {
		s.writeError(w, http.StatusUnauthorized, "unauthorized", "missing or wrong health token")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"instance_id": s.settings.Signer.InstanceID, "now": s.settings.Now().Unix(), "editions": s.editionHealthSnapshot()})
}

func (s *Server) manifest(route *Route) (SignedDocument, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.settings.Now()
	if cached, ok := s.manifests[route.ModelID]; ok && now.Before(cached.expires.Add(-time.Minute)) {
		return cached.document, cached.identity, nil
	}
	document, identity, err := s.settings.Signer.RouteManifest(*route, s.settings.BoardURL, now, s.settings.ManifestWindow, s.settings.KeySource == "vm-kms")
	if err != nil {
		return SignedDocument{}, "", err
	}
	s.manifests[route.ModelID] = cachedManifest{document: document, identity: identity, expires: now.Add(s.settings.ManifestWindow)}
	return document, identity, nil
}

func (s *Server) handleManifest(w http.ResponseWriter, r *http.Request, scoped *Route) {
	if r.Method != http.MethodGet {
		s.writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET only")
		return
	}
	routes := []*Route{}
	if scoped != nil {
		if scoped.Kind == routeKindEdition {
			// the edition's serving manifest is the runtime's, published at the edge
			s.editionDocument(w, r, scoped, "/.well-known/proof-of-edition", "manifest_not_found")
			return
		}
		routes = append(routes, scoped)
	} else {
		for _, route := range s.routes {
			if route.Kind != routeKindEdition {
				routes = append(routes, route)
			}
		}
		sort.Slice(routes, func(a, b int) bool { return routes[a].ModelID < routes[b].ModelID })
	}
	manifests := make([]SignedDocument, 0, len(routes))
	for _, route := range routes {
		document, _, err := s.manifest(route)
		if err != nil {
			s.writeError(w, http.StatusInternalServerError, "manifest_unavailable", err.Error())
			return
		}
		manifests = append(manifests, document)
	}
	w.Header().Set("Content-Type", "application/json")
	if scoped != nil {
		// One route answers like a runtime: the bare signed manifest, so poe-verify-receipt
		// verifies against https://router.lebrel.ai/m/{slug} exactly as against a runtime.
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(manifests[0])
		return
	}
	response := map[string]any{
		"kind": DocumentKindRoute, "public_key": hex.EncodeToString(s.settings.Signer.Public), "signing_key_id": s.settings.Signer.KeyID,
		"instance_id": s.settings.Signer.InstanceID, "verification_board": s.settings.BoardURL, "manifests": manifests,
	}
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(response)
}

func (s *Server) handleReceipt(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		s.writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET only")
		return
	}
	// Receipts are public documents: they carry digests, counts and the price, never the
	// prompt, the answer or the account, and request ids are unguessable. Anyone the customer
	// hands a request id to can verify the answer, the same way runtime receipts are served.
	document, ok := s.settings.Receipts.Get(id)
	if !ok && r.Header.Get(receiptPeerHeader) == "" {
		document, ok = s.receiptFromPeers(r.Context(), id)
	}
	if !ok {
		if edition := s.editionRoute(); edition != nil && !strings.HasPrefix(id, "req_") {
			// an edition's receipt is the runtime's, filed at the edge under the id the router sent along
			s.editionDocument(w, r, edition, "/v1/receipts/"+id, "receipt_not_found")
			return
		}
		s.writeError(w, http.StatusNotFound, "receipt_not_found", "no receipt for that request id (receipts expire)")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(document)
}

// receiptFromPeers asks the other instances for a receipt this one does not hold: behind a load
// balancer the request may have been answered by any of them. Only a receipt for this request id
// that carries the signature of the instance it came from is served (signedByPeer).
func (s *Server) receiptFromPeers(ctx context.Context, id string) (SignedDocument, bool) {
	if len(s.settings.ReceiptPeers) == 0 || !validRequestID(id) {
		return SignedDocument{}, false
	}
	ctx, cancel := context.WithTimeout(ctx, peerReceiptTimeout)
	defer cancel()
	found := make(chan SignedDocument, len(s.settings.ReceiptPeers))
	var wg sync.WaitGroup
	for _, peer := range s.settings.ReceiptPeers {
		wg.Add(1)
		go func(peer string) {
			defer wg.Done()
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(peer, "/")+"/v1/receipts/"+id, nil)
			if err != nil {
				return
			}
			request.Header.Set(receiptPeerHeader, "1")
			request.Header.Set("User-Agent", userAgent)
			response, err := s.settings.PeerClient.Do(request)
			if err != nil {
				return
			}
			defer response.Body.Close()
			if response.StatusCode != http.StatusOK {
				return
			}
			var document SignedDocument
			if err := json.NewDecoder(io.LimitReader(response.Body, maxReceiptBytes)).Decode(&document); err != nil {
				return
			}
			if document.Payload["request_id"] != id || !s.signedByPeer(peer, document) {
				s.settings.Logger.Printf("receipt %s from peer %s refused: not this request's receipt under this router's key or the key that peer publishes", id, peer)
				return
			}
			found <- document
		}(peer)
	}
	go func() {
		wg.Wait()
		close(found)
	}()
	for document := range found {
		s.settings.Receipts.Put(id, document)
		return document, true
	}
	return SignedDocument{}, false
}

// signedByPeer says whether a receipt carries the signature of the instance it was fetched from.
// The instances of one release sign with the same key, this router's. While a release is rolled
// out, one instance at a time, the other signs with its own release's key (the measured compose
// is in the key's derivation), which it publishes at its address beside its manifests. This
// router vouches for neither: it hands over what the instance it was told to ask signed, and
// whoever reads a receipt checks it against the keys they pin.
func (s *Server) signedByPeer(peer string, document SignedDocument) bool {
	if Verify(document, s.settings.Signer.Public) {
		return true
	}
	named, _ := document.Payload["signing_key_id"].(string)
	if named == "" || named == s.settings.Signer.KeyID {
		return false
	}
	// the key read before, then once more from the peer: it may have been updated since
	for _, fresh := range []bool{false, true} {
		key, ok := s.peerKey(peer, fresh)
		if ok && SHA256Hex(key) == named && Verify(document, key) {
			return true
		}
	}
	return false
}

// peerKey is the receipt key a peer publishes (/.well-known/proof-of-edition), kept for a while;
// fresh reads it again, though not more than every few seconds. One read at a time for a peer,
// with its own time (whoever asked for the receipt may have left), and a read that fails takes
// nothing away: the key held before is still the peer's until it publishes another.
func (s *Server) peerKey(peer string, fresh bool) (ed25519.PublicKey, bool) {
	s.peerMu.Lock()
	if s.peerKeys == nil {
		s.peerKeys = map[string]*peerKeyRead{}
	}
	known := s.peerKeys[peer]
	if known == nil {
		known = &peerKeyRead{}
		s.peerKeys[peer] = known
	}
	s.peerMu.Unlock()

	known.mu.Lock()
	defer known.mu.Unlock()
	age := s.settings.Now().Sub(known.read)
	if !known.read.IsZero() && ((!fresh && age < peerKeyFor) || age < peerKeyAgain) {
		return known.key, known.key != nil
	}
	known.read = s.settings.Now()
	reading, cancel := context.WithTimeout(context.Background(), peerReceiptTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(reading, http.MethodGet, strings.TrimRight(peer, "/")+"/.well-known/proof-of-edition", nil)
	if err != nil {
		return known.key, known.key != nil
	}
	request.Header.Set(receiptPeerHeader, "1")
	request.Header.Set("User-Agent", userAgent)
	response, err := s.settings.PeerClient.Do(request)
	if err != nil {
		return known.key, known.key != nil
	}
	defer response.Body.Close()
	var published struct {
		PublicKey    string `json:"public_key"`
		SigningKeyID string `json:"signing_key_id"`
	}
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, maxReceiptBytes)).Decode(&published) != nil {
		return known.key, known.key != nil
	}
	if key, err := hex.DecodeString(published.PublicKey); err == nil && len(key) == ed25519.PublicKeySize && SHA256Hex(key) == published.SigningKeyID {
		known.key = key
	}
	return known.key, known.key != nil
}

// validRequestID is the shape newRequestID gives: "req_" and 32 lowercase hex digits.
func validRequestID(id string) bool {
	if len(id) != 36 || !strings.HasPrefix(id, "req_") {
		return false
	}
	for _, r := range id[4:] {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func (s *Server) handleModels(w http.ResponseWriter, r *http.Request, scoped *Route) {
	if r.Method != http.MethodGet {
		s.writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET only")
		return
	}
	routes := []*Route{}
	if scoped != nil {
		routes = append(routes, scoped)
	} else {
		for _, route := range s.routes {
			routes = append(routes, route)
		}
		sort.Slice(routes, func(a, b int) bool { return routes[a].ModelID < routes[b].ModelID })
	}
	data := make([]map[string]any, 0, len(routes))
	for _, route := range routes {
		if route.Kind == routeKindEdition {
			data = append(data, map[string]any{
				"id": route.ModelID, "object": "model", "owned_by": "lebrel", "input_modalities": route.inputModalities(),
				"lebrel": map[string]any{"kind": routeKindEdition, "display_name": route.DisplayName, "base_model": route.BaseModel, "data_note": route.DataNote},
			})
			continue
		}
		upstreams := make([]map[string]any, 0, len(route.Upstreams))
		for _, u := range route.Upstreams {
			status := s.settings.Verification.ForRoute(u.Name, route.ModelID)
			upstreams = append(upstreams, map[string]any{"name": u.Name, "model": u.Model, "verification": status, "data_note": u.DataNote})
		}
		data = append(data, map[string]any{
			"id": route.ModelID, "object": "model", "owned_by": "lebrel-router", "input_modalities": route.inputModalities(),
			"lebrel": map[string]any{"level": route.Level, "family": route.Family, "claimed_revision": route.ClaimedRevision,
				"data_note": route.DataNote, "pricing": route.Pricing, "upstreams": upstreams},
		})
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data})
}

// ---- completions ----

type upstreamResult struct {
	upstream *Upstream
	response *http.Response
	// release ends the call's context once the answer is done with
	release func()
}

func (s *Server) handleCompletion(w http.ResponseWriter, r *http.Request, scoped *Route) {
	s.active.Add(1)
	defer s.active.Add(-1)
	requestID := newRequestID()
	s.privacyHeaders(w, requestID)
	if !s.admit(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST only")
		return
	}
	if r.URL.RawQuery != "" {
		s.writeError(w, http.StatusBadRequest, "invalid_request_error", "query strings are not accepted")
		return
	}
	// the request's context ends with the customer, or when a shutdown cuts the answers in flight
	ctx, stop := context.WithCancelCause(r.Context())
	defer stop(nil)
	defer context.AfterFunc(s.cutCtx, func() { stop(errShutdownCut) })()
	// The encrypted path authenticates the key before decrypting and hands the principal over.
	principal, already := ctx.Value(principalKey{}).(auth.Principal)
	var err error
	if !already {
		principal, err = s.settings.Auth.Authenticate(s.authContext(ctx, r), r.Header.Get("Authorization"))
	}
	if err != nil {
		if errors.Is(err, auth.ErrUnauthorized) {
			s.writeError(w, http.StatusUnauthorized, "invalid_api_key", "invalid API key")
		} else {
			s.writeError(w, http.StatusServiceUnavailable, "authentication_unavailable", "authentication is temporarily unavailable")
		}
		return
	}
	if held, _ := ctx.Value(limitsKey{}).(bool); !held {
		releaseKey, err := s.settings.Limiter.Acquire(ctx, "key:"+principal.APIKeyID, principal.Concurrency)
		if err != nil {
			w.Header().Set("Retry-After", "1")
			s.writeError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "too many concurrent requests for this key")
			return
		}
		defer releaseKey()
		releaseAccount, err := s.settings.Limiter.Acquire(ctx, "account:"+principal.AccountID, principal.AccountConcurrency)
		if err != nil {
			w.Header().Set("Retry-After", "1")
			s.writeError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "too many concurrent requests for this account")
			return
		}
		defer releaseAccount()
	}

	original, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.settings.MaxRequestBytes))
	if err != nil {
		s.writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body is too large")
		return
	}
	var peek struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(original, &peek); err != nil || strings.TrimSpace(peek.Model) == "" {
		s.writeError(w, http.StatusBadRequest, "invalid_request_error", "model must be a non-empty string")
		return
	}
	route, ok := s.routes[peek.Model]
	if !ok || (scoped != nil && scoped != route) {
		s.writeError(w, http.StatusNotFound, "model_not_found", "unknown model")
		return
	}
	if route.Kind == routeKindEdition {
		// an edition: encrypted here to its runtime and sent to the edge, which bills it
		s.handleEditionCompletion(ctx, w, r, route, original, requestID)
		return
	}
	var leftOut []string
	normalized, info, err := meter.Inspect(completionPath, original, route.DefaultMaxOutputTokens, route.MaxOutputTokens, func(payload map[string]any) error {
		var err error
		leftOut, err = chatPolicy(payload)
		return err
	})
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid_request_error", err.Error())
		return
	}
	if len(leftOut) > 0 {
		// said to the customer, and counted for the operator by the names other APIs document (never a made-up one)
		w.Header().Set(ignoredFieldsHeader, ignoredFieldsValue(leftOut))
		s.leftOut.note(leftOut)
	}
	if info.Images > 0 {
		// A model that reads no images is told so here, never sent one it would drop unseen (DeepSeek V4 Pro on
		// Model Studio answers as if there were none); one that reads them is held for each at what it costs.
		if route.ImageTokens <= 0 {
			s.writeError(w, http.StatusBadRequest, "invalid_request_error", route.ModelID+" does not read images; send text, or use a model that reads them")
			return
		}
		if info.Images > int64(route.MaxImages) {
			s.writeError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("%s reads at most %d images in one request", route.ModelID, route.MaxImages))
			return
		}
		info.EstimatedPromptTokens += info.Images * route.ImageTokens
	}
	if info.EstimatedTotalTokens() > route.MaxContextTokens {
		s.writeError(w, http.StatusBadRequest, "context_length_exceeded", "prompt plus max output exceeds the model's context")
		return
	}
	grace := cutWriteGrace
	if !info.Stream {
		grace = cutBufferedWriteGrace
	}
	defer s.boundWritesOnCut(w, grace)()
	promptEstimate := info.EstimatedPromptTokens
	if s.heldWhole.is(principal.AccountID, s.settings.Now()) {
		// An account whose prompt a host counted beyond its hold is held, for a day, for the most a prompt can be
		// counted at: a token a byte, and every image. Text can be written to count four times what the same bytes
		// of prose do; once is told to the operator and is Lebrel's, and it is not sold short a second time.
		// (with room for what the router itself writes into the request on its way out)
		info.EstimatedPromptTokens = info.TextBytes + info.TextBytes/16 + 512 + info.Images*route.ImageTokens
	} else {
		info.EstimatedPromptTokens = generousEstimate(info.EstimatedPromptTokens)
	}
	if info.EstimatedTotalTokens() > route.MaxContextTokens {
		info.EstimatedPromptTokens = route.MaxContextTokens - info.MaxOutputTokens
	}
	pricing := route.MeterPricing()
	queue := meter.QueueFor(info, route.LongContextThreshold())
	percent := route.MultiplierPercent(s.settings.Now())
	amount, err := pricing.ReservationScaled(info, queue, percent)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid_request_error", "request is too large to price")
		return
	}
	reservation, err := s.settings.Ledger.Reserve(ctx, principal.AccountID, principal.APIKeyID, route.ModelID, s.hashes[route.ModelID], requestID, amount, queue, info.EstimatedPromptTokens, info.MaxOutputTokens)
	if errors.Is(err, ledger.ErrReservationConflict) {
		// The control plane's clock sits on the other side of a peak boundary: price as it does.
		if other, ok := route.OtherMultiplierPercent(percent); ok {
			percent = other
			if amount, err = pricing.ReservationScaled(info, queue, percent); err == nil {
				reservation, err = s.settings.Ledger.Reserve(ctx, principal.AccountID, principal.APIKeyID, route.ModelID, s.hashes[route.ModelID], requestID, amount, queue, info.EstimatedPromptTokens, info.MaxOutputTokens)
			}
		}
	}
	if err != nil {
		switch {
		case errors.Is(err, ledger.ErrInsufficientCredit):
			s.writeError(w, http.StatusPaymentRequired, "insufficient_credit", "not enough prepaid credit for this request")
		case errors.Is(err, ledger.ErrConcurrencyLimit):
			w.Header().Set("Retry-After", "1")
			s.writeError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "account concurrency ceiling reached")
		default:
			s.writeError(w, http.StatusServiceUnavailable, "billing_unavailable", "billing is temporarily unavailable")
		}
		return
	}
	if a, ok := ctx.Value(admissionKey{}).(*admission); ok {
		a.reserved = true
	}
	settled := false
	servedBy := ""
	// The money is decided here; telling the control plane is owed, never waited for: the
	// queue delivers it now if it can, and keeps it on disk until it can.
	settle := func(actual int64, usage model.Usage, outcome model.SettlementOutcome) {
		if settled {
			return
		}
		settled = true
		s.settings.Settlements.Settle(reservation.ID, requestID, actual, usage, outcome, servedBy)
	}
	defer settle(0, model.Usage{}, model.SettlementUpstreamRejected)

	waitingSince := time.Now()
	// How much text the request carries, for an upstream's long timeout: an image's bytes are no
	// context for the host to read, so with images it is what the text was estimated at.
	textBytes := len(normalized)
	if info.Images > 0 {
		if text := (promptEstimate - info.Images*route.ImageTokens) * 4; text < int64(textBytes) {
			textBytes = int(max(text, 0))
		}
	}
	// The call to the host outlives the customer. A host that has been sent a request reads its prompt and writes
	// its answer whether or not anybody waits for it, and bills both: a call that was cancelled when the customer
	// left settled at nothing while the host went on. So a call once made is seen to its answer (within the time
	// every call has, and a shutdown's cut), and what the host counted is what is charged. Nothing more is begun
	// for a customer who has left: no next upstream, no second round.
	owed, endCall := context.WithCancelCause(context.WithValue(context.WithoutCancel(ctx), customerKey{}, ctx))
	defer endCall(nil)
	defer context.AfterFunc(s.cutCtx, func() { endCall(errShutdownCut) })()
	// A customer who leaves after a long wait with no upstream answering is told to the operator when they leave,
	// not when the call they left behind ends.
	answered := make(chan struct{})
	var abandoned atomic.Bool
	go func() {
		select {
		case <-ctx.Done():
			if s.cutCtx.Err() == nil && time.Since(waitingSince) >= s.settings.AbandonAfter && abandoned.CompareAndSwap(false, true) {
				s.noteAbandoned(route)
			}
		case <-answered:
		}
	}()
	result, lastErr := s.callUpstreams(owed, route, normalized, requestID, r.Header.Get("Accept"), info.Images > 0, textBytes)
	close(answered)
	if result == nil {
		settle(0, model.Usage{}, model.SettlementUpstreamRejected)
		if cutCaused(ctx, lastErr) || cutCaused(owed, lastErr) {
			// a shutdown cut it while the lab had not answered yet: never accepted, nothing charged
			s.noteCut(reservation.ID)
			s.settings.Logger.Printf("request=%s model=%s cut at shutdown before the upstream answered, charged 0", requestID, route.ModelID)
			w.Header().Set("Retry-After", "1")
			s.writeError(w, http.StatusServiceUnavailable, "router_restarting", "the router is restarting; retry the request")
			return
		}
		s.settings.Logger.Printf("request=%s model=%s all upstreams failed: %v", requestID, route.ModelID, lastErr)
		if ctx.Err() == nil {
			// the customer is still there and gets a 502; a customer who hung up is no outage
			s.noteOutage(route, lastErr)
		} else if time.Since(waitingSince) >= s.settings.AbandonAfter && abandoned.CompareAndSwap(false, true) {
			// the customer left after a long wait with no upstream answering: many of those are an
			// outage the outage alert never sees (every customer leaves before the upstream's time)
			s.noteAbandoned(route)
		}
		var failed *attemptsError
		if errors.As(lastErr, &failed) && failed.busy {
			// The upstreams are at their limit with Lebrel for longer than the request could wait. The
			// customer is told to come back, in Lebrel's words and with the time an upstream named.
			w.Header().Set("Retry-After", strconv.Itoa(failed.retrySeconds()))
			s.writeError(w, http.StatusServiceUnavailable, "upstream_busy", "the model's provider is at capacity; retry in a few seconds")
			return
		}
		s.writeError(w, http.StatusBadGateway, "upstream_unavailable", "no upstream could serve the request")
		return
	}
	upstream, response := result.upstream, result.response
	servedBy = upstream.Name
	defer result.release()
	defer response.Body.Close()
	w.Header().Set(upstreamHeader, upstream.Name)
	status := s.settings.Verification.ForRoute(upstream.Name, route.ModelID)
	w.Header().Set(verificationHeader, status.Status)
	if response.StatusCode < 200 || response.StatusCode > 299 {
		body, _ := io.ReadAll(io.LimitReader(response.Body, maxErrorBodyBytes))
		settle(0, model.Usage{}, model.SettlementUpstreamRejected)
		w.Header().Set("Content-Type", contentTypeOr(response, "application/json"))
		w.WriteHeader(response.StatusCode)
		_, _ = w.Write(body)
		s.settings.Logger.Printf("request=%s model=%s upstream=%s status=%d rejected", requestID, route.ModelID, upstream.Name, response.StatusCode)
		return
	}
	// The upstream accepted the request. The control plane learns it before the customer sees a
	// byte, so the hold can never be closed as unanswered while its answer is on the way.
	if err := s.acceptUpstream(owed, reservation.ID, requestID); err != nil {
		s.settings.Logger.Printf("request=%s model=%s upstream=%s the control plane refused the acceptance, answer withheld: %v", requestID, route.ModelID, upstream.Name, err)
		s.writeError(w, http.StatusServiceUnavailable, "billing_unavailable", "billing could not record this request")
		return
	}
	_, manifestIdentity, err := s.manifest(route)
	if err != nil {
		s.settings.Logger.Printf("request=%s manifest: %v", requestID, err)
	}
	receipt := ReceiptInput{
		RequestID: requestID, ModelID: route.ModelID, ManifestIdentity: manifestIdentity, Upstream: upstream.Name, UpstreamModel: upstream.Model,
		Verification: status, FeeBPS: route.Pricing.FeeBPS, Streamed: info.Stream,
		PricingTier: PricingTier(percent), MultiplierPercent: percent, HashSalt: receiptSalt(ctx),
	}
	if len(receipt.HashSalt) > 0 {
		receipt.HashSaltScheme = ReceiptSaltScheme
	}
	receipt.PromptSHA256 = receipt.Digest(original)
	started := s.settings.Now()
	if info.Stream && ctx.Err() != nil && s.cutCtx.Err() == nil {
		// The customer left before the host began to answer, and the host has now taken the request: it has read
		// the prompt, and a stream nobody reads is closed here before it writes more. The prompt is charged, as
		// estimated (the receipt says so), and no output.
		usage := model.Usage{PromptTokens: max(promptEstimate, 1), TotalTokens: max(promptEstimate, 1)}
		actual, billed, outcome, _ := s.charge(pricing, queue, info, percent, usage, true, amount)
		settle(actual, billed, outcome)
		receipt.PromptTokens, receipt.UsageExact, receipt.PriceMicrousd = usage.PromptTokens, false, actual
		if document, err := s.settings.Signer.RouteReceipt(receipt, s.settings.Now()); err == nil {
			s.settings.Receipts.Put(requestID, document)
		}
		s.settings.Logger.Printf("request=%s model=%s upstream=%s the customer left before the answer began; the stream was closed and the prompt charged as estimated: prompt=%d charge=%d", requestID, route.ModelID, upstream.Name, usage.PromptTokens, actual)
		return
	}
	var cut bool
	if info.Stream {
		cut = s.finishStream(w, response, upstream, route, pricing, queue, info, percent, promptEstimate, receipt, settle, requestID, started, principal.AccountID, amount)
	} else {
		cut = s.finishBuffered(w, response, upstream, route, pricing, queue, info, percent, receipt, settle, requestID, started, principal.AccountID, amount)
	}
	if cut {
		s.noteCut(reservation.ID)
	}
}

// noteCut lists a reservation a shutdown cut, for the cut alert.
func (s *Server) noteCut(reservationID string) {
	s.cutMu.Lock()
	s.cutIDs = append(s.cutIDs, reservationID)
	s.cutMu.Unlock()
}

// cutCaused is true when a shutdown's cut, and nothing else, ended the call to the labs: it came
// before the customer left, and the call failed because it was cancelled, not on its own.
func cutCaused(ctx context.Context, err error) bool {
	return errors.Is(context.Cause(ctx), errShutdownCut) && (errors.Is(err, context.Canceled) || errors.Is(err, errShutdownCut))
}

// boundWritesOnCut gives an answer's writes grace once a shutdown cuts it: a write blocked on a
// customer who stopped reading then fails, and the answer is settled for what it relayed. The func
// it returns runs as the handler returns; from then on the response is never touched.
func (s *Server) boundWritesOnCut(w http.ResponseWriter, grace time.Duration) func() {
	var mu sync.Mutex
	finished := false
	controller := http.NewResponseController(w)
	stop := context.AfterFunc(s.cutCtx, func() {
		mu.Lock()
		defer mu.Unlock()
		if !finished {
			_ = controller.SetWriteDeadline(time.Now().Add(grace))
		}
	})
	return func() {
		stop()
		mu.Lock()
		finished = true
		mu.Unlock()
	}
}

// InFlight is how many completions are being answered now.
func (s *Server) InFlight() int64 {
	return s.active.Load()
}

// CutStreams ends the answers still in flight once a shutdown's budget is spent: each one is
// settled for what it had relayed (never left as an accepted hold for the reconciler's maximum).
// It waits for their handlers until ctx ends and returns every reservation cut so far; called again
// once the server's connections are closed, it adds those whose handlers ended only then.
func (s *Server) CutStreams(ctx context.Context) []string {
	s.cutAll()
	for s.active.Load() > 0 && ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-time.After(20 * time.Millisecond):
		}
	}
	s.cutMu.Lock()
	defer s.cutMu.Unlock()
	return append([]string(nil), s.cutIDs...)
}

// relayedUsage is what an answer cut at shutdown is charged for: the prompt as estimated before
// the reservation's margin, and for the answer (its text and its reasoning, both sent to the
// customer and both billed by the lab) at least one token per event relayed and one per four
// characters, whichever is more, never above the request's output cap. Nothing relayed is nothing
// charged.
func relayedUsage(promptEstimate int64, events int, runes int, maxOutput int64) model.Usage {
	completion := int64(events)
	if byChars := int64(runes+3) / 4; byChars > completion {
		completion = byChars
	}
	if completion == 0 {
		return model.Usage{}
	}
	if completion > maxOutput {
		completion = maxOutput
	}
	if promptEstimate < 0 {
		promptEstimate = 0
	}
	return model.Usage{PromptTokens: promptEstimate, CompletionTokens: completion, TotalTokens: promptEstimate + completion}
}

// acceptUpstream marks the reservation accepted inside the request. A slow or unreachable control
// plane never costs the customer the answer: past AcceptTimeout, or on any failure that is not an
// answer, the acceptance is owed through the queue, which delivers it before this reservation's
// settlement. A refusal (the reservation is gone or already closed) is returned: nothing could be
// charged for the answer, so it is withheld and the hold is closed at zero.
func (s *Server) acceptUpstream(ctx context.Context, reservationID, requestID string) error {
	// a customer hanging up must not cut the call halfway: its outcome decides what is owed
	attempt, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.settings.AcceptTimeout)
	err := s.settings.Ledger.MarkAccepted(attempt, reservationID)
	cancel()
	switch {
	case err == nil:
		return nil
	case settle.Transient(err):
		s.settings.Settlements.Accepted(reservationID, requestID)
		s.settings.Logger.Printf("request=%s acceptance owed through the settlement queue: %v", requestID, err)
		return nil
	default:
		return err
	}
}

// generousEstimate widens the gateway's chars/4 estimate so the provider's own count fits the
// reserved envelope; the surplus is refunded at settlement.
func generousEstimate(estimate int64) int64 {
	if estimate < 0 {
		return 0
	}
	if estimate > (1<<62)/2 {
		return estimate
	}
	return estimate + estimate/2 + 64
}

func contentTypeOr(response *http.Response, fallback string) string {
	if value := response.Header.Get("Content-Type"); value != "" {
		return value
	}
	return fallback
}

// attemptsError is why no upstream served: each upstream tried with why it did not, and the last
// error itself, which may name an endpoint (for the log; an alert gets the Summary).
type attemptsError struct {
	attempts []string
	// skipped names the upstreams that were not asked because they do not take a field of the request
	// ("alibaba/model-studio (no admite logprobs)"): they did not fail and serve every other request.
	skipped []string
	last    error
	// rounds is how many times the route was asked and waited how long it took in all; busy says
	// that what kept the request unanswered was an upstream at its limit with Lebrel, and retryAfter
	// when one of them may be asked again.
	rounds     int
	waited     time.Duration
	busy       bool
	retryAfter time.Duration
}

func (e *attemptsError) Error() string {
	if e.last == nil {
		return strings.Join(e.attempts, "; ")
	}
	return strings.Join(e.attempts, "; ") + ": " + e.last.Error()
}

func (e *attemptsError) Unwrap() error { return e.last }

// Summary names the attempts by upstream and reason, never an endpoint, and says which upstreams were
// not asked at all, so a request only some upstreams take does not read as the whole route down.
func (e *attemptsError) Summary() string {
	summary := strings.Join(e.attempts, " y ")
	if len(e.skipped) > 0 {
		summary += "; sin preguntar a " + strings.Join(e.skipped, " ni a ")
	}
	if e.rounds > 1 {
		summary += fmt.Sprintf("; %d intentos en %s", e.rounds, e.waited.Round(100*time.Millisecond))
	}
	return summary
}

// retrySeconds is the Retry-After a customer is given when the route is busy: when an upstream may
// be asked again, in whole seconds, never under one.
func (e *attemptsError) retrySeconds() int {
	seconds := int((e.retryAfter + time.Second - 1) / time.Second)
	if seconds < 1 {
		return 1
	}
	return seconds
}

// pauseKey names one upstream of one route.
func pauseKey(route *Route, upstream string) string {
	return route.ModelID + "\x00" + upstream
}

// mayCarry reports whether the normalized request may carry one of the fields as a key.
func mayCarry(normalized []byte, fields []string) bool {
	for _, name := range fields {
		if bytes.Contains(normalized, []byte(`"`+name+`":`)) {
			return true
		}
	}
	return false
}

// callUpstreams asks the route's upstreams, in order, until one takes the request. When none does and
// what they said may pass in a moment (a rate limit, an overload, a broken connection), the route is
// asked again after a wait, for as long as the request's patience lasts: a provider's "not now" costs
// the customer a moment, not the answer.
func (s *Server) callUpstreams(ctx context.Context, route *Route, normalized []byte, requestID, accept string, images bool, textBytes int) (*upstreamResult, error) {
	// What the request asks for, read once and only when it may carry a field some upstream of the route
	// refuses: the normalized body is compact JSON and a quote inside a JSON string is always escaped, so
	// `"name":` can only be a key, and every other request is spared the parsing.
	var fields map[string]json.RawMessage
	for i := range route.Upstreams {
		if mayCarry(normalized, route.Upstreams[i].Unsupported) {
			if err := json.Unmarshal(normalized, &fields); err != nil {
				return nil, err
			}
			break
		}
	}
	began := time.Now()
	// each upstream's body is built once, however many rounds ask it
	bodies := make([][]byte, len(route.Upstreams))
	room, waited := s.waiting[route.ModelID], false
	for round := 1; ; round++ {
		result, failed, wait, again, err := s.askUpstreams(ctx, route, fields, normalized, bodies, requestID, accept, round, began, images, textBytes)
		if err != nil || result != nil {
			return result, err
		}
		if !again {
			return nil, failed
		}
		// The waiting room has a size: the requests waiting to ask the route again. Every one of them
		// asks again, so a request that comes to wait for the first time when the room is full is told
		// at once, as it would be when its wait did not fit, and the calls a provider that refuses
		// gets stay bounded however many customers come. A request holds its place only while it
		// waits, not while it asks or is answered; one that has waited before always gets a place
		// again, so it is never turned away for a newcomer after its wait.
		if room != nil {
			if room.Add(1) > int64(s.settings.Patience.Waiting) && !waited {
				room.Add(-1)
				s.settings.Logger.Printf("request=%s model=%s no upstream took it (%s) and %d requests already wait for the route", requestID, route.ModelID, failed.Summary(), s.settings.Patience.Waiting)
				return nil, failed
			}
			waited = true
		}
		s.settings.Logger.Printf("request=%s model=%s no upstream took it (%s), asking again in %s", requestID, route.ModelID, failed.Summary(), wait.Round(time.Millisecond))
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
			if room != nil {
				room.Add(-1)
			}
		case <-customerOf(ctx).Done():
			// the customer left, or a shutdown cut the wait (the cause says which): nothing more is asked
			timer.Stop()
			if room != nil {
				room.Add(-1)
			}
			failed.last = fmt.Errorf("waiting to ask the route again: %w", context.Cause(customerOf(ctx)))
			return nil, failed
		case <-ctx.Done():
			// a shutdown cut the wait: nothing more is asked
			timer.Stop()
			if room != nil {
				room.Add(-1)
			}
			failed.last = fmt.Errorf("waiting to ask the route again: %w", ctx.Err())
			return nil, failed
		}
	}
}

// askUpstreams is one round over the route's upstreams. It returns the answer (or the refusal that is
// relayed to the customer), or else what each upstream said, with whether the route may be asked
// again and after how long.
func (s *Server) askUpstreams(ctx context.Context, route *Route, fields map[string]json.RawMessage, normalized []byte, bodies [][]byte, requestID, accept string, round int, began time.Time, images bool, textBytes int) (*upstreamResult, *attemptsError, time.Duration, bool, error) {
	patience := s.settings.Patience
	failed := &attemptsError{rounds: round}
	var end roundEnd
	for i := range route.Upstreams {
		upstream := &route.Upstreams[i]
		last := i == len(route.Upstreams)-1
		if left(ctx) {
			// the customer left (or a shutdown cut the request) before this upstream was asked: it is not asked
			if failed.last == nil {
				failed.last = fmt.Errorf("%s: not asked: %w", upstream.Name, context.Canceled)
			}
			failed.waited = time.Since(began)
			return nil, failed, 0, false, nil
		}
		if images && !upstream.Images {
			// Images go only where they were measured to be read: an endpoint that drops them is never asked.
			failed.skipped = append(failed.skipped, upstream.Name+" (no lee imágenes)")
			continue
		}
		if field := upstream.refuses(fields); field != "" && !last {
			// Not a failure and not a fallback: this endpoint does not take what the request asks
			// for and the next one does, so the request goes where it can be served.
			s.settings.Logger.Printf("request=%s upstream=%s does not take %s, next", requestID, upstream.Name, field)
			failed.skipped = append(failed.skipped, upstream.Name+" (no admite "+field+")")
			continue
		}
		held := s.pauses[pauseKey(route, upstream.Name)]
		if left := held.left(time.Now()); left > 0 && patience.Budget >= 0 {
			// It is being left alone (it named a time, or it has been refusing everyone): by this
			// request as by every other, and the next upstream is asked meanwhile.
			failed.attempts = append(failed.attempts, upstream.Name+" (en pausa por su límite)")
			failed.last = fmt.Errorf("%s: left alone for %s after it refused", upstream.Name, left.Round(time.Millisecond))
			if round == 1 && held.refusing(time.Now()) {
				// It keeps refusing everyone: a request that has asked nobody yet does not wait for it.
				// The requests already waiting are the ones that ask it again when its time is over.
				end.closed(left)
			} else {
				end.note(left, true)
			}
			s.settings.Logger.Printf("request=%s upstream=%s is left alone for %s more, next", requestID, upstream.Name, left.Round(time.Millisecond))
			continue
		}
		if bodies[i] == nil {
			built, err := upstreamBody(normalized, upstream)
			if err != nil {
				return nil, nil, 0, false, err
			}
			bodies[i] = built
		}
		body := bodies[i]
		// The upstream has its own time to answer with headers; the body then streams under ctx, and
		// the call's context ends with the answer (release) or here, when the next upstream is tried.
		// The timer and the answer are serialised: a timer firing as the answer arrives must not cut
		// a body that is about to stream, so an answer that still lost the race is given up.
		callCtx, endCall := context.WithCancelCause(ctx)
		var callMu sync.Mutex
		answered := false
		allowed := upstream.TimeoutFor(textBytes)
		silence := time.AfterFunc(allowed, func() {
			callMu.Lock()
			defer callMu.Unlock()
			if !answered {
				endCall(errUpstreamSilent)
			}
		})
		request, err := http.NewRequestWithContext(callCtx, http.MethodPost, strings.TrimRight(upstream.Endpoint(), "/")+"/chat/completions", bytes.NewReader(body))
		if err != nil {
			silence.Stop()
			endCall(nil)
			return nil, nil, 0, false, err
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Accept", "application/json, text/event-stream")
		if accept != "" {
			request.Header.Set("Accept", accept)
		}
		request.Header.Set("Accept-Encoding", "identity")
		request.Header.Set("User-Agent", userAgent)
		request.Header.Set("X-Request-ID", requestID)
		for name, value := range upstream.Headers {
			request.Header.Set(name, value)
		}
		if key := upstream.APIKey(); key != "" {
			request.Header.Set("Authorization", "Bearer "+key)
		}
		// A call still out after a refusal would have come back is one the upstream is answering.
		out := held.call()
		response, err := s.settings.HTTPClient.Do(request)
		out()
		callMu.Lock()
		answered = true
		callMu.Unlock()
		silence.Stop()
		if err == nil && errors.Is(context.Cause(callCtx), errUpstreamSilent) {
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxErrorBodyBytes))
			response.Body.Close()
			err = errUpstreamSilent
		}
		if err != nil {
			endCall(nil)
			reason := "transport error"
			if errors.Is(err, errUpstreamSilent) || errors.Is(context.Cause(callCtx), errUpstreamSilent) {
				// it had its whole time and said nothing: this request does not ask it again
				reason = fmt.Sprintf("no answer within %s", allowed)
			} else {
				// a connection that broke may hold the next time
				end.note(patience.wait(round), false)
			}
			failed.attempts = append(failed.attempts, upstream.Name+" ("+reason+")")
			failed.last = fmt.Errorf("%s: %s: %w", upstream.Name, reason, err)
			s.settings.Logger.Printf("request=%s upstream=%s %s, trying next", requestID, upstream.Name, reason)
			if left(ctx) {
				failed.waited = time.Since(began)
				return nil, failed, 0, false, nil
			}
			continue
		}
		status := response.StatusCode
		switch {
		case status >= 200 && status <= 299:
			held.served()
		case busyStatuses[status]:
			// At its limit with Lebrel, or overloaded. If it named a time, or has refused everyone for
			// a while, it is left alone until then by every request; if not, this request waits its own
			// wait and nobody else is held back.
			now := time.Now()
			asked := retryAfter(response.Header, now)
			left := held.refuse(now, asked, patience)
			if left <= 0 || asked > 0 {
				// Not left alone (the odd refusal), or for a time it named itself: this request asks
				// again no sooner than its own wait for the round, so one that keeps being refused asks
				// less and less often however short the time the upstream names.
				left = max(left, patience.wait(round))
			}
			if asked > 0 {
				// What it asked of this request is kept by this request, however long it is kept by
				// everyone (a first refusal that names a long time closes the route to nobody else).
				left = max(left, min(asked, pauseLongest))
			}
			end.note(left, true)
		case passingStatuses[status]:
			end.note(patience.wait(round), false)
		}
		if retryStatuses[status] && !last {
			reason := statusReason(status, refusal(response))
			response.Body.Close()
			endCall(nil)
			failed.attempts = append(failed.attempts, upstream.Name+" ("+reason+")")
			failed.last = fmt.Errorf("%s: %s", upstream.Name, reason)
			if left(ctx) {
				// nobody waits for the answer any more: the next upstream is not asked
				failed.waited = time.Since(began)
				return nil, failed, 0, false, nil
			}
			s.settings.Logger.Printf("request=%s upstream=%s %s, trying next", requestID, upstream.Name, reason)
			continue
		}
		if retryStatuses[status] {
			// The last upstream failed as well. If the route may be asked again, it is. If not, what the
			// upstream answered is relayed, with two exceptions that are Lebrel's affair and never the
			// customer's, so their words are not passed on as if they were about the customer's account:
			// a refused credential ("insufficient credits", "invalid key") and a limit reached ("too
			// many requests", which speaks of Lebrel's account with the upstream).
			wait, again := s.another(ctx, began, end)
			if !again && !credentialStatuses[status] && !busyStatuses[status] {
				attempts := append(append([]string{}, failed.attempts...), fmt.Sprintf("%s (HTTP %d)", upstream.Name, status))
				s.noteOutage(route, &attemptsError{attempts: attempts, skipped: failed.skipped, rounds: round, waited: time.Since(began)})
				return &upstreamResult{upstream: upstream, response: response, release: func() { endCall(nil) }}, nil, 0, false, nil
			}
			reason := statusReason(status, refusal(response))
			response.Body.Close()
			endCall(nil)
			if credentialStatuses[status] {
				reason += ", Lebrel's credential refused"
				s.settings.Logger.Printf("request=%s upstream=%s status=%d refused Lebrel's credential, no upstream left", requestID, upstream.Name, status)
			}
			failed.attempts = append(failed.attempts, upstream.Name+" ("+reason+")")
			failed.last = fmt.Errorf("%s: %s", upstream.Name, reason)
			return s.roundOver(failed, end, wait, again, began)
		}
		if status < 200 || status > 299 {
			// a refusal of the request as sent, relayed to its customer
			return &upstreamResult{upstream: upstream, response: response, release: func() { endCall(nil) }}, nil, 0, false, nil
		}
		if len(failed.attempts) > 0 {
			s.noteFallback(route, upstream, failed.attempts, requestID)
		}
		// The upstream is answering this request until its answer has been relayed: a refusal it
		// gives meanwhile says it is full, not that it refuses everyone.
		relayed := held.answering()
		return &upstreamResult{upstream: upstream, response: response, release: func() { relayed(); endCall(nil) }}, nil, 0, false, nil
	}
	if failed.last == nil {
		failed.last = errors.New("no upstreams")
	}
	wait, again := s.another(ctx, began, end)
	return s.roundOver(failed, end, wait, again, began)
}

// refusal reads what a refusing upstream said and returns its own code for it, if it names one; the
// rest of the body is dropped. The code goes to the operator's alert and the log, where it tells a
// rate limit from an empty balance; nothing an upstream says of a refusal goes to a customer.
func refusal(response *http.Response) string {
	head, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxErrorBodyBytes))
	return refusalCode(head)
}

// statusReason words a refusal for the operator: the status, and the upstream's code when it gave one.
func statusReason(status int, code string) string {
	if code == "" {
		return fmt.Sprintf("HTTP %d", status)
	}
	return fmt.Sprintf("HTTP %d, código %s", status, code)
}

// another reports whether the route may be asked again, and after how long: only when something it
// was told may pass in a moment, the customer is still waiting, and the wait fits what is left of the
// request's patience.
func (s *Server) another(ctx context.Context, began time.Time, end roundEnd) (time.Duration, bool) {
	patience := s.settings.Patience
	if patience.Budget < 0 || !end.passing || left(ctx) {
		return 0, false
	}
	// Whether the wait fits is decided on the wait itself; the jitter then spreads it within what is
	// left, so the draw never decides whether a customer is answered.
	left := patience.Budget - time.Since(began)
	if end.wait > left {
		return 0, false
	}
	return min(patience.spread(end.wait), left), true
}

// roundOver closes a round no upstream answered: asked again after wait, or given up. Either way it
// says whether what kept the request unanswered was an upstream at its limit and when one may be asked
// (a request that would wait but finds the waiting room full is given up with what its round said).
func (s *Server) roundOver(failed *attemptsError, end roundEnd, wait time.Duration, again bool, began time.Time) (*upstreamResult, *attemptsError, time.Duration, bool, error) {
	failed.waited = time.Since(began)
	failed.busy, failed.retryAfter = end.busy, end.wait
	if again {
		return nil, failed, wait, true, nil
	}
	return nil, failed, 0, false, nil
}

// errUpstreamSilent ends a call whose upstream has not answered within its time.
var errUpstreamSilent = errors.New("the upstream did not answer in time")

// alertEvery is how often the operator hears about one subject again (a route's fallbacks, a
// route's outage): the first time at once, then with the count since.
const alertEvery = 10 * time.Minute

type alertState struct {
	count     int
	alertedAt time.Time
}

// alertThrottled counts an occurrence of subject and, the first time and then at most every
// alertEvery, hands the operator text(count) with the occurrences since the last alert. Without
// an Alert sink nothing is sent; the count still keeps its place.
func (s *Server) alertThrottled(subject string, text func(count int) string) {
	s.alertMu.Lock()
	state := s.alerts[subject]
	state.count++
	now := s.settings.Now()
	due := state.alertedAt.IsZero() || now.Sub(state.alertedAt) >= alertEvery
	count := state.count
	if due {
		state.alertedAt, state.count = now, 0
	}
	s.alerts[subject] = state
	s.alertMu.Unlock()
	if due && s.settings.Alert != nil {
		s.settings.Alert(text(count))
	}
}

// noteFallback records an answer served by a later upstream because the ones before it failed:
// Lebrel's cost (a fallback is dearer than the first choice) and worth the operator's look, told
// at most every alertEvery per route, in Spanish for the founder.
func (s *Server) noteFallback(route *Route, upstream *Upstream, skipped []string, requestID string) {
	s.settings.Logger.Printf("request=%s model=%s served by fallback %s after %s", requestID, route.ModelID, upstream.Name, strings.Join(skipped, ", "))
	s.alertThrottled("fallback:"+route.ModelID, func(count int) string {
		return fmt.Sprintf("%s: falló %s y respondió el respaldo %s. %d respuestas por respaldo en esta ruta desde el último aviso (avisa como mucho cada 10 min): cuesta más que el camino principal. 👉 Mira el proveedor principal si sigue.",
			route.Name(), strings.Join(skipped, " y "), upstream.Name, count)
	})
}

// noteBeyondHold records an answer whose host counted more than the request's envelope: more output than the cap
// it was given, or more prompt than the estimate with its margin. The customer is charged what the host counted,
// up to the amount held; what the hold did not cover is Lebrel's, and only then is the operator told: a host that
// stopped honouring the cap, a kind of text the estimate reads short, or somebody trying. Counts only, never content.
func (s *Server) noteBeyondHold(route *Route, upstream *Upstream, pricing meter.Pricing, queue model.QueueClass, percent int64, info meter.RequestInfo, usage model.Usage, charged int64, requestID, account string) {
	if usage.PromptTokens > info.EstimatedPromptTokens {
		s.heldWhole.set(account, s.settings.Now().Add(heldWholeFor))
	}
	priced, _ := pricing.ActualScaled(usage, queue, percent)
	s.settings.Logger.Printf("request=%s model=%s upstream=%s counted beyond the envelope: prompt=%d of %d, completion=%d of %d, charged=%d of %d", requestID, route.ModelID, upstream.Name,
		usage.PromptTokens, info.EstimatedPromptTokens, usage.CompletionTokens, info.MaxOutputTokens, charged, priced)
	if priced <= charged {
		return
	}
	s.alertThrottled("beyond-hold:"+route.ModelID, func(count int) string {
		return fmt.Sprintf("%s: %s contó más de lo retenido (prompt %d de %d reservados, salida %d de %d). %d respuestas así en esta ruta desde el último aviso (avisa como mucho cada 10 min): al cliente se le cobra lo retenido y la diferencia la paga Lebrel. 👉 Si se repite, mira si el proveedor respeta el tope o si alguien lo está buscando.",
			route.Name(), upstream.Name, usage.PromptTokens, info.EstimatedPromptTokens, usage.CompletionTokens, info.MaxOutputTokens, count)
	})
}

// noteAbandoned records a customer who left after waiting AbandonAfter with no upstream answering.
func (s *Server) noteAbandoned(route *Route) {
	s.alertThrottled("abandoned:"+route.ModelID, func(count int) string {
		return fmt.Sprintf("%s: %d clientes se fueron sin respuesta tras esperar más de %s sin que ningún proveedor contestara, desde el último aviso (avisa como mucho cada 10 min). 👉 Mira los proveedores de la ruta.",
			route.Name(), count, s.settings.AbandonAfter.Round(time.Second))
	})
}

// noteOutage records a request no upstream could serve (the customer got the last upstream's
// failure, or a 502). The alert names the attempts by upstream name and reason, never an endpoint
// (a transport error's text carries the URL, which stays in the log).
func (s *Server) noteOutage(route *Route, cause error) {
	what := "sin respuesta"
	var failed *attemptsError
	if errors.As(cause, &failed) && len(failed.attempts) > 0 {
		what = failed.Summary()
	}
	s.alertThrottled("outage:"+route.ModelID, func(count int) string {
		return fmt.Sprintf("%s: ningún proveedor pudo responder (%s). %d peticiones sin respuesta en esta ruta desde el último aviso (avisa como mucho cada 10 min). 👉 Revisa los proveedores de la ruta.",
			route.Name(), what, count)
	})
}

// upstreamBody rewrites the model id and applies the upstream's fixed fields; a client
// cannot name the provider behind a route, only the route.
func upstreamBody(normalized []byte, upstream *Upstream) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(normalized))
	decoder.UseNumber()
	var payload map[string]any
	if err := decoder.Decode(&payload); err != nil {
		return nil, err
	}
	payload["model"] = upstream.Model
	if len(upstream.CapFields) == 1 {
		// this endpoint is sent the cap under the one name it was measured, or is documented, to read
		for _, name := range capFieldNames {
			if name != upstream.CapFields[0] {
				delete(payload, name)
			}
		}
	}
	translateDialect(payload, upstream.Dialect, upstream.ReasoningFixed, upstream.ReasoningEfforts)
	for key, value := range upstream.Defaults {
		if _, present := payload[key]; !present {
			payload[key] = value
		}
	}
	for key, value := range upstream.Body {
		payload[key] = value
	}
	return json.Marshal(payload)
}

// translateDialect rewrites the labs' own reasoning switches for a relay that speaks another
// dialect. OpenRouter takes `reasoning: {"enabled": bool}`; DeepSeek documents `thinking:
// {"type": "disabled" | "enabled"}` and Alibaba `enable_thinking: bool`, which the clients of these
// routes send. Both are mapped onto `reasoning` unless the client sent `reasoning` itself, and the
// lab-native keys are dropped: the relay would ignore them and reason by its own default. Alibaba's
// Model Studio has its own translation (translateAlibaba). Any other dialect leaves the payload as it is.
func translateDialect(payload map[string]any, dialect string, reasoningFixed bool, efforts []string) {
	if dialect == "alibaba" {
		translateAlibaba(payload, reasoningFixed, efforts)
		return
	}
	if dialect != "openrouter" {
		return
	}
	var enabled *bool
	if thinking, ok := payload["thinking"].(map[string]any); ok {
		switch thinking["type"] {
		case "disabled":
			value := false
			enabled = &value
		case "enabled":
			value := true
			enabled = &value
		}
	}
	if value, ok := payload["enable_thinking"].(bool); ok && enabled == nil {
		enabled = &value
	}
	delete(payload, "thinking")
	delete(payload, "enable_thinking")
	if enabled == nil {
		return
	}
	if _, present := payload["reasoning"]; !present {
		if !*enabled && reasoningFixed {
			payload["reasoning"] = map[string]any{"effort": "low"}
			return
		}
		payload["reasoning"] = map[string]any{"enabled": *enabled}
	}
}

// translateAlibaba speaks Model Studio's OpenAI-compatible mode: reasoning is `enable_thinking: bool`
// (Alibaba's own switch, which Qwen clients already send); DeepSeek's `thinking: {"type"}` and
// OpenRouter's `reasoning: {"enabled"}` are mapped onto it, and the keys the host does not take
// (`thinking`, `reasoning`) are dropped so the request is not refused. `reasoning_effort` goes
// through: Model Studio takes it for DeepSeek, GLM, Kimi and Qwen, each with its own values and an
// error for any other (measured 6 Nov 2026), so a value outside the endpoint's list (efforts,
// lowest first) is dropped and the host's default effort applies rather than the request failing.
// With the switch off no effort travels: Qwen refuses any effort but "none" beside
// `enable_thinking: false`, and the others ignore it. A host that always reasons
// (`reasoning_fixed`) gets no switch; a client asking it for no reasoning gets the lowest effort
// the endpoint takes, unless the client named one.
func translateAlibaba(payload map[string]any, reasoningFixed bool, efforts []string) {
	var enabled *bool
	if value, ok := payload["enable_thinking"].(bool); ok {
		enabled = &value
	}
	if thinking, ok := payload["thinking"].(map[string]any); ok && enabled == nil {
		switch thinking["type"] {
		case "disabled":
			value := false
			enabled = &value
		case "enabled":
			value := true
			enabled = &value
		}
	}
	if reasoning, ok := payload["reasoning"].(map[string]any); ok {
		if value, ok := reasoning["enabled"].(bool); ok && enabled == nil {
			enabled = &value
		}
		// OpenRouter's `reasoning.effort` is the same ask as `reasoning_effort`, which wins when both are sent
		if effort, ok := reasoning["effort"].(string); ok {
			if _, named := payload["reasoning_effort"]; !named {
				payload["reasoning_effort"] = effort
			}
		}
	}
	delete(payload, "thinking")
	delete(payload, "reasoning")
	delete(payload, "enable_thinking")
	if effort, ok := payload["reasoning_effort"].(string); !ok || !effortAllowed(effort, efforts) {
		delete(payload, "reasoning_effort")
	}
	if enabled == nil {
		return
	}
	if !reasoningFixed {
		payload["enable_thinking"] = *enabled
		if !*enabled {
			delete(payload, "reasoning_effort")
		}
		return
	}
	if _, named := payload["reasoning_effort"]; !*enabled && !named && len(efforts) > 0 {
		payload["reasoning_effort"] = efforts[0]
	}
}

// effortAllowed says whether the endpoint takes the effort: any, when it lists none.
func effortAllowed(effort string, efforts []string) bool {
	if len(efforts) == 0 {
		return true
	}
	for _, allowed := range efforts {
		if allowed == effort {
			return true
		}
	}
	return false
}

type assistantContent struct {
	Model             string
	Provider          string
	Text              string
	ResponseID        string
	SystemFingerprint string
}

func extractAssistant(body []byte) assistantContent {
	var document struct {
		ID                string `json:"id"`
		Model             string `json:"model"`
		Provider          string `json:"provider"`
		SystemFingerprint string `json:"system_fingerprint"`
		Choices           []struct {
			Message struct {
				Content json.RawMessage `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	content := assistantContent{}
	if err := json.Unmarshal(body, &document); err != nil {
		return content
	}
	content.Model, content.Provider = document.Model, document.Provider
	content.ResponseID, content.SystemFingerprint = boundedID(document.ID), boundedID(document.SystemFingerprint)
	if len(document.Choices) == 0 {
		return content
	}
	raw := document.Choices[0].Message.Content
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		content.Text = text
		return content
	}
	var parts []struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(raw, &parts); err == nil {
		var builder strings.Builder
		for _, part := range parts {
			builder.WriteString(part.Text)
		}
		content.Text = builder.String()
	}
	return content
}

// finishBuffered relays a whole answer at once; true when a shutdown cut it before it was read.
func (s *Server) finishBuffered(w http.ResponseWriter, response *http.Response, upstream *Upstream, route *Route, pricing meter.Pricing,
	queue model.QueueClass, info meter.RequestInfo, percent int64, receipt ReceiptInput, settle func(int64, model.Usage, model.SettlementOutcome), requestID string, started time.Time, account string, held int64) bool {
	body, err := io.ReadAll(io.LimitReader(response.Body, maxUpstreamBodyBytes))
	if err != nil {
		if s.cutCtx.Err() != nil {
			// cut at shutdown before anything reached the customer: nothing is charged
			settle(0, model.Usage{}, model.SettlementSucceeded)
			s.writeError(w, http.StatusServiceUnavailable, "router_restarting", "the router restarted before this answer was complete; nothing was charged")
			s.settings.Logger.Printf("request=%s model=%s upstream=%s cut at shutdown before the answer was read, charged 0", requestID, route.ModelID, upstream.Name)
			return true
		}
		maximum, _ := pricing.MaximumScaled(info, queue, percent)
		settle(maximum, model.Usage{}, model.SettlementUsageMissing)
		s.writeError(w, http.StatusBadGateway, "upstream_read_failed", "the upstream response could not be read")
		return false
	}
	usage, exact := ParseUsage(upstream.UsageFormat, body)
	actual, billed, outcome, beyond := s.charge(pricing, queue, info, percent, usage, exact, held)
	if beyond {
		s.noteBeyondHold(route, upstream, pricing, queue, percent, info, usage, actual, requestID, account)
	}
	exact = outcome == model.SettlementSucceeded
	settle(actual, billed, outcome)
	assistant := extractAssistant(body)
	receipt.ServedModel, receipt.Provider = assistant.Model, assistant.Provider
	receipt.UpstreamResponseID, receipt.UpstreamSystemFingerprint = assistant.ResponseID, assistant.SystemFingerprint
	receipt.ResponseSHA256 = receipt.Digest([]byte(assistant.Text))
	receipt.PromptTokens, receipt.CompletionTokens, receipt.CachedTokens = usage.PromptTokens, usage.CompletionTokens, usage.CachedTokens
	receipt.UsageExact, receipt.PriceMicrousd = exact, actual
	document, err := s.settings.Signer.RouteReceipt(receipt, s.settings.Now())
	if err == nil {
		s.settings.Receipts.Put(requestID, document)
		if encoded, err := json.Marshal(document); err == nil {
			w.Header().Set(receiptHeader, base64.StdEncoding.EncodeToString(encoded))
		}
	}
	w.Header().Set("Content-Type", contentTypeOr(response, "application/json"))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
	s.settings.Logger.Printf("request=%s model=%s upstream=%s status=200 tier=%s prompt=%d completion=%d cached=%d exact=%t charge=%d ms=%d",
		requestID, route.ModelID, upstream.Name, PricingTier(percent), usage.PromptTokens, usage.CompletionTokens, usage.CachedTokens, exact, actual, s.settings.Now().Sub(started).Milliseconds())
	return false
}

// charge mirrors the control plane's rule for a routed model. Inside the reserved envelope the exact usage is
// billed, never more than the reserved maximum. Past it (the provider counted more prompt than the estimate with
// its margin, or wrote more than the cap it was given) the exact usage is billed too, up to the amount held for
// the request: what the customer set aside, and never more. An answer with no usage to go by is charged the
// reserved maximum (the contract's "reserved" policy). beyond says the usage was past the envelope.
func (s *Server) charge(pricing meter.Pricing, queue model.QueueClass, info meter.RequestInfo, percent int64, usage model.Usage, exact bool, held int64) (actual int64, billed model.Usage, outcome model.SettlementOutcome, beyond bool) {
	maximum, _ := pricing.MaximumScaled(info, queue, percent)
	if exact {
		if priced, err := pricing.ActualScaled(usage, queue, percent); err == nil {
			inside := usage.CompletionTokens <= info.MaxOutputTokens && usage.PromptTokens+usage.CompletionTokens <= info.EstimatedPromptTokens+info.MaxOutputTokens
			limit := maximum
			if !inside {
				limit = held
			}
			return min(priced, limit), usage, model.SettlementSucceeded, !inside
		}
	}
	return maximum, model.Usage{}, model.SettlementUsageMissing, false
}

// finishStream relays an answer event by event; true when a shutdown cut it before its end.
func (s *Server) finishStream(w http.ResponseWriter, response *http.Response, upstream *Upstream, route *Route, pricing meter.Pricing,
	queue model.QueueClass, info meter.RequestInfo, percent int64, promptEstimate int64, receipt ReceiptInput, settle func(int64, model.Usage, model.SettlementOutcome),
	requestID string, started time.Time, account string, held int64) bool {
	flusher, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	// Every open stream holds this buffer, so it stays small: ReadBytes gathers a longer line
	// (a large tool call in one event) across refills, it never cuts one.
	reader := bufio.NewReaderSize(response.Body, streamBufferBytes)
	var usage model.Usage
	var sawUsage, sawDone, clientGone bool
	var finished, failed bool // the model ended its answer; the stream said itself that it did not
	var text strings.Builder
	events, reasoningRunes := 0, 0
	var servedModel, provider, responseID, systemFingerprint string
	for {
		line, err := reader.ReadBytes('\n')
		if err != nil && brokenEvent(line) {
			break // the half of an event a cut left: nothing a client can read
		}
		if len(line) > 0 {
			if _, werr := w.Write(line); werr != nil {
				// the customer is gone, or stopped reading past a cut's grace: this line never
				// reached them. Past [DONE] they had the whole answer (Messages and Responses stop
				// reading there), and what a lab writes after it does not make it an abandoned one.
				clientGone = !sawDone
				break
			}
			if flusher != nil {
				flusher.Flush()
			}
			trimmed := bytes.TrimSpace(line)
			if bytes.HasPrefix(trimmed, []byte("data:")) {
				payload := bytes.TrimSpace(bytes.TrimPrefix(trimmed, []byte("data:")))
				if bytes.Equal(payload, []byte("[DONE]")) {
					sawDone = true
				} else if len(payload) > 0 {
					if parsed, ok := ParseUsage(upstream.UsageFormat, payload); ok {
						if sawUsage {
							parsed = widerUsage(usage, parsed)
						}
						usage, sawUsage = parsed, true
					}
					var event struct {
						ID                string          `json:"id"`
						Model             string          `json:"model"`
						Provider          string          `json:"provider"`
						SystemFingerprint string          `json:"system_fingerprint"`
						Error             json.RawMessage `json:"error"`
						Choices           []struct {
							FinishReason json.RawMessage `json:"finish_reason"`
							Delta        struct {
								Content          string          `json:"content"`
								ReasoningContent json.RawMessage `json:"reasoning_content"`
								Reasoning        json.RawMessage `json:"reasoning"`
								ToolCalls        []struct {
									Function struct {
										Name      string `json:"name"`
										Arguments string `json:"arguments"`
									} `json:"function"`
								} `json:"tool_calls"`
							} `json:"delta"`
						} `json:"choices"`
					}
					if json.Unmarshal(payload, &event) == nil {
						if event.Model != "" {
							servedModel = event.Model
						}
						if event.Provider != "" {
							provider = event.Provider
						}
						if event.ID != "" && responseID == "" {
							responseID = boundedID(event.ID)
						}
						if event.SystemFingerprint != "" {
							systemFingerprint = boundedID(event.SystemFingerprint)
						}
						failed = failed || named(event.Error)
						if len(event.Choices) > 0 {
							finished = finished || textOf(event.Choices[0].FinishReason) != ""
							delta := event.Choices[0].Delta
							// labs name it one way or the other, some both for compatibility: once
							reasoning := textOf(delta.ReasoningContent)
							if reasoning == "" {
								reasoning = textOf(delta.Reasoning)
							}
							// a tool call is output the host wrote and bills, as its text and its reasoning are
							called := 0
							for _, call := range delta.ToolCalls {
								called += utf8.RuneCountInString(call.Function.Name) + utf8.RuneCountInString(call.Function.Arguments)
							}
							text.WriteString(delta.Content)
							if delta.Content != "" || reasoning != "" || called > 0 {
								events++
								reasoningRunes += utf8.RuneCountInString(reasoning) + called
							}
						}
					}
				}
			}
		}
		if err != nil {
			break
		}
	}
	if !sawDone && !finished && !failed && !clientGone && !customerLeft(response) {
		s.settings.Logger.Printf("request=%s model=%s upstream=%s answer ended before its end: the client is told", requestID, route.ModelID, upstream.Name)
		writeStreamCut(w)
	}
	// A shutdown cut it, whatever the customer did meanwhile (one who stopped reading fails a write
	// on the cut's grace): what reached the customer is what is charged, an estimate (the receipt
	// says so), never the reserved maximum.
	cut := !sawDone && s.cutCtx.Err() != nil
	var actual int64
	var exact bool
	if cut {
		usage = relayedUsage(promptEstimate, events, utf8.RuneCountInString(text.String())+reasoningRunes, info.MaxOutputTokens)
		outcome := model.SettlementSucceeded
		if usage.TotalTokens > 0 {
			maximum, _ := pricing.MaximumScaled(info, queue, percent)
			if charged, err := pricing.ActualScaled(usage, queue, percent); err == nil {
				actual = min(charged, maximum)
			} else {
				// no price for the estimate: the contract's rule for missing usage applies
				actual, usage, outcome = maximum, model.Usage{}, model.SettlementUsageMissing
			}
		}
		settle(actual, usage, outcome)
		s.settings.Logger.Printf("request=%s model=%s upstream=%s cut at shutdown after %d events, charged %d for an estimated %d+%d tokens",
			requestID, route.ModelID, upstream.Name, events, actual, usage.PromptTokens, usage.CompletionTokens)
	} else {
		var billed model.Usage
		var outcome model.SettlementOutcome
		exact = sawUsage && sawDone && !clientGone
		var beyond bool
		actual, billed, outcome, beyond = s.charge(pricing, queue, info, percent, usage, exact, held)
		if beyond {
			s.noteBeyondHold(route, upstream, pricing, queue, percent, info, usage, actual, requestID, account)
		}
		exact = outcome == model.SettlementSucceeded
		settle(actual, billed, outcome)
	}
	receipt.ServedModel, receipt.Provider = servedModel, provider
	receipt.UpstreamResponseID, receipt.UpstreamSystemFingerprint = responseID, systemFingerprint
	receipt.ResponseSHA256 = receipt.Digest([]byte(text.String()))
	receipt.PromptTokens, receipt.CompletionTokens, receipt.CachedTokens = usage.PromptTokens, usage.CompletionTokens, usage.CachedTokens
	receipt.UsageExact, receipt.PriceMicrousd = exact, actual
	if document, err := s.settings.Signer.RouteReceipt(receipt, s.settings.Now()); err == nil {
		s.settings.Receipts.Put(requestID, document)
	}
	s.settings.Logger.Printf("request=%s model=%s upstream=%s status=200 stream=true prompt=%d completion=%d exact=%t charge=%d ms=%d",
		requestID, route.ModelID, upstream.Name, usage.PromptTokens, usage.CompletionTokens, exact, actual, s.settings.Now().Sub(started).Milliseconds())
	return cut
}

// textOf reads a JSON string; anything else (absent, null, an object) holds no text.
func textOf(raw json.RawMessage) string {
	var text string
	if len(raw) == 0 || json.Unmarshal(raw, &text) != nil {
		return ""
	}
	return text
}

// publicDocumentPath is true for the signed documents anyone may read from any origin.
func publicDocumentPath(path string) bool {
	return path == "/.well-known/proof-of-edition" || path == imageManifestPath || path == AttestationPath || path == EncryptionMetadataPath || path == "/v1/models" || strings.HasPrefix(path, "/v1/receipts/")
}

// boundedID keeps an upstream identifier printable and short enough for a receipt.
func boundedID(value string) string {
	if len(value) > 128 {
		value = value[:128]
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return value
}

// heldWholeFor is how long an account is held at a token a byte after a host counted its prompt beyond the hold.
const heldWholeFor = 24 * time.Hour

// heldWhole remembers, per account, until when its prompts are held at the most they can be counted at. It lives
// in this instance's memory: the other instance learns it at its own first such answer.
type heldWhole struct {
	mu    sync.Mutex
	until map[string]time.Time
}

func (h *heldWhole) set(account string, until time.Time) {
	if account == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.until == nil {
		h.until = make(map[string]time.Time)
	}
	h.until[account] = until
}

func (h *heldWhole) is(account string, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	until, held := h.until[account]
	if held && !now.Before(until) {
		delete(h.until, account)
		return false
	}
	return held
}

// customerKey carries, in the context a call to a host runs under, the context of the customer who asked.
type customerKey struct{}

// customerOf is the customer's own context: it ends when the customer leaves. A context that carries none is its own.
func customerOf(ctx context.Context) context.Context {
	if customer, ok := ctx.Value(customerKey{}).(context.Context); ok {
		return customer
	}
	return ctx
}

// left is true once nobody waits for the request any more: its customer left, or its context ended.
func left(ctx context.Context) bool {
	return ctx.Err() != nil || customerOf(ctx).Err() != nil
}

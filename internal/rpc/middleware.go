package rpc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"sort"
	"strings"
	"time"

	"slot-sniper/internal/authz"
	"slot-sniper/internal/transport"
)

// Authorizer is the slice of authz.Authorizer middleware needs:
// WhoIs peer -> Principal resolution and the coarse pre-decode
// op-class check. *authz.Authorizer satisfies it. Middleware does
// not trust it blindly: the route's explicit AllowedClasses, the
// hard agent ceiling, principal shape, peer/principal NodeID
// equality, and principal-class/WhoIs-tag-shape agreement are all
// re-checked here, so a miswired or future Authorizer cannot widen
// access on its own — in particular a Resolve that mints owner
// for a tagged agent/executor peer is refused here even though
// every class-based gate downstream would then pass.
type Authorizer interface {
	Resolve(peer transport.PeerIdentity) (authz.Principal, error)
	AuthorizeClass(p authz.Principal, op authz.Op) error
}

// Dependencies wires the middleware pipeline. WhoIs and Authorizer
// are required (explicit wiring, no nil-means-allow); Logger is
// optional and defaults to discard. Log records carry request_id,
// route pattern/op, and error category only — never peer identity
// fields, bodies, or idempotency keys.
type Dependencies struct {
	WhoIs      transport.WhoIsResolver
	Authorizer Authorizer
	Logger     *slog.Logger
}

// Idempotency is the per-request idempotency metadata middleware
// computes for the handler's in-transaction replay check (§2.4
// step 6). Middleware never replays or stores anything itself:
// replay must be atomic with the effect and ordered after
// in-tx principal/account re-verification (R4-6), which only the
// handler's store transaction can do. What middleware guarantees
// is the metadata shape: Endpoint is the exact route Pattern,
// PrincipalID is principal.NodeID for executors and principal.ID
// otherwise, RequestHash is sha256Hex(Pattern + "\n" + rawBody),
// and Cacheable is the route's CacheableResponse — false means the
// handler must never insert into idempotency_keys for this route.
type Idempotency struct {
	Key         string
	Endpoint    string
	PrincipalID string
	RequestHash string
	Required    bool
	Cacheable   bool
}

// Present reports whether the request carried an Idempotency-Key
// (only possible on RequireIdempotencyKey routes; middleware
// rejects the header elsewhere).
func (i Idempotency) Present() bool { return i.Key != "" }

// requestState is everything middleware established, carried in
// the request context for the handler.
type requestState struct {
	requestID string
	principal authz.Principal
	route     Route
	params    map[string]string
	rawBody   []byte
	idem      Idempotency
}

type contextKey struct{}

// stateFromContext returns the middleware state, or nil when the
// handler was reached without middleware (a wiring bug handlers
// must fail closed on — every accessor below reports absence).
func stateFromContext(ctx context.Context) *requestState {
	state, _ := ctx.Value(contextKey{}).(*requestState)
	return state
}

// RequestIDFromContext returns the server-generated request ID
// (also the X-Request-ID response header and APIError request_id).
// Client-supplied request IDs are ignored, never echoed.
func RequestIDFromContext(ctx context.Context) (string, bool) {
	state := stateFromContext(ctx)
	if state == nil {
		return "", false
	}
	return state.requestID, true
}

// PrincipalFromContext returns the WhoIs-resolved principal. Its
// NodeID is the only lease/idempotency identity a handler may use;
// identity fields in the request body must be ignored. Slice
// fields are copies.
func PrincipalFromContext(ctx context.Context) (authz.Principal, bool) {
	state := stateFromContext(ctx)
	if state == nil {
		return authz.Principal{}, false
	}
	principal := state.principal
	principal.Accounts = append([]string(nil), principal.Accounts...)
	principal.Providers = append([]string(nil), principal.Providers...)
	return principal, true
}

// RouteFromContext returns the matched route-table row.
func RouteFromContext(ctx context.Context) (Route, bool) {
	state := stateFromContext(ctx)
	if state == nil {
		return Route{}, false
	}
	route := state.route
	route.AllowedClasses = append([]authz.PrincipalClass(nil), route.AllowedClasses...)
	return route, true
}

// PathParam returns one {param} value from the matched template,
// e.g. PathParam(ctx, "run_id").
func PathParam(ctx context.Context, name string) (string, bool) {
	state := stateFromContext(ctx)
	if state == nil {
		return "", false
	}
	value, ok := state.params[name]
	return value, ok
}

// RawBodyFromContext returns a copy of the bounded, validated
// single-JSON-object request body (empty for GET). Handlers
// StrictDecodeJSON it into their DTO before any fine-grained
// account/lease authorization or idempotency replay (§2.4 steps
// 5-6).
func RawBodyFromContext(ctx context.Context) ([]byte, bool) {
	state := stateFromContext(ctx)
	if state == nil {
		return nil, false
	}
	return append([]byte(nil), state.rawBody...), true
}

// IdempotencyFromContext returns the idempotency metadata for the
// handler's in-tx replay check. See Idempotency.
func IdempotencyFromContext(ctx context.Context) (Idempotency, bool) {
	state := stateFromContext(ctx)
	if state == nil {
		return Idempotency{}, false
	}
	return state.idem, true
}

// mux is the route-table dispatcher: every request runs the full
// middleware pipeline, then the handler registered for the exact
// matched Pattern.
type mux struct {
	deps     Dependencies
	handlers map[string]http.Handler
}

// NewMux builds the RPC dispatcher. handlers is keyed by
// Route.Pattern() and must cover exactly the 43 routes — a missing
// handler is an unwired seam and an unknown key is a typo that
// would otherwise silently never run; both are construction
// errors, not runtime 501s. Handlers themselves are T2.4b.
func NewMux(deps Dependencies, handlers map[string]http.Handler) (http.Handler, error) {
	if deps.WhoIs == nil {
		return nil, fmt.Errorf("rpc: WhoIs resolver is required")
	}
	if deps.Authorizer == nil {
		return nil, fmt.Errorf("rpc: Authorizer is required")
	}
	if deps.Logger == nil {
		deps.Logger = slog.New(slog.DiscardHandler)
	}
	known := make(map[string]bool, len(routeTable))
	var missing []string
	for _, route := range routeTable {
		pattern := route.Pattern()
		known[pattern] = true
		if handlers[pattern] == nil {
			missing = append(missing, pattern)
		}
	}
	var unknown []string
	for pattern := range handlers {
		if !known[pattern] {
			unknown = append(unknown, pattern)
		}
	}
	sort.Strings(missing)
	sort.Strings(unknown)
	if len(missing) > 0 || len(unknown) > 0 {
		return nil, fmt.Errorf("rpc: handlers must cover exactly the %d routes (missing: %s; unknown: %s)",
			len(routeTable), strings.Join(missing, ", "), strings.Join(unknown, ", "))
	}
	copied := make(map[string]http.Handler, len(handlers))
	for pattern, handler := range handlers {
		copied[pattern] = handler
	}
	return &mux{deps: deps, handlers: copied}, nil
}

// trackingWriter records whether a response has started, so panic
// recovery never writes a second status line over a partial
// handler response.
type trackingWriter struct {
	http.ResponseWriter
	wroteHeader bool
	status      int
}

func (w *trackingWriter) WriteHeader(status int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *trackingWriter) Write(payload []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(payload)
}

// Flush passes through when the underlying writer supports it, so
// wrapping does not silently strip streaming capability.
func (w *trackingWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		if !w.wroteHeader {
			w.WriteHeader(http.StatusOK)
		}
		flusher.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *trackingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// ServeHTTP is the §2.4 middleware pipeline, in exact order. The
// load-bearing property: coarse authorization (steps 2-4) completes
// before the body is read or decoded (step 5), and idempotency
// metadata is computed only after the body validates — replay
// itself stays in the handler tx (step 6).
func (m *mux) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	requestID, err := newRequestID()
	tracked := &trackingWriter{ResponseWriter: w}
	if err != nil {
		m.deps.Logger.Error("rpc: request id generation failed")
		writeAPIError(tracked, http.StatusInternalServerError, CodeInternal, "internal error", "")
		return
	}
	tracked.Header().Set("X-Request-ID", requestID)

	// Step 1: Recover. A handler panic becomes a 500 envelope if
	// no response bytes have gone out; if they have, the partial
	// response stands and only the log records the panic.
	defer func() {
		recovered := recover()
		if recovered == nil {
			return
		}
		if errors.Is(asError(recovered), http.ErrAbortHandler) {
			panic(recovered)
		}
		m.deps.Logger.Error("rpc: handler panic recovered",
			slog.String("request_id", requestID),
			slog.String("method", r.Method),
			slog.Bool("response_started", tracked.wroteHeader))
		if !tracked.wroteHeader {
			writeAPIError(tracked, http.StatusInternalServerError, CodeInternal, "internal error", requestID)
		}
	}()

	// Step 1 (cont.): body limit wrap. MaxBytesReader only wraps;
	// nothing is read until after authorization below.
	if r.Body != nil {
		r.Body = http.MaxBytesReader(tracked, r.Body, MaxBodyBytes)
		defer r.Body.Close()
	}

	// Step 2: WhoIs. Any failure is 401 — an unattributable peer
	// gets no further distinction, and no route-existence oracle.
	peer, err := m.deps.WhoIs.WhoIs(r.Context(), r.RemoteAddr)
	if err != nil || peer.NodeID == "" {
		writeAPIError(tracked, http.StatusUnauthorized, CodeUnauthorized, "unauthorized", requestID)
		return
	}

	// Step 3: ResolvePrincipal. Unknown/revoked is 403; a
	// non-sentinel error is an infrastructure failure (e.g. the
	// executors lookup is down) and is 503, still fail-closed.
	principal, err := m.deps.Authorizer.Resolve(peer)
	if err != nil {
		if isAuthzSentinel(err) {
			writeAPIError(tracked, http.StatusForbidden, CodeForbidden, "forbidden", requestID)
		} else {
			m.deps.Logger.Error("rpc: principal resolution failed",
				slog.String("request_id", requestID))
			writeAPIError(tracked, http.StatusServiceUnavailable, CodeUnavailable, "service unavailable", requestID)
		}
		return
	}
	// Principal shape re-check: a Resolve that returns a revoked,
	// classless, or differently-bound principal with a nil error
	// is a bug, and bugs fail closed. Differently-bound includes
	// class/tag-shape disagreement: the class must be the one the
	// WhoIs identity shape (§1.5/§1.6) can mint, so a miswired
	// Resolve returning owner for a tag:p-ss-agent-ctl or
	// tag:p-ss-exec peer dies here instead of sailing through the
	// route classes and around the agent ceiling.
	if principal.Revoked || principal.ID == "" || principal.NodeID != peer.NodeID || !principal.Class.Valid() ||
		!classMatchesPeerShape(principal.Class, peer) {
		writeAPIError(tracked, http.StatusForbidden, CodeForbidden, "forbidden", requestID)
		return
	}

	// Step 4a: route match. Unlisted path/method is default-deny
	// 404, reached only by an authenticated, resolved principal.
	route, params, ok := matchRoute(r.Method, r.URL.Path)
	if !ok {
		writeAPIError(tracked, http.StatusNotFound, CodeNotFound, "not found", requestID)
		return
	}

	// Step 4b: AuthorizeOpClass + route classes + agent ceiling,
	// BEFORE body read/decode. All three must allow the call.
	if principal.Class == authz.PrincipalClassAgent && !AgentCeilingAllows(route.Op) {
		writeAPIError(tracked, http.StatusForbidden, CodeForbidden, "forbidden", requestID)
		return
	}
	if !route.AllowsClass(principal.Class) {
		writeAPIError(tracked, http.StatusForbidden, CodeForbidden, "forbidden", requestID)
		return
	}
	if err := m.deps.Authorizer.AuthorizeClass(principal, route.Op); err != nil {
		if isAuthzSentinel(err) {
			writeAPIError(tracked, http.StatusForbidden, CodeForbidden, "forbidden", requestID)
		} else {
			m.deps.Logger.Error("rpc: op authorization failed",
				slog.String("request_id", requestID),
				slog.String("route", route.Pattern()))
			writeAPIError(tracked, http.StatusInternalServerError, CodeInternal, "internal error", requestID)
		}
		return
	}

	// Step 4c (G1): pull responders must also present the scoped
	// bearer (hash-only config, dual-slot rotation). Checked
	// before body read; bearer never logged. A bearer presented
	// by any other class is refused rather than ignored.
	if !validGateBearer(principal, r.Header.Values("Authorization"), time.Now().UnixMilli()) {
		writeAPIError(tracked, http.StatusForbidden, CodeForbidden, "forbidden", requestID)
		return
	}

	// Step 5a: content type. POST routes take exactly one JSON
	// object; GET routes take no body at all.
	if route.Method == http.MethodPost {
		if !isJSONContentType(r.Header.Get("Content-Type")) {
			writeAPIError(tracked, http.StatusBadRequest, CodeBadRequest, "Content-Type must be application/json", requestID)
			return
		}
	}

	// Step 5b: bounded body read (413 over 1 MiB). A declared
	// Content-Length over the cap is refused without reading.
	if r.ContentLength > MaxBodyBytes {
		writeAPIError(tracked, http.StatusRequestEntityTooLarge, CodePayloadTooLarge, "request body too large", requestID)
		return
	}
	var rawBody []byte
	if r.Body != nil {
		rawBody, err = io.ReadAll(r.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeAPIError(tracked, http.StatusRequestEntityTooLarge, CodePayloadTooLarge, "request body too large", requestID)
			} else {
				writeAPIError(tracked, http.StatusBadRequest, CodeBadRequest, "request body could not be read", requestID)
			}
			return
		}
	}

	// Step 5c: strict decode validation. POST bodies must be a
	// single JSON object with no duplicate keys; GET bodies must
	// be empty. DTO field validation is the handler's
	// StrictDecodeJSON call on this same raw body.
	if route.Method == http.MethodPost {
		if err := ValidateJSONObject(rawBody); err != nil {
			writeAPIError(tracked, http.StatusBadRequest, CodeInvalidJSON, "request body must be a single JSON object", requestID)
			return
		}
	} else if len(strings.TrimSpace(string(rawBody))) > 0 {
		writeAPIError(tracked, http.StatusBadRequest, CodeBadRequest, "GET routes take no request body", requestID)
		return
	}

	// Step 5d: Idempotency-Key presence/format, after body
	// validation (§2.4 decode before idempotency). A key on a
	// route that does not require one is rejected rather than
	// ignored: silently dropping it would let a caller believe a
	// non-cacheable response (raw pause token, lease grant) is
	// replay-protected when it is not.
	idem, err := extractIdempotency(route, principal, r.Header.Values("Idempotency-Key"), rawBody)
	if err != nil {
		var idemErr *idempotencyError
		if errors.As(err, &idemErr) {
			writeAPIError(tracked, http.StatusBadRequest, idemErr.code, idemErr.message, requestID)
		} else {
			writeAPIError(tracked, http.StatusBadRequest, CodeBadRequest, "invalid Idempotency-Key", requestID)
		}
		return
	}

	// Step 6: dispatch. Fine-grained account/lease authz,
	// idempotency replay, state preconditions, and the effect
	// itself are the handler's single store transaction, in that
	// order (R4-6).
	state := &requestState{
		requestID: requestID,
		principal: principal,
		route:     route,
		params:    params,
		rawBody:   rawBody,
		idem:      idem,
	}
	handler := m.handlers[route.Pattern()]
	if handler == nil {
		// Unreachable while NewMux validates coverage; fail
		// closed rather than panic if that ever changes.
		writeAPIError(tracked, http.StatusInternalServerError, CodeInternal, "internal error", requestID)
		return
	}
	handler.ServeHTTP(tracked, r.WithContext(context.WithValue(r.Context(), contextKey{}, state)))
}

// idempotencyError carries the stable code for a key failure.
type idempotencyError struct {
	code    string
	message string
}

func (e *idempotencyError) Error() string { return e.message }

// extractIdempotency validates the Idempotency-Key header against
// the route policy and computes the scoped metadata. Key format:
// 1-128 visible ASCII characters, no spaces — UUIDv4/v5
// derivations and owner --idem-key overrides both fit; anything
// else (controls, whitespace, overlong) is rejected so the key is
// always safe as a DB scope component and log-adjacent identifier.
func extractIdempotency(route Route, principal authz.Principal, values []string, rawBody []byte) (Idempotency, error) {
	idem := Idempotency{
		Endpoint:  route.Pattern(),
		Required:  route.RequireIdempotencyKey,
		Cacheable: route.CacheableResponse,
	}
	if principal.Class == authz.PrincipalClassExecutor {
		idem.PrincipalID = principal.NodeID
	} else {
		idem.PrincipalID = principal.ID
	}
	if len(values) > 1 {
		return Idempotency{}, &idempotencyError{CodeBadRequest, "multiple Idempotency-Key headers"}
	}
	key := ""
	if len(values) == 1 {
		key = values[0]
	}
	if key == "" {
		if route.RequireIdempotencyKey {
			return Idempotency{}, &idempotencyError{CodeIdempotencyKeyRequired, "Idempotency-Key header is required"}
		}
		return idem, nil
	}
	if !route.RequireIdempotencyKey {
		return Idempotency{}, &idempotencyError{CodeIdempotencyKeyForbidden, "Idempotency-Key is not accepted on this route"}
	}
	if !validIdempotencyKey(key) {
		return Idempotency{}, &idempotencyError{CodeBadRequest, "Idempotency-Key header is malformed"}
	}
	idem.Key = key
	sum := sha256.Sum256(append([]byte(route.Pattern()+"\n"), rawBody...))
	idem.RequestHash = hex.EncodeToString(sum[:])
	return idem, nil
}

func validIdempotencyKey(key string) bool {
	if len(key) == 0 || len(key) > 128 {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e {
			return false
		}
	}
	return true
}

// isJSONContentType accepts application/json with an optional
// utf-8 charset parameter, case-insensitively. Any other media
// type or parameter is rejected: the codec is JSON-only and
// silent transcoding assumptions fail closed.
func isJSONContentType(value string) bool {
	mediaType, params, err := mime.ParseMediaType(value)
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return false
	}
	for name, param := range params {
		if !strings.EqualFold(name, "charset") || !strings.EqualFold(param, "utf-8") {
			return false
		}
	}
	return true
}

// classMatchesPeerShape reports whether class is the principal
// class peer's WhoIs identity shape can mint, mirroring
// authz.Authorizer.Resolve exactly so honest resolution is
// unchanged: owner is an untagged user device with a login,
// executor carries tag:p-ss-exec (and not tag:p-ss-agent-ctl), agent
// carries tag:p-ss-agent-ctl (and not tag:p-ss-exec). The peer is
// normalized first (O9), so a tagged node — whose login is
// blanked — and the literal "tagged-devices" login can never
// satisfy the owner shape. A peer carrying both class tags
// matches no class and fails closed for every Resolve result.
func classMatchesPeerShape(class authz.PrincipalClass, peer transport.PeerIdentity) bool {
	peer = transport.NormalizePeerIdentity(peer)
	switch class {
	case authz.PrincipalClassOwner:
		return len(peer.Tags) == 0 && peer.UserLogin != ""
	case authz.PrincipalClassExecutor:
		return peer.HasTag(transport.TagExec) && !peer.HasTag(transport.TagAgentCtl) && !peer.HasTag(transport.TagGateResponder)
	case authz.PrincipalClassAgent:
		return peer.HasTag(transport.TagAgentCtl) && !peer.HasTag(transport.TagExec) && !peer.HasTag(transport.TagGateResponder)
	case authz.PrincipalClassGateResponder:
		return peer.HasTag(transport.TagGateResponder) && !peer.HasTag(transport.TagExec) && !peer.HasTag(transport.TagAgentCtl)
	default:
		return false
	}
}

// validGateBearer enforces the G1 pull bearer: exactly one
// "Bearer <token>" header whose SHA-256 matches the principal's
// current hash, or the previous hash before its expiry (<=24h
// rotation window enforced at enrollment/config review).
// Non-responder principals must present no Authorization header.
func validGateBearer(p authz.Principal, values []string, nowMS int64) bool {
	if p.Class != authz.PrincipalClassGateResponder {
		return len(values) == 0
	}
	if len(values) != 1 {
		return false
	}
	token, ok := strings.CutPrefix(values[0], "Bearer ")
	if !ok || token == "" || strings.ContainsAny(token, " \t\r\n") {
		return false
	}
	sum := sha256.Sum256([]byte(token))
	got := hex.EncodeToString(sum[:])
	if p.BearerSHA256 != "" && subtle.ConstantTimeCompare([]byte(got), []byte(p.BearerSHA256)) == 1 {
		return true
	}
	if p.BearerPrevSHA256 != "" && p.BearerPrevExpiresMS > nowMS &&
		subtle.ConstantTimeCompare([]byte(got), []byte(p.BearerPrevSHA256)) == 1 {
		return true
	}
	return false
}

// isAuthzSentinel reports whether err is one of the authz denial
// categories (403) as opposed to an infrastructure failure.
func isAuthzSentinel(err error) bool {
	return errors.Is(err, authz.ErrUnknownPrincipal) ||
		errors.Is(err, authz.ErrPrincipalRevoked) ||
		errors.Is(err, authz.ErrOpForbidden) ||
		errors.Is(err, authz.ErrAccountForbidden)
}

// newRequestID returns 128 bits of crypto/rand as hex. Request
// IDs are server-generated only; a client-supplied ID is never
// trusted into logs or error envelopes.
func newRequestID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func asError(recovered any) error {
	err, _ := recovered.(error)
	return err
}

package rpc_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"slot-sniper/internal/authz"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/rpc"
	"slot-sniper/internal/transport"
)

// capture records what a handler observed from the context.
type capture struct {
	principal authz.Principal
	route     rpc.Route
	idem      rpc.Idempotency
	rawBody   []byte
	params    map[string]string
	requestID string
	calls     int
}

// captureMux builds a mux whose every handler records context into
// cap and returns 200.
func captureMux(t *testing.T, deps rpc.Dependencies, cap *capture) http.Handler {
	t.Helper()
	handlers := make(map[string]http.Handler)
	for _, route := range rpc.RouteTable() {
		handlers[route.Pattern()] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cap.calls++
			cap.principal, _ = rpc.PrincipalFromContext(r.Context())
			cap.route, _ = rpc.RouteFromContext(r.Context())
			cap.idem, _ = rpc.IdempotencyFromContext(r.Context())
			cap.rawBody, _ = rpc.RawBodyFromContext(r.Context())
			cap.requestID, _ = rpc.RequestIDFromContext(r.Context())
			cap.params = make(map[string]string)
			for _, name := range []string{"run_id", "approval_id", "pause_id"} {
				if value, ok := rpc.PathParam(r.Context(), name); ok {
					cap.params[name] = value
				}
			}
			w.WriteHeader(http.StatusOK)
		})
	}
	mux, err := rpc.NewMux(deps, handlers)
	if err != nil {
		t.Fatalf("NewMux: %v", err)
	}
	return mux
}

func realDeps(t *testing.T) rpc.Dependencies {
	t.Helper()
	return rpc.Dependencies{WhoIs: testWhoIs(), Authorizer: testAuthorizer(t)}
}

func doRequest(mux http.Handler, method, path, caller, body string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = callerAddrs[caller]
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, req)
	return recorder
}

func errorCode(t *testing.T, recorder *httptest.ResponseRecorder) string {
	t.Helper()
	var body rpc.APIError
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("error body is not APIError envelope: %v (%s)", err, recorder.Body.String())
	}
	return body.Error.Code
}

// TestMiddlewareAuthzBeforeDecode is the B4 order proof: a
// disallowed class gets 403 even when the body is malformed,
// oversized, wrong content type, and missing its idempotency key —
// decode outcomes must never pre-empt or leak past authorization.
func TestMiddlewareAuthzBeforeDecode(t *testing.T) {
	cap := &capture{}
	mux := captureMux(t, realDeps(t), cap)
	oversized := `{"pad":"` + strings.Repeat("x", rpc.MaxBodyBytes) + `"}`
	cases := []struct {
		name       string
		method     string
		path       string
		caller     string
		body       string
		headers    map[string]string
		wantStatus int
		wantCode   string
	}{
		{"agent malformed owner route", "POST", "/v1/watches/upsert", "agent_ctl", `{not json`, nil, 403, rpc.CodeForbidden},
		{"agent oversized executor route", "POST", "/v1/runs/complete", "agent_ctl", oversized, nil, 403, rpc.CodeForbidden},
		{"executor malformed owner route", "POST", "/v1/policy/apply", "executor", `{`, nil, 403, rpc.CodeForbidden},
		{"owner malformed executor route", "POST", "/v1/leases/claim-poll", "owner", `{`, nil, 403, rpc.CodeForbidden},
		{"unauthenticated malformed", "POST", "/v1/watches/upsert", "unauthenticated", `{`, nil, 401, rpc.CodeUnauthorized},
		{"revoked malformed", "POST", "/v1/runs/complete", "revoked", `{`, nil, 403, rpc.CodeForbidden},
		{"agent wrong content type owner route", "POST", "/v1/watches/pause", "agent_ctl", `{}`, map[string]string{"Content-Type": "text/plain"}, 403, rpc.CodeForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := doRequest(mux, tc.method, tc.path, tc.caller, tc.body, tc.headers)
			if recorder.Code != tc.wantStatus {
				t.Errorf("status %d, want %d", recorder.Code, tc.wantStatus)
			}
			if code := errorCode(t, recorder); code != tc.wantCode {
				t.Errorf("code %q, want %q", code, tc.wantCode)
			}
		})
	}
	if cap.calls != 0 {
		t.Errorf("handler ran %d times on denied requests", cap.calls)
	}
}

// permissiveAuthorizer allows every op for a fixed principal: the
// widened/miswired authorizer the middleware ceiling must survive.
type permissiveAuthorizer struct {
	principal authz.Principal
}

func (p permissiveAuthorizer) Resolve(peer transport.PeerIdentity) (authz.Principal, error) {
	principal := p.principal
	principal.NodeID = peer.NodeID
	return principal, nil
}

func (p permissiveAuthorizer) AuthorizeClass(authz.Principal, authz.Op) error { return nil }

// TestMiddlewareAgentCeilingIndependentOfAuthorizer: even if
// AuthorizeClass allows everything, agent_ctl reaches only the
// four ceiling GETs (route classes + middleware ceiling), and an
// executor-shaped permissive authorizer cannot mint owner access
// because route AllowedClasses still gate.
func TestMiddlewareAgentCeilingIndependentOfAuthorizer(t *testing.T) {
	agentDeps := rpc.Dependencies{
		WhoIs:      testWhoIs(),
		Authorizer: permissiveAuthorizer{principal: authz.Principal{ID: "agent-1", Class: authz.PrincipalClassAgent}},
	}
	cap := &capture{}
	mux := captureMux(t, agentDeps, cap)
	for _, route := range rpc.RouteTable() {
		recorder := httptest.NewRecorder()
		mux.ServeHTTP(recorder, validRequest(route, "agent_ctl"))
		want := http.StatusForbidden
		if rpc.AgentCeilingAllows(route.Op) {
			want = http.StatusOK
		}
		if recorder.Code != want {
			t.Errorf("permissive authorizer, agent on %s: status %d, want %d", route.Pattern(), recorder.Code, want)
		}
	}

	execDeps := rpc.Dependencies{
		WhoIs:      testWhoIs(),
		Authorizer: permissiveAuthorizer{principal: authz.Principal{ID: "exec-1", Class: authz.PrincipalClassExecutor}},
	}
	mux = captureMux(t, execDeps, &capture{})
	recorder := doRequest(mux, "POST", "/v1/policy/apply", "executor", `{}`, map[string]string{
		"Content-Type": "application/json", "Idempotency-Key": "k1",
	})
	if recorder.Code != http.StatusForbidden {
		t.Errorf("permissive authorizer, executor on owner route: status %d, want 403", recorder.Code)
	}
}

// TestMiddlewareDecodeValidation covers step 5 for an authorized
// caller: single JSON object, duplicate keys, size cap boundary,
// content type, GET body.
func TestMiddlewareDecodeValidation(t *testing.T) {
	cap := &capture{}
	mux := captureMux(t, realDeps(t), cap)
	jsonHeader := map[string]string{"Content-Type": "application/json", "Idempotency-Key": "k1"}
	cases := []struct {
		name       string
		method     string
		path       string
		caller     string
		body       string
		headers    map[string]string
		wantStatus int
		wantCode   string
	}{
		{"malformed", "POST", "/v1/watches/upsert", "owner", `{`, jsonHeader, 400, rpc.CodeInvalidJSON},
		{"empty body", "POST", "/v1/watches/upsert", "owner", ``, jsonHeader, 400, rpc.CodeInvalidJSON},
		{"array top level", "POST", "/v1/watches/upsert", "owner", `[1,2]`, jsonHeader, 400, rpc.CodeInvalidJSON},
		{"scalar top level", "POST", "/v1/watches/upsert", "owner", `"x"`, jsonHeader, 400, rpc.CodeInvalidJSON},
		{"trailing object", "POST", "/v1/watches/upsert", "owner", `{} {}`, jsonHeader, 400, rpc.CodeInvalidJSON},
		{"trailing garbage", "POST", "/v1/watches/upsert", "owner", `{} x`, jsonHeader, 400, rpc.CodeInvalidJSON},
		{"duplicate key", "POST", "/v1/watches/upsert", "owner", `{"account_id":"a","account_id":"b"}`, jsonHeader, 400, rpc.CodeInvalidJSON},
		{"nested duplicate key", "POST", "/v1/watches/upsert", "owner", `{"spec":{"id":"a","id":"b"}}`, jsonHeader, 400, rpc.CodeInvalidJSON},
		{"wrong content type", "POST", "/v1/watches/upsert", "owner", `{}`, map[string]string{"Content-Type": "text/plain", "Idempotency-Key": "k1"}, 400, rpc.CodeBadRequest},
		{"missing content type", "POST", "/v1/watches/upsert", "owner", `{}`, map[string]string{"Idempotency-Key": "k1"}, 400, rpc.CodeBadRequest},
		{"charset utf-8 ok", "POST", "/v1/watches/upsert", "owner", `{}`, map[string]string{"Content-Type": "application/json; charset=utf-8", "Idempotency-Key": "k1"}, 200, ""},
		{"charset latin1 rejected", "POST", "/v1/watches/upsert", "owner", `{}`, map[string]string{"Content-Type": "application/json; charset=latin1", "Idempotency-Key": "k1"}, 400, rpc.CodeBadRequest},
		{"get with body", "GET", "/v1/health", "owner", `{}`, jsonHeader, 400, rpc.CodeBadRequest},
		{"valid object", "POST", "/v1/watches/upsert", "owner", `{"account_id":"acc-1"}`, jsonHeader, 200, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := doRequest(mux, tc.method, tc.path, tc.caller, tc.body, tc.headers)
			if recorder.Code != tc.wantStatus {
				t.Errorf("status %d, want %d (body %s)", recorder.Code, tc.wantStatus, recorder.Body.String())
			}
			if tc.wantCode != "" {
				if code := errorCode(t, recorder); code != tc.wantCode {
					t.Errorf("code %q, want %q", code, tc.wantCode)
				}
			}
		})
	}

	// Size boundary: exactly 1 MiB of valid JSON object passes,
	// one byte over is 413.
	exact := `{"pad":"` + strings.Repeat("x", rpc.MaxBodyBytes-len(`{"pad":""}`)) + `"}`
	if len(exact) != rpc.MaxBodyBytes {
		t.Fatalf("exact body is %d bytes, want %d", len(exact), rpc.MaxBodyBytes)
	}
	if recorder := doRequest(mux, "POST", "/v1/watches/upsert", "owner", exact, jsonHeader); recorder.Code != 200 {
		t.Errorf("exactly-1MiB body: status %d, want 200", recorder.Code)
	}
	over := `{"pad":"` + strings.Repeat("x", rpc.MaxBodyBytes-len(`{"pad":""}`)+1) + `"}`
	recorder := doRequest(mux, "POST", "/v1/watches/upsert", "owner", over, jsonHeader)
	if recorder.Code != http.StatusRequestEntityTooLarge || errorCode(t, recorder) != rpc.CodePayloadTooLarge {
		t.Errorf("over-1MiB body: status %d code %q, want 413 %q", recorder.Code, errorCode(t, recorder), rpc.CodePayloadTooLarge)
	}
}

// TestMiddlewareIdempotencyOrderAndMetadata: decode errors precede
// key errors (§2.4 step 5 before step 6), key policy is exact per
// route, and the metadata handed to the handler tx is scoped and
// hashed exactly as §2.4 specifies.
func TestMiddlewareIdempotencyOrderAndMetadata(t *testing.T) {
	cap := &capture{}
	mux := captureMux(t, realDeps(t), cap)
	jsonOnly := map[string]string{"Content-Type": "application/json"}

	// Malformed body + missing key: decode error wins.
	recorder := doRequest(mux, "POST", "/v1/runs/complete", "executor", `{`, jsonOnly)
	if recorder.Code != 400 || errorCode(t, recorder) != rpc.CodeInvalidJSON {
		t.Errorf("malformed+missing key: %d %q, want 400 %q", recorder.Code, errorCode(t, recorder), rpc.CodeInvalidJSON)
	}
	// Valid body + missing key: key error.
	recorder = doRequest(mux, "POST", "/v1/runs/complete", "executor", `{}`, jsonOnly)
	if recorder.Code != 400 || errorCode(t, recorder) != rpc.CodeIdempotencyKeyRequired {
		t.Errorf("valid+missing key: %d %q, want 400 %q", recorder.Code, errorCode(t, recorder), rpc.CodeIdempotencyKeyRequired)
	}
	// Key on non-cacheable/no-key routes is rejected, never
	// silently dropped (raw token + lease grant protection).
	for _, path := range []string{"/v1/pauses/issue-token", "/v1/pauses/resume"} {
		recorder = doRequest(mux, "POST", path, "owner", `{}`, map[string]string{
			"Content-Type": "application/json", "Idempotency-Key": "k1",
		})
		if recorder.Code != 400 || errorCode(t, recorder) != rpc.CodeIdempotencyKeyForbidden {
			t.Errorf("key on %s: %d %q, want 400 %q", path, recorder.Code, errorCode(t, recorder), rpc.CodeIdempotencyKeyForbidden)
		}
	}
	recorder = doRequest(mux, "POST", "/v1/leases/renew", "executor", `{}`, map[string]string{
		"Content-Type": "application/json", "Idempotency-Key": "k1",
	})
	if recorder.Code != 400 || errorCode(t, recorder) != rpc.CodeIdempotencyKeyForbidden {
		t.Errorf("key on renew: %d %q, want 400 %q", recorder.Code, errorCode(t, recorder), rpc.CodeIdempotencyKeyForbidden)
	}
	recorder = doRequest(mux, "GET", "/v1/health", "agent_ctl", ``, map[string]string{"Idempotency-Key": "k1"})
	if recorder.Code != 400 || errorCode(t, recorder) != rpc.CodeIdempotencyKeyForbidden {
		t.Errorf("key on GET health: %d %q, want 400 %q", recorder.Code, errorCode(t, recorder), rpc.CodeIdempotencyKeyForbidden)
	}
	// Malformed keys: space, overlong, multiple headers.
	for name, headers := range map[string]map[string]string{
		"space in key": {"Content-Type": "application/json", "Idempotency-Key": "a b"},
		"overlong key": {"Content-Type": "application/json", "Idempotency-Key": strings.Repeat("k", 129)},
	} {
		recorder = doRequest(mux, "POST", "/v1/runs/complete", "executor", `{}`, headers)
		if recorder.Code != 400 || errorCode(t, recorder) != rpc.CodeBadRequest {
			t.Errorf("%s: %d %q, want 400 %q", name, recorder.Code, errorCode(t, recorder), rpc.CodeBadRequest)
		}
	}
	req := httptest.NewRequest("POST", "/v1/runs/complete", strings.NewReader(`{}`))
	req.RemoteAddr = callerAddrs["executor"]
	req.Header.Set("Content-Type", "application/json")
	req.Header.Add("Idempotency-Key", "k1")
	req.Header.Add("Idempotency-Key", "k2")
	recorder = httptest.NewRecorder()
	mux.ServeHTTP(recorder, req)
	if recorder.Code != 400 {
		t.Errorf("multiple keys: status %d, want 400", recorder.Code)
	}

	// Metadata: executor scope is NodeID, endpoint is the exact
	// pattern, hash is sha256(pattern + "\n" + rawBody), and a
	// body-supplied node_id is ignored for identity.
	body := `{"node_id":"node-attacker","run_id":"run-1"}`
	recorder = doRequest(mux, "POST", "/v1/runs/complete", "executor", body, map[string]string{
		"Content-Type": "application/json", "Idempotency-Key": "key-complete-1",
	})
	if recorder.Code != 200 {
		t.Fatalf("complete: status %d", recorder.Code)
	}
	sum := sha256.Sum256([]byte("POST /v1/runs/complete\n" + body))
	wantHash := hex.EncodeToString(sum[:])
	if cap.idem.Key != "key-complete-1" || cap.idem.Endpoint != "POST /v1/runs/complete" ||
		cap.idem.PrincipalID != "node-exec-1" || cap.idem.RequestHash != wantHash ||
		!cap.idem.Required || !cap.idem.Cacheable || !cap.idem.Present() {
		t.Errorf("idem metadata = %+v, want key/endpoint/node-exec-1/hash %s/required/cacheable", cap.idem, wantHash)
	}
	if cap.principal.NodeID != "node-exec-1" {
		t.Errorf("principal NodeID = %q, want WhoIs node-exec-1 (body node_id ignored)", cap.principal.NodeID)
	}
	if string(cap.rawBody) != body {
		t.Errorf("raw body = %s, want %s", cap.rawBody, body)
	}

	// Same key, different body: different hash (the handler tx
	// turns this into 409; middleware must not collapse them).
	firstHash := cap.idem.RequestHash
	recorder = doRequest(mux, "POST", "/v1/runs/complete", "executor", `{"run_id":"run-2"}`, map[string]string{
		"Content-Type": "application/json", "Idempotency-Key": "key-complete-1",
	})
	if recorder.Code != 200 || cap.idem.RequestHash == firstHash {
		t.Errorf("same key different body: status %d hash unchanged=%v", recorder.Code, cap.idem.RequestHash == firstHash)
	}

	// Lease grant: key required, never cacheable (R3-4).
	recorder = doRequest(mux, "POST", "/v1/leases/claim-poll", "executor", `{"watch_id":"w1"}`, map[string]string{
		"Content-Type": "application/json", "Idempotency-Key": "key-claim-1",
	})
	if recorder.Code != 200 || !cap.idem.Required || cap.idem.Cacheable {
		t.Errorf("claim-poll idem = %+v status %d, want required non-cacheable 200", cap.idem, recorder.Code)
	}

	// Owner scope is principal.ID, not NodeID.
	recorder = doRequest(mux, "POST", "/v1/watches/pause", "owner", `{"watch_id":"w1"}`, map[string]string{
		"Content-Type": "application/json", "Idempotency-Key": "key-owner-1",
	})
	if recorder.Code != 200 || cap.idem.PrincipalID != "owner-1" {
		t.Errorf("owner idem scope = %q status %d, want owner-1 200", cap.idem.PrincipalID, recorder.Code)
	}
}

// TestCodecStrictDecode: unknown fields and shape errors are
// rejected without echoing caller text; outcome enums decode
// unknown strings to fail-closed sentinels (B13).
func TestCodecStrictDecode(t *testing.T) {
	type outcomeDTO struct {
		Failure domain.FailureKind    `json:"failure"`
		Gate    domain.GateKind       `json:"gate"`
		Verdict domain.ObserveVerdict `json:"verdict"`
		Outcome domain.AgentOutcome   `json:"outcome"`
		RunID   string                `json:"run_id"`
	}
	var dto outcomeDTO
	err := rpc.StrictDecodeJSON([]byte(
		`{"failure":"future_failure","gate":"future_gate","verdict":"future_verdict","outcome":"future_outcome","run_id":"r1"}`), &dto)
	if err != nil {
		t.Fatalf("tolerant outcome decode: %v", err)
	}
	if dto.Failure != domain.FailureUnknown || dto.Gate != domain.GateUnknown ||
		dto.Verdict != domain.ObserveMaybeSiteChanged || dto.Outcome != domain.AgentOutcomeUnknown {
		t.Errorf("unknown outcomes decoded to %+v, want fail-closed sentinels", dto)
	}

	err = rpc.StrictDecodeJSON([]byte(`{"run_id":"r1","surprise_field":"x"}`), &dto)
	if !errors.Is(err, rpc.ErrUnknownField) {
		t.Errorf("unknown field err = %v, want ErrUnknownField", err)
	}
	if err != nil && strings.Contains(err.Error(), "surprise_field") {
		t.Errorf("unknown field error echoes caller field name: %v", err)
	}
	for name, raw := range map[string]string{
		"duplicate":  `{"run_id":"a","run_id":"b"}`,
		"trailing":   `{"run_id":"a"} {}`,
		"array":      `[]`,
		"empty":      ``,
		"wrong type": `{"run_id":42}`,
		"malformed":  `{`,
	} {
		if err := rpc.StrictDecodeJSON([]byte(raw), &dto); !errors.Is(err, rpc.ErrInvalidJSON) {
			t.Errorf("%s: err = %v, want ErrInvalidJSON", name, err)
		}
	}
	if err := rpc.StrictDecodeJSON([]byte(`{}`), nil); err == nil {
		t.Error("nil decode target accepted")
	}
	if err := rpc.StrictDecodeJSON([]byte(`{}`), dto); err == nil {
		t.Error("non-pointer decode target accepted")
	}
}

// TestCodecStrictDecodeExactKeys is the review-t24a B1 proof:
// encoding/json matches struct fields case-insensitively, so
// without the exact-key walk a case-variant key would bypass both
// duplicate-key rejection ({"run_id":"a","RUN_ID":"b"} resolving
// by position) and unknown-field rejection (a lone "RUN_ID").
// Map keys are data — StableID-shaped uppercase keys must still
// pass — while struct values inside maps/slices are checked.
func TestCodecStrictDecodeExactKeys(t *testing.T) {
	type common struct {
		TraceID string `json:"trace_id"`
	}
	type inner struct {
		AccountID string `json:"account_id"`
	}
	type dto struct {
		common
		RunID     string            `json:"run_id"`
		Inner     inner             `json:"inner"`
		ByID      map[string]inner  `json:"by_id"`
		Items     []inner           `json:"items"`
		Executors map[string]string `json:"executors"`
		Raw       json.RawMessage   `json:"raw"`
		Any       map[string]any    `json:"any"`
		Secret    string            `json:"-"`
	}

	rejected := map[string]string{
		"case-variant duplicate":    `{"run_id":"a","RUN_ID":"b"}`,
		"lone case variant":         `{"RUN_ID":"b"}`,
		"mixed case variant":        `{"Run_Id":"b"}`,
		"nested case variant":       `{"inner":{"ACCOUNT_ID":"a"}}`,
		"nested variant duplicate":  `{"inner":{"account_id":"a","Account_ID":"b"}}`,
		"map-of-struct variant":     `{"by_id":{"nODE123":{"ACCOUNT_ID":"a"}}}`,
		"slice-of-struct variant":   `{"items":[{"ACCOUNT_ID":"a"}]}`,
		"embedded variant":          `{"TRACE_ID":"x"}`,
		"ignored field":             `{"Secret":"x"}`,
		"ignored field lowercased":  `{"secret":"x"}`,
		"nested unknown field":      `{"inner":{"surprise":"x"}}`,
		"map-of-struct unknown":     `{"by_id":{"nODE123":{"surprise":"x"}}}`,
		"case variant of map field": `{"EXECUTORS":{"AbC123":"x"}}`,
		"case variant of raw field": `{"RAW":{"ANY":1}}`,
		"escaped case variant":      `{"\u0052UN_ID":"b"}`,
	}
	for name, raw := range rejected {
		t.Run(name, func(t *testing.T) {
			var out dto
			err := rpc.StrictDecodeJSON([]byte(raw), &out)
			if !errors.Is(err, rpc.ErrUnknownField) {
				t.Errorf("err = %v, want ErrUnknownField", err)
			}
			if err != nil && (strings.Contains(err.Error(), "RUN_ID") || strings.Contains(err.Error(), "ACCOUNT_ID")) {
				t.Errorf("error echoes caller key: %v", err)
			}
		})
	}

	// Exact keys decode, embedded promotion works, and uppercase
	// map data keys (StableID-shaped) and opaque RawMessage /
	// map[string]any contents pass through untouched.
	var out dto
	raw := `{"trace_id":"t1","run_id":"r1","inner":{"account_id":"a1"},` +
		`"by_id":{"nODE123AbC":{"account_id":"a2"}},"items":[{"account_id":"a3"}],` +
		`"executors":{"AbC123StableID":"exec-1"},"raw":{"ANY":1},"any":{"MixedCase":true}}`
	if err := rpc.StrictDecodeJSON([]byte(raw), &out); err != nil {
		t.Fatalf("exact-key decode: %v", err)
	}
	if out.TraceID != "t1" || out.RunID != "r1" || out.Inner.AccountID != "a1" ||
		out.ByID["nODE123AbC"].AccountID != "a2" || len(out.Items) != 1 || out.Items[0].AccountID != "a3" ||
		out.Executors["AbC123StableID"] != "exec-1" || string(out.Raw) != `{"ANY":1}` {
		t.Errorf("decoded = %+v, want exact fields and uppercase map keys preserved", out)
	}
}

// stubAuthorizer returns fixed Resolve/AuthorizeClass outcomes.
type stubAuthorizer struct {
	principal  authz.Principal
	resolveErr error
}

func (s stubAuthorizer) Resolve(transport.PeerIdentity) (authz.Principal, error) {
	return s.principal, s.resolveErr
}

func (s stubAuthorizer) AuthorizeClass(authz.Principal, authz.Op) error { return nil }

// TestMiddlewareResolveFailures: infra failure is 503 fail-closed;
// a buggy Resolve returning revoked/mismatched/classless principal
// with nil error is 403; WhoIs with empty NodeID is 401.
func TestMiddlewareResolveFailures(t *testing.T) {
	cases := []struct {
		name       string
		authorizer rpc.Authorizer
		wantStatus int
		wantCode   string
	}{
		{"infra error", stubAuthorizer{resolveErr: fmt.Errorf("db down")}, 503, rpc.CodeUnavailable},
		{"unknown sentinel", stubAuthorizer{resolveErr: authz.ErrUnknownPrincipal}, 403, rpc.CodeForbidden},
		{"revoked sentinel", stubAuthorizer{resolveErr: authz.ErrPrincipalRevoked}, 403, rpc.CodeForbidden},
		{"revoked principal nil error", stubAuthorizer{principal: authz.Principal{
			ID: "exec-1", Class: authz.PrincipalClassExecutor, NodeID: "node-owner-1", Revoked: true}}, 403, rpc.CodeForbidden},
		{"node mismatch", stubAuthorizer{principal: authz.Principal{
			ID: "owner-1", Class: authz.PrincipalClassOwner, NodeID: "node-someone-else"}}, 403, rpc.CodeForbidden},
		{"unknown class", stubAuthorizer{principal: authz.Principal{
			ID: "x", Class: "superuser", NodeID: "node-owner-1"}}, 403, rpc.CodeForbidden},
		{"empty id", stubAuthorizer{principal: authz.Principal{
			Class: authz.PrincipalClassOwner, NodeID: "node-owner-1"}}, 403, rpc.CodeForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mux := captureMux(t, rpc.Dependencies{WhoIs: testWhoIs(), Authorizer: tc.authorizer}, &capture{})
			recorder := doRequest(mux, "GET", "/v1/health", "owner", "", nil)
			if recorder.Code != tc.wantStatus || errorCode(t, recorder) != tc.wantCode {
				t.Errorf("status %d code %q, want %d %q", recorder.Code, errorCode(t, recorder), tc.wantStatus, tc.wantCode)
			}
		})
	}

	emptyWhoIs := fakeWhoIs{peers: map[string]transport.PeerIdentity{
		callerAddrs["owner"]: {NodeID: "", UserLogin: "owner@example.com"},
	}}
	mux := captureMux(t, rpc.Dependencies{WhoIs: emptyWhoIs, Authorizer: testAuthorizer(t)}, &capture{})
	recorder := doRequest(mux, "GET", "/v1/health", "owner", "", nil)
	if recorder.Code != http.StatusUnauthorized {
		t.Errorf("empty NodeID WhoIs: status %d, want 401", recorder.Code)
	}
}

// TestMiddlewareClassMatchesPeerShape is the review-t24a B2
// proof: a miswired Resolve that mints a class the WhoIs tag
// shape cannot produce — owner for a tagged agent/executor peer
// above all — is 403 with no dispatch, even though the stub's
// AuthorizeClass allows everything and the minted class would
// pass the route classes and agent ceiling. Honest shapes still
// dispatch. GET /v1/health admits all three classes, so only the
// shape re-check can be what denies the mismatches.
func TestMiddlewareClassMatchesPeerShape(t *testing.T) {
	cases := []struct {
		name       string
		caller     string
		principal  authz.Principal
		wantStatus int
	}{
		{"owner minted for agent peer", "agent_ctl",
			authz.Principal{ID: "owner-1", Class: authz.PrincipalClassOwner, NodeID: "node-agent-1"}, 403},
		{"owner minted for executor peer", "executor",
			authz.Principal{ID: "owner-1", Class: authz.PrincipalClassOwner, NodeID: "node-exec-1"}, 403},
		{"executor minted for untagged peer", "owner",
			authz.Principal{ID: "exec-1", Class: authz.PrincipalClassExecutor, NodeID: "node-owner-1"}, 403},
		{"agent minted for executor peer", "executor",
			authz.Principal{ID: "agent-1", Class: authz.PrincipalClassAgent, NodeID: "node-exec-1"}, 403},
		{"executor minted for agent peer", "agent_ctl",
			authz.Principal{ID: "exec-1", Class: authz.PrincipalClassExecutor, NodeID: "node-agent-1"}, 403},
		{"agent minted for untagged peer", "owner",
			authz.Principal{ID: "agent-1", Class: authz.PrincipalClassAgent, NodeID: "node-owner-1"}, 403},
		{"honest owner", "owner",
			authz.Principal{ID: "owner-1", Class: authz.PrincipalClassOwner, NodeID: "node-owner-1"}, 200},
		{"honest executor", "executor",
			authz.Principal{ID: "exec-1", Class: authz.PrincipalClassExecutor, NodeID: "node-exec-1"}, 200},
		{"honest agent", "agent_ctl",
			authz.Principal{ID: "agent-1", Class: authz.PrincipalClassAgent, NodeID: "node-agent-1"}, 200},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cap := &capture{}
			mux := captureMux(t, rpc.Dependencies{
				WhoIs:      testWhoIs(),
				Authorizer: stubAuthorizer{principal: tc.principal},
			}, cap)
			recorder := doRequest(mux, "GET", "/v1/health", tc.caller, "", nil)
			if recorder.Code != tc.wantStatus {
				t.Errorf("status %d, want %d", recorder.Code, tc.wantStatus)
			}
			if tc.wantStatus == 403 {
				if code := errorCode(t, recorder); code != rpc.CodeForbidden {
					t.Errorf("code %q, want %q", code, rpc.CodeForbidden)
				}
				if cap.calls != 0 {
					t.Errorf("handler dispatched %d times on shape mismatch", cap.calls)
				}
			}
		})
	}

	// Shapes testWhoIs does not carry: both class tags at once
	// matches no class, a coordinator-tagged peer is not an owner,
	// and the literal tagged-devices login (O9) is not an owner
	// login even untagged.
	custom := []struct {
		name      string
		peer      transport.PeerIdentity
		principal authz.Principal
	}{
		{"both tags, agent minted",
			transport.PeerIdentity{NodeID: "node-both", Tags: []string{transport.TagExec, transport.TagAgentCtl}},
			authz.Principal{ID: "agent-1", Class: authz.PrincipalClassAgent, NodeID: "node-both"}},
		{"both tags, executor minted",
			transport.PeerIdentity{NodeID: "node-both", Tags: []string{transport.TagExec, transport.TagAgentCtl}},
			authz.Principal{ID: "exec-1", Class: authz.PrincipalClassExecutor, NodeID: "node-both"}},
		{"coord tag, owner minted",
			transport.PeerIdentity{NodeID: "node-coord", UserLogin: "owner@example.com", Tags: []string{transport.TagCoord}},
			authz.Principal{ID: "owner-1", Class: authz.PrincipalClassOwner, NodeID: "node-coord"}},
		{"tagged-devices login, owner minted",
			transport.PeerIdentity{NodeID: "node-tagged", UserLogin: "tagged-devices"},
			authz.Principal{ID: "owner-1", Class: authz.PrincipalClassOwner, NodeID: "node-tagged"}},
		{"no login untagged, owner minted",
			transport.PeerIdentity{NodeID: "node-anon"},
			authz.Principal{ID: "owner-1", Class: authz.PrincipalClassOwner, NodeID: "node-anon"}},
	}
	for _, tc := range custom {
		t.Run(tc.name, func(t *testing.T) {
			cap := &capture{}
			mux := captureMux(t, rpc.Dependencies{
				WhoIs:      fakeWhoIs{peers: map[string]transport.PeerIdentity{"addr-custom": tc.peer}},
				Authorizer: stubAuthorizer{principal: tc.principal},
			}, cap)
			req := httptest.NewRequest("GET", "/v1/health", nil)
			req.RemoteAddr = "addr-custom"
			recorder := httptest.NewRecorder()
			mux.ServeHTTP(recorder, req)
			if recorder.Code != http.StatusForbidden || cap.calls != 0 {
				t.Errorf("status %d calls %d, want 403 with no dispatch", recorder.Code, cap.calls)
			}
		})
	}
}

// TestMiddlewareRecoverAndRequestID: panic before response is a
// 500 envelope carrying the server request ID; client-supplied
// X-Request-ID is ignored; panic after response start does not
// rewrite the status.
func TestMiddlewareRecoverAndRequestID(t *testing.T) {
	handlers := stubHandlers(make(map[string]int))
	handlers["GET /v1/health"] = http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	})
	mux, err := rpc.NewMux(realDeps(t), handlers)
	if err != nil {
		t.Fatalf("NewMux: %v", err)
	}
	req := httptest.NewRequest("GET", "/v1/health", nil)
	req.RemoteAddr = callerAddrs["owner"]
	req.Header.Set("X-Request-ID", "client-supplied-id")
	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("panic status %d, want 500", recorder.Code)
	}
	var body rpc.APIError
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("panic body not envelope: %v", err)
	}
	if body.Error.Code != rpc.CodeInternal {
		t.Errorf("panic code %q, want %q", body.Error.Code, rpc.CodeInternal)
	}
	if body.Error.RequestID == "" || body.Error.RequestID == "client-supplied-id" {
		t.Errorf("request_id %q is empty or client-supplied", body.Error.RequestID)
	}
	if recorder.Header().Get("X-Request-ID") != body.Error.RequestID {
		t.Errorf("X-Request-ID header %q != envelope %q",
			recorder.Header().Get("X-Request-ID"), body.Error.RequestID)
	}
	if strings.Contains(recorder.Body.String(), "boom") {
		t.Error("panic value leaked into response body")
	}

	handlers["GET /v1/health"] = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"partial":true}`))
		panic("late boom")
	})
	mux, err = rpc.NewMux(realDeps(t), handlers)
	if err != nil {
		t.Fatalf("NewMux: %v", err)
	}
	recorder = doRequest(mux, "GET", "/v1/health", "owner", "", nil)
	if recorder.Code != http.StatusCreated {
		t.Errorf("panic after write: status %d, want 201 preserved", recorder.Code)
	}
}

// TestMiddlewareContextAndPathParams: handlers receive principal,
// route, params, and request ID; accessors fail closed without
// middleware.
func TestMiddlewareContextAndPathParams(t *testing.T) {
	cap := &capture{}
	mux := captureMux(t, realDeps(t), cap)
	recorder := doRequest(mux, "GET", "/v1/runs/run-42", "agent_ctl", "", nil)
	if recorder.Code != 200 {
		t.Fatalf("agent run read: status %d", recorder.Code)
	}
	if cap.params["run_id"] != "run-42" {
		t.Errorf("run_id param = %q, want run-42", cap.params["run_id"])
	}
	if cap.principal.Class != authz.PrincipalClassAgent || cap.principal.NodeID != "node-agent-1" {
		t.Errorf("principal = %+v, want agent node-agent-1", cap.principal)
	}
	if cap.route.Pattern() != "GET /v1/runs/{run_id}" || cap.route.Op != authz.OpRunRead {
		t.Errorf("route = %+v, want GET /v1/runs/{run_id} OpRunRead", cap.route)
	}
	if cap.requestID == "" || recorder.Header().Get("X-Request-ID") != cap.requestID {
		t.Errorf("request ID context %q vs header %q", cap.requestID, recorder.Header().Get("X-Request-ID"))
	}

	ctx := context.Background()
	if _, ok := rpc.PrincipalFromContext(ctx); ok {
		t.Error("PrincipalFromContext without middleware reported ok")
	}
	if _, ok := rpc.RouteFromContext(ctx); ok {
		t.Error("RouteFromContext without middleware reported ok")
	}
	if _, ok := rpc.RawBodyFromContext(ctx); ok {
		t.Error("RawBodyFromContext without middleware reported ok")
	}
	if _, ok := rpc.IdempotencyFromContext(ctx); ok {
		t.Error("IdempotencyFromContext without middleware reported ok")
	}
	if _, ok := rpc.PathParam(ctx, "run_id"); ok {
		t.Error("PathParam without middleware reported ok")
	}
}

// TestMiddlewareNewMuxValidation: exact handler coverage and
// explicit dependencies are construction requirements.
func TestMiddlewareNewMuxValidation(t *testing.T) {
	deps := realDeps(t)
	handlers := stubHandlers(make(map[string]int))

	if _, err := rpc.NewMux(rpc.Dependencies{Authorizer: deps.Authorizer}, handlers); err == nil {
		t.Error("nil WhoIs accepted")
	}
	if _, err := rpc.NewMux(rpc.Dependencies{WhoIs: deps.WhoIs}, handlers); err == nil {
		t.Error("nil Authorizer accepted")
	}
	missing := stubHandlers(make(map[string]int))
	delete(missing, "POST /v1/runs/complete")
	if _, err := rpc.NewMux(deps, missing); err == nil || !strings.Contains(err.Error(), "POST /v1/runs/complete") {
		t.Errorf("missing handler err = %v, want naming the route", err)
	}
	extra := stubHandlers(make(map[string]int))
	extra["POST /v1/bogus"] = http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	if _, err := rpc.NewMux(deps, extra); err == nil || !strings.Contains(err.Error(), "POST /v1/bogus") {
		t.Errorf("unknown handler err = %v, want naming the key", err)
	}
	nilHandler := stubHandlers(make(map[string]int))
	nilHandler["GET /v1/health"] = nil
	if _, err := rpc.NewMux(deps, nilHandler); err == nil {
		t.Error("nil handler accepted")
	}
}

// errReader fails every read: a client aborting mid-body.
type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, fmt.Errorf("connection reset") }

// TestMiddlewareBodyReadEdges: chunked (no Content-Length)
// oversized bodies still hit the 1 MiB cap via MaxBytesReader,
// mid-body read failures are 400 not 500, over-deep nesting is
// rejected instead of recursing unboundedly, and a duplicate key
// hidden behind a unicode escape is still a duplicate.
func TestMiddlewareBodyReadEdges(t *testing.T) {
	cap := &capture{}
	mux := captureMux(t, realDeps(t), cap)
	headers := map[string]string{"Content-Type": "application/json", "Idempotency-Key": "k1"}

	over := `{"pad":"` + strings.Repeat("x", rpc.MaxBodyBytes) + `"}`
	req := httptest.NewRequest("POST", "/v1/watches/upsert", strings.NewReader(over))
	req.RemoteAddr = callerAddrs["owner"]
	req.ContentLength = -1
	req.TransferEncoding = []string{"chunked"}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("chunked oversized: status %d, want 413", recorder.Code)
	}

	req = httptest.NewRequest("POST", "/v1/watches/upsert", errReader{})
	req.RemoteAddr = callerAddrs["owner"]
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	recorder = httptest.NewRecorder()
	mux.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusBadRequest || errorCode(t, recorder) != rpc.CodeBadRequest {
		t.Errorf("read failure: status %d code %q, want 400 %q", recorder.Code, errorCode(t, recorder), rpc.CodeBadRequest)
	}

	deep := `{"a":` + strings.Repeat("[", 200) + strings.Repeat("]", 200) + `}`
	recorder = doRequest(mux, "POST", "/v1/watches/upsert", "owner", deep, headers)
	if recorder.Code != http.StatusBadRequest || errorCode(t, recorder) != rpc.CodeInvalidJSON {
		t.Errorf("over-deep nesting: status %d code %q, want 400 %q", recorder.Code, errorCode(t, recorder), rpc.CodeInvalidJSON)
	}
	shallow := `{"a":` + strings.Repeat("[", 50) + `1` + strings.Repeat("]", 50) + `}`
	recorder = doRequest(mux, "POST", "/v1/watches/upsert", "owner", shallow, headers)
	if recorder.Code != http.StatusOK {
		t.Errorf("50-deep nesting: status %d, want 200", recorder.Code)
	}

	escapedDuplicate := "{\"account_id\":\"a\",\"\\u0061ccount_id\":\"b\"}"
	recorder = doRequest(mux, "POST", "/v1/watches/upsert", "owner", escapedDuplicate, headers)
	if recorder.Code != http.StatusBadRequest || errorCode(t, recorder) != rpc.CodeInvalidJSON {
		t.Errorf("escaped duplicate key: status %d code %q, want 400 %q",
			recorder.Code, errorCode(t, recorder), rpc.CodeInvalidJSON)
	}
}

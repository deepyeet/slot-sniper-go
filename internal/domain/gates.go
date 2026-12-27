package domain

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

// Unified gate abstraction (docs/GATES_AND_FLOWS.md v3 §2, unit G1).
// One Gate interface shape for every type; the responder is
// GateRoute configuration, never part of the type. Transport is
// derived from ResponderClass (push link / long-poll pull /
// in-session deterministic); there is no GateTransport enum and no
// per-type responder column. The only type-specific code in core is
// the DTOs below and the store-side Validator.

// GateType is the closed set of gate types (§2.2).
type GateType string

const (
	GateTypeHumanApproval     GateType = "gate_human_approval"
	GateTypeMailboxCheck      GateType = "gate_mailbox_check"
	GateTypeSiteChallenge     GateType = "gate_site_challenge"
	GateTypePaymentPermit     GateType = "gate_payment_permit"
	GateTypeAgentInterpret    GateType = "gate_agent_interpret"
	GateTypeTermsAck          GateType = "gate_terms_ack"
	GateTypeSecretInject      GateType = "gate_secret_inject"
	GateTypeOwnerIntervention GateType = "gate_owner_intervention"
	GateTypeDeletePermit      GateType = "gate_delete_permit"
	GateTypeConsentAck        GateType = "gate_consent_ack"
	GateTypeReauth            GateType = "gate_reauth"
)

// AllGateTypes returns every GateType in §2.2 order.
func AllGateTypes() []GateType {
	return []GateType{
		GateTypeHumanApproval, GateTypeMailboxCheck, GateTypeSiteChallenge,
		GateTypePaymentPermit, GateTypeAgentInterpret, GateTypeTermsAck,
		GateTypeSecretInject, GateTypeOwnerIntervention, GateTypeDeletePermit,
		GateTypeConsentAck, GateTypeReauth,
	}
}

func (t GateType) Validate() error { return validateClosed("GateType", t, AllGateTypes()) }
func (t GateType) String() string  { return stringClosed(t, AllGateTypes()) }
func (t GateType) MarshalJSON() ([]byte, error) {
	return marshalClosed("GateType", t, AllGateTypes())
}
func (t *GateType) UnmarshalJSON(data []byte) error {
	return unmarshalClosed("GateType", data, t, AllGateTypes())
}
func (t GateType) MarshalText() ([]byte, error) {
	return marshalTextClosed("GateType", t, AllGateTypes())
}
func (t *GateType) UnmarshalText(text []byte) error {
	return unmarshalTextClosed("GateType", text, t, AllGateTypes())
}

// GateTypeForSignal maps the provider/driver observation signal
// (GateKind, kept) to the unified gate type (§2.2.2). GateNone maps
// to "" — no gate — and any invalid signal fails closed to
// gate_owner_intervention.
func GateTypeForSignal(k GateKind) GateType {
	switch k {
	case GateNone:
		return ""
	case GateCaptcha:
		return GateTypeSiteChallenge
	case GateOTP:
		return GateTypeMailboxCheck
	case GatePayment:
		return GateTypePaymentPermit
	case GateConsent:
		return GateTypeConsentAck
	case GateAuth:
		return GateTypeReauth
	case GateUnknown:
		return GateTypeOwnerIntervention
	default:
		return GateTypeOwnerIntervention
	}
}

// AnswerFloor is the minimum attestation an answer must carry
// (D-3). GateRoute validation rejects at load any chain whose
// responder class cannot reach the type's floor.
type AnswerFloor string

const (
	FloorOwnerAttested   AnswerFloor = "owner_attested"
	FloorScopedPrincipal AnswerFloor = "scoped_principal"
	FloorDeterministic   AnswerFloor = "deterministic"
)

func AllAnswerFloors() []AnswerFloor {
	return []AnswerFloor{FloorOwnerAttested, FloorScopedPrincipal, FloorDeterministic}
}

func (f AnswerFloor) Validate() error {
	return validateClosed("AnswerFloor", f, AllAnswerFloors())
}
func (f AnswerFloor) String() string { return stringClosed(f, AllAnswerFloors()) }
func (f AnswerFloor) MarshalJSON() ([]byte, error) {
	return marshalClosed("AnswerFloor", f, AllAnswerFloors())
}
func (f *AnswerFloor) UnmarshalJSON(data []byte) error {
	return unmarshalClosed("AnswerFloor", data, f, AllAnswerFloors())
}
func (f AnswerFloor) MarshalText() ([]byte, error) {
	return marshalTextClosed("AnswerFloor", f, AllAnswerFloors())
}
func (f *AnswerFloor) UnmarshalText(text []byte) error {
	return unmarshalTextClosed("AnswerFloor", text, f, AllAnswerFloors())
}

// FloorFor returns the AnswerFloor for a gate type. An invalid type
// fails closed to owner_attested (the hardest floor).
func FloorFor(t GateType) AnswerFloor {
	switch t {
	case GateTypeHumanApproval, GateTypeTermsAck, GateTypeDeletePermit,
		GateTypeOwnerIntervention, GateTypeConsentAck, GateTypeReauth:
		return FloorOwnerAttested
	case GateTypeMailboxCheck, GateTypeSiteChallenge, GateTypeAgentInterpret:
		return FloorScopedPrincipal
	case GateTypePaymentPermit, GateTypeSecretInject:
		return FloorDeterministic
	default:
		return FloorOwnerAttested
	}
}

// ResponderClass is who answers a gate stage; routing configuration,
// not gate identity (§2.1).
type ResponderClass string

const (
	ResponderHumanPush     ResponderClass = "human_push"
	ResponderAgentClaim    ResponderClass = "agent_claim"
	ResponderMailboxPoller ResponderClass = "mailbox_poller"
	ResponderAIHarness     ResponderClass = "ai_harness"
	ResponderDeterministic ResponderClass = "deterministic"
)

func AllResponderClasses() []ResponderClass {
	return []ResponderClass{
		ResponderHumanPush, ResponderAgentClaim, ResponderMailboxPoller,
		ResponderAIHarness, ResponderDeterministic,
	}
}

func (c ResponderClass) Validate() error {
	return validateClosed("ResponderClass", c, AllResponderClasses())
}
func (c ResponderClass) String() string { return stringClosed(c, AllResponderClasses()) }
func (c ResponderClass) MarshalJSON() ([]byte, error) {
	return marshalClosed("ResponderClass", c, AllResponderClasses())
}
func (c *ResponderClass) UnmarshalJSON(data []byte) error {
	return unmarshalClosed("ResponderClass", data, c, AllResponderClasses())
}
func (c ResponderClass) MarshalText() ([]byte, error) {
	return marshalTextClosed("ResponderClass", c, AllResponderClasses())
}
func (c *ResponderClass) UnmarshalText(text []byte) error {
	return unmarshalTextClosed("ResponderClass", text, c, AllResponderClasses())
}

// IsPull reports whether the class claims over the long-poll API.
func (c ResponderClass) IsPull() bool {
	switch c {
	case ResponderAgentClaim, ResponderMailboxPoller, ResponderAIHarness:
		return true
	case ResponderHumanPush, ResponderDeterministic:
		return false
	default:
		return false
	}
}

// ResponderCanFloor reports whether a responder class can reach a
// floor in general. Type-specific deterministic exceptions
// (standing-auth ask_*, terms evaluation, §2.2.1) are handled by
// RouteStageAllowed, not here.
func ResponderCanFloor(c ResponderClass, f AnswerFloor) bool {
	switch c {
	case ResponderHumanPush:
		// Owner device attestation also satisfies scoped floors
		// (human last-resort stage of a scoped gate).
		return f == FloorOwnerAttested || f == FloorScopedPrincipal
	case ResponderAgentClaim, ResponderMailboxPoller, ResponderAIHarness:
		return f == FloorScopedPrincipal
	case ResponderDeterministic:
		return f == FloorDeterministic
	default:
		return false
	}
}

// RouteStageAllowed reports whether responder class c may be a stage
// for gate type t (approval kind k for gate_human_approval, "" else).
// Deterministic standing-auth may answer run-bound ask_* only —
// never flow_patch/first_attempt (§2.2.1) — and deterministic terms
// evaluation may answer gate_terms_ack.
func RouteStageAllowed(t GateType, k ApprovalKind, c ResponderClass) bool {
	if c == ResponderDeterministic {
		switch t {
		case GateTypePaymentPermit, GateTypeSecretInject, GateTypeTermsAck:
			return true
		case GateTypeHumanApproval:
			return k == ApprovalAskBook || k == ApprovalAskChange || k == ApprovalAskSpend
		default:
			return false
		}
	}
	// Pull classes are type-bound (§2.5): mailbox reader never
	// sees challenge/interpret, AI harness never mailbox, agent
	// claim only interpret. Separate enrollment means a separate
	// principal of the right class, not widening this one.
	switch c {
	case ResponderMailboxPoller:
		return t == GateTypeMailboxCheck
	case ResponderAIHarness:
		return t == GateTypeSiteChallenge
	case ResponderAgentClaim:
		return t == GateTypeAgentInterpret
	default:
		return ResponderCanFloor(c, FloorFor(t))
	}
}

// GateEpisodeStatus is the episode lifecycle (§2.2, F17/F18).
// withdrawn is terminal and reserved for run-less flow_patch
// approvals whose base advanced or TTL elapsed.
type GateEpisodeStatus string

const (
	GateStatusOpen      GateEpisodeStatus = "open"
	GateStatusClaimed   GateEpisodeStatus = "claimed"
	GateStatusSuspended GateEpisodeStatus = "suspended"
	GateStatusAnswered  GateEpisodeStatus = "answered"
	GateStatusExpired   GateEpisodeStatus = "expired"
	GateStatusCancelled GateEpisodeStatus = "cancelled"
	GateStatusFailed    GateEpisodeStatus = "failed"
	GateStatusAbandoned GateEpisodeStatus = "abandoned"
	GateStatusWithdrawn GateEpisodeStatus = "withdrawn"
)

func AllGateEpisodeStatuses() []GateEpisodeStatus {
	return []GateEpisodeStatus{
		GateStatusOpen, GateStatusClaimed, GateStatusSuspended,
		GateStatusAnswered, GateStatusExpired, GateStatusCancelled,
		GateStatusFailed, GateStatusAbandoned, GateStatusWithdrawn,
	}
}

func (s GateEpisodeStatus) Validate() error {
	return validateClosed("GateEpisodeStatus", s, AllGateEpisodeStatuses())
}
func (s GateEpisodeStatus) String() string {
	return stringClosed(s, AllGateEpisodeStatuses())
}
func (s GateEpisodeStatus) MarshalJSON() ([]byte, error) {
	return marshalClosed("GateEpisodeStatus", s, AllGateEpisodeStatuses())
}
func (s *GateEpisodeStatus) UnmarshalJSON(data []byte) error {
	return unmarshalClosed("GateEpisodeStatus", data, s, AllGateEpisodeStatuses())
}
func (s GateEpisodeStatus) MarshalText() ([]byte, error) {
	return marshalTextClosed("GateEpisodeStatus", s, AllGateEpisodeStatuses())
}
func (s *GateEpisodeStatus) UnmarshalText(text []byte) error {
	return unmarshalTextClosed("GateEpisodeStatus", text, s, AllGateEpisodeStatuses())
}

// IsTerminal reports whether the status is closed. Invalid values
// fail closed as terminal (never treated as live).
func (s GateEpisodeStatus) IsTerminal() bool {
	switch s {
	case GateStatusOpen, GateStatusClaimed, GateStatusSuspended:
		return false
	case GateStatusAnswered, GateStatusExpired, GateStatusCancelled,
		GateStatusFailed, GateStatusAbandoned, GateStatusWithdrawn:
		return true
	default:
		return true
	}
}

// GateOutcome is the typed terminal outcome (mirrored in
// outcome_enum; withdrawn status iff withdrawn outcome).
type GateOutcome string

const (
	GateOutcomeAnswered  GateOutcome = "answered"
	GateOutcomeDeclined  GateOutcome = "declined"
	GateOutcomeExpired   GateOutcome = "expired"
	GateOutcomeCancelled GateOutcome = "cancelled"
	GateOutcomeFailed    GateOutcome = "failed"
	GateOutcomeAbandoned GateOutcome = "abandoned"
	GateOutcomeWithdrawn GateOutcome = "withdrawn"
)

func AllGateOutcomes() []GateOutcome {
	return []GateOutcome{
		GateOutcomeAnswered, GateOutcomeDeclined, GateOutcomeExpired,
		GateOutcomeCancelled, GateOutcomeFailed, GateOutcomeAbandoned,
		GateOutcomeWithdrawn,
	}
}

func (o GateOutcome) Validate() error {
	return validateClosed("GateOutcome", o, AllGateOutcomes())
}
func (o GateOutcome) String() string { return stringClosed(o, AllGateOutcomes()) }
func (o GateOutcome) MarshalJSON() ([]byte, error) {
	return marshalClosed("GateOutcome", o, AllGateOutcomes())
}
func (o *GateOutcome) UnmarshalJSON(data []byte) error {
	return unmarshalClosed("GateOutcome", data, o, AllGateOutcomes())
}
func (o GateOutcome) MarshalText() ([]byte, error) {
	return marshalTextClosed("GateOutcome", o, AllGateOutcomes())
}
func (o *GateOutcome) UnmarshalText(text []byte) error {
	return unmarshalTextClosed("GateOutcome", text, o, AllGateOutcomes())
}

// GateBudget bounds a gate instance (§2.3 deadline matrix).
type GateBudget struct {
	MaxWait           time.Duration
	MinFeasibleWindow time.Duration
}

// DefaultGateBudget returns the §2.3 budget for a type in its
// primary context. Callers in a hold tighten MaxWait to the hold
// deadline; the store caps deadlines regardless.
func DefaultGateBudget(t GateType) GateBudget {
	switch t {
	case GateTypeMailboxCheck:
		return GateBudget{MaxWait: 820 * time.Second, MinFeasibleWindow: 120 * time.Second}
	case GateTypeSiteChallenge:
		return GateBudget{MaxWait: 900 * time.Second, MinFeasibleWindow: 60 * time.Second}
	case GateTypeAgentInterpret:
		return GateBudget{MaxWait: 120 * time.Second, MinFeasibleWindow: 45 * time.Second}
	case GateTypeHumanApproval:
		return GateBudget{MaxWait: 300 * time.Second, MinFeasibleWindow: 60 * time.Second}
	case GateTypePaymentPermit:
		return GateBudget{MaxWait: 120 * time.Second, MinFeasibleWindow: 15 * time.Second}
	default:
		return GateBudget{MaxWait: 300 * time.Second, MinFeasibleWindow: 60 * time.Second}
	}
}

// GateRouteMatch selects episodes a route applies to; empty
// Provider/WatchID match any. Most specific wins.
type GateRouteMatch struct {
	GateType GateType `toml:"gate_type" json:"gate_type"`
	Provider string   `toml:"provider,omitempty" json:"provider,omitempty"`
	WatchID  string   `toml:"watch_id,omitempty" json:"watch_id,omitempty"`
}

// GateRouteStage is one chain stage. StageBudgetSeconds > 0 is an
// absolute stage budget; < 0 means remaining budget minus
// |StageBudgetSeconds| reserve (§2.3 human stage -30); 0 means the
// whole remaining budget.
type GateRouteStage struct {
	ResponderClass     ResponderClass `toml:"responder_class" json:"responder_class"`
	StageBudgetSeconds int            `toml:"stage_budget_s,omitempty" json:"stage_budget_s,omitempty"`
	MaxAttempts        int            `toml:"max_attempts,omitempty" json:"max_attempts,omitempty"`
}

// GateRoute is responder routing configuration (§2.3). Exhaust must
// be fail_closed_<typed outcome>; anything else is rejected at load.
type GateRoute struct {
	RouteID string           `toml:"route_id,omitempty" json:"route_id,omitempty"`
	Match   GateRouteMatch   `toml:"match" json:"match"`
	Chain   []GateRouteStage `toml:"chain" json:"chain"`
	Exhaust string           `toml:"exhaust" json:"exhaust"`
}

// ID returns the route's pinned identifier (explicit or derived).
func (r GateRoute) ID() string {
	if r.RouteID != "" {
		return r.RouteID
	}
	id := string(r.Match.GateType)
	if r.Match.Provider != "" {
		id += ":" + r.Match.Provider
	}
	if r.Match.WatchID != "" {
		id += ":" + r.Match.WatchID
	}
	return id
}

// Validate checks one route against the floor rule (D-3). Approval
// kind is not known at route level, so a deterministic stage on
// gate_human_approval is allowed here and re-checked per-episode
// against the kind (flow_patch/first_attempt refuse deterministic).
func (r GateRoute) Validate() error {
	if err := r.Match.GateType.Validate(); err != nil {
		return fmt.Errorf("domain: gate route: %w", err)
	}
	if len(r.Chain) == 0 {
		return errors.New("domain: gate route chain must be non-empty")
	}
	if !strings.HasPrefix(r.Exhaust, "fail_closed_") || len(r.Exhaust) == len("fail_closed_") {
		return errors.New("domain: gate route exhaust must be fail_closed_<typed outcome>")
	}
	for i, stage := range r.Chain {
		if err := stage.ResponderClass.Validate(); err != nil {
			return fmt.Errorf("domain: gate route chain[%d]: %w", i, err)
		}
		if stage.MaxAttempts < 0 {
			return errors.New("domain: gate route max_attempts must be non-negative")
		}
		allowed := RouteStageAllowed(r.Match.GateType, "", stage.ResponderClass) ||
			(stage.ResponderClass == ResponderDeterministic &&
				RouteStageAllowed(r.Match.GateType, ApprovalAskBook, stage.ResponderClass))
		if !allowed {
			return fmt.Errorf("domain: gate route chain[%d] responder cannot reach %s floor",
				i, FloorFor(r.Match.GateType))
		}
	}
	return nil
}

// ValidateGateRoutes validates a route set (no duplicate match).
func ValidateGateRoutes(routes []GateRoute) error {
	seen := make(map[GateRouteMatch]bool, len(routes))
	for _, r := range routes {
		if err := r.Validate(); err != nil {
			return err
		}
		if seen[r.Match] {
			return errors.New("domain: duplicate gate route match")
		}
		seen[r.Match] = true
	}
	return nil
}

// DefaultGateRoutes are the shipped defaults (§2.3): mailbox
// [mailbox_poller]; challenge [ai_harness, human_push] (AI first,
// human last resort); owner-class [human_push]; interpret
// [agent_claim]; deterministic types [deterministic].
func DefaultGateRoutes() []GateRoute {
	routes := []GateRoute{
		{Match: GateRouteMatch{GateType: GateTypeMailboxCheck},
			Chain:   []GateRouteStage{{ResponderClass: ResponderMailboxPoller, StageBudgetSeconds: 820, MaxAttempts: 2}},
			Exhaust: "fail_closed_needs_code"},
		{Match: GateRouteMatch{GateType: GateTypeSiteChallenge},
			Chain: []GateRouteStage{
				{ResponderClass: ResponderAIHarness, StageBudgetSeconds: 90, MaxAttempts: 3},
				{ResponderClass: ResponderHumanPush, StageBudgetSeconds: -30},
			},
			Exhaust: "fail_closed_needs_human_challenge"},
		{Match: GateRouteMatch{GateType: GateTypeAgentInterpret},
			Chain:   []GateRouteStage{{ResponderClass: ResponderAgentClaim, StageBudgetSeconds: 120, MaxAttempts: 1}},
			Exhaust: "fail_closed_needs_human"},
		{Match: GateRouteMatch{GateType: GateTypePaymentPermit},
			Chain:   []GateRouteStage{{ResponderClass: ResponderDeterministic}},
			Exhaust: "fail_closed_abort_pre_confirm"},
		{Match: GateRouteMatch{GateType: GateTypeSecretInject},
			Chain:   []GateRouteStage{{ResponderClass: ResponderDeterministic}},
			Exhaust: "fail_closed_needs_human"},
		{Match: GateRouteMatch{GateType: GateTypeTermsAck},
			Chain:   []GateRouteStage{{ResponderClass: ResponderDeterministic}, {ResponderClass: ResponderHumanPush}},
			Exhaust: "fail_closed_needs_human"},
	}
	for _, t := range []GateType{
		GateTypeHumanApproval, GateTypeOwnerIntervention, GateTypeDeletePermit,
		GateTypeConsentAck, GateTypeReauth,
	} {
		routes = append(routes, GateRoute{
			Match:   GateRouteMatch{GateType: t},
			Chain:   []GateRouteStage{{ResponderClass: ResponderHumanPush}},
			Exhaust: "fail_closed_needs_human",
		})
	}
	return routes
}

// ResolveGateRoute picks the most specific route for an episode:
// watch+provider > provider > type-only. ok=false means no route
// (fail closed: gate unavailable).
func ResolveGateRoute(routes []GateRoute, t GateType, provider, watchID string) (GateRoute, bool) {
	best, bestScore := GateRoute{}, -1
	for _, r := range routes {
		if r.Match.GateType != t {
			continue
		}
		if r.Match.Provider != "" && r.Match.Provider != provider {
			continue
		}
		if r.Match.WatchID != "" && r.Match.WatchID != watchID {
			continue
		}
		score := 0
		if r.Match.Provider != "" {
			score++
		}
		if r.Match.WatchID != "" {
			score += 2
		}
		if score > bestScore {
			best, bestScore = r, score
		}
	}
	return best, bestScore >= 0
}

// GateSecretValue is a secret-class extracted value (mailbox-check
// response). RAM-only: it refuses JSON/text marshaling, redacts in
// String/GoString/slog, and is revealed only through the explicit
// Reveal call at the submit seam. Hoisted from
// examplecafe.EmailCode so coord/rpc/state/provider share one type.
type GateSecretValue string

func (v GateSecretValue) String() string   { return "[email code redacted]" }
func (v GateSecretValue) GoString() string { return "[email code redacted]" }

// LogValue implements slog.LogValuer.
func (v GateSecretValue) LogValue() slog.Value { return slog.StringValue("[email code redacted]") }

// MarshalJSON always errors: the value must never be serialized.
func (v GateSecretValue) MarshalJSON() ([]byte, error) {
	return nil, errors.New("domain: GateSecretValue must not be marshaled")
}

// MarshalText always errors: the value must never be serialized.
func (v GateSecretValue) MarshalText() ([]byte, error) {
	return nil, errors.New("domain: GateSecretValue must not be marshaled")
}

// Reveal returns the raw value for the single submit seam. Callers
// must not log, store, or forward it anywhere else.
func (v GateSecretValue) Reveal() string { return string(v) }

// --- Typed request/response DTOs (§2.2; non-secret fields only,
// except the redacted GateSecretValue) ---

type ApprovalGateReq struct {
	Kind           ApprovalKind `json:"kind"`
	WatchID        string       `json:"watch_id,omitempty"`
	RunID          string       `json:"run_id,omitempty"`
	TargetSlotID   string       `json:"target_slot_id,omitempty"`
	HeldIDToDelete string       `json:"held_id_to_delete,omitempty"`
	QuoteMinor     int64        `json:"quote_minor,omitempty"`
	Currency       string       `json:"currency,omitempty"`
	PatchID        string       `json:"patch_id,omitempty"`
	PreimageHash   string       `json:"preimage_hash"`
}

type ApprovalGateResp struct {
	Approved  bool   `json:"approved"`
	Reason    string `json:"reason,omitempty"` // <=200B, never parsed
	DecidedBy string `json:"decided_by"`
	NodeID    string `json:"node_id"`
}

// MailboxCriteria is the reader's search contract (§3.1). Channel
// is reserved (sms future) and rejected until a responder declares
// it; ExtractorID names the extraction shape (otp_code).
type MailboxCriteria struct {
	SenderDomain  string `json:"sender_domain"`
	RequestedAtMS int64  `json:"requested_at_ms"`
	WindowMS      int64  `json:"window_ms"`
	ExtractorID   string `json:"extractor_id"`
	Channel       string `json:"channel,omitempty"`
}

type MailboxCheckGateReq struct {
	RunID    string          `json:"run_id"`
	HoldID   string          `json:"hold_id"`
	WatchID  string          `json:"watch_id"`
	Criteria MailboxCriteria `json:"criteria"`
}

type MailboxCheckGateResp struct {
	Value         GateSecretValue `json:"-"`
	MessageIDHash string          `json:"message_id_hash"`
	ReceivedAtMS  int64           `json:"received_at_ms"`
}

// ChallengeKind classifies a site challenge surface (§3.2).
type ChallengeKind string

const (
	ChallengeRecaptchaImage    ChallengeKind = "recaptcha_image"
	ChallengeRecaptchaCheckbox ChallengeKind = "recaptcha_checkbox"
	ChallengeGenericInterstit  ChallengeKind = "generic_interstitial"
	ChallengeUnknown           ChallengeKind = "unknown"
)

func AllChallengeKinds() []ChallengeKind {
	return []ChallengeKind{
		ChallengeRecaptchaImage, ChallengeRecaptchaCheckbox,
		ChallengeGenericInterstit, ChallengeUnknown,
	}
}

func (k ChallengeKind) Validate() error {
	return validateClosed("ChallengeKind", k, AllChallengeKinds())
}
func (k ChallengeKind) String() string { return stringClosed(k, AllChallengeKinds()) }

type SiteChallengeGateReq struct {
	RunID           string        `json:"run_id"`
	WatchID         string        `json:"watch_id"`
	StepKey         string        `json:"step_key"`
	ChallengeKind   ChallengeKind `json:"challenge_kind"`
	SurfaceOrigin   string        `json:"surface_origin"`
	ObservationRef  string        `json:"observation_ref,omitempty"`
	HoldExpiresAtMS int64         `json:"hold_expires_at_ms,omitempty"`
}

// SiteChallengeGateResp is an advisory claim only — clearance is
// proven strictly by executor gate-free read-back (§3.2).
type SiteChallengeGateResp struct {
	Claimed         bool   `json:"claimed"`
	ResumeTokenHash string `json:"resume_token_hash,omitempty"`
}

// ResponderProfile is the coordinator's view of a pull responder
// for the availability predicate (§2.3, F3/F8): computed from
// heartbeats and live claims, never caller-asserted capability.
type ResponderProfile struct {
	PrincipalID     string
	Class           ResponderClass
	LastHeartbeatMS int64
	AvailableSlots  int
	LastProbeOKMS   int64 // mailbox_poller only; 0 = never
}

// StageAvailable reports whether a stage can be attempted now.
// human_push needs a declared completion surface + configured
// notification channel; deterministic is always available.
func StageAvailable(class ResponderClass, profiles []ResponderProfile, nowMS int64,
	humanSurfaceDeclared, humanChannelConfigured bool) bool {
	switch class {
	case ResponderDeterministic:
		return true
	case ResponderHumanPush:
		return humanSurfaceDeclared && humanChannelConfigured
	case ResponderAgentClaim, ResponderMailboxPoller, ResponderAIHarness:
		for _, p := range profiles {
			if p.Class != class || p.AvailableSlots < 1 {
				continue
			}
			if nowMS-p.LastHeartbeatMS > 30_000 {
				continue
			}
			if class == ResponderMailboxPoller && nowMS-p.LastProbeOKMS > 120_000 {
				continue
			}
			return true
		}
		return false
	default:
		return false
	}
}

// --- Mailbox-check validator (G2', §3.1; reviewer F-A) ---

// CanonicalSenderDomain lowercases/trims and rejects empty,
// whitespace, @, wildcards, and non-ASCII. Exact equality only:
// suffix matches never authorize a sender.
func CanonicalSenderDomain(s string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(s))
	if d == "" || strings.ContainsAny(d, " \t\r\n@*") || !strings.Contains(d, ".") {
		return "", fmt.Errorf("domain: invalid sender domain")
	}
	for _, r := range d {
		if r > 127 || !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
			return "", fmt.Errorf("domain: invalid sender domain")
		}
	}
	if strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".") || strings.Contains(d, "..") {
		return "", fmt.Errorf("domain: invalid sender domain")
	}
	return d, nil
}

// ValidateMailboxCriteria checks reader criteria at open. Only
// extractor otp_code is allowlisted in Phase 1 (cafe code shape
// is LevelHypothesis until G5 capture; unknown extractors fail
// closed). Channel must be empty (sms reserved, undeclared).
func ValidateMailboxCriteria(c MailboxCriteria) (MailboxCriteria, error) {
	d, err := CanonicalSenderDomain(c.SenderDomain)
	if err != nil {
		return MailboxCriteria{}, err
	}
	c.SenderDomain = d
	if c.RequestedAtMS <= 0 {
		return MailboxCriteria{}, fmt.Errorf("domain: mailbox requested_at required")
	}
	if c.WindowMS <= 0 || c.WindowMS > (15*60*1000) {
		return MailboxCriteria{}, fmt.Errorf("domain: mailbox window out of bounds")
	}
	if c.ExtractorID != "otp_code" {
		return MailboxCriteria{}, fmt.Errorf("domain: unknown mailbox extractor")
	}
	if c.Channel != "" {
		return MailboxCriteria{}, fmt.Errorf("domain: mailbox channel not declared")
	}
	return c, nil
}

// MailboxCodeValid checks extracted value shape per extractor.
// otp_code: exactly 6 digits (hypothesis, G5 to confirm).
func MailboxCodeValid(extractorID, value string) bool {
	if extractorID != "otp_code" || len(value) != 6 {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// --- Site-challenge typed actions (G3', §3.2) ---

type ChallengeActionKind string

const (
	ChallengeClickTarget     ChallengeActionKind = "click_target"
	ChallengeSelectTiles     ChallengeActionKind = "select_tiles"
	ChallengeTypeText        ChallengeActionKind = "type_text"
	ChallengeSubmit          ChallengeActionKind = "submit"
	ChallengeReloadChallenge ChallengeActionKind = "reload_challenge"
	ChallengeGiveUp          ChallengeActionKind = "give_up"
)

func AllChallengeActionKinds() []ChallengeActionKind {
	return []ChallengeActionKind{ChallengeClickTarget, ChallengeSelectTiles,
		ChallengeTypeText, ChallengeSubmit, ChallengeReloadChallenge, ChallengeGiveUp}
}

func (k ChallengeActionKind) Validate() error {
	for _, v := range AllChallengeActionKinds() {
		if k == v {
			return nil
		}
	}
	return fmt.Errorf("domain: invalid ChallengeActionKind")
}

// ChallengeAction is one typed action executed by the executor
// through PreActionGate, never by the responder. No JS, no
// navigation, no arbitrary selector: Ref is an observation-local
// element reference, Text bounded 64 chars and never logged.
type ChallengeAction struct {
	Kind ChallengeActionKind `json:"kind"`
	Ref  string              `json:"ref,omitempty"`
	Refs []string            `json:"refs,omitempty"`
	Text string              `json:"text,omitempty"`
}

func (a ChallengeAction) Validate() error {
	if err := a.Kind.Validate(); err != nil {
		return err
	}
	validRef := func(r string) bool {
		if r == "" || len(r) > 64 {
			return false
		}
		for _, c := range r {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == ':') {
				return false
			}
		}
		return true
	}
	switch a.Kind {
	case ChallengeClickTarget:
		if !validRef(a.Ref) || len(a.Refs) > 0 || a.Text != "" {
			return fmt.Errorf("domain: click_target requires ref only")
		}
	case ChallengeSelectTiles:
		if len(a.Refs) == 0 || len(a.Refs) > 16 || a.Ref != "" || a.Text != "" {
			return fmt.Errorf("domain: select_tiles requires 1..16 refs")
		}
		for _, r := range a.Refs {
			if !validRef(r) {
				return fmt.Errorf("domain: select_tiles bad ref")
			}
		}
	case ChallengeTypeText:
		if !validRef(a.Ref) || len(a.Text) == 0 || len(a.Text) > 64 || len(a.Refs) > 0 {
			return fmt.Errorf("domain: type_text requires ref and text <=64")
		}
	case ChallengeSubmit, ChallengeReloadChallenge, ChallengeGiveUp:
		if a.Ref != "" || len(a.Refs) > 0 || a.Text != "" {
			return fmt.Errorf("domain: %s takes no ref/text", a.Kind)
		}
	}
	return nil
}

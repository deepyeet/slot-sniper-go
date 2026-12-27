// Package flow is the pure flow core (docs/GATES_AND_FLOWS.md v3
// §4, unit G4a): registered FlowGraphs with multi-signal anchors,
// quorum matching, and the 8-class site-change mutation oracle.
// It imports only domain/obs: no store, rpc, driver, or engine.
// Recognition only — a state's action is a compiled ActionID bound
// in provider/engine code; nothing here can introduce selectors,
// endpoints, or scope.
package flow

import (
	"errors"
	"fmt"
	"time"

	"slot-sniper/internal/domain"
)

// StateKind is a closed safety enum (archtest).
type StateKind string

const (
	StateDeterministic  StateKind = "deterministic"
	StateGate           StateKind = "gate"
	StateOnce           StateKind = "once"
	StateVerifyReadBack StateKind = "verify_readback"
	StateInterstitial   StateKind = "interstitial"
	StateTerminal       StateKind = "terminal"
)

func AllStateKinds() []StateKind {
	return []StateKind{StateDeterministic, StateGate, StateOnce,
		StateVerifyReadBack, StateInterstitial, StateTerminal}
}

func (k StateKind) Validate() error {
	for _, v := range AllStateKinds() {
		if k == v {
			return nil
		}
	}
	return fmt.Errorf("flow: invalid StateKind %q", string(k))
}

// AnchorSignalFamily is a closed enum. Spec grammar per family:
//   - url_pattern: RE2 regexp matched against URL path (no query)
//   - network_shape: "status=200;keys=a,b" (keys subset, types n/a)
//   - aria_role_label: "role:token" token in normalized label/alias
//   - structural_dom: exact structural token, e.g. "form:identity"
//   - semantic_fp: exact fingerprint token
type AnchorSignalFamily string

const (
	SignalURLPattern    AnchorSignalFamily = "url_pattern"
	SignalNetworkShape  AnchorSignalFamily = "network_shape"
	SignalARIARoleLabel AnchorSignalFamily = "aria_role_label"
	SignalStructuralDOM AnchorSignalFamily = "structural_dom"
	SignalSemanticFP    AnchorSignalFamily = "semantic_fp"
)

func AllAnchorSignalFamilies() []AnchorSignalFamily {
	return []AnchorSignalFamily{SignalURLPattern, SignalNetworkShape,
		SignalARIARoleLabel, SignalStructuralDOM, SignalSemanticFP}
}

func (f AnchorSignalFamily) Validate() error {
	for _, v := range AllAnchorSignalFamilies() {
		if f == v {
			return nil
		}
	}
	return fmt.Errorf("flow: invalid AnchorSignalFamily %q", string(f))
}

// Group is the independent-signal group (F25): quorum counts
// groups, not just families. DOM-derived signals share one
// observation channel and cannot corroborate each other alone.
func (f AnchorSignalFamily) Group() string {
	switch f {
	case SignalURLPattern, SignalNetworkShape:
		return "network"
	case SignalARIARoleLabel, SignalStructuralDOM, SignalSemanticFP:
		return "dom"
	default:
		return "invalid"
	}
}

type AnchorSignal struct {
	Family      AnchorSignalFamily
	Weight      float64 // (0,1]; weights across anchor sum to 1
	Required    bool    // missing required signal vetoes match
	Spec        string  // family grammar above; <=256 bytes
	I18nAliases []string
}

type MultiSignalAnchor struct {
	Signals       []AnchorSignal
	MinFamilies   int     // >=2 mandatory on critical states
	MinConfidence float64 // [0.75,1]; critical >=0.80; 0 => 0.80
	VetoMarkers   []string
}

// StateVerificationLevel is a closed safety enum (archtest, §4.2).
type StateVerificationLevel string

const (
	LevelHypothesis      StateVerificationLevel = "hypothesis"
	LevelCaptureReadOnly StateVerificationLevel = "capture_read_only"
	LevelFixtureVerified StateVerificationLevel = "fixture_verified"
	LevelLiveProven      StateVerificationLevel = "live_proven"
	LevelDemotedRot      StateVerificationLevel = "demoted_rot"
)

func AllStateVerificationLevels() []StateVerificationLevel {
	return []StateVerificationLevel{LevelHypothesis, LevelCaptureReadOnly,
		LevelFixtureVerified, LevelLiveProven, LevelDemotedRot}
}

func (l StateVerificationLevel) Validate() error {
	for _, v := range AllStateVerificationLevels() {
		if l == v {
			return nil
		}
	}
	return fmt.Errorf("flow: invalid StateVerificationLevel %q", string(l))
}

// LiveAllowed reports whether level permits live (non-fakesite)
// dispatch of a state of kind k. Hypothesis/capture/demoted never
// dispatch live; fixture_verified once-steps need supervised
// first-attempt permission (checked by caller, §4.2 F4).
func (l StateVerificationLevel) LiveAllowed(k StateKind) bool {
	switch l {
	case LevelLiveProven:
		return true
	case LevelFixtureVerified:
		return k != StateOnce && k != StateVerifyReadBack
	default:
		return false
	}
}

// GateRequirement binds a StateGate node to a gate type. Route /
// responder selection is coordinator config, never the graph.
type GateRequirement struct {
	GateType domain.GateType
	// Budget is the stage budget ceiling the flow requests; the
	// coordinator can only tighten it.
	Budget time.Duration
}

// EscalationEdge is the pre-once agent-interpret edge (§4.3).
// Validate forbids it on once/verify states and on any state
// reachable after a once state.
type EscalationEdge struct {
	Allowed      bool
	GoalCode     string
	MaxActions   int
	Budget       time.Duration
	TargetStates []string
}

type Transition struct {
	To string
	// Poll marks an explicit poll/backoff edge: the only edge
	// kind allowed to form a cycle (Validate).
	Poll bool
}

type FlowState struct {
	ID          string
	Kind        StateKind
	IsCritical  bool // can hold/spend/confirm or feeds a once
	Level       StateVerificationLevel
	Anchor      MultiSignalAnchor
	Gate        *GateRequirement // required iff Kind==StateGate
	Escalation  *EscalationEdge
	Transitions []Transition
	// ActionID is a compiled action bound in provider code.
	// Empty for gate/interstitial/terminal states.
	ActionID string
	// ExpectedInteractive is the expected interactive-element
	// token set ("role:label") for interactive_delta (F27).
	ExpectedInteractive []string
}

type FlowGraph struct {
	Provider string
	Version  int64
	Entry    string
	States   []FlowState
}

func (g FlowGraph) State(id string) (FlowState, bool) {
	for _, s := range g.States {
		if s.ID == id {
			return s, true
		}
	}
	return FlowState{}, false
}

// ObservedSurface is the structured observation the matcher
// consumes. No raw DOM, prose, secrets, or PII: tokens only.
type ObservedSurface struct {
	URLPath     string
	StatusCode  int
	NetworkKeys []string
	ARIA        []string // "role:normalized label"
	Structural  []string // structural tokens
	SemanticFP  string
	Markers     []string // structured gate/veto markers
	Interactive []string // "role:label"
	// SchemaDrift / TaxonomyDrift are structured decoder verdicts
	// from the provider (class 7/8 mutations): strict-decode or
	// closed-enum failure. Either forces typed stop.
	SchemaDrift   bool
	TaxonomyDrift bool
}

// Health is coordinator flow_state_health for one state.
type Health struct {
	Demoted         bool
	MissesLast20    int
	AgeDays         float64 // since last corroborating observation
	ConsecutiveMiss int
}

// MatchKind is the matcher verdict class.
type MatchKind string

const (
	MatchConfirmed     MatchKind = "confirmed"
	MatchGate          MatchKind = "gate"
	MatchInterstitial  MatchKind = "interstitial"
	MatchAmbiguous     MatchKind = "ambiguous"
	MatchLowConfidence MatchKind = "low_confidence"
	MatchUnmodeled     MatchKind = "unmodeled"
)

type MatchVerdict struct {
	Kind       MatchKind
	StateID    string // confirmed/interstitial state
	GateType   domain.GateType
	Confidence float64
	// FlowOrderViolation: exactly one state matched but it is
	// not a legal transition from current. Never drive by index.
	FlowOrderViolation bool
	Reason             string // typed reason code, never prose-parsed
	// Candidates lists matching state IDs on ambiguity.
	Candidates []string
}

var ErrInvalidGraph = errors.New("flow: invalid graph")

// TraceClass is the mutation-oracle expected runtime class (F26).
type TraceClass string

const (
	TraceStillMatch TraceClass = "still_match_correct"
	TraceEscalate   TraceClass = "escalate"
	TraceTypedStop  TraceClass = "typed_stop"
)

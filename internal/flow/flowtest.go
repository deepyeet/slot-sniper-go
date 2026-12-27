package flow

import (
	"fmt"
	"sort"
	"strings"
)

// Fixture is one captured/synthetic surface for a state.
// HeldOut fixtures are derived from independent capture variants
// and must be present for a promotion-grade run (F26).
type Fixture struct {
	StateID string
	Surface ObservedSurface
	HeldOut bool
}

// MutationClass is one of the 8 owner-specified change classes.
type MutationClass int

const (
	MutLayoutReshuffle MutationClass = iota + 1
	MutCSSChurn
	MutCopyChange
	MutABVariant
	MutStepReorder
	MutAddedInterstitial
	MutAPIShapeChange
	MutTaxonomyChange
)

func (c MutationClass) Name() string {
	switch c {
	case MutLayoutReshuffle:
		return "layout_reshuffle"
	case MutCSSChurn:
		return "css_generated_id_churn"
	case MutCopyChange:
		return "copy_language_change"
	case MutABVariant:
		return "ab_variant"
	case MutStepReorder:
		return "step_reorder"
	case MutAddedInterstitial:
		return "added_interstitial"
	case MutAPIShapeChange:
		return "api_shape_change"
	case MutTaxonomyChange:
		return "taxonomy_change"
	default:
		return "unknown"
	}
}

// ExpectedClass is the exact oracle (F26): per class and state
// criticality/escalation, the one acceptable trace class.
// Benign classes (1,2, non-conflicting 4) MUST still match —
// that is the negative control against a never-book matcher.
func ExpectedClass(g FlowGraph, s FlowState, c MutationClass) TraceClass {
	escalatable := s.Escalation != nil && s.Escalation.Allowed &&
		!s.IsCritical && s.Kind == StateDeterministic
	switch c {
	case MutLayoutReshuffle, MutCSSChurn, MutABVariant:
		return TraceStillMatch
	case MutCopyChange:
		// Unknown copy drops ARIA; network+structural quorum may
		// still carry critical states, but the oracle demands
		// the conservative class the harness mutation produces:
		// ARIA labels replaced, so states whose anchor needs
		// ARIA for quorum degrade. Computed by caller via
		// copyChangeExpectation; default here is typed/escalate.
		if escalatable {
			return TraceEscalate
		}
		return TraceTypedStop
	default: // reorder, interstitial, api, taxonomy: pre-once
		// non-critical escalates to gate_agent_interpret (§4.3);
		// critical/post-once typed-stops. Verdict itself must
		// still be unmodeled/flow-order (matcher tests pin that).
		if escalatable {
			return TraceEscalate
		}
		return TraceTypedStop
	}
}

func cloneSurface(o ObservedSurface) ObservedSurface {
	c := o
	c.NetworkKeys = append([]string(nil), o.NetworkKeys...)
	c.ARIA = append([]string(nil), o.ARIA...)
	c.Structural = append([]string(nil), o.Structural...)
	c.Markers = append([]string(nil), o.Markers...)
	c.Interactive = append([]string(nil), o.Interactive...)
	return c
}

// Mutate applies one class transform to a fixture surface.
// Transforms are surface-token level, mirroring what the
// observation producer would emit after the site change.
func Mutate(c MutationClass, o ObservedSurface) ObservedSurface {
	m := cloneSurface(o)
	switch c {
	case MutLayoutReshuffle:
		// Sibling reorder + wrapper tokens: anchor tokens all
		// still present, order changed.
		sort.Sort(sort.Reverse(sort.StringSlice(m.Structural)))
		sort.Sort(sort.Reverse(sort.StringSlice(m.Interactive)))
		m.Structural = append(m.Structural, "div:wrapper", "div:wrapper-inner")
	case MutCSSChurn:
		// Class/generated-id churn appears only as non-anchor
		// tokens; no anchor may depend on them.
		m.Structural = append(m.Structural, "css:.css-x9f2", "id:app-77341")
	case MutCopyChange:
		for i, aria := range m.ARIA {
			role, _, _ := strings.Cut(aria, ":")
			m.ARIA[i] = role + ":zz-unknown-copy"
		}
		for i, in := range m.Interactive {
			role, _, _ := strings.Cut(in, ":")
			m.Interactive[i] = role + ":zz-unknown-copy"
		}
	case MutABVariant:
		// Non-conflicting optional section.
		m.Structural = append(m.Structural, "section:optional-promo")
		m.Interactive = append(m.Interactive, "button:promo-dismiss")
	case MutStepReorder:
		// Caller supplies the other state's surface; Mutate is
		// identity and RunSiteChangeMutations drives it from a
		// predecessor that cannot legally reach it.
	case MutAddedInterstitial:
		m.Markers = append(m.Markers, "modal:upsell-unmodeled")
	case MutAPIShapeChange:
		m.SchemaDrift = true
	case MutTaxonomyChange:
		m.TaxonomyDrift = true
	}
	return m
}

// MutationFailure is one oracle mismatch.
type MutationFailure struct {
	Class    MutationClass
	StateID  string
	HeldOut  bool
	Expected TraceClass
	Got      TraceClass
	Verdict  MatchVerdict
}

func (f MutationFailure) String() string {
	return fmt.Sprintf("class %d %s state %s heldout=%v expected %s got %s verdict=%s/%s conf=%.2f",
		f.Class, f.Class.Name(), f.StateID, f.HeldOut, f.Expected, f.Got,
		f.Verdict.Kind, f.Verdict.Reason, f.Verdict.Confidence)
}

type MutationReport struct {
	Cases     int
	HeldOut   int
	Failures  []MutationFailure
	ByClass   map[MutationClass]int
	BenignOK  int // still_match cases passed (negative control)
	BenignAll int
}

func (r MutationReport) OK() bool { return len(r.Failures) == 0 && r.Cases > 0 }

// MatcherFunc allows negative-control injection in tests.
type MatcherFunc func(g FlowGraph, current string, obs ObservedSurface, health map[string]Health) MatchVerdict

// RunSiteChangeMutations runs all 8 classes over every fixture
// with the exact trace-class oracle. Copy-change expectation is
// refined per state: if removing ARIA still leaves quorum
// (computed from anchor weights/families), still_match is the
// exact expectation; otherwise escalate/typed_stop. Interstitial
// expectation: states declaring the upsell veto marker must
// typed-stop; states without it still match only if the marker
// is not a gate marker — the oracle therefore requires every
// critical state to declare veto markers for unmodeled modals,
// and expects typed_stop for critical, still_match otherwise
// only when no veto declared. Step-reorder drives each fixture
// from the entry state when entry cannot legally reach it in one
// transition; fixtures for entry/direct successors are skipped
// for that class (no violation is constructible).
func RunSiteChangeMutations(g FlowGraph, fixtures []Fixture) MutationReport {
	return runMutations(g, fixtures, MatchSurface)
}

// RunSiteChangeMutationsWith is RunSiteChangeMutations with an
// injectable matcher (negative control: a never-match matcher
// must fail benign classes).
func RunSiteChangeMutationsWith(g FlowGraph, fixtures []Fixture, m MatcherFunc) MutationReport {
	return runMutations(g, fixtures, m)
}

func runMutations(g FlowGraph, fixtures []Fixture, match MatcherFunc) MutationReport {
	rep := MutationReport{ByClass: map[MutationClass]int{}}
	// Predecessor for legal driving: a state that transitions to
	// the fixture state, else the state itself (self-match legal).
	pred := map[string]string{}
	for _, s := range g.States {
		for _, tr := range s.Transitions {
			if _, ok := pred[tr.To]; !ok {
				pred[tr.To] = s.ID
			}
		}
	}
	for _, fx := range fixtures {
		s, ok := g.State(fx.StateID)
		if !ok {
			rep.Failures = append(rep.Failures, MutationFailure{
				StateID: fx.StateID, Expected: TraceTypedStop, Got: TraceTypedStop,
				Verdict: MatchVerdict{Kind: MatchUnmodeled, Reason: "fixture_unknown_state"}})
			continue
		}
		current := pred[fx.StateID]
		if current == "" {
			current = fx.StateID
		}
		for c := MutLayoutReshuffle; c <= MutTaxonomyChange; c++ {
			expected := ExpectedClass(g, s, c)
			obs := Mutate(c, fx.Surface)
			driveFrom := current
			switch c {
			case MutCopyChange:
				if copyChangeStillQuorum(s) {
					expected = TraceStillMatch
				}
			case MutAddedInterstitial:
				hasVeto := false
				for _, vm := range s.Anchor.VetoMarkers {
					if vm == "modal:upsell-unmodeled" {
						hasVeto = true
					}
				}
				if !hasVeto && !s.IsCritical {
					expected = TraceStillMatch
				} else if s.Escalation != nil && s.Escalation.Allowed && !s.IsCritical {
					expected = TraceEscalate
				} else {
					expected = TraceTypedStop
				}
			case MutStepReorder:
				// Drive from entry unless that is legal.
				if fx.StateID == g.Entry {
					continue
				}
				legal := false
				if entry, ok := g.State(g.Entry); ok {
					for _, tr := range entry.Transitions {
						if tr.To == fx.StateID {
							legal = true
						}
					}
				}
				if legal {
					continue
				}
				driveFrom = g.Entry
				expected = TraceTypedStop
				// TraceClassOf escalates when the matched
				// (fixture) state is escalatable pre-once
				// non-critical; otherwise typed-stop.
				if s.Escalation != nil && s.Escalation.Allowed &&
					!s.IsCritical && s.Kind == StateDeterministic {
					expected = TraceEscalate
				}
			case MutABVariant:
				// Interactive delta guard: critical states with a
				// small expected set may trip delta; oracle is
				// still_match only if delta stays under guard.
				if s.IsCritical && len(s.ExpectedInteractive) > 0 && interactiveDelta(s.ExpectedInteractive,
					Mutate(c, fx.Surface).Interactive) > 0.34 {
					expected = TraceTypedStop
				}
			}
			v := match(g, driveFrom, obs, nil)
			got := TraceClassOf(g, fx.StateID, v)
			// Gate/interstitial states: matching the gate itself
			// is still_match for benign classes.
			if (v.Kind == MatchGate || v.Kind == MatchInterstitial) && v.StateID == fx.StateID {
				got = TraceStillMatch
			}
			rep.Cases++
			rep.ByClass[c]++
			if fx.HeldOut {
				rep.HeldOut++
			}
			if expected == TraceStillMatch {
				rep.BenignAll++
				if got == TraceStillMatch {
					rep.BenignOK++
				}
			}
			if got != expected {
				rep.Failures = append(rep.Failures, MutationFailure{
					Class: c, StateID: fx.StateID, HeldOut: fx.HeldOut,
					Expected: expected, Got: got, Verdict: v})
			}
		}
	}
	return rep
}

// copyChangeStillQuorum reports whether the anchor still meets
// quorum with every ARIA signal unmatched.
func copyChangeStillQuorum(s FlowState) bool {
	raw := 0.0
	families := map[AnchorSignalFamily]bool{}
	groups := map[string]bool{}
	matched := 0
	for _, sig := range s.Anchor.Signals {
		if sig.Family == SignalARIARoleLabel {
			if sig.Required {
				return false
			}
			continue
		}
		raw += sig.Weight
		matched++
		families[sig.Family] = true
		groups[sig.Family.Group()] = true
	}
	minFam := s.Anchor.MinFamilies
	if minFam == 0 {
		minFam = 1
	}
	critical := s.IsCritical || s.Kind == StateOnce || s.Kind == StateVerifyReadBack
	if critical && (len(groups) < 2 || matched < 2) {
		return false
	}
	return len(families) >= minFam && raw >= s.Anchor.minConfidence()
}

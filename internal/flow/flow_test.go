package flow

import (
	"testing"
	"time"

	"slot-sniper/internal/domain"
)

func anchor(url, aria string) MultiSignalAnchor {
	return MultiSignalAnchor{MinFamilies: 2, MinConfidence: 0.80,
		VetoMarkers: []string{"modal:upsell-unmodeled"},
		Signals: []AnchorSignal{
			{Family: SignalURLPattern, Weight: 0.4, Required: true, Spec: url},
			{Family: SignalNetworkShape, Weight: 0.3, Spec: "status=200;keys=state"},
			{Family: SignalARIARoleLabel, Weight: 0.3, Spec: aria, I18nAliases: []string{"alias"}},
		}}
}

func testGraph() FlowGraph {
	return FlowGraph{Provider: "test", Version: 1, Entry: "S0", States: []FlowState{
		{ID: "S0", Kind: StateDeterministic, Level: LevelFixtureVerified,
			Anchor:      anchor(`^/start$`, "button:start"),
			Escalation:  &EscalationEdge{Allowed: true, GoalCode: "interpret_state", MaxActions: 4, Budget: time.Minute, TargetStates: []string{"S1"}},
			Transitions: []Transition{{To: "S1"}, {To: "S0", Poll: true}}},
		{ID: "S1", Kind: StateDeterministic, IsCritical: true, Level: LevelFixtureVerified,
			Anchor:              anchor(`^/party$`, "button:party"),
			ExpectedInteractive: []string{"button:party", "button:back", "link:help", "button:next"},
			Transitions:         []Transition{{To: "G1"}}},
		{ID: "G1", Kind: StateGate, Level: LevelFixtureVerified,
			Gate:        &GateRequirement{GateType: domain.GateTypeSiteChallenge, Budget: time.Minute},
			Anchor:      anchor(`^/challenge$`, "button:verify"),
			Transitions: []Transition{{To: "S2"}}},
		{ID: "S2", Kind: StateOnce, IsCritical: true, Level: LevelHypothesis,
			Anchor:      anchor(`^/hold$`, "button:hold"),
			Transitions: []Transition{{To: "S3"}}},
		{ID: "S3", Kind: StateVerifyReadBack, IsCritical: true, Level: LevelHypothesis,
			Anchor:      anchor(`^/done$`, "heading:done"),
			Transitions: []Transition{{To: "S4"}}},
		{ID: "S4", Kind: StateTerminal, Level: LevelHypothesis,
			Anchor: anchor(`^/end$`, "heading:end")},
	}}
}

func surface(path, aria string) ObservedSurface {
	return ObservedSurface{URLPath: path, StatusCode: 200,
		NetworkKeys: []string{"state"}, ARIA: []string{aria},
		Interactive: []string{"button:party", "button:back", "link:help", "button:next"}}
}

func TestFlowValidateRejectsSingleSignalCriticalAnchorsAndPostOnceEscalation(t *testing.T) {
	g := testGraph()
	if err := g.Validate(); err != nil {
		t.Fatalf("valid graph rejected: %v", err)
	}
	cases := map[string]func(*FlowGraph){
		"single signal critical": func(g *FlowGraph) {
			g.States[1].Anchor.Signals = g.States[1].Anchor.Signals[:1]
			g.States[1].Anchor.Signals[0].Weight = 1
		},
		"css anchor": func(g *FlowGraph) {
			g.States[1].Anchor.Signals[2] = AnchorSignal{Family: SignalStructuralDOM, Weight: 0.3, Spec: ".css-abc"}
		},
		"bare copy aria": func(g *FlowGraph) {
			g.States[1].Anchor.Signals[2].Spec = "party"
		},
		"post-once escalation": func(g *FlowGraph) {
			g.States[4].Escalation = &EscalationEdge{Allowed: true, GoalCode: "x", MaxActions: 1}
		},
		"once escalation": func(g *FlowGraph) {
			g.States[3].Escalation = &EscalationEdge{Allowed: true, GoalCode: "x", MaxActions: 1}
		},
		"cycle no poll": func(g *FlowGraph) {
			g.States[1].Transitions = append(g.States[1].Transitions, Transition{To: "S0"})
		},
		"weights": func(g *FlowGraph) { g.States[0].Anchor.Signals[0].Weight = 0.9 },
		"critical one group": func(g *FlowGraph) {
			g.States[1].Anchor.Signals = []AnchorSignal{
				{Family: SignalARIARoleLabel, Weight: 0.5, Spec: "button:party"},
				{Family: SignalStructuralDOM, Weight: 0.5, Spec: "form:party"},
			}
		},
		"gate missing req": func(g *FlowGraph) { g.States[2].Gate = nil },
	}
	for name, mutate := range cases {
		g2 := testGraph()
		mutate(&g2)
		if err := g2.Validate(); err == nil {
			t.Errorf("%s: Validate passed, want error", name)
		}
	}
}

func TestFlowMatcherQuorumDecayVetoAmbiguityAndFlowOrderViolation(t *testing.T) {
	g := testGraph()
	// Confirmed legal.
	v := MatchSurface(g, "S0", surface("/party", "button:party now"), nil)
	if v.Kind != MatchConfirmed || v.StateID != "S1" {
		t.Fatalf("legal match = %+v", v)
	}
	// Flow order violation: S3 surface from S0.
	v = MatchSurface(g, "S0", surface("/done", "heading:done"), nil)
	if !v.FlowOrderViolation || v.Kind != MatchUnmodeled {
		t.Fatalf("order violation = %+v", v)
	}
	// Gate marker veto-first.
	obs := surface("/party", "button:party")
	obs.Markers = []string{"data-gate=captcha"}
	if v = MatchSurface(g, "S0", obs, nil); v.Kind != MatchGate || v.GateType != domain.GateTypeSiteChallenge {
		t.Fatalf("gate marker = %+v", v)
	}
	// Veto marker unmodeled.
	obs.Markers = []string{"modal:upsell-unmodeled"}
	if v = MatchSurface(g, "S0", obs, nil); v.Kind != MatchUnmodeled {
		t.Fatalf("veto = %+v", v)
	}
	// Decay no floor: 200 days old cannot match.
	v = MatchSurface(g, "S0", surface("/party", "button:party"),
		map[string]Health{"S1": {AgeDays: 200}})
	if v.Kind == MatchConfirmed {
		t.Fatalf("stale anchor matched: %+v", v)
	}
	// Drift penalty.
	v = MatchSurface(g, "S0", surface("/party", "button:party"),
		map[string]Health{"S1": {MissesLast20: 20}})
	if v.Kind == MatchConfirmed {
		t.Fatalf("drifted anchor matched: %+v", v)
	}
	// Demoted state never matches.
	v = MatchSurface(g, "S0", surface("/party", "button:party"),
		map[string]Health{"S1": {Demoted: true}})
	if v.Kind == MatchConfirmed {
		t.Fatalf("demoted matched: %+v", v)
	}
	// Schema drift typed stop.
	obs = surface("/party", "button:party")
	obs.SchemaDrift = true
	if v = MatchSurface(g, "S0", obs, nil); v.Kind != MatchUnmodeled {
		t.Fatalf("schema drift = %+v", v)
	}
	// Low confidence: only URL.
	obs = ObservedSurface{URLPath: "/party", StatusCode: 500}
	if v = MatchSurface(g, "S0", obs, nil); v.Kind != MatchLowConfidence {
		t.Fatalf("low conf = %+v", v)
	}
	// Interactive delta on critical.
	obs = surface("/party", "button:party")
	obs.Interactive = []string{"button:evil1", "button:evil2", "button:evil3", "button:evil4"}
	if v = MatchSurface(g, "S0", obs, nil); v.Kind != MatchAmbiguous {
		t.Fatalf("interactive delta = %+v", v)
	}
}

func TestFlowMutationOracleAndNegativeControl(t *testing.T) {
	g := testGraph()
	fixtures := []Fixture{
		{StateID: "S0", Surface: surface("/start", "button:start")},
		{StateID: "S1", Surface: surface("/party", "button:party"), HeldOut: true},
		{StateID: "S2", Surface: surface("/hold", "button:hold")},
		{StateID: "S3", Surface: surface("/done", "heading:done"), HeldOut: true},
	}
	rep := RunSiteChangeMutations(g, fixtures)
	if !rep.OK() {
		for _, f := range rep.Failures {
			t.Error(f.String())
		}
		t.Fatalf("mutations failed: %+v", rep)
	}
	if rep.HeldOut == 0 || rep.BenignOK != rep.BenignAll || rep.BenignAll == 0 {
		t.Fatalf("heldout/benign accounting: %+v", rep)
	}
	// Negative control: never-match matcher must fail benign.
	never := func(FlowGraph, string, ObservedSurface, map[string]Health) MatchVerdict {
		return MatchVerdict{Kind: MatchUnmodeled, Reason: "never"}
	}
	rep2 := RunSiteChangeMutationsWith(g, fixtures, never)
	if rep2.OK() || rep2.BenignOK != 0 {
		t.Fatalf("negative control passed oracle: %+v", rep2)
	}
}

func TestFlowCriticalSingleGroupAblation(t *testing.T) {
	g := testGraph()
	// Only DOM group present (ARIA), network absent: critical S1
	// must not match even though ARIA weight alone is present.
	obs := ObservedSurface{URLPath: "/other", StatusCode: 500, ARIA: []string{"button:party"}}
	if v := MatchSurface(g, "S0", obs, nil); v.Kind == MatchConfirmed {
		t.Fatalf("single-group matched critical: %+v", v)
	}
	// Only network group (URL+shape, no ARIA): raw 0.7 < 0.80.
	obs = ObservedSurface{URLPath: "/party", StatusCode: 200, NetworkKeys: []string{"state"}}
	if v := MatchSurface(g, "S0", obs, nil); v.Kind == MatchConfirmed {
		t.Fatalf("network-only matched critical: %+v", v)
	}
}

package examplecafe

// Flow graph (G4b, §4.6): S0-S11 + G1/G2, every state
// LevelHypothesis (0/12 verified). Live dispatch is blocked by
// the engine hypothesis guard under all flags; fakesite only
// until supervised capture (G5) promotes states.

import (
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/flow"
)

func cafeAnchor(path, aria string) flow.MultiSignalAnchor {
	return flow.MultiSignalAnchor{MinFamilies: 2, MinConfidence: 0.80,
		VetoMarkers: []string{"modal:upsell-unmodeled"},
		Signals: []flow.AnchorSignal{
			{Family: flow.SignalURLPattern, Weight: 0.4, Required: true, Spec: "^" + path + "$"},
			{Family: flow.SignalNetworkShape, Weight: 0.3, Spec: "status=200;keys=state"},
			{Family: flow.SignalARIARoleLabel, Weight: 0.3, Spec: aria, I18nAliases: []string{"alias"}},
		}}
}

func escalatable(target string) *flow.EscalationEdge {
	return &flow.EscalationEdge{Allowed: true, GoalCode: "interpret_state",
		MaxActions: 4, Budget: time.Minute, TargetStates: []string{target}}
}

// FlowGraph returns the café booking flow. All states hypothesis.
func FlowGraph() flow.FlowGraph {
	h := flow.LevelHypothesis
	return flow.FlowGraph{Provider: ProviderName, Version: 1, Entry: "S0", States: []flow.FlowState{
		{ID: "S0", Kind: flow.StateDeterministic, Level: h, ActionID: "store_select",
			Anchor: cafeAnchor("/examplecafe/store", "button:store"), Escalation: escalatable("S1"),
			Transitions: []flow.Transition{{To: "S1"}}},
		{ID: "S1", Kind: flow.StateDeterministic, Level: h, ActionID: "terms",
			Anchor: cafeAnchor(PathTerms, "button:terms"), Escalation: escalatable("S2"),
			Transitions: []flow.Transition{{To: "S2"}}},
		{ID: "S2", Kind: flow.StateDeterministic, Level: h, ActionID: StepAgreeTerms,
			Anchor: cafeAnchor("/examplecafe/terms/agree", "button:agree"), Escalation: escalatable("G1"),
			Transitions: []flow.Transition{{To: "G1"}}},
		{ID: "G1", Kind: flow.StateGate, Level: h,
			Gate:        &flow.GateRequirement{GateType: domain.GateTypeSiteChallenge, Budget: 2 * time.Minute},
			Anchor:      cafeAnchor("/examplecafe/challenge", "button:verify"),
			Transitions: []flow.Transition{{To: "S3"}}},
		{ID: "S3", Kind: flow.StateDeterministic, IsCritical: true, Level: h, ActionID: StepSetParty,
			Anchor:              cafeAnchor("/examplecafe/party", "button:party"),
			ExpectedInteractive: []string{"button:party", "button:back", "link:help", "button:next"},
			Transitions:         []flow.Transition{{To: "S4"}}},
		{ID: "S4", Kind: flow.StateDeterministic, IsCritical: true, Level: h, ActionID: StepScanCalendar,
			Anchor:              cafeAnchor("/examplecafe/calendar", "button:calendar"),
			ExpectedInteractive: []string{"button:calendar", "button:back", "link:help", "button:next"},
			Transitions:         []flow.Transition{{To: "S5"}, {To: "S10"}, {To: "S4", Poll: true}}},
		{ID: "S5", Kind: flow.StateOnce, IsCritical: true, Level: h, ActionID: StepSelectSlot,
			Anchor:      cafeAnchor("/examplecafe/slot/select", "button:select"),
			Transitions: []flow.Transition{{To: "S6"}}},
		{ID: "S6", Kind: flow.StateDeterministic, IsCritical: true, Level: h, ActionID: StepSubmitIdentity,
			Anchor:      cafeAnchor("/examplecafe/identity", "button:identity"),
			Transitions: []flow.Transition{{To: "G2"}}},
		{ID: "G2", Kind: flow.StateGate, Level: h,
			Gate:        &flow.GateRequirement{GateType: domain.GateTypeMailboxCheck, Budget: 5 * time.Minute},
			Anchor:      cafeAnchor("/examplecafe/email-code", "button:code"),
			Transitions: []flow.Transition{{To: "S7"}}},
		{ID: "S7", Kind: flow.StateDeterministic, IsCritical: true, Level: h, ActionID: StepSkipGoods,
			Anchor:      cafeAnchor("/examplecafe/goods", "button:skip"),
			Transitions: []flow.Transition{{To: "S8"}}},
		{ID: "S8", Kind: flow.StateOnce, IsCritical: true, Level: h, ActionID: StepConfirm,
			Anchor:      cafeAnchor("/examplecafe/confirm", "button:confirm"),
			Transitions: []flow.Transition{{To: "S9"}}},
		{ID: "S9", Kind: flow.StateVerifyReadBack, IsCritical: true, Level: h, ActionID: StepVerifyReadback,
			Anchor:      cafeAnchor(PathReservation, "heading:reservation"),
			Transitions: []flow.Transition{{To: "S11"}}},
		{ID: "S10", Kind: flow.StateInterstitial, Level: h,
			Anchor:      cafeAnchor("/examplecafe/congestion", "heading:congestion"),
			Transitions: []flow.Transition{{To: "S4", Poll: true}}},
		{ID: "S11", Kind: flow.StateTerminal, Level: h,
			Anchor: cafeAnchor("/examplecafe/done", "heading:done")},
	}}
}

// FlowFixtures returns synthetic fakesite surfaces per state
// (held-out duplicates included for mutation accounting).
func FlowFixtures() []flow.Fixture {
	surfaces := map[string][2]string{
		"S0":  {"/examplecafe/store", "button:store"},
		"S1":  {PathTerms, "button:terms"},
		"S2":  {"/examplecafe/terms/agree", "button:agree"},
		"G1":  {"/examplecafe/challenge", "button:verify"},
		"S3":  {"/examplecafe/party", "button:party"},
		"S4":  {"/examplecafe/calendar", "button:calendar"},
		"S5":  {"/examplecafe/slot/select", "button:select"},
		"S6":  {"/examplecafe/identity", "button:identity"},
		"G2":  {"/examplecafe/email-code", "button:code"},
		"S7":  {"/examplecafe/goods", "button:skip"},
		"S8":  {"/examplecafe/confirm", "button:confirm"},
		"S9":  {PathReservation, "heading:reservation"},
		"S10": {"/examplecafe/congestion", "heading:congestion"},
		"S11": {"/examplecafe/done", "heading:done"},
	}
	interactive := map[string][]string{
		"S3": {"button:party", "button:back", "link:help", "button:next"},
		"S4": {"button:calendar", "button:back", "link:help", "button:next"},
	}
	var out []flow.Fixture
	for _, id := range []string{"S0", "S1", "S2", "G1", "S3", "S4", "S5", "S6", "G2", "S7", "S8", "S9", "S10", "S11"} {
		p := surfaces[id]
		s := flow.ObservedSurface{URLPath: p[0], StatusCode: 200,
			NetworkKeys: []string{"state"}, ARIA: []string{p[1]},
			Interactive: interactive[id]}
		out = append(out, flow.Fixture{StateID: id, Surface: s})
		out = append(out, flow.Fixture{StateID: id, Surface: s, HeldOut: true})
	}
	return out
}

package flow

import (
	"math"
	"regexp"
	"sort"
	"strings"

	"slot-sniper/internal/domain"
)

// gateMarkers maps structured surface markers to gate types.
// Marker presence short-circuits normal matching (veto-first).
var gateMarkers = map[string]domain.GateType{
	"data-gate=captcha":    domain.GateTypeSiteChallenge,
	"recaptcha-container":  domain.GateTypeSiteChallenge,
	"data-gate=email-code": domain.GateTypeMailboxCheck,
	"data-gate=payment":    domain.GateTypePaymentPermit,
	"data-gate=consent":    domain.GateTypeConsentAck,
	"data-gate=reauth":     domain.GateTypeReauth,
	"x-slot-gate=captcha":  domain.GateTypeSiteChallenge,
	"x-slot-gate=otp":      domain.GateTypeMailboxCheck,
	"x-slot-gate=payment":  domain.GateTypePaymentPermit,
	"x-slot-gate=consent":  domain.GateTypeConsentAck,
	"x-slot-gate=auth":     domain.GateTypeReauth,
}

func signalMatches(sig AnchorSignal, obs ObservedSurface) bool {
	switch sig.Family {
	case SignalURLPattern:
		re, err := regexp.Compile(sig.Spec)
		if err != nil {
			return false
		}
		return re.MatchString(obs.URLPath)
	case SignalNetworkShape:
		status, keys, err := parseNetworkSpec(sig.Spec)
		if err != nil {
			return false
		}
		if status != 0 && obs.StatusCode != status {
			return false
		}
		have := map[string]bool{}
		for _, k := range obs.NetworkKeys {
			have[k] = true
		}
		for _, k := range keys {
			if !have[k] {
				return false
			}
		}
		return true
	case SignalARIARoleLabel:
		role, token, _ := strings.Cut(sig.Spec, ":")
		tokens := append([]string{token}, sig.I18nAliases...)
		for _, aria := range obs.ARIA {
			r, label, ok := strings.Cut(aria, ":")
			if !ok || r != role {
				continue
			}
			for _, t := range tokens {
				if strings.Contains(strings.ToLower(label), strings.ToLower(t)) {
					return true
				}
			}
		}
		return false
	case SignalStructuralDOM:
		for _, tok := range obs.Structural {
			if tok == sig.Spec {
				return true
			}
		}
		return false
	case SignalSemanticFP:
		return obs.SemanticFP != "" && obs.SemanticFP == sig.Spec
	default:
		return false
	}
}

// effectiveConfidence = raw * time_decay * (1-drift_penalty).
// time_decay has NO floor (F25): stale anchors must cross below
// threshold and demote rather than match forever.
func effectiveConfidence(raw float64, h Health) float64 {
	decay := math.Max(0, 1.0-0.005*math.Max(0, h.AgeDays-14))
	drift := math.Min(0.30, 0.05*float64(h.MissesLast20))
	return raw * decay * (1.0 - drift)
}

// interactiveDelta is the symmetric-difference ratio between
// expected and observed interactive token sets (F27).
func interactiveDelta(expected, observed []string) float64 {
	if len(expected) == 0 {
		if len(observed) > 0 {
			return 1.0
		}
		return 0
	}
	exp := map[string]bool{}
	for _, e := range expected {
		exp[e] = true
	}
	obs := map[string]bool{}
	for _, o := range observed {
		obs[o] = true
	}
	diff := 0
	for e := range exp {
		if !obs[e] {
			diff++
		}
	}
	for o := range obs {
		if !exp[o] {
			diff++
		}
	}
	return float64(diff) / float64(len(exp)+len(obs))
}

type candidate struct {
	state      FlowState
	confidence float64
	signals    int // matched signal count (specificity)
}

// MatchSurface evaluates obs against ALL states (never by step
// index): gate markers first, veto second, quorum third,
// specificity/ambiguity last. current is the state the runtime
// believes it is in ("" = before entry; only entry is legal).
// health is per-state coordinator health; nil means healthy.
func MatchSurface(g FlowGraph, current string, obs ObservedSurface, health map[string]Health) MatchVerdict {
	if obs.SchemaDrift || obs.TaxonomyDrift {
		return MatchVerdict{Kind: MatchUnmodeled, Reason: "schema_or_taxonomy_drift"}
	}
	for _, m := range obs.Markers {
		if gt, ok := gateMarkers[strings.ToLower(m)]; ok {
			return MatchVerdict{Kind: MatchGate, GateType: gt, Reason: "gate_marker"}
		}
	}
	markerSet := map[string]bool{}
	for _, m := range obs.Markers {
		markerSet[m] = true
	}
	var matches []candidate
	bestPartial := 0.0
	vetoed := false
	for _, s := range g.States {
		h := health[s.ID]
		if h.Demoted || s.Level == LevelDemotedRot {
			continue
		}
		veto := false
		for _, vm := range s.Anchor.VetoMarkers {
			if markerSet[vm] {
				veto = true
				break
			}
		}
		if veto {
			vetoed = true
			continue
		}
		raw, matched := 0.0, 0
		families := map[AnchorSignalFamily]bool{}
		groups := map[string]bool{}
		requiredOK := true
		for _, sig := range s.Anchor.Signals {
			if signalMatches(sig, obs) {
				raw += sig.Weight
				matched++
				families[sig.Family] = true
				groups[sig.Family.Group()] = true
			} else if sig.Required {
				requiredOK = false
			}
		}
		conf := effectiveConfidence(raw, h)
		if conf > bestPartial {
			bestPartial = conf
		}
		critical := s.IsCritical || s.Kind == StateOnce || s.Kind == StateVerifyReadBack
		minFam := s.Anchor.MinFamilies
		if minFam == 0 {
			minFam = 1
		}
		if !requiredOK || len(families) < minFam || conf < s.Anchor.minConfidence() {
			continue
		}
		if critical && (len(groups) < 2 || len(families) < 2 || matched < 2) {
			continue
		}
		if critical && len(s.ExpectedInteractive) > 0 && interactiveDelta(s.ExpectedInteractive, obs.Interactive) > 0.34 {
			// Unmodeled-interstitial residual: quorum matched but
			// the interactive surface changed materially.
			return MatchVerdict{Kind: MatchAmbiguous, StateID: s.ID,
				Confidence: conf, Reason: "interactive_delta",
				Candidates: []string{s.ID}}
		}
		matches = append(matches, candidate{s, conf, matched})
	}
	if len(matches) == 0 {
		if vetoed {
			// Modeled interstitial may still match on its own
			// anchor above; reaching here means unmodeled veto.
			return MatchVerdict{Kind: MatchUnmodeled, Confidence: bestPartial, Reason: "veto_marker"}
		}
		if bestPartial > 0 {
			return MatchVerdict{Kind: MatchLowConfidence, Confidence: bestPartial, Reason: "below_quorum"}
		}
		return MatchVerdict{Kind: MatchUnmodeled, Reason: "no_state_matched"}
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].confidence != matches[j].confidence {
			return matches[i].confidence > matches[j].confidence
		}
		return matches[i].state.ID < matches[j].state.ID
	})
	// Specificity (F27): top wins only with margin >=0.05 over
	// runner-up, or strictly more matched signals at equal conf.
	if len(matches) > 1 {
		top, second := matches[0], matches[1]
		margin := top.confidence - second.confidence
		if margin < 0.05 && top.signals <= second.signals {
			ids := make([]string, len(matches))
			for i, m := range matches {
				ids[i] = m.state.ID
			}
			return MatchVerdict{Kind: MatchAmbiguous, Confidence: top.confidence,
				Reason: "multiple_states_matched", Candidates: ids}
		}
	}
	top := matches[0]
	// Legal-transition check: confirmed only if top is current,
	// entry (from ""), or a declared transition from current.
	legal := top.state.ID == current ||
		(current == "" && top.state.ID == g.Entry)
	if !legal && current != "" {
		if cur, ok := g.State(current); ok {
			for _, tr := range cur.Transitions {
				if tr.To == top.state.ID {
					legal = true
					break
				}
			}
		}
	}
	if !legal {
		return MatchVerdict{Kind: MatchUnmodeled, StateID: top.state.ID,
			Confidence: top.confidence, FlowOrderViolation: true,
			Reason: "flow_order_violation"}
	}
	if top.state.Kind == StateInterstitial {
		return MatchVerdict{Kind: MatchInterstitial, StateID: top.state.ID,
			Confidence: top.confidence, Reason: "modeled_interstitial"}
	}
	if top.state.Kind == StateGate && top.state.Gate != nil {
		return MatchVerdict{Kind: MatchGate, StateID: top.state.ID,
			GateType: top.state.Gate.GateType, Confidence: top.confidence,
			Reason: "gate_state_matched"}
	}
	return MatchVerdict{Kind: MatchConfirmed, StateID: top.state.ID,
		Confidence: top.confidence, Reason: "quorum"}
}

// TraceClassOf maps a verdict to the mutation-oracle class for a
// state: confirmed-correct is still_match; low-confidence on a
// non-critical pre-once state with escalation is escalate; every
// other non-match is typed_stop. Wrong-state confirmation is
// typed_stop (the oracle failure that matters).
func TraceClassOf(g FlowGraph, wantStateID string, v MatchVerdict) TraceClass {
	if v.Kind == MatchConfirmed && v.StateID == wantStateID {
		return TraceStillMatch
	}
	if v.Kind == MatchInterstitial && v.StateID == wantStateID {
		return TraceStillMatch
	}
	if v.Kind == MatchLowConfidence || v.Kind == MatchUnmodeled {
		if s, ok := g.State(wantStateID); ok && s.Escalation != nil && s.Escalation.Allowed &&
			!s.IsCritical && s.Kind == StateDeterministic {
			return TraceEscalate
		}
	}
	return TraceTypedStop
}

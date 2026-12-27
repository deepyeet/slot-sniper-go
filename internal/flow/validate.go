package flow

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// forbiddenAnchorSpec rejects CSS-class / generated-ID / bare-copy
// anchors (§4.2 rule 1). Structural specs are tokens like
// "form:identity"; anything selector-shaped is refused.
func forbiddenAnchorSpec(fam AnchorSignalFamily, spec string) bool {
	s := strings.ToLower(spec)
	for _, bad := range []string{".css-", "._", "[id^=", "react-", "#app", "nth-child", "nth-of-type", " > ", "::"} {
		if strings.Contains(s, bad) {
			return true
		}
	}
	if strings.HasPrefix(s, ".") || strings.HasPrefix(s, "#") {
		return true
	}
	if fam == SignalStructuralDOM {
		// Strict token grammar kind:name, lowercase alnum/-/_.
		kind, name, ok := strings.Cut(spec, ":")
		if !ok || kind == "" || name == "" {
			return true
		}
		for _, r := range spec {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == ':' || r == '-' || r == '_') {
				return true
			}
		}
	}
	if fam == SignalARIARoleLabel {
		role, token, ok := strings.Cut(spec, ":")
		if !ok || role == "" || token == "" {
			return true // bare text alone never anchors
		}
	}
	return false
}

func validateSpecGrammar(sig AnchorSignal) error {
	if len(sig.Spec) == 0 || len(sig.Spec) > 256 {
		return fmt.Errorf("spec length %d out of (0,256]", len(sig.Spec))
	}
	if forbiddenAnchorSpec(sig.Family, sig.Spec) {
		return fmt.Errorf("forbidden anchor spec %q", sig.Spec)
	}
	switch sig.Family {
	case SignalURLPattern:
		if _, err := regexp.Compile(sig.Spec); err != nil {
			return fmt.Errorf("url_pattern spec: %w", err)
		}
		if strings.Contains(sig.Spec, "?") && !strings.Contains(sig.Spec, `\?`) {
			// Query strings carry tokens; anchors match path only.
			// A literal ? in regex is a quantifier, allowed only
			// after a group/class; simplest fail-closed: reject
			// "?token=" shapes.
			if strings.Contains(sig.Spec, "=") {
				return fmt.Errorf("url_pattern spec must not match query")
			}
		}
	case SignalNetworkShape:
		if _, _, err := parseNetworkSpec(sig.Spec); err != nil {
			return err
		}
	case SignalARIARoleLabel, SignalStructuralDOM, SignalSemanticFP:
		// token grammars checked above / exact match
	default:
		return sig.Family.Validate()
	}
	return nil
}

// parseNetworkSpec parses "status=200;keys=a,b" (either part may
// be omitted, not both).
func parseNetworkSpec(spec string) (status int, keys []string, err error) {
	for _, part := range strings.Split(spec, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return 0, nil, fmt.Errorf("network_shape part %q", part)
		}
		switch k {
		case "status":
			status, err = strconv.Atoi(v)
			if err != nil || status < 100 || status > 599 {
				return 0, nil, fmt.Errorf("network_shape status %q", v)
			}
		case "keys":
			for _, key := range strings.Split(v, ",") {
				if key == "" {
					return 0, nil, fmt.Errorf("network_shape empty key")
				}
				keys = append(keys, key)
			}
		default:
			return 0, nil, fmt.Errorf("network_shape unknown part %q", k)
		}
	}
	if status == 0 && len(keys) == 0 {
		return 0, nil, fmt.Errorf("network_shape spec empty")
	}
	return status, keys, nil
}

func (a MultiSignalAnchor) minConfidence() float64 {
	if a.MinConfidence == 0 {
		return 0.80
	}
	return a.MinConfidence
}

// Validate mechanically enforces §4.2/§4.3 graph rules. It is run
// at registration and in tests; a graph that fails never runs.
func (g FlowGraph) Validate() error {
	if g.Provider == "" || g.Version <= 0 || g.Entry == "" {
		return fmt.Errorf("%w: provider/version/entry required", ErrInvalidGraph)
	}
	byID := map[string]FlowState{}
	for _, s := range g.States {
		if s.ID == "" {
			return fmt.Errorf("%w: empty state id", ErrInvalidGraph)
		}
		if _, dup := byID[s.ID]; dup {
			return fmt.Errorf("%w: duplicate state %s", ErrInvalidGraph, s.ID)
		}
		byID[s.ID] = s
	}
	if _, ok := byID[g.Entry]; !ok {
		return fmt.Errorf("%w: entry %s not a state", ErrInvalidGraph, g.Entry)
	}
	// States reachable after a once dispatch (post-once set).
	postOnce := map[string]bool{}
	queue := []string{}
	for _, s := range g.States {
		if s.Kind == StateOnce {
			for _, tr := range s.Transitions {
				queue = append(queue, tr.To)
			}
		}
	}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if postOnce[id] {
			continue
		}
		postOnce[id] = true
		if st, ok := byID[id]; ok {
			for _, tr := range st.Transitions {
				queue = append(queue, tr.To)
			}
		}
	}
	for _, s := range g.States {
		if err := s.Kind.Validate(); err != nil {
			return fmt.Errorf("%w: state %s: %v", ErrInvalidGraph, s.ID, err)
		}
		if err := s.Level.Validate(); err != nil {
			return fmt.Errorf("%w: state %s: %v", ErrInvalidGraph, s.ID, err)
		}
		if s.Kind == StateGate {
			if s.Gate == nil {
				return fmt.Errorf("%w: gate state %s missing GateRequirement", ErrInvalidGraph, s.ID)
			}
			if err := s.Gate.GateType.Validate(); err != nil {
				return fmt.Errorf("%w: gate state %s: %v", ErrInvalidGraph, s.ID, err)
			}
		} else if s.Gate != nil {
			return fmt.Errorf("%w: non-gate state %s carries GateRequirement", ErrInvalidGraph, s.ID)
		}
		if s.Kind == StateTerminal && len(s.Transitions) > 0 {
			return fmt.Errorf("%w: terminal state %s has transitions", ErrInvalidGraph, s.ID)
		}
		for _, tr := range s.Transitions {
			if _, ok := byID[tr.To]; !ok {
				return fmt.Errorf("%w: state %s -> unknown %s", ErrInvalidGraph, s.ID, tr.To)
			}
			if tr.Poll && (byID[tr.To].Kind == StateOnce || postOnce[tr.To]) {
				return fmt.Errorf("%w: poll edge %s->%s re-enters once/post-once", ErrInvalidGraph, s.ID, tr.To)
			}
		}
		// Escalation: pre-once, non-critical deterministic only.
		if s.Escalation != nil && s.Escalation.Allowed {
			if s.Kind != StateDeterministic || s.IsCritical || postOnce[s.ID] {
				return fmt.Errorf("%w: escalation forbidden on state %s (kind=%s critical=%v postOnce=%v)",
					ErrInvalidGraph, s.ID, s.Kind, s.IsCritical, postOnce[s.ID])
			}
			if s.Escalation.GoalCode == "" || s.Escalation.MaxActions <= 0 || s.Escalation.MaxActions > 8 {
				return fmt.Errorf("%w: escalation bounds on %s", ErrInvalidGraph, s.ID)
			}
			for _, t := range s.Escalation.TargetStates {
				if _, ok := byID[t]; !ok {
					return fmt.Errorf("%w: escalation target %s unknown", ErrInvalidGraph, t)
				}
			}
		}
		// Anchor rules.
		a := s.Anchor
		if len(a.Signals) == 0 {
			return fmt.Errorf("%w: state %s has no anchor signals", ErrInvalidGraph, s.ID)
		}
		families := map[AnchorSignalFamily]bool{}
		groups := map[string]bool{}
		weight := 0.0
		for _, sig := range a.Signals {
			if err := sig.Family.Validate(); err != nil {
				return fmt.Errorf("%w: state %s: %v", ErrInvalidGraph, s.ID, err)
			}
			if sig.Weight <= 0 || sig.Weight > 1 || math.IsNaN(sig.Weight) || math.IsInf(sig.Weight, 0) {
				return fmt.Errorf("%w: state %s weight %v", ErrInvalidGraph, s.ID, sig.Weight)
			}
			if err := validateSpecGrammar(sig); err != nil {
				return fmt.Errorf("%w: state %s: %v", ErrInvalidGraph, s.ID, err)
			}
			if sig.Family == SignalARIARoleLabel {
				role, _, _ := strings.Cut(sig.Spec, ":")
				switch role {
				case "button", "link", "heading", "textbox", "checkbox", "radio", "combobox", "form", "dialog", "alert", "img", "listbox", "option", "tab":
				default:
					return fmt.Errorf("%w: state %s invalid ARIA role %q", ErrInvalidGraph, s.ID, role)
				}
			}
			if (s.IsCritical || s.Kind == StateOnce || s.Kind == StateVerifyReadBack) &&
				sig.Family == SignalURLPattern &&
				(sig.Spec == ".*" || sig.Spec == ".+" || sig.Spec == "^.*$" || sig.Spec == "^.+$") {
				return fmt.Errorf("%w: critical state %s wildcard URL anchor", ErrInvalidGraph, s.ID)
			}
			families[sig.Family] = true
			groups[sig.Family.Group()] = true
			weight += sig.Weight
		}
		if math.Abs(weight-1.0) > 1e-9 {
			return fmt.Errorf("%w: state %s anchor weights sum %v != 1", ErrInvalidGraph, s.ID, weight)
		}
		mc := a.minConfidence()
		if mc < 0.75 || mc > 1.0 {
			return fmt.Errorf("%w: state %s MinConfidence %v outside [0.75,1]", ErrInvalidGraph, s.ID, mc)
		}
		critical := s.IsCritical || s.Kind == StateOnce || s.Kind == StateVerifyReadBack
		if critical {
			if a.MinFamilies < 2 || len(families) < 2 {
				return fmt.Errorf("%w: critical state %s needs >=2 signal families", ErrInvalidGraph, s.ID)
			}
			if len(groups) < 2 {
				return fmt.Errorf("%w: critical state %s needs >=2 signal groups (F25)", ErrInvalidGraph, s.ID)
			}
			if len(a.Signals) < 2 {
				return fmt.Errorf("%w: critical state %s single-signal anchor", ErrInvalidGraph, s.ID)
			}
			if mc < 0.80 {
				return fmt.Errorf("%w: critical state %s MinConfidence %v < 0.80", ErrInvalidGraph, s.ID, mc)
			}
		}
		if a.MinFamilies > len(families) {
			return fmt.Errorf("%w: state %s MinFamilies exceeds families present", ErrInvalidGraph, s.ID)
		}
	}
	// Cycles only via explicit poll/backoff edges: removing poll
	// edges must leave a DAG.
	indeg := map[string]int{}
	adj := map[string][]string{}
	for _, s := range g.States {
		indeg[s.ID] = 0
	}
	for _, s := range g.States {
		for _, tr := range s.Transitions {
			if tr.Poll {
				continue
			}
			adj[s.ID] = append(adj[s.ID], tr.To)
			indeg[tr.To]++
		}
	}
	var stack []string
	for id, d := range indeg {
		if d == 0 {
			stack = append(stack, id)
		}
	}
	seen := 0
	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		seen++
		for _, to := range adj[id] {
			indeg[to]--
			if indeg[to] == 0 {
				stack = append(stack, to)
			}
		}
	}
	if seen != len(g.States) {
		return fmt.Errorf("%w: cycle without explicit poll/backoff edge", ErrInvalidGraph)
	}
	// Every state reachable from entry (poll edges included).
	reach := map[string]bool{g.Entry: true}
	queue = []string{g.Entry}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		for _, tr := range byID[id].Transitions {
			if !reach[tr.To] {
				reach[tr.To] = true
				queue = append(queue, tr.To)
			}
		}
	}
	for _, s := range g.States {
		if !reach[s.ID] {
			return fmt.Errorf("%w: state %s unreachable from entry", ErrInvalidGraph, s.ID)
		}
	}
	return nil
}

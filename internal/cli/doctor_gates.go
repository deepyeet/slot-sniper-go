package cli

// Doctor gate audit (G2'/G3'): route/floor/principal-scope only.
// No mailbox credential checks exist coordinator-side (none are
// held). P1/P2/P3 unrecorded and OD-1 enrollment are surfaced as
// warnings with the fail-closed consequence stated, never as
// silent passes.

import (
	"slot-sniper/internal/config"
	"slot-sniper/internal/domain"
)

func doctorGates(d *doctorReport, cfg *config.CoordConfig) {
	routes := cfg.GateRoutes
	if len(routes) == 0 {
		routes = domain.DefaultGateRoutes()
	}
	if err := domain.ValidateGateRoutes(routes); err != nil {
		d.fail("gate routes floor validation: %v", err)
	} else {
		d.pass("gate routes: %d routes floor-validated", len(routes))
	}
	// Every gate type must resolve a route (fail-closed default
	// is refusal, but doctor names the gap).
	for _, t := range domain.AllGateTypes() {
		if _, ok := domain.ResolveGateRoute(routes, t, "", ""); !ok {
			d.warn("gate type %s has no route: episodes will fail closed unavailable", t)
		}
	}
	responders := map[domain.ResponderClass]int{}
	for _, p := range cfg.Principals {
		if p.Class != config.ClassGateResponder {
			continue
		}
		class := domain.ResponderClass(p.ResponderClass)
		responders[class]++
		if len(p.GateTypes) == 0 || len(p.Accounts) == 0 {
			d.fail("gate responder %s: unscoped (gate_types/accounts empty)", p.ID)
			continue
		}
		for _, gt := range p.GateTypes {
			t := domain.GateType(gt)
			if err := t.Validate(); err != nil {
				d.fail("gate responder %s: invalid gate type %q", p.ID, gt)
				continue
			}
			if !domain.RouteStageAllowed(t, "", class) {
				d.fail("gate responder %s: class %s cannot reach floor of %s", p.ID, class, t)
			}
		}
		d.pass("gate responder %s: class %s scoped to %v", p.ID, class, p.GateTypes)
	}
	if responders[domain.ResponderMailboxPoller] == 0 {
		d.warn("no mailbox_poller principal enrolled (OD-1 owner action; P1/P2 probes unrecorded): mailbox-check gate unavailable fail-closed")
	}
	if responders[domain.ResponderAIHarness] == 0 {
		d.warn("no ai_harness principal enrolled (OD-1/OD-2; P3 egress unprobed): challenge AI stage unavailable, egress denied fail-closed")
	}
	if !cfg.HumanCompletionSurfaceDeclared {
		d.warn("no declared human completion surface (OD-4): human_push challenge stage unavailable")
	}
	if cfg.WebhookURL == "" {
		d.warn("webhook unconfigured (OD-3): human-push channel unavailable")
	} else if cfg.WebhookHMACSecretFile == "" {
		d.warn("webhook unsigned, no HMAC secret file (OD-3): human-push channel unavailable")
	}
	if cfg.AIHarnessEndpoint == "" {
		d.warn("AI harness endpoint unconfigured (OD-2/P3): AI challenge stage unavailable, egress denied")
	}
}

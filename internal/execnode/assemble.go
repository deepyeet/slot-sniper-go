package execnode

// Production assembly for `slot-sniper exec` (PLAN.md Rev 7 T6.1).
// This lives in execnode, not internal/cli, because the archtest
// DAG forbids cli from importing engine/agent/driver/provider/
// execjournal/state/rpcclient — cli supplies only the transport's
// *http.Client and the coordinator base URL.
//
// Prep-build honesty: no live provider is fixture-verified yet
// (spike lesson #14), so every provider assembled here fails closed
// with FailureFixtureUnverified and makes no network call to a real
// host: weverseshop and example_cafe via their
// hypothesis-blocked New() (the latter bound to its default
// observe/notify watch; its multi-step saga IS wired into the
// engine prepare_book/book steps (cafe_engine.go) but with no
// standing auth, identity, or mailbox source, so it refuses
// before select even if a watch were promoted),
// weversejp via blockedProvider below (its live constructor refuses
// construction outright, which would make the daemon unstartable
// rather than observably blocked per watch). Likewise no agent harness (LLM)
// is wired in prep: agent.Manager gets a nil harness, so agent
// steps fail closed to AgentOutcomeUnknown (human) instead of
// silently running an unreviewed model path. Deterministic and
// agent policy gates are distinct instances compiled from the
// providers' endpoint specs; the agent gate structurally refuses
// permit binding (driver.NewAgentPolicyGate).

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"sort"
	"time"

	"slot-sniper/internal/agent"
	"slot-sniper/internal/config"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/driver"
	"slot-sniper/internal/engine"
	"slot-sniper/internal/execjournal"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/provider"
	"slot-sniper/internal/provider/examplecafe"
	"slot-sniper/internal/provider/weversejp"
	"slot-sniper/internal/provider/weverseshop"
	"slot-sniper/internal/rpc"
	"slot-sniper/internal/state/rpcclient"
)

// ProviderInfo is the doctor-facing catalog entry for one
// assembled provider: name, alert-only posture, and every endpoint
// spec with its fixture provenance. cli cannot import provider
// packages (archtest DAG), so doctor reads provenance through here.
type ProviderInfo struct {
	Name      string
	AlertOnly bool
	Specs     []provider.EndpointSpec
	// FlowStates is the structural flow skeleton (IDs, kinds,
	// verification levels, gate types/budgets) for capture
	// prep manifests. No anchors, hosts, or identity material.
	FlowStates []FlowStateInfo
}

// FlowStateInfo is one structural flow-state row.
type FlowStateInfo struct {
	ID        string
	Kind      string
	Level     string
	ActionID  string
	GateType  string
	BudgetSec int64
}

func cafeFlowStates() []FlowStateInfo {
	graph := examplecafe.FlowGraph()
	out := make([]FlowStateInfo, 0, len(graph.States))
	for _, st := range graph.States {
		info := FlowStateInfo{
			ID: st.ID, Kind: string(st.Kind),
			Level: string(st.Level), ActionID: st.ActionID,
		}
		if st.Gate != nil {
			info.GateType = string(st.Gate.GateType)
			info.BudgetSec = int64(st.Gate.Budget.Seconds())
		}
		out = append(out, info)
	}
	return out
}

// ProviderCatalog returns the providers Assemble wires, sorted by
// name, with their live (non-fakesite) endpoint specs.
func ProviderCatalog() []ProviderInfo {
	infos := []ProviderInfo{
		{Name: examplecafe.ProviderName, AlertOnly: examplecafe.New().AlertOnly(), Specs: examplecafe.DefaultEndpointSpecs(), FlowStates: cafeFlowStates()},
		{Name: weversejp.ProviderName, AlertOnly: false, Specs: weversejp.DefaultEndpointSpecs()},
		{Name: weverseshop.ProviderName, AlertOnly: true, Specs: weverseshop.New().EndpointSpecs()},
	}
	sort.Slice(infos, func(i, j int) bool { return infos[i].Name < infos[j].Name })
	return infos
}

// blockedProvider is the weversejp placeholder until fixture
// verification promotes its specs: every operation fails closed
// with FailureFixtureUnverified, no request is ever built.
type blockedProvider struct{}

var _ provider.Provider = blockedProvider{}

func (blockedProvider) Name() string    { return weversejp.ProviderName }
func (blockedProvider) AlertOnly() bool { return false }
func (blockedProvider) EndpointSpecs() []provider.EndpointSpec {
	return weversejp.DefaultEndpointSpecs()
}
func (blockedProvider) Observe(context.Context, provider.WatchTarget) (provider.Observation, error) {
	return provider.Observation{Verdict: domain.ObserveMaybeSiteChanged, Gate: domain.GateNone},
		&provider.Error{Failure: domain.FailureFixtureUnverified, Gate: domain.GateNone,
			Err: fmt.Errorf("weversejp: endpoint specs are hypothesis-only; live observe blocked")}
}
func (blockedProvider) Snapshot(context.Context, provider.WatchTarget) (domain.StateSnapshot, error) {
	return domain.StateSnapshot{},
		&provider.Error{Failure: domain.FailureFixtureUnverified, Gate: domain.GateNone,
			Err: fmt.Errorf("weversejp: endpoint specs are hypothesis-only; live snapshot blocked")}
}
func (blockedProvider) ExecuteStep(context.Context, provider.WatchTarget, string, domain.StepParams, *domain.ConsumedPermit) (provider.StepResult, error) {
	return provider.StepResult{Failure: domain.FailureFixtureUnverified, Gate: domain.GateNone},
		&provider.Error{Failure: domain.FailureFixtureUnverified, Gate: domain.GateNone,
			Err: fmt.Errorf("weversejp: endpoint specs are hypothesis-only; live step blocked")}
}
func (blockedProvider) VerifyReadBack(context.Context, provider.WatchTarget, string) (provider.VerifyEvidence, domain.FailureKind, error) {
	return provider.VerifyEvidence{}, domain.FailureFixtureUnverified,
		&provider.Error{Failure: domain.FailureFixtureUnverified, Gate: domain.GateNone,
			Err: fmt.Errorf("weversejp: endpoint specs are hypothesis-only; live verify blocked")}
}

// Assemble builds a production Node over the coordinator RPC at
// baseURL using httpClient (from a transport.ClientTransport:
// tsnet in production, loopback under --unsafe-loopback-test).
// The returned close func releases the exec journal; call it after
// Node.Run returns. cfg must already be validated (config.LoadExec).
func Assemble(cfg config.ExecConfig, baseURL string, httpClient *http.Client, logger *slog.Logger, redactor *obs.Redactor, metrics *obs.Metrics) (*Node, func() error, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if redactor == nil {
		// T10.0: the caller must pass the logger's own redactor so
		// secret registration (session store / secret resolver) and
		// log scrubbing share one registry. Substituting a private
		// redactor here would silently re-create the unwired bug.
		return nil, nil, fmt.Errorf("execnode: assemble: redactor is required (pass the logger's shared *obs.Redactor)")
	}
	if httpClient == nil {
		return nil, nil, fmt.Errorf("execnode: assemble: http client is required (transport-owned)")
	}
	clock := domain.RealClock{}
	mono := domain.NewRealMonotonicClock()

	journal, err := execjournal.Open(cfg.WorkDir, clock, logger)
	if err != nil {
		return nil, nil, fmt.Errorf("execnode: assemble: open journal: %w", err)
	}
	closeJournal := func() error { return journal.Close() }

	rpcClient, err := rpc.NewClient(baseURL, httpClient, mono)
	if err != nil {
		_ = journal.Close()
		return nil, nil, fmt.Errorf("execnode: assemble: rpc client: %w", err)
	}
	safety := time.Duration(cfg.LeaseSafetyMarginSec) * time.Second
	drift := time.Duration(cfg.ClockDriftMarginSec) * time.Second
	stateClient := rpcclient.New(rpcClient, journal, safety, drift, logger)

	cafeProvider := examplecafe.New()
	providers := map[string]provider.Provider{
		examplecafe.ProviderName: cafeProvider,
		weversejp.ProviderName:   blockedProvider{},
		weverseshop.ProviderName: weverseshop.New(),
	}
	// Gates compile from the live spec tables. Hosts are hypothesis
	// placeholders (.invalid), so even a gate bug cannot egress to
	// a real provider host in prep builds. Loopback HTTP is NOT
	// allowed here: fakesite wiring is a test-only construction.
	var rules []driver.EndpointRule
	for _, info := range ProviderCatalog() {
		rules = append(rules, provider.ToEndpointRules(info.Specs)...)
	}
	detGate, err := driver.NewPolicyGate(rules, nil, false)
	if err != nil {
		_ = journal.Close()
		return nil, nil, fmt.Errorf("execnode: assemble: deterministic gate: %w", err)
	}
	agentGate, err := driver.NewAgentPolicyGate(rules, nil, false)
	if err != nil {
		_ = journal.Close()
		return nil, nil, fmt.Errorf("execnode: assemble: agent gate: %w", err)
	}

	// Nil harness: agent tier fails closed (see package comment).
	// The examplecafe CaptchaSeam is likewise unwired — no
	// production harness exists to wire it to, so café captcha
	// is typed needs_human_captcha (docs/EXAMPLE_CAFE.md).
	manager := agent.NewManager(stateClient, nil, metrics, logger)
	eng := engine.New(stateClient, manager, clock, metrics, logger)

	// Takeover session store under the work dir (0600/0700 tree
	// enforced by driver.SessionStore). Wired unconditionally:
	// capability is still gated per-snapshot by coordinator
	// policy (SelfEnableTakeover) and cfg.EnableTakeoverUI, so a
	// headless assembly refuses takeover despite the store.
	sessionStore, err := driver.NewSessionStore(filepath.Join(cfg.WorkDir, "sessions"), redactor)
	if err != nil {
		_ = journal.Close()
		return nil, nil, fmt.Errorf("execnode: assemble: session store: %w", err)
	}

	cfgCopy := cfg
	node, err := New(Dependencies{
		Config:            &cfgCopy,
		State:             stateClient,
		Engine:            eng,
		Providers:         providers,
		DeterministicGate: detGate,
		AgentGate:         agentGate,
		SecretResolver:    driver.NewEnvSecretResolver(redactor),
		Journal:           journal,
		Clock:             clock,
		Mono:              mono,
		Logger:            logger,
		Metrics:           metrics,
		MetricsPusher:     rpcClient,
		SessionStore:      sessionStore,
		// Cafe saga seams: watch only, no auth/identity. The RPC
		// client binds the manual code relay per saga; with the
		// provider hypothesis-blocked it is never reached.
		Cafe:    &CafeSagaDeps{Watch: cafeProvider.Watch()},
		CafeRPC: rpcClient,
	})
	if err != nil {
		_ = journal.Close()
		return nil, nil, fmt.Errorf("execnode: assemble: %w", err)
	}
	return node, closeJournal, nil
}

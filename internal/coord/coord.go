// Package coord is the early coordinator assembly (PLAN.md Rev 7,
// T2.4c): it opens the store, bootstraps the owner policy,
// builds the authz.Authorizer (static owner/agent bindings plus
// the SQLite executor authority), implements rpc.Backend over the
// store, and serves the 43-route RPC surface on a
// transport.ServerTransport (faketsnet/loopback in tests, tsnet
// via cli in production). Serve also runs the T3.1 background
// loops — notify.Dispatcher (2s outbox flush) and
// watchdog.Watchdog (lease/pause/approval/budget sweeps, changer
// alerts, retention) — for exactly the Serve lifetime.
package coord

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"

	"slot-sniper/internal/authz"
	"slot-sniper/internal/config"
	"slot-sniper/internal/domain"
	"slot-sniper/internal/notify"
	"slot-sniper/internal/obs"
	"slot-sniper/internal/rpc"
	"slot-sniper/internal/store"
	"slot-sniper/internal/transport"
	"slot-sniper/internal/watchdog"
)

// Config wires a Service. Coord is the validated coordinator
// config; the remaining fields are injectable seams with
// production defaults (real clocks, system NTP checker, fresh
// metrics registry).
type Config struct {
	Coord     config.CoordConfig
	Logger    *slog.Logger
	Clock     domain.Clock
	Mono      domain.MonotonicClock
	ClockSync store.ClockSyncChecker
	Metrics   *obs.Metrics

	// Sink overrides the outbox delivery sink. Nil selects
	// WebhookSink when Coord.WebhookURL is set, else LogSink.
	Sink notify.Sink
	// Watchdog is the sweep cadence; zero fields take watchdog
	// defaults.
	Watchdog watchdog.Config
	// DispatcherInterval is the outbox flush tick; <= 0 takes
	// notify.DefaultInterval (2s).
	DispatcherInterval time.Duration
	// DisableBackgroundLoops serves RPC only, without the
	// dispatcher/watchdog loops. For doctor/backup tooling and
	// tests that drive TickOnce/FlushPending manually; a
	// production coordinator must leave this false or leases,
	// pauses, outbox, and retention never sweep.
	DisableBackgroundLoops bool

	// CodeRelay is the coordinator-tier email-code relay
	// (route #43, docs/EXAMPLE_CAFE.md): the injected mailbox
	// broker the executor-only handler invokes. Nil — the
	// production default today, gated by
	// CoordConfig.CodeRelaySource — fails closed typed
	// needs_code; no mailbox is read and no code is guessed.
	// The adapter is constructed outside coord (execnode)
	// because the import DAG forbids coord from importing
	// the provider package that owns the broker.
	CodeRelay rpc.CodeRelayFunc
}

// Service is the assembled coordinator. Construct with New (owns
// the store) or NewWithStore (caller owns the store, for tests
// and doctor/backup tooling). Safe for concurrent use; Run/Serve
// may be called once.
type Service struct {
	cfg        config.CoordConfig
	logger     *slog.Logger
	st         *store.Store
	ownsStore  bool
	metrics    *obs.Metrics
	backend    *backend
	handler    http.Handler
	server     *http.Server
	transport  transport.ServerTransport
	dispatcher *notify.Dispatcher
	watchdog   *watchdog.Watchdog
	loopsOff   bool
	loopTick   time.Duration

	mu          sync.Mutex
	served      bool
	closed      bool
	loopsCancel context.CancelFunc
	loopsDone   chan struct{}
}

// New opens the store at cfg.Coord.DBPath, bootstraps the policy
// at cfg.Coord.PolicyPath when set (no-op if a policy already
// exists), and assembles the RPC surface on serverTransport.
func New(cfg Config, serverTransport transport.ServerTransport) (*Service, error) {
	if serverTransport == nil {
		return nil, fmt.Errorf("coord: server transport is required")
	}
	coordCfg, err := normalizeCoordConfig(cfg.Coord)
	if err != nil {
		return nil, err
	}
	clock, mono, logger := defaults(cfg)
	metrics := cfg.Metrics
	if metrics == nil {
		metrics = obs.NewMetrics(nil)
	}
	clockSync := cfg.ClockSync
	if clockSync == nil {
		clockSync = store.NewSystemClockSyncChecker()
	}
	st, err := store.Open(context.Background(), coordCfg.DBPath, clock, mono, clockSync,
		coordCfg.Retention, store.TTLConfig{
			ApprovalTTL:      time.Duration(coordCfg.ApprovalTTLSeconds) * time.Second,
			TokenTTL:         time.Duration(coordCfg.TokenTTLSeconds) * time.Second,
			BudgetReserveTTL: time.Duration(coordCfg.BudgetReserveTTLSecs) * time.Second,
		}, metrics)
	if err != nil {
		return nil, fmt.Errorf("coord: open store: %w", err)
	}
	svc, err := assemble(cfg, coordCfg, st, true, serverTransport, clock, logger, metrics)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	if coordCfg.PolicyPath != "" {
		policy, _, err := config.LoadPolicy(coordCfg.PolicyPath)
		if err != nil {
			_ = svc.Close()
			return nil, fmt.Errorf("coord: load policy: %w", err)
		}
		if err := st.BootstrapPolicyIfEmpty(context.Background(), policy); err != nil {
			_ = svc.Close()
			return nil, fmt.Errorf("coord: bootstrap policy: %w", err)
		}
	}
	return svc, nil
}

// NewWithStore assembles over an already-open store. The caller
// retains store ownership (Close does not close it).
func NewWithStore(cfg Config, st *store.Store, serverTransport transport.ServerTransport) (*Service, error) {
	if st == nil {
		return nil, fmt.Errorf("coord: store is required")
	}
	if serverTransport == nil {
		return nil, fmt.Errorf("coord: server transport is required")
	}
	coordCfg, err := normalizeCoordConfig(cfg.Coord)
	if err != nil {
		return nil, err
	}
	clock, _, logger := defaults(cfg)
	metrics := cfg.Metrics
	if metrics == nil {
		metrics = obs.NewMetrics(nil)
	}
	return assemble(cfg, coordCfg, st, false, serverTransport, clock, logger, metrics)
}

func defaults(cfg Config) (domain.Clock, domain.MonotonicClock, *slog.Logger) {
	clock := cfg.Clock
	if clock == nil {
		clock = domain.RealClock{}
	}
	mono := cfg.Mono
	if mono == nil {
		mono = domain.NewRealMonotonicClock()
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return clock, mono, logger
}

// normalizeCoordConfig applies the same zero-field defaults the
// TOML loader applies, so a hand-built CoordConfig (tests, cli)
// behaves identically to a loaded one, then validates.
func normalizeCoordConfig(cfg config.CoordConfig) (config.CoordConfig, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":443"
	}
	if cfg.PollLeaseTTLSeconds == 0 {
		cfg.PollLeaseTTLSeconds = 30
	}
	if cfg.SagaLeaseTTLSeconds == 0 {
		cfg.SagaLeaseTTLSeconds = 60
	}
	if cfg.ApprovalTTLSeconds == 0 {
		cfg.ApprovalTTLSeconds = 300
	}
	if cfg.TokenTTLSeconds == 0 {
		cfg.TokenTTLSeconds = 300
	}
	if cfg.BudgetReserveTTLSecs == 0 {
		cfg.BudgetReserveTTLSecs = 300
	}
	domain.ApplyRetentionDefaults(&cfg.Retention)
	if err := cfg.Validate(); err != nil {
		return config.CoordConfig{}, fmt.Errorf("coord: config: %w", err)
	}
	if cfg.SagaLeaseTTLSeconds < cfg.PollLeaseTTLSeconds {
		return config.CoordConfig{}, fmt.Errorf("coord: saga lease TTL must be >= poll lease TTL")
	}
	return cfg, nil
}

func assemble(cfg Config, coordCfg config.CoordConfig, st *store.Store, ownsStore bool,
	serverTransport transport.ServerTransport, clock domain.Clock, logger *slog.Logger, metrics *obs.Metrics) (*Service, error) {
	svc := &Service{
		cfg: coordCfg, logger: logger, st: st, ownsStore: ownsStore,
		metrics: metrics, transport: serverTransport,
		backend: &backend{
			st: st, metrics: metrics, clock: clock, codeRelay: cfg.CodeRelay,
			pollTTL: time.Duration(coordCfg.PollLeaseTTLSeconds) * time.Second,
			sagaTTL: time.Duration(coordCfg.SagaLeaseTTLSeconds) * time.Second,
		},
	}
	// G1: gate routing + human-push availability from config
	// (defaults fail-closed: no surface/channel = unavailable).
	if len(coordCfg.GateRoutes) > 0 {
		if err := st.SetGateRoutes(coordCfg.GateRoutes); err != nil {
			return nil, fmt.Errorf("coord: gate routes: %w", err)
		}
	}
	// Human-push channel requires signed webhook (OD-3):
	// URL without HMAC secret file = unavailable, fail-closed.
	st.SetHumanGateAvailability(coordCfg.HumanCompletionSurfaceDeclared,
		coordCfg.WebhookURL != "" && coordCfg.WebhookHMACSecretFile != "")
	authorizer, err := authz.NewAuthorizer(coordCfg.Principals, svc.executorLookup)
	if err != nil {
		return nil, fmt.Errorf("coord: authorizer: %w", err)
	}
	handler, err := rpc.NewServer(rpc.Dependencies{
		WhoIs:      serverTransport.WhoIsResolver(),
		Authorizer: authorizer,
		Logger:     logger,
	}, svc.backend, metrics)
	if err != nil {
		return nil, fmt.Errorf("coord: rpc server: %w", err)
	}
	sink := cfg.Sink
	if sink == nil {
		if coordCfg.WebhookURL != "" {
			var webhook notify.Sink
			var err error
			if coordCfg.WebhookHMACSecretFile != "" {
				webhook, err = notify.NewSignedWebhookSink(coordCfg.WebhookURL, coordCfg.WebhookAllowHosts, nil, coordCfg.WebhookHMACSecretFile)
			} else {
				webhook, err = notify.NewWebhookSink(coordCfg.WebhookURL, coordCfg.WebhookAllowHosts, nil)
			}
			if err != nil {
				return nil, fmt.Errorf("coord: webhook sink: %w", err)
			}
			sink = webhook
		} else {
			sink = notify.NewLogSink(logger)
		}
	}
	svc.dispatcher = notify.NewDispatcher(st, sink, clock, metrics, logger)
	svc.watchdog = watchdog.New(cfg.Watchdog, st, clock, metrics, logger)
	svc.loopsOff = cfg.DisableBackgroundLoops
	svc.loopTick = cfg.DispatcherInterval
	svc.handler = handler
	svc.server = rpc.NewHTTPServer(handler)
	return svc, nil
}

// Dispatcher returns the outbox dispatcher (manual FlushPending
// for doctor/tests; Serve runs its loop).
func (s *Service) Dispatcher() *notify.Dispatcher { return s.dispatcher }

// Watchdog returns the sweep watchdog (manual TickOnce for
// doctor/tests; Serve runs its loop).
func (s *Service) Watchdog() *watchdog.Watchdog { return s.watchdog }

// startLoops launches the dispatcher and watchdog under a child
// of ctx and records how to stop them. Plain goroutines with a
// shared cancel instead of errgroup: both loops only return on
// cancellation or fatal wiring (nil store, impossible here since
// assemble built them over the service store), and loop errors
// are logged inside the loops, never fatal to serving.
func (s *Service) startLoops(ctx context.Context) {
	if s.loopsOff {
		return
	}
	loopCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	s.mu.Lock()
	s.loopsCancel = cancel
	s.loopsDone = done
	s.mu.Unlock()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := s.dispatcher.Run(loopCtx, s.loopTick); err != nil {
			s.logger.Error("coord: outbox dispatcher loop exited", "error", err)
		}
	}()
	go func() {
		defer wg.Done()
		if err := s.watchdog.Run(loopCtx); err != nil {
			s.logger.Error("coord: watchdog loop exited", "error", err)
		}
	}()
	go func() {
		wg.Wait()
		close(done)
	}()
}

// stopLoops cancels the background loops and waits for them, so
// no sweep or flush touches the store after Serve/Close returns.
func (s *Service) stopLoops() {
	s.mu.Lock()
	cancel, done := s.loopsCancel, s.loopsDone
	s.loopsCancel, s.loopsDone = nil, nil
	s.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	<-done
}

// executorLookup is the authz.ExecutorLookup over the single
// SQLite executors authority (R3-5). Revoked executors resolve
// with Revoked=true so authz denies them as revoked, not unknown.
func (s *Service) executorLookup(nodeID string) (authz.Principal, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rec, found, err := s.st.LookupExecutor(ctx, nodeID)
	if err != nil || !found {
		return authz.Principal{}, found, err
	}
	return authz.Principal{
		ID:             rec.Policy.PrincipalID,
		Class:          authz.PrincipalClassExecutor,
		NodeID:         nodeID,
		Accounts:       rec.Policy.Accounts,
		Providers:      rec.Policy.Providers,
		EnableTakeover: rec.Policy.EnableTakeover,
		Revoked:        rec.Status != "active",
	}, true, nil
}

// Handler returns the assembled 43-route RPC handler.
func (s *Service) Handler() http.Handler { return s.handler }

// Backend returns the rpc.Backend implementation (for in-process
// tests and doctor tooling; production traffic goes via Handler).
func (s *Service) Backend() rpc.Backend { return s.backend }

// Store returns the coordinator store for lifecycle tooling
// (backup, watchdog) inside the coordinator process. It must not
// be handed to executor-side code (B1).
func (s *Service) Store() *store.Store { return s.st }

// Metrics returns the shared metrics registry.
func (s *Service) Metrics() *obs.Metrics { return s.metrics }

// KnownProviders derives the metrics provider allowlist from the
// active policy (terms keys + watch providers), for callers that
// construct obs.Metrics before assembly.
func KnownProviders(ctx context.Context, st *store.Store) ([]string, error) {
	_, policy, _, _, err := st.GetActivePolicy(ctx)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var providers []string
	add := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			providers = append(providers, p)
		}
	}
	for provider := range policy.Terms {
		add(provider)
	}
	for _, watch := range policy.Watches {
		add(watch.Provider)
	}
	sort.Strings(providers)
	return providers, nil
}

// Run listens on the configured address via the transport and
// serves until ctx is cancelled, then gracefully shuts down
// (10s drain). It returns nil on graceful shutdown.
func (s *Service) Run(ctx context.Context) error {
	listener, err := s.transport.Listen(ctx, s.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("coord: listen: %w", err)
	}
	return s.Serve(ctx, listener)
}

// Serve serves on an already-bound listener until ctx is
// cancelled, running the dispatcher/watchdog loops for the same
// lifetime (unless DisableBackgroundLoops). Tests bind
// faketsnet/loopback listeners directly. Serve returns only
// after the loops have stopped, so the store is quiescent.
func (s *Service) Serve(ctx context.Context, listener net.Listener) error {
	// Transports that must annotate requests with peer identity
	// (loopback's X-Test-Peer-ID) expose Wrap; tsnet/faketsnet
	// attribute by RemoteAddr and do not.
	if wrapper, ok := s.transport.(interface {
		Wrap(http.Handler) http.Handler
	}); ok {
		s.server.Handler = wrapper.Wrap(s.handler)
	}
	s.mu.Lock()
	if s.served {
		s.mu.Unlock()
		return fmt.Errorf("coord: service already served")
	}
	s.served = true
	s.mu.Unlock()

	s.startLoops(ctx)
	defer s.stopLoops()
	errCh := make(chan error, 1)
	go func() { errCh <- s.server.Serve(listener) }()
	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("coord: serve: %w", err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := s.server.Shutdown(shutdownCtx); err != nil {
			_ = s.server.Close()
			return fmt.Errorf("coord: shutdown: %w", err)
		}
		if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("coord: serve: %w", err)
		}
		return nil
	}
}

// Shutdown gracefully stops the HTTP server.
func (s *Service) Shutdown(ctx context.Context) error {
	return s.server.Shutdown(ctx)
}

// Close stops the background loops (waiting for them), stops
// the HTTP server, closes the transport, and closes the store
// when this service owns it. Idempotent.
func (s *Service) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	s.stopLoops()
	var errs []error
	if err := s.server.Close(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		errs = append(errs, err)
	}
	if err := s.transport.Close(); err != nil {
		errs = append(errs, err)
	}
	if s.ownsStore {
		if err := s.st.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

package store

// Unified gate rendezvous (docs/GATES_AND_FLOWS.md v3 §2.4/§2.4.1,
// unit G1). Every episode is opened, bound, deadline-stamped,
// authorized, CAS-consumed, and audited inside one BEGIN IMMEDIATE
// transaction with NTP + monotonic dual clocks. Shape-only
// validation authorizes nothing; late answers are inert 409s;
// secret answer values live only in the RAM gateAnswers map.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

var (
	ErrInvalidGateRequest  = errors.New("store: invalid gate request")
	ErrGateEpisodeNotFound = errors.New("store: gate episode not found")
	// ErrGateEpisodeClosed: late answer/claim after terminal,
	// expiry, cancel, or withdrawal (409 gate_episode_closed).
	ErrGateEpisodeClosed      = errors.New("store: gate_episode_closed")
	ErrGateAlreadyClaimed     = errors.New("store: gate_already_claimed")
	ErrGateUnavailable        = errors.New("store: gate_unavailable")
	ErrGateScopeMismatch      = errors.New("store: gate scope_hash mismatch")
	ErrGateAnswerRejected     = errors.New("store: gate answer rejected")
	ErrCodeMessageAlreadyUsed = errors.New("store: mailbox message already consumed")
)

// ClaimLeaseTTL bounds one pull claim (F18).
const ClaimLeaseTTL = 20 * time.Second

type gateAnchor struct {
	monoStart time.Duration
	ttl       time.Duration
}

// SetGateRoutes installs owner gate-route config after floor
// validation (D-3). Empty means shipped defaults.
func (s *Store) SetGateRoutes(routes []domain.GateRoute) error {
	if len(routes) == 0 {
		routes = domain.DefaultGateRoutes()
	}
	if err := domain.ValidateGateRoutes(routes); err != nil {
		return err
	}
	s.gateMu.Lock()
	defer s.gateMu.Unlock()
	s.gateRoutes = append([]domain.GateRoute(nil), routes...)
	return nil
}

// GateRoutes returns the installed routes (copy).
func (s *Store) GateRoutes() []domain.GateRoute {
	s.gateMu.Lock()
	defer s.gateMu.Unlock()
	return append([]domain.GateRoute(nil), s.gateRoutes...)
}

// SetHumanGateAvailability records whether a declared completion
// surface and the notification channel exist (OD-3/OD-4). Both
// false (default) makes human_push unavailable, fail-closed.
func (s *Store) SetHumanGateAvailability(surfaceDeclared, channelConfigured bool) {
	s.gateMu.Lock()
	defer s.gateMu.Unlock()
	s.humanSurface = surfaceDeclared
	s.humanChannel = channelConfigured
}

func (s *Store) humanAvailability() (bool, bool) {
	s.gateMu.Lock()
	defer s.gateMu.Unlock()
	return s.humanSurface, s.humanChannel
}

func (s *Store) anchorEpisode(episodeID string, ttl time.Duration) {
	s.gateMu.Lock()
	defer s.gateMu.Unlock()
	if s.episodeAnchors == nil {
		s.episodeAnchors = make(map[string]gateAnchor)
	}
	s.episodeAnchors[episodeID] = gateAnchor{monoStart: s.mono.NowMono(), ttl: ttl}
}

func (s *Store) clearEpisodeRAM(episodeID string) {
	s.gateMu.Lock()
	defer s.gateMu.Unlock()
	delete(s.episodeAnchors, episodeID)
	delete(s.gateAnswers, episodeID)
	delete(s.mailboxCriteria, episodeID)
	delete(s.mailboxRejected, episodeID)
	delete(s.mailboxAttempts, episodeID)
	delete(s.challengeObs, episodeID)
	delete(s.challengeActions, episodeID)
	delete(s.challengeClaimed, episodeID)
}

// episodeRemainingMS is the dual-clock remaining TTL: wall deadline
// and monotonic anchor both bound it; either expiring fails closed.
func (s *Store) episodeRemainingMS(episodeID string, deadlineMS, nowMS int64) int64 {
	remaining := deadlineMS - nowMS
	s.gateMu.Lock()
	anchor, ok := s.episodeAnchors[episodeID]
	s.gateMu.Unlock()
	if ok {
		monoRemaining := (anchor.ttl - (s.mono.NowMono() - anchor.monoStart)).Milliseconds()
		if monoRemaining < remaining {
			remaining = monoRemaining
		}
	}
	if remaining < 0 {
		return 0
	}
	return remaining
}

type gateRow struct {
	EpisodeID       string
	GateType        domain.GateType
	ApprovalKind    domain.ApprovalKind
	RunID           sql.NullString
	WatchID         sql.NullString
	Provider        string
	AccountID       string
	ExecutorNodeID  sql.NullString
	LeaseID         sql.NullString
	LeaseGeneration sql.NullInt64
	HoldID          string
	StepKey         string
	RouteID         string
	StageIdx        int64
	StageDeadlineMS sql.NullInt64
	ResponderClass  domain.ResponderClass
	ClaimPrincipal  string
	ClaimGen        int64
	ClaimExpiresMS  sql.NullInt64
	ClaimTokenHash  string
	ProgressSeq     int64
	LastHeartbeatMS sql.NullInt64
	AnswerTokenHash string
	ActionsEnqueued int64
	BudgetMS        int64
	Blocking        bool
	ParentEpisodeID sql.NullString
	ScopeHash       string
	ClientOpenTok   string
	TargetHash      string
	Status          domain.GateEpisodeStatus
	CloseReason     string
	Outcome         domain.GateOutcome
	FailureKind     string
	GateKind        string
	OpenedAtMS      int64
	DeadlineMS      int64
	RetainUntilMS   int64
}

const gateCols = `episode_id, gate_type, approval_kind, run_id, watch_id,
	provider, account_id, executor_node_id, lease_id, lease_generation,
	hold_id, step_key, route_id, stage_idx, stage_deadline_ms,
	responder_class, claim_principal, claim_gen, claim_expires_ms,
	claim_token_hash, progress_seq, last_heartbeat_ms, answer_token_hash,
	actions_enqueued, budget_ms, blocking, parent_episode_id, scope_hash,
	client_open_tok, target_hash, status, close_reason, outcome_enum,
	failure_kind, gate_kind, opened_at_ms, deadline_ms, retain_until_ms`

func scanGate(row interface{ Scan(...any) error }) (gateRow, error) {
	var g gateRow
	var gateType, approvalKind, responder, status, outcome string
	var blocking int
	err := row.Scan(&g.EpisodeID, &gateType, &approvalKind, &g.RunID, &g.WatchID,
		&g.Provider, &g.AccountID, &g.ExecutorNodeID, &g.LeaseID, &g.LeaseGeneration,
		&g.HoldID, &g.StepKey, &g.RouteID, &g.StageIdx, &g.StageDeadlineMS,
		&responder, &g.ClaimPrincipal, &g.ClaimGen, &g.ClaimExpiresMS,
		&g.ClaimTokenHash, &g.ProgressSeq, &g.LastHeartbeatMS, &g.AnswerTokenHash,
		&g.ActionsEnqueued, &g.BudgetMS, &blocking, &g.ParentEpisodeID, &g.ScopeHash,
		&g.ClientOpenTok, &g.TargetHash, &status, &g.CloseReason, &outcome,
		&g.FailureKind, &g.GateKind, &g.OpenedAtMS, &g.DeadlineMS, &g.RetainUntilMS)
	g.GateType = domain.GateType(gateType)
	g.ApprovalKind = domain.ApprovalKind(approvalKind)
	g.ResponderClass = domain.ResponderClass(responder)
	g.Status = domain.GateEpisodeStatus(status)
	g.Outcome = domain.GateOutcome(outcome)
	g.Blocking = blocking == 1
	return g, err
}

func loadGateTx(ctx context.Context, tx *sql.Tx, episodeID string) (gateRow, error) {
	g, err := scanGate(tx.QueryRowContext(ctx,
		`SELECT `+gateCols+` FROM gate_episodes WHERE episode_id = ?`, episodeID))
	if errors.Is(err, sql.ErrNoRows) {
		return gateRow{}, ErrGateEpisodeNotFound
	}
	if err != nil {
		return gateRow{}, fmt.Errorf("store: load gate episode: %w", err)
	}
	return g, nil
}

func (s *Store) gateRecord(g gateRow, nowMS int64) state.GateEpisodeRecord {
	rec := state.GateEpisodeRecord{
		EpisodeID: g.EpisodeID, GateType: g.GateType, ApprovalKind: g.ApprovalKind,
		RunID: g.RunID.String, WatchID: g.WatchID.String,
		Provider: g.Provider, AccountID: g.AccountID,
		ExecutorNodeID: g.ExecutorNodeID.String, LeaseID: g.LeaseID.String,
		LeaseGeneration: g.LeaseGeneration.Int64,
		HoldID:          g.HoldID, StepKey: g.StepKey, RouteID: g.RouteID,
		StageIdx: int(g.StageIdx), ResponderClass: g.ResponderClass,
		ClaimPrincipal: g.ClaimPrincipal, ClaimGen: g.ClaimGen,
		ActionsEnqueued: g.ActionsEnqueued, BudgetMS: g.BudgetMS,
		Blocking: g.Blocking, ParentEpisodeID: g.ParentEpisodeID.String,
		ScopeHash: g.ScopeHash, TargetHash: g.TargetHash,
		Status: g.Status, CloseReason: g.CloseReason, Outcome: g.Outcome,
		Failure: domain.FailureKind(g.FailureKind), GateKind: domain.GateKind(g.GateKind),
		OpenedAt: domain.FromUnixMilliUTC(g.OpenedAtMS),
		Deadline: domain.FromUnixMilliUTC(g.DeadlineMS),
	}
	if !g.Status.IsTerminal() {
		rec.RemainingTTL = time.Duration(s.episodeRemainingMS(g.EpisodeID, g.DeadlineMS, nowMS)) * time.Millisecond
		if g.StageDeadlineMS.Valid {
			stageRemaining := g.StageDeadlineMS.Int64 - nowMS
			if stageRemaining < 0 {
				stageRemaining = 0
			}
			rec.StageRemainingTTL = time.Duration(stageRemaining) * time.Millisecond
		}
	}
	return rec
}

// stageDeadline computes a stage's deadline inside the episode
// budget: positive budget caps, negative reserves from the end,
// zero takes the remainder. Never past the episode deadline.
func stageDeadline(nowMS, episodeDeadlineMS int64, stage domain.GateRouteStage) int64 {
	switch {
	case stage.StageBudgetSeconds > 0:
		d := nowMS + int64(stage.StageBudgetSeconds)*1000
		if d > episodeDeadlineMS {
			return episodeDeadlineMS
		}
		return d
	case stage.StageBudgetSeconds < 0:
		return episodeDeadlineMS + int64(stage.StageBudgetSeconds)*1000
	default:
		return episodeDeadlineMS
	}
}

func mintEpisodeID() (string, error) {
	var raw [16]byte // 128-bit random (§2.4.1)
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("store: mint episode id: %w", err)
	}
	return "gate-" + hex.EncodeToString(raw[:]), nil
}

// OpenGateEpisode opens (or dedupes) one gate episode with full
// store-validated binding (§2.4 item 1). nodeID is the WhoIs
// executor for run-bound episodes; run-less approvals require
// nodeID == "" (coordinator-internal/owner path, never executor).
func (s *Store) OpenGateEpisode(ctx context.Context, nodeID string, req state.OpenGateReq) (state.GateEpisodeRecord, error) {
	if err := req.GateType.Validate(); err != nil {
		return state.GateEpisodeRecord{}, fmt.Errorf("%w: gate_type", ErrInvalidGateRequest)
	}
	if req.ClientOpenTok == "" || req.StepKey == "" {
		return state.GateEpisodeRecord{}, fmt.Errorf("%w: client_open_tok and step_key required", ErrInvalidGateRequest)
	}
	isApproval := req.GateType == domain.GateTypeHumanApproval
	if isApproval {
		if err := req.ApprovalKind.Validate(); err != nil {
			return state.GateEpisodeRecord{}, fmt.Errorf("%w: approval_kind", ErrInvalidGateRequest)
		}
	} else if req.ApprovalKind != "" {
		return state.GateEpisodeRecord{}, fmt.Errorf("%w: approval_kind only for gate_human_approval", ErrInvalidGateRequest)
	}
	runLess := req.RunID == ""
	if runLess {
		if !isApproval || (req.ApprovalKind != domain.ApprovalFlowPatch &&
			req.ApprovalKind != domain.ApprovalFirstAttempt) {
			return state.GateEpisodeRecord{}, fmt.Errorf("%w: run-less episodes are flow_patch/first_attempt approvals only", ErrInvalidGateRequest)
		}
		if nodeID != "" {
			return state.GateEpisodeRecord{}, fmt.Errorf("%w: run-less approvals are not executor-opened", ErrGateUnavailable)
		}
		if req.TargetHash == "" || req.Provider == "" || req.AccountID == "" {
			return state.GateEpisodeRecord{}, fmt.Errorf("%w: run-less requires provider, account_id, target_hash", ErrInvalidGateRequest)
		}
		if req.ApprovalKind == domain.ApprovalFlowPatch && req.WatchID != "" {
			return state.GateEpisodeRecord{}, fmt.Errorf("%w: flow_patch is watch-less", ErrInvalidGateRequest)
		}
		if req.ApprovalKind == domain.ApprovalFirstAttempt && req.WatchID == "" {
			return state.GateEpisodeRecord{}, fmt.Errorf("%w: first_attempt is watch-bound", ErrInvalidGateRequest)
		}
	} else if nodeID == "" || req.LeaseID == "" || req.LeaseGen <= 0 || req.WatchID == "" {
		return state.GateEpisodeRecord{}, fmt.Errorf("%w: run-bound requires node, lease, gen, watch", ErrInvalidGateRequest)
	}
	// G2: mailbox criteria mandatory + validated at open.
	var mailboxCrit *domain.MailboxCriteria
	if req.GateType == domain.GateTypeMailboxCheck {
		if req.MailboxCriteria == nil {
			return state.GateEpisodeRecord{}, fmt.Errorf("%w: mailbox criteria required", ErrInvalidGateRequest)
		}
		c, err := domain.ValidateMailboxCriteria(*req.MailboxCriteria)
		if err != nil {
			return state.GateEpisodeRecord{}, fmt.Errorf("%w: mailbox criteria", ErrInvalidGateRequest)
		}
		mailboxCrit = &c
	}
	if err := s.checkClockSync(); err != nil {
		return state.GateEpisodeRecord{}, err
	}
	nowMS := s.nowMS()
	var rec state.GateEpisodeRecord
	var anchorID string
	var anchorTTL time.Duration
	err := s.writeTxNamed(ctx, "gate_open", func(tx *sql.Tx) error {
		// Dedupe first, terminal status before replay (§2.4 item 2):
		// a live duplicate returns the episode; a terminal one is
		// a closed 409, never a stale success.
		var existing gateRow
		var err error
		if runLess {
			existing, err = scanGate(tx.QueryRowContext(ctx,
				`SELECT `+gateCols+` FROM gate_episodes
				  WHERE gate_type = ? AND approval_kind = ? AND provider = ?
				    AND target_hash = ? AND client_open_tok = ? AND run_id IS NULL`,
				string(req.GateType), string(req.ApprovalKind), req.Provider,
				req.TargetHash, req.ClientOpenTok))
		} else {
			existing, err = scanGate(tx.QueryRowContext(ctx,
				`SELECT `+gateCols+` FROM gate_episodes
				  WHERE executor_node_id = ? AND run_id = ? AND client_open_tok = ?`,
				nodeID, req.RunID, req.ClientOpenTok))
		}
		if err == nil {
			if existing.Status.IsTerminal() {
				return ErrGateEpisodeClosed
			}
			rec = s.gateRecord(existing, nowMS)
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("store: gate open dedupe: %w", err)
		}

		provider, accountID := req.Provider, req.AccountID
		var watch watchRow
		if !runLess {
			lease, w, run, err := requireSagaLease(ctx, tx, nodeID, req.LeaseID, req.LeaseGen, req.RunID, nowMS)
			if err != nil {
				return err
			}
			watch = w
			if lease.WatchID != req.WatchID || run.WatchID != req.WatchID {
				return ErrLeaseFenced
			}
			if run.Status != domain.StatusRunning && run.Status != domain.StatusVerifying &&
				run.Status != domain.StatusAwaitingApproval && run.Status != domain.StatusNeedsHuman {
				return fmt.Errorf("%w: run status %s", ErrLeaseFenced, run.Status)
			}
			if err := requireWatchWatching(watch); err != nil {
				return err
			}
			active, err := loadActivePolicy(ctx, tx)
			if err != nil {
				return err
			}
			if err := requireAck(ctx, tx, nodeID, active, false); err != nil {
				return err
			}
			spec, err := activeWatchSpec(active, watch)
			if err != nil {
				return err
			}
			if spec.AlertOnly || spec.Mode == domain.PolicyModeNotify {
				return fmt.Errorf("%w: observe/alert-only watch may not open gates", ErrPolicyBlocked)
			}
			provider, accountID = run.Provider, run.AccountID
			if req.GateType == domain.GateTypeSiteChallenge {
				if err := s.challengeCapsTx(ctx, tx, provider, accountID, req.WatchID, nowMS); err != nil {
					return err
				}
			}
			if req.GateType == domain.GateTypeMailboxCheck {
				if err := s.validateMailboxOpenTx(ctx, tx, req, run, spec, nowMS); err != nil {
					return err
				}
			}
			if req.GateType == domain.GateTypeAgentInterpret {
				var onceCount int64
				if err := tx.QueryRowContext(ctx,
					`SELECT COUNT(*) FROM run_steps WHERE run_id = ? AND idempotency_class = 'once'`,
					req.RunID).Scan(&onceCount); err != nil {
					return fmt.Errorf("store: agent gate once check: %w", err)
				}
				if onceCount > 0 {
					return fmt.Errorf("%w: gate_agent_interpret forbidden after once", ErrGateUnavailable)
				}
			}
			// Composition (F12): a blocking gate suspends an open
			// mailbox-check episode on the same run; other active
			// blocking episodes conflict via the unique index.
			if req.Blocking && req.GateType == domain.GateTypeSiteChallenge {
				if _, err := tx.ExecContext(ctx,
					`UPDATE gate_episodes SET status = 'suspended', suspended_at_ms = ?,
					        claim_principal = '', claim_expires_ms = NULL
					  WHERE run_id = ? AND gate_type = 'gate_mailbox_check'
					    AND status IN ('open','claimed') AND blocking = 1`,
					nowMS, req.RunID); err != nil {
					return fmt.Errorf("store: suspend mailbox gate: %w", err)
				}
			}
		} else if req.WatchID != "" {
			// Watch-bound first_attempt: watch enabled+watching.
			w, err := loadWatch(ctx, tx, req.WatchID)
			if err != nil {
				return err
			}
			watch = w
			if err := requireWatchWatching(watch); err != nil {
				return err
			}
			if watch.Provider != provider || watch.AccountID != accountID {
				return fmt.Errorf("%w: watch identity mismatch", ErrGateScopeMismatch)
			}
		}
		_ = watch

		route, ok := domain.ResolveGateRoute(s.GateRoutes(), req.GateType, provider, req.WatchID)
		if req.RouteOverride != nil {
			route, ok = *req.RouteOverride, true
			if err := route.Validate(); err != nil {
				return err
			}
		}
		if !ok || len(route.Chain) == 0 {
			return ErrGateUnavailable
		}
		stage := route.Chain[0]
		if !domain.RouteStageAllowed(req.GateType, req.ApprovalKind, stage.ResponderClass) {
			return fmt.Errorf("%w: route stage cannot reach floor", ErrGateUnavailable)
		}

		budgetMS := req.BudgetMS
		if budgetMS <= 0 {
			budgetMS = domain.DefaultGateBudget(req.GateType).MaxWait.Milliseconds()
		}
		if req.ApprovalKind == domain.ApprovalFlowPatch && req.BudgetMS <= 0 {
			budgetMS = (7 * 24 * time.Hour).Milliseconds()
		}
		deadlineMS := nowMS + budgetMS
		if req.DeadlineMS > 0 && req.DeadlineMS < deadlineMS {
			deadlineMS = req.DeadlineMS // executor bound only tightens
		}
		if req.GateType == domain.GateTypeMailboxCheck {
			// Coordinator-derived hold bound (F11): intent + 15m,
			// minus confirm margin; zero after-deadline grace.
			var intentMS int64
			if err := tx.QueryRowContext(ctx,
				`SELECT recorded_at_ms FROM gate_once_intents WHERE run_id = ? AND step_key = ?`,
				req.RunID, req.StepKey).Scan(&intentMS); err != nil {
				return fmt.Errorf("%w: mailbox gate requires recorded once intent", ErrGateUnavailable)
			}
			holdBound := intentMS + (15*time.Minute - 80*time.Second).Milliseconds()
			if holdBound < deadlineMS {
				deadlineMS = holdBound
			}
		}
		if deadlineMS <= nowMS {
			return fmt.Errorf("%w: deadline already passed", ErrGateUnavailable)
		}
		episodeID, err := mintEpisodeID()
		if err != nil {
			return err
		}
		blocking := 0
		if req.Blocking && !runLess {
			blocking = 1
		}
		scopeHash := req.ScopeHash
		if scopeHash == "" && runLess {
			scopeHash = req.TargetHash
		}
		gateKind := string(req.GateKind)
		if gateKind == "" {
			gateKind = "none"
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO gate_episodes
			   (episode_id, gate_type, approval_kind, run_id, watch_id, provider,
			    account_id, executor_node_id, lease_id, lease_generation, hold_id,
			    step_key, route_id, stage_idx, stage_deadline_ms, responder_class,
			    budget_ms, blocking, parent_episode_id, scope_hash, client_open_tok,
			    target_hash, status, gate_kind, opened_at_ms, deadline_ms, retain_until_ms)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?,
			         'open', ?, ?, ?, ?)`,
			episodeID, string(req.GateType), string(req.ApprovalKind),
			nullString(req.RunID), nullString(req.WatchID), provider, accountID,
			nullString(nodeID), nullString(req.LeaseID), nullInt64(req.LeaseGen, runLess),
			req.HoldID, req.StepKey, route.ID(),
			stageDeadline(nowMS, deadlineMS, stage), string(stage.ResponderClass),
			budgetMS, blocking, nullString(req.ParentEpisodeID), scopeHash,
			req.ClientOpenTok, req.TargetHash, gateKind, nowMS, deadlineMS,
			s.runsRetainUntilMS(nowMS))
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return fmt.Errorf("%w: active blocking episode exists for run", ErrGateAlreadyClaimed)
			}
			return fmt.Errorf("store: insert gate episode: %w", err)
		}
		if err := s.insertAuditTx(ctx, tx, auditPrincipal(nodeID), "gate_open", episodeID,
			map[string]any{"gate_type": string(req.GateType), "run_id": req.RunID,
				"route_id": route.ID(), "responder_class": string(stage.ResponderClass)}, nowMS); err != nil {
			return err
		}
		// Gate wake-up: a help state must reach the operator
		// within seconds, not sit silent until someone polls.
		// Same transaction as the episode, deduped by episode ID
		// (a duplicate open returns early above and enqueues
		// nothing). Watch-less run-less approvals have no outbox
		// FK target; they surface via status counts instead.
		if req.WatchID != "" {
			if err := s.insertOutboxTx(ctx, tx, req.WatchID, "gate:"+episodeID,
				"gate_help", domain.OutboxLoud, map[string]any{
					"help_state":  "gate_open",
					"episode_id":  episodeID,
					"gate_type":   string(req.GateType),
					"watch_id":    req.WatchID,
					"run_id":      req.RunID,
					"deadline_ms": deadlineMS,
				}, nowMS); err != nil {
				return err
			}
		}
		g, err := loadGateTx(ctx, tx, episodeID)
		if err != nil {
			return err
		}
		rec = s.gateRecord(g, nowMS)
		anchorID = episodeID
		anchorTTL = time.Duration(deadlineMS-nowMS) * time.Millisecond
		return nil
	})
	if err != nil {
		return state.GateEpisodeRecord{}, err
	}
	if anchorID != "" {
		s.anchorEpisode(anchorID, anchorTTL)
		rec.RemainingTTL = anchorTTL
		if mailboxCrit != nil {
			s.setMailboxCriteria(anchorID, *mailboxCrit)
		}
		if len(req.Observation) > 0 {
			s.setChallengeObservation(anchorID, req.Observation)
		}
	}
	return rec, nil
}

func auditPrincipal(nodeID string) string {
	if nodeID == "" {
		return "coordinator"
	}
	return nodeID
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nullInt64(v int64, isNull bool) any {
	if isNull {
		return nil
	}
	return v
}

// validateMailboxOpenTx enforces F11 hold anchoring at open:
// hold_id present, recorded once intent, open cap <=4/hr per
// (watch, account), identity ref present.
func (s *Store) validateMailboxOpenTx(ctx context.Context, tx *sql.Tx, req state.OpenGateReq, run runRow, spec domain.WatchSpec, nowMS int64) error {
	if req.HoldID == "" {
		return fmt.Errorf("%w: mailbox gate requires hold_id", ErrInvalidGateRequest)
	}
	var intentCount int64
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM gate_once_intents WHERE run_id = ? AND step_key = ?`,
		req.RunID, req.StepKey).Scan(&intentCount); err != nil {
		return fmt.Errorf("store: mailbox intent check: %w", err)
	}
	if intentCount == 0 {
		return fmt.Errorf("%w: mailbox gate requires recorded once intent", ErrGateUnavailable)
	}
	var openCount int64
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM gate_episodes
		  WHERE watch_id = ? AND account_id = ? AND gate_type = 'gate_mailbox_check'
		    AND opened_at_ms > ?`,
		req.WatchID, run.AccountID, nowMS-int64(time.Hour/time.Millisecond)).Scan(&openCount); err != nil {
		return fmt.Errorf("store: mailbox open cap check: %w", err)
	}
	if openCount >= 4 {
		return fmt.Errorf("%w: mailbox gate open cap 4/hr reached", ErrGateUnavailable)
	}
	if spec.SecretRef == "" && spec.EmailSecretRef == "" {
		return fmt.Errorf("%w: watch has no identity secret_ref", ErrPolicyBlocked)
	}
	return nil
}

// RecordOnceIntent stamps a coordinator-visible once intent (F11).
// Idempotent per (run, step_key): first stamp wins.
func (s *Store) RecordOnceIntent(ctx context.Context, nodeID, leaseID string, gen int64, runID, stepKey string) (int64, error) {
	if nodeID == "" || leaseID == "" || gen <= 0 || runID == "" || stepKey == "" {
		return 0, fmt.Errorf("%w: node, lease, gen, run, step_key required", ErrInvalidGateRequest)
	}
	if err := s.checkClockSync(); err != nil {
		return 0, err
	}
	nowMS := s.nowMS()
	var recordedMS int64
	err := s.writeTxNamed(ctx, "gate_once_intent", func(tx *sql.Tx) error {
		if _, _, _, err := requireSagaLease(ctx, tx, nodeID, leaseID, gen, runID, nowMS); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO gate_once_intents (run_id, step_key, recorded_at_ms)
			 VALUES (?, ?, ?)`, runID, stepKey, nowMS); err != nil {
			return fmt.Errorf("store: record once intent: %w", err)
		}
		return tx.QueryRowContext(ctx,
			`SELECT recorded_at_ms FROM gate_once_intents WHERE run_id = ? AND step_key = ?`,
			runID, stepKey).Scan(&recordedMS)
	})
	return recordedMS, err
}

// routeByID finds an installed route by pinned ID.
func (s *Store) routeByID(routeID string) (domain.GateRoute, bool) {
	for _, r := range s.GateRoutes() {
		if r.ID() == routeID {
			return r, true
		}
	}
	return domain.GateRoute{}, false
}

// closeGateTx terminalizes an episode (CAS on non-terminal) and
// audits. Returns false if already terminal.
func (s *Store) closeGateTx(ctx context.Context, tx *sql.Tx, g gateRow, status domain.GateEpisodeStatus,
	outcome domain.GateOutcome, closeReason, actor string, nowMS int64) (bool, error) {
	res, err := tx.ExecContext(ctx,
		`UPDATE gate_episodes SET status = ?, outcome_enum = ?, close_reason = ?,
		        closed_at_ms = ?, answered_at_ms = CASE WHEN ? = 'answered' THEN ? ELSE answered_at_ms END,
		        claim_expires_ms = NULL
		  WHERE episode_id = ? AND status IN ('open','claimed','suspended')`,
		string(status), string(outcome), closeReason, nowMS, string(status), nowMS, g.EpisodeID)
	if err != nil {
		return false, fmt.Errorf("store: close gate episode: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil || n != 1 {
		return false, nil
	}
	if err := s.insertAuditTx(ctx, tx, actor, "gate_close", g.EpisodeID,
		map[string]any{"gate_type": string(g.GateType), "status": string(status),
			"outcome": string(outcome), "close_reason": closeReason}, nowMS); err != nil {
		return false, err
	}
	// Resuming a suspended mailbox gate when its suspending
	// challenge closes (F12): same id, new claim generation.
	if g.GateType == domain.GateTypeSiteChallenge && g.RunID.Valid {
		if _, err := tx.ExecContext(ctx,
			`UPDATE gate_episodes SET status = 'open', suspended_at_ms = NULL,
			        claim_gen = claim_gen + 1, claim_principal = ''
			  WHERE run_id = ? AND gate_type = 'gate_mailbox_check'
			    AND status = 'suspended' AND deadline_ms > ?`,
			g.RunID.String, nowMS); err != nil {
			return false, fmt.Errorf("store: resume suspended mailbox gate: %w", err)
		}
	}
	return true, nil
}

// advanceStageTx moves to the next route stage or terminalizes
// with the given outcome when the chain is exhausted.
func (s *Store) advanceStageTx(ctx context.Context, tx *sql.Tx, g gateRow,
	exhaustOutcome domain.GateOutcome, exhaustStatus domain.GateEpisodeStatus,
	reason, actor string, nowMS int64) error {
	route, ok := s.routeByID(g.RouteID)
	if ok && int(g.StageIdx)+1 < len(route.Chain) && nowMS < g.DeadlineMS {
		next := route.Chain[g.StageIdx+1]
		if domain.RouteStageAllowed(g.GateType, g.ApprovalKind, next.ResponderClass) {
			_, err := tx.ExecContext(ctx,
				`UPDATE gate_episodes SET stage_idx = stage_idx + 1,
				        responder_class = ?, status = 'open',
				        stage_deadline_ms = ?, claim_principal = '',
				        claim_gen = claim_gen + 1, claim_expires_ms = NULL,
				        claim_token_hash = '', progress_seq = 0
				  WHERE episode_id = ? AND status IN ('open','claimed')`,
				string(next.ResponderClass),
				stageDeadline(nowMS, g.DeadlineMS, next), g.EpisodeID)
			if err != nil {
				return fmt.Errorf("store: advance gate stage: %w", err)
			}
			return s.insertAuditTx(ctx, tx, actor, "gate_stage_advance", g.EpisodeID,
				map[string]any{"stage_idx": g.StageIdx + 1,
					"responder_class": string(next.ResponderClass), "reason": reason}, nowMS)
		}
	}
	_, err := s.closeGateTx(ctx, tx, g, exhaustStatus, exhaustOutcome, reason, actor, nowMS)
	return err
}

// sweepGatesTx expires deadlines/stages and lapses stale claims.
// Called inside pull/wait transactions; bounded and idempotent.
func (s *Store) sweepGatesTx(ctx context.Context, tx *sql.Tx, nowMS int64) error {
	rows, err := tx.QueryContext(ctx,
		`SELECT `+gateCols+` FROM gate_episodes
		  WHERE status IN ('open','claimed','suspended')
		    AND (deadline_ms <= ? OR (stage_deadline_ms IS NOT NULL AND stage_deadline_ms <= ?)
		         OR (status = 'claimed' AND claim_expires_ms IS NOT NULL AND claim_expires_ms <= ?))
		  ORDER BY deadline_ms LIMIT 100`, nowMS, nowMS, nowMS)
	if err != nil {
		return fmt.Errorf("store: gate sweep scan: %w", err)
	}
	var candidates []gateRow
	for rows.Next() {
		g, err := scanGate(rows)
		if err != nil {
			_ = rows.Close()
			return fmt.Errorf("store: gate sweep scan row: %w", err)
		}
		candidates = append(candidates, g)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("store: gate sweep rows: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("store: gate sweep close: %w", err)
	}
	for _, g := range candidates {
		// Dual-clock: monotonic anchor can expire earlier.
		remaining := s.episodeRemainingMS(g.EpisodeID, g.DeadlineMS, nowMS)
		if g.DeadlineMS <= nowMS || remaining <= 0 {
			if g.ApprovalKind == domain.ApprovalFlowPatch {
				if _, err := s.closeGateTx(ctx, tx, g, domain.GateStatusWithdrawn,
					domain.GateOutcomeWithdrawn, "ttl_expired", "coordinator", nowMS); err != nil {
					return err
				}
			} else if _, err := s.closeGateTx(ctx, tx, g, domain.GateStatusExpired,
				domain.GateOutcomeExpired, "deadline", "coordinator", nowMS); err != nil {
				return err
			}
			s.clearEpisodeRAM(g.EpisodeID)
			continue
		}
		if g.Status == domain.GateStatusClaimed && g.ClaimExpiresMS.Valid && g.ClaimExpiresMS.Int64 <= nowMS {
			if g.ActionsEnqueued > 0 {
				// F18: actions enqueued => abandoned, chain advances.
				if err := s.advanceStageTx(ctx, tx, g, domain.GateOutcomeAbandoned,
					domain.GateStatusAbandoned, "claim_expired_after_actions", "coordinator", nowMS); err != nil {
					return err
				}
			} else {
				if _, err := tx.ExecContext(ctx,
					`UPDATE gate_episodes SET status = 'open', claim_principal = '',
					        claim_gen = claim_gen + 1, claim_expires_ms = NULL,
					        claim_token_hash = '', progress_seq = 0
					  WHERE episode_id = ? AND status = 'claimed'`, g.EpisodeID); err != nil {
					return fmt.Errorf("store: lapse gate claim: %w", err)
				}
			}
			continue
		}
		if g.StageDeadlineMS.Valid && g.StageDeadlineMS.Int64 <= nowMS && g.Status != domain.GateStatusSuspended {
			if err := s.advanceStageTx(ctx, tx, g, domain.GateOutcomeExpired,
				domain.GateStatusExpired, "stage_budget_exhausted", "coordinator", nowMS); err != nil {
				return err
			}
		}
	}
	return nil
}

// SweepGateEpisodes is the watchdog entry for gate expiry.
func (s *Store) SweepGateEpisodes(ctx context.Context) error {
	if err := s.checkClockSync(); err != nil {
		return err
	}
	nowMS := s.nowMS()
	return s.writeTxNamed(ctx, "gate_sweep", func(tx *sql.Tx) error {
		return s.sweepGatesTx(ctx, tx, nowMS)
	})
}

// upsertResponderHeartbeatTx records coordinator-observed pull
// responder liveness for availability/feasibility.
func (s *Store) upsertResponderHeartbeatTx(ctx context.Context, tx *sql.Tx, scope state.ResponderScope, availableSlots int, lastProbeOKMS, nowMS int64) error {
	if availableSlots < 0 {
		availableSlots = 0
	}
	if availableSlots > 2 {
		availableSlots = 2 // per-principal cap (F19)
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO gate_responder_heartbeats
		   (principal_id, responder_class, last_heartbeat_ms, available_slots, last_probe_ok_ms)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(principal_id) DO UPDATE SET
		   responder_class = excluded.responder_class,
		   last_heartbeat_ms = excluded.last_heartbeat_ms,
		   available_slots = excluded.available_slots,
		   last_probe_ok_ms = MAX(last_probe_ok_ms, excluded.last_probe_ok_ms)`,
		scope.PrincipalID, string(scope.Class), nowMS, availableSlots, lastProbeOKMS)
	if err != nil {
		return fmt.Errorf("store: responder heartbeat: %w", err)
	}
	return nil
}

func (s *Store) responderProfilesTx(ctx context.Context, tx *sql.Tx) ([]domain.ResponderProfile, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT principal_id, responder_class, last_heartbeat_ms, available_slots, last_probe_ok_ms
		   FROM gate_responder_heartbeats`)
	if err != nil {
		return nil, fmt.Errorf("store: responder profiles: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []domain.ResponderProfile
	for rows.Next() {
		var p domain.ResponderProfile
		var class string
		if err := rows.Scan(&p.PrincipalID, &class, &p.LastHeartbeatMS, &p.AvailableSlots, &p.LastProbeOKMS); err != nil {
			return nil, fmt.Errorf("store: responder profile scan: %w", err)
		}
		p.Class = domain.ResponderClass(class)
		out = append(out, p)
	}
	return out, rows.Err()
}

// GateCapabilitiesFor resolves route/stage availability for
// pre-hold feasibility (§2.3, F8).
func (s *Store) GateCapabilitiesFor(ctx context.Context, t domain.GateType, provider, watchID string) (state.GateCapabilities, error) {
	if err := t.Validate(); err != nil {
		return state.GateCapabilities{}, fmt.Errorf("%w: gate_type", ErrInvalidGateRequest)
	}
	route, ok := domain.ResolveGateRoute(s.GateRoutes(), t, provider, watchID)
	if !ok {
		return state.GateCapabilities{GateType: t, Feasible: false}, nil
	}
	nowMS := s.nowMS()
	var profiles []domain.ResponderProfile
	err := s.writeTxNamed(ctx, "gate_capabilities", func(tx *sql.Tx) error {
		var err error
		profiles, err = s.responderProfilesTx(ctx, tx)
		return err
	})
	if err != nil {
		return state.GateCapabilities{}, err
	}
	surface, channel := s.humanAvailability()
	caps := state.GateCapabilities{GateType: t, RouteID: route.ID(), Exhaust: route.Exhaust}
	minFeasible := domain.DefaultGateBudget(t).MinFeasibleWindow.Milliseconds()
	for _, stage := range route.Chain {
		avail := domain.StageAvailable(stage.ResponderClass, profiles, nowMS, surface, channel)
		budgetMS := int64(stage.StageBudgetSeconds) * 1000
		caps.Stages = append(caps.Stages, state.GateStageCapability{
			ResponderClass: stage.ResponderClass, Available: avail, StageBudgetMS: budgetMS,
		})
		if avail && (budgetMS <= 0 || budgetMS >= minFeasible) {
			caps.Feasible = true
		}
	}
	return caps, nil
}

// PullPending returns open episodes this scope may claim, wake-one
// bounded by available slots (<=2). Long-poll waiting is the RPC
// layer's loop over this snapshot.
func (s *Store) PullPending(ctx context.Context, scope state.ResponderScope, req state.PullPendingReq) ([]state.GateEpisodeRecord, error) {
	if scope.PrincipalID == "" || !scope.Class.IsPull() {
		return nil, fmt.Errorf("%w: pull scope required", ErrInvalidGateRequest)
	}
	if err := s.checkClockSync(); err != nil {
		return nil, err
	}
	nowMS := s.nowMS()
	slots := req.AvailableSlots
	if slots > 2 {
		slots = 2
	}
	var out []state.GateEpisodeRecord
	err := s.writeTxNamed(ctx, "gate_pull_pending", func(tx *sql.Tx) error {
		if err := s.upsertResponderHeartbeatTx(ctx, tx, scope, slots, req.LastProbeOKMS, nowMS); err != nil {
			return err
		}
		if err := s.sweepGatesTx(ctx, tx, nowMS); err != nil {
			return err
		}
		if slots <= 0 {
			return nil // saturated responders must not poll (F19)
		}
		rows, err := tx.QueryContext(ctx,
			`SELECT `+gateCols+` FROM gate_episodes
			  WHERE status = 'open' AND responder_class = ? AND deadline_ms > ?
			  ORDER BY opened_at_ms, episode_id LIMIT 50`,
			string(scope.Class), nowMS)
		if err != nil {
			return fmt.Errorf("store: pull pending scan: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() && len(out) < slots {
			g, err := scanGate(rows)
			if err != nil {
				return fmt.Errorf("store: pull pending row: %w", err)
			}
			if !scope.Allows(g.GateType, g.AccountID) {
				continue
			}
			if !domain.RouteStageAllowed(g.GateType, g.ApprovalKind, scope.Class) {
				continue
			}
			out = append(out, s.gateRecord(g, nowMS))
		}
		return rows.Err()
	})
	return out, err
}

// PullClaim claims one episode with claim re-validation (F16).
func (s *Store) PullClaim(ctx context.Context, scope state.ResponderScope, episodeID string, req state.PullClaimReq) (state.GateEpisodeRecord, error) {
	if scope.PrincipalID == "" || !scope.Class.IsPull() || episodeID == "" || req.ClientClaimTok == "" {
		return state.GateEpisodeRecord{}, fmt.Errorf("%w: scope, episode, claim token required", ErrInvalidGateRequest)
	}
	if err := s.checkClockSync(); err != nil {
		return state.GateEpisodeRecord{}, err
	}
	nowMS := s.nowMS()
	var rec state.GateEpisodeRecord
	err := s.writeTxNamed(ctx, "gate_pull_claim", func(tx *sql.Tx) error {
		if err := s.sweepGatesTx(ctx, tx, nowMS); err != nil {
			return err
		}
		g, err := loadGateTx(ctx, tx, episodeID)
		if err != nil {
			return err
		}
		if g.Status.IsTerminal() || g.DeadlineMS <= nowMS {
			return ErrGateEpisodeClosed
		}
		if !scope.Allows(g.GateType, g.AccountID) || g.ResponderClass != scope.Class ||
			!domain.RouteStageAllowed(g.GateType, g.ApprovalKind, scope.Class) {
			return fmt.Errorf("%w: claim scope/stage mismatch", ErrGateUnavailable)
		}
		tokenHash := sha256Hex(req.ClientClaimTok)
		if g.Status == domain.GateStatusClaimed {
			if g.ClaimPrincipal == scope.PrincipalID && g.ClaimTokenHash == tokenHash {
				rec = s.gateRecord(g, nowMS) // duplicate claim: recomputed TTLs
				return nil
			}
			return ErrGateAlreadyClaimed
		}
		if g.Status != domain.GateStatusOpen {
			return ErrGateEpisodeClosed
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE gate_episodes SET status = 'claimed', claim_principal = ?,
			        claim_gen = claim_gen + 1, claim_expires_ms = ?,
			        claim_token_hash = ?, progress_seq = 0, last_heartbeat_ms = ?
			  WHERE episode_id = ? AND status = 'open' AND deadline_ms > ?`,
			scope.PrincipalID, nowMS+ClaimLeaseTTL.Milliseconds(), tokenHash, nowMS,
			episodeID, nowMS)
		if err != nil {
			return fmt.Errorf("store: claim gate episode: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return ErrGateAlreadyClaimed
		}
		g, err = loadGateTx(ctx, tx, episodeID)
		if err != nil {
			return err
		}
		rec = s.gateRecord(g, nowMS)
		return nil
	})
	return rec, err
}

// PullHeartbeat extends the claim lease only on increasing
// progress (F18); it never extends the episode deadline.
func (s *Store) PullHeartbeat(ctx context.Context, scope state.ResponderScope, episodeID string, req state.PullHeartbeatReq) (state.GateEpisodeRecord, error) {
	if err := s.checkClockSync(); err != nil {
		return state.GateEpisodeRecord{}, err
	}
	nowMS := s.nowMS()
	var rec state.GateEpisodeRecord
	err := s.writeTxNamed(ctx, "gate_pull_heartbeat", func(tx *sql.Tx) error {
		g, err := loadGateTx(ctx, tx, episodeID)
		if err != nil {
			return err
		}
		if g.Status != domain.GateStatusClaimed || g.ClaimPrincipal != scope.PrincipalID ||
			g.ClaimGen != req.ClaimGen || g.DeadlineMS <= nowMS {
			return ErrGateEpisodeClosed
		}
		if req.ProgressSeq <= g.ProgressSeq {
			return fmt.Errorf("%w: heartbeat progress must increase", ErrGateAnswerRejected)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE gate_episodes SET progress_seq = ?, last_heartbeat_ms = ?,
			        claim_expires_ms = ?
			  WHERE episode_id = ? AND status = 'claimed' AND claim_gen = ?`,
			req.ProgressSeq, nowMS, nowMS+ClaimLeaseTTL.Milliseconds(), episodeID, req.ClaimGen); err != nil {
			return fmt.Errorf("store: gate heartbeat: %w", err)
		}
		g, err = loadGateTx(ctx, tx, episodeID)
		if err != nil {
			return err
		}
		rec = s.gateRecord(g, nowMS)
		return nil
	})
	return rec, err
}

// PullAbandon abandons a claim; the chain advances or fails closed.
func (s *Store) PullAbandon(ctx context.Context, scope state.ResponderScope, episodeID string, req state.PullAbandonReq) (state.GateEpisodeRecord, error) {
	nowMS := s.nowMS()
	var rec state.GateEpisodeRecord
	err := s.writeTxNamed(ctx, "gate_pull_abandon", func(tx *sql.Tx) error {
		g, err := loadGateTx(ctx, tx, episodeID)
		if err != nil {
			return err
		}
		if g.Status.IsTerminal() {
			return ErrGateEpisodeClosed
		}
		if g.Status == domain.GateStatusClaimed &&
			(g.ClaimPrincipal != scope.PrincipalID || g.ClaimGen != req.ClaimGen) {
			return ErrGateAlreadyClaimed
		}
		reason := req.Reason
		if reason == "" {
			reason = "abandoned"
		}
		if err := s.advanceStageTx(ctx, tx, g, domain.GateOutcomeAbandoned,
			domain.GateStatusAbandoned, reason, scope.PrincipalID, nowMS); err != nil {
			return err
		}
		g, err = loadGateTx(ctx, tx, episodeID)
		if err != nil {
			return err
		}
		rec = s.gateRecord(g, nowMS)
		return nil
	})
	if err == nil && rec.Status.IsTerminal() {
		s.clearEpisodeRAM(episodeID)
	}
	return rec, err
}

// PullAnswer is the uniform answer op (§2.4.1). Late answers are
// inert 409s checked before dedupe; scope_hash must match the
// bound preimage for every type (F9).
func (s *Store) PullAnswer(ctx context.Context, scope state.ResponderScope, episodeID string, in state.GateAnswerInput) (state.GateEpisodeRecord, error) {
	if scope.PrincipalID == "" || !scope.Class.IsPull() || episodeID == "" {
		return state.GateEpisodeRecord{}, fmt.Errorf("%w: scope and episode required", ErrInvalidGateRequest)
	}
	if err := s.checkClockSync(); err != nil {
		return state.GateEpisodeRecord{}, err
	}
	nowMS := s.nowMS()
	var rec state.GateEpisodeRecord
	var ramValue domain.GateSecretValue
	var storeRAM bool
	lateAnswer := false
	err := s.writeTxNamed(ctx, "gate_pull_answer", func(tx *sql.Tx) error {
		g, err := loadGateTx(ctx, tx, episodeID)
		if err != nil {
			return err
		}
		// Terminal/expiry first: structurally inert (§2.4 item 5).
		if g.Status.IsTerminal() || g.DeadlineMS <= nowMS ||
			s.episodeRemainingMS(episodeID, g.DeadlineMS, nowMS) <= 0 {
			// Audit must commit even though the answer is
			// refused: flag it and return nil from the tx.
			if err := s.insertAuditTx(ctx, tx, scope.PrincipalID, "late_answer_ignored", episodeID,
				map[string]any{"gate_type": string(g.GateType)}, nowMS); err != nil {
				return err
			}
			lateAnswer = true
			return nil
		}
		if g.Status != domain.GateStatusClaimed || g.ClaimPrincipal != scope.PrincipalID ||
			g.ClaimGen != in.ClaimGen {
			return ErrGateAlreadyClaimed
		}
		if !scope.Allows(g.GateType, g.AccountID) || g.ResponderClass != scope.Class ||
			!domain.RouteStageAllowed(g.GateType, g.ApprovalKind, scope.Class) {
			return fmt.Errorf("%w: answer scope/stage mismatch", ErrGateUnavailable)
		}
		if domain.FloorFor(g.GateType) == domain.FloorOwnerAttested {
			return fmt.Errorf("%w: owner-class gates are never pull-answered", ErrGateUnavailable)
		}
		if g.ScopeHash != "" && in.ScopeHash != g.ScopeHash {
			return ErrGateScopeMismatch
		}
		if in.ClientAnswerTok != "" {
			if _, err := tx.ExecContext(ctx,
				`UPDATE gate_episodes SET answer_token_hash = ? WHERE episode_id = ?`,
				sha256Hex(in.ClientAnswerTok), episodeID); err != nil {
				return fmt.Errorf("store: answer token: %w", err)
			}
		}
		switch in.Outcome {
		case domain.GateOutcomeDeclined, domain.GateOutcomeFailed, domain.GateOutcomeAbandoned:
			status := domain.GateStatusFailed
			if in.Outcome == domain.GateOutcomeDeclined {
				status = domain.GateStatusFailed
			}
			if in.Outcome == domain.GateOutcomeAbandoned {
				status = domain.GateStatusAbandoned
			}
			if err := s.advanceStageTx(ctx, tx, g, in.Outcome, status,
				"responder_"+string(in.Outcome), scope.PrincipalID, nowMS); err != nil {
				return err
			}
		case domain.GateOutcomeAnswered:
			if g.GateType == domain.GateTypeMailboxCheck {
				if err := s.consumeMailboxAnswerTx(ctx, tx, g, in, nowMS); err != nil {
					return err
				}
				ramValue, storeRAM = in.Value, true
			} else if g.GateType == domain.GateTypeSiteChallenge {
				if !in.Claimed {
					// Advisory claim false = not cleared; advance.
					if err := s.advanceStageTx(ctx, tx, g, domain.GateOutcomeDeclined,
						domain.GateStatusFailed, "challenge_not_cleared", scope.PrincipalID, nowMS); err != nil {
						return err
					}
					break
				}
				// Claimed=true is advisory only (§3.2): stay
				// claimed until executor readback_clear.
				s.gateMu.Lock()
				if s.challengeClaimed == nil {
					s.challengeClaimed = map[string]bool{}
				}
				s.challengeClaimed[episodeID] = true
				s.bumpGateEventLocked(episodeID, "verify_readback")
				s.gateMu.Unlock()
				if err := s.insertAuditTx(ctx, tx, scope.PrincipalID, "challenge_claimed_advisory", episodeID,
					map[string]any{"stage_idx": g.StageIdx}, nowMS); err != nil {
					return err
				}
				break
			}
			closed, err := s.closeGateTx(ctx, tx, g, domain.GateStatusAnswered,
				domain.GateOutcomeAnswered, "answered", scope.PrincipalID, nowMS)
			if err != nil {
				return err
			}
			if !closed {
				return ErrGateEpisodeClosed
			}
		default:
			return fmt.Errorf("%w: outcome must be answered/declined/failed/abandoned", ErrInvalidGateRequest)
		}
		g, err = loadGateTx(ctx, tx, episodeID)
		if err != nil {
			return err
		}
		rec = s.gateRecord(g, nowMS)
		return nil
	})
	if err != nil {
		return state.GateEpisodeRecord{}, err
	}
	if lateAnswer {
		return state.GateEpisodeRecord{}, ErrGateEpisodeClosed
	}
	if storeRAM {
		s.gateMu.Lock()
		if s.gateAnswers == nil {
			s.gateAnswers = make(map[string]domain.GateSecretValue)
		}
		s.gateAnswers[episodeID] = ramValue
		s.gateMu.Unlock()
	}
	if rec.Status.IsTerminal() && !storeRAM {
		s.clearEpisodeRAM(episodeID)
	}
	return rec, nil
}

// consumeMailboxAnswerTx records the single-use message CAS
// (§3.1): same message can never supply a second episode, across
// restarts. The value itself is never stored.
func (s *Store) consumeMailboxAnswerTx(ctx context.Context, tx *sql.Tx, g gateRow, in state.GateAnswerInput, nowMS int64) error {
	if in.Value.Reveal() == "" || in.MessageIDHash == "" || in.MailboxRef == "" {
		return fmt.Errorf("%w: mailbox answer requires value, message_id_hash, mailbox_ref", ErrGateAnswerRejected)
	}
	if err := s.validateMailboxAnswer(g, in, nowMS); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO consumed_gate_messages
		   (mailbox_ref, message_id_hash, episode_id, run_id, hold_id, watch_id,
		    consumed_at_ms, retain_until_ms)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		in.MailboxRef, in.MessageIDHash, g.EpisodeID, g.RunID.String, g.HoldID,
		g.WatchID.String, nowMS, s.runsRetainUntilMS(nowMS))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") || strings.Contains(err.Error(), "PRIMARY KEY") {
			return ErrCodeMessageAlreadyUsed
		}
		return fmt.Errorf("store: consume gate message: %w", err)
	}
	return nil
}

// RecordConsumedGateMessage is the spec-named CAS entry (G1):
// atomically checks the episode open/claimed + unexpired, inserts
// consumed_gate_messages, flips answered, audits.
func (s *Store) RecordConsumedGateMessage(ctx context.Context, episodeID, mailboxRef, messageIDHash, claimPrincipal string) (state.GateEpisodeRecord, error) {
	nowMS := s.nowMS()
	var rec state.GateEpisodeRecord
	err := s.writeTxNamed(ctx, "gate_consume_message", func(tx *sql.Tx) error {
		g, err := loadGateTx(ctx, tx, episodeID)
		if err != nil {
			return err
		}
		if g.Status.IsTerminal() || g.DeadlineMS <= nowMS {
			return ErrGateEpisodeClosed
		}
		in := state.GateAnswerInput{
			Value: domain.GateSecretValue("x"), MessageIDHash: messageIDHash,
			MailboxRef: mailboxRef, ReceivedAtMS: nowMS,
		}
		if err := s.consumeMailboxAnswerTx(ctx, tx, g, in, nowMS); err != nil {
			return err
		}
		if _, err := s.closeGateTx(ctx, tx, g, domain.GateStatusAnswered,
			domain.GateOutcomeAnswered, "answered", claimPrincipal, nowMS); err != nil {
			return err
		}
		g, err = loadGateTx(ctx, tx, episodeID)
		if err != nil {
			return err
		}
		rec = s.gateRecord(g, nowMS)
		return nil
	})
	return rec, err
}

// AnswerGateAsOwner decides an owner-attested episode (push link /
// ctl path). For flow_patch, currentTargetHash is the recomputed
// bound preimage at decision time: mismatch withdraws instead of
// answering (§2.4 item 2). Deny/cancel tightening is allowed even
// when the clock is unsynced (F13); grants require sync.
func (s *Store) AnswerGateAsOwner(ctx context.Context, ownerID, episodeID string, approved bool, currentTargetHash string) (state.GateEpisodeRecord, error) {
	if ownerID == "" || episodeID == "" {
		return state.GateEpisodeRecord{}, fmt.Errorf("%w: owner and episode required", ErrInvalidGateRequest)
	}
	if approved {
		if err := s.checkClockSync(); err != nil {
			return state.GateEpisodeRecord{}, err
		}
	}
	nowMS := s.nowMS()
	var rec state.GateEpisodeRecord
	err := s.writeTxNamed(ctx, "gate_owner_answer", func(tx *sql.Tx) error {
		g, err := loadGateTx(ctx, tx, episodeID)
		if err != nil {
			return err
		}
		if g.Status.IsTerminal() {
			return ErrGateEpisodeClosed
		}
		if domain.FloorFor(g.GateType) != domain.FloorOwnerAttested {
			return fmt.Errorf("%w: not an owner-attested gate", ErrGateUnavailable)
		}
		if g.ApprovalKind == domain.ApprovalFlowPatch && currentTargetHash != "" &&
			currentTargetHash != g.TargetHash {
			if _, err := s.closeGateTx(ctx, tx, g, domain.GateStatusWithdrawn,
				domain.GateOutcomeWithdrawn, "base_advanced", ownerID, nowMS); err != nil {
				return err
			}
		} else if approved && g.DeadlineMS <= nowMS {
			return ErrGateEpisodeClosed
		} else if approved {
			if _, err := s.closeGateTx(ctx, tx, g, domain.GateStatusAnswered,
				domain.GateOutcomeAnswered, "owner_approved", ownerID, nowMS); err != nil {
				return err
			}
		} else {
			if _, err := s.closeGateTx(ctx, tx, g, domain.GateStatusFailed,
				domain.GateOutcomeDeclined, "owner_declined", ownerID, nowMS); err != nil {
				return err
			}
		}
		g, err = loadGateTx(ctx, tx, episodeID)
		if err != nil {
			return err
		}
		rec = s.gateRecord(g, nowMS)
		return nil
	})
	if err == nil {
		s.clearEpisodeRAM(episodeID)
	}
	return rec, err
}

// OpenDeterministicGateEpisode writes a deterministic episode
// opened->answered in one tx (§2.2.1, F9): standing-auth / terms /
// secret-inject / payment-permit evaluations always leave a row,
// scope_hash checked for every type.
func (s *Store) OpenDeterministicGateEpisode(ctx context.Context, nodeID string, req state.OpenGateReq, scopeHash string) (state.GateEpisodeRecord, error) {
	if scopeHash == "" || req.ScopeHash != scopeHash {
		return state.GateEpisodeRecord{}, ErrGateScopeMismatch
	}
	if !domain.RouteStageAllowed(req.GateType, req.ApprovalKind, domain.ResponderDeterministic) {
		return state.GateEpisodeRecord{}, fmt.Errorf("%w: deterministic cannot answer this gate", ErrGateUnavailable)
	}
	route := domain.GateRoute{
		Match:   domain.GateRouteMatch{GateType: req.GateType},
		Chain:   []domain.GateRouteStage{{ResponderClass: domain.ResponderDeterministic}},
		Exhaust: "fail_closed_needs_human",
	}
	req.RouteOverride = &route
	req.Blocking = false // deterministic evaluation never blocks composition
	rec, err := s.OpenGateEpisode(ctx, nodeID, req)
	if err != nil {
		return rec, err
	}
	if rec.Status == domain.GateStatusAnswered {
		return rec, nil
	}
	nowMS := s.nowMS()
	err = s.writeTxNamed(ctx, "gate_deterministic_answer", func(tx *sql.Tx) error {
		g, err := loadGateTx(ctx, tx, rec.EpisodeID)
		if err != nil {
			return err
		}
		if g.ScopeHash != scopeHash {
			return ErrGateScopeMismatch
		}
		_, err = s.closeGateTx(ctx, tx, g, domain.GateStatusAnswered,
			domain.GateOutcomeAnswered, "deterministic", "coordinator", nowMS)
		return err
	})
	if err != nil {
		return state.GateEpisodeRecord{}, err
	}
	s.clearEpisodeRAM(rec.EpisodeID)
	rec.Status = domain.GateStatusAnswered
	rec.Outcome = domain.GateOutcomeAnswered
	rec.RemainingTTL = 0
	return rec, nil
}

// CloseGateEpisode is the internal idempotent terminal close
// (incl. withdrawn for flow_patch). Late answers then 409.
func (s *Store) CloseGateEpisode(ctx context.Context, episodeID string, status domain.GateEpisodeStatus,
	closeReason string, outcome domain.GateOutcome) error {
	if err := status.Validate(); err != nil || !status.IsTerminal() {
		return fmt.Errorf("%w: terminal status required", ErrInvalidGateRequest)
	}
	if err := outcome.Validate(); err != nil {
		return fmt.Errorf("%w: outcome", ErrInvalidGateRequest)
	}
	nowMS := s.nowMS()
	err := s.writeTxNamed(ctx, "gate_close", func(tx *sql.Tx) error {
		g, err := loadGateTx(ctx, tx, episodeID)
		if err != nil {
			return err
		}
		if g.Status.IsTerminal() {
			return nil // idempotent
		}
		_, err = s.closeGateTx(ctx, tx, g, status, outcome, closeReason, "coordinator", nowMS)
		return err
	})
	if err == nil {
		s.clearEpisodeRAM(episodeID)
	}
	return err
}

// CancelGateEpisode cancels an executor-owned (nodeID set) or any
// (nodeID empty, owner/internal) episode.
func (s *Store) CancelGateEpisode(ctx context.Context, nodeID, episodeID, reason string) (state.GateEpisodeRecord, error) {
	nowMS := s.nowMS()
	var rec state.GateEpisodeRecord
	err := s.writeTxNamed(ctx, "gate_cancel", func(tx *sql.Tx) error {
		g, err := loadGateTx(ctx, tx, episodeID)
		if err != nil {
			return err
		}
		if nodeID != "" && g.ExecutorNodeID.String != nodeID {
			return ErrLeaseFenced
		}
		if !g.Status.IsTerminal() {
			if reason == "" {
				reason = "cancelled"
			}
			if _, err := s.closeGateTx(ctx, tx, g, domain.GateStatusCancelled,
				domain.GateOutcomeCancelled, reason, auditPrincipal(nodeID), nowMS); err != nil {
				return err
			}
			g, err = loadGateTx(ctx, tx, episodeID)
			if err != nil {
				return err
			}
		}
		rec = s.gateRecord(g, nowMS)
		return nil
	})
	if err == nil {
		s.clearEpisodeRAM(episodeID)
	}
	return rec, err
}

// CancelRunGatesTx cancels all live episodes for a run inside a
// caller tx (lease sweep / force-release / revoke / complete).
func (s *Store) CancelRunGatesTx(ctx context.Context, tx *sql.Tx, runID, reason string, nowMS int64) error {
	rows, err := tx.QueryContext(ctx,
		`SELECT `+gateCols+` FROM gate_episodes
		  WHERE run_id = ? AND status IN ('open','claimed','suspended')`, runID)
	if err != nil {
		return fmt.Errorf("store: cancel run gates scan: %w", err)
	}
	var candidates []gateRow
	for rows.Next() {
		g, err := scanGate(rows)
		if err != nil {
			_ = rows.Close()
			return fmt.Errorf("store: cancel run gates row: %w", err)
		}
		candidates = append(candidates, g)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, g := range candidates {
		if _, err := s.closeGateTx(ctx, tx, g, domain.GateStatusCancelled,
			domain.GateOutcomeCancelled, reason, "coordinator", nowMS); err != nil {
			return err
		}
		s.clearEpisodeRAM(g.EpisodeID)
	}
	return nil
}

// CancelOpenGatesOnStartup applies restart fate (F13): synchronous
// in-hold episodes cancelled coord_restart; owner-async persist.
func (s *Store) CancelOpenGatesOnStartup(ctx context.Context) error {
	nowMS := s.nowMS()
	return s.writeTxNamed(ctx, "gate_startup_recovery", func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT `+gateCols+` FROM gate_episodes
			  WHERE status IN ('open','claimed')
			    AND gate_type IN ('gate_mailbox_check','gate_site_challenge',
			                      'gate_agent_interpret','gate_payment_permit',
			                      'gate_secret_inject')`)
		if err != nil {
			return fmt.Errorf("store: gate startup scan: %w", err)
		}
		var candidates []gateRow
		for rows.Next() {
			g, err := scanGate(rows)
			if err != nil {
				_ = rows.Close()
				return fmt.Errorf("store: gate startup row: %w", err)
			}
			candidates = append(candidates, g)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, g := range candidates {
			if _, err := s.closeGateTx(ctx, tx, g, domain.GateStatusCancelled,
				domain.GateOutcomeCancelled, "coord_restart", "coordinator", nowMS); err != nil {
				return err
			}
		}
		return nil
	})
}

// WaitGateEpisode long-polls (bounded by waitMS, caller caps at
// 10s) for an executor-owned episode to terminalize, delivering a
// RAM mailbox value exactly once.
func (s *Store) WaitGateEpisode(ctx context.Context, nodeID, episodeID string, waitMS int64) (state.GateWaitResult, error) {
	if waitMS < 0 {
		waitMS = 0
	}
	if waitMS > 10_000 {
		waitMS = 10_000
	}
	deadline := time.Now().Add(time.Duration(waitMS) * time.Millisecond)
	startSeq, _ := s.gateEvent(episodeID)
	first := true
	for {
		nowMS := s.nowMS()
		var rec state.GateEpisodeRecord
		err := s.writeTxNamed(ctx, "gate_wait", func(tx *sql.Tx) error {
			if err := s.sweepGatesTx(ctx, tx, nowMS); err != nil {
				return err
			}
			g, err := loadGateTx(ctx, tx, episodeID)
			if err != nil {
				return err
			}
			if nodeID != "" && g.ExecutorNodeID.String != nodeID {
				return ErrLeaseFenced
			}
			rec = s.gateRecord(g, nowMS)
			return nil
		})
		if err != nil {
			return state.GateWaitResult{}, err
		}
		seq, kind := s.gateEvent(episodeID)
		s.gateMu.Lock()
		pending := s.challengeActions[episodeID]
		s.gateMu.Unlock()
		eventWake := !first && seq != startSeq
		if rec.Status.IsTerminal() || eventWake || pending != nil || !time.Now().Before(deadline) {
			result := state.GateWaitResult{Episode: rec}
			result.EventSeq, result.EventKind = seq, kind
			if pending != nil && !rec.Status.IsTerminal() {
				batch := pending.Batch
				result.PendingAction = &batch
				if result.EventKind == "" {
					result.EventKind = "action_pending"
				}
			}
			if rec.Status == domain.GateStatusAnswered && rec.GateType == domain.GateTypeMailboxCheck {
				s.gateMu.Lock()
				if v, ok := s.gateAnswers[episodeID]; ok {
					result.AnswerValue, result.HasAnswerValue = v, true
					delete(s.gateAnswers, episodeID)
				}
				s.gateMu.Unlock()
			}
			return result, nil
		}
		first = false
		select {
		case <-ctx.Done():
			return state.GateWaitResult{}, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// GetGateEpisode reads one episode (owner/executor views check
// binding at their layer).
func (s *Store) GetGateEpisode(ctx context.Context, episodeID string) (state.GateEpisodeRecord, error) {
	nowMS := s.nowMS()
	var rec state.GateEpisodeRecord
	err := s.writeTxNamed(ctx, "gate_get", func(tx *sql.Tx) error {
		g, err := loadGateTx(ctx, tx, episodeID)
		if err != nil {
			return err
		}
		rec = s.gateRecord(g, nowMS)
		return nil
	})
	return rec, err
}

// CountGateEpisodesSince backs site-challenge caps across
// responder classes (§3.2).
func (s *Store) CountGateEpisodesSince(ctx context.Context, provider, accountID string, t domain.GateType, sinceMS int64) (int, error) {
	var n int
	err := s.reader.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM gate_episodes
		  WHERE provider = ? AND account_id = ? AND gate_type = ? AND opened_at_ms >= ?`,
		provider, accountID, string(t), sinceMS).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("store: count gate episodes: %w", err)
	}
	return n, nil
}

// RecordGateAction records one typed-action idempotency row (F17)
// and counts it once toward actions_enqueued.
func (s *Store) RecordGateAction(ctx context.Context, episodeID string, claimGen int64, clientActionToken, resultHash string) (bool, error) {
	nowMS := s.nowMS()
	inserted := false
	err := s.writeTxNamed(ctx, "gate_action", func(tx *sql.Tx) error {
		g, err := loadGateTx(ctx, tx, episodeID)
		if err != nil {
			return err
		}
		if g.Status != domain.GateStatusClaimed || g.ClaimGen != claimGen {
			return ErrGateEpisodeClosed
		}
		res, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO gate_actions
			   (episode_id, claim_gen, client_action_token, result_hash, created_at_ms, retain_until_ms)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			episodeID, claimGen, clientActionToken, resultHash, nowMS,
			nowMS+(7*24*time.Hour).Milliseconds())
		if err != nil {
			return fmt.Errorf("store: record gate action: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 1 {
			inserted = true
			if _, err := tx.ExecContext(ctx,
				`UPDATE gate_episodes SET actions_enqueued = actions_enqueued + 1
				  WHERE episode_id = ?`, episodeID); err != nil {
				return fmt.Errorf("store: count gate action: %w", err)
			}
		}
		return nil
	})
	return inserted, err
}

// SuspendGateEpisode / ResumeGateEpisode implement F12 composition
// explicitly (challenge suspends mailbox; resume re-opens with a
// new claim generation, deadline unchanged).
func (s *Store) SuspendGateEpisode(ctx context.Context, episodeID string) error {
	nowMS := s.nowMS()
	return s.writeTxNamed(ctx, "gate_suspend", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`UPDATE gate_episodes SET status = 'suspended', suspended_at_ms = ?,
			        claim_principal = '', claim_expires_ms = NULL
			  WHERE episode_id = ? AND status IN ('open','claimed')`, nowMS, episodeID)
		if err != nil {
			return fmt.Errorf("store: suspend gate: %w", err)
		}
		return nil
	})
}

func (s *Store) ResumeGateEpisode(ctx context.Context, episodeID string) error {
	nowMS := s.nowMS()
	return s.writeTxNamed(ctx, "gate_resume", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`UPDATE gate_episodes SET status = 'open', suspended_at_ms = NULL,
			        claim_gen = claim_gen + 1, claim_principal = ''
			  WHERE episode_id = ? AND status = 'suspended' AND deadline_ms > ?`,
			episodeID, nowMS)
		if err != nil {
			return fmt.Errorf("store: resume gate: %w", err)
		}
		return nil
	})
}

// RecordFlowStateDrift updates anchor health: matched resets
// misses; a miss increments; 3 consecutive misses or a critical
// schema drift demotes to demoted_rot (auto-demotion, §4.2).
// Returns demoted.
func (s *Store) RecordFlowStateDrift(ctx context.Context, provider, stateID, reason string, isCritical, matched bool) (bool, error) {
	if provider == "" || stateID == "" {
		return false, fmt.Errorf("%w: provider and state_id required", ErrInvalidGateRequest)
	}
	nowMS := s.nowMS()
	demoted := false
	err := s.writeTxNamed(ctx, "flow_health", func(tx *sql.Tx) error {
		var status string
		var misses int64
		err := tx.QueryRowContext(ctx,
			`SELECT runtime_status, consecutive_misses FROM flow_state_health
			  WHERE provider = ? AND state_id = ?`, provider, stateID).Scan(&status, &misses)
		if errors.Is(err, sql.ErrNoRows) {
			status, misses = "healthy", 0
		} else if err != nil {
			return fmt.Errorf("store: flow health load: %w", err)
		}
		if matched {
			misses = 0
			// A match does not auto-promote a demoted state (R13):
			// promotion needs fixture capture + mutation suite.
		} else {
			misses++
			if isCritical || misses >= 3 {
				status = "demoted_rot"
			}
		}
		demoted = status == "demoted_rot"
		_, err = tx.ExecContext(ctx,
			`INSERT INTO flow_state_health
			   (provider, state_id, runtime_status, consecutive_misses, health_rev,
			    last_reason, demoted_at_ms, updated_at_ms)
			 VALUES (?, ?, ?, ?, 1, ?, ?, ?)
			 ON CONFLICT(provider, state_id) DO UPDATE SET
			   runtime_status = excluded.runtime_status,
			   consecutive_misses = excluded.consecutive_misses,
			   health_rev = health_rev + 1,
			   last_reason = excluded.last_reason,
			   demoted_at_ms = CASE WHEN excluded.runtime_status = 'demoted_rot'
			                        THEN COALESCE(demoted_at_ms, excluded.demoted_at_ms)
			                        ELSE demoted_at_ms END,
			   updated_at_ms = excluded.updated_at_ms`,
			provider, stateID, status, misses, reason,
			nullInt64(nowMS, !demoted), nowMS)
		if err != nil {
			return fmt.Errorf("store: flow health upsert: %w", err)
		}
		return nil
	})
	return demoted, err
}

// ListDemotedFlowStates returns "provider/state_id" demoted states
// (included in ExecSyncSnapshot).
func (s *Store) ListDemotedFlowStates(ctx context.Context, provider string) ([]string, error) {
	query := `SELECT provider, state_id FROM flow_state_health WHERE runtime_status = 'demoted_rot'`
	var args []any
	if provider != "" {
		query += ` AND provider = ?`
		args = append(args, provider)
	}
	query += ` ORDER BY provider, state_id`
	rows, err := s.reader.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list demoted flow states: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var p, st string
		if err := rows.Scan(&p, &st); err != nil {
			return nil, fmt.Errorf("store: demoted flow state scan: %w", err)
		}
		out = append(out, p+"/"+st)
	}
	return out, rows.Err()
}

// gateRetentionTx deletes expired gate rows in FK-safe order:
// consumed messages and actions before episodes; run-less
// episodes by retain stamp alone, run-bound only when the parent
// run is retention-terminal.
func (s *Store) gateRetentionTx(ctx context.Context, tx *sql.Tx, nowMS int64, limit int) (int64, error) {
	var total int64
	stmts := []string{
		`DELETE FROM consumed_gate_messages WHERE rowid IN
		   (SELECT rowid FROM consumed_gate_messages WHERE retain_until_ms <= ? LIMIT ?)`,
		`DELETE FROM gate_actions WHERE rowid IN
		   (SELECT rowid FROM gate_actions WHERE retain_until_ms <= ? LIMIT ?)`,
		`DELETE FROM gate_episodes WHERE episode_id IN
		   (SELECT e.episode_id FROM gate_episodes e
		     LEFT JOIN runs r ON r.run_id = e.run_id
		     WHERE e.retain_until_ms <= ? AND e.status NOT IN ('open','claimed','suspended')
		       AND (e.run_id IS NULL OR r.status IN
		            ('booked','verified_clear','failed','cancelled_by_owner','expired'))
		       AND NOT EXISTS (SELECT 1 FROM consumed_gate_messages c
		                        WHERE c.episode_id = e.episode_id)
		       AND NOT EXISTS (SELECT 1 FROM gate_actions a
		                        WHERE a.episode_id = e.episode_id)
		       AND NOT EXISTS (SELECT 1 FROM gate_episodes child
		                        WHERE child.parent_episode_id = e.episode_id)
		     LIMIT ?)`,
	}
	for _, stmt := range stmts {
		res, err := tx.ExecContext(ctx, stmt, nowMS, limit)
		if err != nil {
			return total, fmt.Errorf("store: gate retention: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

// CancelExecutorGatesTx cancels all live episodes owned by an
// executor (revoke path) inside a caller tx.
func (s *Store) CancelExecutorGatesTx(ctx context.Context, tx *sql.Tx, nodeID, reason string, nowMS int64) error {
	rows, err := tx.QueryContext(ctx,
		`SELECT `+gateCols+` FROM gate_episodes
		  WHERE executor_node_id = ? AND status IN ('open','claimed','suspended')`, nodeID)
	if err != nil {
		return fmt.Errorf("store: cancel executor gates scan: %w", err)
	}
	var candidates []gateRow
	for rows.Next() {
		g, err := scanGate(rows)
		if err != nil {
			_ = rows.Close()
			return fmt.Errorf("store: cancel executor gates row: %w", err)
		}
		candidates = append(candidates, g)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, g := range candidates {
		if _, err := s.closeGateTx(ctx, tx, g, domain.GateStatusCancelled,
			domain.GateOutcomeCancelled, reason, "coordinator", nowMS); err != nil {
			return err
		}
		s.clearEpisodeRAM(g.EpisodeID)
	}
	return nil
}

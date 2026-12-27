package store

// Site-challenge gate core (G3', §3.2; reviewer F-C/F-D/F-E).
// Claimed=true is advisory only: episode stays claimed until
// executor readback_clear. Observation/actions are RAM-only
// (584KiB/episode, global ring cap), one in-flight batch,
// <=3 attempts/episode counted in gate_actions. Caps/backoff
// enforced atomically at open. P3 unprobed: egress denied in
// production wiring (driver.ChallengeEgressGate default-deny);
// harness endpoint unconfigured => AI stage unavailable.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

const (
	MaxObservationBytes     = 584 << 10
	maxObservationRingBytes = 8 << 20
	MaxChallengeAttempts    = 3
	ChallengeSoftPerHour    = 3
	ChallengeSoftPerDay     = 8
)

var ErrChallengeCapExceeded = errors.New("store: challenge_cap_exceeded")

type pendingChallengeAction struct {
	ActionID string
	Batch    state.PendingChallengeAction
}

func pageFP(obs []byte) string {
	sum := sha256.Sum256(obs)
	return hex.EncodeToString(sum[:])
}

func (s *Store) setChallengeObservation(episodeID string, obs []byte) {
	if len(obs) == 0 || len(obs) > MaxObservationBytes {
		return
	}
	s.gateMu.Lock()
	defer s.gateMu.Unlock()
	if s.challengeObs == nil {
		s.challengeObs = map[string][]byte{}
	}
	total := 0
	for id, b := range s.challengeObs {
		if id != episodeID {
			total += len(b)
		}
	}
	if total+len(obs) > maxObservationRingBytes {
		return // ring full: fail closed, observation unavailable
	}
	s.challengeObs[episodeID] = append([]byte(nil), obs...)
	s.bumpGateEventLocked(episodeID, "observation_updated")
}

func (s *Store) bumpGateEventLocked(episodeID, kind string) {
	if s.gateEventSeq == nil {
		s.gateEventSeq = map[string]int64{}
		s.gateEventKind = map[string]string{}
	}
	s.gateEventSeq[episodeID]++
	s.gateEventKind[episodeID] = kind
}

func (s *Store) bumpGateEvent(episodeID, kind string) {
	s.gateMu.Lock()
	defer s.gateMu.Unlock()
	s.bumpGateEventLocked(episodeID, kind)
}

func (s *Store) gateEvent(episodeID string) (int64, string) {
	s.gateMu.Lock()
	defer s.gateMu.Unlock()
	return s.gateEventSeq[episodeID], s.gateEventKind[episodeID]
}

// challengeCapsTx enforces rolling caps + backoff at open,
// inside the open tx (atomic count+insert). Refused opens insert
// no episode row (no counter pollution); hard cap emits one
// deduped LOUD stand_down outbox.
func (s *Store) challengeCapsTx(ctx context.Context, tx *sql.Tx, provider, accountID, watchID string, nowMS int64) error {
	var hour, day int64
	var lastOpened sql.NullInt64
	if err := tx.QueryRowContext(ctx,
		`SELECT
		   COALESCE(SUM(CASE WHEN opened_at_ms > ? THEN 1 ELSE 0 END),0),
		   COUNT(*), MAX(opened_at_ms)
		 FROM gate_episodes
		 WHERE provider = ? AND account_id = ? AND gate_type = 'gate_site_challenge'
		   AND opened_at_ms > ?`,
		nowMS-int64(time.Hour/time.Millisecond), provider, accountID,
		nowMS-int64(24*time.Hour/time.Millisecond)).Scan(&hour, &day, &lastOpened); err != nil {
		return fmt.Errorf("store: challenge caps: %w", err)
	}
	if hour >= ChallengeSoftPerHour || day >= ChallengeSoftPerDay {
		// stand_down + LOUD, deduped per provider/account/day-window.
		_ = s.insertOutboxTx(ctx, tx, watchID,
			"challenge_stand_down:"+provider+":"+accountID,
			"challenge_stand_down", domain.OutboxLoud,
			map[string]any{"provider": provider, "account_id": accountID,
				"per_hour": hour, "per_day": day}, nowMS)
		return fmt.Errorf("%w: soft cap %d/hr %d/24h", ErrChallengeCapExceeded, hour, day)
	}
	if lastOpened.Valid && day > 0 {
		backoff := 5 * time.Minute
		if day >= 3 {
			backoff = 60 * time.Minute
		} else if day == 2 {
			backoff = 15 * time.Minute
		}
		if nowMS < lastOpened.Int64+backoff.Milliseconds() {
			return fmt.Errorf("%w: backoff until %d", ErrChallengeCapExceeded, lastOpened.Int64+backoff.Milliseconds())
		}
	}
	return nil
}

// ChallengeHeadroom reports cap headroom for PreHoldCheck.
func (s *Store) ChallengeHeadroom(ctx context.Context, provider, accountID string) (remainingHour, remainingDay int64, inBackoff bool, err error) {
	nowMS := s.nowMS()
	var hour, day int64
	var lastOpened sql.NullInt64
	err = s.writeTxNamed(ctx, "challenge_headroom", func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx,
			`SELECT COALESCE(SUM(CASE WHEN opened_at_ms > ? THEN 1 ELSE 0 END),0), COUNT(*), MAX(opened_at_ms)
			 FROM gate_episodes WHERE provider = ? AND account_id = ?
			   AND gate_type = 'gate_site_challenge' AND opened_at_ms > ?`,
			nowMS-int64(time.Hour/time.Millisecond), provider, accountID,
			nowMS-int64(24*time.Hour/time.Millisecond)).Scan(&hour, &day, &lastOpened)
	})
	if err != nil {
		return 0, 0, false, err
	}
	remainingHour = ChallengeSoftPerHour - hour
	remainingDay = ChallengeSoftPerDay - day
	if lastOpened.Valid && day > 0 {
		backoff := 5 * time.Minute
		if day >= 3 {
			backoff = 60 * time.Minute
		} else if day == 2 {
			backoff = 15 * time.Minute
		}
		inBackoff = nowMS < lastOpened.Int64+backoff.Milliseconds()
	}
	return remainingHour, remainingDay, inBackoff, nil
}

func (s *Store) validatePullClaimTx(ctx context.Context, tx *sql.Tx, scope state.ResponderScope, episodeID string, claimGen int64, nowMS int64) (gateRow, error) {
	g, err := loadGateTx(ctx, tx, episodeID)
	if err != nil {
		return g, err
	}
	if g.Status.IsTerminal() || g.DeadlineMS <= nowMS {
		return g, ErrGateEpisodeClosed
	}
	if g.Status != domain.GateStatusClaimed || g.ClaimPrincipal != scope.PrincipalID || g.ClaimGen != claimGen {
		return g, ErrGateAlreadyClaimed
	}
	if !scope.Allows(g.GateType, g.AccountID) || g.ResponderClass != scope.Class ||
		!domain.RouteStageAllowed(g.GateType, g.ApprovalKind, scope.Class) {
		return g, fmt.Errorf("%w: claim scope/stage mismatch", ErrGateUnavailable)
	}
	return g, nil
}

// PullObservation returns the RAM observation bundle to the
// claiming responder (challenge crop channel).
func (s *Store) PullObservation(ctx context.Context, scope state.ResponderScope, episodeID string, claimGen int64) (state.PullObservationResult, error) {
	if err := s.checkClockSync(); err != nil {
		return state.PullObservationResult{}, err
	}
	nowMS := s.nowMS()
	var rec state.GateEpisodeRecord
	err := s.writeTxNamed(ctx, "gate_pull_observation", func(tx *sql.Tx) error {
		g, err := s.validatePullClaimTx(ctx, tx, scope, episodeID, claimGen, nowMS)
		if err != nil {
			return err
		}
		if g.GateType != domain.GateTypeSiteChallenge {
			return fmt.Errorf("%w: observation is challenge-only in Phase 1", ErrGateUnavailable)
		}
		rec = s.gateRecord(g, nowMS)
		return nil
	})
	if err != nil {
		return state.PullObservationResult{}, err
	}
	s.gateMu.Lock()
	obs := append([]byte(nil), s.challengeObs[episodeID]...)
	s.gateMu.Unlock()
	out := state.PullObservationResult{Episode: rec, Observation: obs, HasObservation: len(obs) > 0}
	if len(obs) > 0 {
		out.PageFP = pageFP(obs)
	}
	return out, nil
}

// PullActions submits one typed action batch. Coordinator checks
// expected_page_fp against current observation; executor re-checks
// against live DOM (dual CAS). One in-flight batch; attempts
// counted in gate_actions including failures reported later.
func (s *Store) PullActions(ctx context.Context, scope state.ResponderScope, episodeID string, in state.PullActionsInput) (state.GateEpisodeRecord, error) {
	if in.ClientActionTok == "" || len(in.Actions) == 0 || len(in.Actions) > 16 {
		return state.GateEpisodeRecord{}, fmt.Errorf("%w: action token and 1..16 actions required", ErrInvalidGateRequest)
	}
	for _, a := range in.Actions {
		if err := a.Validate(); err != nil {
			return state.GateEpisodeRecord{}, fmt.Errorf("%w: %v", ErrInvalidGateRequest, err)
		}
	}
	if err := s.checkClockSync(); err != nil {
		return state.GateEpisodeRecord{}, err
	}
	nowMS := s.nowMS()
	var rec state.GateEpisodeRecord
	err := s.writeTxNamed(ctx, "gate_pull_actions", func(tx *sql.Tx) error {
		g, err := s.validatePullClaimTx(ctx, tx, scope, episodeID, in.ClaimGen, nowMS)
		if err != nil {
			return err
		}
		if g.GateType != domain.GateTypeSiteChallenge {
			return fmt.Errorf("%w: actions are challenge-only in Phase 1", ErrGateUnavailable)
		}
		// Idempotent duplicate batch.
		var seen int64
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM gate_actions WHERE episode_id = ? AND claim_gen = ? AND client_action_token = ?`,
			episodeID, in.ClaimGen, in.ClientActionTok).Scan(&seen); err != nil {
			return fmt.Errorf("store: action dedupe: %w", err)
		}
		if seen > 0 {
			rec = s.gateRecord(g, nowMS)
			return nil
		}
		var attempts int64
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM gate_actions WHERE episode_id = ? AND client_action_token NOT LIKE 'report:%'`,
			episodeID).Scan(&attempts); err != nil {
			return fmt.Errorf("store: action attempts: %w", err)
		}
		if attempts >= MaxChallengeAttempts {
			return fmt.Errorf("%w: challenge attempt cap %d", ErrGateUnavailable, MaxChallengeAttempts)
		}
		s.gateMu.Lock()
		obs := s.challengeObs[episodeID]
		pending := s.challengeActions[episodeID]
		s.gateMu.Unlock()
		if len(obs) == 0 {
			return fmt.Errorf("%w: no observation bundle", ErrGateUnavailable)
		}
		if in.ExpectedPageFP == "" || in.ExpectedPageFP != pageFP(obs) {
			return fmt.Errorf("%w: stale_surface expected_page_fp mismatch", ErrGateAnswerRejected)
		}
		if pending != nil {
			return fmt.Errorf("%w: action batch already in flight", ErrGateAlreadyClaimed)
		}
		actionID := episodeID + ":" + in.ClientActionTok
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO gate_actions (episode_id, claim_gen, client_action_token, result_hash, created_at_ms, retain_until_ms)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			episodeID, in.ClaimGen, in.ClientActionTok, in.ExpectedPageFP, nowMS, s.runsRetainUntilMS(nowMS)); err != nil {
			return fmt.Errorf("store: record action: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE gate_episodes SET actions_enqueued = actions_enqueued + 1 WHERE episode_id = ?`,
			episodeID); err != nil {
			return fmt.Errorf("store: actions_enqueued: %w", err)
		}
		s.gateMu.Lock()
		if s.challengeActions == nil {
			s.challengeActions = map[string]*pendingChallengeAction{}
		}
		s.challengeActions[episodeID] = &pendingChallengeAction{
			ActionID: actionID,
			Batch: state.PendingChallengeAction{
				ActionID: actionID, ClaimGen: in.ClaimGen,
				ExpectedPageFP: in.ExpectedPageFP,
				Actions:        append([]domain.ChallengeAction(nil), in.Actions...),
			},
		}
		s.bumpGateEventLocked(episodeID, "action_pending")
		s.gateMu.Unlock()
		g, err = loadGateTx(ctx, tx, episodeID)
		if err != nil {
			return err
		}
		rec = s.gateRecord(g, nowMS)
		return nil
	})
	return rec, err
}

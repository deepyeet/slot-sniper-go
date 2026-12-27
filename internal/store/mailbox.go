package store

// Mailbox-check validator + executor gate-report (G2', §3.1;
// reviewer F-A/F-B). Criteria live RAM-only keyed by episode: a
// coordinator restart cancels synchronous episodes (§2.4.7), so
// RAM loss fails closed, never open. P1/P2 are unrecorded: no
// real reader exists in this repo; only fake-reader contract
// tests claim episodes, and production config keeps the mailbox
// route unavailable until a scoped reader principal is enrolled
// (OD-1) with probes recorded.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

// MaxMailboxAttempts is the spec cap: initial answer + one
// answer_rejected re-arm (§3.1, route MaxAttempts=2).
const MaxMailboxAttempts = 2

func (s *Store) setMailboxCriteria(episodeID string, c domain.MailboxCriteria) {
	s.gateMu.Lock()
	defer s.gateMu.Unlock()
	if s.mailboxCriteria == nil {
		s.mailboxCriteria = map[string]domain.MailboxCriteria{}
	}
	s.mailboxCriteria[episodeID] = c
}

func (s *Store) getMailboxCriteria(episodeID string) (domain.MailboxCriteria, bool) {
	s.gateMu.Lock()
	defer s.gateMu.Unlock()
	c, ok := s.mailboxCriteria[episodeID]
	return c, ok
}

func valueHash(v domain.GateSecretValue) string {
	sum := sha256.Sum256([]byte(v.Reveal()))
	return hex.EncodeToString(sum[:])
}

// validateMailboxAnswer is the coordinator Validator (§3.1):
// exact sender domain, received window, code shape, rejected
// denylist. Single-use CAS is consumeMailboxAnswerTx.
func (s *Store) validateMailboxAnswer(g gateRow, in state.GateAnswerInput, nowMS int64) error {
	crit, ok := s.getMailboxCriteria(g.EpisodeID)
	if !ok {
		return fmt.Errorf("%w: mailbox criteria unavailable (restart/RAM loss fails closed)", ErrGateAnswerRejected)
	}
	sender, err := domain.CanonicalSenderDomain(in.SenderDomain)
	if err != nil || sender != crit.SenderDomain {
		return fmt.Errorf("%w: mailbox sender domain mismatch", ErrGateAnswerRejected)
	}
	if in.ReceivedAtMS <= 0 || in.ReceivedAtMS < crit.RequestedAtMS-60_000 ||
		in.ReceivedAtMS >= g.DeadlineMS || in.ReceivedAtMS > nowMS+120_000 || nowMS >= g.DeadlineMS {
		return fmt.Errorf("%w: mailbox received_at outside window", ErrGateAnswerRejected)
	}
	if !domain.MailboxCodeValid(crit.ExtractorID, in.Value.Reveal()) {
		return fmt.Errorf("%w: mailbox code shape invalid for extractor", ErrGateAnswerRejected)
	}
	s.gateMu.Lock()
	rejected := s.mailboxRejected[g.EpisodeID]
	s.gateMu.Unlock()
	if rejected[in.MessageIDHash] || rejected[valueHash(in.Value)] {
		return fmt.Errorf("%w: mailbox answer was site-rejected; re-delivery refused", ErrGateAnswerRejected)
	}
	return nil
}

// GateReport handles executor reports (reviewer F-B). G2 wires
// answer_rejected; readback kinds are wired in G3 and return
// typed unavailable here. ReportID idempotency: a repeated
// report returns current state without burning another attempt.
func (s *Store) GateReport(ctx context.Context, nodeID, episodeID string, in state.GateReportInput) (state.GateEpisodeRecord, error) {
	if nodeID == "" || episodeID == "" || in.ReportID == "" {
		return state.GateEpisodeRecord{}, fmt.Errorf("%w: node, episode, report_id required", ErrInvalidGateRequest)
	}
	if err := in.Kind.Validate(); err != nil {
		return state.GateEpisodeRecord{}, fmt.Errorf("%w: report kind", ErrInvalidGateRequest)
	}
	if err := s.checkClockSync(); err != nil {
		return state.GateEpisodeRecord{}, err
	}
	nowMS := s.nowMS()
	var rec state.GateEpisodeRecord
	terminal := false
	err := s.writeTxNamed(ctx, "gate_report", func(tx *sql.Tx) error {
		g, err := loadGateTx(ctx, tx, episodeID)
		if err != nil {
			return err
		}
		if g.ExecutorNodeID.String != nodeID {
			return ErrLeaseFenced
		}
		// Idempotency via gate_actions token registry.
		var seen int64
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM gate_actions WHERE episode_id = ? AND client_action_token = ?`,
			episodeID, "report:"+in.ReportID).Scan(&seen); err != nil {
			return fmt.Errorf("store: gate report dedupe: %w", err)
		}
		if seen > 0 {
			rec = s.gateRecord(g, nowMS)
			return nil
		}
		switch in.Kind {
		case state.GateReportAnswerRejected:
			if g.GateType != domain.GateTypeMailboxCheck {
				return fmt.Errorf("%w: answer_rejected is mailbox-only", ErrInvalidGateRequest)
			}
			if g.Status != domain.GateStatusAnswered {
				return fmt.Errorf("%w: answer_rejected requires answered episode", ErrGateAnswerRejected)
			}
			s.gateMu.Lock()
			attempts := s.mailboxAttempts[episodeID]
			if attempts == 0 {
				attempts = 1 // the answered attempt being rejected
			}
			s.gateMu.Unlock()
			if attempts >= MaxMailboxAttempts {
				// Second rejection: needs_code, terminal.
				if _, err := tx.ExecContext(ctx,
					`UPDATE gate_episodes SET status = 'failed', outcome_enum = 'failed',
					        close_reason = 'needs_code', closed_at_ms = ?, claim_expires_ms = NULL
					  WHERE episode_id = ? AND status = 'answered'`, nowMS, episodeID); err != nil {
					return fmt.Errorf("store: mailbox needs_code: %w", err)
				}
				if err := s.insertAuditTx(ctx, tx, nodeID, "mailbox_needs_code", episodeID,
					map[string]any{"attempts": attempts}, nowMS); err != nil {
					return err
				}
				terminal = true
				break
			}
			// Denylist the rejected message/value hashes. The
			// consumed row identifies the message; value hash
			// comes from RAM answer if still present.
			var msgHash string
			_ = tx.QueryRowContext(ctx,
				`SELECT message_id_hash FROM consumed_gate_messages WHERE episode_id = ? ORDER BY consumed_at_ms DESC LIMIT 1`,
				episodeID).Scan(&msgHash)
			s.gateMu.Lock()
			if s.mailboxRejected == nil {
				s.mailboxRejected = map[string]map[string]bool{}
			}
			if s.mailboxRejected[episodeID] == nil {
				s.mailboxRejected[episodeID] = map[string]bool{}
			}
			if msgHash != "" {
				s.mailboxRejected[episodeID][msgHash] = true
			}
			if v, ok := s.gateAnswers[episodeID]; ok {
				s.mailboxRejected[episodeID][valueHash(v)] = true
				delete(s.gateAnswers, episodeID)
			}
			if s.mailboxAttempts == nil {
				s.mailboxAttempts = map[string]int{}
			}
			s.mailboxAttempts[episodeID] = attempts + 1
			s.gateMu.Unlock()
			// Re-arm: same episode, open, new claim generation,
			// deadline unchanged (§3.1).
			if _, err := tx.ExecContext(ctx,
				`UPDATE gate_episodes SET status = 'open', outcome_enum = '',
				        close_reason = 'none', closed_at_ms = NULL, answered_at_ms = NULL,
				        claim_principal = '', claim_gen = claim_gen + 1,
				        claim_expires_ms = NULL
				  WHERE episode_id = ? AND status = 'answered'`, episodeID); err != nil {
				return fmt.Errorf("store: mailbox re-arm: %w", err)
			}
			if err := s.insertAuditTx(ctx, tx, nodeID, "mailbox_answer_rejected_rearm", episodeID,
				map[string]any{"attempts": attempts + 1}, nowMS); err != nil {
				return err
			}
		case state.GateReportReadBackClear, state.GateReportReadBackStillChalleng:
			if g.GateType != domain.GateTypeSiteChallenge {
				return fmt.Errorf("%w: readback report is challenge-only", ErrInvalidGateRequest)
			}
			if g.Status != domain.GateStatusClaimed && g.Status != domain.GateStatusOpen {
				return fmt.Errorf("%w: readback requires open/claimed episode", ErrGateAnswerRejected)
			}
			// Clear pending action batch either way.
			s.gateMu.Lock()
			delete(s.challengeActions, episodeID)
			claimedAdvisory := s.challengeClaimed[episodeID]
			s.gateMu.Unlock()
			if len(in.Observation) > 0 {
				s.setChallengeObservation(episodeID, in.Observation)
			}
			if in.Kind == state.GateReportReadBackClear {
				// Success only on executor gate-free read-back.
				// AI: advisory OR an executed action batch
				// (PendingAction path must not deadlock on a
				// separate Claimed=true). Human: claimed stage
				// required (takeover claimed before clear).
				var attempts int64
				_ = tx.QueryRowContext(ctx,
					`SELECT COUNT(*) FROM gate_actions WHERE episode_id = ? AND client_action_token NOT LIKE 'report:%'`,
					episodeID).Scan(&attempts)
				if g.ResponderClass == domain.ResponderAIHarness && !claimedAdvisory && attempts == 0 {
					return fmt.Errorf("%w: readback_clear without advisory or action batch", ErrGateAnswerRejected)
				}
				if g.ResponderClass == domain.ResponderHumanPush && g.Status != domain.GateStatusClaimed {
					return fmt.Errorf("%w: human readback_clear requires claimed stage", ErrGateAnswerRejected)
				}
				closed, err := s.closeGateTx(ctx, tx, g, domain.GateStatusAnswered,
					domain.GateOutcomeAnswered, "readback_clear", nodeID, nowMS)
				if err != nil {
					return err
				}
				if !closed {
					return ErrGateEpisodeClosed
				}
				terminal = true
			} else {
				s.gateMu.Lock()
				delete(s.challengeClaimed, episodeID)
				s.bumpGateEventLocked(episodeID, "still_challenged")
				s.gateMu.Unlock()
				if err := s.insertAuditTx(ctx, tx, nodeID, "challenge_still_challenged", episodeID,
					map[string]any{"action_outcome": in.ActionOutcome, "stage_idx": g.StageIdx}, nowMS); err != nil {
					return err
				}
				// AI exhaustion (attempt cap) or human failure
				// advances stage; otherwise stay claimed for
				// another action batch within budget.
				var attempts int64
				_ = tx.QueryRowContext(ctx,
					`SELECT COUNT(*) FROM gate_actions WHERE episode_id = ? AND client_action_token NOT LIKE 'report:%'`,
					episodeID).Scan(&attempts)
				if g.ResponderClass == domain.ResponderHumanPush || attempts >= MaxChallengeAttempts {
					if err := s.advanceStageTx(ctx, tx, g, domain.GateOutcomeFailed,
						domain.GateStatusFailed, "needs_human_challenge", nodeID, nowMS); err != nil {
						return err
					}
				}
			}
		default:
			return fmt.Errorf("%w: report kind", ErrInvalidGateRequest)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO gate_actions (episode_id, claim_gen, client_action_token, result_hash, created_at_ms, retain_until_ms)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			episodeID, g.ClaimGen, "report:"+in.ReportID, string(in.Kind), nowMS, s.runsRetainUntilMS(nowMS)); err != nil {
			return fmt.Errorf("store: gate report record: %w", err)
		}
		g, err = loadGateTx(ctx, tx, episodeID)
		if err != nil {
			return err
		}
		rec = s.gateRecord(g, nowMS)
		return nil
	})
	if err == nil && terminal {
		s.clearEpisodeRAM(episodeID)
	}
	return rec, err
}

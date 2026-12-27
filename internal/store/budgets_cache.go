// Budgets and the per-account observe-act cache (PLAN.md Rev 7,
// T1.3b; B12, B14, R4-9, R5-5c).
//
// Budgets: the coordinator derives scope/window/cap/reserve solely
// from the active policy (provider entry, else "default", else fail
// closed) — the executor never supplies an amount, so a compromised
// or buggy executor cannot raise its own cap. Reservations expire
// to expired_assumed_full at the full reserved cost after
// BudgetReserveTTL, so a partitioned executor's unreconciled spend
// still counts against the window.
//
// Cache: entries are bound by (provider, account_id, action_key,
// params_hash, target_hash). Lookup derives account/provider from
// the DB watch behind the caller's lease, never from caller
// arguments, so one account's recipe cannot be replayed under
// another. Compile-down proposals are verified against DB facts
// (booked+verified run, agent_step tier step) and only become cache
// entries through an owner ApproveAndCommitCompile.
//
// Spec gaps resolved here (escalated in the T1.3b report):
//   - domain.MandatoryHumanGates does not exist in the landed
//     domain package (PLAN T0.1b lists it); mandatoryHumanGates
//     below is the PLAN list, local until domain gains it.
//   - RecipeHash, params_hash and target_hash formulas are not
//     specified in PLAN. The recipe hash now lives in domain
//     (domain.ComputeRecipeHash, shared by agent and store);
//     cacheParamsHash / cacheTargetHash still define their
//     formulas here, so the looking-up engine (T3.4) must compute
//     identical values or those formulas move likewise.
//   - "Rejects any RecipeAction targeting a destructive/payment
//     endpoint": the store has no endpoint registry, so this is a
//     fail-closed endpoint-name token check. The authoritative
//     check remains driver.PolicyGate at replay; a recipe that
//     slips a renamed destructive endpoint past this filter still
//     cannot execute it without a PermitBinding.
//   - BudgetPolicy.Validate permits DefaultReserveMicros == 0, but
//     budget_ledger.reserved_micros is CHECK > 0 and a zero
//     reservation would make the cap unenforceable; ReserveBudget
//     fails closed on it.
//   - ReconcileBudget with the scope's policy since removed
//     reconciles at reported cost (zero policy), matching
//     reconcile.go's historical path: reserve already failed
//     closed when no policy existed, and accounting for spend that
//     already happened must not wedge.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/state"
)

// Budget/cache sentinel errors.
var (
	// ErrInvalidBudgetRequest: empty IDs or negative usage (400).
	ErrInvalidBudgetRequest = errors.New("store: invalid budget request")
	// ErrBudgetPolicyMissing: neither the provider nor "default"
	// has a budget policy, or the reserve amount is non-positive.
	// Fail closed: no policy, no agent spend.
	ErrBudgetPolicyMissing = errors.New("store: no budget policy for provider or default")
	// ErrBudgetExceeded: window cap would be exceeded by this
	// reservation.
	ErrBudgetExceeded = errors.New("store: budget window cap exceeded")
	// ErrBudgetAlreadyReconciled: live reconcile of an entry that
	// is already reconciled (409). Idempotent retries replay
	// through idempotency_keys instead of re-executing.
	ErrBudgetAlreadyReconciled = errors.New("store: budget entry already reconciled")
	// ErrInvalidCacheRequest: empty IDs/hashes or recipe action_key
	// mismatch (400).
	ErrInvalidCacheRequest = errors.New("store: invalid cache request")
	// ErrUnsafeCompileRecipe: empty steps, unknown action kind, or
	// a destructive/payment endpoint target.
	ErrUnsafeCompileRecipe = errors.New("store: unsafe compile recipe")
	// ErrCompileNotEligible: run not booked+verified, step not
	// agent_step tier, or recipe hash mismatch.
	ErrCompileNotEligible = errors.New("store: run/step not eligible for compile-down")
)

// mandatoryHumanGates is the PLAN MandatoryHumanGates baseline
// carried over on every compile-down (R4-9), local until domain
// exports it. A compiled recipe must re-pause at these gates even
// if the originating run never hit them.
var mandatoryHumanGates = []domain.GateKind{
	domain.GateCaptcha, domain.GateOTP, domain.GatePayment,
	domain.GateConsent, domain.GateAuth,
}

// cacheParamsHash derives the cache params binding from the DB
// step's recorded StepParams (never caller-supplied).
func cacheParamsHash(paramsJSON string) (string, error) {
	var params domain.StepParams
	if err := json.Unmarshal([]byte(paramsJSON), &params); err != nil {
		return "", fmt.Errorf("%w: decode step params", ErrCompileNotEligible)
	}
	return params.CanonicalHash(), nil
}

// cacheTargetHash derives the cache target binding from DB facts:
// provider, account, watch target key, and the run's target slot.
func cacheTargetHash(provider, accountID, targetKey, targetSlotID string) string {
	return sha256Hex("slot-sniper/cache-target/v1\n" + provider + "\n" +
		accountID + "\n" + targetKey + "\n" + targetSlotID)
}

// budgetPolicyForScope resolves the budget policy for a provider:
// exact provider entry, else "default", else not found. The
// returned scope is the ledger scope actually used.
func budgetPolicyForScope(active policyRow, provider string) (scope string, bp domain.BudgetPolicy, ok bool) {
	if bp, ok := active.Spec.Budgets[provider]; ok {
		return provider, bp, true
	}
	if bp, ok := active.Spec.Budgets["default"]; ok {
		return "default", bp, true
	}
	return "", domain.BudgetPolicy{}, false
}

func budgetWindowKey(windowKind string, now time.Time) string {
	if windowKind == domain.WindowKindUTCHour {
		return now.UTC().Format("2006-01-02T15")
	}
	return now.UTC().Format("2006-01-02")
}

// ReserveBudget reserves DefaultReserveMicros of the current window
// cap for an agent step under the caller's saga lease. The cap
// check is overflow-safe (used > cap - reserve) and counts
// reconciled actuals plus outstanding reservations at full
// reserved cost.
func (s *Store) ReserveBudget(ctx context.Context, nodeID, leaseID string, gen int64, runID string, idem *IdemMeta) (state.BudgetReservation, IdemReplay, error) {
	if nodeID == "" || leaseID == "" || runID == "" {
		return state.BudgetReservation{}, IdemReplay{},
			fmt.Errorf("%w: nodeID, leaseID and runID required", ErrInvalidBudgetRequest)
	}
	nowMS := s.nowMS()
	now := domain.FromUnixMilliUTC(nowMS)
	return writeTxIdempotent(s, ctx, idem, sagaAuthzCheck(ctx, nodeID, runID, idem),
		func(tx *sql.Tx) (int, state.BudgetReservation, error) {
			_, _, run, err := requireSagaLease(ctx, tx, nodeID, leaseID, gen, runID, nowMS)
			if err != nil {
				return 0, state.BudgetReservation{}, err
			}
			if run.Status != domain.StatusRunning && run.Status != domain.StatusVerifying {
				return 0, state.BudgetReservation{}, fmt.Errorf("%w: run status %s", ErrInvalidRunTransition, run.Status)
			}
			active, err := loadActivePolicy(ctx, tx)
			if err != nil {
				return 0, state.BudgetReservation{}, err
			}
			scope, bp, ok := budgetPolicyForScope(active, run.Provider)
			if !ok {
				return 0, state.BudgetReservation{}, fmt.Errorf("%w: provider %s", ErrBudgetPolicyMissing, run.Provider)
			}
			if bp.DefaultReserveMicros <= 0 {
				return 0, state.BudgetReservation{}, fmt.Errorf("%w: default reserve must be positive", ErrBudgetPolicyMissing)
			}
			windowKey := budgetWindowKey(bp.WindowKind, now)
			var used int64
			if err := tx.QueryRowContext(ctx,
				`SELECT COALESCE(SUM(COALESCE(actual_micros, reserved_micros)), 0)
				   FROM budget_ledger WHERE scope = ? AND window_key = ?`,
				scope, windowKey).Scan(&used); err != nil {
				return 0, state.BudgetReservation{}, fmt.Errorf("store: budget window usage: %w", err)
			}
			if used > bp.CapMicros-bp.DefaultReserveMicros {
				return 0, state.BudgetReservation{}, fmt.Errorf("%w: scope %s window %s used %d cap %d reserve %d",
					ErrBudgetExceeded, scope, windowKey, used, bp.CapMicros, bp.DefaultReserveMicros)
			}
			entryID, err := mintID("budget-")
			if err != nil {
				return 0, state.BudgetReservation{}, err
			}
			expiresMS := nowMS + ttlMS(s.ttlCfg.BudgetReserveTTL)
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO budget_ledger
				   (entry_id, scope, window_key, run_id, reserved_micros, status,
				    expires_at_ms, created_at_ms, updated_at_ms, retain_until_ms)
				 VALUES (?, ?, ?, ?, ?, 'reserved', ?, ?, ?, ?)`,
				entryID, scope, windowKey, runID, bp.DefaultReserveMicros,
				expiresMS, nowMS, nowMS, s.runsRetainUntilMS(nowMS)); err != nil {
				return 0, state.BudgetReservation{}, fmt.Errorf("store: insert budget reservation: %w", err)
			}
			return 200, state.BudgetReservation{
				EntryID: entryID, Scope: scope, WindowKey: windowKey,
				ReservedMicros: bp.DefaultReserveMicros, CapMicros: bp.CapMicros,
				ExpiresAt: domain.FromUnixMilliUTC(expiresMS),
			}, nil
		})
}

// ReconcileBudget settles a reservation at
// max(reported cost, token floor, min cost floor); an
// expired_assumed_full entry never drops below its reserved cost.
// The entry must belong to the run behind the caller's saga lease.
func (s *Store) ReconcileBudget(ctx context.Context, nodeID, leaseID string, gen int64, entryID string, usage state.AgentUsageInput, idem *IdemMeta) (IdemReplay, error) {
	if nodeID == "" || leaseID == "" || entryID == "" {
		return IdemReplay{}, fmt.Errorf("%w: nodeID, leaseID and entryID required", ErrInvalidBudgetRequest)
	}
	if usage.InputTokens < 0 || usage.OutputTokens < 0 || usage.CostMicros < 0 {
		return IdemReplay{}, fmt.Errorf("%w: negative usage", ErrInvalidBudgetRequest)
	}
	nowMS := s.nowMS()
	// Binding resolves via the entry's run (durable), not the lease
	// row, so a narrowed replay after lease remint still gets 403
	// (review-t24b B1).
	_, replay, err := writeTxIdempotent(s, ctx, idem,
		executorAuthzCheck(ctx, nodeID, func(tx *sql.Tx) (string, string, bool, error) {
			var entryRunID sql.NullString
			err := tx.QueryRowContext(ctx,
				`SELECT run_id FROM budget_ledger WHERE entry_id = ?`, entryID).Scan(&entryRunID)
			if errors.Is(err, sql.ErrNoRows) || (err == nil && !entryRunID.Valid) {
				return unresolvableBinding(ctx, tx, idem)
			}
			if err != nil {
				return "", "", false, fmt.Errorf("store: load budget entry for authz: %w", err)
			}
			return runBindingOf(ctx, entryRunID.String, idem)(tx)
		}),
		func(tx *sql.Tx) (int, ackResponse, error) {
			var entryRunID sql.NullString
			var scope, status string
			var reservedMicros int64
			err := tx.QueryRowContext(ctx,
				`SELECT run_id, scope, reserved_micros, status FROM budget_ledger WHERE entry_id = ?`,
				entryID).Scan(&entryRunID, &scope, &reservedMicros, &status)
			if errors.Is(err, sql.ErrNoRows) {
				return 0, ackResponse{}, ErrBudgetEntryNotFound
			}
			if err != nil {
				return 0, ackResponse{}, fmt.Errorf("store: load budget entry: %w", err)
			}
			if !entryRunID.Valid {
				return 0, ackResponse{}, ErrBudgetEntryMismatch
			}
			if _, _, _, err := requireSagaLease(ctx, tx, nodeID, leaseID, gen, entryRunID.String, nowMS); err != nil {
				return 0, ackResponse{}, err
			}
			if status == "reconciled" {
				return 0, ackResponse{}, ErrBudgetAlreadyReconciled
			}
			active, err := loadActivePolicy(ctx, tx)
			if err != nil {
				return 0, ackResponse{}, err
			}
			_, bp, _ := budgetPolicyForScope(active, scope)
			effective := effectiveBudgetCostMicros(bp, usage)
			if status == "expired_assumed_full" {
				effective = max(reservedMicros, effective)
			} else if status != "reserved" {
				return 0, ackResponse{}, fmt.Errorf("%w: budget entry status %s", ErrInvalidBudgetRequest, status)
			}
			res, err := tx.ExecContext(ctx,
				`UPDATE budget_ledger SET status = 'reconciled', actual_micros = ?, updated_at_ms = ?
				  WHERE entry_id = ? AND status IN ('reserved', 'expired_assumed_full')`,
				effective, nowMS, entryID)
			if err != nil {
				return 0, ackResponse{}, fmt.Errorf("store: reconcile budget entry: %w", err)
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				return 0, ackResponse{}, ErrBudgetAlreadyReconciled
			}
			return 200, ackResponse{OK: true}, nil
		})
	return replay, err
}

// ExpireBudgetReservations is the watchdog sweep: reserved entries
// past BudgetReserveTTL become expired_assumed_full at the full
// reserved cost, so partitioned/unreconciled spend keeps counting
// against its window. Returns the number expired.
func (s *Store) ExpireBudgetReservations(ctx context.Context) (int, error) {
	if err := s.checkClockSync(); err != nil {
		return 0, err
	}
	nowMS := s.nowMS()
	var expired int64
	err := s.writeTxNamed(ctx, "expire_budget_reservations", func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE budget_ledger
			    SET status = 'expired_assumed_full', actual_micros = reserved_micros,
			        updated_at_ms = ?
			  WHERE status = 'reserved' AND expires_at_ms <= ?`, nowMS, nowMS)
		if err != nil {
			return fmt.Errorf("store: expire budget reservations: %w", err)
		}
		expired, err = res.RowsAffected()
		if err != nil {
			return fmt.Errorf("store: expire budget reservations rows: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return int(expired), nil
}

// LookupBoundCache returns the cache entry bound to the caller's
// watch account/provider and the given action/params/target hashes,
// or found=false. Caller-supplied provider/account that disagree
// with the DB watch are a miss, never a cross-account hit: the
// binding is derived from the lease's watch, so the arguments can
// only narrow, never widen.
func (s *Store) LookupBoundCache(ctx context.Context, nodeID, leaseID string, gen int64, watchID, provider, accountID, actionKey, paramsHash, targetHash string) (*state.CacheEntry, bool, error) {
	if nodeID == "" || leaseID == "" || watchID == "" || actionKey == "" || paramsHash == "" || targetHash == "" {
		return nil, false, fmt.Errorf("%w: nodeID, leaseID, watchID, actionKey, paramsHash and targetHash required", ErrInvalidCacheRequest)
	}
	nowMS := s.nowMS()
	var entry *state.CacheEntry
	err := s.writeTxNamed(ctx, "lookup_bound_cache", func(tx *sql.Tx) error {
		lease, err := loadLeaseByID(ctx, tx, leaseID)
		if err != nil {
			return err
		}
		if lease.WatchID != watchID || !lease.HolderNodeID.Valid ||
			lease.HolderNodeID.String != nodeID || lease.Generation != gen ||
			lease.Phase == domain.LeaseIdle {
			return ErrLeaseFenced
		}
		if lease.ExpiresAtMS <= nowMS {
			return ErrLeaseExpired
		}
		watch, err := loadWatch(ctx, tx, watchID)
		if err != nil {
			return err
		}
		if _, err := requireExecutor(ctx, tx, nodeID, watch); err != nil {
			return err
		}
		if provider != watch.Provider || accountID != watch.AccountID {
			return nil // binding mismatch: miss, not a cross-account hit
		}
		var e state.CacheEntry
		var recipeJSON, gatesJSON string
		err = tx.QueryRowContext(ctx,
			`SELECT cache_id, provider, account_id, action_key, params_hash, target_hash,
			        recipe_json, human_gates_json, approval_id, approval_hash
			   FROM observe_act_cache
			  WHERE provider = ? AND account_id = ? AND action_key = ?
			    AND params_hash = ? AND target_hash = ?`,
			watch.Provider, watch.AccountID, actionKey, paramsHash, targetHash).Scan(
			&e.CacheID, &e.Provider, &e.AccountID, &e.ActionKey, &e.ParamsHash,
			&e.TargetHash, &recipeJSON, &gatesJSON, &e.ApprovalID, &e.ApprovalHash)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("store: lookup bound cache: %w", err)
		}
		if err := json.Unmarshal([]byte(recipeJSON), &e.Recipe); err != nil {
			return fmt.Errorf("store: decode cache recipe: %w", err)
		}
		if err := json.Unmarshal([]byte(gatesJSON), &e.CarriedGates); err != nil {
			return fmt.Errorf("store: decode cache gates: %w", err)
		}
		entry = &e
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return entry, entry != nil, nil
}

// unsafeRecipeEndpoint reports whether an endpoint name targets a
// destructive, payment, or captcha action, by exact token match
// on non-alphanumeric boundaries (so "payload" does not match
// "pay"). A captcha solve is session-bound and single-use and
// must never compile down (Rev 8 code review N4), so a recipe
// step naming a captcha endpoint is unsafe whatever step row it
// was proposed on. Fail-closed name filter; see the file header
// for its limits.
func unsafeRecipeEndpoint(name string) bool {
	tokens := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
	for _, tok := range tokens {
		switch tok {
		case "delete", "cancel", "destroy", "payment", "pay", "checkout", "refund", "captcha":
			return true
		}
	}
	return false
}

func validateCompileRecipe(actionKey string, recipe state.CompileRecipe) error {
	// Rev 8 (adversarial reviewer C8-B8): a captcha solve is session-bound and
	// single-use; it must never compile down, whatever the
	// caller claims. The step-row check in compileBindingsTx is
	// the authoritative guard; this rejects the named action too.
	if actionKey == "solve_captcha" {
		return fmt.Errorf("%w: solve_captcha steps never compile down", ErrCompileNotEligible)
	}
	if recipe.ActionKey != actionKey {
		return fmt.Errorf("%w: recipe action_key does not match actionKey", ErrInvalidCacheRequest)
	}
	if len(recipe.Steps) == 0 {
		return fmt.Errorf("%w: empty steps", ErrUnsafeCompileRecipe)
	}
	for _, step := range recipe.Steps {
		switch step.Kind {
		case "navigate", "click", "input", "submit":
		default:
			return fmt.Errorf("%w: unknown action kind %q", ErrUnsafeCompileRecipe, step.Kind)
		}
		if step.EndpointName == "" || unsafeRecipeEndpoint(step.EndpointName) {
			return fmt.Errorf("%w: destructive/payment/captcha or unnamed endpoint", ErrUnsafeCompileRecipe)
		}
	}
	if recipe.RecipeHash != domain.ComputeRecipeHash(recipe.ActionKey, recipe.Steps) {
		return fmt.Errorf("%w: recipe hash mismatch", ErrCompileNotEligible)
	}
	return nil
}

// compileBindingsTx derives the cache binding hashes and carried
// gates for a compile proposal/approval from DB facts: the step's
// recorded params, the watch target, and the union of mandatory
// gates with every gate kind this run actually paused at.
func compileBindingsTx(ctx context.Context, tx *sql.Tx, run runRow, watch watchRow, stepSeq int) (paramsHash, targetHash string, gates []domain.GateKind, err error) {
	var paramsJSON, tier, stepKey string
	err = tx.QueryRowContext(ctx,
		`SELECT params_json, current_tier, step_key FROM run_steps WHERE run_id = ? AND seq = ?`,
		run.RunID, stepSeq).Scan(&paramsJSON, &tier, &stepKey)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil, fmt.Errorf("%w: no step %d on run", ErrCompileNotEligible, stepSeq)
	}
	if err != nil {
		return "", "", nil, fmt.Errorf("store: load compile step: %w", err)
	}
	if stepKey == "solve_captcha" {
		// Rev 8 (adversarial reviewer C8-B8): store-side rejection, defense in
		// depth behind the engine dropping solve recipes. Covers
		// both propose and approve, which share this derivation.
		return "", "", nil, fmt.Errorf("%w: solve_captcha step never compiles down", ErrCompileNotEligible)
	}
	if domain.Tier(tier) != domain.TierAgentStep {
		return "", "", nil, fmt.Errorf("%w: step tier %s, want agent_step", ErrCompileNotEligible, tier)
	}
	paramsHash, err = cacheParamsHash(paramsJSON)
	if err != nil {
		return "", "", nil, err
	}
	targetHash = cacheTargetHash(run.Provider, run.AccountID, watch.TargetKey, run.TargetSlotID)

	gates = slices.Clone(mandatoryHumanGates)
	rows, err := tx.QueryContext(ctx,
		`SELECT DISTINCT gate_kind FROM pauses WHERE run_id = ?`, run.RunID)
	if err != nil {
		return "", "", nil, fmt.Errorf("store: compile pause gates: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var gate string
		if err := rows.Scan(&gate); err != nil {
			return "", "", nil, fmt.Errorf("store: compile pause gate row: %w", err)
		}
		g := domain.GateKind(gate)
		if g != domain.GateNone && !slices.Contains(gates, g) {
			gates = append(gates, g)
		}
	}
	if err := rows.Err(); err != nil {
		return "", "", nil, fmt.Errorf("store: compile pause gates rows: %w", err)
	}
	return paramsHash, targetHash, gates, nil
}

// ProposeCompileDown records a compile_down approval for a recipe
// distilled from a booked+verified run's agent_step. Nothing enters
// observe_act_cache here: the owner approves the exact recipe +
// carried gates via ApproveAndCommitCompile. The executor must
// still be bound to the run's watch account/provider.
func (s *Store) ProposeCompileDown(ctx context.Context, nodeID, runID string, stepSeq int, actionKey string, recipe state.CompileRecipe, idem *IdemMeta) (string, IdemReplay, error) {
	if nodeID == "" || runID == "" || actionKey == "" || stepSeq < 0 {
		return "", IdemReplay{}, fmt.Errorf("%w: nodeID, runID, actionKey and stepSeq >= 0 required", ErrInvalidCacheRequest)
	}
	if err := validateCompileRecipe(actionKey, recipe); err != nil {
		return "", IdemReplay{}, err
	}
	nowMS := s.nowMS()
	now := domain.FromUnixMilliUTC(nowMS)
	// Idempotent response body: the approval ID alone, so a replay
	// returns the original approval instead of proposing a second.
	type proposeResponse struct {
		ApprovalID string `json:"approval_id"`
	}
	resp, replay, err := writeTxIdempotent(s, ctx, idem,
		executorAuthzCheck(ctx, nodeID, runBindingOf(ctx, runID, idem)),
		func(tx *sql.Tx) (int, proposeResponse, error) {
			run, err := loadRun(ctx, tx, runID)
			if err != nil {
				return 0, proposeResponse{}, err
			}
			watch, err := loadWatch(ctx, tx, run.WatchID)
			if err != nil {
				return 0, proposeResponse{}, err
			}
			if _, err := requireExecutor(ctx, tx, nodeID, watch); err != nil {
				return 0, proposeResponse{}, err
			}
			if run.Status != domain.StatusBooked || !run.VerifiedAtMS.Valid {
				return 0, proposeResponse{}, fmt.Errorf("%w: run status %s verified %v", ErrCompileNotEligible, run.Status, run.VerifiedAtMS.Valid)
			}
			_, _, gates, err := compileBindingsTx(ctx, tx, run, watch, stepSeq)
			if err != nil {
				return 0, proposeResponse{}, err
			}
			_ = gates // recomputed identically at approve time from DB
			active, err := loadActivePolicy(ctx, tx)
			if err != nil {
				return 0, proposeResponse{}, err
			}
			spec, err := activeWatchSpec(active, watch)
			if err != nil {
				return 0, proposeResponse{}, err
			}
			decision := evalDecision(active, spec, false, now)
			preimage := approvalPreimage{
				Kind: domain.ApprovalCompileDown, WatchID: run.WatchID,
				Provider: run.Provider, AccountID: run.AccountID, RunID: run.RunID,
				TargetSlotID:        run.TargetSlotID,
				TargetStartsAtUTC:   domain.FormatTS(domain.FromUnixMilliUTC(run.TargetStartsAtMS)),
				HeldIDToDelete:      run.HeldIDBefore.String,
				EffectiveFloorAtUTC: domain.FormatTS(spec.FloorAt),
				EffectiveMode:       decision.EffectiveMode,
				RecipeHash:          recipe.RecipeHash,
			}
			targetHash := hashApprovalPreimage(preimage)
			var pending int64
			if err := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM approvals
				  WHERE run_id = ? AND kind = 'compile_down' AND status = 'pending'
				    AND target_hash = ?`, runID, targetHash).Scan(&pending); err != nil {
				return 0, proposeResponse{}, fmt.Errorf("store: pending compile check: %w", err)
			}
			if pending > 0 {
				return 0, proposeResponse{}, ErrApprovalAlreadyPending
			}
			// approvals has no step_seq column; carry it in
			// preimage_json (flattened) so ApproveAndCommitCompile
			// recomputes bindings for the exact originating step,
			// not merely the run's lowest agent_step.
			preimageJSON, err := json.Marshal(struct {
				approvalPreimage
				StepSeq int `json:"step_seq"`
			}{preimage, stepSeq})
			if err != nil {
				return 0, proposeResponse{}, fmt.Errorf("store: marshal compile preimage: %w", err)
			}
			recipeJSON, err := json.Marshal(recipe)
			if err != nil {
				return 0, proposeResponse{}, fmt.Errorf("store: marshal compile recipe: %w", err)
			}
			gatesJSON, err := json.Marshal(gates)
			if err != nil {
				return 0, proposeResponse{}, fmt.Errorf("store: marshal carried gates: %w", err)
			}
			approvalID, err := mintID("approval-")
			if err != nil {
				return 0, proposeResponse{}, err
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO approvals
				   (approval_id, run_id, watch_id, account_id, kind, target_hash,
				    preimage_json, recipe_json, carried_gates_json, status,
				    requested_at_ms, expires_at_ms, retain_until_ms)
				 VALUES (?, ?, ?, ?, 'compile_down', ?, ?, ?, ?, 'pending', ?, ?, ?)`,
				approvalID, run.RunID, run.WatchID, run.AccountID, targetHash,
				string(preimageJSON), string(recipeJSON), string(gatesJSON),
				nowMS, nowMS+ttlMS(s.ttlCfg.ApprovalTTL), s.approvalsRetainUntilMS(nowMS)); err != nil {
				return 0, proposeResponse{}, fmt.Errorf("store: insert compile approval: %w", err)
			}
			if err := s.insertOutboxTx(ctx, tx, run.WatchID, approvalOutboxDedupeKey(approvalID),
				"approval", domain.OutboxNotice,
				map[string]string{"approval_id": approvalID, "run_id": run.RunID,
					"watch_id": run.WatchID, "kind": string(domain.ApprovalCompileDown)}, nowMS); err != nil {
				return 0, proposeResponse{}, err
			}
			return 200, proposeResponse{ApprovalID: approvalID}, nil
		})
	if err != nil {
		return "", IdemReplay{}, err
	}
	return resp.ApprovalID, replay, nil
}

// ApproveAndCommitCompile CAS-decides a compile_down approval and,
// on approval, atomically upserts the bound observe_act_cache entry
// in the same tx. Binding hashes and carried gates are recomputed
// from DB facts at commit time (the step seq is recovered from the
// run's agent_step steps matching the recipe action), never trusted
// from the approval row beyond the recipe the owner saw. Denial
// commits nothing.
func (s *Store) ApproveAndCommitCompile(ctx context.Context, ownerID, approvalID string, approve bool, reason string, idem *IdemMeta) (state.ApprovalRecord, IdemReplay, error) {
	if ownerID == "" || approvalID == "" {
		return state.ApprovalRecord{}, IdemReplay{},
			fmt.Errorf("%w: ownerID and approvalID required", ErrInvalidApprovalRequest)
	}
	nowMS := s.nowMS()
	return writeTxIdempotent(s, ctx, idem, nil,
		func(tx *sql.Tx) (int, state.ApprovalRecord, error) {
			a, err := loadApprovalTx(ctx, tx, approvalID)
			if err != nil {
				return 0, state.ApprovalRecord{}, err
			}
			if a.Kind != domain.ApprovalCompileDown {
				return 0, state.ApprovalRecord{}, ErrNotCompileApproval
			}
			rec, err := a.record()
			if err != nil {
				return 0, state.ApprovalRecord{}, err
			}
			// Re-validate the exact recipe the owner is approving;
			// a tampered/corrupt recipe_json must not commit.
			if err := validateCompileRecipe(rec.Recipe.ActionKey, *rec.Recipe); err != nil {
				return 0, state.ApprovalRecord{}, err
			}
			status := domain.ApprovalDenied
			if approve {
				status = domain.ApprovalApproved
			}
			res, err := tx.ExecContext(ctx,
				`UPDATE approvals SET status = ?, decided_at_ms = ?, decided_by = ?
				  WHERE approval_id = ? AND status = 'pending' AND expires_at_ms > ?`,
				string(status), nowMS, ownerID, approvalID, nowMS)
			if err != nil {
				return 0, state.ApprovalRecord{}, fmt.Errorf("store: decide compile approval: %w", err)
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				return 0, state.ApprovalRecord{}, ErrApprovalNotDecidable
			}
			if approve {
				if !a.RunID.Valid {
					return 0, state.ApprovalRecord{}, fmt.Errorf("%w: compile approval has no run", ErrCompileNotEligible)
				}
				run, err := loadRun(ctx, tx, a.RunID.String)
				if err != nil {
					return 0, state.ApprovalRecord{}, err
				}
				watch, err := loadWatch(ctx, tx, run.WatchID)
				if err != nil {
					return 0, state.ApprovalRecord{}, err
				}
				// Recover the originating step seq recorded in
				// preimage_json at proposal time.
				var preimageExtra struct {
					StepSeq *int `json:"step_seq"`
				}
				if err := json.Unmarshal([]byte(a.PreimageJSON), &preimageExtra); err != nil || preimageExtra.StepSeq == nil {
					return 0, state.ApprovalRecord{}, fmt.Errorf("%w: compile approval missing step_seq", ErrCompileNotEligible)
				}
				stepSeq := *preimageExtra.StepSeq
				paramsHash, targetHash, gates, err := compileBindingsTx(ctx, tx, run, watch, stepSeq)
				if err != nil {
					return 0, state.ApprovalRecord{}, err
				}
				// Carried gates committed are the ones the owner
				// saw on the approval, unioned with the recomputed
				// set so a pause recorded after proposal cannot
				// drop a gate.
				for _, g := range rec.CarriedGates {
					if g != domain.GateNone && !slices.Contains(gates, g) {
						gates = append(gates, g)
					}
				}
				recipeJSON, err := json.Marshal(*rec.Recipe)
				if err != nil {
					return 0, state.ApprovalRecord{}, fmt.Errorf("store: marshal compile recipe: %w", err)
				}
				gatesJSON, err := json.Marshal(gates)
				if err != nil {
					return 0, state.ApprovalRecord{}, fmt.Errorf("store: marshal carried gates: %w", err)
				}
				cacheID, err := mintID("cache-")
				if err != nil {
					return 0, state.ApprovalRecord{}, err
				}
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO observe_act_cache
					   (cache_id, provider, account_id, action_key, params_hash, target_hash,
					    recipe_json, human_gates_json, approval_id, approval_hash, created_at_ms)
					 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
					 ON CONFLICT (provider, account_id, action_key, params_hash, target_hash)
					 DO UPDATE SET recipe_json = excluded.recipe_json,
					               human_gates_json = excluded.human_gates_json,
					               approval_id = excluded.approval_id,
					               approval_hash = excluded.approval_hash,
					               created_at_ms = excluded.created_at_ms`,
					cacheID, run.Provider, run.AccountID, rec.Recipe.ActionKey,
					paramsHash, targetHash, string(recipeJSON), string(gatesJSON),
					approvalID, a.TargetHash, nowMS); err != nil {
					return 0, state.ApprovalRecord{}, fmt.Errorf("store: upsert observe_act_cache: %w", err)
				}
			}
			if err := s.insertAuditTx(ctx, tx, ownerID, "approve_compile", approvalID,
				map[string]any{"approve": approve, "reason": reason}, nowMS); err != nil {
				return 0, state.ApprovalRecord{}, err
			}
			row, err := loadApprovalTx(ctx, tx, approvalID)
			if err != nil {
				return 0, state.ApprovalRecord{}, err
			}
			out, err := row.record()
			return 200, out, err
		})
}

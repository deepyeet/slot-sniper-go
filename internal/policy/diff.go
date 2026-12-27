package policy

import (
	"time"

	"slot-sniper/internal/domain"
)

// DiffResult classifies a policy change for activation
// (PLAN.md Rev 7 T1.4, R4-2/R5-2b/R5-2c). The flags are not
// mutually exclusive:
//
//   - IsTightening: activates immediately and increments
//     tightening_rev, so in-flight runs re-gate.
//   - IsLoosening: activates immediately, new runs only.
//   - FloorLowered: pending_ack_all until every active executor
//     acks, so no executor books at the lowered floor on a stale
//     policy. A lowered floor sets FloorLowered only, not
//     IsLoosening: it does not activate immediately, which is what
//     IsLoosening promises.
//
// Mixed IsTightening && IsLoosening without FloorLowered activates
// immediately as a tightening. The store rejects
// IsTightening && FloorLowered outright, so a tightening is never
// delayed behind ack-all; that rejection is why no field below may
// classify as tightening merely for changing identity (watch
// rename) — rename plus a lowered floor must reach pending_ack_all,
// not the mixed rejection.
type DiffResult struct {
	IsTightening bool // immediate active + tightening_rev++
	IsLoosening  bool // immediate active, new runs only
	FloorLowered bool // pending_ack_all until all active executors ack
}

// ClassifyDiff compares oldPol to newPol field by field per the
// complete taxonomy in PLAN.md Rev 7 T1.4. It assumes both bodies
// passed domain.ApplyPolicyDefaults and Validate (the store's
// ApplyPolicy order); unvalidated values still fail closed where a
// direction must be chosen (unknown modes and negative quota caps
// classify as tightening, never loosening).
//
// Identity: a new watch matches every old watch with the same
// WatchID OR the same canonical (Provider, AccountID, TargetKey)
// triple, and is classified against all of them, taking the
// strictest (OR) result. Matching only one of an ambiguous pair
// would let a rename-plus-retarget hide a floor lowering against
// the other. An old watch matched by no new watch is removed
// (tightening); a new watch matching no old watch is added
// (loosening). Remove-then-re-add of the same triple under a new
// WatchID across two separate applies is therefore loosening in
// the second apply, not FloorLowered; that is safe only because
// the claim ack-gate forces every executor to ack the new active
// policy before booking, and the reliance is deliberate.
//
// No-ops: RevisionNote, ExecutorPolicy.PrincipalID, reordering of
// watches or of set-valued lists (Accounts, Providers,
// AllowedDomains), and a nil ScheduleWindow versus a pointer to
// the zero window (domain canonicalizes them identically).
//
// Changes with no tightening/loosening direction — schedule
// window, poll/min/preheat intervals, SecretRef, terms SourceURL,
// watch identity (WatchID or triple) on a matched watch, and
// non-clear to non-clear terms posture — classify as loosening:
// owner-initiated, immediate, and still ack-gated before any
// executor may claim under the new body. The exceptions are
// QuotaWindowKind and budget WindowKind, which the plan lists as
// tightening on any change, and ExecutorPolicy.NodeID changing
// under a fixed map key, which rebinds an authorization to a
// different node and classifies as tightening.
//
// Nil handling (bootstrap/defensive; ApplyPolicy always diffs
// against an active body): both nil is no diff, nil old is
// loosening (initial policy), nil new is tightening (everything
// removed).
func ClassifyDiff(oldPol, newPol *domain.PolicySpec) DiffResult {
	if oldPol == nil && newPol == nil {
		return DiffResult{}
	}
	if oldPol == nil {
		return DiffResult{IsLoosening: true}
	}
	if newPol == nil {
		return DiffResult{IsTightening: true}
	}

	var d DiffResult

	// Scalar policy fields.
	d.classifyMode(oldPol.DefaultMode, newPol.DefaultMode)
	d.classifyBoolTightening(oldPol.GlobalAllowChangeRisk, newPol.GlobalAllowChangeRisk, false)
	d.classifyIntLoweredTightening(oldPol.PartitionTTLSeconds, newPol.PartitionTTLSeconds)
	d.classifyIntLoweredTightening(oldPol.VerifyGraceSeconds, newPol.VerifyGraceSeconds)
	d.classifyIntLoweredTightening(oldPol.MaxTotalPauseSeconds, newPol.MaxTotalPauseSeconds)

	d.classifyTerms(oldPol.Terms, newPol.Terms)
	d.classifyBudgets(oldPol.Budgets, newPol.Budgets)
	d.classifyExecutors(oldPol.Executors, newPol.Executors)
	d.classifyWatches(oldPol.Watches, newPol.Watches)
	return d
}

// --- scalar direction helpers ---

// modeRank orders modes by permissiveness: AUTO > ASK > NOTIFY.
// ok is false for any unknown mode.
func modeRank(m domain.PolicyMode) (rank int, ok bool) {
	switch m {
	case domain.PolicyModeAuto:
		return 2, true
	case domain.PolicyModeAsk:
		return 1, true
	case domain.PolicyModeNotify:
		return 0, true
	default:
		return 0, false
	}
}

// classifyMode: narrowed is tightening, widened is loosening. Any
// change involving an unknown mode is tightening only.
func (d *DiffResult) classifyMode(oldMode, newMode domain.PolicyMode) {
	if oldMode == newMode {
		return
	}
	oldRank, oldOK := modeRank(oldMode)
	newRank, newOK := modeRank(newMode)
	if !oldOK || !newOK || newRank < oldRank {
		d.IsTightening = true
		return
	}
	d.IsLoosening = true
}

// classifyBoolTightening classifies a bool whose tightening value
// is tightenWhen (e.g. GlobalAllowChangeRisk tightens on
// true->false, so tightenWhen=false; AlertOnly tightens on
// false->true, so tightenWhen=true). The reverse flip loosens.
func (d *DiffResult) classifyBoolTightening(oldVal, newVal, tightenWhen bool) {
	if oldVal == newVal {
		return
	}
	if newVal == tightenWhen {
		d.IsTightening = true
	} else {
		d.IsLoosening = true
	}
}

// classifyIntLoweredTightening: lowered tightens, raised loosens
// (TTLs, grace, pause cap, budget cap, partition quota cap).
func (d *DiffResult) classifyIntLoweredTightening(oldVal, newVal int) {
	d.classifyInt64LoweredTightening(int64(oldVal), int64(newVal))
}

func (d *DiffResult) classifyInt64LoweredTightening(oldVal, newVal int64) {
	switch {
	case newVal < oldVal:
		d.IsTightening = true
	case newVal > oldVal:
		d.IsLoosening = true
	}
}

// classifyInt64RaisedTightening: raised tightens, lowered loosens
// (budget reserve, cost floor, token prices).
func (d *DiffResult) classifyInt64RaisedTightening(oldVal, newVal int64) {
	switch {
	case newVal > oldVal:
		d.IsTightening = true
	case newVal < oldVal:
		d.IsLoosening = true
	}
}

// classifyAnyChangeLoosening: directionless changes (schedule,
// intervals, secret ref, source URL, identity) loosen.
func (d *DiffResult) classifyAnyChangeLoosening(changed bool) {
	if changed {
		d.IsLoosening = true
	}
}

// classifyAnyChangeTightening: window-kind changes tighten.
func (d *DiffResult) classifyAnyChangeTightening(changed bool) {
	if changed {
		d.IsTightening = true
	}
}

// classifySet classifies a set-valued string list: losing an entry
// tightens (shrunk/narrowed), gaining one loosens; a swap does
// both. Order and duplicates are ignored.
func (d *DiffResult) classifySet(oldList, newList []string) {
	oldSet := stringSet(oldList)
	newSet := stringSet(newList)
	for entry := range oldSet {
		if !newSet[entry] {
			d.IsTightening = true
		}
	}
	for entry := range newSet {
		if !oldSet[entry] {
			d.IsLoosening = true
		}
	}
}

// classifyAccounts is classifySet with wildcard semantics: ["*"]
// covers every account, so moving from "*" to any named list (or
// empty) is purely narrowing, and from a named list to "*" purely
// widening, even though the literal entries both leave and enter.
// A "*" mixed with named entries is invalid per domain.Validate;
// it is treated as the wildcard it claims to be, so an unvalidated
// body cannot hide a narrowing behind a mixed list.
func (d *DiffResult) classifyAccounts(oldList, newList []string) {
	oldWildcard := stringSet(oldList)["*"]
	newWildcard := stringSet(newList)["*"]
	switch {
	case oldWildcard && newWildcard:
		// Both universal; named entries beside "*" are invalid
		// and carry no additional coverage either way.
	case oldWildcard:
		d.IsTightening = true
	case newWildcard:
		d.IsLoosening = true
	default:
		d.classifySet(oldList, newList)
	}
}

func stringSet(list []string) map[string]bool {
	set := make(map[string]bool, len(list))
	for _, entry := range list {
		set[entry] = true
	}
	return set
}

// --- terms ---

func (d *DiffResult) classifyTerms(oldTerms, newTerms map[string]domain.TermsRecord) {
	for provider, oldRec := range oldTerms {
		newRec, ok := newTerms[provider]
		if !ok {
			d.IsTightening = true // provider removed
			continue
		}
		// Posture: clear->non-clear degrades (tightening),
		// non-clear->clear loosens, non-clear->non-clear is a
		// directionless change (loosening bucket). Unknown
		// postures are non-clear.
		if oldRec.Posture != newRec.Posture {
			if oldRec.Posture == domain.TermsClear {
				d.IsTightening = true
			} else {
				d.IsLoosening = true
			}
		}
		d.classifyIntLoweredTightening(oldRec.MaxAgeDays, newRec.MaxAgeDays)
		// ReviewedAt moved earlier tightens, later loosens. The
		// zero time is the earliest instant, so clearing it
		// tightens and setting it from zero loosens.
		switch {
		case newRec.ReviewedAt.Before(oldRec.ReviewedAt):
			d.IsTightening = true
		case newRec.ReviewedAt.After(oldRec.ReviewedAt):
			d.IsLoosening = true
		}
		d.classifyAnyChangeLoosening(oldRec.SourceURL != newRec.SourceURL)
	}
	for provider := range newTerms {
		if _, ok := oldTerms[provider]; !ok {
			d.IsLoosening = true // provider added
		}
	}
}

// --- budgets ---

func (d *DiffResult) classifyBudgets(oldBudgets, newBudgets map[string]domain.BudgetPolicy) {
	for provider, oldBudget := range oldBudgets {
		newBudget, ok := newBudgets[provider]
		if !ok {
			d.IsTightening = true // provider removed
			continue
		}
		d.classifyAnyChangeTightening(oldBudget.WindowKind != newBudget.WindowKind)
		d.classifyInt64LoweredTightening(oldBudget.CapMicros, newBudget.CapMicros)
		d.classifyInt64RaisedTightening(oldBudget.DefaultReserveMicros, newBudget.DefaultReserveMicros)
		d.classifyInt64RaisedTightening(oldBudget.MinCostFloorMicros, newBudget.MinCostFloorMicros)
		d.classifyInt64RaisedTightening(oldBudget.InputTokenMicrosPer1K, newBudget.InputTokenMicrosPer1K)
		d.classifyInt64RaisedTightening(oldBudget.OutputTokenMicrosPer1K, newBudget.OutputTokenMicrosPer1K)
	}
	for provider := range newBudgets {
		if _, ok := oldBudgets[provider]; !ok {
			d.IsLoosening = true // provider added
		}
	}
}

// --- executors ---

func (d *DiffResult) classifyExecutors(oldExecs, newExecs map[string]domain.ExecutorPolicy) {
	for nodeID, oldExec := range oldExecs {
		newExec, ok := newExecs[nodeID]
		if !ok {
			d.IsTightening = true // executor removed
			continue
		}
		// PrincipalID is an audit label: no-op by plan.
		// NodeID must repeat the map key; a change under a fixed
		// key rebinds the authorization and tightens.
		d.classifyAnyChangeTightening(oldExec.NodeID != newExec.NodeID)
		d.classifyAccounts(oldExec.Accounts, newExec.Accounts)
		d.classifySet(oldExec.Providers, newExec.Providers)
		d.classifyBoolTightening(oldExec.EnableTakeover, newExec.EnableTakeover, false)
		d.classifyInt64LoweredTightening(oldExec.PartitionQuotaCap, newExec.PartitionQuotaCap)
	}
	for nodeID := range newExecs {
		if _, ok := oldExecs[nodeID]; !ok {
			d.IsLoosening = true // executor added
		}
	}
}

// --- watches ---

func (d *DiffResult) classifyWatches(oldWatches, newWatches []domain.WatchSpec) {
	matchedOld := make([]bool, len(oldWatches))
	for i := range newWatches {
		nw := &newWatches[i]
		matched := false
		for j := range oldWatches {
			ow := &oldWatches[j]
			if ow.WatchID != nw.WatchID && !sameTarget(ow, nw) {
				continue
			}
			// Match ALL identity matches and take the strictest
			// result (see ClassifyDiff doc).
			matched = true
			matchedOld[j] = true
			d.classifyMatchedWatch(ow, nw)
		}
		if !matched {
			d.IsLoosening = true // watch added
		}
	}
	for j := range oldWatches {
		if !matchedOld[j] {
			d.IsTightening = true // watch removed
		}
	}
}

func sameTarget(a, b *domain.WatchSpec) bool {
	return a.Provider == b.Provider &&
		a.AccountID == b.AccountID &&
		a.TargetKey == b.TargetKey
}

func (d *DiffResult) classifyMatchedWatch(ow, nw *domain.WatchSpec) {
	// Identity change on a matched watch (rename, or retarget
	// under the same WatchID) is directionless: loosening bucket,
	// never tightening, so rename plus a lowered floor reaches
	// pending_ack_all instead of the mixed rejection.
	d.classifyAnyChangeLoosening(ow.WatchID != nw.WatchID || !sameTarget(ow, nw))

	d.classifyBoolTightening(ow.Enabled, nw.Enabled, false)
	d.classifyMode(ow.Mode, nw.Mode)

	// Floor: raised tightens, lowered is FloorLowered (not
	// loosening; see DiffResult doc).
	switch {
	case nw.FloorAt.After(ow.FloorAt):
		d.IsTightening = true
	case nw.FloorAt.Before(ow.FloorAt):
		d.FloorLowered = true
	}

	d.classifyBoolTightening(ow.AllowChangeRisk, nw.AllowChangeRisk, false)
	d.classifyBoolTightening(ow.AlertOnly, nw.AlertOnly, true)
	d.classifyBoolTightening(ow.RequiresTakeover, nw.RequiresTakeover, true)

	// Directionless cadence/schedule/secret changes loosen.
	d.classifyAnyChangeLoosening(ow.PollIntervalSeconds != nw.PollIntervalSeconds)
	d.classifyAnyChangeLoosening(ow.MinIntervalSeconds != nw.MinIntervalSeconds)
	d.classifyAnyChangeLoosening(ow.PreheatSeconds != nw.PreheatSeconds)
	d.classifyAnyChangeLoosening(ow.PreheatIntervalSecs != nw.PreheatIntervalSecs)
	d.classifyAnyChangeLoosening(!sameWindow(ow.Window, nw.Window))
	d.classifyAnyChangeLoosening(ow.SecretRef != nw.SecretRef)

	d.classifySet(ow.AllowedDomains, nw.AllowedDomains)
	d.classifyGlobalQuotaCap(ow.GlobalQuotaCap, nw.GlobalQuotaCap)
	d.classifyAnyChangeTightening(ow.QuotaWindowKind != nw.QuotaWindowKind)
	d.classifyAnyChangeLoosening(ow.EmailSecretRef != nw.EmailSecretRef)
	d.classifyConstraints(ow.Constraints, nw.Constraints)
}

// classifyConstraints classifies SlotConstraints changes (G0):
// narrowing dates/seats/times/max-total, setting BookOnly, or
// clearing AllowGoods tightens; widening loosens. Empty date/seat
// lists are universal (unconstrained), like the accounts wildcard:
// universal -> named is purely narrowing, named -> universal
// purely widening. PartySize is an exact value: imposing it
// tightens, clearing it loosens, changing it is directionless.
// A currency change makes amounts incomparable: loosening bucket,
// amount direction not classified. Nil constraints = zero.
func (d *DiffResult) classifyConstraints(oc, nc *domain.SlotConstraints) {
	var o, n domain.SlotConstraints
	if oc != nil {
		o = *oc
	}
	if nc != nil {
		n = *nc
	}
	d.classifyUniversalSet(o.DatesJST, n.DatesJST)
	d.classifyUniversalSet(o.AllowedSeatTypes, n.AllowedSeatTypes)
	switch {
	case o.PartySize == n.PartySize:
	case o.PartySize == 0:
		d.IsTightening = true
	case n.PartySize == 0:
		d.IsLoosening = true
	default:
		d.IsLoosening = true // exact-value change, directionless
	}
	// Valid HH:MM compares lexicographically; unset earliest is
	// start-of-day, unset latest is end-of-day ("24:00" sentinel).
	earliest := func(s string) string {
		if s == "" {
			return "00:00"
		}
		return s
	}
	latest := func(s string) string {
		if s == "" {
			return "24:00"
		}
		return s
	}
	switch {
	case earliest(n.EarliestTimeJST) > earliest(o.EarliestTimeJST):
		d.IsTightening = true
	case earliest(n.EarliestTimeJST) < earliest(o.EarliestTimeJST):
		d.IsLoosening = true
	}
	switch {
	case latest(n.LatestTimeJST) < latest(o.LatestTimeJST):
		d.IsTightening = true
	case latest(n.LatestTimeJST) > latest(o.LatestTimeJST):
		d.IsLoosening = true
	}
	if o.Currency != n.Currency {
		d.IsLoosening = true
	} else {
		// Same money bound semantics as GlobalQuotaCap: 0 = none.
		d.classifyGlobalQuotaCap(o.MaxTotalMinor, n.MaxTotalMinor)
	}
	d.classifyBoolTightening(o.BookOnly, n.BookOnly, true)
	d.classifyBoolTightening(o.AllowGoods, n.AllowGoods, false)
}

// classifyUniversalSet is classifySet where empty means universal.
func (d *DiffResult) classifyUniversalSet(oldList, newList []string) {
	switch {
	case len(oldList) == 0 && len(newList) == 0:
	case len(oldList) == 0:
		d.IsTightening = true
	case len(newList) == 0:
		d.IsLoosening = true
	default:
		d.classifySet(oldList, newList)
	}
}

// classifyGlobalQuotaCap: zero is unlimited. Lowering a positive
// cap, or imposing one where there was none (0 -> >0), tightens;
// raising a positive cap, or removing it (>0 -> 0), loosens. Any
// change involving a negative cap (invalid) tightens.
func (d *DiffResult) classifyGlobalQuotaCap(oldCap, newCap int64) {
	if oldCap == newCap {
		return
	}
	switch {
	case oldCap < 0 || newCap < 0:
		d.IsTightening = true
	case oldCap == 0:
		d.IsTightening = true // unlimited -> capped
	case newCap == 0:
		d.IsLoosening = true // capped -> unlimited
	case newCap < oldCap:
		d.IsTightening = true
	default:
		d.IsLoosening = true
	}
}

// sameWindow compares schedule windows by instant, treating nil
// and a pointer to the zero window as identical (domain
// canonicalizes them the same). The same instant in a different
// timezone representation is not a change.
func sameWindow(a, b *domain.ScheduleWindow) bool {
	var aw, bw domain.ScheduleWindow
	if a != nil {
		aw = *a
	}
	if b != nil {
		bw = *b
	}
	return sameInstant(aw.StartUTC, bw.StartUTC) &&
		sameInstant(aw.EndUTC, bw.EndUTC)
}

func sameInstant(a, b time.Time) bool {
	if a.IsZero() || b.IsZero() {
		return a.IsZero() && b.IsZero()
	}
	return a.Equal(b)
}

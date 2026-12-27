package agent

// AI challenge harness client (G3', §3.2; reviewer F-D, OD-2).
// Config-gated: no endpoint configured (default) = AI stage
// unavailable, typed refusal, zero network. Endpoint requires a
// positive cost cap; cost is reserved atomically before any call
// and refused when the cap would be exceeded.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"

	"slot-sniper/internal/domain"
)

var ErrHarnessUnavailable = errors.New("agent: ai_harness_unavailable")

type ChallengeHarness struct {
	endpoint string
	capMinor int64
	client   *http.Client

	mu       sync.Mutex
	spentMin int64
}

// NewChallengeHarness refuses an empty endpoint (fail-closed)
// and an endpoint without a positive cost cap (OD-2).
func NewChallengeHarness(endpoint string, costCapMinor int64, client *http.Client) (*ChallengeHarness, error) {
	if endpoint == "" {
		return nil, fmt.Errorf("%w: no endpoint configured (OD-2)", ErrHarnessUnavailable)
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("%w: endpoint must be https without userinfo", ErrHarnessUnavailable)
	}
	if costCapMinor <= 0 {
		return nil, fmt.Errorf("%w: positive cost cap required (OD-2)", ErrHarnessUnavailable)
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &ChallengeHarness{endpoint: endpoint, capMinor: costCapMinor, client: client}, nil
}

// ReserveCost atomically reserves estimated cost against the cap.
func (h *ChallengeHarness) ReserveCost(estMinor int64) error {
	if estMinor <= 0 {
		return fmt.Errorf("%w: cost estimate must be positive", ErrHarnessUnavailable)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.spentMin+estMinor > h.capMinor {
		return fmt.Errorf("%w: cost cap exceeded", ErrHarnessUnavailable)
	}
	h.spentMin += estMinor
	return nil
}

// Solve is the harness entry: reserves cost, then (Phase 1)
// returns typed unavailable because no live harness protocol is
// enrolled (OD-1/OD-2 owner blockers). It never fabricates
// actions and never touches challenge hosts directly; typed
// actions flow back through pull actions + executor gating.
func (h *ChallengeHarness) Solve(ctx context.Context, episodeID string, observation []byte, estCostMinor int64) ([]domain.ChallengeAction, error) {
	if err := h.ReserveCost(estCostMinor); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("%w: harness protocol not enrolled (OD-1/OD-2)", ErrHarnessUnavailable)
}

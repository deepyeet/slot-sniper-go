package driver

// Challenge-host egress gate (G3', §3.2; reviewer F-D).
// Default-deny: challenge-host egress is allowed only under a
// per-episode grant naming exact hosts, expiring no later than
// the episode deadline, revoked on close/stage-exit. Production
// wiring issues no grants while P3 is unprobed, so egress is
// DENIED (never bypassed) and GateCapabilities reports the AI
// stage unavailable.

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

var ErrChallengeEgressDenied = errors.New("driver: challenge_egress_denied")

type challengeGrant struct {
	hosts   map[string]bool
	expires time.Time
}

type ChallengeEgressGate struct {
	mu     sync.Mutex
	grants map[string]challengeGrant
	now    func() time.Time
}

func NewChallengeEgressGate() *ChallengeEgressGate {
	return &ChallengeEgressGate{grants: map[string]challengeGrant{}, now: time.Now}
}

// Grant allows exact hosts for one episode until expiry.
// Wildcards and empty host lists are rejected.
func (g *ChallengeEgressGate) Grant(episodeID string, hosts []string, expires time.Time) error {
	if episodeID == "" || len(hosts) == 0 {
		return fmt.Errorf("%w: episode and hosts required", ErrChallengeEgressDenied)
	}
	set := map[string]bool{}
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || strings.ContainsAny(h, "*@/ ") {
			return fmt.Errorf("%w: bad challenge host", ErrChallengeEgressDenied)
		}
		set[h] = true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.grants[episodeID] = challengeGrant{hosts: set, expires: expires}
	return nil
}

func (g *ChallengeEgressGate) Revoke(episodeID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.grants, episodeID)
}

// Check is default-deny: no grant, expired grant, or unlisted
// host all refuse.
func (g *ChallengeEgressGate) Check(episodeID, host string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	grant, ok := g.grants[episodeID]
	if !ok {
		return fmt.Errorf("%w: no grant for episode", ErrChallengeEgressDenied)
	}
	if !g.now().Before(grant.expires) {
		delete(g.grants, episodeID)
		return fmt.Errorf("%w: grant expired", ErrChallengeEgressDenied)
	}
	if !grant.hosts[strings.ToLower(strings.TrimSpace(host))] {
		return fmt.Errorf("%w: host not allowlisted for episode", ErrChallengeEgressDenied)
	}
	return nil
}

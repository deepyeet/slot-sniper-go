package config

import (
	"errors"

	"slot-sniper/internal/domain"
)

// LoadPolicy reads, strictly decodes, defaults, and validates an
// owner policy file, returning the policy and its canonical
// hash. The pipeline order is load-bearing (R5-1):
// domain.ApplyPolicyDefaults is the single defaults owner, then
// Validate rejects anything incoherent (including an invalid
// SecretRef, a mixed-wildcard account list, and a partition
// quota sum over a watch's GlobalQuotaCap), and only then is the
// hash computed — so the hash binds the exact defaulted body
// that will activate, never the raw file bytes.
func LoadPolicy(path string) (*domain.PolicySpec, string, error) {
	var policy domain.PolicySpec
	if err := decodeStrict(path, &policy); err != nil {
		return nil, "", err
	}
	domain.ApplyPolicyDefaults(&policy)
	if err := policy.Validate(); err != nil {
		return nil, "", err
	}
	hash, err := policy.CanonicalHash()
	if err != nil {
		return nil, "", err
	}
	return &policy, hash, nil
}

// CanonicalPolicyHash is a thin wrapper over
// domain.PolicySpec.CanonicalHash for callers that already hold
// a validated, defaulted policy. It validates first: hashing an
// unvalidated body could bind a hash to a policy that can never
// activate, and a nil policy is an error, not a panic.
func CanonicalPolicyHash(p *domain.PolicySpec) (string, error) {
	if p == nil {
		return "", errors.New("config: nil PolicySpec")
	}
	if err := p.Validate(); err != nil {
		return "", err
	}
	return p.CanonicalHash()
}

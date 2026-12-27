package driver

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/obs"
)

// SecretResolver resolves a domain.SecretRef to secret material at
// injection time. It is the only place raw secrets materialize;
// config, journals, RPC payloads, and agent context carry references
// only (B5/B13).
type SecretResolver interface {
	Resolve(ref domain.SecretRef) (string, error)
}

// ErrSecretNotSet is returned when the environment variable backing a
// SecretRef is unset or empty. The error names the variable, never a
// value.
var ErrSecretNotSet = errors.New("driver: secret environment variable not set")

// EnvVarName returns the environment variable an EnvSecretResolver
// reads for ref.
//
// SPEC GAP (reported): PLAN T4.1 names EnvSecretResolver but does not
// specify the variable naming. The convention chosen here is
// SLOT_SNIPER_SECRET_<encoded name>, where the encoding is injective
// over the SecretRef charset [a-z0-9._-]: letters/digits uppercase,
// '_' -> "__", '-' -> "_M", '.' -> "_P". Injectivity matters: a
// naive '-'/'_'/'.' -> '_' mapping would make ref:a-b, ref:a_b, and
// ref:a.b silently share one secret. Examples:
// ref:weverse-main -> SLOT_SNIPER_SECRET_WEVERSE_MMAIN,
// ref:main -> SLOT_SNIPER_SECRET_MAIN. Config/doctor surfaces should
// display EnvVarName(ref) so operators never derive it by hand.
func EnvVarName(ref domain.SecretRef) (string, error) {
	if err := ref.Validate(); err != nil {
		return "", fmt.Errorf("%w: invalid secret reference", ErrInvalidIntent)
	}
	var b strings.Builder
	b.WriteString("SLOT_SNIPER_SECRET_")
	for _, c := range ref.Name() {
		switch {
		case c >= 'a' && c <= 'z':
			b.WriteRune(c - 'a' + 'A')
		case c >= '0' && c <= '9':
			b.WriteRune(c)
		case c == '_':
			b.WriteString("__")
		case c == '-':
			b.WriteString("_M")
		case c == '.':
			b.WriteString("_P")
		}
	}
	return b.String(), nil
}

type envSecretResolver struct {
	redactor *obs.Redactor
}

// NewEnvSecretResolver returns a SecretResolver backed by process
// environment variables (see EnvVarName). Every resolved value is
// registered with redactor before it is returned, so log scrubbing
// knows the exact value from first use; a nil redactor is accepted
// (registration becomes a no-op) but production wiring should pass
// the shared redactor.
func NewEnvSecretResolver(redactor *obs.Redactor) SecretResolver {
	return &envSecretResolver{redactor: redactor}
}

func (r *envSecretResolver) Resolve(ref domain.SecretRef) (string, error) {
	name, err := EnvVarName(ref)
	if err != nil {
		return "", err
	}
	value, ok := os.LookupEnv(name)
	if !ok || value == "" {
		return "", fmt.Errorf("%w: %s (for %s)", ErrSecretNotSet, name, ref)
	}
	if r.redactor != nil {
		r.redactor.RegisterSecret(value)
	}
	return value, nil
}

package domain

import (
	"encoding/json"
	"errors"
	"strings"
)

// SecretRef is an opaque reference to a secret held elsewhere (for
// example in the owner's credential store), written "ref:<name>".
// Config, RPC payloads, journals, and agent context carry SecretRefs
// only; the secret material itself never appears in any of them.
//
// A SecretRef never holds, resolves to, or transforms into a raw secret
// value: String and MarshalJSON return the reference itself when it
// is valid, and refuse or placeholder it when it is not. The zero
// value ("") is invalid.
//
// There is deliberately no literal-secret pattern scan over step
// parameters (design review B13: pattern matching must not
// be the safety barrier — it is bypassable and its error paths leak).
// The barrier is the typed StepParams struct, in which the
// secret-bearing field is a SecretRef so a literal cannot be
// represented at all.
type SecretRef string

const secretRefPrefix = "ref:"

// maxSecretRefNameLen bounds the name after "ref:" to 64 characters:
// one leading [a-z0-9] plus up to 63 of [a-z0-9._-].
const maxSecretRefNameLen = 64

// errInvalidSecretRef is returned for every malformed reference. It
// deliberately does not echo the rejected input: the input may be a
// literal secret pasted by mistake, and it must not ride into logs or
// journals via an error message.
var errInvalidSecretRef = errors.New("domain: invalid SecretRef format")

// ParseSecretRef validates s as a SecretRef and returns it. The
// required form is "ref:" followed by a name matching
// [a-z0-9][a-z0-9._-]{0,63}: lowercase ASCII letters, digits, dot,
// underscore, and hyphen, starting with a letter or digit, at most 64
// characters. Anything else — including literal-looking credential
// values — is rejected, and the error does not contain the input.
func ParseSecretRef(s string) (SecretRef, error) {
	ref := SecretRef(s)
	if err := ref.Validate(); err != nil {
		return "", err
	}
	return ref, nil
}

// Validate reports whether r is a well-formed SecretRef.
func (r SecretRef) Validate() error {
	name, ok := strings.CutPrefix(string(r), secretRefPrefix)
	if !ok || len(name) == 0 || len(name) > maxSecretRefNameLen {
		return errInvalidSecretRef
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9':
		case i > 0 && (c == '.' || c == '_' || c == '-'):
		default:
			return errInvalidSecretRef
		}
	}
	return nil
}

// IsPaymentSecretRef reports whether r's name marks it as a payment
// secret: any [._-]-separated segment of the name is one of
// payment, pay, card, pan, cvv (gates/flows G0). It exists so a
// non-payment field (WatchSpec.EmailSecretRef, an identity
// reference) can refuse a payment-secret reference at policy load:
// scope non-widening by construction, not by convention. An invalid
// ref is not a payment ref (Validate rejects it separately); the
// check never echoes the input.
func IsPaymentSecretRef(r SecretRef) bool {
	if r.Validate() != nil {
		return false
	}
	for _, seg := range strings.FieldsFunc(r.Name(), func(c rune) bool {
		return c == '.' || c == '_' || c == '-'
	}) {
		switch seg {
		case "payment", "pay", "card", "pan", "cvv":
			return true
		}
	}
	return false
}

// Name returns the reference name without the "ref:" prefix, for
// lookup in the credential store. It returns "" if r is not a valid
// SecretRef.
func (r SecretRef) Name() string {
	if err := r.Validate(); err != nil {
		return ""
	}
	return strings.TrimPrefix(string(r), secretRefPrefix)
}

// String returns the reference itself when valid, never a resolved
// secret value. An invalid reference formats as "<invalid>": the
// rejected text may be a literal secret pasted by mistake and must
// not ride into logs via formatting.
func (r SecretRef) String() string {
	if err := r.Validate(); err != nil {
		return invalidString
	}
	return string(r)
}

// MarshalJSON encodes the reference as a JSON string. An invalid
// reference (including the zero value) is an error rather than being
// silently serialized.
func (r SecretRef) MarshalJSON() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(string(r))
}

// UnmarshalJSON decodes a JSON string SecretRef, rejecting null,
// non-string JSON, and any string ParseSecretRef would reject. On
// error *r is left unchanged, and the error does not contain the
// rejected input.
func (r *SecretRef) UnmarshalJSON(data []byte) error {
	s, err := decodeJSONString("SecretRef", data)
	if err != nil {
		return errInvalidSecretRef
	}
	ref, err := ParseSecretRef(s)
	if err != nil {
		return err
	}
	*r = ref
	return nil
}

// MarshalText encodes the reference as text (TOML and other
// encoding.TextMarshaler consumers), with the same validation as
// MarshalJSON. Note encoding/json never calls it for map keys —
// string-kind keys are used directly — so a map[SecretRef]… must
// have every key Validated before marshaling; see the package doc.
func (r SecretRef) MarshalText() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return []byte(string(r)), nil
}

// UnmarshalText decodes a text SecretRef with the same validation
// as UnmarshalJSON. On error *r is left unchanged, and the error
// does not contain the rejected input.
func (r *SecretRef) UnmarshalText(text []byte) error {
	ref, err := ParseSecretRef(string(text))
	if err != nil {
		return err
	}
	*r = ref
	return nil
}

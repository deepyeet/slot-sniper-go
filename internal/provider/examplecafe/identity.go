package examplecafe

// Identity JSON schema pin (G2', §4.4; reviewer F-H): exactly
// {"name":"...","phone":"..."} executor-side. Token-level
// parsing rejects duplicate keys, case-variant keys, unknown /
// payment fields, non-string values, and trailing tokens — all
// of which encoding/json struct decode would silently accept.
// Errors name the violation class + key only, never values.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

func ParseIdentity(raw []byte) (Identity, error) {
	if len(raw) == 0 || len(raw) > 512 {
		return Identity{}, fmt.Errorf("%w: size", ErrInvalidIdentity)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return Identity{}, fmt.Errorf("%w: syntax", ErrInvalidIdentity)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return Identity{}, fmt.Errorf("%w: not_object", ErrInvalidIdentity)
	}
	seen := map[string]bool{}
	var id Identity
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return Identity{}, fmt.Errorf("%w: syntax", ErrInvalidIdentity)
		}
		key, ok := ktok.(string)
		if !ok {
			return Identity{}, fmt.Errorf("%w: key_type", ErrInvalidIdentity)
		}
		if key != "name" && key != "phone" {
			return Identity{}, fmt.Errorf("%w: unknown_key %q", ErrInvalidIdentity, key)
		}
		if seen[key] {
			return Identity{}, fmt.Errorf("%w: duplicate_key %q", ErrInvalidIdentity, key)
		}
		seen[key] = true
		var v any
		if err := dec.Decode(&v); err != nil {
			return Identity{}, fmt.Errorf("%w: value_syntax %q", ErrInvalidIdentity, key)
		}
		s, ok := v.(string)
		if !ok {
			return Identity{}, fmt.Errorf("%w: value_type %q", ErrInvalidIdentity, key)
		}
		if key == "name" {
			id.Name = s
		} else {
			id.Phone = s
		}
	}
	if tok, err := dec.Token(); err != nil {
		return Identity{}, fmt.Errorf("%w: syntax", ErrInvalidIdentity)
	} else if d, ok := tok.(json.Delim); !ok || d != '}' {
		return Identity{}, fmt.Errorf("%w: not_object", ErrInvalidIdentity)
	}
	if dec.More() {
		return Identity{}, fmt.Errorf("%w: trailing_tokens", ErrInvalidIdentity)
	}
	// Trailing non-space bytes after the object.
	if rest := bytes.TrimSpace(raw[dec.InputOffset():]); len(rest) > 0 {
		return Identity{}, fmt.Errorf("%w: trailing_tokens", ErrInvalidIdentity)
	}
	if !seen["name"] || !seen["phone"] {
		return Identity{}, fmt.Errorf("%w: missing_key", ErrInvalidIdentity)
	}
	if err := validateIdentityName(id.Name); err != nil {
		return Identity{}, err
	}
	if err := validateIdentityPhone(id.Phone); err != nil {
		return Identity{}, err
	}
	return id, nil
}

func validateIdentityName(name string) error {
	if name == "" || utf8.RuneCountInString(name) > 128 || !utf8.ValidString(name) {
		return fmt.Errorf("%w: name", ErrInvalidIdentity)
	}
	for _, r := range name {
		if unicode.IsControl(r) || r == '\n' || r == '\r' {
			return fmt.Errorf("%w: name_control", ErrInvalidIdentity)
		}
	}
	if strings.TrimSpace(name) != name {
		return fmt.Errorf("%w: name_whitespace", ErrInvalidIdentity)
	}
	return nil
}

// Phone: optional +, 7..15 digits (E.164 bound; 16-digit PAN
// shapes rejected), separators space/- only.
func validateIdentityPhone(phone string) error {
	digits := 0
	for i, r := range phone {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case r == '+' && i == 0:
		case r == ' ' || r == '-':
		default:
			return fmt.Errorf("%w: phone_chars", ErrInvalidIdentity)
		}
	}
	if digits < 7 || digits > 15 {
		return fmt.Errorf("%w: phone_digits", ErrInvalidIdentity)
	}
	return nil
}

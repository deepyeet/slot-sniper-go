// Package obs provides redacting structured logging and a zero-dependency
// atomic metrics registry.
//
// The redactor in this package is defense-in-depth only. It is never a
// safety gate: no allow/deny, persistence, authorization, or execution
// decision may depend on whether the redactor matched something. Pattern
// matching over free-form text cannot be the barrier that keeps secrets
// out of logs, journals, RPC payloads, or agent context (design review
// B13, spike lesson #1). The actual barriers are structural: secrets are
// carried only as domain.SecretRef names, secret-bearing fields are typed
// so literals cannot be represented, and callers do not log secret
// material in the first place. This package only reduces the blast radius
// when a secret nevertheless reaches a log call.
//
// Known limitations, by construction: an unregistered secret under a
// benign-looking key, a secret that has been encoded or transformed
// (base64, URL-escaping, JSON-escaping, hashing), or a secret split across
// multiple fields will not be recognized. Over-redaction is the accepted
// failure mode; under-redaction must be prevented by the structural
// barriers above, not by adding more patterns here.
package obs

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// redactedValue replaces any attribute value judged sensitive.
const redactedValue = "[REDACTED]"

// Header/credential patterns scrubbed from free-form strings. These are
// deliberately coarse: an Authorization/Cookie/Set-Cookie header value is
// scrubbed to the end of the line, which may over-redact trailing text on
// the same line. That is the safe direction for a log line.
var (
	headerPattern = regexp.MustCompile(`(?i)\b(Authorization|Set-Cookie|Cookie)(\s*:\s*)[^\r\n]*`)
	bearerPattern = regexp.MustCompile(`(?i)\bBearer\s+\S+`)
	tskeyPattern  = regexp.MustCompile(`(?i)\btskey-\S+`)
	// A Tailscale login URL is a bearer credential: whoever opens it can
	// claim the node. The whole whitespace-delimited token containing the
	// host is scrubbed, so scheme/path/query spelling variants (and a
	// prefix glued to the URL) cannot leave a usable suffix behind.
	tailscaleLoginPattern = regexp.MustCompile(`(?i)\S*login\.tailscale\.com\S*`)
	// login_url assignments in free-form text ("login_url=<value>",
	// `"login_url": "<value>"`) scrub the value even when it is not a
	// recognizable Tailscale URL.
	loginURLAssignPattern = regexp.MustCompile(`(?i)("?login[_-]?url"?\s*[:=]\s*"?)[^\s",}]+`)
)

// Redactor scrubs registered secret values and well-known credential
// patterns from strings and log attributes. It is safe for concurrent use:
// secrets may be registered at runtime (for example when a credential is
// resolved) while other goroutines are logging.
//
// A nil *Redactor behaves as an empty redactor: pattern scrubbing still
// applies, but no registered values are known, and RegisterSecret is a
// no-op.
type Redactor struct {
	mu      sync.RWMutex
	secrets []string // sorted longest-first so overlaps scrub maximally
	seen    map[string]struct{}
}

// NewRedactor returns a Redactor pre-loaded with the given sensitive
// values. Values shorter than 4 bytes are ignored (see RegisterSecret).
func NewRedactor(sensitiveValues ...string) *Redactor {
	r := &Redactor{seen: make(map[string]struct{})}
	for _, v := range sensitiveValues {
		r.RegisterSecret(v)
	}
	return r
}

// RegisterSecret adds val to the set of exact values scrubbed from log
// output. It is thread-safe and may be called at any time; values
// registered after a log line was emitted cannot retroactively scrub it,
// so callers should register a secret before first use where possible.
//
// Values with len(val) < 4 are ignored (PLAN T0.2): scrubbing a 1-3 byte
// value would corrupt ordinary log text everywhere it happens to occur,
// and a credential that short is not protected by substring scrubbing
// anyway. The redaction placeholder itself is also ignored. Duplicate
// registrations are no-ops. Values are matched exactly and
// case-sensitively; no trimming is performed, because a secret may
// legitimately contain leading or trailing whitespace.
func (r *Redactor) RegisterSecret(val string) {
	if r == nil || len(val) < 4 || val == redactedValue {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen == nil {
		r.seen = make(map[string]struct{})
	}
	if _, ok := r.seen[val]; ok {
		return
	}
	r.seen[val] = struct{}{}
	r.secrets = append(r.secrets, val)
	sort.Slice(r.secrets, func(i, j int) bool {
		if len(r.secrets[i]) != len(r.secrets[j]) {
			return len(r.secrets[i]) > len(r.secrets[j])
		}
		return r.secrets[i] < r.secrets[j]
	})
}

// ScrubString returns s with every registered secret value replaced by
// "[REDACTED]" and with Authorization/Cookie/Set-Cookie header values,
// Bearer tokens, tskey- values, Tailscale login URLs
// (https://login.tailscale.com/...), and login_url assignment values
// scrubbed. Benign surrounding text is preserved where possible.
// ScrubString is a display/logging helper only; its output must never be
// parsed back into a safety decision.
func (r *Redactor) ScrubString(s string) string {
	if s == "" {
		return s
	}
	for _, secret := range r.registeredSecrets() {
		if strings.Contains(s, secret) {
			s = strings.ReplaceAll(s, secret, redactedValue)
		}
	}
	s = headerPattern.ReplaceAllString(s, "$1: "+redactedValue)
	s = bearerPattern.ReplaceAllString(s, "Bearer "+redactedValue)
	s = tskeyPattern.ReplaceAllString(s, redactedValue)
	s = tailscaleLoginPattern.ReplaceAllString(s, redactedValue)
	s = loginURLAssignPattern.ReplaceAllString(s, "${1}"+redactedValue)
	return s
}

// registeredSecrets returns a snapshot of the registered values.
func (r *Redactor) registeredSecrets() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.secrets) == 0 {
		return nil
	}
	out := make([]string, len(r.secrets))
	copy(out, r.secrets)
	return out
}

// containsRegistered reports whether s contains any registered secret.
func (r *Redactor) containsRegistered(s string) bool {
	for _, secret := range r.registeredSecrets() {
		if strings.Contains(s, secret) {
			return true
		}
	}
	return false
}

// containsPatternMarker reports whether s contains a credential-pattern
// marker. Attribute values containing a marker are redacted wholesale
// rather than substring-scrubbed, so an unusual token charset cannot
// leave a suffix of the credential behind.
func containsPatternMarker(s string) bool {
	lower := strings.ToLower(s)
	for _, marker := range []string{
		"bearer ",
		"bearer\t",
		"bearer\n",
		"bearer\r",
		"tskey-",
		"cookie:",
		"authorization:",
		"login.tailscale.com",
		"login_url",
		"login-url",
		"loginurl",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// scrubStringValue scrubs a single log attribute string value: wholesale
// redaction if it carries a credential-pattern marker, otherwise exact
// registered-secret substring replacement.
func (r *Redactor) scrubStringValue(s string) string {
	if containsPatternMarker(s) {
		return redactedValue
	}
	return r.ScrubString(s)
}

// scrubKey scrubs an attribute or group key. Keys are normally fixed
// identifiers chosen by the caller, but a key built from untrusted data
// must not be able to carry a secret into the log line as a JSON field
// name.
func (r *Redactor) scrubKey(key string) string {
	if containsPatternMarker(key) {
		return redactedValue
	}
	return r.ScrubString(key)
}

// sensitiveKeyParts are key word-parts that mark an attribute value as
// sensitive regardless of its content. Matching is by word part (split on
// non-alphanumerics and camelCase boundaries), so "access_token",
// "accessToken", and "clientSecret" match, while "author", "tokenizer",
// and "secretary" do not. This is a heuristic net, not an exhaustive
// classifier; see the package comment.
var sensitiveKeyParts = map[string]struct{}{
	"password":      {},
	"passwords":     {},
	"passwd":        {},
	"pwd":           {},
	"token":         {},
	"tokens":        {},
	"accesstoken":   {},
	"refreshtoken":  {},
	"idtoken":       {},
	"secret":        {},
	"secrets":       {},
	"clientsecret":  {},
	"secretkey":     {},
	"cookie":        {},
	"cookies":       {},
	"setcookie":     {},
	"authorization": {},
	"auth":          {},
	"authkey":       {},
	"bearer":        {},
	"session":       {},
	"sessions":      {},
	"sessionid":     {},
	"sessionkey":    {},
	"credential":    {},
	"credentials":   {},
	"loginurl":      {},
	"apikey":        {},
	"privatekey":    {},
	"accesskey":     {},
}

// sensitiveKeyPairs are adjacent word-part pairs (joined) that mark a key
// sensitive, covering forms like "auth_key", "apiKey", and "private-key"
// where neither part alone is in sensitiveKeyParts.
var sensitiveKeyPairs = map[string]struct{}{
	"authkey":    {},
	"apikey":     {},
	"privatekey": {},
	"accesskey":  {},
	"loginurl":   {},
}

// isSensitiveKey reports whether key names a credential-bearing field.
func isSensitiveKey(key string) bool {
	parts := splitKeyParts(key)
	for i, part := range parts {
		if _, ok := sensitiveKeyParts[part]; ok {
			return true
		}
		if i+1 < len(parts) {
			if _, ok := sensitiveKeyPairs[part+parts[i+1]]; ok {
				return true
			}
		}
	}
	return false
}

// keyNamesSensitiveField reports whether key, as a field or group name,
// names a credential-bearing field. Sensitivity is judged after secret
// material is scrubbed out of the name (ScrubString, not scrubKey's
// wholesale replacement): a secret-bearing key — a Tailscale login URL or
// a registered secret used as the key/group name — has only its key
// redacted, and its benign value or descendants survive, even when the
// secret itself contains a sensitive word part such as "secret". A name
// that still reads as a sensitive field after scrubbing ("password",
// "login_url", "session-[REDACTED]") redacts its value/descendants as
// before; note "login_url" survives ScrubString unchanged, so it stays
// sensitive even though scrubKey replaces it wholesale for display.
func (r *Redactor) keyNamesSensitiveField(key string) bool {
	return isSensitiveKey(r.ScrubString(key))
}

// splitKeyParts splits a key into lowercase word parts on
// non-alphanumeric separators and camelCase boundaries, including the
// acronym boundary ("APIKey" -> ["api", "key"]).
func splitKeyParts(key string) []string {
	runes := []rune(key)
	var parts []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			parts = append(parts, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	for i, c := range runes {
		if !isAlphanumeric(c) {
			flush()
			continue
		}
		if isUpper(c) && len(cur) > 0 {
			prev := runes[i-1]
			var next rune
			if i+1 < len(runes) {
				next = runes[i+1]
			}
			// lower/digit -> upper boundary ("accessToken"), or
			// acronym -> word boundary ("APIKey": before 'K').
			if isLower(prev) || isDigit(prev) || (isUpper(prev) && next != 0 && isLower(next)) {
				flush()
			}
		}
		cur = append(cur, c)
	}
	flush()
	return parts
}

func isAlphanumeric(c rune) bool { return isLower(c) || isUpper(c) || isDigit(c) }
func isLower(c rune) bool        { return c >= 'a' && c <= 'z' }
func isUpper(c rune) bool        { return c >= 'A' && c <= 'Z' }
func isDigit(c rune) bool        { return c >= '0' && c <= '9' }

// scrubAttr returns a redacted copy of attr. parentSensitive indicates an
// enclosing group whose name is sensitive; every descendant value is then
// redacted. Group attributes are recursed into, so nested groups cannot
// hide a sensitive leaf.
func (r *Redactor) scrubAttr(attr slog.Attr, parentSensitive bool) slog.Attr {
	value := attr.Value.Resolve()
	if attr.Key == "" && value.Kind() != slog.KindGroup {
		// slog handlers drop empty-key non-group attributes; preserve
		// that behavior instead of inventing a field.
		return attr
	}
	key := r.scrubKey(attr.Key)
	if parentSensitive || r.keyNamesSensitiveField(attr.Key) {
		return slog.String(key, redactedValue)
	}
	switch value.Kind() {
	case slog.KindString:
		return slog.String(key, r.scrubStringValue(value.String()))
	case slog.KindGroup:
		children := value.Group()
		scrubbed := make([]slog.Attr, len(children))
		for i, child := range children {
			scrubbed[i] = r.scrubAttr(child, false)
		}
		return slog.Attr{Key: key, Value: slog.GroupValue(scrubbed...)}
	case slog.KindAny:
		return r.scrubAny(key, value.Any())
	default:
		// Numeric, bool, duration, and time values carry no string
		// material to scrub. (A sensitive key was handled above.)
		return slog.Attr{Key: key, Value: value}
	}
}

// scrubAny handles slog.KindAny values, which the JSON handler would
// otherwise marshal verbatim: strings, byte slices, errors, Stringers,
// nested attribute slices, and arbitrary maps/structs are checked before
// they can reach the log line.
func (r *Redactor) scrubAny(key string, val any) slog.Attr {
	switch v := val.(type) {
	case nil:
		return slog.Any(key, nil)
	case string:
		return slog.String(key, r.scrubStringValue(v))
	case []byte:
		// The JSON handler would base64-encode raw bytes, which is a
		// reversible encoding of any secret they contain. Scrubbed
		// bytes are emitted as a string; benign bytes keep their
		// original representation.
		if scrubbed := r.scrubStringValue(string(v)); scrubbed != string(v) {
			return slog.String(key, scrubbed)
		}
		return slog.Any(key, val)
	case []slog.Attr:
		scrubbed := make([]slog.Attr, len(v))
		for i, child := range v {
			scrubbed[i] = r.scrubAttr(child, false)
		}
		return slog.Attr{Key: key, Value: slog.GroupValue(scrubbed...)}
	case slog.Value:
		return r.scrubAttr(slog.Attr{Key: key, Value: v}, false)
	case slog.Attr:
		return slog.Attr{Key: key, Value: slog.GroupValue(r.scrubAttr(v, false))}
	}

	// Errors and Stringers render through their string form in log
	// output, which may embed a secret even when their JSON marshaling
	// would not. Check that form first; if it is clean, still fall
	// through to the marshaling check below, because struct fields
	// could carry a secret the string form omits.
	if err, ok := val.(error); ok {
		if scrubbed := r.scrubStringValue(err.Error()); scrubbed != err.Error() {
			return slog.String(key, scrubbed)
		}
	}
	if stringer, ok := val.(fmt.Stringer); ok {
		if scrubbed := r.scrubStringValue(stringer.String()); scrubbed != stringer.String() {
			return slog.String(key, scrubbed)
		}
	}

	// Arbitrary maps/structs/slices: marshal the way the JSON handler
	// would and redact wholesale if the result contains a registered
	// secret, a credential-pattern marker, or a sensitive object key at
	// any depth. Keys are judged by the same isSensitiveKey word-part
	// rule as attribute keys (so "userPassword", "login_url", and
	// "refreshToken" match, while "author"/"tokenizer" do not), applied
	// to the decoded JSON keys rather than an exact-name pattern over
	// the encoded text. Wholesale redaction (rather than substring
	// scrubbing) avoids emitting a mutated structure that looks like
	// real data.
	if encoded, err := json.Marshal(val); err == nil {
		s := string(encoded)
		if containsPatternMarker(s) || r.containsRegistered(s) || jsonHasSensitiveKey(encoded) {
			return slog.String(key, redactedValue)
		}
		return slog.Any(key, val)
	}
	// Unmarshalable value: the handler will emit a placeholder, but
	// check the fmt rendering as a last net before passing it through.
	if s := fmt.Sprintf("%v", val); containsPatternMarker(s) || r.containsRegistered(s) {
		return slog.String(key, redactedValue)
	}
	return slog.Any(key, val)
}

// jsonHasSensitiveKey decodes marshaled JSON and reports whether any
// object key at any depth is a sensitive key per isSensitiveKey. A
// decode failure (which should not happen for bytes json.Marshal just
// produced) fails closed: the value is treated as sensitive.
func jsonHasSensitiveKey(encoded []byte) bool {
	var decoded any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		return true
	}
	return valueHasSensitiveKey(decoded)
}

func valueHasSensitiveKey(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		for key, child := range t {
			if isSensitiveKey(key) || valueHasSensitiveKey(child) {
				return true
			}
		}
	case []any:
		for _, child := range t {
			if valueHasSensitiveKey(child) {
				return true
			}
		}
	}
	return false
}

// replaceAttr is the slog.HandlerOptions.ReplaceAttr hook used by
// NewLogger as a second layer behind the handler's own attribute
// scrubbing. It receives the enclosing group names, so leaves inside
// nested or WithGroup groups are checked against their group path too.
// Built-in attributes (time/level/msg/source at the top level) are left
// alone: the message has already been scrubbed by the handler, and
// wholesale-redacting it here for containing e.g. "Bearer [REDACTED]"
// would destroy the log line's context.
func (r *Redactor) replaceAttr(groups []string, attr slog.Attr) slog.Attr {
	if len(groups) == 0 {
		switch attr.Key {
		case slog.TimeKey, slog.LevelKey, slog.MessageKey, slog.SourceKey:
			return attr
		}
	}
	parentSensitive := false
	for _, group := range groups {
		if r.keyNamesSensitiveField(group) {
			parentSensitive = true
			break
		}
	}
	return r.scrubAttr(attr, parentSensitive)
}

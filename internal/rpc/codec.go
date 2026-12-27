package rpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
)

// MaxBodyBytes is the §2.4 request body cap (1 MiB). It bounds the
// raw body middleware reads into memory; responses are the
// handler's concern.
const MaxBodyBytes = 1 << 20

// APIError is the wire error shape for every non-2xx RPC response.
// Code is the stable machine-readable category clients branch on;
// Message is generic human text. Neither ever echoes peer identity
// fields, request body content, or submitted field values.
type APIError struct {
	Error struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id,omitempty"`
	} `json:"error"`
}

// Stable APIError codes. Clients must branch on Code (and HTTP
// status), never on Message text.
const (
	CodeUnauthorized            = "unauthorized"
	CodeForbidden               = "forbidden"
	CodeNotFound                = "not_found"
	CodeBadRequest              = "bad_request"
	CodeInvalidJSON             = "invalid_json"
	CodeUnknownField            = "unknown_field"
	CodePayloadTooLarge         = "payload_too_large"
	CodeIdempotencyKeyRequired  = "idempotency_key_required"
	CodeIdempotencyKeyForbidden = "idempotency_key_not_allowed"
	CodeUnavailable             = "unavailable"
	CodeInternal                = "internal"
)

// maxJSONDepth bounds nesting in ValidateJSONObject. Legitimate
// DTOs nest a handful of levels (policy spec is the deepest);
// without a cap, a 1 MiB body of nested arrays would recurse
// ~500k deep in the validator and stack-exhaust the coordinator —
// a fatal error panic recovery cannot catch. Over-deep bodies are
// invalid JSON for this API.
const maxJSONDepth = 100

// ErrInvalidJSON marks a body that is not exactly one JSON object
// (malformed, trailing data, duplicate keys, non-object top level,
// empty). Middleware maps it to 400/CodeInvalidJSON; handlers
// strict-decoding a DTO get the same sentinel.
var ErrInvalidJSON = errors.New("rpc: invalid JSON body")

// ErrUnknownField marks a DTO decode that hit a field the DTO does
// not declare (DisallowUnknownFields). The field name is
// deliberately not carried: it is caller-controlled text and the
// generic code is enough for a client to fix its request shape.
var ErrUnknownField = errors.New("rpc: unknown field in JSON body")

// writeAPIError writes the APIError envelope. It is the only error
// writer middleware uses, so error shape cannot drift per branch.
func writeAPIError(w http.ResponseWriter, status int, code, message, requestID string) {
	var body APIError
	body.Error.Code = code
	body.Error.Message = message
	body.Error.RequestID = requestID
	payload, err := json.Marshal(body)
	if err != nil {
		// Unreachable for this fixed shape; fail closed with a
		// bare status rather than a partial envelope.
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	header := w.Header()
	header.Set("Content-Type", "application/json")
	header.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

// ValidateJSONObject reports whether raw is exactly one JSON object
// and nothing else: no trailing values, no duplicate keys at any
// nesting level, no non-object top level. Middleware runs it after
// coarse authorization and before dispatch, so a handler's DTO
// decode starts from a known-single-object body. Duplicate keys
// are rejected because encoding/json would otherwise take the last
// value silently — an ambiguous account_id/run_id must fail
// closed, never resolve by position.
func ValidateJSONObject(raw []byte) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return fmt.Errorf("%w: empty body", ErrInvalidJSON)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := validateValue(dec, true, 0); err != nil {
		return err
	}
	// Exactly one value: the next token must be EOF.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing data after JSON object", ErrInvalidJSON)
	}
	return nil
}

// validateValue consumes one JSON value from dec. topLevel values
// must be objects; nested values may be any JSON type, but object
// keys must not repeat within their object.
func validateValue(dec *json.Decoder, topLevel bool, depth int) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("%w: JSON nested too deeply", ErrInvalidJSON)
	}
	token, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: malformed JSON", ErrInvalidJSON)
	}
	delim, isDelim := token.(json.Delim)
	if !isDelim {
		// Scalar (string/number/bool/nil).
		if topLevel {
			return fmt.Errorf("%w: top level is not an object", ErrInvalidJSON)
		}
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return fmt.Errorf("%w: malformed JSON", ErrInvalidJSON)
			}
			key, ok := keyToken.(string)
			if !ok {
				return fmt.Errorf("%w: object key is not a string", ErrInvalidJSON)
			}
			if seen[key] {
				return fmt.Errorf("%w: duplicate object key", ErrInvalidJSON)
			}
			seen[key] = true
			if err := validateValue(dec, false, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil { // closing '}'
			return fmt.Errorf("%w: malformed JSON", ErrInvalidJSON)
		}
		return nil
	case '[':
		if topLevel {
			return fmt.Errorf("%w: top level is not an object", ErrInvalidJSON)
		}
		for dec.More() {
			if err := validateValue(dec, false, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil { // closing ']'
			return fmt.Errorf("%w: malformed JSON", ErrInvalidJSON)
		}
		return nil
	default:
		return fmt.Errorf("%w: malformed JSON", ErrInvalidJSON)
	}
}

// StrictDecodeJSON decodes raw into dst (a non-nil pointer to a
// struct) with DisallowUnknownFields, after the same
// single-object/duplicate-key validation middleware applies.
// Handlers (T2.4b) call it on the context raw body; it is also the
// client-side response decoder shape. Outcome enums
// (FailureKind/GateKind/ObserveVerdict/AgentOutcome) keep their
// domain tolerant decode — an unrecognized string becomes the
// fail-closed sentinel (B13), never an error that could be
// retried into a permissive path — while unknown fields, wrong
// types, and malformed JSON are errors. Error values name the
// category only, never the submitted value.
//
// Keys must match declared JSON field names exactly, at every
// struct level. encoding/json alone would not guarantee that: its
// field matching is case-insensitive, so {"run_id":"a","RUN_ID":"b"}
// would decode both keys into RunID (last wins — the positional
// resolution the duplicate-key check exists to prevent) and a lone
// {"RUN_ID":"b"} would slip past DisallowUnknownFields. The
// exact-key walk below closes that before decoding; map keys are
// data (e.g. PolicySpec.Executors keyed by case-sensitive
// StableID) and pass through unchecked, while struct values inside
// maps/slices are checked recursively.
func StrictDecodeJSON(raw []byte, dst any) error {
	if dst == nil {
		return fmt.Errorf("%w: decode target is nil", ErrInvalidJSON)
	}
	value := reflect.ValueOf(dst)
	if value.Kind() != reflect.Pointer || value.IsNil() || value.Elem().Kind() != reflect.Struct {
		return fmt.Errorf("%w: decode target is not a pointer to struct", ErrInvalidJSON)
	}
	if err := ValidateJSONObject(raw); err != nil {
		return err
	}
	if err := validateExactKeys(raw, value.Elem().Type()); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			return fmt.Errorf("%w: field has wrong JSON type", ErrInvalidJSON)
		}
		// DisallowUnknownFields errors are plain fmt errors from
		// encoding/json ("json: unknown field ..."); the field
		// name in that text is caller-controlled, so it is
		// replaced, not wrapped.
		if isUnknownFieldError(err) {
			return ErrUnknownField
		}
		return fmt.Errorf("%w: malformed JSON", ErrInvalidJSON)
	}
	return nil
}

// validateExactKeys walks the generic form of raw against the
// destination struct type, requiring every key at a struct level
// to exactly equal a declared JSON field name. raw has already
// passed ValidateJSONObject (single object, no exact-duplicate
// keys, depth capped), so the generic decode cannot recurse
// unboundedly and case-variant duplicates survive as distinct map
// keys for the walk to reject. A key that is not a declared name —
// unknown or merely a case variant of one — is ErrUnknownField,
// with the caller-controlled name withheld as everywhere else.
func validateExactKeys(raw []byte, dstType reflect.Type) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return fmt.Errorf("%w: malformed JSON", ErrInvalidJSON)
	}
	return checkExactKeys(generic, dstType)
}

// checkExactKeys is the recursive walk. Type mismatches between
// value and t (a string where a struct belongs, etc.) are not
// judged here: the real decode that follows reports them as
// ErrInvalidJSON. Only struct-level key identity is enforced.
func checkExactKeys(value any, t reflect.Type) error {
	if value == nil {
		return nil
	}
	// Types with their own decode are opaque: their keys (if any)
	// are that type's contract, not struct fields. Checked on t
	// and *t because encoding/json calls a pointer-receiver
	// UnmarshalJSON on addressable struct fields too. This covers
	// json.RawMessage and the domain outcome enums.
	if reflect.PointerTo(t).Implements(jsonUnmarshalerType) || t.Implements(jsonUnmarshalerType) {
		return nil
	}
	switch t.Kind() {
	case reflect.Pointer:
		return checkExactKeys(value, t.Elem())
	case reflect.Struct:
		object, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		fields := declaredJSONFields(t)
		for key, fieldValue := range object {
			fieldType, declared := fields[key]
			if !declared {
				return ErrUnknownField
			}
			if err := checkExactKeys(fieldValue, fieldType); err != nil {
				return err
			}
		}
		return nil
	case reflect.Map:
		object, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		// Map keys are data and pass through exactly as sent;
		// only struct values inside the map are key-checked.
		for _, elemValue := range object {
			if err := checkExactKeys(elemValue, t.Elem()); err != nil {
				return err
			}
		}
		return nil
	case reflect.Slice, reflect.Array:
		array, ok := value.([]any)
		if !ok {
			return nil
		}
		for _, elemValue := range array {
			if err := checkExactKeys(elemValue, t.Elem()); err != nil {
				return err
			}
		}
		return nil
	default:
		// Scalars and interface{} (arbitrary data) carry no
		// declared keys to check.
		return nil
	}
}

var jsonUnmarshalerType = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()

// declaredJSONFields maps each JSON field name encoding/json would
// populate on struct type t to that field's type, mirroring its
// field rules: json:"-" excludes, an untagged field's name is the
// Go field name, anonymous struct (or pointer-to-struct) fields
// without a tag name promote their fields, and at equal embedding
// depth a duplicated name is ambiguous and dropped entirely
// (encoding/json ignores such fields, so the key is unknown here).
// The difference from encoding/json is the point of this walk:
// lookup in the returned map is exact, never case-folded.
func declaredJSONFields(t reflect.Type) map[string]reflect.Type {
	type candidate struct {
		fieldType reflect.Type
		depth     int
		tagged    bool
		ambiguous bool
	}
	found := make(map[string]*candidate)
	// Breadth-first by embedding depth so shallower fields are
	// seen before the deeper ones they shadow.
	type level struct {
		structType reflect.Type
		depth      int
	}
	queue := []level{{t, 0}}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for i := 0; i < current.structType.NumField(); i++ {
			field := current.structType.Field(i)
			tagName, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if tagName == "-" {
				continue
			}
			if field.Anonymous && tagName == "" {
				embedded := field.Type
				if embedded.Kind() == reflect.Pointer {
					embedded = embedded.Elem()
				}
				if embedded.Kind() == reflect.Struct &&
					!reflect.PointerTo(field.Type).Implements(jsonUnmarshalerType) &&
					!field.Type.Implements(jsonUnmarshalerType) {
					// Promoted fields, including exported fields
					// of an unexported embedded struct type.
					queue = append(queue, level{embedded, current.depth + 1})
					continue
				}
			}
			if field.PkgPath != "" {
				// Unexported non-embedded fields are invisible to
				// encoding/json; a key naming one is unknown.
				continue
			}
			name := tagName
			if name == "" {
				name = field.Name
			}
			if existing, ok := found[name]; ok {
				switch {
				case existing.depth < current.depth:
					// A deeper field never shadows a shallower one.
				case existing.tagged == (tagName != ""):
					existing.ambiguous = true
				case tagName != "":
					// Same depth: an explicitly tagged name beats
					// an implicit field name, as in encoding/json.
					*existing = candidate{fieldType: field.Type, depth: current.depth, tagged: true}
				}
				continue
			}
			found[name] = &candidate{fieldType: field.Type, depth: current.depth, tagged: tagName != ""}
		}
	}
	fields := make(map[string]reflect.Type, len(found))
	for name, cand := range found {
		if !cand.ambiguous {
			fields[name] = cand.fieldType
		}
	}
	return fields
}

// isUnknownFieldError recognizes encoding/json's unknown-field
// error by its fixed prefix without propagating the field name.
func isUnknownFieldError(err error) bool {
	const prefix = "json: unknown field "
	return len(err.Error()) > len(prefix) && err.Error()[:len(prefix)] == prefix
}

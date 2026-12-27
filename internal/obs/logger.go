package obs

import (
	"context"
	"io"
	"log/slog"
)

// NewLogger returns a JSON slog.Logger writing to w at the given level,
// with every message and attribute passed through redactor before
// serialization. Redaction covers nested slog.Group attributes,
// attributes added with With/WithGroup, sensitive keys, registered secret
// values, and credential-pattern markers (see Redactor).
//
// With/WithGroup attributes are stored raw in the handler and scrubbed
// at Handle time, not frozen at With time: a secret registered after
// logger.With(...) but before the log call is still scrubbed from the
// pre-bound attributes and group names. (The raw values therefore live
// in the derived handler for its lifetime; that retention is the price
// of re-scrubbing, and it is in-process only.)
//
// A nil writer discards output; a nil redactor behaves as an empty
// redactor (pattern scrubbing only). Callers that resolve real secrets
// should pass a shared *Redactor and RegisterSecret each value before
// use, so later log lines can scrub it.
//
// Redaction here is defense-in-depth, never a safety gate; see the
// package comment.
func NewLogger(w io.Writer, level slog.Level, redactor *Redactor) *slog.Logger {
	if w == nil {
		w = io.Discard
	}
	if redactor == nil {
		redactor = NewRedactor()
	}
	jsonHandler := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level:       level,
		ReplaceAttr: redactor.replaceAttr,
	})
	return slog.New(&redactingHandler{next: jsonHandler, redactor: redactor})
}

// preEntry is one raw With/WithGroup step, in call order. Entries are
// replayed (and scrubbed) on every Handle so registration timing cannot
// freeze a secret into a derived logger.
type preEntry struct {
	group   string      // group name, when isGroup
	isGroup bool        //
	attrs   []slog.Attr // raw attributes, when !isGroup
}

// redactingHandler wraps a slog.Handler and scrubs records before
// delegating. Scrubbing happens here, in addition to the JSON handler's
// ReplaceAttr hook, because ReplaceAttr alone cannot scrub the log
// message or group names (it is not called for group attributes), and a
// group name built from untrusted data could otherwise carry a secret
// into the output as a JSON field name.
//
// The next handler never receives WithAttrs/WithGroup: pre-bound
// attributes are reconstructed into each record at Handle time, after
// scrubbing with the redactor's current state.
type redactingHandler struct {
	next     slog.Handler
	redactor *Redactor
	pre      []preEntry
}

func (h *redactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *redactingHandler) Handle(ctx context.Context, record slog.Record) error {
	var recordAttrs []slog.Attr
	record.Attrs(func(attr slog.Attr) bool {
		recordAttrs = append(recordAttrs, attr)
		return true
	})
	scrubbed := slog.NewRecord(
		record.Time,
		record.Level,
		h.redactor.ScrubString(record.Message),
		record.PC,
	)
	scrubbed.AddAttrs(h.scrubPre(h.pre, false, recordAttrs)...)
	return h.next.Handle(ctx, scrubbed)
}

// scrubPre replays raw With/WithGroup entries in order, scrubbing with
// the redactor's current state, and appends the record's own attributes
// at the innermost group level — the same nesting slog would produce:
// With(a).WithGroup("g") puts a at top level and record attrs under g;
// WithGroup("g").With(a) puts both under g. parentSensitive records
// whether an enclosing group name is a sensitive key; every descendant
// value is then redacted.
func (h *redactingHandler) scrubPre(entries []preEntry, parentSensitive bool, recordAttrs []slog.Attr) []slog.Attr {
	if len(entries) == 0 {
		out := make([]slog.Attr, len(recordAttrs))
		for i, attr := range recordAttrs {
			out[i] = h.redactor.scrubAttr(attr, parentSensitive)
		}
		return out
	}
	entry := entries[0]
	if entry.isGroup {
		children := h.scrubPre(entries[1:], parentSensitive || h.redactor.keyNamesSensitiveField(entry.group), recordAttrs)
		return []slog.Attr{{
			Key:   h.redactor.scrubKey(entry.group),
			Value: slog.GroupValue(children...),
		}}
	}
	out := make([]slog.Attr, 0, len(entry.attrs))
	for _, attr := range entry.attrs {
		out = append(out, h.redactor.scrubAttr(attr, parentSensitive))
	}
	return append(out, h.scrubPre(entries[1:], parentSensitive, recordAttrs)...)
}

func (h *redactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	// Store raw (deep-copied so later caller mutation of the slices
	// cannot change what will be scrubbed/emitted); scrubbing happens
	// in Handle, after any intervening RegisterSecret.
	pre := make([]preEntry, len(h.pre)+1)
	copy(pre, h.pre)
	pre[len(h.pre)] = preEntry{attrs: cloneAttrs(attrs)}
	return &redactingHandler{next: h.next, redactor: h.redactor, pre: pre}
}

func (h *redactingHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	pre := make([]preEntry, len(h.pre)+1)
	copy(pre, h.pre)
	pre[len(h.pre)] = preEntry{group: name, isGroup: true}
	return &redactingHandler{next: h.next, redactor: h.redactor, pre: pre}
}

// cloneAttrs deep-copies attribute slices (group children and
// []slog.Attr Any values) so a stored raw pre-entry is insulated from
// caller mutation after With.
func cloneAttrs(attrs []slog.Attr) []slog.Attr {
	out := make([]slog.Attr, len(attrs))
	for i, attr := range attrs {
		out[i] = cloneAttr(attr)
	}
	return out
}

func cloneAttr(attr slog.Attr) slog.Attr {
	switch attr.Value.Kind() {
	case slog.KindGroup:
		return slog.Attr{Key: attr.Key, Value: slog.GroupValue(cloneAttrs(attr.Value.Group())...)}
	case slog.KindAny:
		if children, ok := attr.Value.Any().([]slog.Attr); ok {
			return slog.Attr{Key: attr.Key, Value: slog.AnyValue(cloneAttrs(children))}
		}
	}
	return attr
}

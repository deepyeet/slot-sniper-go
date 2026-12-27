package domain

import (
	"errors"
	"sync"
	"time"
)

// Clock is the single source of "now" for lease expiry, budgets, and
// deadlines. Production code receives a Clock instead of calling
// time.Now directly so tests can control time and so the coordinator's
// clock is the one authoritative clock in RPC/lease/budget math.
//
// Now always returns a time in UTC. Note that converting to UTC strips
// any monotonic clock reading, so values from a Clock are wall-clock
// instants suitable for persistence and comparison across nodes, not
// for measuring local elapsed durations.
type Clock interface {
	Now() time.Time
}

// RealClock is the production Clock backed by the system wall clock.
type RealClock struct{}

// Now returns the current system time in UTC.
func (RealClock) Now() time.Time {
	return time.Now().UTC()
}

// MonotonicClock is a source of monotonic elapsed time, independent
// of the wall Clock. Lease grant/renewal anchoring uses it so a wall
// clock jump (NTP step, suspend/resume, manual change) cannot make
// a lease look expired — or unexpired — before real time has
// actually elapsed. Injecting it lets store tests simulate wall
// jumps with a fake Clock and an independent fake MonotonicClock,
// with no sleeping.
//
// NowMono returns a duration from an arbitrary, implementation-
// defined origin; only differences between two readings from the
// same clock are meaningful. Readings never decrease.
type MonotonicClock interface {
	NowMono() time.Duration
}

// RealMonotonicClock is the production MonotonicClock, backed by
// the process monotonic clock reading carried by time.Time. The
// zero value is usable but always reports 0; construct it with
// NewRealMonotonicClock.
type RealMonotonicClock struct {
	base time.Time
}

// NewRealMonotonicClock returns a RealMonotonicClock whose origin
// is now. The base is deliberately not converted to UTC or
// otherwise stripped: that would discard the monotonic reading and
// reintroduce wall-clock jumps.
func NewRealMonotonicClock() RealMonotonicClock {
	return RealMonotonicClock{base: time.Now()}
}

// NowMono returns monotonic time elapsed since the clock was
// constructed. It never returns a negative duration; the zero value
// returns 0.
func (c RealMonotonicClock) NowMono() time.Duration {
	if c.base.IsZero() {
		return 0
	}
	if elapsed := time.Since(c.base); elapsed > 0 {
		return elapsed
	}
	return 0
}

// FakeMonotonicClock is a manually controlled MonotonicClock for
// tests, independent of FakeClock so a test can jump the wall clock
// without moving monotonic time (and vice versa). It is safe for
// concurrent use and preserves the monotonic invariant: readings
// never decrease.
type FakeMonotonicClock struct {
	mu  sync.Mutex
	now time.Duration
}

// NewFakeMonotonicClock returns a FakeMonotonicClock set to start.
// A negative start is clamped to 0.
func NewFakeMonotonicClock(start time.Duration) *FakeMonotonicClock {
	if start < 0 {
		start = 0
	}
	return &FakeMonotonicClock{now: start}
}

// NowMono returns the fake clock's current monotonic reading.
func (c *FakeMonotonicClock) NowMono() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the fake clock forward by d and returns the new
// reading. A negative d is ignored (the reading is returned
// unchanged): monotonic time cannot move backwards, and a test that
// needs a wall jump should move its FakeClock instead.
func (c *FakeMonotonicClock) Advance(d time.Duration) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d > 0 {
		c.now += d
	}
	return c.now
}

// FakeClock is a manually controlled Clock for tests. It is safe for
// concurrent use. Time only moves when Advance or Set is called, so a
// test that forgets to advance it sees a frozen clock rather than a
// silently drifting one.
type FakeClock struct {
	mu  sync.Mutex
	now time.Time
}

// NewFakeClock returns a FakeClock set to start, normalized to UTC.
func NewFakeClock(start time.Time) *FakeClock {
	return &FakeClock{now: start.UTC()}
}

// Now returns the fake clock's current time in UTC.
func (c *FakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the fake clock by d and returns the new time. A
// negative d moves it backwards; that is permitted for tests, but
// production logic must not assume a Clock is monotonic across nodes.
func (c *FakeClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d).UTC()
	return c.now
}

// Set moves the fake clock to t, normalized to UTC, and returns the
// new time.
func (c *FakeClock) Set(t time.Time) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t.UTC()
	return c.now
}

// TSFormat is the fixed-width UTC timestamp format for JSON/human
// display: always 9-digit zero-padded nanoseconds and a literal Z.
// It is explicitly not time.RFC3339Nano, whose variable-width
// fractional seconds sort incorrectly as text. SQLite storage does
// not use this format at all; it stores INTEGER Unix milliseconds
// (see UnixMilliUTC).
const TSFormat = "2006-01-02T15:04:05.000000000Z"

// UnixMilliUTC converts t to Unix milliseconds for SQLite INTEGER
// storage. The instant is timezone-independent; the UTC in the name
// records that the stored value is always interpreted in UTC.
// Sub-millisecond precision is truncated (floored for pre-epoch
// instants), so FromUnixMilliUTC(UnixMilliUTC(t)) may differ from t
// by under a millisecond.
func UnixMilliUTC(t time.Time) int64 {
	return t.UTC().UnixMilli()
}

// FromUnixMilliUTC converts stored Unix milliseconds back to a UTC
// time.
func FromUnixMilliUTC(ms int64) time.Time {
	return time.UnixMilli(ms).UTC()
}

// FormatTS formats t in TSFormat, normalized to UTC. Years outside
// 0000-9999 do not fit the fixed width; timestamps in this system
// are contemporary, and ParseTS rejects anything FormatTS would not
// reproduce exactly.
func FormatTS(t time.Time) string {
	return t.UTC().Format(TSFormat)
}

// ParseTS parses a TSFormat timestamp strictly: the input must be
// exactly what FormatTS would emit (fixed width, 9-digit fraction,
// literal Z), so offsets, missing fractions, and variable-width
// forms are rejected rather than normalized. The input is never
// echoed in the error.
func ParseTS(s string) (time.Time, error) {
	t, err := time.Parse(TSFormat, s)
	if err != nil || FormatTS(t) != s {
		return time.Time{}, errInvalidTS
	}
	return t.UTC(), nil
}

var errInvalidTS = errors.New("domain: invalid timestamp")

//go:build !linux

package store

// NewSystemClockSyncChecker on non-Linux platforms reports
// synchronized unconditionally (PLAN.md Rev 7, T1.2): the
// coordinator only ever runs on the Linux Pi, where adjtimex gates
// lease claims; other platforms are developer/test hosts whose
// clocks are not the lease authority. This keeps the windows/amd64
// cross-compile green without pretending to check anything.
func NewSystemClockSyncChecker() ClockSyncChecker {
	return alwaysSyncedChecker{}
}

type alwaysSyncedChecker struct{}

func (alwaysSyncedChecker) IsSynchronized() (bool, error) { return true, nil }

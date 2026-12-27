//go:build linux

package store

import "golang.org/x/sys/unix"

// NewSystemClockSyncChecker returns the production ClockSyncChecker
// (PLAN.md Rev 7, T1.2; O3, R4-5): adjtimex(2) with modes=0 is a
// read-only query of the kernel clock state. The Pi coordinator has
// no RTC, so after a power cut its wall clock is wrong until NTP
// disciplines it; lease claims must refuse until then.
//
// Synchronized means: adjtimex succeeded, the returned state is not
// TIME_ERROR, and STA_UNSYNC is clear. Any error fails closed
// (synchronized=false with the error, which checkClockSync wraps as
// ErrClockUnsynced).
func NewSystemClockSyncChecker() ClockSyncChecker {
	return systemClockSyncChecker{}
}

type systemClockSyncChecker struct{}

func (systemClockSyncChecker) IsSynchronized() (bool, error) {
	var tx unix.Timex
	state, err := unix.Adjtimex(&tx)
	if err != nil {
		return false, err
	}
	if state == unix.TIME_ERROR {
		return false, nil
	}
	if tx.Status&unix.STA_UNSYNC != 0 {
		return false, nil
	}
	return true, nil
}

//go:build windows

package cli

// Windows has no Unix UID/mode model: doctor reports the UID
// collision and permission checks as not-applicable (DACL audit
// is the tsnet adapter's job at startup, N13) instead of faking
// a pass from meaningless mode bits.
func fileOwnerUID(string) (int, bool) { return 0, false }
func effectiveUID() (int, bool)       { return 0, false }
func permEnforced() bool              { return false }

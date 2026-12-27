//go:build unix

package cdp

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// Unix process control (PLAN T4.3): Chromium runs in its own process
// group so KillProcessGroup can SIGKILL the whole tree (browser,
// renderers, GPU, utilities) with kill(-pid). The PID itself is
// captured after allocation in Launch — chromedp calls ModifyCmdFunc
// before cmd.Start, when cmd.Process is still nil, so the PLAN's
// "capture inside ModifyCmdFunc" is not implementable as written.

type procHandle struct{ takeover bool }

func newProcHandle(takeover bool) *procHandle { return &procHandle{takeover: takeover} }

// assign is a no-op on Unix: the process group was established at
// spawn via Setpgid.
func (h *procHandle) assign(pid int) error { return nil }

func (h *procHandle) close() {}

// modifyCmd puts Chromium in a new process group whose ID is the
// browser PID. It deliberately does NOT arm Linux Pdeathsig (which
// chromedp's default allocator setup would have set, and which
// ModifyCmdFunc replaces): Pdeathsig is bound to the spawning OS
// thread, not the process, so Go thread retirement can kill a
// healthy browser spuriously — and for a takeover browser it would
// kill the human's session when the executor dies, violating N10.
// Automated-mode orphan cleanup after a hard executor crash is the
// watchdog/execnode layer's job (kill by recorded PID); the Fetch
// gate means an orphaned automated browser cannot egress meanwhile.
func modifyCmd(cmd *exec.Cmd, _ *procHandle) {
	scrubChildEnv(cmd)
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

// killProcessGroup SIGKILLs the entire process group. An already
// dead group (ESRCH) is success: kill/restart must be idempotent
// against a browser that crashed on its own.
func killProcessGroup(pid int, _ *procHandle) error {
	if pid <= 1 {
		return fmt.Errorf("cdp: refusing to kill process group %d", pid)
	}
	err := syscall.Kill(-pid, syscall.SIGKILL)
	if err == nil || errors.Is(err, syscall.ESRCH) {
		return nil
	}
	// The group may not exist if the browser already reaped its
	// children but the leader lingers; fall back to the leader.
	if proc, ferr := os.FindProcess(pid); ferr == nil {
		if kerr := proc.Kill(); kerr == nil {
			return nil
		}
	}
	return fmt.Errorf("cdp: kill process group %d: %w", pid, err)
}

// restrictProfileDir enforces 0700 on the profile directory.
func restrictProfileDir(dir string) error {
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("cdp: chmod profile dir: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if got := info.Mode().Perm(); got != 0o700 {
		return fmt.Errorf("cdp: profile dir mode %o, want 700", got)
	}
	return nil
}

// processAlive reports whether pid exists (signal 0). Test support
// for the kill/restart proof; EPERM means it exists but is not ours.
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

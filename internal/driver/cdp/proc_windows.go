//go:build windows

package cdp

import (
	"fmt"
	"os"
	"os/exec"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows process control (PLAN T4.3, N12): automated Chromium is
// bound to a Win32 Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
// so KillProcessGroup (and executor death) terminates the whole
// browser tree, renderers included.
//
// Takeover browsers are deliberately NOT put in a kill-on-close job:
// if the executor crashes mid-takeover, the job handle closing would
// kill the human's browser, violating N10. Takeover
// KillProcessGroup therefore terminates the leader process only;
// Chromium's children normally exit with it, but that is not
// guaranteed the way job termination is. Documented, not hidden.
//
// The job assignment happens in assign(), after allocation, because
// chromedp invokes ModifyCmdFunc before cmd.Start when no process
// exists yet. Children Chromium spawns in the brief window before
// assignment are not in the job; the leader is, and job termination
// still kills the leader plus every later child.
//
// Runtime behavior can only be observed on Windows; cross-compilation
// is verified in CI/Pi checks, execution is not (PLAN R5).

type procHandle struct {
	takeover bool
	job      windows.Handle
}

func newProcHandle(takeover bool) *procHandle { return &procHandle{takeover: takeover} }

// modifyCmd needs no SysProcAttr setup on Windows; the job object is
// created and assigned in assign(). It still scrubs secret-bearing
// env vars from the Chromium child (T10.0).
func modifyCmd(cmd *exec.Cmd, _ *procHandle) { scrubChildEnv(cmd) }

// assign creates the kill-on-close job and assigns the browser
// process to it. No-op for takeover browsers (see package comment).
func (h *procHandle) assign(pid int) error {
	if h.takeover {
		return nil
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return fmt.Errorf("cdp: create job object: %w", err)
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		windows.CloseHandle(job)
		return fmt.Errorf("cdp: configure job object: %w", err)
	}
	proc, err := windows.OpenProcess(
		windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION,
		false, uint32(pid))
	if err != nil {
		windows.CloseHandle(job)
		return fmt.Errorf("cdp: open browser process for job assignment: %w", err)
	}
	defer windows.CloseHandle(proc)
	if err := windows.AssignProcessToJobObject(job, proc); err != nil {
		windows.CloseHandle(job)
		return fmt.Errorf("cdp: assign browser to job object: %w", err)
	}
	h.job = job
	return nil
}

func (h *procHandle) close() {
	if h.job != 0 {
		windows.CloseHandle(h.job)
		h.job = 0
	}
}

// killProcessGroup terminates the job (automated) or the leader
// process (takeover, no job by design).
func killProcessGroup(pid int, h *procHandle) error {
	if pid <= 0 {
		return fmt.Errorf("cdp: refusing to kill process %d", pid)
	}
	if h != nil && h.job != 0 {
		if err := windows.TerminateJobObject(h.job, 1); err != nil {
			return fmt.Errorf("cdp: terminate job object: %w", err)
		}
		return nil
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	if err := proc.Kill(); err != nil {
		return fmt.Errorf("cdp: kill browser process %d: %w", pid, err)
	}
	return nil
}

// restrictProfileDir is a no-op on Windows: POSIX modes are
// meaningless on NTFS. The owner-only DACL is applied by
// driver.SessionStore when it creates the profile directory (N12);
// a caller-supplied ProfileDir outside the session store carries
// whatever ACL its parent gives it.
func restrictProfileDir(dir string) error { return nil }

// processAlive reports whether pid exists. Test support for the
// kill/restart proof.
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(proc)
	var code uint32
	if err := windows.GetExitCodeProcess(proc, &code); err != nil {
		return false
	}
	return code == 259 // STILL_ACTIVE
}

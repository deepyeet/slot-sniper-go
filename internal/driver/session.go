package driver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"slot-sniper/internal/obs"
)

// SessionCookie is one persisted browser cookie. Value is secret
// material: snapshots live only in 0600 files under 0700 directories
// (owner-only DACL on Windows), and values are registered with the
// redactor on save and load.
type SessionCookie struct {
	Name     string
	Value    string
	Domain   string
	Path     string
	Expires  time.Time
	HTTPOnly bool
	Secure   bool
}

// SessionSnapshot is the per-account browser session persisted across
// executor restarts and takeover handoffs: cookies plus per-origin
// localStorage. OriginLS values are likewise secret material.
type SessionSnapshot struct {
	UpdatedAt time.Time                    `json:"updated_at"`
	Cookies   []SessionCookie              `json:"cookies"`
	OriginLS  map[string]map[string]string `json:"origin_ls,omitempty"`
}

// maxSessionBytes caps a snapshot file; a session larger than this is
// a bug or an attack, not a login state.
const maxSessionBytes = 16 << 20

// ErrInvalidSessionID is returned for provider/account/task IDs that
// are not safe single path components.
var ErrInvalidSessionID = errors.New("driver: invalid session identifier")

// SessionStore persists per-(provider, account, task) session
// snapshots and browser profile directories under a base directory:
//
//	<base>/<provider>/<accountID>/<taskID>/session.json  (0600)
//	<base>/<provider>/<accountID>/<taskID>/profile/      (0700)
//
// Every directory it creates or touches is restricted to the owner
// (0700 on Unix, protected owner-only DACL on Windows, failing
// closed if restriction fails — PLAN N12). Symlinked components are
// refused rather than followed.
type SessionStore struct {
	baseDir  string
	redactor *obs.Redactor
}

// NewSessionStore opens (creating if needed) a session store rooted
// at baseDir. On Windows an empty baseDir defaults to
// %LOCALAPPDATA%\slot-sniper\sessions (PLAN N12); elsewhere an empty
// baseDir is an error — the caller configures the state directory
// explicitly. The base directory is created 0700 / owner-DACL and
// restricted even if it already existed.
func NewSessionStore(baseDir string, redactor *obs.Redactor) (*SessionStore, error) {
	if strings.TrimSpace(baseDir) == "" {
		def, err := defaultSessionBaseDir()
		if err != nil {
			return nil, err
		}
		baseDir = def
	}
	abs, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, fmt.Errorf("driver: session base dir: %w", err)
	}
	ss := &SessionStore{baseDir: abs, redactor: redactor}
	// Create missing ancestors of the operator-configured base;
	// only the base itself (and below) is owner-restricted, shared
	// ancestors keep their existing permissions.
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, fmt.Errorf("driver: create session base dir: %w", err)
	}
	if err := ss.ensureDir(abs); err != nil {
		return nil, err
	}
	return ss, nil
}

// SaveAtomic persists snap for (provider, accountID, taskID)
// atomically: write a 0600 temp file in the task directory, fsync,
// rename over session.json, fsync the directory. A crash leaves the
// old snapshot or the new one, never a torn file. Cookie and
// localStorage values are registered with the redactor.
func (ss *SessionStore) SaveAtomic(provider, accountID, taskID string, snap SessionSnapshot) error {
	dir, err := ss.taskDir(provider, accountID, taskID)
	if err != nil {
		return err
	}
	if err := ss.ensureDir(dir); err != nil {
		return err
	}
	if snap.UpdatedAt.IsZero() {
		snap.UpdatedAt = time.Now().UTC()
	}
	if snap.Cookies == nil {
		snap.Cookies = []SessionCookie{}
	}
	data, err := json.Marshal(snap)
	if err != nil {
		return fmt.Errorf("driver: marshal session snapshot: %w", err)
	}
	if len(data) > maxSessionBytes {
		return fmt.Errorf("driver: session snapshot exceeds %d bytes", maxSessionBytes)
	}
	ss.registerSecrets(&snap)

	tmp, err := os.CreateTemp(dir, ".session-*.tmp")
	if err != nil {
		return fmt.Errorf("driver: create session temp file: %w", err)
	}
	tmpName := tmp.Name()
	// Best-effort cleanup; after a successful rename tmpName no
	// longer exists and Remove is a no-op error we ignore.
	defer os.Remove(tmpName)
	if err := restrictPath(tmpName, false); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("driver: write session snapshot: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("driver: fsync session snapshot: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("driver: close session snapshot: %w", err)
	}
	if err := os.Rename(tmpName, filepath.Join(dir, "session.json")); err != nil {
		return fmt.Errorf("driver: rename session snapshot: %w", err)
	}
	if err := restrictPath(filepath.Join(dir, "session.json"), false); err != nil {
		return err
	}
	return syncDir(dir)
}

// Load reads the snapshot for (provider, accountID, taskID). A
// missing snapshot returns an error wrapping fs.ErrNotExist. Before
// opening anything it verifies that every directory in the chain is
// owner-restricted (0700 / owner-only DACL) and the snapshot file is
// 0600 / owner-only, failing closed on mismatch: a pre-planted or
// loosened tree (installer-created, chmodded by another tool,
// restored from backup) is never read, so a planted session.json in
// a world-writable tree cannot fixate a session (review-t41 M1,
// PLAN N12). The file is size-capped and strictly decoded (unknown
// fields and trailing data are rejected). Loaded secret values are
// registered with the redactor before the snapshot is returned.
func (ss *SessionStore) Load(provider, accountID, taskID string) (*SessionSnapshot, error) {
	dir, err := ss.taskDir(provider, accountID, taskID)
	if err != nil {
		return nil, err
	}
	if err := checkNoSymlinkComponents(ss.baseDir, dir); err != nil {
		return nil, err
	}
	if err := verifyRestrictedChain(ss.baseDir, dir); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "session.json")
	if info, err := os.Lstat(path); err != nil {
		return nil, err // wraps fs.ErrNotExist when absent
	} else if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("driver: session snapshot is not a regular file")
	}
	if err := verifyPathRestricted(path, false); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSessionBytes+1))
	if err != nil {
		return nil, fmt.Errorf("driver: read session snapshot: %w", err)
	}
	if len(data) > maxSessionBytes {
		return nil, fmt.Errorf("driver: session snapshot exceeds %d bytes", maxSessionBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var snap SessionSnapshot
	if err := dec.Decode(&snap); err != nil {
		return nil, fmt.Errorf("driver: decode session snapshot: %w", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("driver: trailing data in session snapshot")
	}
	ss.registerSecrets(&snap)
	return &snap, nil
}

// NewProfileDir creates (or reuses) the dedicated 0700 browser
// profile directory for (provider, accountID, taskID) and returns
// its path, for use as Chromium's --user-data-dir (Chrome 136+
// requires a non-default profile for remote debugging).
func (ss *SessionStore) NewProfileDir(provider, accountID, taskID string) (string, error) {
	dir, err := ss.taskDir(provider, accountID, taskID)
	if err != nil {
		return "", err
	}
	profile := filepath.Join(dir, "profile")
	if err := ss.ensureDir(profile); err != nil {
		return "", err
	}
	return profile, nil
}

// CleanupTask removes the whole task directory (snapshot and
// profile). It is idempotent: a missing task directory is not an
// error. A symlinked task directory is refused, never followed into
// a recursive delete.
func (ss *SessionStore) CleanupTask(provider, accountID, taskID string) error {
	dir, err := ss.taskDir(provider, accountID, taskID)
	if err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("driver: refusing to clean up non-directory session path")
	}
	if err := checkNoSymlinkComponents(ss.baseDir, filepath.Dir(dir)); err != nil {
		return err
	}
	return os.RemoveAll(dir)
}

func (ss *SessionStore) registerSecrets(snap *SessionSnapshot) {
	if ss.redactor == nil || snap == nil {
		return
	}
	for _, c := range snap.Cookies {
		ss.redactor.RegisterSecret(c.Value)
	}
	for _, kv := range snap.OriginLS {
		for _, v := range kv {
			ss.redactor.RegisterSecret(v)
		}
	}
}

// taskDir validates the three IDs and joins them under the base
// directory. IDs must be single safe path components, so no ID can
// escape the store root.
func (ss *SessionStore) taskDir(provider, accountID, taskID string) (string, error) {
	for _, id := range []string{provider, accountID, taskID} {
		if !validSessionID(id) {
			return "", fmt.Errorf("%w: %q", ErrInvalidSessionID, id)
		}
	}
	return filepath.Join(ss.baseDir, provider, accountID, taskID), nil
}

func validSessionID(id string) bool {
	if id == "" || len(id) > 128 || id == "." || id == ".." {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case i > 0 && (c == '.' || c == '_' || c == '-'):
		default:
			return false
		}
	}
	return true
}

// ensureDir creates dir and any missing ancestors down from the
// store base (or the filesystem root for the base itself), each
// restricted to the owner, refusing symlinked or non-directory
// components.
func (ss *SessionStore) ensureDir(dir string) error {
	// Collect the chain from dir up to (and including) the base dir
	// when dir is inside it; for the base itself, just the base.
	var chain []string
	cur := dir
	for {
		chain = append(chain, cur)
		if cur == ss.baseDir {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
		if !strings.HasPrefix(cur, ss.baseDir) && cur != ss.baseDir {
			// dir is not under baseDir (only possible for the base
			// itself, handled above); stop at dir.
			chain = []string{dir}
			break
		}
	}
	for i := len(chain) - 1; i >= 0; i-- {
		path := chain[i]
		info, err := os.Lstat(path)
		switch {
		case err == nil:
			if info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
				return fmt.Errorf("driver: session path component is not a directory: %s", path)
			}
		case errors.Is(err, fs.ErrNotExist):
			if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
				return fmt.Errorf("driver: create session directory: %w", err)
			}
			// Re-check after creation: a racing creator must not
			// have planted a symlink.
			info, err := os.Lstat(path)
			if err != nil {
				return err
			}
			if info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
				return fmt.Errorf("driver: session path component is not a directory: %s", path)
			}
		default:
			return err
		}
		if err := restrictPath(path, true); err != nil {
			return err
		}
	}
	return nil
}

// chainPaths lists every component of dir from base down to dir
// itself, base first.
func chainPaths(base, dir string) ([]string, error) {
	rel, err := filepath.Rel(base, dir)
	if err != nil || strings.HasPrefix(rel, "..") {
		return nil, fmt.Errorf("driver: session path escapes store root")
	}
	paths := []string{base}
	if rel != "." {
		cur := base
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			cur = filepath.Join(cur, part)
			paths = append(paths, cur)
		}
	}
	return paths, nil
}

// checkNoSymlinkComponents verifies every component of dir from base
// down exists as a real directory (not a symlink) before a read or
// recursive delete trusts the path.
func checkNoSymlinkComponents(base, dir string) error {
	paths, err := chainPaths(base, dir)
	if err != nil {
		return err
	}
	for _, cur := range paths {
		info, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("driver: session path component is not a directory: %s", cur)
		}
	}
	return nil
}

// verifyRestrictedChain verifies every component of dir from base
// down is owner-restricted (0700 on Unix, owner-only DACL on
// Windows), failing closed on the first mismatch. Load runs it
// before reading; SaveAtomic/NewProfileDir instead repair the chain
// via ensureDir/restrictPath before writing.
func verifyRestrictedChain(base, dir string) error {
	paths, err := chainPaths(base, dir)
	if err != nil {
		return err
	}
	for _, cur := range paths {
		if err := verifyPathRestricted(cur, true); err != nil {
			return err
		}
	}
	return nil
}

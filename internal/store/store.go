// Package store is the coordinator's encapsulated SQLite store
// (PLAN.md Rev 7, T1.1; B18). It is the only package that imports
// database/sql or modernc.org/sqlite (archtest-enforced), and it
// exposes no raw *sql.DB or *sql.Conn: every read and write goes
// through a typed Store method added by T1.2/T1.3a1/T1.3a2/T1.3b,
// so no unfenced path to the database exists by construction.
//
// Durability: WAL journal with synchronous=FULL on the writer pool
// (one connection, BEGIN IMMEDIATE via _txlock=immediate). Pi write
// volume is low, and losing a committed once-step intent, consumed
// delete permit, or lease generation bump to a power cut would
// violate safety invariants, so FULL fsync-on-commit wins over
// throughput. The reader pool (four connections) runs query_only=1,
// so a bug in a read path cannot mutate state. All timestamps are
// INTEGER Unix milliseconds UTC (*_ms, N1).
package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"slot-sniper/internal/domain"
	"slot-sniper/internal/obs"

	_ "modernc.org/sqlite"
)

// ClockSyncChecker reports whether the coordinator's wall clock is
// synchronized (NTP) well enough to trust for lease expiry math
// (O3). The production implementation (adjtimex on Linux) lands with
// the coordinator assembly; tests inject fakes. A nil checker passed
// to Open means "no checker wired" and is stored as-is; lease code
// (T1.2) decides how to fail closed on it.
type ClockSyncChecker interface {
	IsSynchronized() (bool, error)
}

// TTLConfig carries the coordinator-configured lifetimes wired from
// CoordConfig (R5-5). Zero fields take the 5-minute defaults in
// Open; negative fields are rejected.
type TTLConfig struct {
	ApprovalTTL      time.Duration
	TokenTTL         time.Duration
	BudgetReserveTTL time.Duration
}

const defaultTTL = 5 * time.Minute

// IdemMeta carries request-level idempotency metadata into mutating
// store methods so in-tx executor authz, replay lookup, and the
// state write compose inside ONE BEGIN IMMEDIATE tx (R4-6, R5-6 —
// zero nested tx). Cacheable is false on lease grants and token
// endpoints, which must never insert into idempotency_keys: a
// replayed lease grant would hand back a stale remaining-TTL.
type IdemMeta struct {
	PrincipalID string // NodeID for executors, Principal.ID for owner/agent
	Endpoint    string // exact route pattern, e.g. "POST /v1/runs/complete"
	Key         string // Idempotency-Key header
	RequestHash string // sha256Hex(Endpoint + "\n" + rawBodyBytes)
	Cacheable   bool
}

// IdemReplay reports whether a mutating call was served from
// idempotency_keys instead of executing. ResponseJSON is the exact
// stored response body, identical to the RPC payload.
type IdemReplay struct {
	Replayed     bool
	ResponseCode int
	ResponseJSON []byte
}

// ErrIdempotencyConflict is returned when an idempotency key is
// reused with a different request hash (HTTP 409 at the RPC layer).
var ErrIdempotencyConflict = errors.New("store: idempotency key reused with different request")

// ErrMigrationChecksum is returned by Open when a migration recorded
// in the database does not match the embedded file's sha256, or the
// database records a migration this binary does not embed. Either
// way the schema on disk is not the schema this code was written
// against, so Open fails closed.
var ErrMigrationChecksum = errors.New("store: migration checksum mismatch")

// Store is the encapsulated coordinator database. The zero value is
// unusable; construct with Open.
type Store struct {
	writer *sql.DB // MaxOpenConns=1, _txlock=immediate, synchronous=FULL
	reader *sql.DB // MaxOpenConns=4, query_only=1

	dbPath    string
	clk       domain.Clock
	mono      domain.MonotonicClock
	clockSync ClockSyncChecker
	retCfg    domain.RetentionConfig
	ttlCfg    TTLConfig
	metrics   *obs.Metrics // may be nil; obs methods are nil-safe

	// processStartMono is the monotonic reading at Open, for the O3
	// restart grace: after a coordinator restart, leases granted
	// before the restart get a grace window measured from here
	// rather than trusting wall-clock expiry across the reboot.
	processStartMono time.Duration

	mu     sync.Mutex
	closed bool

	// Gates/flows G1 state: route config (defaults until coord
	// wiring sets owner config), human-stage availability, dual-
	// clock episode anchors, and RAM-only mailbox answer values
	// (never persisted; wiped on delivery/close/restart).
	gateMu         sync.Mutex
	gateRoutes     []domain.GateRoute
	humanSurface   bool
	humanChannel   bool
	episodeAnchors map[string]gateAnchor
	gateAnswers    map[string]domain.GateSecretValue
	// G2 mailbox RAM: criteria, rejected hashes, attempts.
	mailboxCriteria map[string]domain.MailboxCriteria
	mailboxRejected map[string]map[string]bool
	mailboxAttempts map[string]int
	// G3 challenge RAM: observation ring, pending actions,
	// advisory claims, event sequence for WaitGate cursor.
	challengeObs     map[string][]byte
	challengeActions map[string]*pendingChallengeAction
	challengeClaimed map[string]bool
	gateEventSeq     map[string]int64
	gateEventKind    map[string]string
}

// Open creates or opens the coordinator database at dbPath, applies
// any pending embedded migrations, and returns a ready Store.
//
// dbPath must name a file in a dedicated directory: Open creates the
// parent directory 0700 if missing and refuses a pre-existing parent
// that is group- or other-accessible, rather than silently chmod'ing
// a directory it does not own (e.g. $HOME or /tmp). The database
// file itself is created/tightened to 0600. The -wal/-shm sidecars
// live inside the 0700 directory and are tightened to 0600
// best-effort after migration.
//
// retCfg zero fields take domain defaults (ApplyRetentionDefaults)
// and the result must Validate. ttlCfg zero fields default to 5m.
// clk and mono must be non-nil; clockSync and metrics may be nil.
func Open(ctx context.Context, dbPath string, clk domain.Clock, mono domain.MonotonicClock, clockSync ClockSyncChecker, retCfg domain.RetentionConfig, ttlCfg TTLConfig, metrics *obs.Metrics) (*Store, error) {
	if dbPath == "" {
		return nil, errors.New("store: dbPath must be non-empty")
	}
	if clk == nil {
		return nil, errors.New("store: clk must be non-nil")
	}
	if mono == nil {
		return nil, errors.New("store: mono must be non-nil")
	}
	domain.ApplyRetentionDefaults(&retCfg)
	if err := retCfg.Validate(); err != nil {
		return nil, fmt.Errorf("store: retention config: %w", err)
	}
	ttlCfg, err := normalizeTTLConfig(ttlCfg)
	if err != nil {
		return nil, err
	}

	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("store: resolve dbPath: %w", err)
	}
	if err := prepareDBFile(absPath); err != nil {
		return nil, err
	}

	s := &Store{
		dbPath:           absPath,
		clk:              clk,
		mono:             mono,
		clockSync:        clockSync,
		retCfg:           retCfg,
		ttlCfg:           ttlCfg,
		metrics:          metrics,
		processStartMono: mono.NowMono(),
		gateRoutes:       domain.DefaultGateRoutes(),
		episodeAnchors:   make(map[string]gateAnchor),
		gateAnswers:      make(map[string]domain.GateSecretValue),
	}

	writer, err := sql.Open("sqlite", writerDSN(absPath))
	if err != nil {
		return nil, fmt.Errorf("store: open writer pool: %w", err)
	}
	writer.SetMaxOpenConns(1)
	writer.SetMaxIdleConns(1)
	s.writer = writer

	if err := writer.PingContext(ctx); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("store: ping writer: %w", err)
	}
	if err := s.migrate(ctx); err != nil {
		_ = writer.Close()
		return nil, err
	}

	reader, err := sql.Open("sqlite", readerDSN(absPath))
	if err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("store: open reader pool: %w", err)
	}
	reader.SetMaxOpenConns(4)
	reader.SetMaxIdleConns(4)
	s.reader = reader
	if err := reader.PingContext(ctx); err != nil {
		_ = reader.Close()
		_ = writer.Close()
		return nil, fmt.Errorf("store: ping reader: %w", err)
	}

	// The DB file was pre-created 0600; SQLite may have created the
	// WAL sidecars with umask defaults. They sit inside a 0700
	// directory, but tighten anyway where present.
	for _, suffix := range []string{"-wal", "-shm"} {
		_ = os.Chmod(absPath+suffix, 0o600)
	}
	// Migration may have been the first write; re-assert 0600 in case
	// SQLite replaced the pre-created file (it does not normally).
	if err := os.Chmod(absPath, 0o600); err != nil {
		_ = reader.Close()
		_ = writer.Close()
		return nil, fmt.Errorf("store: chmod db file: %w", err)
	}
	// G1 restart fate (F13): synchronous in-hold gate episodes
	// whose RAM state vanished are cancelled coord_restart;
	// owner-class async episodes persist.
	if err := s.CancelOpenGatesOnStartup(ctx); err != nil {
		_ = reader.Close()
		_ = writer.Close()
		return nil, err
	}
	return s, nil
}

func normalizeTTLConfig(cfg TTLConfig) (TTLConfig, error) {
	for _, f := range []struct {
		name string
		val  *time.Duration
	}{
		{"ApprovalTTL", &cfg.ApprovalTTL},
		{"TokenTTL", &cfg.TokenTTL},
		{"BudgetReserveTTL", &cfg.BudgetReserveTTL},
	} {
		if *f.val < 0 {
			return TTLConfig{}, fmt.Errorf("store: TTLConfig.%s must be non-negative", f.name)
		}
		if *f.val == 0 {
			*f.val = defaultTTL
		}
	}
	return cfg, nil
}

// prepareDBFile ensures the parent directory exists at 0700 and the
// database file exists at 0600 before SQLite opens it, so the file
// never exists with looser permissions even briefly.
func prepareDBFile(absPath string) error {
	dir := filepath.Dir(absPath)
	info, err := os.Stat(dir)
	switch {
	case err == nil:
		if !info.IsDir() {
			return fmt.Errorf("store: db parent %s is not a directory", dir)
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			return fmt.Errorf("store: db parent dir %s has mode %04o, want 0700 (dedicated coordinator data dir)", dir, perm)
		}
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("store: create db parent dir: %w", err)
		}
		// MkdirAll's perm is umask-masked; assert exactly 0700 on the
		// leaf directory we own.
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("store: chmod db parent dir: %w", err)
		}
	default:
		return fmt.Errorf("store: stat db parent dir: %w", err)
	}

	f, err := os.OpenFile(absPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("store: create db file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("store: close db file: %w", err)
	}
	if err := os.Chmod(absPath, 0o600); err != nil {
		return fmt.Errorf("store: chmod db file: %w", err)
	}
	return nil
}

// Exact DSNs from PLAN.md T1.1 (B18, N1, N5, N14). Pragmas ride the
// DSN so every pooled connection — including ones database/sql
// opens later under load — gets them; a one-off PRAGMA exec on a
// single connection would silently not apply to its replacements.
func writerDSN(absPath string) string {
	return "file:" + escapeDSNPath(absPath) +
		"?_txlock=immediate" +
		"&_pragma=journal_mode(WAL)" +
		"&_pragma=busy_timeout(5000)" +
		"&_pragma=foreign_keys(ON)" +
		"&_pragma=synchronous(FULL)"
}

func readerDSN(absPath string) string {
	return "file:" + escapeDSNPath(absPath) +
		"?_pragma=journal_mode(WAL)" +
		"&_pragma=busy_timeout(5000)" +
		"&_pragma=foreign_keys(ON)" +
		"&_pragma=query_only(1)"
}

// escapeDSNPath percent-escapes the characters that would break DSN
// query parsing if they appeared in a filesystem path.
func escapeDSNPath(p string) string {
	return strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(p)
}

// Close closes both pools. It is idempotent. In-flight transactions
// are the caller's responsibility to drain first; database/sql
// waits for connections in use to be returned before closing them.
func (s *Store) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	var errs []error
	if s.reader != nil {
		if err := s.reader.Close(); err != nil {
			errs = append(errs, fmt.Errorf("store: close reader: %w", err))
		}
	}
	if s.writer != nil {
		if err := s.writer.Close(); err != nil {
			errs = append(errs, fmt.Errorf("store: close writer: %w", err))
		}
	}
	return errors.Join(errs...)
}

// BackupInto writes a consistent online copy of the database to
// destPath via SQLite VACUUM INTO and chmods it 0600. It copies the
// SQLite database only — tsnet_state_dir (node private key, N13) is
// a separate directory and is never included. destPath must not
// already exist; its parent is created 0700 if missing. On failure
// any partial destination file is removed.
func (s *Store) BackupInto(ctx context.Context, destPath string) error {
	if destPath == "" {
		return errors.New("store: backup destPath must be non-empty")
	}
	absDest, err := filepath.Abs(destPath)
	if err != nil {
		return fmt.Errorf("store: resolve backup destPath: %w", err)
	}
	if absDest == s.dbPath {
		return errors.New("store: backup destPath must differ from the live database")
	}
	if _, err := os.Stat(absDest); err == nil {
		return fmt.Errorf("store: backup destination %s already exists", absDest)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("store: stat backup destination: %w", err)
	}
	dir := filepath.Dir(absDest)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("store: create backup parent dir: %w", err)
	}

	start := time.Now()
	// VACUUM INTO takes a filename expression; a quoted literal with
	// '' escaping is exact for any local path and cannot be turned
	// into a second statement. It must run outside a transaction,
	// which the size-1 writer pool guarantees here.
	quoted := "'" + strings.ReplaceAll(absDest, "'", "''") + "'"
	if _, err := s.writer.ExecContext(ctx, "VACUUM INTO "+quoted); err != nil {
		_ = os.Remove(absDest)
		return fmt.Errorf("store: vacuum into backup: %w", err)
	}
	if err := os.Chmod(absDest, 0o600); err != nil {
		_ = os.Remove(absDest)
		return fmt.Errorf("store: chmod backup: %w", err)
	}
	s.metrics.ObserveSQLiteWrite("backup", time.Since(start))
	return nil
}

// nowMS is the coordinator wall clock as stored INTEGER Unix ms.
func (s *Store) nowMS() int64 {
	return domain.UnixMilliUTC(s.clk.Now())
}

// writeTx runs fn inside one BEGIN IMMEDIATE transaction on the
// size-1 writer pool and commits iff fn returns nil.
//
// Cancellation (N5): if ctx is cancelled mid-transaction, fn's
// queries fail and we roll back. Rollback itself takes no context
// in database/sql, so a cancelled ctx cannot abort it; if rollback
// nevertheless fails (dead connection), the connection is discarded
// via driver.ErrBadConn instead of returning to the pool, so the
// single writer connection can never wedge holding an open
// transaction. The next writeTx gets a fresh connection.
func (s *Store) writeTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	return s.writeTxNamed(ctx, "", fn)
}

// writeTxNamed is writeTx with a fixed-cardinality metrics op label
// ("" records nothing). Mutating Store methods pass their op name so
// synchronous=FULL write latency is measurable per operation (R4).
func (s *Store) writeTxNamed(ctx context.Context, op string, fn func(tx *sql.Tx) error) error {
	start := time.Now()
	conn, err := s.writer.Conn(ctx)
	if err != nil {
		return fmt.Errorf("store: acquire writer conn: %w", err)
	}
	defer func() { _ = conn.Close() }()

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin immediate tx: %w", err)
	}

	if fnErr := fn(tx); fnErr != nil {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			// Discard the connection: returning it to the size-1 pool
			// with a possibly-open transaction would wedge every
			// future writer behind busy_timeout.
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
			return errors.Join(fnErr, fmt.Errorf("store: rollback tx: %w", rbErr))
		}
		return fnErr
	}
	if err := tx.Commit(); err != nil {
		// A failed commit leaves the tx done from database/sql's
		// perspective; attempt rollback to release any driver state,
		// discarding the conn if even that fails.
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
		return fmt.Errorf("store: commit tx: %w", err)
	}
	if op != "" {
		s.metrics.ObserveSQLiteWrite(op, time.Since(start))
	}
	return nil
}

// writeTxIdempotent is the package-internal composition helper every
// mutating Store method routes through (R4-6, R5-6). Inside ONE
// BEGIN IMMEDIATE tx it:
//
//  1. runs authzCheck(tx), which re-reads executors(status,
//     accounts_json) for executor principals — a revoked or narrowed
//     executor gets 403 even on an idempotent replay, never a cached
//     success. authzCheck may be nil for owner-only methods whose
//     authorization is fully decided by middleware.
//  2. if idem is cacheable, looks up idempotency_keys: a request-hash
//     mismatch is ErrIdempotencyConflict (409); a match unmarshals
//     response_json directly into T and returns BEFORE mutate runs,
//     so replay never re-checks state preconditions that may have
//     legitimately changed since the original call.
//  3. otherwise runs mutate(tx), marshals its value to JSON, and —
//     if cacheable — inserts the idempotency_keys row in the same
//     tx, so the state write and its replay record commit or roll
//     back together. There is no window where the mutation landed
//     but a retry would re-execute it.
//
// Non-cacheable calls (lease grants, token issuance) skip steps 2–3's
// key handling entirely and never insert a row.
func writeTxIdempotent[T any](s *Store, ctx context.Context, idem *IdemMeta, authzCheck func(tx *sql.Tx) error, mutate func(tx *sql.Tx) (int, T, error)) (T, IdemReplay, error) {
	var zero T
	if idem != nil && idem.Cacheable {
		if idem.PrincipalID == "" || idem.Endpoint == "" || idem.Key == "" || idem.RequestHash == "" {
			return zero, IdemReplay{}, errors.New("store: cacheable IdemMeta requires PrincipalID, Endpoint, Key, and RequestHash")
		}
	}

	var (
		result T
		replay IdemReplay
	)
	err := s.writeTx(ctx, func(tx *sql.Tx) error {
		if authzCheck != nil {
			if err := authzCheck(tx); err != nil {
				return err
			}
		}
		if idem != nil && idem.Cacheable {
			var storedHash, storedJSON string
			var storedCode int
			err := tx.QueryRowContext(ctx,
				`SELECT request_hash, response_code, response_json
				   FROM idempotency_keys
				  WHERE principal_id = ? AND endpoint = ? AND idem_key = ?`,
				idem.PrincipalID, idem.Endpoint, idem.Key,
			).Scan(&storedHash, &storedCode, &storedJSON)
			switch {
			case err == nil:
				if storedHash != idem.RequestHash {
					return fmt.Errorf("%w: %s", ErrIdempotencyConflict, idem.Endpoint)
				}
				var val T
				if err := json.Unmarshal([]byte(storedJSON), &val); err != nil {
					return fmt.Errorf("store: unmarshal idempotent replay for %s: %w", idem.Endpoint, err)
				}
				result = val
				replay = IdemReplay{Replayed: true, ResponseCode: storedCode, ResponseJSON: []byte(storedJSON)}
				return nil
			case errors.Is(err, sql.ErrNoRows):
				// First execution; fall through to mutate.
			default:
				return fmt.Errorf("store: lookup idempotency key: %w", err)
			}
		}

		code, val, err := mutate(tx)
		if err != nil {
			return err
		}
		body, err := json.Marshal(val)
		if err != nil {
			return fmt.Errorf("store: marshal mutation response: %w", err)
		}
		if idem != nil && idem.Cacheable {
			now := s.nowMS()
			expires := now + int64(s.retCfg.IdempotencyHours)*int64(time.Hour/time.Millisecond)
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO idempotency_keys
				   (principal_id, endpoint, idem_key, request_hash, response_code, response_json, created_at_ms, expires_at_ms)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				idem.PrincipalID, idem.Endpoint, idem.Key, idem.RequestHash,
				code, string(body), now, expires,
			); err != nil {
				return fmt.Errorf("store: insert idempotency key: %w", err)
			}
		}
		result = val
		replay = IdemReplay{Replayed: false, ResponseCode: code, ResponseJSON: body}
		return nil
	})
	if err != nil {
		return zero, IdemReplay{}, err
	}
	return result, replay, nil
}

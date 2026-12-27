package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Embedded forward-only migrations (PLAN.md Rev 7, T1.1). Files are
// named NNNN_<name>.sql and applied in version order, each in its
// own BEGIN IMMEDIATE transaction together with its
// schema_migrations row, so a crash mid-migration leaves either the
// old schema or the new one, never a half-applied file with a
// recorded version. There are no down migrations: schema changes
// ship as new files, and Open refuses a database whose recorded
// checksums differ from the embedded files (tampered or
// version-skewed), failing closed instead of running against an
// unknown schema.
//
//go:embed migrations/*.sql
var migrationsFS embed.FS

type migration struct {
	version int
	name    string // file name, e.g. 0001_init.sql
	body    string
	sha256  string // hex sha256 of body
}

// loadMigrations parses and validates the embedded migration set:
// NNNN_ prefix, unique versions, contiguous from 1. A gap means a
// file was deleted or misnamed, which must fail loudly at startup
// rather than silently skip schema.
func loadMigrations() ([]migration, error) {
	entries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		return nil, fmt.Errorf("store: read embedded migrations: %w", err)
	}
	var migs []migration
	seen := make(map[int]string)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		prefix, _, ok := strings.Cut(entry.Name(), "_")
		if !ok {
			return nil, fmt.Errorf("store: migration %q lacks NNNN_ prefix", entry.Name())
		}
		version, err := strconv.Atoi(prefix)
		if err != nil || version <= 0 {
			return nil, fmt.Errorf("store: migration %q has invalid version prefix", entry.Name())
		}
		if prev, dup := seen[version]; dup {
			return nil, fmt.Errorf("store: duplicate migration version %d (%s, %s)", version, prev, entry.Name())
		}
		seen[version] = entry.Name()

		body, err := migrationsFS.ReadFile(path.Join("migrations", entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("store: read migration %s: %w", entry.Name(), err)
		}
		sum := sha256.Sum256(body)
		migs = append(migs, migration{
			version: version,
			name:    entry.Name(),
			body:    string(body),
			sha256:  hex.EncodeToString(sum[:]),
		})
	}
	if len(migs) == 0 {
		return nil, fmt.Errorf("store: no embedded migrations")
	}
	sort.Slice(migs, func(i, j int) bool { return migs[i].version < migs[j].version })
	for i, mig := range migs {
		if mig.version != i+1 {
			return nil, fmt.Errorf("store: migration versions must be contiguous from 1, got %d at position %d", mig.version, i+1)
		}
	}
	return migs, nil
}

// migrate brings the database schema up to the embedded set. It runs
// on the writer pool before the reader pool opens, so readers never
// observe a partially migrated schema.
func (s *Store) migrate(ctx context.Context) error {
	migs, err := loadMigrations()
	if err != nil {
		return err
	}

	// schema_migrations must exist before we can ask what is applied;
	// 0001_init.sql also declares it (IF NOT EXISTS) so the schema is
	// self-describing when dumped.
	if _, err := s.writer.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version       INTEGER PRIMARY KEY,
		sha256        TEXT NOT NULL,
		applied_at_ms INTEGER NOT NULL
	)`); err != nil {
		return fmt.Errorf("store: ensure schema_migrations: %w", err)
	}

	applied, err := s.appliedMigrations(ctx)
	if err != nil {
		return err
	}
	embedded := make(map[int]migration, len(migs))
	for _, mig := range migs {
		embedded[mig.version] = mig
	}
	for version, sha := range applied {
		mig, ok := embedded[version]
		if !ok {
			return fmt.Errorf("%w: database records migration %d, binary embeds up to %d",
				ErrMigrationChecksum, version, migs[len(migs)-1].version)
		}
		if sha != mig.sha256 {
			return fmt.Errorf("%w: migration %s recorded sha256 %s, embedded %s",
				ErrMigrationChecksum, mig.name, sha, mig.sha256)
		}
	}

	for _, mig := range migs {
		if _, done := applied[mig.version]; done {
			continue
		}
		start := time.Now()
		mig := mig
		err := s.writeTx(ctx, func(tx *sql.Tx) error {
			// The modernc driver executes a multi-statement script in
			// one Exec; DDL is transactional in SQLite, so the whole
			// file plus its schema_migrations row commit atomically.
			if _, err := tx.ExecContext(ctx, mig.body); err != nil {
				return fmt.Errorf("store: apply migration %s: %w", mig.name, err)
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO schema_migrations (version, sha256, applied_at_ms) VALUES (?, ?, ?)`,
				mig.version, mig.sha256, s.nowMS(),
			); err != nil {
				return fmt.Errorf("store: record migration %s: %w", mig.name, err)
			}
			return nil
		})
		if err != nil {
			return err
		}
		s.metrics.ObserveSQLiteWrite("migrate", time.Since(start))
	}
	return nil
}

func (s *Store) appliedMigrations(ctx context.Context) (map[int]string, error) {
	rows, err := s.writer.QueryContext(ctx, `SELECT version, sha256 FROM schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("store: read schema_migrations: %w", err)
	}
	defer func() { _ = rows.Close() }()

	applied := make(map[int]string)
	for rows.Next() {
		var version int
		var sha string
		if err := rows.Scan(&version, &sha); err != nil {
			return nil, fmt.Errorf("store: scan schema_migrations: %w", err)
		}
		applied[version] = sha
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: read schema_migrations: %w", err)
	}
	return applied, nil
}

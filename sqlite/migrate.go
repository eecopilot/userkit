package sqlite

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"sort"
	"strings"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Open opens (creating if necessary) a SQLite database at path, enables the
// pragmas userkit relies on (foreign keys + WAL), and applies the embedded
// migrations. Use path ":memory:" for an ephemeral database, or pass a full
// "file:...?..." DSN if you need custom parameters. The returned *sql.DB is
// owned by the caller and must be closed.
func Open(ctx context.Context, path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", buildDSN(path))
	if err != nil {
		return nil, err
	}
	if err := Migrate(ctx, db); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// buildDSN turns a plain file path (or ":memory:") into a modernc.org/sqlite
// DSN with userkit's required pragmas. If the caller already passed a
// "file:"-scheme DSN, its own query parameters are preserved and the pragmas
// are appended.
func buildDSN(path string) string {
	// _pragma args are honoured by modernc.org/sqlite and apply to every
	// pooled connection, which matters for foreign_keys enforcement.
	const pragmas = "_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"

	if strings.HasPrefix(path, "file:") {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		return path + sep + pragmas
	}
	return fmt.Sprintf("file:%s?%s", path, pragmas)
}

// Migrate applies the embedded SQLite migrations to db in filename order. It is
// idempotent: every migration uses CREATE TABLE IF NOT EXISTS / ON CONFLICT DO
// NOTHING, so re-running it is safe.
func Migrate(ctx context.Context, db *sql.DB) error {
	entries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		return err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		names = append(names, entry.Name())
	}
	sort.Strings(names)

	for _, name := range names {
		content, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return err
		}
		if _, err := db.ExecContext(ctx, string(content)); err != nil {
			return fmt.Errorf("sqlite: apply migration %s: %w", name, err)
		}
	}
	return nil
}

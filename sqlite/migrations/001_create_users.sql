-- SQLite schema for userkit. IDs are generated in Go (UUID) and passed in on
-- insert; timestamps are stored as RFC3339 text so scanning into time.Time is
-- consistent across drivers.
CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY,
	email TEXT NULL,
	username TEXT NULL,
	full_name TEXT NOT NULL DEFAULT '',
	password_hash TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'enabled',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	CONSTRAINT users_email_or_username_check CHECK (
		NULLIF(email, '') IS NOT NULL OR NULLIF(username, '') IS NOT NULL
	),
	CONSTRAINT users_status_check CHECK (status IN ('enabled', 'disabled'))
);

CREATE UNIQUE INDEX IF NOT EXISTS users_email_unique_idx
	ON users (lower(email))
	WHERE email IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS users_username_unique_idx
	ON users (lower(username))
	WHERE username IS NOT NULL;

CREATE INDEX IF NOT EXISTS users_created_at_idx
	ON users (created_at DESC, id DESC);

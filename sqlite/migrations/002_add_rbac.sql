CREATE TABLE IF NOT EXISTS roles (
	name TEXT PRIMARY KEY,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS permissions (
	name TEXT PRIMARY KEY,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS role_permissions (
	role_name TEXT NOT NULL REFERENCES roles(name) ON DELETE CASCADE,
	permission_name TEXT NOT NULL REFERENCES permissions(name) ON DELETE CASCADE,
	created_at TEXT NOT NULL,
	PRIMARY KEY (role_name, permission_name)
);

CREATE TABLE IF NOT EXISTS user_roles (
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	role_name TEXT NOT NULL REFERENCES roles(name) ON DELETE CASCADE,
	created_at TEXT NOT NULL,
	PRIMARY KEY (user_id, role_name)
);

CREATE INDEX IF NOT EXISTS user_roles_role_name_idx
	ON user_roles (role_name);

INSERT INTO roles (name, created_at, updated_at)
VALUES
	('super_admin', '1970-01-01T00:00:00Z', '1970-01-01T00:00:00Z'),
	('user_admin', '1970-01-01T00:00:00Z', '1970-01-01T00:00:00Z'),
	('viewer', '1970-01-01T00:00:00Z', '1970-01-01T00:00:00Z'),
	('user', '1970-01-01T00:00:00Z', '1970-01-01T00:00:00Z')
ON CONFLICT (name) DO NOTHING;

INSERT INTO permissions (name, created_at, updated_at)
VALUES
	('user:read', '1970-01-01T00:00:00Z', '1970-01-01T00:00:00Z'),
	('user:list', '1970-01-01T00:00:00Z', '1970-01-01T00:00:00Z'),
	('user:update:self', '1970-01-01T00:00:00Z', '1970-01-01T00:00:00Z'),
	('user:update:any', '1970-01-01T00:00:00Z', '1970-01-01T00:00:00Z'),
	('user:disable', '1970-01-01T00:00:00Z', '1970-01-01T00:00:00Z'),
	('user:enable', '1970-01-01T00:00:00Z', '1970-01-01T00:00:00Z'),
	('user:reset_password', '1970-01-01T00:00:00Z', '1970-01-01T00:00:00Z'),
	('role:assign', '1970-01-01T00:00:00Z', '1970-01-01T00:00:00Z')
ON CONFLICT (name) DO NOTHING;

INSERT INTO role_permissions (role_name, permission_name, created_at)
VALUES
	('super_admin', 'user:read', '1970-01-01T00:00:00Z'),
	('super_admin', 'user:list', '1970-01-01T00:00:00Z'),
	('super_admin', 'user:update:self', '1970-01-01T00:00:00Z'),
	('super_admin', 'user:update:any', '1970-01-01T00:00:00Z'),
	('super_admin', 'user:disable', '1970-01-01T00:00:00Z'),
	('super_admin', 'user:enable', '1970-01-01T00:00:00Z'),
	('super_admin', 'user:reset_password', '1970-01-01T00:00:00Z'),
	('super_admin', 'role:assign', '1970-01-01T00:00:00Z'),
	('user_admin', 'user:read', '1970-01-01T00:00:00Z'),
	('user_admin', 'user:list', '1970-01-01T00:00:00Z'),
	('user_admin', 'user:update:self', '1970-01-01T00:00:00Z'),
	('user_admin', 'user:update:any', '1970-01-01T00:00:00Z'),
	('user_admin', 'user:disable', '1970-01-01T00:00:00Z'),
	('user_admin', 'user:enable', '1970-01-01T00:00:00Z'),
	('user_admin', 'user:reset_password', '1970-01-01T00:00:00Z'),
	('viewer', 'user:read', '1970-01-01T00:00:00Z'),
	('viewer', 'user:list', '1970-01-01T00:00:00Z'),
	('user', 'user:update:self', '1970-01-01T00:00:00Z')
ON CONFLICT (role_name, permission_name) DO NOTHING;

// Package sqlite provides a userkit.Repository backed by SQLite. It targets the
// pure-Go modernc.org/sqlite driver (registered as "sqlite"), so it builds
// without cgo. It mirrors the postgres package but adapts the SQL to SQLite:
// placeholders are "?", UUIDs and timestamps are generated in Go, and
// timestamps are stored as RFC3339 text.
package sqlite

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/eecopilot/userkit"
)

// timeLayout is the on-disk representation for all timestamp columns. RFC3339
// in UTC sorts correctly lexicographically, which keeps ORDER BY created_at
// consistent with the postgres implementation.
const timeLayout = time.RFC3339Nano

type Repository struct {
	db    *sql.DB
	clock func() time.Time
}

// New returns a Repository backed by db. db must point at a SQLite database
// whose schema has been migrated (see Migrate or migrations/sqlite).
func New(db *sql.DB) *Repository {
	return &Repository{db: db, clock: func() time.Time { return time.Now().UTC() }}
}

func (r *Repository) now() string {
	return r.clock().UTC().Format(timeLayout)
}

func (r *Repository) CreateUser(ctx context.Context, input userkit.CreateUserInput) (userkit.UserRecord, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return userkit.UserRecord{}, err
	}
	defer tx.Rollback()

	id, err := newUUID()
	if err != nil {
		return userkit.UserRecord{}, err
	}
	now := r.now()

	const createQuery = `
		INSERT INTO users (id, email, username, full_name, password_hash, status, created_at, updated_at)
		VALUES (?, NULLIF(?, ''), NULLIF(?, ''), ?, ?, 'enabled', ?, ?)
		RETURNING id, COALESCE(email, ''), COALESCE(username, ''), full_name, status, created_at, updated_at, password_hash
	`
	record, err := scanRecord(tx.QueryRowContext(ctx, createQuery, id, input.Email, input.Username, input.FullName, input.PasswordHash, now, now))
	if err != nil {
		return userkit.UserRecord{}, mapError(err)
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO user_roles (user_id, role_name, created_at)
		VALUES (?, ?, ?)
		ON CONFLICT (user_id, role_name) DO NOTHING
	`, record.ID, userkit.RoleUser, now); err != nil {
		return userkit.UserRecord{}, mapError(err)
	}

	roles, err := loadUserRoles(ctx, tx, record.ID)
	if err != nil {
		return userkit.UserRecord{}, mapError(err)
	}
	record.Roles = roles

	if err := tx.Commit(); err != nil {
		return userkit.UserRecord{}, err
	}
	return record, nil
}

func (r *Repository) GetUserByID(ctx context.Context, id string) (userkit.UserRecord, error) {
	const query = `
		SELECT id, COALESCE(email, ''), COALESCE(username, ''), full_name, status, created_at, updated_at, password_hash
		FROM users
		WHERE id = ?
	`
	record, err := scanRecord(r.db.QueryRowContext(ctx, query, id))
	if err != nil {
		return userkit.UserRecord{}, mapError(err)
	}
	record.Roles, err = loadUserRoles(ctx, r.db, record.ID)
	if err != nil {
		return userkit.UserRecord{}, mapError(err)
	}
	return record, nil
}

func (r *Repository) GetUserByEmail(ctx context.Context, email string) (userkit.UserRecord, error) {
	const query = `
		SELECT id, COALESCE(email, ''), COALESCE(username, ''), full_name, status, created_at, updated_at, password_hash
		FROM users
		WHERE lower(email) = lower(?)
	`
	record, err := scanRecord(r.db.QueryRowContext(ctx, query, email))
	if err != nil {
		return userkit.UserRecord{}, mapError(err)
	}
	record.Roles, err = loadUserRoles(ctx, r.db, record.ID)
	if err != nil {
		return userkit.UserRecord{}, mapError(err)
	}
	return record, nil
}

func (r *Repository) GetUserByUsername(ctx context.Context, username string) (userkit.UserRecord, error) {
	const query = `
		SELECT id, COALESCE(email, ''), COALESCE(username, ''), full_name, status, created_at, updated_at, password_hash
		FROM users
		WHERE lower(username) = lower(?)
	`
	record, err := scanRecord(r.db.QueryRowContext(ctx, query, username))
	if err != nil {
		return userkit.UserRecord{}, mapError(err)
	}
	record.Roles, err = loadUserRoles(ctx, r.db, record.ID)
	if err != nil {
		return userkit.UserRecord{}, mapError(err)
	}
	return record, nil
}

func (r *Repository) ListUsers(ctx context.Context, input userkit.ListUsersInput) ([]userkit.UserRecord, error) {
	const query = `
		SELECT id, COALESCE(email, ''), COALESCE(username, ''), full_name, status, created_at, updated_at, password_hash
		FROM users
		ORDER BY created_at DESC, id DESC
		LIMIT ? OFFSET ?
	`
	rows, err := r.db.QueryContext(ctx, query, input.Limit, input.Offset)
	if err != nil {
		return nil, mapError(err)
	}
	defer rows.Close()

	var records []userkit.UserRecord
	for rows.Next() {
		record, err := scanRecord(rows)
		if err != nil {
			return nil, mapError(err)
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	if err := rows.Close(); err != nil {
		return nil, mapError(err)
	}

	rolesByUserID, err := loadUserRolesForUsers(ctx, r.db, records)
	if err != nil {
		return nil, mapError(err)
	}
	for i := range records {
		records[i].Roles = rolesByUserID[records[i].ID]
		if records[i].Roles == nil {
			records[i].Roles = []userkit.RoleName{}
		}
	}
	return records, nil
}

func (r *Repository) UpdateUser(ctx context.Context, id string, input userkit.UpdateUserInput) (userkit.UserRecord, error) {
	const query = `
		UPDATE users
		SET
			email = CASE WHEN ? THEN NULLIF(?, '') ELSE email END,
			username = CASE WHEN ? THEN NULLIF(?, '') ELSE username END,
			full_name = CASE WHEN ? THEN ? ELSE full_name END,
			updated_at = ?
		WHERE id = ?
		RETURNING id, COALESCE(email, ''), COALESCE(username, ''), full_name, status, created_at, updated_at, password_hash
	`
	emailSet, email := ptrArg(input.Email)
	usernameSet, username := ptrArg(input.Username)
	fullNameSet, fullName := ptrArg(input.FullName)

	record, err := scanRecord(r.db.QueryRowContext(ctx, query, emailSet, email, usernameSet, username, fullNameSet, fullName, r.now(), id))
	if err != nil {
		return userkit.UserRecord{}, mapError(err)
	}
	record.Roles, err = loadUserRoles(ctx, r.db, record.ID)
	if err != nil {
		return userkit.UserRecord{}, mapError(err)
	}
	return record, nil
}

func (r *Repository) SetUserStatus(ctx context.Context, id string, status userkit.UserStatus) (userkit.UserRecord, error) {
	const query = `
		UPDATE users
		SET status = ?, updated_at = ?
		WHERE id = ?
		RETURNING id, COALESCE(email, ''), COALESCE(username, ''), full_name, status, created_at, updated_at, password_hash
	`
	record, err := scanRecord(r.db.QueryRowContext(ctx, query, status, r.now(), id))
	if err != nil {
		return userkit.UserRecord{}, mapError(err)
	}
	record.Roles, err = loadUserRoles(ctx, r.db, record.ID)
	if err != nil {
		return userkit.UserRecord{}, mapError(err)
	}
	return record, nil
}

func (r *Repository) UpdatePasswordHash(ctx context.Context, id string, passwordHash string) (userkit.UserRecord, error) {
	const query = `
		UPDATE users
		SET password_hash = ?, updated_at = ?
		WHERE id = ?
		RETURNING id, COALESCE(email, ''), COALESCE(username, ''), full_name, status, created_at, updated_at, password_hash
	`
	record, err := scanRecord(r.db.QueryRowContext(ctx, query, passwordHash, r.now(), id))
	if err != nil {
		return userkit.UserRecord{}, mapError(err)
	}
	record.Roles, err = loadUserRoles(ctx, r.db, record.ID)
	if err != nil {
		return userkit.UserRecord{}, mapError(err)
	}
	return record, nil
}

func (r *Repository) GetUserRoles(ctx context.Context, id string) ([]userkit.RoleName, error) {
	return loadUserRoles(ctx, r.db, id)
}

func (r *Repository) GetUserPermissions(ctx context.Context, id string) ([]userkit.Permission, error) {
	const query = `
		SELECT DISTINCT rp.permission_name
		FROM user_roles ur
		JOIN role_permissions rp ON rp.role_name = ur.role_name
		WHERE ur.user_id = ?
		ORDER BY rp.permission_name
	`
	rows, err := r.db.QueryContext(ctx, query, id)
	if err != nil {
		return nil, mapError(err)
	}
	defer rows.Close()

	var permissions []userkit.Permission
	for rows.Next() {
		var permission userkit.Permission
		if err := rows.Scan(&permission); err != nil {
			return nil, mapError(err)
		}
		permissions = append(permissions, permission)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return permissions, nil
}

func (r *Repository) ListRoles(ctx context.Context) ([]userkit.Role, error) {
	const query = `
		SELECT r.name, r.created_at, r.updated_at, rp.permission_name
		FROM roles r
		LEFT JOIN role_permissions rp ON rp.role_name = r.name
		ORDER BY r.name, rp.permission_name
	`
	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, mapError(err)
	}
	defer rows.Close()

	rolesByName := make(map[userkit.RoleName]*userkit.Role)
	var ordered []userkit.RoleName
	for rows.Next() {
		var (
			name       userkit.RoleName
			createdAt  sql.NullString
			updatedAt  sql.NullString
			permission sql.NullString
		)
		if err := rows.Scan(&name, &createdAt, &updatedAt, &permission); err != nil {
			return nil, mapError(err)
		}
		role, ok := rolesByName[name]
		if !ok {
			role = &userkit.Role{
				Name:      name,
				CreatedAt: parseTime(createdAt.String),
				UpdatedAt: parseTime(updatedAt.String),
			}
			rolesByName[name] = role
			ordered = append(ordered, name)
		}
		if permission.Valid {
			role.Permissions = append(role.Permissions, userkit.Permission(permission.String))
		}
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}

	roles := make([]userkit.Role, 0, len(ordered))
	for _, name := range ordered {
		role := *rolesByName[name]
		roles = append(roles, role)
	}
	return roles, nil
}

func (r *Repository) ListPermissions(ctx context.Context) ([]userkit.Permission, error) {
	const query = `
		SELECT name
		FROM permissions
		ORDER BY name
	`
	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, mapError(err)
	}
	defer rows.Close()

	var permissions []userkit.Permission
	for rows.Next() {
		var permission userkit.Permission
		if err := rows.Scan(&permission); err != nil {
			return nil, mapError(err)
		}
		permissions = append(permissions, permission)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return permissions, nil
}

func (r *Repository) AssignRole(ctx context.Context, userID string, role userkit.RoleName) error {
	const query = `
		INSERT INTO user_roles (user_id, role_name, created_at)
		VALUES (?, ?, ?)
		ON CONFLICT (user_id, role_name) DO NOTHING
	`
	if _, err := r.db.ExecContext(ctx, query, userID, role, r.now()); err != nil {
		return mapError(err)
	}
	return nil
}

func (r *Repository) RemoveRole(ctx context.Context, userID string, role userkit.RoleName) error {
	const query = `
		DELETE FROM user_roles
		WHERE user_id = ? AND role_name = ?
	`
	result, err := r.db.ExecContext(ctx, query, userID, role)
	if err != nil {
		return mapError(err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return userkit.ErrNotFound
	}
	return nil
}

func (r *Repository) CreateRole(ctx context.Context, role userkit.Role) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	now := r.now()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO roles (name, created_at, updated_at)
		VALUES (?, ?, ?)
	`, role.Name, now, now); err != nil {
		return mapError(err)
	}

	if err := addRolePermissions(ctx, tx, role.Name, role.Permissions, now); err != nil {
		return mapError(err)
	}

	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

func (r *Repository) AddRolePermissions(ctx context.Context, role userkit.RoleName, permissions []userkit.Permission) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if err := addRolePermissions(ctx, tx, role, permissions, r.now()); err != nil {
		return mapError(err)
	}

	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

func (r *Repository) RemoveRolePermission(ctx context.Context, role userkit.RoleName, permission userkit.Permission) error {
	const query = `
		DELETE FROM role_permissions
		WHERE role_name = ? AND permission_name = ?
	`
	result, err := r.db.ExecContext(ctx, query, role, permission)
	if err != nil {
		return mapError(err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return userkit.ErrNotFound
	}
	return nil
}

type scanner interface {
	Scan(dest ...any) error
}

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func scanRecord(row scanner) (userkit.UserRecord, error) {
	var (
		record    userkit.UserRecord
		createdAt string
		updatedAt string
	)
	if err := row.Scan(
		&record.ID,
		&record.Email,
		&record.Username,
		&record.FullName,
		&record.Status,
		&createdAt,
		&updatedAt,
		&record.PasswordHash,
	); err != nil {
		return userkit.UserRecord{}, err
	}
	record.CreatedAt = parseTime(createdAt)
	record.UpdatedAt = parseTime(updatedAt)
	return record, nil
}

func parseTime(value string) time.Time {
	if value == "" {
		return time.Time{}
	}
	if t, err := time.Parse(timeLayout, value); err == nil {
		return t.UTC()
	}
	// Fall back to RFC3339 (no sub-second) for hand-written seed rows.
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

func ptrArg(value *string) (bool, string) {
	if value == nil {
		return false, ""
	}
	return true, *value
}

func loadUserRoles(ctx context.Context, db queryer, userID string) ([]userkit.RoleName, error) {
	const query = `
		SELECT role_name
		FROM user_roles
		WHERE user_id = ?
		ORDER BY role_name
	`
	rows, err := db.QueryContext(ctx, query, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var roles []userkit.RoleName
	for rows.Next() {
		var role userkit.RoleName
		if err := rows.Scan(&role); err != nil {
			return nil, err
		}
		roles = append(roles, role)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if roles == nil {
		return []userkit.RoleName{}, nil
	}
	slices.Sort(roles)
	return roles, nil
}

func loadUserRolesForUsers(ctx context.Context, db queryer, records []userkit.UserRecord) (map[string][]userkit.RoleName, error) {
	rolesByUserID := make(map[string][]userkit.RoleName, len(records))
	if len(records) == 0 {
		return rolesByUserID, nil
	}

	args := make([]any, 0, len(records))
	placeholders := make([]string, 0, len(records))
	for _, record := range records {
		args = append(args, record.ID)
		placeholders = append(placeholders, "?")
		rolesByUserID[record.ID] = []userkit.RoleName{}
	}

	query := `
		SELECT user_id, role_name
		FROM user_roles
		WHERE user_id IN (` + strings.Join(placeholders, ", ") + `)
		ORDER BY user_id, role_name
	`
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			userID string
			role   userkit.RoleName
		)
		if err := rows.Scan(&userID, &role); err != nil {
			return nil, err
		}
		rolesByUserID[userID] = append(rolesByUserID[userID], role)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for userID := range rolesByUserID {
		slices.Sort(rolesByUserID[userID])
	}
	return rolesByUserID, nil
}

func addRolePermissions(ctx context.Context, db execer, role userkit.RoleName, permissions []userkit.Permission, now string) error {
	for _, permission := range permissions {
		if permission == "" {
			continue
		}
		if _, err := db.ExecContext(ctx, `
			INSERT INTO permissions (name, created_at, updated_at)
			VALUES (?, ?, ?)
			ON CONFLICT (name) DO NOTHING
		`, permission, now, now); err != nil {
			return err
		}
		if _, err := db.ExecContext(ctx, `
			INSERT INTO role_permissions (role_name, permission_name, created_at)
			VALUES (?, ?, ?)
			ON CONFLICT (role_name, permission_name) DO NOTHING
		`, role, permission, now); err != nil {
			return err
		}
	}
	return nil
}

func mapError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return userkit.ErrNotFound
	}

	msg := err.Error()
	switch {
	case strings.Contains(msg, "UNIQUE constraint failed"),
		strings.Contains(msg, "PRIMARY KEY constraint failed"):
		return fmt.Errorf("%w: %s", userkit.ErrConflict, msg)
	case strings.Contains(msg, "CHECK constraint failed"):
		return fmt.Errorf("%w: %s", userkit.ErrInvalidInput, msg)
	}
	return err
}

// newUUID returns a random RFC 4122 version 4 UUID. It avoids an external
// dependency by drawing from crypto/rand directly.
func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

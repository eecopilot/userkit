package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/eecopilot/userkit"
	"github.com/jackc/pgx/v5/pgconn"
)

type Repository struct {
	db *sql.DB
}

func New(db *sql.DB) *Repository {
	return &Repository{db: db}
}

func (r *Repository) CreateUser(ctx context.Context, input userkit.CreateUserInput) (userkit.UserRecord, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return userkit.UserRecord{}, err
	}
	defer tx.Rollback()

	const createQuery = `
		INSERT INTO users (email, username, full_name, password_hash)
		VALUES (NULLIF($1, ''), NULLIF($2, ''), $3, $4)
		RETURNING id::text, COALESCE(email, ''), COALESCE(username, ''), full_name, status, created_at, updated_at, password_hash
	`
	record, err := scanRecord(tx.QueryRowContext(ctx, createQuery, input.Email, input.Username, input.FullName, input.PasswordHash))
	if err != nil {
		return userkit.UserRecord{}, mapError(err)
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO user_roles (user_id, role_name)
		VALUES ($1::uuid, $2)
		ON CONFLICT (user_id, role_name) DO NOTHING
	`, record.ID, userkit.RoleUser); err != nil {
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
		SELECT id::text, COALESCE(email, ''), COALESCE(username, ''), full_name, status, created_at, updated_at, password_hash
		FROM users
		WHERE id = $1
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
		SELECT id::text, COALESCE(email, ''), COALESCE(username, ''), full_name, status, created_at, updated_at, password_hash
		FROM users
		WHERE lower(email) = lower($1)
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
		SELECT id::text, COALESCE(email, ''), COALESCE(username, ''), full_name, status, created_at, updated_at, password_hash
		FROM users
		WHERE lower(username) = lower($1)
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
		SELECT id::text, COALESCE(email, ''), COALESCE(username, ''), full_name, status, created_at, updated_at, password_hash
		FROM users
		ORDER BY created_at DESC, id DESC
		LIMIT $1 OFFSET $2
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
			email = CASE WHEN $2::boolean THEN NULLIF($3, '') ELSE email END,
			username = CASE WHEN $4::boolean THEN NULLIF($5, '') ELSE username END,
			full_name = CASE WHEN $6::boolean THEN $7 ELSE full_name END,
			updated_at = now()
		WHERE id = $1
		RETURNING id::text, COALESCE(email, ''), COALESCE(username, ''), full_name, status, created_at, updated_at, password_hash
	`
	emailSet, email := ptrArg(input.Email)
	usernameSet, username := ptrArg(input.Username)
	fullNameSet, fullName := ptrArg(input.FullName)

	record, err := scanRecord(r.db.QueryRowContext(ctx, query, id, emailSet, email, usernameSet, username, fullNameSet, fullName))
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
		SET status = $2, updated_at = now()
		WHERE id = $1
		RETURNING id::text, COALESCE(email, ''), COALESCE(username, ''), full_name, status, created_at, updated_at, password_hash
	`
	record, err := scanRecord(r.db.QueryRowContext(ctx, query, id, status))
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
		SET password_hash = $2, updated_at = now()
		WHERE id = $1
		RETURNING id::text, COALESCE(email, ''), COALESCE(username, ''), full_name, status, created_at, updated_at, password_hash
	`
	record, err := scanRecord(r.db.QueryRowContext(ctx, query, id, passwordHash))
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
		WHERE ur.user_id = $1::uuid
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
			createdAt  sql.NullTime
			updatedAt  sql.NullTime
			permission sql.NullString
		)
		if err := rows.Scan(&name, &createdAt, &updatedAt, &permission); err != nil {
			return nil, mapError(err)
		}
		role, ok := rolesByName[name]
		if !ok {
			role = &userkit.Role{
				Name:      name,
				CreatedAt: createdAt.Time,
				UpdatedAt: updatedAt.Time,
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
		INSERT INTO user_roles (user_id, role_name)
		VALUES ($1::uuid, $2)
		ON CONFLICT (user_id, role_name) DO NOTHING
	`
	if _, err := r.db.ExecContext(ctx, query, userID, role); err != nil {
		return mapError(err)
	}
	return nil
}

func (r *Repository) RemoveRole(ctx context.Context, userID string, role userkit.RoleName) error {
	const query = `
		DELETE FROM user_roles
		WHERE user_id = $1::uuid AND role_name = $2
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

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO roles (name)
		VALUES ($1)
	`, role.Name); err != nil {
		return mapError(err)
	}

	if err := addRolePermissions(ctx, tx, role.Name, role.Permissions); err != nil {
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

	if err := addRolePermissions(ctx, tx, role, permissions); err != nil {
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
		WHERE role_name = $1 AND permission_name = $2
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
	var record userkit.UserRecord
	if err := row.Scan(
		&record.ID,
		&record.Email,
		&record.Username,
		&record.FullName,
		&record.Status,
		&record.CreatedAt,
		&record.UpdatedAt,
		&record.PasswordHash,
	); err != nil {
		return userkit.UserRecord{}, err
	}
	return record, nil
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
		WHERE user_id = $1::uuid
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
	for i, record := range records {
		args = append(args, record.ID)
		placeholders = append(placeholders, fmt.Sprintf("$%d::uuid", i+1))
		rolesByUserID[record.ID] = []userkit.RoleName{}
	}

	query := `
		SELECT user_id::text, role_name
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

func addRolePermissions(ctx context.Context, db execer, role userkit.RoleName, permissions []userkit.Permission) error {
	for _, permission := range permissions {
		if permission == "" {
			continue
		}
		if _, err := db.ExecContext(ctx, `
			INSERT INTO permissions (name)
			VALUES ($1)
			ON CONFLICT (name) DO NOTHING
		`, permission); err != nil {
			return err
		}
		if _, err := db.ExecContext(ctx, `
			INSERT INTO role_permissions (role_name, permission_name)
			VALUES ($1, $2)
			ON CONFLICT (role_name, permission_name) DO NOTHING
		`, role, permission); err != nil {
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

	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			return fmt.Errorf("%w: %s", userkit.ErrConflict, pgErr.ConstraintName)
		case "23514":
			return fmt.Errorf("%w: %s", userkit.ErrInvalidInput, pgErr.ConstraintName)
		}
	}

	if strings.Contains(err.Error(), "duplicate key value") {
		return userkit.ErrConflict
	}
	return err
}

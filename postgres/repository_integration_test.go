//go:build integration

package postgres

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/eecopilot/userkit"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestRepositoryIntegration(t *testing.T) {
	dsn := os.Getenv("USERKIT_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("USERKIT_TEST_DATABASE_URL is not set")
	}

	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open() error = %v", err)
	}
	defer db.Close()

	migration, err := os.ReadFile("../migrations/001_create_users.sql")
	if err != nil {
		t.Fatalf("read migration: %v", err)
	}
	if _, err := db.Exec(string(migration)); err != nil {
		t.Fatalf("run migration: %v", err)
	}
	rbacMigration, err := os.ReadFile("../migrations/002_add_rbac.sql")
	if err != nil {
		t.Fatalf("read rbac migration: %v", err)
	}
	if _, err := db.Exec(string(rbacMigration)); err != nil {
		t.Fatalf("run rbac migration: %v", err)
	}
	if _, err := db.Exec("TRUNCATE user_roles, role_permissions, permissions, roles, users RESTART IDENTITY CASCADE"); err != nil {
		t.Fatalf("truncate users: %v", err)
	}
	if _, err := db.Exec(string(rbacMigration)); err != nil {
		t.Fatalf("rerun rbac migration seed: %v", err)
	}

	repo := New(db)
	ctx := context.Background()
	created, err := repo.CreateUser(ctx, userkit.CreateUserInput{
		Email:        "alice@example.com",
		Username:     "alice",
		FullName:     "Alice",
		PasswordHash: "hash",
	})
	if err != nil {
		t.Fatalf("CreateUser() error = %v", err)
	}
	if created.ID == "" || created.Status != userkit.UserStatusEnabled {
		t.Fatalf("unexpected created user: %#v", created)
	}
	if len(created.Roles) != 1 || created.Roles[0] != userkit.RoleUser {
		t.Fatalf("expected default user role, got %#v", created.Roles)
	}

	byEmail, err := repo.GetUserByEmail(ctx, "ALICE@example.com")
	if err != nil {
		t.Fatalf("GetUserByEmail() error = %v", err)
	}
	if byEmail.ID != created.ID {
		t.Fatalf("expected %q, got %q", created.ID, byEmail.ID)
	}

	updatedName := "Alice Updated"
	updated, err := repo.UpdateUser(ctx, created.ID, userkit.UpdateUserInput{FullName: &updatedName})
	if err != nil {
		t.Fatalf("UpdateUser() error = %v", err)
	}
	if updated.FullName != updatedName {
		t.Fatalf("expected updated full name, got %q", updated.FullName)
	}

	disabled, err := repo.SetUserStatus(ctx, created.ID, userkit.UserStatusDisabled)
	if err != nil {
		t.Fatalf("SetUserStatus() error = %v", err)
	}
	if disabled.Status != userkit.UserStatusDisabled {
		t.Fatalf("expected disabled, got %q", disabled.Status)
	}

	if _, err := repo.UpdatePasswordHash(ctx, created.ID, "new-hash"); err != nil {
		t.Fatalf("UpdatePasswordHash() error = %v", err)
	}

	users, err := repo.ListUsers(ctx, userkit.ListUsersInput{Limit: 10})
	if err != nil {
		t.Fatalf("ListUsers() error = %v", err)
	}
	if len(users) != 1 {
		t.Fatalf("expected 1 user, got %d", len(users))
	}

	_, err = repo.CreateUser(ctx, userkit.CreateUserInput{
		Email:        "ALICE@example.com",
		PasswordHash: "hash",
	})
	if !errors.Is(err, userkit.ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}

	_, err = repo.GetUserByUsername(ctx, "missing")
	if !errors.Is(err, userkit.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	roles, err := repo.GetUserRoles(ctx, created.ID)
	if err != nil {
		t.Fatalf("GetUserRoles() error = %v", err)
	}
	if len(roles) != 1 || roles[0] != userkit.RoleUser {
		t.Fatalf("expected user role, got %#v", roles)
	}

	permissions, err := repo.GetUserPermissions(ctx, created.ID)
	if err != nil {
		t.Fatalf("GetUserPermissions() error = %v", err)
	}
	if len(permissions) != 1 || permissions[0] != userkit.PermissionUserUpdateSelf {
		t.Fatalf("expected default user permissions, got %#v", permissions)
	}

	if err := repo.AssignRole(ctx, created.ID, userkit.RoleViewer); err != nil {
		t.Fatalf("AssignRole() error = %v", err)
	}
	roles, err = repo.GetUserRoles(ctx, created.ID)
	if err != nil {
		t.Fatalf("GetUserRoles() after assign error = %v", err)
	}
	if len(roles) != 2 {
		t.Fatalf("expected 2 roles after assign, got %#v", roles)
	}

	if err := repo.RemoveRole(ctx, created.ID, userkit.RoleViewer); err != nil {
		t.Fatalf("RemoveRole() error = %v", err)
	}
	roles, err = repo.GetUserRoles(ctx, created.ID)
	if err != nil {
		t.Fatalf("GetUserRoles() after remove error = %v", err)
	}
	if len(roles) != 1 || roles[0] != userkit.RoleUser {
		t.Fatalf("expected user role after remove, got %#v", roles)
	}

	availableRoles, err := repo.ListRoles(ctx)
	if err != nil {
		t.Fatalf("ListRoles() error = %v", err)
	}
	if len(availableRoles) < 4 {
		t.Fatalf("expected seeded roles, got %#v", availableRoles)
	}

	if !strings.Contains(string(migration), "users_email_unique_idx") {
		t.Fatalf("migration should include email unique index")
	}
}

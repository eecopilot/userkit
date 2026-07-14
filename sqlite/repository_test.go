package sqlite

import (
	"context"
	"errors"
	"testing"

	"github.com/eecopilot/userkit"
)

func newTestRepo(t *testing.T) *Repository {
	t.Helper()
	ctx := context.Background()
	// A shared-cache in-memory database keeps all pooled connections pointed at
	// the same schema for the lifetime of the test.
	db, err := Open(ctx, "file:userkit_test?mode=memory&cache=shared")
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return New(db)
}

func TestRepositoryLifecycle(t *testing.T) {
	repo := newTestRepo(t)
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
	if created.CreatedAt.IsZero() || created.UpdatedAt.IsZero() {
		t.Fatalf("expected timestamps to be set, got %#v", created)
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
}

func TestRepositoryRBAC(t *testing.T) {
	repo := newTestRepo(t)
	ctx := context.Background()

	created, err := repo.CreateUser(ctx, userkit.CreateUserInput{
		Username:     "bob",
		PasswordHash: "hash",
	})
	if err != nil {
		t.Fatalf("CreateUser() error = %v", err)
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

	if err := repo.CreateRole(ctx, userkit.Role{
		Name:        "report_admin",
		Permissions: []userkit.Permission{"report:view", "report:export"},
	}); err != nil {
		t.Fatalf("CreateRole() error = %v", err)
	}
	if err := repo.AddRolePermissions(ctx, "report_admin", []userkit.Permission{"report:delete"}); err != nil {
		t.Fatalf("AddRolePermissions() error = %v", err)
	}
	if err := repo.RemoveRolePermission(ctx, "report_admin", "report:export"); err != nil {
		t.Fatalf("RemoveRolePermission() error = %v", err)
	}

	perms, err := repo.ListPermissions(ctx)
	if err != nil {
		t.Fatalf("ListPermissions() error = %v", err)
	}
	if len(perms) == 0 {
		t.Fatalf("expected permissions, got none")
	}
}

package userkit

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestServiceRegisterLoginAndValidateToken(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestService(t, repo)

	result, err := svc.Register(context.Background(), RegisterInput{
		Email:    " Alice@Example.COM ",
		Username: "alice",
		Password: "password123",
		FullName: "Alice",
	})
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	if result.User.Email != "alice@example.com" {
		t.Fatalf("expected normalized email, got %q", result.User.Email)
	}
	if len(result.User.Roles) != 1 || result.User.Roles[0] != RoleUser {
		t.Fatalf("expected default user role, got %#v", result.User.Roles)
	}
	if result.User.ID == "" || result.Token == "" {
		t.Fatalf("expected id and token, got %#v", result)
	}
	if strings.Contains(result.Token, result.User.Email) {
		t.Fatalf("token should not contain email in plaintext")
	}

	login, err := svc.Login(context.Background(), LoginInput{
		Identifier: "alice@example.com",
		Password:   "password123",
	})
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if login.User.ID != result.User.ID {
		t.Fatalf("expected same user id, got %q", login.User.ID)
	}

	me, err := svc.ValidateToken(context.Background(), login.Token)
	if err != nil {
		t.Fatalf("ValidateToken() error = %v", err)
	}
	if me.ID != result.User.ID {
		t.Fatalf("expected token user %q, got %q", result.User.ID, me.ID)
	}
}

func TestServiceValidateTokenRequiresConfiguredAudience(t *testing.T) {
	repo := newFakeRepo()
	svc, err := NewService(repo, Config{
		JWTSecret:   "test-secret-for-userkit",
		JWTIssuer:   "test-issuer",
		JWTAudience: "app-a",
		BCryptCost:  bcrypt.MinCost,
	})
	if err != nil {
		t.Fatalf("NewService(app-a) error = %v", err)
	}

	result, err := svc.Register(context.Background(), RegisterInput{
		Username: "alice",
		Password: "password123",
	})
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}

	wrongAudience, err := NewService(repo, Config{
		JWTSecret:   "test-secret-for-userkit",
		JWTIssuer:   "test-issuer",
		JWTAudience: "app-b",
		BCryptCost:  bcrypt.MinCost,
	})
	if err != nil {
		t.Fatalf("NewService(app-b) error = %v", err)
	}
	if _, err := wrongAudience.ValidateToken(context.Background(), result.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for wrong audience, got %v", err)
	}
}

func TestServiceRejectsInvalidRegisterInput(t *testing.T) {
	svc := newTestService(t, newFakeRepo())

	_, err := svc.Register(context.Background(), RegisterInput{Password: "password123"})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}

	_, err = svc.Register(context.Background(), RegisterInput{Username: "bob", Password: "short"})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for short password, got %v", err)
	}
}

func TestServiceLoginDisabledUser(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestService(t, repo)

	result, err := svc.Register(context.Background(), RegisterInput{
		Username: "alice",
		Password: "password123",
	})
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	if _, err := svc.DisableUser(context.Background(), result.User.ID); err != nil {
		t.Fatalf("DisableUser() error = %v", err)
	}

	_, err = svc.Login(context.Background(), LoginInput{Identifier: "alice", Password: "password123"})
	if !errors.Is(err, ErrDisabledUser) {
		t.Fatalf("expected ErrDisabledUser on login, got %v", err)
	}

	_, err = svc.ValidateToken(context.Background(), result.Token)
	if !errors.Is(err, ErrDisabledUser) {
		t.Fatalf("expected ErrDisabledUser on token validation, got %v", err)
	}
}

func TestServiceUpdateProfileRequiresIdentifier(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestService(t, repo)

	result, err := svc.Register(context.Background(), RegisterInput{
		Username: "alice",
		Password: "password123",
	})
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}

	empty := ""
	_, err = svc.UpdateProfile(context.Background(), result.User.ID, UpdateProfileInput{Username: &empty})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
}

func TestServiceChangePassword(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestService(t, repo)

	result, err := svc.Register(context.Background(), RegisterInput{
		Username: "alice",
		Password: "password123",
	})
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}

	if _, err := svc.ChangePassword(context.Background(), ChangePasswordInput{
		UserID: result.User.ID, OldPassword: "wrong-pass", NewPassword: "newpass123",
	}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected invalid old password, got %v", err)
	}
	if _, err := svc.ChangePassword(context.Background(), ChangePasswordInput{
		UserID: result.User.ID, OldPassword: "password123", NewPassword: "password123",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected same-password rejection, got %v", err)
	}
	if _, err := svc.ChangePassword(context.Background(), ChangePasswordInput{
		UserID: result.User.ID, OldPassword: "password123", NewPassword: "short",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected short password rejection, got %v", err)
	}
	if _, err := svc.ChangePassword(context.Background(), ChangePasswordInput{
		UserID: result.User.ID, OldPassword: "password123", NewPassword: "newpass123",
	}); err != nil {
		t.Fatalf("ChangePassword() error = %v", err)
	}
	if _, err := svc.Login(context.Background(), LoginInput{Identifier: "alice", Password: "password123"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected old password to fail, got %v", err)
	}
	if _, err := svc.Login(context.Background(), LoginInput{Identifier: "alice", Password: "newpass123"}); err != nil {
		t.Fatalf("expected new password to work, got %v", err)
	}
}

func TestServiceResetPassword(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestService(t, repo)

	result, err := svc.Register(context.Background(), RegisterInput{
		Username: "alice",
		Password: "password123",
	})
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}

	if _, err := svc.ResetPassword(context.Background(), ResetPasswordInput{UserID: result.User.ID, NewPassword: "newpass123"}); err != nil {
		t.Fatalf("ResetPassword() error = %v", err)
	}
	if _, err := svc.Login(context.Background(), LoginInput{Identifier: "alice", Password: "password123"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected old password to fail, got %v", err)
	}
	if _, err := svc.Login(context.Background(), LoginInput{Identifier: "alice", Password: "newpass123"}); err != nil {
		t.Fatalf("expected new password to work, got %v", err)
	}
}

func TestServiceListUsersNormalizesPagination(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestService(t, repo)

	for _, username := range []string{"a", "b", "c"} {
		if _, err := svc.Register(context.Background(), RegisterInput{Username: username, Password: "password123"}); err != nil {
			t.Fatalf("Register(%q) error = %v", username, err)
		}
	}

	users, err := svc.ListUsers(context.Background(), ListUsersInput{Limit: -1, Offset: -10})
	if err != nil {
		t.Fatalf("ListUsers() error = %v", err)
	}
	if len(users) != 3 {
		t.Fatalf("expected 3 users, got %d", len(users))
	}
	if repo.lastListInput.Limit != defaultListLimit || repo.lastListInput.Offset != 0 {
		t.Fatalf("unexpected normalized pagination: %#v", repo.lastListInput)
	}
}

func TestServiceHasPermissionAndAssignRole(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestService(t, repo)

	result, err := svc.Register(context.Background(), RegisterInput{
		Username: "alice",
		Password: "password123",
	})
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}

	ok, err := svc.HasPermission(context.Background(), result.User.ID, PermissionUserUpdateSelf)
	if err != nil {
		t.Fatalf("HasPermission() error = %v", err)
	}
	if !ok {
		t.Fatalf("expected default user to have self update permission")
	}

	ok, err = svc.HasPermission(context.Background(), result.User.ID, PermissionUserList)
	if err != nil {
		t.Fatalf("HasPermission() error = %v", err)
	}
	if ok {
		t.Fatalf("expected default user to not have list permission")
	}

	if err := svc.AssignRole(context.Background(), AssignRoleInput{
		UserID: result.User.ID,
		Role:   RoleViewer,
	}); err != nil {
		t.Fatalf("AssignRole() error = %v", err)
	}

	ok, err = svc.HasPermission(context.Background(), result.User.ID, PermissionUserList)
	if err != nil {
		t.Fatalf("HasPermission() after assign error = %v", err)
	}
	if !ok {
		t.Fatalf("expected viewer role to grant list permission")
	}
}

func TestServiceRequireSelfOrPermission(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestService(t, repo)

	alice, err := svc.Register(context.Background(), RegisterInput{
		Username: "alice",
		Password: "password123",
	})
	if err != nil {
		t.Fatalf("Register(alice) error = %v", err)
	}
	bob, err := svc.Register(context.Background(), RegisterInput{
		Username: "bob",
		Password: "password123",
	})
	if err != nil {
		t.Fatalf("Register(bob) error = %v", err)
	}

	if err := svc.RequireSelfOrPermission(context.Background(), alice.User.ID, alice.User.ID, PermissionUserRead); err != nil {
		t.Fatalf("expected self read to be allowed, got %v", err)
	}

	if err := svc.RequireSelfOrPermission(context.Background(), alice.User.ID, bob.User.ID, PermissionUserRead); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected cross-user read to be forbidden, got %v", err)
	}

	if err := svc.AssignRole(context.Background(), AssignRoleInput{
		UserID: alice.User.ID,
		Role:   RoleViewer,
	}); err != nil {
		t.Fatalf("AssignRole(viewer) error = %v", err)
	}

	if err := svc.RequireSelfOrPermission(context.Background(), alice.User.ID, bob.User.ID, PermissionUserRead); err != nil {
		t.Fatalf("expected viewer role to allow read, got %v", err)
	}
}

func TestServiceRemoveRole(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestService(t, repo)

	result, err := svc.Register(context.Background(), RegisterInput{
		Username: "alice",
		Password: "password123",
	})
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}

	if err := svc.AssignRole(context.Background(), AssignRoleInput{
		UserID: result.User.ID,
		Role:   RoleViewer,
	}); err != nil {
		t.Fatalf("AssignRole() error = %v", err)
	}
	if err := svc.RemoveRole(context.Background(), RemoveRoleInput{
		UserID: result.User.ID,
		Role:   RoleViewer,
	}); err != nil {
		t.Fatalf("RemoveRole() error = %v", err)
	}

	ok, err := svc.HasPermission(context.Background(), result.User.ID, PermissionUserList)
	if err != nil {
		t.Fatalf("HasPermission() error = %v", err)
	}
	if ok {
		t.Fatalf("expected list permission to be removed with viewer role")
	}
}

func TestServiceRolePermissionMatrix(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestService(t, repo)

	result, err := svc.Register(context.Background(), RegisterInput{
		Username: "alice",
		Password: "password123",
	})
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}

	if err := svc.AssignRole(context.Background(), AssignRoleInput{
		UserID: result.User.ID,
		Role:   RoleViewer,
	}); err != nil {
		t.Fatalf("AssignRole(viewer) error = %v", err)
	}
	if err := svc.RequirePermission(context.Background(), result.User.ID, PermissionUserRead); err != nil {
		t.Fatalf("expected viewer to read users, got %v", err)
	}
	if err := svc.RequirePermission(context.Background(), result.User.ID, PermissionUserUpdateAny); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected viewer to be forbidden for update any, got %v", err)
	}

	if err := svc.AssignRole(context.Background(), AssignRoleInput{
		UserID: result.User.ID,
		Role:   RoleUserAdmin,
	}); err != nil {
		t.Fatalf("AssignRole(user_admin) error = %v", err)
	}
	if err := svc.RequirePermission(context.Background(), result.User.ID, PermissionUserDisable); err != nil {
		t.Fatalf("expected user_admin to disable users, got %v", err)
	}
	if err := svc.RequirePermission(context.Background(), result.User.ID, PermissionUserResetPassword); err != nil {
		t.Fatalf("expected user_admin to reset passwords, got %v", err)
	}
}

func TestServiceCreateRoleAndManagePermissions(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestService(t, repo)

	if err := svc.CreateRole(context.Background(), CreateRoleInput{
		Name: " auditor ",
		Permissions: []Permission{
			PermissionUserRead,
			" user:list ",
			PermissionUserRead,
		},
	}); err != nil {
		t.Fatalf("CreateRole() error = %v", err)
	}

	if err := svc.CreateRole(context.Background(), CreateRoleInput{Name: "auditor"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected duplicate role to return ErrConflict, got %v", err)
	}

	roles, err := svc.ListRoles(context.Background())
	if err != nil {
		t.Fatalf("ListRoles() error = %v", err)
	}
	var auditor Role
	for _, role := range roles {
		if role.Name == "auditor" {
			auditor = role
			break
		}
	}
	if auditor.Name == "" {
		t.Fatalf("expected auditor role to be listed")
	}
	if got := strings.Join(permissionsToStrings(auditor.Permissions), ","); got != "user:list,user:read" {
		t.Fatalf("expected normalized permissions, got %q", got)
	}

	result, err := svc.Register(context.Background(), RegisterInput{
		Username: "alice",
		Password: "password123",
	})
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	if err := svc.AssignRole(context.Background(), AssignRoleInput{
		UserID: result.User.ID,
		Role:   "auditor",
	}); err != nil {
		t.Fatalf("AssignRole(auditor) error = %v", err)
	}

	if err := svc.RequirePermission(context.Background(), result.User.ID, PermissionUserList); err != nil {
		t.Fatalf("expected custom role to grant list permission, got %v", err)
	}

	if err := svc.AddRolePermissions(context.Background(), AddRolePermissionsInput{
		Role:        "auditor",
		Permissions: []Permission{PermissionUserDisable},
	}); err != nil {
		t.Fatalf("AddRolePermissions() error = %v", err)
	}
	if err := svc.RequirePermission(context.Background(), result.User.ID, PermissionUserDisable); err != nil {
		t.Fatalf("expected added permission to apply immediately, got %v", err)
	}

	if err := svc.RemoveRolePermission(context.Background(), RemoveRolePermissionInput{
		Role:       "auditor",
		Permission: PermissionUserList,
	}); err != nil {
		t.Fatalf("RemoveRolePermission() error = %v", err)
	}
	if err := svc.RequirePermission(context.Background(), result.User.ID, PermissionUserList); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected removed permission to be forbidden, got %v", err)
	}
}

func TestServiceRejectsInvalidRoleAndPermissionNames(t *testing.T) {
	svc := newTestService(t, newFakeRepo())

	if err := svc.CreateRole(context.Background(), CreateRoleInput{Name: "Admin"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected invalid uppercase role, got %v", err)
	}
	if err := svc.CreateRole(context.Background(), CreateRoleInput{Name: "bad role"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected invalid role with space, got %v", err)
	}
	if err := svc.CreateRole(context.Background(), CreateRoleInput{
		Name:        "auditor",
		Permissions: []Permission{""},
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected empty permission to be invalid, got %v", err)
	}
	if err := svc.CreateRole(context.Background(), CreateRoleInput{
		Name:        "auditor",
		Permissions: []Permission{"user::read"},
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected invalid permission segment, got %v", err)
	}
	if err := svc.CreateRole(context.Background(), CreateRoleInput{
		Name:        "support-admin_1",
		Permissions: []Permission{"report:view"},
	}); err != nil {
		t.Fatalf("expected valid custom role and permission, got %v", err)
	}
}

func TestServiceListPermissions(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestService(t, repo)

	if err := svc.CreateRole(context.Background(), CreateRoleInput{
		Name:        "auditor",
		Permissions: []Permission{PermissionUserRead, PermissionUserRead, "report:view"},
	}); err != nil {
		t.Fatalf("CreateRole() error = %v", err)
	}

	permissions, err := svc.ListPermissions(context.Background())
	if err != nil {
		t.Fatalf("ListPermissions() error = %v", err)
	}

	got := strings.Join(permissionsToStrings(permissions), ",")
	want := "report:view,role:assign,user:disable,user:enable,user:list,user:read,user:reset_password,user:update:any,user:update:self"
	if got != want {
		t.Fatalf("unexpected permissions list:\nwant %q\n got %q", want, got)
	}
}

func TestServiceCanAccessUserUpdateRules(t *testing.T) {
	repo := newFakeRepo()
	svc := newTestService(t, repo)

	alice, err := svc.Register(context.Background(), RegisterInput{
		Username: "alice",
		Password: "password123",
	})
	if err != nil {
		t.Fatalf("Register(alice) error = %v", err)
	}
	bob, err := svc.Register(context.Background(), RegisterInput{
		Username: "bob",
		Password: "password123",
	})
	if err != nil {
		t.Fatalf("Register(bob) error = %v", err)
	}

	ok, err := svc.CanAccessUser(context.Background(), alice.User.ID, alice.User.ID, PermissionUserUpdateAny)
	if err != nil {
		t.Fatalf("CanAccessUser(self) error = %v", err)
	}
	if !ok {
		t.Fatalf("expected self update to be allowed")
	}

	ok, err = svc.CanAccessUser(context.Background(), alice.User.ID, bob.User.ID, PermissionUserUpdateAny)
	if err != nil {
		t.Fatalf("CanAccessUser(other) error = %v", err)
	}
	if ok {
		t.Fatalf("expected cross-user update to be denied for default user")
	}

	if err := svc.AssignRole(context.Background(), AssignRoleInput{
		UserID: alice.User.ID,
		Role:   RoleUserAdmin,
	}); err != nil {
		t.Fatalf("AssignRole(user_admin) error = %v", err)
	}

	ok, err = svc.CanAccessUser(context.Background(), alice.User.ID, bob.User.ID, PermissionUserUpdateAny)
	if err != nil {
		t.Fatalf("CanAccessUser(other) after user_admin error = %v", err)
	}
	if !ok {
		t.Fatalf("expected user_admin to update other users")
	}
}

func newTestService(t *testing.T, repo Repository) *Service {
	t.Helper()
	svc, err := NewService(repo, Config{
		JWTSecret:  "test-secret-for-userkit",
		JWTIssuer:  "test-issuer",
		TokenTTL:   time.Hour,
		BCryptCost: bcrypt.MinCost,
		Clock: func() time.Time {
			return time.Now().UTC()
		},
	})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	return svc
}

type fakeRepo struct {
	mu            sync.Mutex
	nextID        int
	users         map[string]UserRecord
	lastListInput ListUsersInput
	rolePerms     map[RoleName][]Permission
	roleMeta      map[RoleName]Role
}

func newFakeRepo() *fakeRepo {
	return &fakeRepo{
		nextID:    1,
		users:     make(map[string]UserRecord),
		rolePerms: defaultRolePermissionsForTests(),
		roleMeta:  defaultRolesForTests(),
	}
}

func (r *fakeRepo) CreateUser(_ context.Context, input CreateUserInput) (UserRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if input.Email != "" {
		if _, ok := r.findByEmailLocked(input.Email); ok {
			return UserRecord{}, ErrConflict
		}
	}
	if input.Username != "" {
		if _, ok := r.findByUsernameLocked(input.Username); ok {
			return UserRecord{}, ErrConflict
		}
	}

	now := time.Now().UTC()
	record := UserRecord{
		User: User{
			ID:        "user-" + strconvID(r.nextID),
			Email:     input.Email,
			Username:  input.Username,
			FullName:  input.FullName,
			Roles:     []RoleName{RoleUser},
			Status:    UserStatusEnabled,
			CreatedAt: now,
			UpdatedAt: now,
		},
		PasswordHash: input.PasswordHash,
	}
	r.nextID++
	r.users[record.ID] = record
	return record, nil
}

func (r *fakeRepo) GetUserByID(_ context.Context, id string) (UserRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	record, ok := r.users[id]
	if !ok {
		return UserRecord{}, ErrNotFound
	}
	return record, nil
}

func (r *fakeRepo) GetUserByEmail(_ context.Context, email string) (UserRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	record, ok := r.findByEmailLocked(email)
	if !ok {
		return UserRecord{}, ErrNotFound
	}
	return record, nil
}

func (r *fakeRepo) GetUserByUsername(_ context.Context, username string) (UserRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	record, ok := r.findByUsernameLocked(username)
	if !ok {
		return UserRecord{}, ErrNotFound
	}
	return record, nil
}

func (r *fakeRepo) ListUsers(_ context.Context, input ListUsersInput) ([]UserRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.lastListInput = input
	records := make([]UserRecord, 0, len(r.users))
	for _, record := range r.users {
		records = append(records, record)
	}
	sort.Slice(records, func(i, j int) bool {
		return records[i].ID < records[j].ID
	})
	if input.Offset >= len(records) {
		return nil, nil
	}
	end := input.Offset + input.Limit
	if end > len(records) {
		end = len(records)
	}
	return records[input.Offset:end], nil
}

func (r *fakeRepo) UpdateUser(_ context.Context, id string, input UpdateUserInput) (UserRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	record, ok := r.users[id]
	if !ok {
		return UserRecord{}, ErrNotFound
	}
	if input.Email != nil {
		if existing, ok := r.findByEmailLocked(*input.Email); ok && existing.ID != id {
			return UserRecord{}, ErrConflict
		}
		record.Email = *input.Email
	}
	if input.Username != nil {
		if existing, ok := r.findByUsernameLocked(*input.Username); ok && existing.ID != id {
			return UserRecord{}, ErrConflict
		}
		record.Username = *input.Username
	}
	if input.FullName != nil {
		record.FullName = *input.FullName
	}
	record.UpdatedAt = time.Now().UTC()
	r.users[id] = record
	return record, nil
}

func (r *fakeRepo) SetUserStatus(_ context.Context, id string, status UserStatus) (UserRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	record, ok := r.users[id]
	if !ok {
		return UserRecord{}, ErrNotFound
	}
	record.Status = status
	record.UpdatedAt = time.Now().UTC()
	r.users[id] = record
	return record, nil
}

func (r *fakeRepo) UpdatePasswordHash(_ context.Context, id string, passwordHash string) (UserRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	record, ok := r.users[id]
	if !ok {
		return UserRecord{}, ErrNotFound
	}
	record.PasswordHash = passwordHash
	record.UpdatedAt = time.Now().UTC()
	r.users[id] = record
	return record, nil
}

func (r *fakeRepo) GetUserRoles(_ context.Context, id string) ([]RoleName, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	record, ok := r.users[id]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]RoleName(nil), record.Roles...), nil
}

func (r *fakeRepo) GetUserPermissions(_ context.Context, id string) ([]Permission, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	record, ok := r.users[id]
	if !ok {
		return nil, ErrNotFound
	}

	seen := make(map[Permission]struct{})
	var permissions []Permission
	for _, role := range record.Roles {
		for _, permission := range r.rolePerms[role] {
			if _, ok := seen[permission]; ok {
				continue
			}
			seen[permission] = struct{}{}
			permissions = append(permissions, permission)
		}
	}
	sort.Slice(permissions, func(i, j int) bool {
		return permissions[i] < permissions[j]
	})
	return permissions, nil
}

func (r *fakeRepo) ListRoles(_ context.Context) ([]Role, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	names := make([]RoleName, 0, len(r.roleMeta))
	for name := range r.roleMeta {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		return names[i] < names[j]
	})

	roles := make([]Role, 0, len(names))
	for _, name := range names {
		role := r.roleMeta[name]
		role.Permissions = append([]Permission(nil), r.rolePerms[name]...)
		roles = append(roles, role)
	}
	return roles, nil
}

func (r *fakeRepo) ListPermissions(_ context.Context) ([]Permission, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	seen := make(map[Permission]struct{})
	var permissions []Permission
	for _, rolePermissions := range r.rolePerms {
		for _, permission := range rolePermissions {
			if _, ok := seen[permission]; ok {
				continue
			}
			seen[permission] = struct{}{}
			permissions = append(permissions, permission)
		}
	}
	sort.Slice(permissions, func(i, j int) bool {
		return permissions[i] < permissions[j]
	})
	return permissions, nil
}

func (r *fakeRepo) AssignRole(_ context.Context, userID string, role RoleName) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	record, ok := r.users[userID]
	if !ok {
		return ErrNotFound
	}
	if _, ok := r.roleMeta[role]; !ok {
		return ErrNotFound
	}
	for _, existing := range record.Roles {
		if existing == role {
			return nil
		}
	}
	record.Roles = append(record.Roles, role)
	sort.Slice(record.Roles, func(i, j int) bool {
		return record.Roles[i] < record.Roles[j]
	})
	r.users[userID] = record
	return nil
}

func (r *fakeRepo) RemoveRole(_ context.Context, userID string, role RoleName) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	record, ok := r.users[userID]
	if !ok {
		return ErrNotFound
	}
	index := -1
	for i, existing := range record.Roles {
		if existing == role {
			index = i
			break
		}
	}
	if index < 0 {
		return ErrNotFound
	}
	record.Roles = append(record.Roles[:index], record.Roles[index+1:]...)
	r.users[userID] = record
	return nil
}

func (r *fakeRepo) CreateRole(_ context.Context, role Role) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if role.Name == "" {
		return ErrInvalidInput
	}
	if _, ok := r.roleMeta[role.Name]; ok {
		return ErrConflict
	}
	now := time.Now().UTC()
	r.roleMeta[role.Name] = Role{
		Name:      role.Name,
		CreatedAt: now,
		UpdatedAt: now,
	}
	r.rolePerms[role.Name] = uniquePermissionsForTests(role.Permissions)
	return nil
}

func (r *fakeRepo) AddRolePermissions(_ context.Context, role RoleName, permissions []Permission) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	meta, ok := r.roleMeta[role]
	if !ok {
		return ErrNotFound
	}
	combined := append(append([]Permission(nil), r.rolePerms[role]...), permissions...)
	r.rolePerms[role] = uniquePermissionsForTests(combined)
	meta.UpdatedAt = time.Now().UTC()
	r.roleMeta[role] = meta
	return nil
}

func (r *fakeRepo) RemoveRolePermission(_ context.Context, role RoleName, permission Permission) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	meta, ok := r.roleMeta[role]
	if !ok {
		return ErrNotFound
	}
	current := r.rolePerms[role]
	index := -1
	for i, existing := range current {
		if existing == permission {
			index = i
			break
		}
	}
	if index < 0 {
		return ErrNotFound
	}
	r.rolePerms[role] = append(current[:index], current[index+1:]...)
	meta.UpdatedAt = time.Now().UTC()
	r.roleMeta[role] = meta
	return nil
}

func (r *fakeRepo) findByEmailLocked(email string) (UserRecord, bool) {
	for _, record := range r.users {
		if strings.EqualFold(record.Email, email) {
			return record, true
		}
	}
	return UserRecord{}, false
}

func (r *fakeRepo) findByUsernameLocked(username string) (UserRecord, bool) {
	for _, record := range r.users {
		if strings.EqualFold(record.Username, username) {
			return record, true
		}
	}
	return UserRecord{}, false
}

func strconvID(id int) string {
	const digits = "0123456789"
	if id == 0 {
		return "0"
	}
	var out []byte
	for id > 0 {
		out = append(out, digits[id%10])
		id /= 10
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

func defaultRolePermissionsForTests() map[RoleName][]Permission {
	return map[RoleName][]Permission{
		RoleSuperAdmin: {
			PermissionUserRead,
			PermissionUserList,
			PermissionUserUpdateSelf,
			PermissionUserUpdateAny,
			PermissionUserDisable,
			PermissionUserEnable,
			PermissionUserResetPassword,
			PermissionRoleAssign,
		},
		RoleUserAdmin: {
			PermissionUserRead,
			PermissionUserList,
			PermissionUserUpdateSelf,
			PermissionUserUpdateAny,
			PermissionUserDisable,
			PermissionUserEnable,
			PermissionUserResetPassword,
		},
		RoleViewer: {
			PermissionUserRead,
			PermissionUserList,
		},
		RoleUser: {
			PermissionUserUpdateSelf,
		},
	}
}

func permissionsToStrings(permissions []Permission) []string {
	out := make([]string, 0, len(permissions))
	for _, permission := range permissions {
		out = append(out, string(permission))
	}
	sort.Strings(out)
	return out
}

func uniquePermissionsForTests(in []Permission) []Permission {
	seen := make(map[Permission]struct{})
	out := make([]Permission, 0, len(in))
	for _, permission := range in {
		normalized := Permission(strings.TrimSpace(string(permission)))
		if normalized == "" {
			continue
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		out = append(out, normalized)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i] < out[j]
	})
	return out
}

func defaultRolesForTests() map[RoleName]Role {
	now := time.Now().UTC()
	return map[RoleName]Role{
		RoleSuperAdmin: {Name: RoleSuperAdmin, CreatedAt: now, UpdatedAt: now},
		RoleUserAdmin:  {Name: RoleUserAdmin, CreatedAt: now, UpdatedAt: now},
		RoleViewer:     {Name: RoleViewer, CreatedAt: now, UpdatedAt: now},
		RoleUser:       {Name: RoleUser, CreatedAt: now, UpdatedAt: now},
	}
}

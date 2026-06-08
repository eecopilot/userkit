package testrepo

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/eecopilot/userkit"
)

type Repository struct {
	mu        sync.Mutex
	nextID    int
	users     map[string]userkit.UserRecord
	rolePerms map[userkit.RoleName][]userkit.Permission
	roleMeta  map[userkit.RoleName]userkit.Role
}

func New() *Repository {
	return &Repository{
		nextID:    1,
		users:     make(map[string]userkit.UserRecord),
		rolePerms: defaultRolePermissions(),
		roleMeta:  defaultRoles(),
	}
}

func (r *Repository) CreateUser(_ context.Context, input userkit.CreateUserInput) (userkit.UserRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if input.Email != "" {
		if _, ok := r.findByEmailLocked(input.Email); ok {
			return userkit.UserRecord{}, userkit.ErrConflict
		}
	}
	if input.Username != "" {
		if _, ok := r.findByUsernameLocked(input.Username); ok {
			return userkit.UserRecord{}, userkit.ErrConflict
		}
	}

	now := time.Now().UTC()
	record := userkit.UserRecord{
		User: userkit.User{
			ID:        "test-user-" + strconv.Itoa(r.nextID),
			Email:     input.Email,
			Username:  input.Username,
			FullName:  input.FullName,
			Roles:     []userkit.RoleName{userkit.RoleUser},
			Status:    userkit.UserStatusEnabled,
			CreatedAt: now,
			UpdatedAt: now,
		},
		PasswordHash: input.PasswordHash,
	}
	r.nextID++
	r.users[record.ID] = record
	return record, nil
}

func (r *Repository) GetUserByID(_ context.Context, id string) (userkit.UserRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	record, ok := r.users[id]
	if !ok {
		return userkit.UserRecord{}, userkit.ErrNotFound
	}
	return record, nil
}

func (r *Repository) GetUserByEmail(_ context.Context, email string) (userkit.UserRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	record, ok := r.findByEmailLocked(email)
	if !ok {
		return userkit.UserRecord{}, userkit.ErrNotFound
	}
	return record, nil
}

func (r *Repository) GetUserByUsername(_ context.Context, username string) (userkit.UserRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	record, ok := r.findByUsernameLocked(username)
	if !ok {
		return userkit.UserRecord{}, userkit.ErrNotFound
	}
	return record, nil
}

func (r *Repository) ListUsers(_ context.Context, input userkit.ListUsersInput) ([]userkit.UserRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	records := make([]userkit.UserRecord, 0, len(r.users))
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

func (r *Repository) UpdateUser(_ context.Context, id string, input userkit.UpdateUserInput) (userkit.UserRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	record, ok := r.users[id]
	if !ok {
		return userkit.UserRecord{}, userkit.ErrNotFound
	}
	if input.Email != nil {
		if existing, ok := r.findByEmailLocked(*input.Email); ok && existing.ID != id {
			return userkit.UserRecord{}, userkit.ErrConflict
		}
		record.Email = *input.Email
	}
	if input.Username != nil {
		if existing, ok := r.findByUsernameLocked(*input.Username); ok && existing.ID != id {
			return userkit.UserRecord{}, userkit.ErrConflict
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

func (r *Repository) SetUserStatus(_ context.Context, id string, status userkit.UserStatus) (userkit.UserRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	record, ok := r.users[id]
	if !ok {
		return userkit.UserRecord{}, userkit.ErrNotFound
	}
	record.Status = status
	record.UpdatedAt = time.Now().UTC()
	r.users[id] = record
	return record, nil
}

func (r *Repository) UpdatePasswordHash(_ context.Context, id string, passwordHash string) (userkit.UserRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	record, ok := r.users[id]
	if !ok {
		return userkit.UserRecord{}, userkit.ErrNotFound
	}
	record.PasswordHash = passwordHash
	record.UpdatedAt = time.Now().UTC()
	r.users[id] = record
	return record, nil
}

func (r *Repository) GetUserRoles(_ context.Context, id string) ([]userkit.RoleName, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	record, ok := r.users[id]
	if !ok {
		return nil, userkit.ErrNotFound
	}
	return append([]userkit.RoleName(nil), record.Roles...), nil
}

func (r *Repository) GetUserPermissions(_ context.Context, id string) ([]userkit.Permission, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	record, ok := r.users[id]
	if !ok {
		return nil, userkit.ErrNotFound
	}

	seen := make(map[userkit.Permission]struct{})
	var permissions []userkit.Permission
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

func (r *Repository) ListRoles(_ context.Context) ([]userkit.Role, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	names := make([]userkit.RoleName, 0, len(r.roleMeta))
	for name := range r.roleMeta {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		return names[i] < names[j]
	})

	roles := make([]userkit.Role, 0, len(names))
	for _, name := range names {
		role := r.roleMeta[name]
		role.Permissions = append([]userkit.Permission(nil), r.rolePerms[name]...)
		roles = append(roles, role)
	}
	return roles, nil
}

func (r *Repository) ListPermissions(_ context.Context) ([]userkit.Permission, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	seen := make(map[userkit.Permission]struct{})
	var permissions []userkit.Permission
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

func (r *Repository) AssignRole(_ context.Context, userID string, role userkit.RoleName) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	record, ok := r.users[userID]
	if !ok {
		return userkit.ErrNotFound
	}
	if _, ok := r.roleMeta[role]; !ok {
		return userkit.ErrNotFound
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

func (r *Repository) RemoveRole(_ context.Context, userID string, role userkit.RoleName) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	record, ok := r.users[userID]
	if !ok {
		return userkit.ErrNotFound
	}
	index := -1
	for i, existing := range record.Roles {
		if existing == role {
			index = i
			break
		}
	}
	if index < 0 {
		return userkit.ErrNotFound
	}
	record.Roles = append(record.Roles[:index], record.Roles[index+1:]...)
	r.users[userID] = record
	return nil
}

func (r *Repository) CreateRole(_ context.Context, role userkit.Role) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if role.Name == "" {
		return userkit.ErrInvalidInput
	}
	if _, ok := r.roleMeta[role.Name]; ok {
		return userkit.ErrConflict
	}
	now := time.Now().UTC()
	r.roleMeta[role.Name] = userkit.Role{
		Name:      role.Name,
		CreatedAt: now,
		UpdatedAt: now,
	}
	r.rolePerms[role.Name] = uniquePermissions(role.Permissions)
	return nil
}

func (r *Repository) AddRolePermissions(_ context.Context, role userkit.RoleName, permissions []userkit.Permission) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	meta, ok := r.roleMeta[role]
	if !ok {
		return userkit.ErrNotFound
	}
	combined := append(append([]userkit.Permission(nil), r.rolePerms[role]...), permissions...)
	r.rolePerms[role] = uniquePermissions(combined)
	meta.UpdatedAt = time.Now().UTC()
	r.roleMeta[role] = meta
	return nil
}

func (r *Repository) RemoveRolePermission(_ context.Context, role userkit.RoleName, permission userkit.Permission) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	meta, ok := r.roleMeta[role]
	if !ok {
		return userkit.ErrNotFound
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
		return userkit.ErrNotFound
	}
	current = append(current[:index], current[index+1:]...)
	r.rolePerms[role] = current
	meta.UpdatedAt = time.Now().UTC()
	r.roleMeta[role] = meta
	return nil
}

func (r *Repository) findByEmailLocked(email string) (userkit.UserRecord, bool) {
	for _, record := range r.users {
		if strings.EqualFold(record.Email, email) {
			return record, true
		}
	}
	return userkit.UserRecord{}, false
}

func (r *Repository) findByUsernameLocked(username string) (userkit.UserRecord, bool) {
	for _, record := range r.users {
		if strings.EqualFold(record.Username, username) {
			return record, true
		}
	}
	return userkit.UserRecord{}, false
}

func defaultRolePermissions() map[userkit.RoleName][]userkit.Permission {
	return map[userkit.RoleName][]userkit.Permission{
		userkit.RoleSuperAdmin: {
			userkit.PermissionUserRead,
			userkit.PermissionUserList,
			userkit.PermissionUserUpdateSelf,
			userkit.PermissionUserUpdateAny,
			userkit.PermissionUserDisable,
			userkit.PermissionUserEnable,
			userkit.PermissionUserResetPassword,
			userkit.PermissionRoleAssign,
		},
		userkit.RoleUserAdmin: {
			userkit.PermissionUserRead,
			userkit.PermissionUserList,
			userkit.PermissionUserUpdateSelf,
			userkit.PermissionUserUpdateAny,
			userkit.PermissionUserDisable,
			userkit.PermissionUserEnable,
			userkit.PermissionUserResetPassword,
		},
		userkit.RoleViewer: {
			userkit.PermissionUserRead,
			userkit.PermissionUserList,
		},
		userkit.RoleUser: {
			userkit.PermissionUserUpdateSelf,
		},
	}
}

func defaultRoles() map[userkit.RoleName]userkit.Role {
	now := time.Now().UTC()
	return map[userkit.RoleName]userkit.Role{
		userkit.RoleSuperAdmin: {Name: userkit.RoleSuperAdmin, CreatedAt: now, UpdatedAt: now},
		userkit.RoleUserAdmin:  {Name: userkit.RoleUserAdmin, CreatedAt: now, UpdatedAt: now},
		userkit.RoleViewer:     {Name: userkit.RoleViewer, CreatedAt: now, UpdatedAt: now},
		userkit.RoleUser:       {Name: userkit.RoleUser, CreatedAt: now, UpdatedAt: now},
	}
}

func uniquePermissions(in []userkit.Permission) []userkit.Permission {
	seen := make(map[userkit.Permission]struct{})
	out := make([]userkit.Permission, 0, len(in))
	for _, permission := range in {
		if permission == "" {
			continue
		}
		if _, ok := seen[permission]; ok {
			continue
		}
		seen[permission] = struct{}{}
		out = append(out, permission)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i] < out[j]
	})
	return out
}

package userkit

import "context"

type UserRecord struct {
	User
	PasswordHash string
}

func (r UserRecord) Public() User {
	return r.User
}

type CreateUserInput struct {
	Email        string
	Username     string
	FullName     string
	PasswordHash string
}

type UpdateUserInput struct {
	Email    *string
	Username *string
	FullName *string
}

type Repository interface {
	CreateUser(ctx context.Context, input CreateUserInput) (UserRecord, error)
	GetUserByID(ctx context.Context, id string) (UserRecord, error)
	GetUserByEmail(ctx context.Context, email string) (UserRecord, error)
	GetUserByUsername(ctx context.Context, username string) (UserRecord, error)
	ListUsers(ctx context.Context, input ListUsersInput) ([]UserRecord, error)
	UpdateUser(ctx context.Context, id string, input UpdateUserInput) (UserRecord, error)
	SetUserStatus(ctx context.Context, id string, status UserStatus) (UserRecord, error)
	UpdatePasswordHash(ctx context.Context, id string, passwordHash string) (UserRecord, error)
	GetUserRoles(ctx context.Context, id string) ([]RoleName, error)
	GetUserPermissions(ctx context.Context, id string) ([]Permission, error)
	ListRoles(ctx context.Context) ([]Role, error)
	ListPermissions(ctx context.Context) ([]Permission, error)
	AssignRole(ctx context.Context, userID string, role RoleName) error
	RemoveRole(ctx context.Context, userID string, role RoleName) error
	CreateRole(ctx context.Context, role Role) error
	AddRolePermissions(ctx context.Context, role RoleName, permissions []Permission) error
	RemoveRolePermission(ctx context.Context, role RoleName, permission Permission) error
}

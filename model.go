package userkit

import "time"

type UserStatus string

const (
	UserStatusEnabled  UserStatus = "enabled"
	UserStatusDisabled UserStatus = "disabled"
)

type RoleName string

const (
	RoleSuperAdmin RoleName = "super_admin"
	RoleUserAdmin  RoleName = "user_admin"
	RoleViewer     RoleName = "viewer"
	RoleUser       RoleName = "user"
)

type Permission string

const (
	PermissionUserRead          Permission = "user:read"
	PermissionUserList          Permission = "user:list"
	PermissionUserUpdateSelf    Permission = "user:update:self"
	PermissionUserUpdateAny     Permission = "user:update:any"
	PermissionUserDisable       Permission = "user:disable"
	PermissionUserEnable        Permission = "user:enable"
	PermissionUserResetPassword Permission = "user:reset_password"
	PermissionRoleAssign        Permission = "role:assign"
)

type User struct {
	ID        string     `json:"id"`
	Email     string     `json:"email,omitempty"`
	Username  string     `json:"username,omitempty"`
	FullName  string     `json:"full_name,omitempty"`
	Roles     []RoleName `json:"roles,omitempty"`
	Status    UserStatus `json:"status"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

type Role struct {
	Name        RoleName     `json:"name"`
	Permissions []Permission `json:"permissions,omitempty"`
	CreatedAt   time.Time    `json:"created_at"`
	UpdatedAt   time.Time    `json:"updated_at"`
}

type RegisterInput struct {
	Email    string `json:"email"`
	Username string `json:"username"`
	Password string `json:"password"`
	FullName string `json:"full_name"`
}

type LoginInput struct {
	Identifier string `json:"identifier"`
	Password   string `json:"password"`
}

type UpdateProfileInput struct {
	Email    *string `json:"email"`
	Username *string `json:"username"`
	FullName *string `json:"full_name"`
}

type ResetPasswordInput struct {
	UserID      string `json:"user_id"`
	NewPassword string `json:"new_password"`
}

// ChangePasswordInput is for a signed-in user changing their own password.
// Unlike ResetPasswordInput, it requires the current password.
type ChangePasswordInput struct {
	UserID      string `json:"user_id"`
	OldPassword string `json:"old_password"`
	NewPassword string `json:"new_password"`
}

type AssignRoleInput struct {
	UserID string   `json:"user_id"`
	Role   RoleName `json:"role"`
}

type RemoveRoleInput struct {
	UserID string   `json:"user_id"`
	Role   RoleName `json:"role"`
}

type CreateRoleInput struct {
	Name        RoleName     `json:"name"`
	Permissions []Permission `json:"permissions"`
}

type AddRolePermissionsInput struct {
	Role        RoleName     `json:"role"`
	Permissions []Permission `json:"permissions"`
}

type RemoveRolePermissionInput struct {
	Role       RoleName   `json:"role"`
	Permission Permission `json:"permission"`
}

type ListUsersInput struct {
	Limit  int `json:"limit"`
	Offset int `json:"offset"`
}

type AuthResult struct {
	User      User      `json:"user"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

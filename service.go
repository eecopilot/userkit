package userkit

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

const (
	defaultListLimit = 50
	maxListLimit     = 200
	minPasswordLen   = 8
	maxRoleNameLen   = 64
	maxPermissionLen = 128
)

type Service struct {
	repo   Repository
	config Config
}

func NewService(repo Repository, config Config) (*Service, error) {
	if repo == nil {
		return nil, errors.New("userkit: repository is required")
	}
	normalized, err := config.normalized()
	if err != nil {
		return nil, err
	}
	return &Service{repo: repo, config: normalized}, nil
}

func (s *Service) Register(ctx context.Context, input RegisterInput) (AuthResult, error) {
	normalized, err := normalizeRegisterInput(input)
	if err != nil {
		return AuthResult{}, err
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(normalized.Password), s.config.BCryptCost)
	if err != nil {
		return AuthResult{}, err
	}

	record, err := s.repo.CreateUser(ctx, CreateUserInput{
		Email:        normalized.Email,
		Username:     normalized.Username,
		FullName:     normalized.FullName,
		PasswordHash: string(hash),
	})
	if err != nil {
		return AuthResult{}, err
	}

	return s.authResult(record.Public())
}

func (s *Service) Login(ctx context.Context, input LoginInput) (AuthResult, error) {
	identifier := strings.TrimSpace(input.Identifier)
	if identifier == "" || input.Password == "" {
		return AuthResult{}, ErrInvalidCredentials
	}

	record, err := s.findByIdentifier(ctx, identifier)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return AuthResult{}, ErrInvalidCredentials
		}
		return AuthResult{}, err
	}
	if record.Status == UserStatusDisabled {
		return AuthResult{}, ErrDisabledUser
	}
	if err := bcrypt.CompareHashAndPassword([]byte(record.PasswordHash), []byte(input.Password)); err != nil {
		return AuthResult{}, ErrInvalidCredentials
	}

	return s.authResult(record.Public())
}

func (s *Service) ValidateToken(ctx context.Context, rawToken string) (User, error) {
	userID, err := s.subjectFromToken(strings.TrimSpace(rawToken))
	if err != nil {
		return User{}, err
	}

	record, err := s.repo.GetUserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return User{}, ErrUnauthorized
		}
		return User{}, err
	}
	if record.Status == UserStatusDisabled {
		return User{}, ErrDisabledUser
	}
	return record.Public(), nil
}

func (s *Service) GetUser(ctx context.Context, id string) (User, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return User{}, fmt.Errorf("%w: user id is required", ErrInvalidInput)
	}
	record, err := s.repo.GetUserByID(ctx, id)
	if err != nil {
		return User{}, err
	}
	return record.Public(), nil
}

func (s *Service) ListUsers(ctx context.Context, input ListUsersInput) ([]User, error) {
	input = normalizeListInput(input)
	records, err := s.repo.ListUsers(ctx, input)
	if err != nil {
		return nil, err
	}

	users := make([]User, len(records))
	for i := range records {
		users[i] = records[i].Public()
	}
	return users, nil
}

func (s *Service) UpdateProfile(ctx context.Context, id string, input UpdateProfileInput) (User, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return User{}, fmt.Errorf("%w: user id is required", ErrInvalidInput)
	}
	if input.Email == nil && input.Username == nil && input.FullName == nil {
		return User{}, fmt.Errorf("%w: no fields to update", ErrInvalidInput)
	}

	current, err := s.repo.GetUserByID(ctx, id)
	if err != nil {
		return User{}, err
	}

	normalized := UpdateUserInput{
		Email:    trimStringPtr(input.Email),
		Username: trimStringPtr(input.Username),
		FullName: trimStringPtr(input.FullName),
	}

	nextEmail := current.Email
	nextUsername := current.Username
	if normalized.Email != nil {
		nextEmail = *normalized.Email
	}
	if normalized.Username != nil {
		nextUsername = *normalized.Username
	}
	if nextEmail == "" && nextUsername == "" {
		return User{}, fmt.Errorf("%w: email or username is required", ErrInvalidInput)
	}

	record, err := s.repo.UpdateUser(ctx, id, normalized)
	if err != nil {
		return User{}, err
	}
	return record.Public(), nil
}

func (s *Service) EnableUser(ctx context.Context, id string) (User, error) {
	return s.setStatus(ctx, id, UserStatusEnabled)
}

func (s *Service) DisableUser(ctx context.Context, id string) (User, error) {
	return s.setStatus(ctx, id, UserStatusDisabled)
}

func (s *Service) ResetPassword(ctx context.Context, input ResetPasswordInput) (User, error) {
	userID := strings.TrimSpace(input.UserID)
	if userID == "" {
		return User{}, fmt.Errorf("%w: user id is required", ErrInvalidInput)
	}
	if err := validatePassword(input.NewPassword); err != nil {
		return User{}, err
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(input.NewPassword), s.config.BCryptCost)
	if err != nil {
		return User{}, err
	}
	record, err := s.repo.UpdatePasswordHash(ctx, userID, string(hash))
	if err != nil {
		return User{}, err
	}
	return record.Public(), nil
}

// ChangePassword verifies the caller's current password, then stores a new
// password hash. This is the self-service counterpart to ResetPassword.
func (s *Service) ChangePassword(ctx context.Context, input ChangePasswordInput) (User, error) {
	userID := strings.TrimSpace(input.UserID)
	if userID == "" {
		return User{}, fmt.Errorf("%w: user id is required", ErrInvalidInput)
	}
	if strings.TrimSpace(input.OldPassword) == "" {
		return User{}, fmt.Errorf("%w: old password is required", ErrInvalidInput)
	}
	if err := validatePassword(input.NewPassword); err != nil {
		return User{}, err
	}
	if input.OldPassword == input.NewPassword {
		return User{}, fmt.Errorf("%w: new password must be different from old password", ErrInvalidInput)
	}

	record, err := s.repo.GetUserByID(ctx, userID)
	if err != nil {
		return User{}, err
	}
	if record.Status == UserStatusDisabled {
		return User{}, ErrDisabledUser
	}
	if err := bcrypt.CompareHashAndPassword([]byte(record.PasswordHash), []byte(input.OldPassword)); err != nil {
		return User{}, ErrInvalidCredentials
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(input.NewPassword), s.config.BCryptCost)
	if err != nil {
		return User{}, err
	}
	updated, err := s.repo.UpdatePasswordHash(ctx, userID, string(hash))
	if err != nil {
		return User{}, err
	}
	return updated.Public(), nil
}

func (s *Service) GetUserRoles(ctx context.Context, userID string) ([]RoleName, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, fmt.Errorf("%w: user id is required", ErrInvalidInput)
	}
	return s.repo.GetUserRoles(ctx, userID)
}

func (s *Service) GetUserPermissions(ctx context.Context, userID string) ([]Permission, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, fmt.Errorf("%w: user id is required", ErrInvalidInput)
	}
	return s.repo.GetUserPermissions(ctx, userID)
}

func (s *Service) HasPermission(ctx context.Context, userID string, permission Permission) (bool, error) {
	userID = strings.TrimSpace(userID)
	permission = Permission(strings.TrimSpace(string(permission)))
	if userID == "" {
		return false, fmt.Errorf("%w: user id is required", ErrInvalidInput)
	}
	if err := validatePermission(permission); err != nil {
		return false, err
	}

	permissions, err := s.repo.GetUserPermissions(ctx, userID)
	if err != nil {
		return false, err
	}
	for _, current := range permissions {
		if current == permission {
			return true, nil
		}
	}
	return false, nil
}

func (s *Service) RequirePermission(ctx context.Context, userID string, permission Permission) error {
	ok, err := s.HasPermission(ctx, userID, permission)
	if err != nil {
		return err
	}
	if !ok {
		return ErrForbidden
	}
	return nil
}

func (s *Service) CanAccessUser(ctx context.Context, actorID string, targetID string, permission Permission) (bool, error) {
	actorID = strings.TrimSpace(actorID)
	targetID = strings.TrimSpace(targetID)
	if actorID == "" || targetID == "" {
		return false, fmt.Errorf("%w: actor id and target id are required", ErrInvalidInput)
	}
	if actorID == targetID {
		switch permission {
		case PermissionUserRead:
			return true, nil
		case PermissionUserUpdateAny, PermissionUserUpdateSelf:
			return true, nil
		}
	}
	return s.HasPermission(ctx, actorID, permission)
}

func (s *Service) RequireSelfOrPermission(ctx context.Context, actorID string, targetID string, permission Permission) error {
	ok, err := s.CanAccessUser(ctx, actorID, targetID, permission)
	if err != nil {
		return err
	}
	if !ok {
		return ErrForbidden
	}
	return nil
}

func (s *Service) AssignRole(ctx context.Context, input AssignRoleInput) error {
	userID := strings.TrimSpace(input.UserID)
	role := RoleName(strings.TrimSpace(string(input.Role)))
	if userID == "" {
		return fmt.Errorf("%w: user id is required", ErrInvalidInput)
	}
	if err := validateRoleName(role); err != nil {
		return err
	}
	return s.repo.AssignRole(ctx, userID, role)
}

func (s *Service) RemoveRole(ctx context.Context, input RemoveRoleInput) error {
	userID := strings.TrimSpace(input.UserID)
	role := RoleName(strings.TrimSpace(string(input.Role)))
	if userID == "" {
		return fmt.Errorf("%w: user id is required", ErrInvalidInput)
	}
	if err := validateRoleName(role); err != nil {
		return err
	}
	return s.repo.RemoveRole(ctx, userID, role)
}

func (s *Service) ListRoles(ctx context.Context) ([]Role, error) {
	return s.repo.ListRoles(ctx)
}

func (s *Service) ListPermissions(ctx context.Context) ([]Permission, error) {
	return s.repo.ListPermissions(ctx)
}

func (s *Service) CreateRole(ctx context.Context, input CreateRoleInput) error {
	name := RoleName(strings.TrimSpace(string(input.Name)))
	if err := validateRoleName(name); err != nil {
		return err
	}
	permissions, err := normalizePermissions(input.Permissions)
	if err != nil {
		return err
	}
	role := Role{
		Name:        name,
		Permissions: permissions,
	}
	return s.repo.CreateRole(ctx, role)
}

func (s *Service) AddRolePermissions(ctx context.Context, input AddRolePermissionsInput) error {
	role := RoleName(strings.TrimSpace(string(input.Role)))
	if err := validateRoleName(role); err != nil {
		return err
	}
	permissions, err := normalizePermissions(input.Permissions)
	if err != nil {
		return err
	}
	if len(permissions) == 0 {
		return fmt.Errorf("%w: at least one permission is required", ErrInvalidInput)
	}
	return s.repo.AddRolePermissions(ctx, role, permissions)
}

func (s *Service) RemoveRolePermission(ctx context.Context, input RemoveRolePermissionInput) error {
	role := RoleName(strings.TrimSpace(string(input.Role)))
	permission := Permission(strings.TrimSpace(string(input.Permission)))
	if err := validateRoleName(role); err != nil {
		return err
	}
	if err := validatePermission(permission); err != nil {
		return err
	}
	return s.repo.RemoveRolePermission(ctx, role, permission)
}

func (s *Service) authResult(user User) (AuthResult, error) {
	token, expiresAt, err := s.issueToken(user)
	if err != nil {
		return AuthResult{}, err
	}
	return AuthResult{
		User:      user,
		Token:     token,
		ExpiresAt: expiresAt,
	}, nil
}

func (s *Service) findByIdentifier(ctx context.Context, identifier string) (UserRecord, error) {
	if strings.Contains(identifier, "@") {
		return s.repo.GetUserByEmail(ctx, strings.ToLower(identifier))
	}
	return s.repo.GetUserByUsername(ctx, identifier)
}

func (s *Service) setStatus(ctx context.Context, id string, status UserStatus) (User, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return User{}, fmt.Errorf("%w: user id is required", ErrInvalidInput)
	}
	record, err := s.repo.SetUserStatus(ctx, id, status)
	if err != nil {
		return User{}, err
	}
	return record.Public(), nil
}

func normalizeRegisterInput(input RegisterInput) (RegisterInput, error) {
	input.Email = strings.ToLower(strings.TrimSpace(input.Email))
	input.Username = strings.TrimSpace(input.Username)
	input.FullName = strings.TrimSpace(input.FullName)
	if input.Email == "" && input.Username == "" {
		return RegisterInput{}, fmt.Errorf("%w: email or username is required", ErrInvalidInput)
	}
	if err := validatePassword(input.Password); err != nil {
		return RegisterInput{}, err
	}
	return input, nil
}

func validatePassword(password string) error {
	if len(password) < minPasswordLen {
		return fmt.Errorf("%w: password must be at least %d characters", ErrInvalidInput, minPasswordLen)
	}
	return nil
}

func normalizeListInput(input ListUsersInput) ListUsersInput {
	if input.Limit <= 0 {
		input.Limit = defaultListLimit
	}
	if input.Limit > maxListLimit {
		input.Limit = maxListLimit
	}
	if input.Offset < 0 {
		input.Offset = 0
	}
	return input
}

func trimStringPtr(value *string) *string {
	if value == nil {
		return nil
	}
	trimmed := strings.TrimSpace(*value)
	return &trimmed
}

func validateRoleName(role RoleName) error {
	name := string(role)
	if name == "" {
		return fmt.Errorf("%w: role is required", ErrInvalidInput)
	}
	if len(name) > maxRoleNameLen {
		return fmt.Errorf("%w: role must be at most %d characters", ErrInvalidInput, maxRoleNameLen)
	}
	if strings.Contains(name, ":") {
		return fmt.Errorf("%w: role may not contain colon", ErrInvalidInput)
	}
	for i := 0; i < len(name); i++ {
		if !isNameChar(name[i]) {
			return fmt.Errorf("%w: role contains invalid character", ErrInvalidInput)
		}
	}
	return nil
}

func validatePermission(permission Permission) error {
	name := string(permission)
	if name == "" {
		return fmt.Errorf("%w: permission is required", ErrInvalidInput)
	}
	if len(name) > maxPermissionLen {
		return fmt.Errorf("%w: permission must be at most %d characters", ErrInvalidInput, maxPermissionLen)
	}
	segments := strings.Split(name, ":")
	for _, segment := range segments {
		if segment == "" {
			return fmt.Errorf("%w: permission contains empty segment", ErrInvalidInput)
		}
		for i := 0; i < len(segment); i++ {
			if !isNameChar(segment[i]) {
				return fmt.Errorf("%w: permission contains invalid character", ErrInvalidInput)
			}
		}
	}
	return nil
}

func isNameChar(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') ||
		(ch >= '0' && ch <= '9') ||
		ch == '_' ||
		ch == '-'
}

func normalizePermissions(in []Permission) ([]Permission, error) {
	seen := make(map[Permission]struct{})
	out := make([]Permission, 0, len(in))
	for _, permission := range in {
		normalized := Permission(strings.TrimSpace(string(permission)))
		if normalized == "" {
			return nil, fmt.Errorf("%w: permission is required", ErrInvalidInput)
		}
		if err := validatePermission(normalized); err != nil {
			return nil, err
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		out = append(out, normalized)
	}
	return out, nil
}

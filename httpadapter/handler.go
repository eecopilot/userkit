package httpadapter

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/eecopilot/userkit"
)

type contextKey string

const currentUserKey contextKey = "userkit.current_user"
const maxJSONBodyBytes = 1 << 20

type Handler struct {
	service *userkit.Service
}

func New(service *userkit.Service) *Handler {
	return &Handler{service: service}
}

func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	return mux
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	auth := h.AuthMiddleware

	mux.HandleFunc("POST /auth/register", h.Register)
	mux.HandleFunc("POST /auth/login", h.Login)
	mux.Handle("POST /me/change-password", auth(http.HandlerFunc(h.ChangePassword)))
	mux.Handle("GET /me", auth(http.HandlerFunc(h.Me)))
	mux.Handle("GET /users", auth(h.RequirePermission(userkit.PermissionUserList)(http.HandlerFunc(h.ListUsers))))
	mux.Handle("GET /users/{id}", auth(h.RequireSelfOrPermission("", userkit.PermissionUserRead)(http.HandlerFunc(h.getUser))))
	mux.Handle("GET /users/{id}/permissions", auth(h.RequireSelfOrPermission("", userkit.PermissionUserRead)(http.HandlerFunc(h.getUserPermissions))))
	mux.Handle("PATCH /users/{id}", auth(h.RequireSelfOrPermission(userkit.PermissionUserUpdateSelf, userkit.PermissionUserUpdateAny)(http.HandlerFunc(h.updateUser))))
	mux.Handle("POST /users/{id}/enable", auth(h.RequirePermission(userkit.PermissionUserEnable)(http.HandlerFunc(h.enableUser))))
	mux.Handle("POST /users/{id}/disable", auth(h.RequirePermission(userkit.PermissionUserDisable)(http.HandlerFunc(h.disableUser))))
	mux.Handle("POST /users/{id}/reset-password", auth(h.RequirePermission(userkit.PermissionUserResetPassword)(http.HandlerFunc(h.resetPassword))))
	mux.Handle("POST /users/{id}/roles", auth(h.RequirePermission(userkit.PermissionRoleAssign)(http.HandlerFunc(h.assignRole))))
	mux.Handle("DELETE /users/{id}/roles/{role}", auth(h.RequirePermission(userkit.PermissionRoleAssign)(http.HandlerFunc(h.removeRole))))
	mux.Handle("GET /permissions", auth(h.RequirePermission(userkit.PermissionRoleAssign)(http.HandlerFunc(h.ListPermissions))))
	mux.Handle("GET /roles", auth(h.RequirePermission(userkit.PermissionRoleAssign)(http.HandlerFunc(h.ListRoles))))
	mux.Handle("POST /roles", auth(h.RequirePermission(userkit.PermissionRoleAssign)(http.HandlerFunc(h.CreateRole))))
	mux.Handle("POST /roles/{role}/permissions", auth(h.RequirePermission(userkit.PermissionRoleAssign)(http.HandlerFunc(h.addRolePermissions))))
	mux.Handle("DELETE /roles/{role}/permissions/{permission}", auth(h.RequirePermission(userkit.PermissionRoleAssign)(http.HandlerFunc(h.removeRolePermission))))
}

func (h *Handler) AuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, err := h.service.ValidateToken(r.Context(), bearerToken(r.Header.Get("Authorization")))
		if err != nil {
			writeError(w, err)
			return
		}
		ctx := context.WithValue(r.Context(), currentUserKey, user)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func CurrentUser(r *http.Request) (userkit.User, bool) {
	user, ok := r.Context().Value(currentUserKey).(userkit.User)
	return user, ok
}

func (h *Handler) RequirePermission(permission userkit.Permission) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			current, ok := CurrentUser(r)
			if !ok {
				writeError(w, userkit.ErrUnauthorized)
				return
			}
			if err := h.service.RequirePermission(r.Context(), current.ID, permission); err != nil {
				writeError(w, err)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (h *Handler) RequireSelfOrPermission(selfPermission userkit.Permission, otherPermission userkit.Permission) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			current, ok := CurrentUser(r)
			if !ok {
				writeError(w, userkit.ErrUnauthorized)
				return
			}
			targetID := strings.TrimSpace(r.PathValue("id"))
			if targetID == "" {
				writeError(w, userkit.ErrNotFound)
				return
			}

			if current.ID == targetID {
				if selfPermission == "" {
					next.ServeHTTP(w, r)
					return
				}
				if err := requireAnyPermission(r.Context(), h.service, current.ID, selfPermission, otherPermission); err != nil {
					writeError(w, err)
					return
				}
				next.ServeHTTP(w, r)
				return
			}

			if err := h.service.RequirePermission(r.Context(), current.ID, otherPermission); err != nil {
				writeError(w, err)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (h *Handler) Register(w http.ResponseWriter, r *http.Request) {
	var input userkit.RegisterInput
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, userkit.ErrInvalidInput)
		return
	}
	result, err := h.service.Register(r.Context(), input)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, result)
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	var input userkit.LoginInput
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, userkit.ErrInvalidInput)
		return
	}
	result, err := h.service.Login(r.Context(), input)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) Me(w http.ResponseWriter, r *http.Request) {
	if user, ok := CurrentUser(r); ok {
		writeJSON(w, http.StatusOK, user)
		return
	}

	user, err := h.service.ValidateToken(r.Context(), bearerToken(r.Header.Get("Authorization")))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, user)
}

func (h *Handler) ListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := h.service.ListUsers(r.Context(), userkit.ListUsersInput{
		Limit:  queryInt(r, "limit"),
		Offset: queryInt(r, "offset"),
	})
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (h *Handler) getUser(w http.ResponseWriter, r *http.Request) {
	h.GetUser(w, r, r.PathValue("id"))
}

func (h *Handler) GetUser(w http.ResponseWriter, r *http.Request, userID string) {
	user, err := h.service.GetUser(r.Context(), userID)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, user)
}

func (h *Handler) getUserPermissions(w http.ResponseWriter, r *http.Request) {
	h.GetUserPermissions(w, r, r.PathValue("id"))
}

func (h *Handler) GetUserPermissions(w http.ResponseWriter, r *http.Request, userID string) {
	permissions, err := h.service.GetUserPermissions(r.Context(), userID)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"permissions": permissions})
}

func (h *Handler) updateUser(w http.ResponseWriter, r *http.Request) {
	h.UpdateUser(w, r, r.PathValue("id"))
}

func (h *Handler) UpdateUser(w http.ResponseWriter, r *http.Request, userID string) {
	var input userkit.UpdateProfileInput
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, userkit.ErrInvalidInput)
		return
	}
	user, err := h.service.UpdateProfile(r.Context(), userID, input)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, user)
}

func (h *Handler) enableUser(w http.ResponseWriter, r *http.Request) {
	h.EnableUser(w, r, r.PathValue("id"))
}

func (h *Handler) EnableUser(w http.ResponseWriter, r *http.Request, userID string) {
	user, err := h.service.EnableUser(r.Context(), userID)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, user)
}

func (h *Handler) disableUser(w http.ResponseWriter, r *http.Request) {
	h.DisableUser(w, r, r.PathValue("id"))
}

func (h *Handler) DisableUser(w http.ResponseWriter, r *http.Request, userID string) {
	user, err := h.service.DisableUser(r.Context(), userID)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, user)
}

func (h *Handler) resetPassword(w http.ResponseWriter, r *http.Request) {
	h.ResetPassword(w, r, r.PathValue("id"))
}

func (h *Handler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	user, ok := CurrentUser(r)
	if !ok {
		writeError(w, userkit.ErrUnauthorized)
		return
	}
	var input struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, userkit.ErrInvalidInput)
		return
	}
	updated, err := h.service.ChangePassword(r.Context(), userkit.ChangePasswordInput{
		UserID:      user.ID,
		OldPassword: input.OldPassword,
		NewPassword: input.NewPassword,
	})
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (h *Handler) ResetPassword(w http.ResponseWriter, r *http.Request, userID string) {
	var input struct {
		NewPassword string `json:"new_password"`
	}
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, userkit.ErrInvalidInput)
		return
	}
	user, err := h.service.ResetPassword(r.Context(), userkit.ResetPasswordInput{
		UserID:      userID,
		NewPassword: input.NewPassword,
	})
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, user)
}

func (h *Handler) ListRoles(w http.ResponseWriter, r *http.Request) {
	roles, err := h.service.ListRoles(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"roles": roles})
}

func (h *Handler) ListPermissions(w http.ResponseWriter, r *http.Request) {
	permissions, err := h.service.ListPermissions(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"permissions": permissions})
}

func (h *Handler) CreateRole(w http.ResponseWriter, r *http.Request) {
	var input userkit.CreateRoleInput
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, userkit.ErrInvalidInput)
		return
	}
	if err := h.service.CreateRole(r.Context(), input); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func (h *Handler) addRolePermissions(w http.ResponseWriter, r *http.Request) {
	h.AddRolePermissions(w, r, r.PathValue("role"))
}

func (h *Handler) AddRolePermissions(w http.ResponseWriter, r *http.Request, roleName string) {
	var input struct {
		Permissions []userkit.Permission `json:"permissions"`
	}
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, userkit.ErrInvalidInput)
		return
	}
	if err := h.service.AddRolePermissions(r.Context(), userkit.AddRolePermissionsInput{
		Role:        userkit.RoleName(roleName),
		Permissions: input.Permissions,
	}); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) removeRolePermission(w http.ResponseWriter, r *http.Request) {
	h.RemoveRolePermission(w, r, r.PathValue("role"), r.PathValue("permission"))
}

func (h *Handler) RemoveRolePermission(w http.ResponseWriter, r *http.Request, roleName string, permission string) {
	if err := h.service.RemoveRolePermission(r.Context(), userkit.RemoveRolePermissionInput{
		Role:       userkit.RoleName(roleName),
		Permission: userkit.Permission(permission),
	}); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) assignRole(w http.ResponseWriter, r *http.Request) {
	h.AssignRole(w, r, r.PathValue("id"))
}

func (h *Handler) AssignRole(w http.ResponseWriter, r *http.Request, userID string) {
	var input struct {
		Role userkit.RoleName `json:"role"`
	}
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, userkit.ErrInvalidInput)
		return
	}
	if err := h.service.AssignRole(r.Context(), userkit.AssignRoleInput{
		UserID: userID,
		Role:   input.Role,
	}); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) removeRole(w http.ResponseWriter, r *http.Request) {
	h.RemoveRole(w, r, r.PathValue("id"), r.PathValue("role"))
}

func (h *Handler) RemoveRole(w http.ResponseWriter, r *http.Request, userID string, role string) {
	if err := h.service.RemoveRole(r.Context(), userkit.RemoveRoleInput{
		UserID: userID,
		Role:   userkit.RoleName(role),
	}); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func queryInt(r *http.Request, key string) int {
	value, _ := strconv.Atoi(r.URL.Query().Get(key))
	return value
}

func bearerToken(header string) string {
	const prefix = "Bearer "
	if strings.HasPrefix(header, prefix) {
		return strings.TrimSpace(strings.TrimPrefix(header, prefix))
	}
	return strings.TrimSpace(header)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	var extra struct{}
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("userkit: request body must contain a single JSON value")
		}
		return err
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, err error) {
	writeJSON(w, statusCode(err), map[string]string{"error": publicErrorMessage(err)})
}

func statusCode(err error) int {
	switch {
	case errors.Is(err, userkit.ErrInvalidInput):
		return http.StatusBadRequest
	case errors.Is(err, userkit.ErrForbidden):
		return http.StatusForbidden
	case errors.Is(err, userkit.ErrInvalidCredentials), errors.Is(err, userkit.ErrUnauthorized), errors.Is(err, userkit.ErrDisabledUser):
		return http.StatusUnauthorized
	case errors.Is(err, userkit.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, userkit.ErrConflict):
		return http.StatusConflict
	default:
		return http.StatusInternalServerError
	}
}

func publicErrorMessage(err error) string {
	switch {
	case errors.Is(err, userkit.ErrInvalidInput):
		return userkit.ErrInvalidInput.Error()
	case errors.Is(err, userkit.ErrForbidden):
		return userkit.ErrForbidden.Error()
	case errors.Is(err, userkit.ErrInvalidCredentials), errors.Is(err, userkit.ErrUnauthorized), errors.Is(err, userkit.ErrDisabledUser):
		return userkit.ErrUnauthorized.Error()
	case errors.Is(err, userkit.ErrNotFound):
		return userkit.ErrNotFound.Error()
	case errors.Is(err, userkit.ErrConflict):
		return userkit.ErrConflict.Error()
	default:
		return "userkit: internal server error"
	}
}

func requireAnyPermission(ctx context.Context, service *userkit.Service, userID string, permissions ...userkit.Permission) error {
	for _, permission := range permissions {
		if permission == "" {
			continue
		}
		ok, err := service.HasPermission(ctx, userID, permission)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
	}
	return userkit.ErrForbidden
}

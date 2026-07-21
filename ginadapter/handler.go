package ginadapter

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/eecopilot/userkit"
	"github.com/gin-gonic/gin"
)

const currentUserKey = "userkit.current_user"
const maxJSONBodyBytes = 1 << 20

type Handler struct {
	service *userkit.Service
}

func New(service *userkit.Service) *Handler {
	return &Handler{service: service}
}

func (h *Handler) Routes() *gin.Engine {
	router := gin.Default()
	h.RegisterRoutes(router.Group(""))
	return router
}

func (h *Handler) RegisterRoutes(group gin.IRoutes) {
	auth := h.AuthMiddleware()

	group.POST("/auth/register", h.Register)
	group.POST("/auth/login", h.Login)
	group.GET("/me", auth, h.Me)
	group.POST("/me/change-password", auth, h.ChangePassword)
	group.GET("/users", auth, h.RequirePermission(userkit.PermissionUserList), h.ListUsers)
	group.GET("/users/:id", auth, h.RequireSelfOrPermission("", userkit.PermissionUserRead), h.GetUser)
	group.GET("/users/:id/permissions", auth, h.RequireSelfOrPermission("", userkit.PermissionUserRead), h.GetUserPermissions)
	group.PATCH("/users/:id", auth, h.RequireSelfOrPermission(userkit.PermissionUserUpdateSelf, userkit.PermissionUserUpdateAny), h.UpdateUser)
	group.POST("/users/:id/enable", auth, h.RequirePermission(userkit.PermissionUserEnable), h.EnableUser)
	group.POST("/users/:id/disable", auth, h.RequirePermission(userkit.PermissionUserDisable), h.DisableUser)
	group.POST("/users/:id/reset-password", auth, h.RequirePermission(userkit.PermissionUserResetPassword), h.ResetPassword)
	group.GET("/permissions", auth, h.RequirePermission(userkit.PermissionRoleAssign), h.ListPermissions)
	group.GET("/roles", auth, h.RequirePermission(userkit.PermissionRoleAssign), h.ListRoles)
	group.POST("/roles", auth, h.RequirePermission(userkit.PermissionRoleAssign), h.CreateRole)
	group.POST("/roles/:role/permissions", auth, h.RequirePermission(userkit.PermissionRoleAssign), h.AddRolePermissions)
	group.DELETE("/roles/:role/permissions/:permission", auth, h.RequirePermission(userkit.PermissionRoleAssign), h.RemoveRolePermission)
	group.POST("/users/:id/roles", auth, h.RequirePermission(userkit.PermissionRoleAssign), h.AssignRole)
	group.DELETE("/users/:id/roles/:role", auth, h.RequirePermission(userkit.PermissionRoleAssign), h.RemoveRole)
}

func (h *Handler) AuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		user, err := h.service.ValidateToken(c.Request.Context(), bearerToken(c.GetHeader("Authorization")))
		if err != nil {
			writeError(c, err)
			c.Abort()
			return
		}
		c.Set(currentUserKey, user)
		c.Next()
	}
}

func CurrentUser(c *gin.Context) (userkit.User, bool) {
	value, ok := c.Get(currentUserKey)
	if !ok {
		return userkit.User{}, false
	}
	user, ok := value.(userkit.User)
	return user, ok
}

func (h *Handler) RequirePermission(permission userkit.Permission) gin.HandlerFunc {
	return func(c *gin.Context) {
		current, ok := CurrentUser(c)
		if !ok {
			writeError(c, userkit.ErrUnauthorized)
			c.Abort()
			return
		}
		if err := h.service.RequirePermission(c.Request.Context(), current.ID, permission); err != nil {
			writeError(c, err)
			c.Abort()
			return
		}
		c.Next()
	}
}

func (h *Handler) RequireSelfOrPermission(selfPermission userkit.Permission, otherPermission userkit.Permission) gin.HandlerFunc {
	return func(c *gin.Context) {
		current, ok := CurrentUser(c)
		if !ok {
			writeError(c, userkit.ErrUnauthorized)
			c.Abort()
			return
		}
		targetID := strings.TrimSpace(c.Param("id"))
		if targetID == "" {
			writeError(c, userkit.ErrNotFound)
			c.Abort()
			return
		}

		if current.ID == targetID {
			if selfPermission == "" {
				c.Next()
				return
			}
			if err := requireAnyPermission(c.Request.Context(), h.service, current.ID, selfPermission, otherPermission); err != nil {
				writeError(c, err)
				c.Abort()
				return
			}
			c.Next()
			return
		}

		if err := h.service.RequirePermission(c.Request.Context(), current.ID, otherPermission); err != nil {
			writeError(c, err)
			c.Abort()
			return
		}
		c.Next()
	}
}

func (h *Handler) Register(c *gin.Context) {
	var input userkit.RegisterInput
	if err := decodeJSON(c, &input); err != nil {
		writeError(c, userkit.ErrInvalidInput)
		return
	}
	result, err := h.service.Register(c.Request.Context(), input)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusCreated, result)
}

func (h *Handler) Login(c *gin.Context) {
	var input userkit.LoginInput
	if err := decodeJSON(c, &input); err != nil {
		writeError(c, userkit.ErrInvalidInput)
		return
	}
	result, err := h.service.Login(c.Request.Context(), input)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, result)
}

func (h *Handler) Me(c *gin.Context) {
	if user, ok := CurrentUser(c); ok {
		c.JSON(http.StatusOK, user)
		return
	}

	user, err := h.service.ValidateToken(c.Request.Context(), bearerToken(c.GetHeader("Authorization")))
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, user)
}

func (h *Handler) ListUsers(c *gin.Context) {
	users, err := h.service.ListUsers(c.Request.Context(), userkit.ListUsersInput{
		Limit:  queryInt(c, "limit"),
		Offset: queryInt(c, "offset"),
	})
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"users": users})
}

func (h *Handler) GetUser(c *gin.Context) {
	user, err := h.service.GetUser(c.Request.Context(), c.Param("id"))
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, user)
}

func (h *Handler) GetUserPermissions(c *gin.Context) {
	permissions, err := h.service.GetUserPermissions(c.Request.Context(), c.Param("id"))
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"permissions": permissions})
}

func (h *Handler) UpdateUser(c *gin.Context) {
	var input userkit.UpdateProfileInput
	if err := decodeJSON(c, &input); err != nil {
		writeError(c, userkit.ErrInvalidInput)
		return
	}
	user, err := h.service.UpdateProfile(c.Request.Context(), c.Param("id"), input)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, user)
}

func (h *Handler) EnableUser(c *gin.Context) {
	user, err := h.service.EnableUser(c.Request.Context(), c.Param("id"))
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, user)
}

func (h *Handler) DisableUser(c *gin.Context) {
	user, err := h.service.DisableUser(c.Request.Context(), c.Param("id"))
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, user)
}

func (h *Handler) ChangePassword(c *gin.Context) {
	user, ok := CurrentUser(c)
	if !ok {
		writeError(c, userkit.ErrUnauthorized)
		return
	}
	var input struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decodeJSON(c, &input); err != nil {
		writeError(c, userkit.ErrInvalidInput)
		return
	}
	updated, err := h.service.ChangePassword(c.Request.Context(), userkit.ChangePasswordInput{
		UserID:      user.ID,
		OldPassword: input.OldPassword,
		NewPassword: input.NewPassword,
	})
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, updated)
}

func (h *Handler) ResetPassword(c *gin.Context) {
	var input struct {
		NewPassword string `json:"new_password"`
	}
	if err := decodeJSON(c, &input); err != nil {
		writeError(c, userkit.ErrInvalidInput)
		return
	}
	user, err := h.service.ResetPassword(c.Request.Context(), userkit.ResetPasswordInput{
		UserID:      c.Param("id"),
		NewPassword: input.NewPassword,
	})
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, user)
}

func (h *Handler) ListRoles(c *gin.Context) {
	roles, err := h.service.ListRoles(c.Request.Context())
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"roles": roles})
}

func (h *Handler) ListPermissions(c *gin.Context) {
	permissions, err := h.service.ListPermissions(c.Request.Context())
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"permissions": permissions})
}

func (h *Handler) CreateRole(c *gin.Context) {
	var input userkit.CreateRoleInput
	if err := decodeJSON(c, &input); err != nil {
		writeError(c, userkit.ErrInvalidInput)
		return
	}
	if err := h.service.CreateRole(c.Request.Context(), input); err != nil {
		writeError(c, err)
		return
	}
	c.Status(http.StatusCreated)
}

func (h *Handler) AddRolePermissions(c *gin.Context) {
	var input struct {
		Permissions []userkit.Permission `json:"permissions"`
	}
	if err := decodeJSON(c, &input); err != nil {
		writeError(c, userkit.ErrInvalidInput)
		return
	}
	if err := h.service.AddRolePermissions(c.Request.Context(), userkit.AddRolePermissionsInput{
		Role:        userkit.RoleName(c.Param("role")),
		Permissions: input.Permissions,
	}); err != nil {
		writeError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *Handler) RemoveRolePermission(c *gin.Context) {
	if err := h.service.RemoveRolePermission(c.Request.Context(), userkit.RemoveRolePermissionInput{
		Role:       userkit.RoleName(c.Param("role")),
		Permission: userkit.Permission(c.Param("permission")),
	}); err != nil {
		writeError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *Handler) AssignRole(c *gin.Context) {
	var input struct {
		Role userkit.RoleName `json:"role"`
	}
	if err := decodeJSON(c, &input); err != nil {
		writeError(c, userkit.ErrInvalidInput)
		return
	}
	if err := h.service.AssignRole(c.Request.Context(), userkit.AssignRoleInput{
		UserID: c.Param("id"),
		Role:   input.Role,
	}); err != nil {
		writeError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *Handler) RemoveRole(c *gin.Context) {
	if err := h.service.RemoveRole(c.Request.Context(), userkit.RemoveRoleInput{
		UserID: c.Param("id"),
		Role:   userkit.RoleName(c.Param("role")),
	}); err != nil {
		writeError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func queryInt(c *gin.Context, key string) int {
	value, _ := strconv.Atoi(c.Query(key))
	return value
}

func bearerToken(header string) string {
	const prefix = "Bearer "
	if strings.HasPrefix(header, prefix) {
		return strings.TrimSpace(strings.TrimPrefix(header, prefix))
	}
	return strings.TrimSpace(header)
}

func decodeJSON(c *gin.Context, dst any) error {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxJSONBodyBytes)
	decoder := json.NewDecoder(c.Request.Body)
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

func writeError(c *gin.Context, err error) {
	status := statusCode(err)
	c.JSON(status, gin.H{"error": publicErrorMessage(err)})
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

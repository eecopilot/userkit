package ginadapter

import (
	"encoding/json"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/eecopilot/userkit"
	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
)

func TestRegisterLoginAndMe(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := testService(t)
	router := New(svc).Routes()

	register := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(`{"username":"alice","password":"password123"}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(register, req)
	if register.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", register.Code, register.Body.String())
	}

	login := httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(`{"identifier":"alice","password":"password123"}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(login, req)
	if login.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", login.Code, login.Body.String())
	}

	token := extractToken(t, login.Body.String())
	me := httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/me", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(me, req)
	if me.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", me.Code, me.Body.String())
	}

	users := httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/users/"+loginUserID(t, login.Body.String()), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(users, req)
	if users.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", users.Code, users.Body.String())
	}
}

func TestChangePassword(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := testService(t)
	router := New(svc).Routes()

	register := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(`{"username":"alice","password":"password123"}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(register, req)
	if register.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", register.Code, register.Body.String())
	}
	var auth map[string]any
	if err := json.Unmarshal(register.Body.Bytes(), &auth); err != nil {
		t.Fatal(err)
	}
	token, _ := auth["token"].(string)
	if token == "" {
		t.Fatal("expected token")
	}

	wrong := httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/me/change-password", strings.NewReader(`{"old_password":"nope","new_password":"newpass123"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(wrong, req)
	if wrong.Code == http.StatusOK {
		t.Fatalf("wrong old password should fail, got %d %s", wrong.Code, wrong.Body.String())
	}

	okRec := httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/me/change-password", strings.NewReader(`{"old_password":"password123","new_password":"newpass123"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	router.ServeHTTP(okRec, req)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", okRec.Code, okRec.Body.String())
	}

	oldLogin := httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(`{"identifier":"alice","password":"password123"}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(oldLogin, req)
	if oldLogin.Code == http.StatusOK {
		t.Fatal("old password should no longer work")
	}

	newLogin := httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(`{"identifier":"alice","password":"newpass123"}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(newLogin, req)
	if newLogin.Code != http.StatusOK {
		t.Fatalf("new password login expected 200, got %d: %s", newLogin.Code, newLogin.Body.String())
	}
}

func TestUsersRequiresAuth(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := New(testService(t)).Routes()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/users?limit=20&offset=0", nil)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestUsersListRequiresPermission(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := testService(t)
	router := New(svc).Routes()

	register := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(`{"username":"alice","password":"password123"}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(register, req)
	if register.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", register.Code, register.Body.String())
	}

	rec := httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/users?limit=20&offset=0", nil)
	req.Header.Set("Authorization", "Bearer "+extractToken(t, register.Body.String()))
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", rec.Code, rec.Body.String())
	}

	createdID := loginUserID(t, register.Body.String())
	if err := svc.AssignRole(req.Context(), userkit.AssignRoleInput{UserID: createdID, Role: userkit.RoleViewer}); err != nil {
		t.Fatalf("AssignRole() error = %v", err)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/users?limit=20&offset=0", nil)
	req.Header.Set("Authorization", "Bearer "+extractToken(t, register.Body.String()))
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 after viewer role, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestRoleManagementRequiresPermission(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := testService(t)
	router := New(svc).Routes()

	admin := registerAndLogin(t, router, "admin")
	target := registerAndLogin(t, router, "target")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/roles", nil)
	req.Header.Set("Authorization", "Bearer "+admin.Token)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 before role grant, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/permissions", nil)
	req.Header.Set("Authorization", "Bearer "+admin.Token)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 before permission list grant, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/roles", strings.NewReader(`{"name":"auditor","permissions":["user:list"]}`))
	req.Header.Set("Authorization", "Bearer "+admin.Token)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on create role before role grant, got %d: %s", rec.Code, rec.Body.String())
	}

	if err := svc.AssignRole(req.Context(), userkit.AssignRoleInput{UserID: admin.UserID, Role: userkit.RoleSuperAdmin}); err != nil {
		t.Fatalf("AssignRole(super_admin) error = %v", err)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/roles", nil)
	req.Header.Set("Authorization", "Bearer "+admin.Token)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for role list, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/permissions", nil)
	req.Header.Set("Authorization", "Bearer "+admin.Token)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for permission list, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Count(rec.Body.String(), `"user:list"`) != 1 {
		t.Fatalf("expected permissions list to contain user:list once, got %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/roles", strings.NewReader(`{"name":"auditor","permissions":["user:list"]}`))
	req.Header.Set("Authorization", "Bearer "+admin.Token)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on create role, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/roles/auditor/permissions", strings.NewReader(`{"permissions":["user:read"]}`))
	req.Header.Set("Authorization", "Bearer "+admin.Token)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on add role permissions, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/users/"+target.UserID+"/roles", strings.NewReader(`{"role":"auditor"}`))
	req.Header.Set("Authorization", "Bearer "+admin.Token)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on assign role, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/users?limit=20&offset=0", nil)
	req.Header.Set("Authorization", "Bearer "+target.Token)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected custom role to allow listing users, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodDelete, "/roles/auditor/permissions/user:list", nil)
	req.Header.Set("Authorization", "Bearer "+admin.Token)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on remove role permission, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/users?limit=20&offset=0", nil)
	req.Header.Set("Authorization", "Bearer "+target.Token)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected removed permission to forbid listing users, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodDelete, "/users/"+target.UserID+"/roles/auditor", nil)
	req.Header.Set("Authorization", "Bearer "+admin.Token)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on remove role, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestProfileAndAdminRoutesFollowRBAC(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := testService(t)
	router := New(svc).Routes()

	alice := registerAndLogin(t, router, "alice")
	bob := registerAndLogin(t, router, "bob")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPatch, "/users/"+alice.UserID, strings.NewReader(`{"full_name":"Alice Self"}`))
	req.Header.Set("Authorization", "Bearer "+alice.Token)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected self update 200, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/users/"+alice.UserID+"/permissions", nil)
	req.Header.Set("Authorization", "Bearer "+alice.Token)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected self permissions 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"user:update:self"`) {
		t.Fatalf("expected self permissions to include user:update:self, got %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/users/"+bob.UserID+"/permissions", nil)
	req.Header.Set("Authorization", "Bearer "+alice.Token)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected cross-user permissions 403, got %d: %s", rec.Code, rec.Body.String())
	}

	if err := svc.AssignRole(req.Context(), userkit.AssignRoleInput{UserID: alice.UserID, Role: userkit.RoleViewer}); err != nil {
		t.Fatalf("AssignRole(viewer) error = %v", err)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/users/"+bob.UserID+"/permissions", nil)
	req.Header.Set("Authorization", "Bearer "+alice.Token)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected viewer to read other user permissions, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPatch, "/users/"+bob.UserID, strings.NewReader(`{"full_name":"Bob Edited"}`))
	req.Header.Set("Authorization", "Bearer "+alice.Token)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected cross-user update 403, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/users/"+bob.UserID+"/disable", nil)
	req.Header.Set("Authorization", "Bearer "+alice.Token)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected disable without role 403, got %d: %s", rec.Code, rec.Body.String())
	}

	if err := svc.AssignRole(req.Context(), userkit.AssignRoleInput{UserID: alice.UserID, Role: userkit.RoleUserAdmin}); err != nil {
		t.Fatalf("AssignRole(user_admin) error = %v", err)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/users/"+bob.UserID+"/disable", nil)
	req.Header.Set("Authorization", "Bearer "+alice.Token)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected disable with user_admin 200, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestRegisterInvalidJSON(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := New(testService(t)).Routes()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(`{`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(`{"username":"alice","password":"password123","extra":true}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown field, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(`{"username":"alice","password":"password123"} {"username":"bob","password":"password123"}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for multiple JSON values, got %d", rec.Code)
	}
}

func TestLoginDisabledUserResponseIsSanitized(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := testService(t)
	router := New(svc).Routes()

	alice := registerAndLogin(t, router, "alice")
	if _, err := svc.DisableUser(context.Background(), alice.UserID); err != nil {
		t.Fatalf("DisableUser() error = %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(`{"identifier":"alice","password":"password123"}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "disabled") {
		t.Fatalf("disabled user detail should not be exposed: %s", rec.Body.String())
	}
}

func testService(t *testing.T) *userkit.Service {
	t.Helper()
	svc, err := userkit.NewService(newAdapterRepo(), userkit.Config{
		JWTSecret:  "test-secret-for-userkit",
		JWTIssuer:  "test-issuer",
		BCryptCost: bcrypt.MinCost,
	})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	return svc
}

func extractToken(t *testing.T, body string) string {
	t.Helper()
	const needle = `"token":"`
	start := strings.Index(body, needle)
	if start < 0 {
		t.Fatalf("token missing from body: %s", body)
	}
	start += len(needle)
	end := strings.Index(body[start:], `"`)
	if end < 0 {
		t.Fatalf("unterminated token in body: %s", body)
	}
	return body[start : start+end]
}

func loginUserID(t *testing.T, body string) string {
	t.Helper()
	const needle = `"id":"`
	start := strings.Index(body, needle)
	if start < 0 {
		t.Fatalf("id missing from body: %s", body)
	}
	start += len(needle)
	end := strings.Index(body[start:], `"`)
	if end < 0 {
		t.Fatalf("unterminated id in body: %s", body)
	}
	return body[start : start+end]
}

type authFixture struct {
	UserID string
	Token  string
}

func registerAndLogin(t *testing.T, router http.Handler, username string) authFixture {
	t.Helper()
	register := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(`{"username":"`+username+`","password":"password123"}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(register, req)
	if register.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", register.Code, register.Body.String())
	}

	login := httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(`{"identifier":"`+username+`","password":"password123"}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(login, req)
	if login.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", login.Code, login.Body.String())
	}

	return authFixture{
		UserID: loginUserID(t, login.Body.String()),
		Token:  extractToken(t, login.Body.String()),
	}
}

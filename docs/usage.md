# userkit 使用指南

`github.com/eecopilot/userkit` 是一个可复用的 Go 用户系统模块，提供注册、登录、JWT 校验、基础用户管理、PostgreSQL 持久化，以及 Gin 和标准库 `net/http` 的接入示例。

## 功能边界

- 使用 PostgreSQL 作为持久化存储。
- 使用 JWT Bearer Token，不提供 Session Cookie。
- 注册时 `email` 和 `username` 至少填写一个。
- 登录时使用 `identifier`，可以是邮箱或用户名。
- 密码最少 8 个字符，内部使用 bcrypt 哈希。
- 禁用用户不能登录，禁用用户的 token 校验会失败。
- `User` 对外返回不包含密码哈希。
- 内置最小可用 RBAC，支持角色、权限和角色分配接口。
- 自定义角色名使用小写字母、数字、下划线或短横线，权限名使用冒号分隔的小写动作段，例如 `report:view`。
- 不实现邮箱验证、找回密码、审计日志、多租户或 token 吊销。
- 不从环境变量读取配置，数据库连接和配置由接入项目传入。

## 安装

在接入项目中添加依赖：

```bash
go get github.com/eecopilot/userkit
go get github.com/jackc/pgx/v5
```

如果使用 Gin adapter，还需要：

```bash
go get github.com/gin-gonic/gin
```

## 数据库迁移

接入项目需要在启动前执行本仓库的迁移文件：

```text
migrations/001_create_users.sql
migrations/002_add_rbac.sql
```

迁移会创建 `users` 表、RBAC 所需的 `roles`、`permissions`、`role_permissions`、`user_roles` 表，并创建邮箱、用户名的大小写不敏感唯一索引。迁移中使用了 `pgcrypto` 扩展生成 UUID：

```sql
CREATE EXTENSION IF NOT EXISTS pgcrypto;
```

## 初始化服务

```go
package main

import (
	"database/sql"
	"time"

	"github.com/eecopilot/userkit"
	"github.com/eecopilot/userkit/postgres"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func newUserService(databaseURL string) (*userkit.Service, error) {
	db, err := sql.Open("pgx", databaseURL)
	if err != nil {
		return nil, err
	}

	repo := postgres.New(db)
	return userkit.NewService(repo, userkit.Config{
		JWTSecret:   "change-me-to-a-long-random-secret",
		JWTIssuer:   "my-app",
		JWTAudience: "my-app-users",
		TokenTTL:    24 * time.Hour,
	})
}
```

`Config` 字段说明：

| 字段 | 说明 |
| --- | --- |
| `JWTSecret` | 必填，用于 HS256 JWT 签名，至少 16 字节。 |
| `JWTIssuer` | JWT issuer，签发和校验时保持一致。 |
| `JWTAudience` | 可选 JWT audience；设置后签发和校验都会要求匹配。 |
| `TokenTTL` | token 有效期；未设置时默认 24 小时。 |
| `BCryptCost` | bcrypt cost；未设置时使用 `bcrypt.DefaultCost`。 |
| `Clock` | 可选时钟函数，主要用于测试。 |

## Gin 接入

单独启动一套路由：

```go
package main

import (
	"log"

	"github.com/eecopilot/userkit/ginadapter"
)

func main() {
	svc, err := newUserService("postgres://user:pass@localhost:5432/app?sslmode=disable")
	if err != nil {
		log.Fatal(err)
	}

	router := ginadapter.New(svc).Routes()
	log.Fatal(router.Run(":8080"))
}
```

挂载到已有 Gin engine：

```go
router := gin.Default()
ginadapter.New(svc).RegisterRoutes(router.Group("/api"))
```

完整 RBAC consumer 示例见 [examples/rbacdemo/README.md](/Volumes/hd/home/eep/project/userkit/examples/rbacdemo/README.md)。

## net/http 接入

```go
package main

import (
	"log"
	"net/http"

	"github.com/eecopilot/userkit/httpadapter"
)

func main() {
	svc, err := newUserService("postgres://user:pass@localhost:5432/app?sslmode=disable")
	if err != nil {
		log.Fatal(err)
	}

	handler := httpadapter.New(svc).Routes()
	log.Fatal(http.ListenAndServe(":8080", handler))
}
```

如果你需要一个带角色提升和角色管理演示的完整样例，可以直接运行 [examples/rbacdemo/server/main.go](/Volumes/hd/home/eep/project/userkit/examples/rbacdemo/server/main.go) 和 [examples/rbacdemo/promote/main.go](/Volumes/hd/home/eep/project/userkit/examples/rbacdemo/promote/main.go)。

## HTTP API

Gin adapter 和 `net/http` adapter 暴露相同的示例 API。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `POST` | `/auth/register` | 注册并返回 token。 |
| `POST` | `/auth/login` | 登录并返回 token。 |
| `GET` | `/me` | 使用 Bearer Token 获取当前用户。 |
| `GET` | `/users?limit=50&offset=0` | 需要 Bearer Token 和 `user:list` 权限，分页列出用户。 |
| `GET` | `/users/{id}` | 需要 Bearer Token，并满足 `user:read` 或本人访问。 |
| `GET` | `/users/{id}/permissions` | 需要 Bearer Token，并满足 `user:read` 或本人访问，返回该用户当前权限。 |
| `PATCH` | `/users/{id}` | 需要 Bearer Token，并满足 `user:update:any` 或 `user:update:self` 且本人。 |
| `POST` | `/users/{id}/enable` | 需要 Bearer Token 和 `user:enable` 权限。 |
| `POST` | `/users/{id}/disable` | 需要 Bearer Token 和 `user:disable` 权限。 |
| `POST` | `/users/{id}/reset-password` | 需要 Bearer Token 和 `user:reset_password` 权限。 |
| `GET` | `/permissions` | 需要 Bearer Token 和 `role:assign` 权限，返回去重后的权限列表。 |
| `GET` | `/roles` | 需要 Bearer Token 和 `role:assign` 权限。 |
| `POST` | `/roles` | 需要 Bearer Token 和 `role:assign` 权限，创建自定义角色。 |
| `POST` | `/roles/{role}/permissions` | 需要 Bearer Token 和 `role:assign` 权限，给角色增加权限。 |
| `DELETE` | `/roles/{role}/permissions/{permission}` | 需要 Bearer Token 和 `role:assign` 权限，移除角色权限。 |
| `POST` | `/users/{id}/roles` | 需要 Bearer Token 和 `role:assign` 权限。 |
| `DELETE` | `/users/{id}/roles/{role}` | 需要 Bearer Token 和 `role:assign` 权限。 |

示例 adapter 现在会对 `/me`、`/users*` 和角色管理接口执行 Bearer Token 校验，并基于内置 RBAC 做权限判断。真实项目如果需要更细粒度的业务权限，仍然可以在接入层继续叠加控制。

## RBAC

内置 RBAC 文档见 [docs/rbac.md](/Volumes/hd/home/eep/project/userkit/docs/rbac.md)。当前预置角色如下：

- `super_admin`
- `user_admin`
- `viewer`
- `user`

新注册用户默认会被分配 `user` 角色。

### 默认角色权限

| 角色 | 权限 |
| --- | --- |
| `super_admin` | `user:read`, `user:list`, `user:update:self`, `user:update:any`, `user:disable`, `user:enable`, `user:reset_password`, `role:assign` |
| `user_admin` | `user:read`, `user:list`, `user:update:self`, `user:update:any`, `user:disable`, `user:enable`, `user:reset_password` |
| `viewer` | `user:read`, `user:list` |
| `user` | `user:update:self` |

### 注册

```bash
curl -X POST http://localhost:8080/auth/register \
  -H 'Content-Type: application/json' \
  -d '{
    "email": "alice@example.com",
    "username": "alice",
    "password": "password123",
    "full_name": "Alice"
  }'
```

成功响应状态码为 `201`：

```json
{
  "user": {
    "id": "2d5d3f98-7cc4-4c1b-9c42-fd9b0d893f0c",
    "email": "alice@example.com",
    "username": "alice",
    "full_name": "Alice",
    "status": "enabled",
    "created_at": "2026-06-08T10:00:00Z",
    "updated_at": "2026-06-08T10:00:00Z"
  },
  "token": "jwt-token",
  "expires_at": "2026-06-09T10:00:00Z"
}
```

### 登录

```bash
curl -X POST http://localhost:8080/auth/login \
  -H 'Content-Type: application/json' \
  -d '{
    "identifier": "alice@example.com",
    "password": "password123"
  }'
```

`identifier` 可以传邮箱或用户名。

### 当前用户

```bash
curl http://localhost:8080/me \
  -H 'Authorization: Bearer jwt-token'
```

### 查询用户权限

```bash
curl http://localhost:8080/users/USER_ID/permissions \
  -H 'Authorization: Bearer jwt-token'
```

用户可以查询自己的权限；查询其他用户权限需要 `user:read` 权限。

```json
{
  "permissions": ["user:list", "user:read"]
}
```

### 列出用户

```bash
curl 'http://localhost:8080/users?limit=20&offset=0'
```

需要携带登录得到的 Bearer Token：

```bash
curl 'http://localhost:8080/users?limit=20&offset=0' \
  -H 'Authorization: Bearer jwt-token'
```

服务层会把 `limit <= 0` 规范为 `50`，最大值限制为 `200`，负数 `offset` 会规范为 `0`。

如果当前用户只有默认 `user` 角色，这个接口会返回 `403`；至少需要 `viewer`、`user_admin` 或 `super_admin` 角色。

### 更新用户

```bash
curl -X PATCH http://localhost:8080/users/USER_ID \
  -H 'Content-Type: application/json' \
  -d '{
    "email": "alice.new@example.com",
    "full_name": "Alice Updated"
  }'
```

`email`、`username`、`full_name` 都是可选字段，但至少需要传一个字段。更新后仍必须保留 `email` 或 `username` 中的至少一个。

默认 `user` 角色可以更新自己的资料，但不能更新其他用户。

### 启用或禁用用户

```bash
curl -X POST http://localhost:8080/users/USER_ID/disable
curl -X POST http://localhost:8080/users/USER_ID/enable
```

需要 `user:disable` 或 `user:enable` 权限。默认由 `user_admin` 和 `super_admin` 持有。

禁用后的用户不能登录，已有 token 在 `ValidateToken` 或 `/me` 中也会校验失败。

### 重置密码

```bash
curl -X POST http://localhost:8080/users/USER_ID/reset-password \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer jwt-token' \
  -d '{"new_password":"new-password123"}'
```

需要 `user:reset_password` 权限。默认由 `user_admin` 和 `super_admin` 持有。

### 角色管理

自定义角色名限制为 1 到 64 个字符，只允许小写字母、数字、下划线和短横线。自定义权限名限制为 1 到 128 个字符，使用冒号分段，每段只允许小写字母、数字、下划线和短横线，例如 `report:view` 或 `invoice:item:update`。

列出可用角色：

```bash
curl http://localhost:8080/roles \
  -H 'Authorization: Bearer admin-token'
```

创建自定义角色：

```bash
curl -X POST http://localhost:8080/roles \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer admin-token' \
  -d '{"name":"auditor","permissions":["user:list","user:read"]}'
```

给已有角色增加权限：

```bash
curl -X POST http://localhost:8080/roles/auditor/permissions \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer admin-token' \
  -d '{"permissions":["user:disable"]}'
```

移除角色权限：

```bash
curl -X DELETE http://localhost:8080/roles/auditor/permissions/user:disable \
  -H 'Authorization: Bearer admin-token'
```

给用户分配角色：

```bash
curl -X POST http://localhost:8080/users/USER_ID/roles \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer admin-token' \
  -d '{"role":"viewer"}'
```

移除用户角色：

```bash
curl -X DELETE http://localhost:8080/users/USER_ID/roles/viewer \
  -H 'Authorization: Bearer admin-token'
```

以上接口都需要 `role:assign` 权限，默认由 `super_admin` 持有。

列出当前系统已知权限：

```bash
curl http://localhost:8080/permissions \
  -H 'Authorization: Bearer admin-token'
```

返回值中的 `permissions` 已经去重并按名称排序：

```json
{
  "permissions": ["role:assign", "user:list", "user:read"]
}
```

## 直接使用 Service

如果不使用 HTTP adapter，可以直接调用核心服务：

```go
result, err := svc.Register(ctx, userkit.RegisterInput{
	Email:    "alice@example.com",
	Username: "alice",
	Password: "password123",
	FullName: "Alice",
})
if err != nil {
	return err
}

user, err := svc.ValidateToken(ctx, result.Token)
if err != nil {
	return err
}
_ = user
```

常用方法：

| 方法 | 说明 |
| --- | --- |
| `Register` | 注册用户并签发 token。 |
| `Login` | 校验邮箱或用户名和密码，并签发 token。 |
| `ValidateToken` | 校验 JWT，并读取用户当前状态。 |
| `GetUser` | 根据 ID 查询用户。 |
| `ListUsers` | 分页列出用户。 |
| `UpdateProfile` | 更新邮箱、用户名或姓名。 |
| `EnableUser` | 启用用户。 |
| `DisableUser` | 禁用用户。 |
| `ResetPassword` | 重置密码。 |
| `GetUserRoles` | 查询用户角色。 |
| `GetUserPermissions` | 查询用户权限。 |
| `HasPermission` | 判断用户是否具备某个权限。 |
| `AssignRole` | 给用户分配角色。 |
| `RemoveRole` | 移除用户角色。 |
| `ListRoles` | 列出系统角色。 |
| `ListPermissions` | 列出当前系统已知权限，返回去重后的权限列表。 |
| `CreateRole` | 创建自定义角色，可同时设置初始权限。 |
| `AddRolePermissions` | 给角色增加一个或多个权限。 |
| `RemoveRolePermission` | 从角色中移除一个权限。 |

## 错误处理

核心包暴露以下 sentinel errors，接入项目可以使用 `errors.Is` 判断：

| 错误 | HTTP 示例状态码 | 场景 |
| --- | --- | --- |
| `ErrInvalidInput` | `400` | 参数缺失、密码太短、无字段可更新等。 |
| `ErrInvalidCredentials` | `401` | 登录凭据错误。 |
| `ErrUnauthorized` | `401` | token 缺失、无效或过期。 |
| `ErrForbidden` | `403` | 已登录但没有足够权限。 |
| `ErrDisabledUser` | `401` | 用户已禁用。 |
| `ErrNotFound` | `404` | 用户不存在。 |
| `ErrConflict` | `409` | 邮箱或用户名唯一约束冲突。 |

## 本地测试

普通单元测试：

```bash
go test ./...
```

使用仓库内 `docker-compose.yml` 启动 PostgreSQL 后运行集成测试：

```bash
docker compose up -d postgres
set -a
. ./.env
set +a
go test ./... -tags=integration
```

集成测试会执行 `migrations/001_create_users.sql` 和 `migrations/002_add_rbac.sql`，并在测试前清空用户及 RBAC 相关表。

`docker-compose.yml` 会自动读取仓库根目录的 `.env`。如果修改 `USERKIT_POSTGRES_PASSWORD`，已有 Docker volume 中的旧数据库密码不会自动改变；需要同步修改数据库用户密码，或重建 volume。

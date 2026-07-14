# RBAC Demo

这个目录提供一个最小可运行的 consumer demo，演示如何在独立 Go 项目中接入 `userkit`，使用 PostgreSQL 或 SQLite 保存数据，并使用内置 RBAC 能力。

## 目录

- `server/main.go`：启动一个 Gin HTTP 服务，暴露 `userkit` 提供的用户和角色管理 API。
- `promote/main.go`：在 PostgreSQL 中把指定用户名提升为某个角色，默认用于初始化 `super_admin`。

## 使用 SQLite

SQLite 不需要单独安装数据库服务，也不需要手工执行迁移。启动 server 时会创建数据库文件并自动迁移：

```bash
go run ./examples/rbacdemo/server \
  -driver sqlite \
  -sqlite-path './userkit.db' \
  -jwt-secret 'change-me-to-a-long-random-secret' \
  -jwt-issuer 'rbac-demo' \
  -addr ':8080'
```

`-sqlite-path` 默认值为 `userkit.db`。数据库文件父目录必须已经存在，并且当前用户需要有读写权限。

## 使用 PostgreSQL

先执行迁移：

先执行迁移：

```bash
psql 'postgres://user:pass@localhost:5432/app?sslmode=disable' -f migrations/001_create_users.sql
psql 'postgres://user:pass@localhost:5432/app?sslmode=disable' -f migrations/002_add_rbac.sql
```

然后启动服务：

```bash
go run ./examples/rbacdemo/server \
  -driver postgres \
  -database-url 'postgres://user:pass@localhost:5432/app?sslmode=disable' \
  -jwt-secret 'change-me-to-a-long-random-secret' \
  -jwt-issuer 'rbac-demo' \
  -addr ':8080'
```

## 注册一个普通用户

```bash
curl -X POST http://localhost:8080/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"password123","full_name":"Alice"}'
```

新注册用户默认只有 `user` 角色，此时：

- 可以访问 `/me`
- 可以修改自己的资料
- 不能列出所有用户
- 不能分配角色

## 提升为超级管理员

### PostgreSQL

```bash
go run ./examples/rbacdemo/promote \
  -database-url 'postgres://user:pass@localhost:5432/app?sslmode=disable' \
  -username alice \
  -role super_admin
```

### SQLite

SQLite demo 当前通过 `sqlite3` 命令初始化第一个超级管理员。建议先注册用户，再执行：

```bash
sqlite3 ./userkit.db <<'SQL'
.timeout 5000
INSERT INTO user_roles (user_id, role_name, created_at)
SELECT id, 'super_admin', strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
FROM users
WHERE lower(username) = lower('alice')
ON CONFLICT (user_id, role_name) DO NOTHING;
SQL
```

如果 server 使用了不同的 `-sqlite-path`，这里也要使用同一个数据库文件。命令执行后重新登录，以便后续请求读取用户当前角色和权限。

## 登录并调用角色接口

```bash
curl -X POST http://localhost:8080/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"identifier":"alice","password":"password123"}'
```

拿到 token 后：

```bash
curl http://localhost:8080/roles \
  -H 'Authorization: Bearer YOUR_TOKEN'
```

查看当前可配置的权限字典：

```bash
curl http://localhost:8080/permissions \
  -H 'Authorization: Bearer YOUR_TOKEN'
```

查看某个用户当前实际拥有的权限：

```bash
curl http://localhost:8080/users/USER_ID/permissions \
  -H 'Authorization: Bearer YOUR_TOKEN'
```

给其他用户分配 `viewer`：

```bash
curl -X POST http://localhost:8080/users/USER_ID/roles \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer YOUR_TOKEN' \
  -d '{"role":"viewer"}'
```

也可以创建一个全新的角色，例如 `auditor`，再动态配置它能访问哪些功能：

```bash
curl -X POST http://localhost:8080/roles \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer YOUR_TOKEN' \
  -d '{"name":"auditor","permissions":["user:list","user:read"]}'
```

后续可以继续给这个角色增加权限：

```bash
curl -X POST http://localhost:8080/roles/auditor/permissions \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer YOUR_TOKEN' \
  -d '{"permissions":["user:disable"]}'
```

或者移除某个权限：

```bash
curl -X DELETE http://localhost:8080/roles/auditor/permissions/user:disable \
  -H 'Authorization: Bearer YOUR_TOKEN'
```

把 `auditor` 分配给用户：

```bash
curl -X POST http://localhost:8080/users/USER_ID/roles \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer YOUR_TOKEN' \
  -d '{"role":"auditor"}'
```

移除 `viewer`：

```bash
curl -X DELETE http://localhost:8080/users/USER_ID/roles/viewer \
  -H 'Authorization: Bearer YOUR_TOKEN'
```

## 适用场景

这个 demo 适合：

- 本地联调 `userkit` 的 RBAC
- 给接入项目提供参考代码
- 作为后续独立 demo app 的起点

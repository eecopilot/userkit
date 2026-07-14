# AGENTS.md

## 项目目标

这个项目是一个可复用的 Go 用户系统模块，module path 为 `github.com/eecopilot/userkit`。当前版本聚焦注册、登录验证、基础用户管理、PostgreSQL / SQLite 持久化、JWT 鉴权、最小可用 RBAC 和 Gin/`net/http` 接入，方便后续项目直接 import 使用。

## 当前版本边界

- 核心包优先，Gin 是推荐 HTTP 接入方式，同时保留标准库 `net/http` 适配示例。
- 提供 PostgreSQL 和 SQLite repository；SQLite 支持文件数据库和测试用内存数据库。
- 使用 JWT，不实现 Session Cookie。
- 用户管理仅覆盖基础能力：查询、列表、更新资料、启用/禁用、重置密码。
- 提供最小可用 RBAC：预置角色/权限、动态角色、权限配置和角色分配。
- 不实现角色继承、策略引擎、邮箱验证、找回密码、审计日志或多租户。
- 不从环境变量读取配置，数据库连接和配置由接入项目传入。

## 网络问题

- 可以使用本机的7890端口，走socks5代理。

## 当前 TODO

- [x] 初始化 Go module：`github.com/eecopilot/userkit`
- [x] 设计核心领域模型：用户、注册输入、登录输入、更新资料、密码重置、启用/禁用状态
- [x] 实现 PostgreSQL 存储层：创建、查询、邮箱/用户名查找、列表分页、更新、禁用/启用、密码哈希更新
- [x] 实现 SQLite 存储层、内嵌迁移、自动初始化和 repository 测试
- [x] 实现认证服务：注册、邮箱或用户名登录、密码哈希校验、JWT 签发、JWT 校验
- [x] 实现用户管理服务：查询用户、分页列表、更新基础资料、启用/禁用、管理员重置密码
- [x] 提供 Gin 示例接口：注册、登录、当前用户、用户列表、用户详情、更新、禁用/启用、重置密码
- [x] 保留 `net/http` 示例接口，方便不使用 Gin 的项目接入
- [x] 增加数据库迁移 SQL：创建用户表、唯一约束、索引、状态字段
- [x] 增加最小可用 RBAC：角色、权限、角色分配、动态角色和权限配置
- [x] 编写单元测试和集成测试入口
- [x] 生成中文 `AGENTS.md`
- [x] 生成中文使用文档 `docs/usage.md`

## 目录结构

- `config.go`、`model.go`、`repository.go`、`service.go`、`token.go`：核心 `userkit` 包。
- `postgres/`：PostgreSQL repository 实现，依赖 `database/sql` 和 `pgx` driver。
- `sqlite/`：SQLite repository、内嵌迁移和测试，使用纯 Go `modernc.org/sqlite` driver。
- `ginadapter/`：推荐的 Gin handler 示例。
- `httpadapter/`：标准库 `net/http` handler 示例。
- `migrations/001_create_users.sql`：PostgreSQL 用户表初始化迁移。
- `migrations/002_add_rbac.sql`：RBAC 角色、权限和关联表迁移。
- `docs/usage.md`：接入使用指南，覆盖数据库选型、PostgreSQL / SQLite 初始化和迁移、Gin/`net/http` 接入、HTTP API 和测试命令。
- `service_test.go`、`ginadapter/handler_test.go`、`httpadapter/handler_test.go`：单元测试。
- `postgres/repository_integration_test.go`：可选集成测试入口。

## 开发命令

```bash
go test ./...
```

可选 PostgreSQL 集成测试：

```bash
USERKIT_TEST_DATABASE_URL=postgres://user:pass@localhost:5432/userkit_test?sslmode=disable go test ./... -tags=integration
```

如果使用仓库内 `docker-compose.yml` 启动 PostgreSQL，默认测试连接串为：

```bash
set -a
. ./.env
set +a
go test ./... -tags=integration
```

`docker-compose.yml` 会自动读取仓库根目录的 `.env`。`.env` 供本地使用，`.env.example` 是模板，真实密码不要提交进仓库。

格式化：

```bash
gofmt -w *.go postgres/*.go sqlite/*.go httpadapter/*.go ginadapter/*.go
```

## 本地 Ubuntu Server 使用方法

开发者本机可通过局域网 SSH 连接 Ubuntu server：

```bash
ssh eep@192.168.1.30
```

远端项目路径：

```bash
/mnt/HD/home/eep/project/userkit
```

远端 Go 版本为 Go 1.24.3，建议优先使用固定路径执行测试，避免本机自动下载 toolchain：

```bash
cd /mnt/HD/home/eep/project/userkit
/usr/local/go/bin/go test ./...
```

远端 PostgreSQL 通过 Docker 运行，容器名和默认连接串来自 `.env`：

```bash
docker ps --format "{{.Names}} {{.Ports}}"
postgres://userkit:userkit@localhost:55432/userkit_test?sslmode=disable
```

如果修改 `.env` 中的 `USERKIT_POSTGRES_PASSWORD`，已有 Docker volume 中的旧数据库密码不会自动改变；需要同步修改数据库用户密码，或重建 volume。

如果需要启动 consumer demo，使用：

```bash
cd /mnt/HD/home/eep/project/userkit
nohup /usr/local/go/bin/go run ./examples/rbacdemo/server \
  -database-url "postgres://userkit:userkit@localhost:55432/userkit_test?sslmode=disable" \
  -jwt-secret "change-me-to-a-long-random-secret" \
  -jwt-issuer "rbac-demo" \
  -addr ":8080" > /tmp/userkit-rbacdemo-8080.log 2>&1 &
```

从本机或局域网访问 demo：

```bash
http://192.168.1.30:8080
```

重启 demo 时要注意 `go run` 会留下实际监听端口的编译产物进程。先查端口和相关进程，再一起停止：

```bash
ss -ltnp | grep ":8080"
ps -ef | grep -E "examples/rbacdemo/server|/tmp/go-build.*/server|userkit-rbacdemo" | grep -v grep
kill -TERM <pid...>
```

当前测试库中曾创建过以下 demo 用户，便于手工验证 RBAC：

- `rbacadmin225442` / `password123`：已有 `super_admin` 和 `user` 角色。
- `godtester` / `password123`：已有 `god`、`user`、`viewer` 角色。

常用手工验证接口：

```bash
curl -X POST http://192.168.1.30:8080/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"identifier":"godtester","password":"password123"}'

curl http://192.168.1.30:8080/permissions \
  -H 'Authorization: Bearer TOKEN'

curl http://192.168.1.30:8080/users/USER_ID/permissions \
  -H 'Authorization: Bearer TOKEN'
```

## 数据库迁移

PostgreSQL 接入项目需要在启动前依次执行 `migrations/001_create_users.sql` 和 `migrations/002_add_rbac.sql`。迁移会创建 `users` 表、RBAC 相关表，并为非空邮箱、非空用户名创建大小写不敏感唯一索引。

SQLite 推荐通过 `sqlite.Open(ctx, path)` 打开数据库。它会启用外键、WAL 和 busy timeout，并自动执行 `sqlite/migrations/` 中的内嵌迁移。如果接入项目自行创建 `*sql.DB`，需要先调用 `sqlite.Migrate(ctx, db)`，再使用 `sqlite.New(db)`。

## 接入示例

SQLite：

```go
db, err := sqlite.Open(context.Background(), "./userkit.db")
if err != nil {
	return err
}
defer db.Close()

repo := sqlite.New(db)
svc, err := userkit.NewService(repo, userkit.Config{
	JWTSecret: "change-me-to-a-long-random-secret",
	JWTIssuer: "my-app",
})
if err != nil {
	return err
}
```

PostgreSQL：

```go
db, err := sql.Open("pgx", databaseURL)
if err != nil {
	return err
}

repo := postgres.New(db)
svc, err := userkit.NewService(repo, userkit.Config{
	JWTSecret: "change-me-to-a-long-random-secret",
	JWTIssuer: "my-app",
})
if err != nil {
	return err
}

router := ginadapter.New(svc).Routes()
router.Run(":8080")
```

如果项目已经有自己的 Gin engine：

```go
router := gin.Default()
ginadapter.New(svc).RegisterRoutes(router.Group("/api"))
```

PostgreSQL 接入项目需要 import：

```go
import (
	"database/sql"

	"github.com/eecopilot/userkit"
	"github.com/eecopilot/userkit/ginadapter"
	"github.com/eecopilot/userkit/postgres"
	_ "github.com/jackc/pgx/v5/stdlib"
)
```

SQLite 接入项目需要 import：

```go
import (
	"context"

	"github.com/eecopilot/userkit"
	"github.com/eecopilot/userkit/sqlite"
)
```

## API 约定

- 注册时 `email` 和 `username` 至少填写一个。
- 登录时使用 `identifier`，可以是邮箱或用户名。
- 密码最少 8 个字符，服务内部使用 bcrypt 哈希。
- `User` 返回结构不包含密码哈希。
- 禁用用户不能登录；禁用用户的 token 校验会失败。
- 管理接口会基于内置 RBAC 做基础权限判断；真实项目如需更细粒度业务规则，可在接入层继续叠加控制。
- 当前 module 使用 Go 1.24.3。
- Gin 版本当前使用 `github.com/gin-gonic/gin v1.10.1`。

## 后续扩展建议

- 邮箱验证和找回密码。
- 更细粒度 RBAC、角色继承或策略引擎。
- 审计日志。
- 多租户隔离。
- refresh token 和 token 吊销。
- MySQL 或 Redis-backed repository。

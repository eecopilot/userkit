# userkit RBAC 设计

本文档定义 `userkit` 当前最小可用 RBAC 方案，目标是在不引入多租户、策略引擎、组织层级的前提下，为现有用户系统补齐“认证后还能细分权限”的基础能力。

## 目标

- 在现有 JWT 认证基础上增加基于角色的访问控制。
- 支持一个用户拥有多个角色。
- 支持一个角色包含多个权限。
- 支持“本人可操作”和“具备特定权限可操作别人”两种判断。
- 保持当前 `userkit` 作为 Go 模块的定位，不引入独立鉴权服务。

## 非目标

- 不实现完整策略引擎。
- 不实现租户隔离。
- 不实现资源级条件表达式。
- 不实现角色继承。
- 不实现审计日志。

## 核心概念

### 用户

系统中的登录主体。用户通过 JWT 完成身份认证。

### 角色

角色是权限集合。一个用户可以拥有多个角色。

### 权限

权限是可执行动作的最小单位，例如 `user:list`、`user:disable`。

## 预置角色

当前预置以下角色：

- `super_admin`
- `user_admin`
- `viewer`
- `user`

### 角色说明

- `super_admin`：拥有全部用户管理权限和角色分配权限。
- `user_admin`：拥有用户管理权限，但不具备超级管理员的保留能力扩展位。
- `viewer`：只允许查看用户数据，不允许修改。
- `user`：普通登录用户，仅允许查看和修改自己的基础资料。

## 预置权限

- `user:read`
- `user:list`
- `user:update:self`
- `user:update:any`
- `user:disable`
- `user:enable`
- `user:reset_password`
- `role:assign`

## 默认角色权限矩阵

| 角色 | 权限 |
| --- | --- |
| `super_admin` | `user:read`, `user:list`, `user:update:self`, `user:update:any`, `user:disable`, `user:enable`, `user:reset_password`, `role:assign` |
| `user_admin` | `user:read`, `user:list`, `user:update:self`, `user:update:any`, `user:disable`, `user:enable`, `user:reset_password` |
| `viewer` | `user:read`, `user:list` |
| `user` | `user:update:self` |

## 默认用户角色

- 新注册用户默认分配 `user` 角色。

## 接口授权矩阵

| 方法 | 路径 | 认证要求 | 授权要求 |
| --- | --- | --- | --- |
| `POST` | `/auth/register` | 无需登录 | 公开 |
| `POST` | `/auth/login` | 无需登录 | 公开 |
| `GET` | `/me` | 已登录 | 任意已登录用户 |
| `GET` | `/users` | 已登录 | `user:list` |
| `GET` | `/users/{id}` | 已登录 | `user:read` 或本人 |
| `GET` | `/users/{id}/permissions` | 已登录 | `user:read` 或本人 |
| `PATCH` | `/users/{id}` | 已登录 | `user:update:any` 或 `user:update:self` 且本人 |
| `POST` | `/users/{id}/enable` | 已登录 | `user:enable` |
| `POST` | `/users/{id}/disable` | 已登录 | `user:disable` |
| `POST` | `/me/change-password` | 已登录 | 当前用户本人 |
| `POST` | `/users/{id}/reset-password` | 已登录 | `user:reset_password` |
| `GET` | `/permissions` | 已登录 | `role:assign` |
| `GET` | `/roles` | 已登录 | `role:assign` |
| `POST` | `/roles` | 已登录 | `role:assign` |
| `POST` | `/roles/{role}/permissions` | 已登录 | `role:assign` |
| `DELETE` | `/roles/{role}/permissions/{permission}` | 已登录 | `role:assign` |
| `POST` | `/users/{id}/roles` | 已登录 | `role:assign` |
| `DELETE` | `/users/{id}/roles/{role}` | 已登录 | `role:assign` |

## 本人操作规则

以下接口允许“本人操作”：

- `GET /users/{id}`
- `GET /users/{id}/permissions`
- `PATCH /users/{id}`
- `POST /me/change-password`

规则如下：

- 如果访问的 `id` 与当前登录用户 ID 相同，则允许基于 `user:update:self` 或本人读取规则访问。
- 如果访问的是其他用户，则必须具备对应的管理权限。

## 数据库设计

RBAC 迁移会新增以下表：

- `roles`
- `permissions`
- `role_permissions`
- `user_roles`

### 表职责

- `roles`：角色定义表。
- `permissions`：权限定义表。
- `role_permissions`：角色与权限多对多关系。
- `user_roles`：用户与角色多对多关系。

## Service 层职责

`Service` 需要新增以下能力：

- 查询用户角色
- 查询用户权限
- 查询权限字典
- 判断用户是否具备某个权限
- 判断用户是否可以访问某个用户资源
- 创建角色
- 给角色增加权限
- 移除角色权限
- 分配角色
- 移除角色

## Adapter 层职责

适配层应在现有认证中间件基础上新增授权中间件：

- `RequirePermission(permission)`
- `RequireSelfOrPermission(permission)`

Gin 和 `net/http` 两套 adapter 保持一致行为。

## 测试要求

最小可用 RBAC 必须覆盖以下场景：

- 普通用户不能列出所有用户。
- 普通用户可以查看自己的资料。
- 普通用户不能查看或修改其他用户。
- `viewer` 可以读取用户，但不能修改。
- `user_admin` 可以执行用户管理接口。
- `super_admin` 可以分配角色。
- 用户被分配或移除角色后，权限判断立即生效。

## 实施顺序

1. 定义领域模型与权限矩阵。
2. 增加数据库 migration 和种子数据。
3. 扩展 repository 接口和 PostgreSQL / SQLite 实现。
4. 增加 service 层 RBAC 能力。
5. 在 adapter 中接入授权中间件。
6. 增加角色管理 API。
7. 补齐测试与文档。

## 当前进度

以下进度用于记录 RBAC 实施状态，便于后续持续推进。

- [x] 定义 RBAC 边界、角色、权限和接口授权矩阵
- [x] 新增 `docs/rbac.md` 设计文档
- [x] 新增 `migrations/002_add_rbac.sql`
- [x] 新增角色、权限、角色分配相关核心模型
- [x] 扩展 `Repository` 接口，加入 RBAC 相关方法
- [x] 实现 PostgreSQL repository 的 RBAC 基础读写能力
- [x] 实现 SQLite repository 的 RBAC 基础读写能力和内嵌迁移
- [x] 注册用户默认分配 `user` 角色
- [x] 用户查询和列表结果带出 `roles`
- [x] 扩展测试仓储以支持 RBAC 相关接口
- [x] 更新并通过当前测试，验证默认角色、角色分配、权限查询等基础行为
- [x] 实现 `service.go` 的 RBAC 业务能力
- [x] 增加 `HasPermission`、`CanAccessUser`、`AssignRole`、`RemoveRole` 等服务方法
- [x] 为 RBAC service 层补充基础权限测试
- [x] 在 Gin 和 `net/http` adapter 中增加授权中间件
- [x] 将权限正式挂到 `/users*` 路由
- [x] 区分未认证 `401` 与已认证但无权限 `403`
- [x] 增加角色管理 API
- [x] 增加 `GET /roles`、`POST /users/:id/roles`、`DELETE /users/:id/roles/:role`
- [x] 增加动态角色 API：`POST /roles`
- [x] 增加动态角色权限 API：`POST /roles/:role/permissions`、`DELETE /roles/:role/permissions/:permission`
- [x] 增加权限字典 API：`GET /permissions`
- [x] 增加用户权限查询 API：`GET /users/:id/permissions`
- [x] 为角色管理接口补充 adapter 级测试
- [x] 为动态角色创建、权限增删、权限即时生效补充 service 和 adapter 测试
- [x] 为权限字典去重列表补充 service 和 adapter 测试
- [x] 为用户权限查询补充 adapter 测试
- [x] 补齐 RBAC 核心场景测试
- [x] 更新 `docs/usage.md` 的 RBAC 使用说明
- [x] 整理 consumer demo 的 RBAC 示例

## 下一步

下一步可以根据真实项目需要继续扩展，例如更细粒度权限、角色初始化策略、审计日志或独立 server 形态。当前最小可用 RBAC 已经具备设计、实现、测试、文档和示例，并已支持通过 API 新增角色、给角色配置权限、再把角色分配给用户。

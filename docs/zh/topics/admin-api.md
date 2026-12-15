# 使用管理 API

Pasion 提供了 RESTful 管理 API，用于管理用户、会话和 OAuth 2.0 客户端。

## 动态注册策略

先执行 Pasion 数据库迁移并升级全部实例，再到 Padmin 的 **用户 → 登录账户 → 注册** 中管理策略。默认沿用服务端配置，保留旧版按登录方式设置的注册选项。管理员保存的覆盖策略在重启和重新部署后仍优先生效，不会改写配置文件或 Paloud 工作区设置。

使用管理员权限请求 `GET /api/admin/v1/registration-policy`，读取生效模式 `registration_mode`（旧配置可能为 null）、覆盖模式 `override_mode`（未覆盖时为 null）和版本号 `revision`。向同一地址发送 `PATCH` 时带上刚读取的版本号，例如 `{"registration_mode":"closed","revision":0}`。收到 HTTP 409 时请重新加载，核对最新策略后再保存。

- `open` 开放公开注册。启用密码登录时也会开放密码注册。
- `invite_only` 要求启用密码登录，注册时必须提交有效的邀请令牌。已有的有效令牌仍可使用。
- `closed` 关闭自助注册。已有用户仍可登录，管理员仍可创建账户。
- `inherit` 清除覆盖，恢复服务端已加载的配置。

共享同一 Pasion 数据库的所有实例从下一个请求起采用新策略，无需重启工作区。该策略仅控制 Pasion 注册。如另有独立的 Palpo 注册入口，请单独核对其设置。

## 私有社区账户

公开注册可以保持关闭。新增成员时，在 Padmin 的 **用户 → 登录账户 → 创建账户** 中创建用户，Pasion 会在 Palpo 上同步创建 Matrix 用户。

如果 Matrix 用户已存在，请先核实成员身份和所属服务器，再选择 **关联已有 Matrix 用户**，只输入本地用户名（如 `louise`）并确认。需要密码登录时，请在关联后的账户详情页设置密码。关联不会复制 Palpo 密码，也不会修改 Matrix 用户资料。

对应的管理接口为 `POST /api/admin/v1/users/link-existing`，JSON 请求体为 `{"username":"louise"}`。成功时返回新建的 Pasion 账户（201）。Matrix 用户不存在时返回 404，已有 Pasion 账户或不符合关联条件时返回 409。仅可关联正常使用的本地普通成员，排除管理员、访客、应用服务用户以及锁定、暂停或停用的账户。请先升级 Palpo，再升级 Pasion 和 Padmin，旧版 Palpo 无法确认关联资格。

## API 文档

完整的 API 文档以 OpenAPI 规范提供，可在 [API 参考](../api/index.html) 中查看。

## 认证方式

管理 API 支持两种认证方式：

### 1. 交互式认证

使用浏览器会话进行认证。适合通过 Web 界面手动管理：

```bash
# 先通过设备码流程获取令牌
pasion manage issue-compatibility-token --scope "urn:pasion:admin" <user_id>
```

### 2. OAuth 2.0 令牌

管理作用域只授予管理员用户（`admin` 标志为 `true`）。`client_credentials` 授权没有用户，**无法**获得管理 API 访问权限。

面向自动化工具，请由已有管理员通过 `POST /api/admin/v1/personal-sessions` 为某个管理员用户创建个人访问令牌：

```json
{
  "actor_user_id": "管理员用户ID",
  "human_name": "Provisioning bot",
  "scope": "urn:pasion:admin",
  "expires_in": 31536000
}
```

该用户一旦被撤销管理员、锁定或停用，令牌立即失效。建议为每个工具单独建一个管理员用户。

## 响应格式

管理 API 遵循 JSON API 规范，所有响应使用统一的 JSON 格式。

### 成功响应

```json
{
  "data": {
    "type": "user",
    "id": "01HFRQFT5QFBM3Y5BHNFHMP6M0",
    "attributes": {
      "username": "alice"
    }
  }
}
```

### 分页

列表端点使用基于游标的分页：

```bash
# 获取前 10 个用户
curl "https://auth.example.com/api/admin/v1/users?page[first]=10"

# 使用游标获取下一页
curl "https://auth.example.com/api/admin/v1/users?page[first]=10&page[after]=游标值"
```

响应中包含分页信息：

```json
{
  "page": {
    "has_next_page": true,
    "has_previous_page": false,
    "start_cursor": "...",
    "end_cursor": "..."
  }
}
```

## 常用操作

### 列出所有用户

```bash
curl -H "Authorization: Bearer $TOKEN" \
  https://auth.example.com/api/admin/v1/users
```

### 锁定用户

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  https://auth.example.com/api/admin/v1/users/$USER_ID/lock
```

### 终止用户的所有会话

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  https://auth.example.com/api/admin/v1/users/$USER_ID/sessions/kill
```

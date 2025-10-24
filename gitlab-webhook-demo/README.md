# GitLab Webhook 插件协议说明

## 1. GitLab Webhook 通讯协议

### 1.1 基本信息

- **HTTP 方法**: POST
- **内容类型**: application/json
- **传输协议**: HTTPS（生产环境推荐）/ HTTP

### 1.2 请求头（Headers）

GitLab webhook 请求包含以下重要的 HTTP 头：

| Header 名称 | 说明 | 示例值 |
|------------|------|--------|
| `X-Gitlab-Token` | 用于验证请求合法性的密钥令牌 | `your-secret-token` |
| `X-Gitlab-Event` | 事件类型标识 | `Push Hook`, `Merge Request Hook` |
| `X-Gitlab-Event-UUID` | 事件的唯一标识符（非递归） | `uuid-string` |
| `X-Gitlab-Webhook-UUID` | Webhook 的唯一标识符 | `uuid-string` |
| `X-Gitlab-Instance` | GitLab 实例的主机名 | `gitlab.example.com` |
| `User-Agent` | 包含 GitLab 版本信息 | `GitLab/16.x` |
| `Idempotency-Key` | 重试时保持一致的标识符 | `uuid-string` |

### 1.3 认证机制

1. **配置阶段**：在 GitLab 项目设置中配置 webhook URL 和 Secret Token
2. **请求阶段**：GitLab 在每次 webhook 请求中通过 `X-Gitlab-Token` 头发送密钥
3. **验证阶段**：接收端验证 `X-Gitlab-Token` 的值是否与配置的密钥匹配
4. **安全建议**：
   - 使用强随机字符串作为 token
   - 使用常量时间比较避免时序攻击
   - 生产环境使用 HTTPS

### 1.4 请求体（Payload）

请求体为 JSON 格式，包含事件相关的详细信息。常见字段：

```json
{
  "object_kind": "push",
  "event_name": "push",
  "before": "95790bf891e76fee5e1747ab589903a6a1f80f22",
  "after": "da1560886d4f094c3e6c9ef40349f7d38b5d27d7",
  "ref": "refs/heads/main",
  "project": {
    "id": 15,
    "name": "example-project",
    "description": "Example project",
    "web_url": "https://gitlab.example.com/user/example-project",
    "namespace": "user"
  },
  "commits": [
    {
      "id": "da1560886d4f094c3e6c9ef40349f7d38b5d27d7",
      "message": "Fix bug in authentication",
      "timestamp": "2025-10-24T02:00:00+00:00",
      "author": {
        "name": "Developer",
        "email": "developer@example.com"
      }
    }
  ],
  "user_name": "Developer",
  "user_email": "developer@example.com"
}
```

### 1.5 支持的事件类型

- Push Hook - 代码推送
- Merge Request Hook - 合并请求
- Issue Hook - Issue 事件
- Tag Push Hook - 标签推送
- Pipeline Hook - CI/CD 流水线
- Wiki Page Hook - Wiki 更新
- Deployment Hook - 部署事件
- 等等...

## 2. Go 语言实现 Demo

### 2.1 功能特性

本 demo 实现了一个简单的 GitLab webhook 接收服务器，具有以下功能：

- ✅ HTTP POST 请求处理
- ✅ Token 验证（防止未授权访问）
- ✅ 解析 GitLab webhook 头信息
- ✅ 解析和显示 JSON payload
- ✅ 健康检查端点
- ✅ 环境变量配置

### 2.2 快速启动

#### 编译运行

```bash
cd gitlab-webhook-demo
go run main.go
```

#### 使用自定义配置

```bash
export PORT=9000
export GITLAB_WEBHOOK_TOKEN="my-secret-token-123"
go run main.go
```

#### 构建二进制文件

```bash
go build -o webhook-server main.go
./webhook-server
```

### 2.3 测试

使用 curl 模拟 GitLab webhook 请求：

```bash
curl -X POST http://localhost:8080/webhook \
  -H "Content-Type: application/json" \
  -H "X-Gitlab-Token: your-secret-token" \
  -H "X-Gitlab-Event: Push Hook" \
  -H "X-Gitlab-Event-UUID: test-uuid-123" \
  -H "X-Gitlab-Webhook-UUID: webhook-uuid-456" \
  -H "X-Gitlab-Instance: gitlab.example.com" \
  -d '{
    "object_kind": "push",
    "event_name": "push",
    "ref": "refs/heads/main",
    "project": {
      "name": "test-project",
      "namespace": "username"
    }
  }'
```

健康检查：

```bash
curl http://localhost:8080/health
```

### 2.4 配置 GitLab

1. 进入项目 Settings → Webhooks
2. URL: `http://your-server:8080/webhook`
3. Secret Token: 设置与环境变量 `GITLAB_WEBHOOK_TOKEN` 相同的值
4. 选择需要触发的事件类型
5. 取消勾选 "Enable SSL verification"（仅限测试环境）
6. 点击 "Add webhook"

### 2.5 代码说明

**核心功能**：

1. **Token 验证** - 使用 `crypto/subtle.ConstantTimeCompare` 进行常量时间比较，防止时序攻击
2. **请求解析** - 提取并显示所有 GitLab 特定的 HTTP 头
3. **JSON 处理** - 解析 payload 并以格式化方式输出
4. **错误处理** - 对非法请求返回适当的 HTTP 状态码

**安全特性**：

- Token 常量时间比较
- 方法验证（仅接受 POST）
- 环境变量配置敏感信息
- 详细的日志记录

### 2.6 生产部署建议

1. **使用 HTTPS**：部署在支持 SSL/TLS 的反向代理后（如 Nginx）
2. **强 Token**：使用加密安全的随机字符串
3. **日志管理**：集成结构化日志系统
4. **监控告警**：添加指标收集和异常告警
5. **限流保护**：实现请求限流防止滥用
6. **签名验证**：考虑添加 HMAC 签名验证层

## 3. 参考资料

- [GitLab Webhooks 官方文档](https://docs.gitlab.com/ee/user/project/integrations/webhooks.html)
- [GitLab Webhook Events](https://docs.gitlab.com/ee/user/project/integrations/webhook_events.html)

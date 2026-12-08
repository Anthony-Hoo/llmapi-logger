# AGENTS.md

单机 AI API 审计代理：位于 Nginx 与 NewAPI 之间，转发并审计配置的 LLM 路由（Go、PostgreSQL、React 管理界面）。

## 构建与测试

- Go：`go vet ./...`，`go test -count=1 ./...`
- 前端（在 `internal/web/frontend` 下）：`pnpm test`，`pnpm build`

## 公开仓库

仓库及其历史、PR、CI 日志全部公开：不提交真实域名、地址、账号、客户数据或任何凭据；示例只用占位符和 `example.com`。

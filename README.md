# llmapi-logger

`llmapi-logger` 是放在客户端/Nginx 与 NewAPI 之间的单机 AI API 审计代理。

运行 NewAPI 时，常常说不清客户端到底发了什么、NewAPI 到底回了什么。把它放在 NewAPI 前面，LLM 请求和响应会加密存进 PostgreSQL，事后在网页里查看。不合规的请求可以在到达 NewAPI 之前拦下。

```text
Client -> Nginx -> llmapi-logger
                         |- configured LLM API -> intercept + audit -> NewAPI
                         |- safe non-LLM API --> passthrough --------> NewAPI
                         `- protected/unsafe mismatch -> 404
```

## 能做什么

- 逐条查看 LLM 请求和响应，包括 Header 和流式时序。
- 在网页里按对话和轮次浏览，下载重建出的请求/响应 JSON。
- 请求到达 NewAPI 前按规则拦截：限定某些模型只能由指定 User-Agent 调用，或按关键词拦截。
- 排查流式中断、上游报错和客户端取消，异常请求会保留响应的原始字节。
- 可选：对上 NewAPI 的用户和 Token，查看用量与实际扣费。

## 快速开始

两种方式都需要 PostgreSQL 和自己生成的 `admin_token`。

**Docker Compose**（自带 Nginx、PostgreSQL 和 NewAPI）：在 `configs/audit-proxy.docker.yaml` 里替换 `admin_token`，并把 `database_url` 中的 `REPLACE_WITH_DATABASE_PASSWORD` 换成数据库密码（改动不要提交），然后：

```bash
export POSTGRES_PASSWORD='同一个数据库密码'
docker compose build audit-proxy
docker compose up -d
```

客户端和 NewAPI 页面走 Nginx 的 `80` 端口。管理页面是 `http://127.0.0.1:8081/ui/`，用 `admin_token` 登录。

**本机二进制**：需要 Go 1.27+、Node.js 24、pnpm 10.15.0，以及可用的 PostgreSQL（空库）和 NewAPI。

```bash
mkdir -p ./data
cp ./configs/audit-proxy.example.yaml ./data/audit-proxy.yaml
# 编辑：admin_token、database_url、newapi.url、audit.staging.dir
bash ./scripts/build.sh
./bin/audit-proxy-linux-amd64 --config ./data/audit-proxy.yaml --validate-config
./bin/audit-proxy-linux-amd64 --config ./data/audit-proxy.yaml
```

`audit.staging.dir` 要改成运行账户可写的绝对路径，不能在 `audit.key` 所在目录内。Windows 用 `.\scripts\build.ps1`，产物是 `bin\audit-proxy-windows-amd64.exe`。客户端指向 `127.0.0.1:8080`，管理页面同上。

## 不做什么

- 看不到 NewAPI 后方的渠道选择、厂商原始请求和响应、内部重试。
- 只审计配置里列出的 LLM 路由，直通的请求不留记录。
- 正常请求校验后只留可重建的内容和哈希，不长期保存原始字节。
- 单机、单写者，不做高可用。
- 自身不提供 TLS，不保存用户的完整 API Key。

## 数据与安全

- 数据库和 `audit.key` 是同一个[备份集](doc/deployment/backup-and-restore.md)，丢了密钥，记录无法解密。
- 管理端只监听本机时也必须鉴权。
- 本仓库是公开的：真实 Token、密码、域名和 `audit.key` 不要提交。

## 接下来

- 配置：[示例配置](configs/audit-proxy.example.yaml)。
- 部署：[部署说明](doc/deployment/README.md)。
- 从 SQLite 升级：[PostgreSQL 迁移](doc/deployment/postgresql-migration.md)。
- 参与开发：先读 [AGENTS.md](AGENTS.md)，提交前运行：

```bash
go vet ./...
go test -count=1 ./...
cd internal/web/frontend && pnpm install --frozen-lockfile && pnpm test && pnpm build
```

## 许可证

[MIT License](LICENSE)

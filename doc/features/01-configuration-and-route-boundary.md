# 模块 01：配置、路由与单机边界

## 1. 目标

本文件是个人单机版配置 schema 的唯一来源。只暴露部署者真正需要的字段，writer、WAL、batch、checkpoint、连接池和 HTTP 超时使用代码内默认值。

`routes` 只定义需要审计和拦截的 LLM API 白名单，不用于枚举 NewAPI 的全部接口。进入数据端口的安全非 LLM 请求由 passthrough 透明转发；受保护 LLM 路径族和危险路径不能进入 passthrough。

## 2. 完整 YAML

~~~yaml
listen: 0.0.0.0:8080
admin_listen: 127.0.0.1:8081
newapi:
  url: http://127.0.0.1:3000
  proxy_url: ""
  response_header_timeout_seconds: 300
  preserve_host: false
  access_token: ""
  user_id: 0
mode: available
database_url: postgresql://audit_proxy:REPLACE_WITH_PASSWORD@127.0.0.1:5432/audit_proxy?sslmode=disable
key_path: ./data/audit.key
admin_token: "replace-with-a-random-token"
developer_login:
  enabled: false
shutdown_timeout_seconds: 30
retention_days: 30
insights:
  enabled: true
  vocabulary_file: ""
  context_windows: {}
org_reports:               # 可选，默认关闭（模块 23）
  enabled: false
  timezone: Asia/Shanghai
  week_start: monday
  idle_gap_seconds: 180
  ranked_clients: [codex, claude_code, opencode, dsh, pi, zcode, custom]
  anomaly:
    max_concurrent_roots: 10
    max_single_request_roots: 200
  llm_classification:
    enabled: false
agent_access:              # 可选，默认关闭（模块 25）；整段可省略
  enabled: false
  allow_write: false
  public_url: ""
audit:                     # 采集（模块 03 §13）；staging.dir 必填
  commit_retries: 3
  memory:
    stage_bytes: 8388608
    global_bytes: 268435456
  staging:
    dir: /var/lib/llmapi-logger/staging
    max_bytes: 4294967296
archive:                   # 冷归档（模块 26），默认关闭；整段可省略
  mode: "off"
  dir: ""
  encrypt: true
  run_at: "03:00"
  timezone: ""
  segment_max_bytes: 268435456
  conversation_min_turns: 16
  conversation_min_bytes: 16777216
  pass_audits: 5000
  run_deadline_minutes: 240
  verify_sample: 0.05

interceptors:
  require-client-credential:
    type: require_credential
  optional-body-limit:
    type: max_body_bytes
    config:
      max_bytes: 2097152

routes:
  - {id: openai-chat-completions, method: POST, path: /v1/chat/completions, match: exact, parser: openai.chat_completions, interceptors: [require-client-credential]}
  - {id: openai-completions, method: POST, path: /v1/completions, match: exact, parser: openai.completions, interceptors: [require-client-credential]}
  - {id: openai-responses, method: POST, path: /v1/responses, match: exact, parser: openai.responses, interceptors: [require-client-credential]}
  - {id: openai-responses-compact, method: POST, path: /v1/responses/compact, match: exact, parser: openai.responses_compact, interceptors: [require-client-credential]}
  - {id: anthropic-messages, method: POST, path: /v1/messages, match: exact, parser: anthropic.messages, interceptors: [require-client-credential]}
  - id: gemini-generate-content
    method: POST
    path: /v1beta/models/{model}:generateContent
    match: template
    parser: gemini.generate_content
    interceptors: [require-client-credential]
  - id: gemini-stream-generate-content
    method: POST
    path: /v1beta/models/{model}:streamGenerateContent
    match: template
    parser: gemini.stream_generate_content
    interceptors: [require-client-credential]
~~~

主配置由 --config 指定。YAML decoder 拒绝未知字段；个人部署不提供逐字段环境变量覆盖。

## 3. 固定内部默认值

| 项目 | 默认值 |
| --- | --- |
| read header / idle timeout | 10 s / 120 s |
| NewAPI dial | 10 s |
| NewAPI response header | 300 s，可配置 1–86400 s |
| 审计 Body 聚合块 | 约 1 MiB，自适应压缩后独立加密 |
| writer queue / batch | 1024 ops / 64 ops 或 5 ms |
| PostgreSQL lock timeout | 5 s |
| parser workers | 1 |
| parser 队列 | 一个 FIFO：`Notify` 与 pending 扫描在已有 100 个作业时拒绝，unified 的 `Submit` 在 4096 个时拒绝；每个作业从 claim 到保存最多 2 min（模块 05 §5） |
| unified 终结提交重试间隔 | 第 k 次重试前等 `min(100 ms × 2^(k-1), 1 s)` |
| unified 本地暂存写盘 | 每批最多攒 5 ms，每个文件每批 fsync 一次；待写队列 4096 条 |
| NewAPI 管理请求 / 用户目录刷新 | 10 s / 5 min |
| graceful shutdown | 30 s，可配置 1–86400 s |

新增调优项前必须先有基准或故障测试证明需要。

## 4. 校验

启动与 validate-config 共用以下检查：

1. listen 与 admin_listen 合法且不相同。
2. `newapi.url` 只有 http/https scheme、host、可选端口；禁止 userinfo、path、query、fragment。
3. `newapi.proxy_url` 为空表示直接连接；非空时必须是绝对 `http://host[:port]` 或 `https://host[:port]`，禁止前后空白、userinfo、任何 path（包括 `/`）、query 和 fragment，端口必须合法。
4. `newapi.response_header_timeout_seconds` 为 1–86400；默认 300 秒。
5. `newapi.access_token` 与 `newapi.user_id` 成对可选：前者为空时后者必须为 0；前者非空时不能包含空白，且 user_id 必须为正整数。
6. mode 只能是 available 或 strict。
7. database_url 为 PostgreSQL URL，key_path 非空且父目录可创建；旧 YAML db_path 被拒绝。
8. `shutdown_timeout_seconds` 为 1–86400；默认 30 秒。
9. retention_days 为 0 或 1–3650；0 表示禁用自动清理。开启冷归档时它决定哪些记录到期可归档，必须大于 0，而直接删除不再组装（第 19 项）。
10. admin_token 在任何 admin_listen 下都必须非空且不能包含空白字符；监听非 loopback 时还必须由部署者提供 TLS 或可信反代。
11. `developer_login.enabled` 默认 false。启用后开发者用 NewAPI 用户 API Key 登录并只读取自己 Key 的记录（[模块 19](19-developer-key-session.md)）；它只依赖已必填的 `newapi.url`，不需要 `newapi.access_token`/`user_id`。主密钥不可用时该登录自动保持关闭。
12. `insights.enabled` 默认 true，控制上下文分析与用量洞察（[模块 20](20-context-insights.md)）；省略整个 `insights` 块或只写部分字段时保持默认。`insights.vocabulary_file`（工具词表 / 注入标记 / Agent 标识覆盖）可选，为空表示只用内嵌默认值；非空时不能带前后空白，且启动时必须已存在并且是普通文件。配置校验只检查文件存在，不读取内容，格式由加载方解析。路径应放在仓库外。`insights.context_windows` 可选，按模型 id 覆盖内嵌的上下文窗口：键不能为空、不能含空白或 NUL，仅大小写不同的键视为重复；值必须为正整数。`insights.pricing_file` 已废弃（成本改为 NewAPI 实际计费，见[模块 21](21-newapi-billing.md)）：仍可解析以免旧配置启动失败，但不校验、不读取，启动时输出一次警告。
13. `org_reports.enabled` 默认 false（[模块 23](23-org-project-reports.md)）；关闭时整个块不做任何校验，不提取、不跑作业、`/api/v1/org/*` 一律 404。开启时必须同时配置 `newapi.access_token`/`user_id` 且 `insights.enabled=true`，否则拒绝启动；`timezone` 必须是可加载的 IANA 时区（二进制内嵌 tzdata）；`week_start` 只能是 `monday`/`sunday`；`idle_gap_seconds` 为 1–3600；`ranked_clients` 为 1–64 个互不重复的小写客户端键（只校验格式，不要求已出现在词表里，以便先列出后续覆盖才加入的客户端）；`anomaly` 两个阈值为 1–1000000；`llm_classification.enabled` 是原 M5 设计留下的保留字段，对应功能已由顶层 `session_analysis`（[模块 24](24-session-analysis.md)）提供，必须为 false。项目组、项目和规则存数据库，不进 YAML。`session_analysis` 的运行时间和 `llm` 一节（`allow_non_local` 除外）可以由管理员在管理页面上修改：保存的值存数据库（`runtime_settings`），覆盖 YAML 里的同名项，直到在页面上恢复；规则见 [24 §4.1](24-session-analysis.md)。`org_reports` 的 `idle_gap_seconds`、`ranked_clients` 和 `anomaly` 两个阈值也是这样（[23 §3](23-org-project-reports.md)）。
14. `agent_access.enabled` 默认 false（[模块 25](25-agent-access.md)）；整段可省略，关闭时整段不做校验，不注册 `/api/agent/` 与 `/api/v1/agent-access/*` 下的任何路由。开启时要求存储支持 Agent 令牌；`available` 模式下数据库在启动时不可用，则模块不装配、记一条告警，门面返回 `FEATURE_DISABLED`，代理照常转发。`allow_write` 默认 false，决定能否签发读写档的 Agent 令牌以及读写档令牌能否调用写接口。`public_url` 是写进安装提示词的对外地址，为空时使用用户当前访问的地址；非空时必须是 http/https 地址，有主机，可以带端口与路径（管理面可能挂在反向代理的子路径下），不能带空白、userinfo、query 和 fragment，且只能由 ASCII 字母、数字与 `-._~:/%[]` 组成、最长 2048 个字符（安装提示词把它写进 shell 命令，同一规则在那里也检查；见[接口合同](25-agent-access-contract.md) §8.1）。为空时取浏览器这次访问的协议与 Host，不读转发头，所以 TLS 终止在反向代理、或管理面挂在子路径下的部署必须设置它。因为配置加载是严格模式，升级时先部署包含模块 25 的版本、再写这一段，回滚前先删掉这一段（[部署说明](../deployment/README.md)）。
15. interceptor id 唯一，type 已注册，type-specific config 可解析；未知 type 启动失败。
16. route id 唯一，method/path/parser 非空，引用的 interceptor 必须存在。
17. match 只能是 exact 或 template，规则不得重叠。
18. `audit` 段是采集会话的参数（模块 03 §13）；`staging.dir` 必填，其余可省略。加载从默认值开始解码，只写部分字段时其余取默认（`internal/config/audit.go`）：

    | 键 | 默认 | 校验 |
    | --- | --- | --- |
    | `write_path` | `unified` | 不选择任何东西，可以省略或写 `unified`；写 `legacy` 时校验失败，错误说明 legacy 写入路径已在这个版本删去；其他值也拒绝 |
    | `commit_retries` | 3 | 0–5；`CommitAudit` 失败后重试几次，管理页面保存的值覆盖它（模块 10 §11） |
    | `memory.stage_bytes` | 8 MiB（8388608） | 不小于 1 MiB（1048576），不大于 `memory.global_bytes` |
    | `memory.global_bytes` | 256 MiB（268435456） | 只受上一行约束 |
    | `staging.dir` | 空 | 两种模式下都必填；必须是绝对路径，不能是 `key_path` 所在的目录，也不能包含它或位于其中。按写下的路径和跟随符号链接后的实际位置各比一次（还不存在的部分按将来创建的位置算，`key_path` 本身是链接时按它指向的文件算；`key_path` 按写下的样子解析，与打开密钥时相同，Unix 上 `..` 从它前面那个链接指向的位置往上走，`..` 出现在还不存在的目录之后时无法判断去向，直接拒绝）；这项比较在加载配置时做（validate-config 也做），运行中改动的链接看不到 |
    | `staging.max_bytes` | 4 GiB（4294967296） | 必须为正；限制暂存目录里全部普通文件的大小，包括导入时改名保留的文件 |

    `staging.dir` 只在启动时检查（`internal/audit/staging` 的 `PrepareDirectory`），validate-config 不检查：不存在就以 0700 创建；Unix 上要求属主是进程用户、组和其他用户没有任何权限，Windows 上交给目录 ACL；还要能在里面创建并删除一个探针文件。检查不通过（或目录没有配置）时，两种模式下审计都不可用，与此前 strict 的处理相同：关闭存储，记一条 `audit staging unavailable`（带 `mode`、`error_category=staging_unavailable` 和 `reason`：`not_absolute`、`create_failed`、`inspect_failed`、`not_directory`、`wrong_owner`、`open_permissions`、`not_writable`，没有配置时为 `staging_unavailable`；不带路径和错误原文），以不可用的审计管理器运行：available 模式照常转发、不建 audit，strict 模式在准入时回 `503`。没有暂存就会丢掉超出内存预算的 Body，又没有别的写入路径可退，所以不提供不带暂存运行的方式；以前 available 模式退回 legacy 写入的做法已经没有了。这个判断在启动导入和 `RecoverInterruptedAudits` 之前做：目录不可用就像暂存文件全都读不出来：此时恢复会把带着暂存块中断的 audit 不带这些块就终结（与导入读不出文件时中止的理由相同，第 3 阶段设计 R.3 第 2 条）。所以不恢复、不终结任何记录，中断的 audit 原样保持未终结；目录修好、重启之后按正常顺序先导入暂存块，再恢复。

    目录可用时，启动先导入上次留下的暂存文件（模块 03 §13.6）；导入时存储报错或有文件读不出来，审计在两种模式下都不可用（日志 `audit staging import failed`）。配置加载是严格模式，不认识这一段的旧版本会拒绝启动；这个版本又要求这一段，所以升级前先准备暂存卷并写好 `staging.dir`（[部署说明](../deployment/README.md) 3.3）。
19. `archive` 段是冷归档（[模块 26](26-cold-archive.md)），整段可省略；加载从默认值开始解码，只写部分字段时其余取默认（`internal/config/archive.go`）。`mode` 省略、为空或为 `off` 时这一段不做任何其他检查。开启时：

    | 键 | 默认 | 校验 |
    | --- | --- | --- |
    | `mode` | `off` | `off`、`export_only`、`archive_then_delete` 之一。`export_only` 只导出；`archive_then_delete` 在导出之后校验并移除格式版本不低于 1 的分段里的成员（内置格式版本是 1）；试行格式版本 0 的包从不作为移除依据（模块 26 §2、§17.2、§18.7） |
    | `dir` | 空 | 必填，绝对路径；不能是 `key_path` 所在的目录、包含它或位于其中（5.7 第 4 条护栏）；也不能与 `audit.staging.dir` 相同、包含它或位于其中。与 `staging.dir` 一样，按写下的路径和跟随符号链接后的实际位置各比一次，在加载配置时做，运行中改动的链接看不到 |
    | `encrypt` | `true` | `false` 时数据文件是不加密的 `.jsonl.gz` |
    | `run_at` | `03:00` | `HH:MM`，每天运行的本地时间 |
    | `timezone` | 空 | 非空时是可加载的 IANA 名称；为空时取 `org_reports.timezone`，不论组织周报是否开启 |
    | `segment_max_bytes` | 268435456（256 MiB） | 16 MiB 到 4 GiB |
    | `conversation_min_turns` | 16 | 1 到 1000000 |
    | `conversation_min_bytes` | 16777216（16 MiB） | 1 到 4 GiB |
    | `pass_audits` | 5000 | 1 到 10000 |
    | `run_deadline_minutes` | 240 | 1 到 1440 |
    | `verify_sample` | 0.05 | 0 到 1；每个包至少比对一条 |

    另外要求 `retention_days > 0`（5.7 第 1 条护栏：到期的判定与 retention 相同）。开启后 retention 的直接删除不组装（第 2 条），启动日志提示热库会持续增长。归档目录本身只在启动时检查，规则与 `staging.dir` 相同（不存在就以 0700 创建，Unix 上属主是进程用户、没有组和其他用户的权限，能写）；不过时归档 runner 不组装、记 `archive runner unavailable`，代理和审计照常工作。配置加载是严格模式：先部署含模块 26 的版本，再写这一段；回滚前先删掉它（[部署说明](../deployment/README.md)）。

validate-config 只检查配置，不要求 DB 或 NewAPI 在线。

## 5. Matcher

exact 要求 Method 和 Path 完全相同。template 首版只支持一个完整 {model} segment，字符集固定为 [A-Za-z0-9._-]+，不得跨斜杠。不支持任意正则、prefix、星号或 catch-all。

~~~go
type RouteMatch struct {
    RouteID    string
    Parser     string
    Interceptors []string
    PathParams map[string]string
}

type Matcher interface {
    Match(method, escapedPath string) (RouteMatch, bool)
    AllowsPassthrough(escapedPath string) bool
}
~~~

匹配输入使用 Request.URL.EscapedPath；Query 不参与。Matcher 同时维护“可审计 route”和“受保护路径族”：

- exact route 的规范路径及其后代均受保护，Method 不参与 passthrough 放行判断。
- template route 的固定前缀家族受保护；例如配置 `/v1beta/models/{model}:generateContent` 后，同一前缀下未配置的动作也不会直通。
- percent-encoded 和有限层数的重复编码等价路径按解码后的形式判断，不能通过编码改写逃逸。
- 尾随斜杠、重复斜杠、反斜杠、encoded slash/backslash、dot segment、非法 escape 等非规范路径全局 fail-closed。

## 6. 三态数据面分发

Nginx 示例把全部 NewAPI 数据面请求交给本进程，分发器按以下顺序判断：

1. `Match(method, escapedPath)` 命中：建立 audit，执行该 route 的 interceptor chain，通过后走审计代理。
2. 未命中且 `AllowsPassthrough(escapedPath)` 为 true：走无审计 passthrough，透明转发 Method、Path、Query、Header 和 Body，不执行 interceptor、不创建 audit_records。
3. 其余情况：交给受限代理返回固定 404，不访问 NewAPI，不创建 audit_records。

第二类仅用于真正无关且路径规范的 NewAPI 请求，例如 `GET /v1/models`、登录、管理、健康检查或 NewAPI 前端资源。配置路径的错误 Method、exact 子路径、template 家族、编码等价形式和危险路径属于第三类。错误响应不回显 Query、Header 或 token。

~~~json
{"error":{"code":"audit_route_not_allowed","message":"route is not enabled"}}
~~~

## 7. NewAPI Rewrite 与显式代理

整个进程只有一个 `newapi.url`，以及一个可选的 `newapi.proxy_url`：

- Scheme 与 URL.Host 来自 `newapi.url`。出站 Host 默认也来自该 URL；`newapi.preserve_host: true` 时改为保留入站 Host。
- Path、RawPath、RawQuery、ForceQuery 来自入站请求。
- 不修改 Method、Body、ContentLength、TransferEncoding 或认证 Header。
- 请求不能通过 Header、Query 或 route 选择其他后端。
- 审计代理和 passthrough 共享同一套 Rewrite 和 Transport 参数。
- `newapi.response_header_timeout_seconds` 同时应用于两个分支，限制等待上游响应头/流式首包的时间。
- `newapi.proxy_url` 只控制本程序到 `newapi.url` 的 Transport；它不改变目标 URL、Host、审计阶段或路由边界。
- `newapi.proxy_url` 为空时固定直连，不读取 `HTTP_PROXY`、`HTTPS_PROXY` 或 `NO_PROXY`；非空时所有 NewAPI 请求都经过该显式 HTTP(S) 代理，HTTPS 目标使用标准 CONNECT。

`newapi.access_token` 与 `newapi.user_id` 配置后，程序使用同一 `newapi.url` 和显式代理执行两类只读管理请求：每五分钟同步全站用户的安全字段，以及按 LLM 响应中的 `X-Oneapi-Request-Id` 查询全站日志并回填调用者身份。失败只记录安全 warning，不影响审计代理、passthrough 或已完成的响应。该管理凭证不参与客户端 LLM 请求鉴权，也不得返回到管理 API、数据库或日志。两项都留空/0 时完全关闭 NewAPI 调用者识别。

`newapi.preserve_host` 只改变出站 Host，不改变连接目标；可信边缘建立的 `X-Forwarded-Host`、`X-Forwarded-Port` 与其他 `X-Forwarded-*` 一并透传。首版不提供任意 explicit Host 值、SOCKS/PAC 或带凭据的代理 URL。

## 8. 入站拦截边界

只有 Matcher 命中的 LLM API 请求才执行有序 interceptor chain。Matcher 命中后、ReverseProxy 接触 NewAPI 前运行；首个 reject 立即返回，不再运行后续模块，也不创建 request_sent_to_newapi 或响应阶段。passthrough 请求完全绕过 interceptor 和 audit；interceptor 配置不能扩大 route 或把受保护路径改为直通。

metadata interceptor 只读取克隆后的 Method、Path、Query、Header、ContentLength 和 route 参数，不读取或修改 Body。body interceptor 必须显式声明上限；引擎只预读一次，超过上限在调用 NewAPI 前返回 `413` 和 `block_code=body_too_large`，允许时用原始字节重新构造 Body。未配置 body interceptor 的路由保持原有流式行为。

模块 panic 或返回 error 时统一 fail-closed 为 503，与 available/strict 无关。完整接口和扩展步骤见[模块 17](17-request-interceptor-chain.md)。

## 9. Key 与模式

key_path 指向 32-byte 主密钥：存在则读取；不存在时，只有数据库里没有 audit 记录、没有完整性事件、也没有冷归档分段，并且（`archive.mode` 不为 `off` 时）归档目录里没有任何 `*.manifest.json`，才用 crypto/rand 原子生成（规则见[模块 09](09-security-encryption-and-redaction.md) §3）；否则按密钥不可用处理。归档的包全部由这把密钥派生的子密钥加密和签名，它的备份必须与归档盘分开存放（模块 26 §23）。Unix 创建权限设为 0600；Windows 依赖 key 所在目录的当前用户 ACL，并在文档中明确要求使用私有数据目录。key 内容不写日志或数据库。

服务可先启动 listener，再检查审计依赖。

available：key/DB 不健康时仍转发，写结构化日志；DB 恢复后 best-effort 写 audit_gaps，不伪造完整 audit。

strict：每个白名单请求访问 NewAPI 前检查 key、DB、writer 和 writer queue，并同步提交 BeginAudit；失败返回 503。parser queue 不参与 admission。两种模式都不保证突然退出时零缺口。

## 10. 管理面

admin_listen 默认 127.0.0.1:8081，提供 health、ready、audit 列表/详情、verified reconstructed JSON、SSE timeline、异常 raw Body 和动态拦截规则。无论监听地址是否 loopback，所有管理 API 都必须鉴权。CLI 使用静态 Bearer token；Web UI 登录成功后使用七天过期的 HttpOnly Cookie。启用 `developer_login` 后另有一种身份：NewAPI 用户提交自己的 API Key 登录，只读取该 Key 产生的记录，且不能访问 health、ready、调用者目录、UA 规则与关键词规则（[模块 19](19-developer-key-session.md)）。启用 `agent_access` 后还有第三种凭据：本机编码 Agent 经命令行 `llmaudit` 持有的 Agent 令牌，只能调用 `/api/agent/v1/*`，身份与可见范围同签发它的网页会话（[模块 25](25-agent-access.md)）。普通列表只额外解密入站 User-Agent，用于展示和筛选；其他 Header、Request-URI、Body 与 conversation 不进入列表。详情会解密 Request-URI 和逐项 Header/Trailer 值；raw request/response Body 只对 `retention_state=full` 按需读取，metadata 使用 reconstructed API。静态 UI shell 不返回数据，可以先加载并让用户输入 token。管理面不进入公开 NewAPI server。

## 11. 测试

- 默认七条 route、`/v1/models` 等安全 passthrough 和相邻负例。
- 错误 Method、exact 子路径、template 家族未配置动作、percent/double encoding、尾随/重复斜杠、反斜杠、encoded slash 和 dot segment 均 fail-closed，Fake NewAPI 零调用。
- unknown YAML、重复 id、重叠模板。
- `newapi.url` 带 path/query/userinfo。
- `newapi.proxy_url` 的空值直连、合法 HTTP(S) 代理，以及 userinfo/path/query/fragment/非法端口负例。
- `newapi.access_token`/`newapi.user_id` 成对校验；关闭时不创建管理客户端，启用时只能读取安全用户目录和精确 request-id 日志。
- 环境中设置 `HTTP_PROXY`/`HTTPS_PROXY` 时，空 `newapi.proxy_url` 仍直连；显式配置时 Fake NewAPI 只能通过 Fake Proxy 收到请求。
- available DB 失败仍转发。
- strict key/DB 不健康返回 503，Fake NewAPI 未收到请求。
- loopback 和非 loopback 的管理 API 在无 token/错误 token 时均返回 401。
- interceptor 顺序、首个 reject 短路、模块异常 fail-closed，且 Fake NewAPI 未收到被拦截请求。
- 未启用 body interceptor 时保持流式；启用后允许请求的 replay Body 与原字节一致。
- health、登录、管理、模型列表和前端页面通过 passthrough 到达 NewAPI，不产生 audit 或 interceptor 调用。
- Body 超限固定返回 `413`，审计记录 `block_code=body_too_large`。
- 关键词规则动态 CRUD 保存即生效；命中在 NewAPI 前返回本地 `400`，规则表为空时不拦截；扫描失败按策略 fail-open。
- 列表 API 支持 `upstream_error_class` 筛选并返回 `parsed_error_type`/`parsed_error_code`/`upstream_error_class`。

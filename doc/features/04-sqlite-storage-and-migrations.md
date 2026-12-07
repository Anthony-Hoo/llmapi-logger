> 历史格式说明：本模块描述 v0.6.0 的 SQLite schema12，现仅用于离线导入和兼容验证。当前运行时采用 PostgreSQL，参见 [迁移方案](../design/postgres-history-storage.md) 与 [部署步骤](../deployment/postgresql-migration.md)。不要对生产旧库执行本文历史清库操作。

# 模块 04：SQLite 存储与迁移

## 1. 目标

个人单机版使用一个 SQLite WAL 数据库保存 HTTP 边界证据、内容寻址的对话轮次、多模态对象、NewAPI 调用者关联、动态 User-Agent 规则、动态关键词规则和完整性事件。所有写入继续经过单 writer goroutine；管理查询使用独立只读连接池。

当前 schema generation 为 2，不兼容旧审计数据。目标不是把旧的“每个请求保存一份完整上下文”原地转换，而是在升级时破坏性重建审计表，避免继续携带旧结构和 O(n²) 数据。

## 2. 连接与 migration

~~~text
internal/storage/sqlite/{open.go,migrate.go,writer.go,reader.go,recovery.go}
internal/storage/sqlite/{graph_writer.go,graph_reader.go,timeline_reader.go,integrity.go}
internal/storage/sqlite/migrations/{001_init.sql,...,009_newapi_billing.sql,010_content_policy_rules.sql,011_upstream_error_class.sql}
~~~

固定连接参数：

~~~go
writerDB.SetMaxOpenConns(1)
writerDB.SetMaxIdleConns(1)
readerDB.SetMaxOpenConns(4)
readerDB.SetMaxIdleConns(2)
~~~

固定 pragma：

~~~sql
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
PRAGMA busy_timeout=5000;
PRAGMA foreign_keys=ON;
~~~

reader 额外设置 `query_only=ON`。关闭时 best-effort 执行 `wal_checkpoint(PASSIVE)`。

`005_content_addressed_audit.sql` 会删除并重建旧审计表，创建 `schema_generation=2` 的新结构；`schema_migrations` 和动态 `user_agent_rules` 保留。升级前仍应做数据库与主密钥的联合离线备份，但程序不会迁移或兼容旧 audit 记录。migration 按数字版本顺序在事务内执行；数据库包含当前二进制未知版本时拒绝使用。

`006_developer_key_fingerprint.sql` 用 `ALTER TABLE` 为 `audit_records` 增加可空的 `api_key_fpr`（32 字节）和一个部分索引，用于把开发者会话限定在自己 Key 的记录上（[模块 19](19-developer-key-session.md)）。它就地升级旧库，不重建表也不清除数据。该列是访问控制索引而非证据，**不得**进入 `capturePayloadDigest`：一旦加入，旧库中每条历史记录的重算摘要都会改变，启动时的完整性链校验会失败。

## 3. 表结构

`007_parse_retries.sql` 就地增加 `parse_save_failures` 和 `parse_next_at_ns`，分别保存解析写入失败次数和下一次允许重试的时间。这两列是可变调度元数据，不进入历史 HTTP 证据摘要，也不改变 schema generation。

当前最终 schema 共 23 张表（schema generation 仍为 2），按职责分组如下。`008_audit_analysis.sql` 就地新增 `audit_analysis` 与 `agent_spawn_hints` 两张派生表，不重建、不修改任何既有表。`009_newapi_billing.sql` 重建 `token_links`，增加 `billing_state`、`quota`、`quota_per_unit`、`billed_prompt_tokens`、`billed_completion_tokens` 与 `billing_attempts`，用 CHECK 约束保证 `billed` 当且仅当计费值齐全；已有链接记为 `unchecked`，并为待补查的行建部分索引（[模块 21](21-newapi-billing.md)）。`010_content_policy_rules.sql` 新增动态关键词规则表 `content_policy_rules`（无种子行；空表等于不拦截，[模块 22](22-content-policy.md)）。`011_upstream_error_class.sql` 用 `ALTER TABLE` 为 `parsed_results` 增加可空的 `upstream_error_class`，保存上游策略拒绝的派生分类；该列**不得**进入任何完整性摘要，旧记录为 NULL。计费列与身份列一样不进入完整性证据链。

### 3.1 HTTP 审计与身份

| 表 | 用途 |
| --- | --- |
| schema_migrations | 已应用 migration 版本 |
| audit_records | audit 终态、schema generation、路由、状态、TTFT、调用者查询状态、入站 Key 指纹 |
| http_stages | 四个固定 HTTP 观察阶段 |
| http_headers | 独立加密的 Header/Trailer value |
| body_streams | 每阶段长度、SHA-256、来源阶段、保留状态、分块数和 SSE 事件统计 |
| body_chunks | `pending/full` 原始证据的大块压缩加密数据 |
| parsed_results | 模型、usage、错误、上游策略分类和计数等窄摘要；可选加密回退 conversation |
| token_links | NewAPI 用户和 Token 名称关联及该请求的 NewAPI 实际计费，不保存完整 API Key |
| audit_gaps | 审计不可用或进程退出的聚合缺口 |
| user_agent_rules | 动态 UA 正则规则 |
| content_policy_rules | 动态关键词/模型拦截规则 |

`audit_records.ttft_ns` 保存从代理开始处理到收到上游首字节的时长。`blocked_by`、`block_code` 只允许在 `forward_status=rejected` 时出现。未触发的 HTTP 阶段不插入行，因此不存在 `request_sent_to_newapi` 是“没有访问 NewAPI”的权威证据。

`audit_records.api_key_fpr` 是入站凭据的 keyed 指纹（主密钥派生，无凭据时为 NULL），只用于开发者会话的作用域过滤，不还原 Key、不进入任何 DTO 或日志。

### 3.2 内容寻址对象与轮次图

| 表 | 用途 |
| --- | --- |
| content_objects | canonical JSON/item/envelope 的压缩加密对象 |
| binary_objects | 按解码后原始字节寻址的图片、文件和附件 |
| content_binary_refs | content object 到 binary object 的 JSON pointer、媒体类型和编码方式 |
| content_external_refs | `file_id` 等外部引用的加密值与稳定 hash |
| conversations | 协议、可选稳定 conversation key 和更新时间 |
| turns | audit 到 conversation 的可分支轮次节点、父节点、布局和验证 hash |
| turn_context_ops | `retain/delete/insert` 请求上下文增量 |
| turn_response_items | 当前轮响应 item 的有序引用 |

content/binary 主键都是 32-byte 域分离 SHA-256。binary object 的身份只由解码后的字节决定；对象级 `media_type` 固定为 `application/octet-stream`，实际出现位置的媒体类型保存在 `content_binary_refs`，避免同一字节因 MIME 标签不同而失去复用。

### 3.3 流式时间与防篡改

| 表 | 用途 |
| --- | --- |
| stream_timelines | 逻辑 SSE event 的数量、首末时间和压缩加密的 offset/time delta 序列 |
| integrity_events | HMAC-SHA-256 append-only 完整性链 |

时间线最多保存前 100,000 个事件时间点，但 `event_count` 保留实际总数；`timeline_complete=false` 明确表示时间点序列被截断，或观察到的 SSE 在最后一个事件结束前中断；它由观察到的字节决定，与 raw 分块是否落盘无关。有事件但未能封存时间线的 Body 同样把 `stream_timeline_complete` 记为 false。网络 read/write chunk 不作为长期 SSE 事件行。

### 3.4 派生分析（上下文洞察）

| 表 | 用途 |
| --- | --- |
| audit_analysis | 每个已解析 audit 至多一行：归一化用量各桶、构成估算、停止原因、会话与上一步、事件位图、Agent 树指纹、加密的 `detail_enc` |
| agent_spawn_hints | 响应中子 Agent 派生提示词的 keyed 指纹，供内容匹配兜底连边 |

两张表都以 `audit_id` 外键 `ON DELETE CASCADE` 挂在 `audit_records` 上，随 retention 删除自动清理。完整列定义以 `internal/storage/sqlite/migrations/008_audit_analysis.sql` 为准，语义见[模块 20](20-context-insights.md)。

- **不在完整性链内**：这两张表是可重算的派生数据，**不得**进入 `capturePayloadDigest`、`appendParsedResultDigest` 或任何完整性事件；一旦加入，旧库中每条历史记录的重算摘要都会改变，启动校验会失败。测试锁定：写入、更新、删除 `audit_analysis` 行不改变任何已签名摘要。
- **明文列只有数值、枚举、计数 JSON 和 keyed HMAC 指纹**。消息正文、工具名、文件路径和原始 Agent ID 只存在 `detail_enc`（AES-256-GCM，AAD 标签 `analysis_detail`，绑定 audit id 与 `analysis_version`），日志同样不得出现。
- `analysis_version` 随算法升级递增；后台回填（模块 20 §9）按版本重算，不触碰 `parse_status`。索引 `audit_analysis_version_idx` 支撑“缺失或过旧”扫描。
- 写入走既有单 writer 的 `SaveAnalysis`（按 `audit_id` upsert，并整体替换该 audit 的 spawn hints）；PostgreSQL 运行时在 `detail_root` 被替换时于同一事务内定向裁剪旧链上不再被引用的 `analysis_detail_objects`（模块 12 §4）；失败只记录日志，不影响解析结果。

### 3.5 组织项目周报（模块 23，PostgreSQL migration 002）

PostgreSQL 的 `002_org_reports.sql` 和 `003_session_analysis.sql`（[模块 24](24-session-analysis.md)）只由运行时 `migrate()` 在 001 基线之后执行，各自在版本缺失时独立补上，不要求版本连续；离线导入器调用的 `InitializeImportSchema` 仍只建 001 基线（导入目标必须只含已知表），因此导入应在首次启动代理之前完成。这些表都不进 SQLite→PostgreSQL 离线迁移，也都不进完整性链（测试 `TestDerivedOrgTablesStayOutsideTheEvidenceChain` 锁定）。功能关闭时表存在但始终为空。003 还建了 `runtime_settings`：管理员在管理页面上保存的设置，每个分区一行（`session_analysis` 和 `org_reports`），明文 JSON 加一列 AES-GCM 加密的密钥；它覆盖配置文件里的同名项，不随 retention 删除（[24 §4.1](24-session-analysis.md)、[23 §3](23-org-project-reports.md)）。

| 表 | 用途 | 生命周期 |
| --- | --- | --- |
| audit_project_identity | 每个已分析 audit 至多一行：`identity_version`、`source`（`declared`/`codex_turn_metadata`/`agent_header`/`root`/`cwd`/`none`）、`body_scanned`、keyed 指纹 `identity_fpr`/`remote_fpr`/`repo_root_fpr`/`cwd_fpr`，以及加密的 `identity_enc`（规范化 remote、仓库根、cwd、声明名与 OpenCode 项目哈希；AAD 标签 `project_identity`，绑定 audit id 与版本） | 随 audit 级联删除 |

| project_groups | 项目组：名称（大小写不敏感唯一）、启用状态 | 管理数据 |
| projects | 项目：名称、`group_id`（NULL = 全员统一项目，`RESTRICT` 外键）、启用状态、`rules`（JSON 数组 `{kind, pattern}`，由服务校验）；同一范围内名称唯一 | 管理数据 |
| group_members | `newapi_user_id` → `group_id`，主键保证每人只属于一个组 | 管理数据 |
| principal_class | `(kind=user\|token, principal_id)` → `human`/`service` | 管理数据 |
| org_weekly_snapshots | 每个已冻结的报告周一行：`week_start`（按 `org_reports.timezone` 的周起始本地日期）、`frozen_at_ns`、`generated_at_ns` | **不级联**，超过 retention 仍保留 |
| org_weekly_stats | `(week_start, section=ranked\|service, newapi_user_id, newapi_token_id, project_id)` → 活跃时长、其他客户端时长、推断会话时长、根会话数、单请求根会话数、请求数、有标识请求数、已计费请求数、Token 四桶、实际计费；`project_id=0` 是用户合计行并携带峰值/平均并行、逐日时长 JSON 与异常标记 JSON；`-1` 未归属、`-2` 无项目上下文；`project_name` 保存冻结时的项目名 | 随所属快照整体替换；与 audit 无外键 |

- 明文列只有枚举、版本和 keyed HMAC 指纹；`source=none` 时指纹与密文都为空（CHECK 约束）。
- 管理表的写入走同一 `writeOrg` 操作，但沿用策略写入的生命周期（`submitPolicySync`）：一旦被 writer 接收就等待确定的提交或回滚；唯一键/外键冲突映射为 `orgreport.ErrConflict`。
- 写入走单 writer 的 `writeOrg` 操作（闭包形式，所有 org 写入共用一个 writer 分支）；实时路径在 parser worker 内与 insights 并列执行，回填按 `started_at_ns` 倒序、每 30 秒最多 50 条。

### 3.6 Agent 接入（模块 25，PostgreSQL migration 004）

`004_agent_access.sql` 与 002、003 一样只由运行时 `migrate()` 在基线之后补上，离线导入不涉及，也不进完整性链。迁移随包含模块 25 的版本无条件应用；`agent_access.enabled` 默认关闭，关闭时两张表存在但始终为空。

| 表 | 用途 | 生命周期 |
| --- | --- | --- |
| agent_tokens | 一行一台“已授权设备”：`token_mac`（令牌的 HMAC-SHA-256，32 字节，唯一；不存明文）、展示用前缀、角色、档位、设备名、命令行版本、开发者作用域（`scope_*`，管理员令牌为 NULL）、签发/到期/撤销/最近使用时间 | 管理数据；撤销与过期的行保留供设备列表显示 |
| agent_audit_log | 授权、兑换、撤销、生成下载链接、下载、每一次经 Agent 的写入、输入包与分面的读取；只记键名与结果，不记令牌、授权码、Key 或字段取值；`token_id` 不设外键 | 管理数据 |

- 主键用 `BIGINT GENERATED BY DEFAULT AS IDENTITY`；CHECK 约束锁定 `token_mac` 长度、角色与档位的枚举、开发者令牌必须只读且带指纹、管理员令牌的 `scope_*` 全为 NULL、设备名长度与 `outcome` 的枚举。
- 令牌的签发与撤销走 `submitPolicySync`；`last_used_at_ns` 同一令牌每分钟最多写一次，失败只记日志。
- **旧版本遇到版本 4 的库会拒绝打开审计存储**（见 §3.7），回滚到不含模块 25 的版本之前要删掉这两张表和 `schema_migrations` 里的 4 号行，步骤见[部署说明](../deployment/README.md)。

### 3.7 删除无人使用的索引（PostgreSQL migration 005）

`005_drop_content_objects_semantic_idx.sql` 删除 001 建的 `content_objects_semantic_idx`（`content_objects(semantic_hash, kind)`）。所有读写 `content_objects` 的语句都按主键 `object_hash` 查找，没有语句按它的 `semantic_hash` 过滤、关联或排序；`turn_context_ops`、`turn_response_items` 上的同名列是另外的列。这个索引的键是随机哈希，每插入一个对象都要弄脏一个随机索引页。它与 002 到 004 一样只由运行时 `migrate()` 应用：离线导入的目标仍是带这个索引的 001 基线，导入后第一次启动代理时删除。001 不改，已经应用过它的库靠 005 升级。旧 SQLite 存储不受影响。

- 迁移 005 之后 `latestSchemaVersion` 为 5。**旧版本遇到版本 5 的库会拒绝打开审计存储**（进程照常起来，但审计不可用），回滚步骤见 [PostgreSQL 运行与离线迁移](../deployment/postgresql-migration.md#回滚到-schema-版本-4)。

### 3.8 按创建时间索引轮次（PostgreSQL migration 006）

`006_turns_created_idx.sql` 建索引 `turns_created_idx`（`turns(created_at_ns, turn_id)`）。没有会话 key 的轮次（所有 Gemini 轮次，以及不带会话 key 的 Anthropic 和 OpenAI 轮次）找父轮次时，取同协议、创建时间更早的最近 32 个轮次（`ORDER BY t.created_at_ns DESC, t.turn_id DESC LIMIT 32`）。原来 `turns` 上没有以 `created_at_ns` 开头的索引，这条查询要顺序扫描全部轮次再排序，开销随表线性增长，而且发生在唯一 writer 的事务里。有了这个索引，查询从最新的轮次往回走，找到 32 个同协议轮次就停。`turn_id` 是主键，排序是全序，索引给出的顺序与原来排序的结果相同，选中的候选和父轮次不变。数字见 [issue #59 设计附录 C.6](../design/issue-59-unified-write-cold-archive.md#c6-图查询在规模上的表现以及现有删除路径)。

- 与 002 到 005 一样只由运行时 `migrate()` 应用：离线导入的目标仍是 001 基线，没有这个索引，导入后第一次启动代理时建上。001 不改。旧 SQLite 存储不受影响。
- 用 `CREATE INDEX IF NOT EXISTS`：库很大时运维可以先手工 `CREATE INDEX CONCURRENTLY` 建好，迁移只记版本（见部署文档）。
- 某个协议的历史轮次不足 32 个时，沿索引往回找要走完整个索引。为了不让规划器在通用计划下走到这一步，候选查询为 `openai`、`anthropic`、`gemini` 各用一条把协议写成字面量的语句，两种计划形态都按该协议的统计从会话一侧入手：31.7 万轮的库上，只有 5 个历史轮次的协议读 5 行，约 1 毫秒。字面量只取代码里的固定集合，其他取值仍走带参数的语句。数字见方案附录 C.6。
- 迁移 006 之后 `latestSchemaVersion` 为 6。**旧版本遇到版本 6 的库会拒绝打开审计存储**（进程照常起来，`available` 模式不留 audit 照常转发，`strict` 模式回 `503`），回滚步骤见 [PostgreSQL 运行与离线迁移](../deployment/postgresql-migration.md#回滚到-schema-版本-5)。

### 3.9 采集版本 2：Header 块（PostgreSQL migration 007）

`007_header_block.sql` 为采集版本 2 加库表（[issue #59 第 3 阶段设计](../design/issue-59-stage3-write-path.md) C、D、E 节）。版本 2 的 audit 不再逐值写 `http_headers`，而是每条 audit 一个密封的 Header 块；版本 1 的 audit 照旧。

| 改动 | 内容 |
| --- | --- |
| `audit_records.capture_version` | `BIGINT NOT NULL DEFAULT 1`，约束 `audit_records_capture_version_check`：只能是 1 或 2。`BeginAudit` 时写定，之后不变，`CommitAudit` 核对输入与它一致 |
| `audit_records.user_agent_enc` | 版本 2 的入站 User-Agent，单独密封（AAD `(audit_id, "user_agent_v1")`），列表直接读它，不再逐行查 Header。没有 User-Agent 时为 NULL；版本 1 恒为 NULL |
| `http_stages.content_type`、`content_encoding` | `TEXT COLLATE "C"`，可为 NULL，约束不许空串。版本 2 的阶段行随行写入 parser 选用的值，parser 不必解密块；版本 1 恒为 NULL |
| `http_header_blocks` | 每条版本 2 audit 一行：`compression`（`none` 或 `gzip`）、`plaintext_length`、`block_enc`，主键 `audit_id`，随 audit `ON DELETE CASCADE` |
| `runtime_settings` 的分区约束 | `runtime_settings_section_check` 增加 `audit_capture`（`CommitAudit` 重试次数，H.3）。约束名是 003 里内联 CHECK 的默认名，在 `pg_constraint` 中核对过 |

- **不回填，不重写。** 带常量默认值或没有默认值的 `ADD COLUMN` 只改目录。新列上的 CHECK 如果随 `ADD COLUMN` 一起写，PostgreSQL 会扫一遍全表来验证（本机测过：30 万行的表读了 30 万行），所以三个新 CHECK 都单独以 `NOT VALID` 添加：之后写入或更新的行照样受约束，已有的行都是版本 1，新列为 NULL。测试在有行的版本 6 库上确认：`audit_records`、`http_stages`、`runtime_settings` 的 `relfilenode` 不变，迁移事务对 `audit_records` 和 `http_stages` 读了 0 行，旧行读回来都是版本 1、`user_agent_enc` 为 NULL。
- **锁与耗时。** 迁移在启动时、拿到 writer 锁之后的迁移事务里执行，对 `audit_records`、`http_stages`、`runtime_settings` 各持有 `ACCESS EXCLUSIVE` 直到提交，受连接的 5 秒 `lock_timeout` 约束，与迁移 005 相同；`http_header_blocks` 的外键另对 `audit_records` 取 `SHARE ROW EXCLUSIVE`。本机测量：30 万条 audit（`audit_records` 67 MiB，`http_stages` 42 MiB）上，迁移语句约 10 毫秒，含迁移的 `Open` 约 23 毫秒，与表大小无关。
- **完整性。** 已有的 `capture_finalized` 事件仍按版本 1 校验：`capturePayloadDigest` 一个字节都不改，校验按 `capture_version` 分派（D.3）。离线导入的目标只有 001 基线，没有 `capture_version` 列，导入校验直接按版本 1 计算。
- 与 002 到 006 一样只由运行时 `migrate()` 应用：离线导入的目标仍是 001 基线，导入的行在第一次启动时得到 `capture_version = 1`。001 不改。SQLite 不加迁移，永远只写版本 1。
- 迁移本身不改变写入；会话在 PostgreSQL 上写版本 2（§5.1、模块 03 §13）。迁移 007 之前和之后由已删去的 legacy 写入路径写下的都是版本 1，照常读取和校验。
- 迁移 008 之前 `latestSchemaVersion` 为 7。**旧版本遇到版本 7 的库会拒绝打开审计存储**，表现与上面相同。回滚步骤见 [PostgreSQL 运行与离线迁移](../deployment/postgresql-migration.md#回滚到-schema-版本-6)；一旦有了版本 2 的行，就没有只用 SQL 的回滚办法。

### 3.10 冷归档目录表（PostgreSQL migration 008）

`008_archive_catalog.sql` 建冷归档的目录表（[issue #59 第 4 阶段设计](../design/issue-59-stage4-cold-archive.md) I 节）。目录表是管理数据：不在完整性事件链里，不引用 `audit_records` 或任何归档表（被归档的 audit 之后会从热库移除，成员行要留下），离线导入器也看不到它们。

| 表 | 一行是什么 |
| --- | --- |
| `archive_runs` | 一次归档运行：模式（`export_only`、`archive_then_delete`）、截止时间、开始与结束时间、状态（`running`、`completed`、`archive_failed`、`interrupted`）、各项计数，以及本格式版本的选取水位 `(watermark_started_at_ns, watermark_audit_id)` |
| `archive_deferred` | 水位之后被推迟、需要回头再看的 audit：原因（`open`、`parse_pending`、`caller_pending`、`integrity_failed`、`export_failed`；最后一种是不属于完整性失败的排除：时间线、raw 布局或记录格式不过，包写入方拒绝了这条记录，或发布后抽样时它读出与热库不同而变更戳没变），首次见到与最近检查的时间 |
| `archive_segments` | 一个分段：所属运行、包的种类（`conversation`、`bucket`、`gaps`）、格式版本、清单的相对路径（唯一，不能以 `/` 开头）、清单 SHA-256、密钥指纹、是否加密、成员数、落盘字节、时间范围，状态 `publishing`、`sealed`、`hot_removed` |
| `archive_members` | 分段里的一条 audit：修订号、记录摘要、变更戳、状态（`sealed`、`hot_removed`、`stale`）、`started_at_ns`、导出时的 `turns.created_at_ns`。主键 `(audit_id, revision)`；部分唯一索引 `archive_members_current_idx` 保证同一 audit 至多一行不是 `stale`。只有对账登记的 `stale` 成员可以没有变更戳 |
| `archive_gap_members` | 已导出的 gap：主键 `gap_id`，所属分段，状态 `sealed`、`hot_removed` |

- **只建表。** 迁移不改已有的表，不读任何行。测试在有两种采集版本的 audit、带完整性事件的版本 7 库上确认：已有表的 `relfilenode` 和每行的 `xmin` 都不变，升级前后链校验与载荷校验都通过，回滚 SQL 之后再升级同样如此。
- **`HasAudits`**：`audit_records`、`integrity_events`、`archive_segments` 任一有行就为真，启动时不会在已有归档包的库上新建主密钥（设计 L.3）。只有运行记录、没有分段时为假。SQLite 没有目录表，`HasAudits` 只看前两张表。归档开启时启动另外查归档目录里有没有清单（[模块 26](26-cold-archive.md) §17.4）。
- 归档运行怎样使用这些表（意向、定稿、水位、推迟、对账）见模块 26 §18 到 §20。
- **写入**都是 writer 操作，各自独占一个事务（§5）；读取走只读连接池。导出快照另见 §6。
- 与 002 到 007 一样只由运行时 `migrate()` 应用。SQLite 不加迁移：归档只在 PostgreSQL 上。
- 迁移 009 之前 `latestSchemaVersion` 为 8；升级到迁移 009 后 `latestSchemaVersion` 为 9（§3.11）。**旧版本遇到版本 8/9 的库会拒绝打开审计存储**，表现与上面相同。回滚步骤见 [PostgreSQL 运行与离线迁移](../deployment/postgresql-migration.md#回滚到-schema-版本-7)。

### 3.11 存储版本 3（PostgreSQL migration 009）

`009_storage_v3.sql` 在不重写任何既有表、不破坏 v1/v2 证据与冷归档格式版本 1 的前提下，引入存储版本 3（schema 版本 9）：

| 改动 | 内容 |
| --- | --- |
| `audit_records` | `capture_version` 约束放宽为 `IN (1, 2, 3)`；允许 v3 行 `request_uri_enc IS NULL`（Request-URI 随 Header 块一起密封在 `audit_capture_blocks.sealed_enc` 中），新增 `audit_records_request_uri_version_check` 保证 v1/v2 仍非空 |
| `audit_inflight`（新表） | v3 独立在途准入表（`audit_id`、`started_at_ns`、`payload_bin`），让 `audit_records` 在 v3 上写一次即不可变，消除终结与解析阶段对 `audit_records` 的多次 `UPDATE` 与死元组 |
| `audit_capture_blocks`（新表） | 每条 v3 audit 一行（`meta_bin`、`sealed_comp`/`sealed_len`/`sealed_enc`、`timeline_comp`/`timeline_len`/`timeline_enc`），替代 4 行 `http_stages` + 4 行 `body_streams` + `http_header_blocks` + `stream_timelines`，外键 `ON DELETE CASCADE` 至 `audit_records` |
| `turns` 扩展列 | 新增 `refs_bin BYTEA`（打包 `turn_context_ops` 与 `turn_response_items`，模块 18 §12.1）与可选内联响应 envelope 列 `response_envelope_comp`/`response_envelope_len`/`response_envelope_enc`（`<= 8 KiB` 时免写 `content_objects` 行）；移除 `turns_response_envelope_hash_fkey` 外键 |
| `content_objects.v3_ref_count` | `INT NOT NULL DEFAULT 0`（约束 `>= 0`），事务内维护 v3 `turns.refs_bin` 对内容对象的引用计数，支撑 O(1) 保留清理而不必反扫 `refs_bin` |
| `body_chunks` 外键调整 | 移除指向 `body_streams` 的复合外键，改为直接 `FOREIGN KEY (audit_id) REFERENCES audit_records(audit_id) ON DELETE CASCADE`，使 v3 异常记录无需额外写 `body_streams` 也能保留 raw 分块 |
| 压缩约束放宽 | `http_header_blocks`、`body_chunks`、`stream_timelines`、`content_objects`、`binary_objects` 的 `compression` 约束统一放宽为 `IN ('none', 'gzip', 'zstd', 'zstd_h1', 'zstd_j1')`（模块 09 §4） |
| `integrity_events.event_type` | 新增 `'audit_finalized'`，用于 v3 内联终结快路径将采集与语义摘要合并为单条防篡改事件（模块 09 §7） |
| 索引精简与部分索引 | 删除 5 个未使用的旧索引（`audit_records_route_started_idx`、`audit_records_newapi_request_idx`、`audit_analysis_model_idx`、`audit_analysis_version_idx`、`audit_project_identity_version_idx`）；将 7 个全表索引改为部分索引（`audit_records_parse_started_idx` 仅索引 `pending`/`processing`、`audit_records_caller_due_idx` 仅索引 `pending`、`audit_records_capture_started_idx` 仅索引非 `complete`、`turns_parent_idx`/`turns_response_id_idx` 仅索引非空值、`turns_request_envelope_idx`/`turns_response_envelope_idx` 仅索引 `refs_bin IS NULL` 的 v1/v2 行），使稳态 v3 写入触碰极少 B-tree |

- **元数据级迁移，零重写。** 既有表上的全部 `ALTER TABLE` 仅改目录元数据，全部新增或放宽的 `CHECK`/外键均采用 `NOT VALID`，不触发全表扫描或表重写；历史 v1/v2 行保持原样可读、可校验。
- 与 002 到 008 一样只由运行时 `migrate()` 应用；离线 SQLite 导入器仍以 001 基线导入并在首次启动时升至版本 9，SQLite 仍只写版本 1。
- `latestSchemaVersion` 为 9。**旧版本遇到版本 9 的库会拒绝打开审计存储**。

## 4. HTTP Body 保存方式

每个阶段仍保存自己的 observed length、SHA-256、状态和时间。成对阶段由会话在内存里判定，合并的重复阶段的块不写（模块 03 §13.3）；会话留给库里的那几对（`DedupInDB`，以及已删去的 legacy 写入路径的每一对），由终结事务验证两个阶段都完整、chunk 聚合与长度自洽且 SHA-256 一致后，才执行以下合并：

- `request_sent_to_newapi.source_stage` 可以指向入站 request stage；
- `response_from_newapi_sent_to_nginx.source_stage` 可以指向上游 response stage；
- raw chunk 只挂在 owning source stage；
- query/raw 读取先解析 `source_stage`，再按顺序打开 owning chunks。

若成对阶段长度或 hash 不同，两个 `source_stage` 都保持指向自身，重复删除不发生，并以 `body_stage_mismatch`/partial 保留完整异常证据。

Body 按约 1 MiB 的块压缩、独立 AES-GCM 加密后写入，显著减少 SQLite 行、索引和 nonce/tag 开销。`retention_state` 固定为：

- `pending`：等待 parser、normalizer 和重建验证；
- `metadata`：普通 2xx/3xx 成功且重建已验证，删除 raw chunks，`stored_length/chunk_count` 归零；
- `full`：拦截、采集不完整、4xx/5xx、解析/normalization/重建失败或其他异常，保留完整 raw。状态按侧决定：有 verified turn 的异常记录响应侧 `full`，请求侧按[模块 18](18-content-addressed-conversation-storage.md) §6 的状态码规则可以是 `metadata`。

`metadata` 仍保留原始 observed length、SHA-256、Content-Type、阶段时间、SSE 统计和完整性链。管理端通过 reconstructed API 读取语义对象，不把 metadata 状态误报为“没有捕获 Body”。

## 5. 单 writer 与原子边界

writer queue 容量为 1024；最多聚合 64 个操作或等待 5 ms 后提交一个事务。BeginAudit、CommitAudit 和 strict admission 使用同步 Ack；检查点保持异步。

每个操作拥有独立 SAVEPOINT；约束冲突或对象身份校验失败只回滚该操作，同批的其他操作继续按入队顺序执行。外层事务提交后，同步 Ack 逐条返回各自结果。局部操作失败不改变数据库可用性；事务开始、保存点管理或 COMMIT 失败则整批失败，所有同步 Ack 返回事务错误且 writer 标记不健康。异步操作仍只保证入队，无法单独返回落盘错误；但解析失败不会再撤销同批的正常采集。整批失败时，writer 在内存中记录受影响的 audit、阶段、缺块观察边界和待补写终态，供同一 writer 在存储恢复后处理；不会缓存或重放 Header value、Body、密文和 timeline payload。

局部错误采用白名单：SQLite constraint（含扩展码）、明确标记的对象身份/重建/turn 图校验错误和预期的未找到记录。FULL、IOERR、READONLY、BUSY、CORRUPT 等其他数据库错误，以及无法分类的错误，一律回滚整批并标记不健康，即使 SQLite 允许回滚单条语句后提交空事务。仅包含局部失败的空提交不能把既有不健康状态恢复为健康。

恢复普通写入健康状态还要求事务实际提交了行变更。writer 根据连接的 `total_changes()` 核对每条操作的变更，并排除已回滚部分；返回 nil 的只读 release、未命中的 claim 等空操作不构成恢复证据。独立的完整性失败锁定仍优先于普通写入健康状态。

回滚范围与完整性健康状态独立：存量 content/binary object 或其引用的身份字段不匹配时，该解析操作仍隔离回滚，但 writer 会立即锁定 `IntegrityPayloadState=failed`，使 readiness 不健康。同批或后续正常写入、基于较旧快照完成的后台验证都不能清除该状态，排查并修复数据后需重启重新校验。读取身份元数据的数据库错误保留原始 error 类型，继续按存储级错误处理，不伪装为对象身份不匹配。

异步采集操作（检查点，以及存储保留的逐操作 stage/body/header/chunk 写入）以局部错误失败后，在保存点回滚完成后将对应未终结 audit 持久化为 `capture_status=failed`、`error_code=capture_write_failed`。该标记跨批次保留；后续 `FinishAudit` 保留失败状态，跳过成对 Body 合并、保留剩余 full raw，并按失败后的实际元数据签署完整性事件，不能被采集器传来的 complete 覆盖。Header 批次涉及多个 audit 时逐个标记，独立 audit 及 parser/管理操作不受影响。若失败标记本身也无法写入，则返回事务级错误，不能声称失败已被隔离并记录。

存储级错误后的恢复由原 writer 每 5 秒执行一次，即使没有新流量也会运行；每轮最多处理 16 个 audit，轮转选择防止某个永久失败的记录饿死其他记录。各条恢复使用保存点隔离，只有外层 COMMIT 成功才清除对应内存记录；并发追加的终结信息使用版本检查保留。丢失的异步采集写入先补记 `capture_write_failed`，受影响阶段使用 `capture_headers_failed` 或 `capture_storage_failed`，已知缺块使用 `capture_chunk_missing` 并保留观察长度。正常终结即使早于恢复定时器，也必须在同一事务内先写这些标记；无法写标记时不能提交 complete。未落盘字节无法恢复，剩余证据保留 full raw。

`FinishAudit` 提交失败或因写队列满未能入队时，恢复记录保留原始结束时间、转发状态、HTTP 状态和调用者查询标识。队列为已接受操作分配有序序号；补写终态必须等其之前已入队的采集操作全部处理完，避免提前签署随后又被修改的证据。已成功终结的 audit 再次收到终结或恢复请求时，只读取既有终态，不修改 parse/caller 状态，不追加重复完整性事件。恢复后的 pending 解析和调用者任务由既有后台扫描发现，不需要重启，不改变已经完成的转发。

恢复表最多保留 1024 个 audit 的固定大小阶段摘要及终态元数据。达到上限后不驱逐未知故障：Store 锁定恢复溢出状态，拒绝新的审计准入，并将仍在结束的 audit 标记为 failed/full；available 模式继续原有无审计转发和 gap 语义，strict 的准入失败保持 503。需要修复存储后重启，由既有启动恢复处理未终结记录。进程退出会丢失尚未持久化的内存摘要，启动恢复只能声明 interrupted/partial，不能补造精确观测信息。恢复积压未清空、恢复溢出或完整性失败时，Store 不报告 healthy。

Header/Trailer 组写入失败还会逐个记录受影响的 audit/stage，以 `capture_headers_failed` 标记该观察阶段为 partial。后续 `FinishStage`、父记录终结与启动恢复都保留这个标记，不能因 Body 完整而把丢失 Header 的阶段重新标为 complete；未受影响的阶段不因此降级。

失败 audit 终结前会将仍处于 streaming 的 stage/body 收尾为 partial：Body 长度、分块数根据已提交 owning chunks 恢复，清除未确认的完整 hash/EOF 标志，保留 full raw。该修复与父记录终结和签名同属一个操作；若修复失败，父记录不能先结束，避免留下启动恢复不再处理、raw 下载却永远 not-ready 的子记录。`CommitAudit`（以及存储保留的 `FinishAuditWithResult`）只在外层事务成功提交后返回实际终态，Session 用其 capture status/error code 生成完成日志；提交失败或等待取消时不返回未提交的结果。

恢复过程已标为 `capture_storage_failed` 的阶段也必须参与收尾，包括没有 Body 的阶段；其结束时间为空时使用父 audit 的已知结束时间补齐，已有结束时间保持不变，不能在阶段未终结时签署父记录。

终结提交最终失败时，Session 以 partial 和稳定 `audit_finalize_failed` 生成完成日志，writer 恢复同样修复未结束的子记录（模块 03 §13.5）。

修复还会核对已经 complete 的 Body：如果采集器上报的 stored length/chunk count 与实际 owning chunks 不符，或分块序号/偏移存在缺口，同样修正存储聚合、降级 stage/body 为 partial、清除不能验证的完整 hash/EOF 标志。stage 保留采集器已记录的错误码，只在没有错误码时写 `capture_write_failed`。已封存的 SSE 时间线描述观察到的事件，与分块是否落盘无关，因此 Body 的 `stream_timeline_complete` 与时间线行保持原值；只有仍为 streaming、尚无时间线行的 Body 才置为 false。已观察长度保留；未落盘的分块无法恢复。缺失分块以 `capture_chunk_missing` 标记，分块原序号、偏移和密文不重写；raw 可导出按原序号拼接的已保存片段，但必须明确声明不完整及存在缺块。

主要写操作包括：

- 采集的 `BeginAudit`、`Checkpoint`、`CommitAudit`、`RestoreStagedChunks`；逐操作的 audit/stage/header/body 开始、分块和终结仍由存储实现（SQLite 的检查点和提交由它们组成，版本 1 夹具与离线导入也用），会话不再发出；
- audit 终态、调用者关联和 gap；
- parser claim/release；
- `SaveParsedAudit`；
- retention、UA 规则与关键词规则 CRUD；
- 冷归档目录表的写（PostgreSQL，§3.10），每个操作独占一个事务，不与其他写同批：

| 操作 | 做什么 |
| --- | --- |
| `BeginArchiveRun` | 插入 `running` 的运行；仍为 `running` 的旧运行在同一操作里改为 `interrupted` |
| `RecordArchivePass` | 一趟结束后一起写：新的水位、计数、要推迟的 audit（已推迟的保留首次见到的时间）和不再推迟的 audit。运行必须仍在 `running` |
| `UpsertArchiveDeferred`、`DeleteArchiveDeferred` | 单独增改或删除推迟的 audit |
| `RegisterArchiveIntent` | 插入 `publishing` 的分段和全部成员、gap 成员。每个成员在事务内用导出快照同一个函数重算变更戳：audit 已不在或戳不同就登记为 `stale`；同一 audit 已有 `sealed` 的旧行时先把它改为 `stale`；已有 `hot_removed` 的行时新行登记为 `stale`；修订号必须大于该 audit 已有的全部修订号 |
| `SealArchiveSegment` | `publishing` 改为 `sealed`，写清单 SHA-256、落盘字节和定稿时间；已是同一清单摘要的 `sealed` 时什么都不做 |
| `DropArchiveIntent` | 删掉 `publishing` 的分段，成员与 gap 成员级联删除；不存在时什么都不做，其他状态拒绝 |
| `RegisterReconciledArchive` | 对账登记目录表不认识的包：`sealed` 的分段，成员一律 `stale`、没有变更戳；gap 包不登记 gap 成员（id 可能已被另一条 gap 重用），这些 gap 照常重新导出；已有的 `(audit_id, revision)` 跳过并列出 |
| `FinishArchiveRun` | `running` 改为 `completed` 或 `archive_failed`，写最终计数 |

输入的校验在 `internal/storage/archive_types.go`，不过的输入是本地错误，只回滚这一个操作。

`SaveParsedAudit` 在同一事务内完成：

1. UPSERT `parsed_results`；
2. 插入或复用 content/binary objects；
3. 选择父轮次并保存 turn delta；
4. 校验对象冲突、sequence hash 和 reconstruction hash；
5. 根据终态把 raw retention 切换为 `metadata` 或 `full`；
6. 写 `semantic_compacted` 或 `reconstruction_failed` 完整性事件；
7. 更新 `audit_records.parse_status`。

任一步失败都回滚该 `SaveParsedAudit` 操作的全部修改，不会出现“raw 已删但 turn 未写完”的中间状态。以局部错误失败时不会撤销同批其他操作；存储级或无法分类的错误仍按本节规则回滚整批。

### 5.1 采集会话的操作

会话（模块 03 §13）不用 `StartStage` 到 `FinishAudit` 那一串操作（那是已删去的 legacy 写入路径用的，存储仍保留它们），而用下面四个。PostgreSQL 和 SQLite 存储都实现它们；SQLite 只写采集版本 1，`SupportsHeaderBlock` 报告 false。每个操作照旧在自己的 SAVEPOINT 里执行。

| 操作 | 等待 | 在一个操作里做什么 |
| --- | --- | --- |
| `BeginAudit`，带 `AuditRecord.Inbound` | 同步 | 插入起始行，含 `capture_version` 和 `user_agent_enc`；再在嵌套的 SAVEPOINT 里插入 `request_received` 的阶段行（版本 2 含内容列），然后在另一个嵌套 SAVEPOINT 里插入它的 Header 行（版本 1）或只含这一阶段的块（版本 2）。两部分各自被可隔离的错误拒绝时只回滚那一部分，起始行保留，并按 `markCaptureWriteFailed` 对失败的 `StartStage` 或 `AddHeaders` 的标记方式标记；阶段行被拒绝时，批次提交后返回包着 `storage.ErrInboundStageNotStored` 的错误（模块 03 §13.9）。其他错误使整个操作失败 |
| `Checkpoint` | 不等待；入队即返回，队列满返回 `ErrQueueFull` | 读 `ended_at_ns`、`capture_status`、`capture_version`：已终结时什么都不写，版本不符是本地错误。然后用多行 INSERT 写新的阶段行、Header 行（版本 1）、Body 行（初值）和块，版本 2 用 `ON CONFLICT (audit_id) DO UPDATE` 覆盖写块；每条语句至多 400 行或约 4 MiB。写出的行与 legacy 在同一时刻已提交的在途行同形，所以 `RecoverInterruptedAudits` 不需要新逻辑 |
| `CommitAudit` | 同步 | 先做与 `FinishAudit` 相同的前置步骤：补写该 audit 未落库的失败标记，恢复溢出时标 failed（`prepareFinalization`）。读 `audit_records` 并 `FOR UPDATE`：已终结时只读回已提交的终态（`loadFinishedOutcome`），这让重试结果不确定的提交是安全的；版本不符是本地错误。已由先前的写插入的阶段行用现有的 `finishStage` 更新，其余插入终值；在检查点 1 合并、终结时不再合并的重复阶段先 `UPDATE body_streams SET source_stage = stage`；再写时间线、剩下的 Header 行或完整的块（与最后一次检查点相同时不写）、剩下的块；最后调用 `finishAudit`，只合并会话留给库里的那几对（`DedupInDB`），之后的对账、raw 保留、摘要和 `capture_finalized` 事件都不变 |
| `RestoreStagedChunks` | 同步；PostgreSQL 上总是独占一个事务 | 启动导入暂存用（模块 03 §13.6）。audit 不存在或已终结时什么都不写，只报告（已终结时另报库里缺多少块）；否则读各 Body 行的 `source_stage` 和各阶段已存块的个数与长度之和，只插入接着已存块（seq 等于下一个、offset 等于已存末尾）的块，报告已有的、属于合并了的重复阶段的、没有 Body 行的和接不上的阶段。规则在 `internal/storage` 的 `StagedRestorePlan`，两个存储共用 |

**已标 failed 的 audit。** 失败标记可能意味着某个父行缺失（被拒绝的入站阶段、失败的检查点）。这时检查点和提交只写有父行的部分：Header 行要有阶段行，Body 行要有自己和来源的阶段行，块要有 Body 行；提交时缺行的阶段跳过 `finishStage`，由 `finalizeIncompleteCapture` 对账，与 legacy 下那些操作逐个失败的结果相同。版本 2 的块照样整块写：存储没有密钥，打不开块去掉缺行阶段的段，读取规则见模块 09 §8。已存状态不是 failed 却遇到缺行，`finishStage` 照常报 0 行错误。

**失败记账。** 两个操作按它们取代的 legacy 操作记账（`markCaptureWriteFailed`、`rememberFailedWrite`）：

| 失败 | `Checkpoint` | `CommitAudit` |
| --- | --- | --- |
| 入队时队列满 | 返回 `ErrQueueFull`，什么都不记；会话把内容并入下一次写 | 返回 `ErrQueueFull`；只有最后一次尝试（`FinalAttempt`）把终态记进恢复表 |
| 可隔离的失败（约束、本地校验，包括读暂存块失败） | 整个检查点回滚；audit 标 `capture_write_failed`，版本 1 带了 Header 行的阶段标 `capture_headers_failed`，有块的阶段按块的末尾记 `capture_chunk_missing`。这些标记只落在先前的写留下的行上，本检查点插入的行已随回滚消失 | 不重试；同一事务里把 audit 标 `capture_write_failed`，并立即把终态记进恢复表 |
| 批次级失败 | 按其中每个阶段、Body、Header 组和块的末尾记进恢复表，与 legacy 的 `StartStage`、`StartBody`、`AddHeaders`、`AddChunk` 合起来记的相同；版本 2 的块丢了时，把它插入的阶段记为 Header 丢失 | 确认包上 `ErrWriteBatchFailed`，会话可以重试；只有最后一次尝试记进恢复表：阶段、Header 组、块的末尾和终态，版本 2 有新块时把先前写过的阶段都记为 Header 丢失（存储打不开旧块，不知道少了哪些 Trailer） |

块来源读失败（暂存文件读不出来）在 PostgreSQL 上也按本地错误处理，只回滚这一个操作，不让整批失败、writer 变为不健康，与 SQLite 一致。失败记账取块的边界时用 `EachMetadata`，不在恢复锁和提交锁下读暂存文件。

**批次。** PostgreSQL 上，携带密文超过 16 MiB 的检查点或提交独占一个事务；批次里这类载荷累计到 32 MiB 就不再收集新的操作（`aloneWritePayloadBytes`、`batchPayloadBytes`）。逐操作写入的载荷记为 0，分批不变。SQLite 没有这两条。

**语句数。** `internal/storage/postgres/staged_counts_test.go` 的 `TestStagedWriteStatementCounts` 对一条典型流式请求（四个阶段，各 Body 小于 1 MiB，没有 Trailer，两对都合并）逐操作计数，含 SAVEPOINT 和 RELEASE、不含 BEGIN 和 COMMIT，断言 legacy 22 个操作、unified 4 个，且 unified 的语句更少。提交 `6a3d5c5` 时以采集版本 1 量得 legacy 105 条语句、unified 38 条；之后入站阶段改用嵌套 SAVEPOINT、PostgreSQL 改写版本 2 与版本 3，这两个数不再代表版本 3 写路径。批次的提交数取决于并发和时序，不能从代码推出。

### 5.2 原生 `pgx` 单 RTT 批量写者与缓存（Storage v3）

PostgreSQL 写路径在保持单 writer 串行锁与精确局部失败隔离的前提下，采用原生 `pgx` 批量通道（`pgx_writer.go`、`bulk_writer.go`）处理版本 3 写入：

- **单 RTT 共享 `pgx.Batch` 管道**：同一批次内的全部写入阶段——`BeginAudit`、`DELETE FROM audit_inflight`、`CommitAndFinalizeAudit`、v3 `CommitAudit`、`SaveAnalysis`、`SaveProjectIdentity`、`UpsertTokenLink`——合并到同一个 `pgx.Batch` 中以一次 `tx.SendBatch` 往返执行，并聚合多条 `CommitAndFinalizeAudit` 的行与内容对象，大幅降低每条 audit 的语句数与提交数。
- **零 `SAVEPOINT` 正常路径与按需降级**：无异常批次直接提交而不为每条操作创建 `SAVEPOINT`；若批次遇到可隔离的局部错误（约束冲突、对象身份或重建校验失败），则安全回滚并退回逐操作 `SAVEPOINT` 隔离执行，保证单条异常操作不污染同批正常记录，存储级故障仍整体回滚并触发既有恢复表机制。
- **同批抵消与免删在途行**：writer 精确跟踪当前在途 `inflightIDs`；当 `BeginAudit(X)` 与提交 `X` 落在同一批次时双向抵消，不产生 `audit_inflight` 的插入或删除 WAL；`available` 模式下未曾写过 `audit_inflight` 的延迟提交也完全跳过 `DELETE FROM audit_inflight`。
- **零明文读写缓存**：writer 与只读路径维护有界、无明文的元数据缓存（`recentAuditMeta` 8K 环形缓冲、`insightsLinkCache`、`turnParentCache` 与已知内容/二进制对象哈希集），在不改变任何完整性校验与事务隔离规则的前提下省去重复的 `SELECT` 往返；retention 或冷归档删除触发时对应缓存立即失效，保证不返回陈旧存在性判断。
- **完整性链缓存一致性**：所有写入路径（`CommitAndFinalizeAudit`、`SaveParsedAudit`、`FinishAudit`、`CommitAudit`、`RecoverInterruptedAudits` 与恢复重放）统一经由支持事务与 `SAVEPOINT` 快照/回滚的 `appendIntegrityEventCached` 推进链尾，确保混合 v1/v2/v3 写入与局部回滚后链 MAC 始终严密衔接。

## 6. 读取与重建

管理列表只读取 audit、parsed summary、token link 和单独定向解密的入站 User-Agent。详情在一个只读事务中读取 HTTP 元数据和可选 turn graph；graph reader 会：

- 沿 parent/delta 链恢复当前 request refs；
- 批量读取所需 content objects、binary refs 和 binary objects；
- 稳定排序对象，避免大图读取退化为 O(n²)；
- 验证 object kind、semantic hash、compression 和长度；
- 交给 query 层认证解密并重建 provider JSON。

raw API 只对 `retention_state=full` 开放；`pending` 返回未就绪，`metadata` 返回 `410 raw_not_retained`。reconstructed API 对 verified turn 返回重建后的 provider request/response JSON。timeline API 按需认证解密 SSE 时间点。

冷归档的导出快照（PostgreSQL，`OpenArchiveSnapshot`）是只读连接池上的一个 REPEATABLE READ 只读事务，一趟归档的选取、全部记录、变更戳和包写入器要的对象与 raw 块都在它里面读，不占用 writer。每条 audit 导出前先在同一快照里复核它的原完整性事件（用后台载荷校验的同一个摘要函数和签名校验），再认证解密每一段它用到的密文；某条 audit 不过只排除这一条，完整性类的失败把载荷校验状态置为失败，与后台校验发现损坏时相同。规则和接口见第 4 阶段设计的实施记录 R.6。

## 7. 启动恢复与完整性链

应用启动顺序为：打开/迁移数据库、加载主密钥、派生 integrity signer、验证既有 event chain、导入本地暂存（配置了 `audit.staging.dir` 时，模块 03 §13.6）、恢复未终结 audit、启动 parser/caller worker、绑定监听器。

完整性验证分两段，因为两段的成本上界不同。启动段只做事件数量可界定的检查：整条 chain 的 MAC 链接，以及每个终结 audit 和每个 turn 是否都有对应事件；通过后即接受新的审计写入。第二段重算每个事件覆盖的证据摘要，必须回溯整个 turn graph，成本随会话深度而不是事件数增长，因此放到监听器绑定之后由后台完成，不阻塞转发。

后台段走只读连接池：writer 池只有一个连接，被长事务占住会阻塞全部审计写入。它按 conversation 分组，组内共享 turn ref 与 content object 缓存并在边界释放——父 turn 不跨 conversation，所以逐事件重建缓存会把 K 轮会话变成 O(K²) 次链回溯，而按 conversation 共享既能压回 O(K)，又把峰值内存限制在最大的单个会话上。摘要不一致意味着 chain 合法但底层 audit 行被改动，会把 store 置为 sticky 不健康（readiness 上报 database unavailable）；该状态不会被后续写入批次覆盖，而普通 health 标志会。两段都可由进程生命周期 context 取消，取消按中断处理，不记为校验失败。

恢复会把未终结 audit 标记为 interrupted：无采集故障的记录为 `partial/process_exit`，已标记采集失败的记录先复用正常终结的分块对账，并保留 `failed` 与原错误码；其余 streaming stage/body 标为 partial，把 raw retention 强制为 `full`，并根据 owning chunks 修复可证明的 stored length 和 chunk count。不能证明的 SHA-256、EOF 和 timeline complete 会被清空或置为 false。每个恢复 audit 写 `capture_finalized`，并只增加一条聚合 process-exit gap；重复恢复幂等。

完整性链验证失败、终结 audit 缺少 capture event、turn 缺少 semantic event，都会使审计存储不可用；不会以忽略校验的方式继续写入。

## 8. Retention 与 GC

retention 删除旧 audit 前，若仍保留的子轮次依赖将删除的父轮次，会先把子轮次当前完整 request refs 物化为独立 root checkpoint，并标记 `link_reason=retention_checkpoint`。随后按叶到根删除目标 turns 和 audits，再清理：

- 没有 turn 的 conversations；
- 不再被 envelope、context op 或 response item 引用的 content objects；
- 不再被 content object 引用的 binary objects；
- 本批被删 audit 的 analysis detail 链上不再被引用的前缀节点（PostgreSQL 运行时，定向逐层裁剪，不做全表扫描）。

GC 结合两种机制：对 v1/v2 轮次继续使用外键、`NOT EXISTS` 可达性检查与对象引用索引；对存储版本 3（`turns.refs_bin IS NOT NULL`）在事务内维护 `content_objects.v3_ref_count`（写入轮次时对引用的外部内容对象递增，删除轮次或改写检查点时按解码后的 `refs_bin` 递减），仅当对象满足 `v3_ref_count = 0` 且不再被任何 v1/v2 `turns`/`turn_context_ops`/`turn_response_items` 引用时才回收。SQLite 实现仍按全表检查；PostgreSQL 运行时只检查本批被删 turns 引用过的候选对象，不做全表扫描（见模块 12 §4）。全局 integrity event chain 不因 audit retention 删除中间事件；对于已经删除的 audit，启动验证仍校验链本身，但不再重算已不存在的 payload。

## 9. 备份与文件收缩

数据库与 `audit.key` 必须作为同一备份集。运行中只能使用 SQLite backup API 创建一致性快照，不能直接复制正在使用的 `audit.db` 或把 `-wal/-shm` 当作备份。恢复后启动会验证 AES-GCM、对象 hash 和完整性链。

项目不自动 VACUUM。需要收缩文件时先停机并完成联合备份，再运行标准 SQLite `VACUUM`；WAL 体积应使用 checkpoint 管理，不能通过运行时删除 WAL 文件处理。

## 10. 最少测试

- 新库最终表集合和 schema generation 正确；migration 005 明确清除旧 audit 数据并保留 UA 规则职责。
- 同一 HTTP Body 的两个观察阶段只在终结校验后保存一份 owning chunks；不一致阶段各自保留并标记异常。
- 普通成功请求 verified 后 raw chunks 被删除，拦截、解析和重建失败保留 full raw；有 verified turn 的上游异常保留响应侧 full raw，请求侧按模块 18 §6 决定。
- OpenAI Responses/Chat/Completions 的 provider request/response 可精确重建。
- data URL 按解码字节复用；相同二进制在不同 MIME/Base64 写法下仍只有一个 binary object。
- retry、branch、truncate、edit、rollback、summary 和并行工具调用的 parent/delta 正确。
- retention 删除父轮次后保留子轮次仍可重建，孤立 content/binary object 被回收。
- SSE 大于 100,000 个事件时保留总数和截断语义，完整时间线严格校验首末点。
- recovery、integrity event 篡改、缺 event 和重复恢复测试通过。
- DB/WAL 扫描不到测试 Header、Body、二进制和主密钥明文。
- `audit_analysis` 的写入、更新和级联删除不改变任何完整性摘要；明文列扫描不到消息、工具名、路径和原始 Agent ID。
- 动态关键词规则跨重启持久化；删除不存在的规则返回领域 `ErrNotFound` 且不污染同一 writer 批次；`content_policy_rules` 不出现在完整性链中。
- `upstream_error_class` 可空、可筛选；重写该列后重开数据库仍通过完整性校验。

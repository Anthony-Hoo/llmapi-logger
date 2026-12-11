import {
  Suspense,
  lazy,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";

import { ApiError, createApiClient, type ApiClient } from "./api";
import { filtersForConversation, hasRowFilters, parseStatusCodeDraft } from "./filters";
import { Alert, AlertDescription, AlertTitle } from "./components/ui/alert";
import { Badge } from "./components/ui/badge";
import { Button } from "./components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "./components/ui/card";
import { Input } from "./components/ui/input";
import { PageHeader } from "./components/ui/page-header";
import { segmentedItemClassName, segmentedTrackClassName } from "./components/ui/segmented";
import { ThemeSwitch } from "./components/ui/theme-switch";
import { Select } from "./components/ui/select";
import { Separator } from "./components/ui/separator";
import {
  blockLabelClassName,
  codeBlockClassName,
  emptyStateClassName,
  insetPanelClassName,
  summaryClassName,
} from "./components/ui/styles";
import { Skeleton } from "./components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "./components/ui/table";
import { ContentPolicyPanel } from "./components/content-policy-panel";
import { ReportSettingsPanel } from "./components/settings/report-settings-panel";
import { SystemSettings, type SettingsSection } from "./components/settings/system-settings";
import { CaptureSettingsCard } from "./components/settings/capture-settings-form";
import { ConversationView } from "./components/conversation-view";
import { AgentAccessView } from "./components/agent-access/agent-access-view";
import { AgentAuthorizeView } from "./components/agent-access/authorize-view";
import { browserAddressBar, takeAuthorizeRequest, type AuthorizeParse } from "./lib/agent-access/authorize";
// Recharts is only needed by the insights charts, so keep it out of the main chunk.
const InsightsView = lazy(() => import("./components/insights/insights-view").then((module) => ({ default: module.InsightsView })));
// Organisation reports are optional and admin-only; keep them out of the main chunk.
const OrgAdminPanel = lazy(() => import("./components/org/org-admin-panel").then((module) => ({ default: module.OrgAdminPanel })));
const OrgReportView = lazy(() => import("./components/org/org-report-view").then((module) => ({ default: module.OrgReportView })));
const SessionAnalysisView = lazy(() =>
  import("./components/session-analysis/analysis-view").then((module) => ({ default: module.SessionAnalysisView })),
);
import { CompositionSection } from "./components/insights/composition-section";
import { buildConversationExport } from "./lib/conversation-export";
import { errorMessage, isAbortError } from "./lib/errors";
import { formatUSD } from "./lib/insights/format";
import { cn } from "./lib/utils";
import {
  displayValue,
  formatBytes,
  formatDurationNS,
  formatNanoTime,
  humanizeStage,
  shortHash,
  statusVariant,
} from "./lib/format";
import {
  buildEvidenceEnvelope,
  bodyForSide,
  capturedContentType,
  createRawBodyPreview,
  evidenceStage,
  type RawBodyPreview,
} from "./lib/raw-body";
import type {
  AuditBody,
  AuditCursor,
  AuditDetail,
  AuditFilters,
  AuditHeader,
  AuditStage,
  AuditSummary,
  DeveloperIdentity,
  NewAPIUser,
  RawBodyDownload,
  RawSide,
  ReconstructedBodyDownload,
  SessionInfo,
  StreamTimeline,
  TokenLink,
  UserAgentRule,
  UserAgentRuleInput,
} from "./types";

interface LoadedRawBody {
  download: RawBodyDownload;
  preview: RawBodyPreview;
}

/** The insights views exist only when the server reports the capability. */
export function insightsEnabled(session: SessionInfo | null): boolean {
  return session?.insights_enabled === true;
}

/** The organisation report views exist only when the server enables them. */
export function orgReportsEnabled(session: SessionInfo | null): boolean {
  return session?.org_reports_enabled === true;
}

/** Agent access (doc/features/25) exists only when the server enables it. */
export function agentAccessEnabled(session: SessionInfo | null): boolean {
  return session?.agent_access_enabled === true;
}

export function App() {
  const [authState, setAuthState] = useState<"checking" | "authenticated" | "anonymous">("checking");
  const [authMessage, setAuthMessage] = useState<string | null>(null);
  const [session, setSession] = useState<SessionInfo | null>(null);
  // A `llmaudit login` request in the address bar, read once; it survives
  // signing in because nothing else touches the address bar.
  const [authorize, setAuthorize] = useState<AuthorizeParse>(() => takeAuthorizeRequest(browserAddressBar()));

  const handleUnauthorized = useCallback(() => {
    setAuthState("anonymous");
    setSession(null);
    setAuthMessage("登录已失效，请重新登录。");
  }, []);
  const client = useMemo(() => createApiClient(handleUnauthorized), [handleUnauthorized]);

  // Ask the server who we are instead of inferring it from whether the first
  // audit request happens to succeed: the answer also carries the role, which
  // decides what the dashboard may show.
  useEffect(() => {
    const controller = new AbortController();
    let active = true;
    client
      .getSession(controller.signal)
      .then((current) => {
        if (!active) {
          return;
        }
        setSession(current);
        setAuthState(current ? "authenticated" : "anonymous");
      })
      .catch(() => {
        if (active) {
          setAuthState("anonymous");
        }
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [client]);

  async function createSession(mode: LoginMode, credential: string) {
    const current =
      mode === "admin"
        ? await client.createSession(credential)
        : await client.createDeveloperSession(credential);
    setSession(current);
    setAuthMessage(null);
    setAuthState("authenticated");
  }

  async function deleteSession() {
    try {
      await client.deleteSession();
      setAuthMessage(null);
    } catch (cause: unknown) {
      setAuthMessage(`退出请求失败：${errorMessage(cause)}`);
    } finally {
      setSession(null);
      setAuthState("anonymous");
    }
  }

  if (authorize.kind === "invalid") {
    return <AgentAuthorizeView client={client} session={session} parse={authorize} onDone={() => setAuthorize({ kind: "none" })} />;
  }

  if (authState === "anonymous") {
    return (
      <TokenGate
        message={authMessage}
        onSubmit={createSession}
        continuingAuthorization={authorize.kind === "valid"}
      />
    );
  }

  if (authorize.kind === "valid") {
    return authState === "authenticated" && session ? (
      <AgentAuthorizeView client={client} session={session} parse={authorize} onDone={() => setAuthorize({ kind: "none" })} />
    ) : (
      <main className="flex min-h-screen items-center justify-center px-gutter py-12">
        <Skeleton className="h-64 w-full max-w-lg" />
      </main>
    );
  }

  return (
    <Dashboard
      client={client}
      session={session}
      checkingSession={authState === "checking"}
      onLogOut={deleteSession}
    />
  );
}

type LoginMode = "admin" | "developer";

const loginModes: { id: LoginMode; label: string; field: string; placeholder: string; hint: string }[] = [
  {
    id: "admin",
    label: "管理员令牌",
    field: "Admin token",
    placeholder: "输入 configs 中配置的 admin_token",
    hint: "管理员可查看全部审计记录与站点策略配置。",
  },
  {
    id: "developer",
    label: "开发者 API Key",
    field: "NewAPI API Key",
    placeholder: "输入你的 NewAPI API Key（sk-…）",
    hint: "使用你自己的 API Key 登录，只能查看该 Key 产生的调用记录，用于审计 agent 调用链。",
  },
];

function TokenGate({
  message,
  onSubmit,
  continuingAuthorization = false,
}: {
  message: string | null;
  onSubmit: (mode: LoginMode, credential: string) => Promise<void>;
  continuingAuthorization?: boolean;
}) {
  const [mode, setMode] = useState<LoginMode>("admin");
  const [draft, setDraft] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const active = loginModes.find((option) => option.id === mode) ?? loginModes[0];

  function switchMode(next: LoginMode) {
    if (next === mode || submitting) {
      return;
    }
    setMode(next);
    setDraft("");
    setSubmitError(null);
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const credential = draft.trim();
    if (!credential || submitting) {
      return;
    }
    setSubmitting(true);
    setSubmitError(null);
    try {
      await onSubmit(mode, credential);
      setDraft("");
    } catch (cause: unknown) {
      setSubmitError(errorMessage(cause));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="relative flex min-h-screen items-center justify-center px-gutter py-12">
      <div className="absolute right-gutter top-4">
        <ThemeSwitch />
      </div>
      <Card className="w-full max-w-md overflow-hidden">
        <div className="h-1 bg-primary" />
        <CardHeader className="gap-4 p-6 pb-4">
          <BrandMark />
          <div className="space-y-1.5">
            <CardTitle className="text-display">LLM API Audit</CardTitle>
            <CardDescription>
              建立安全会话后进入审计页面。登录完成后页面不会继续保留凭据，也不会写入浏览器存储。
            </CardDescription>
          </div>
        </CardHeader>
        <CardContent className="p-6 pt-0">
          {continuingAuthorization ? (
            <Alert variant="info" className="mb-4">
              <AlertTitle>命令行正在请求授权</AlertTitle>
              <AlertDescription>先登录，登录后会显示授权确认页。</AlertDescription>
            </Alert>
          ) : null}
          {message ? (
            <Alert variant="warning" className="mb-4">
              <AlertTitle>需要重新认证</AlertTitle>
              <AlertDescription>{message}</AlertDescription>
            </Alert>
          ) : null}
          {submitError ? (
            <Alert variant="danger" className="mb-4">
              <AlertTitle>登录失败</AlertTitle>
              <AlertDescription>{submitError}</AlertDescription>
            </Alert>
          ) : null}
          <div className={cn(segmentedTrackClassName, "mb-4 grid w-full grid-cols-2")} role="tablist">
            {loginModes.map((option) => (
              <button
                key={option.id}
                type="button"
                role="tab"
                aria-selected={option.id === mode}
                onClick={() => switchMode(option.id)}
                disabled={submitting}
                className={segmentedItemClassName(option.id === mode, "h-8")}
              >
                {option.label}
              </button>
            ))}
          </div>
          <form className="space-y-4" onSubmit={submit}>
            <div className="space-y-1.5">
              <label htmlFor="login-credential" className="text-label font-medium text-muted">
                {active.field}
              </label>
              <Input
                id="login-credential"
                autoFocus
                autoComplete="off"
                name="login-credential"
                type="password"
                value={draft}
                onChange={(event) => setDraft(event.target.value)}
                placeholder={active.placeholder}
                disabled={submitting}
              />
              <p className="text-label text-subtle">{active.hint}</p>
            </div>
            <Button className="w-full" size="lg" type="submit" disabled={!draft.trim() || submitting}>
              {submitting ? "正在登录…" : "进入审计页面"}
            </Button>
          </form>
          <p className="mt-5 text-center text-caption text-subtle">
            登录成功后仅使用服务端设置的 HttpOnly Cookie；页面不会使用 localStorage 或 sessionStorage 保存凭据。
          </p>
        </CardContent>
      </Card>
    </main>
  );
}

export function Dashboard({
  client,
  session,
  checkingSession,
  onLogOut,
}: {
  client: ApiClient;
  session: SessionInfo | null;
  checkingSession: boolean;
  onLogOut: () => Promise<void>;
}) {
  // A developer session is scoped to one API key server side. The UI hides the
  // surfaces that scope excludes; the boundary itself is enforced by the API.
  const isDeveloper = session?.role === "developer";
  const hasInsights = insightsEnabled(session);
  const injectedUserTextPrefixes = session?.injected_user_text_prefixes;
  const hasOrgReports = orgReportsEnabled(session);
  const hasSessionAnalysis = session?.session_analysis_enabled === true;
  const hasAgentAccess = agentAccessEnabled(session);
  // Configuration pages share one entry, "系统配置"; the main navigation
  // lists reading surfaces only.
  const [view, setView] = useState<"audits" | "insights" | "org-report" | "analysis" | "agent-access" | "settings">("audits");
  const [page, setPage] = useState<{ items: AuditSummary[]; next_cursor: AuditCursor | null }>({
    items: [],
    next_cursor: null,
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [refreshKey, setRefreshKey] = useState(0);
  const [draftPath, setDraftPath] = useState("");
  const [draftModel, setDraftModel] = useState("");
  const [draftUserAgent, setDraftUserAgent] = useState("");
	const [draftNewAPIUserID, setDraftNewAPIUserID] = useState("");
  const [draftNewAPITokenID, setDraftNewAPITokenID] = useState("");
  const [draftTokenName, setDraftTokenName] = useState("");
  const [draftFromTime, setDraftFromTime] = useState("");
  const [draftToTime, setDraftToTime] = useState("");
  const [draftForwardStatus, setDraftForwardStatus] = useState("");
  const [draftStatusClass, setDraftStatusClass] = useState("");
  const [draftStatusCode, setDraftStatusCode] = useState("");
  const [draftUpstreamErrorClass, setDraftUpstreamErrorClass] = useState("");
  const [statusCodeError, setStatusCodeError] = useState<string | null>(null);
  const [newAPIUsers, setNewAPIUsers] = useState<NewAPIUser[]>([]);
  const [filters, setFilters] = useState<AuditFilters>({ collapse: true });
  const [cursor, setCursor] = useState<AuditCursor | null>(null);
  const [cursorHistory, setCursorHistory] = useState<Array<AuditCursor | null>>([]);
  const [selectedID, setSelectedID] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError(null);

    client
      .listAudits(filters, cursor, controller.signal)
      .then((result) => {
        setPage(result);
        setSelectedID((current) => {
          if (current && result.items.some((item) => item.audit_id === current)) {
            return current;
          }
          return null;
        });
      })
      .catch((cause: unknown) => {
        if (!isAbortError(cause) && !(cause instanceof ApiError && cause.status === 401)) {
          setError(errorMessage(cause));
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      });

    return () => controller.abort();
  }, [client, cursor, filters, refreshKey]);

  useEffect(() => {
    // The caller directory is administrator-only; a developer already knows
    // whose traffic they are looking at.
    if (isDeveloper) {
      setNewAPIUsers([]);
      return;
    }
    const controller = new AbortController();
    client
      .listNewAPICallers(controller.signal)
	  .then((result) => setNewAPIUsers(result.items))
      .catch((cause: unknown) => {
        if (!isAbortError(cause) && !(cause instanceof ApiError && cause.status === 401)) {
		  setNewAPIUsers([]);
        }
      });
    return () => controller.abort();
  }, [client, isDeveloper, refreshKey]);

  function applyFilters(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    const parsedStatusCode = parseStatusCodeDraft(draftStatusCode);
    setStatusCodeError(parsedStatusCode.error);
    if (parsedStatusCode.error) {
      return;
    }
    setCursor(null);
    setCursorHistory([]);
    setFilters({
      path: draftPath.trim() || undefined,
      model: draftModel.trim() || undefined,
      user_agent: draftUserAgent.trim() || undefined,
      // Caller filters are rejected outright for a scoped session, so they must
      // never be sent.
	  newapi_user_id: isDeveloper ? undefined : draftNewAPIUserID || undefined,
      newapi_token_id: isDeveloper ? undefined : draftNewAPITokenID || undefined,
      token_name: isDeveloper ? undefined : draftTokenName.trim() || undefined,
      from_ns: datetimeLocalToNS(draftFromTime),
      to_ns: datetimeLocalToNS(draftToTime),
      forward_status: draftForwardStatus || undefined,
      conversation: filters.conversation,
      collapse: filters.collapse,
      status_class: draftStatusClass || undefined,
      status_code: parsedStatusCode.value,
      upstream_error_class: draftUpstreamErrorClass || undefined,
    });
  }

  function filterByConversation(conversationID: string) {
    setError(null);
    setCursor(null);
    setCursorHistory([]);
    setDraftStatusClass("");
    setDraftStatusCode("");
    setDraftUpstreamErrorClass("");
    setStatusCodeError(null);
    setDraftPath("");
    setDraftModel("");
    setDraftUserAgent("");
    setDraftNewAPIUserID("");
    setDraftNewAPITokenID("");
    setDraftForwardStatus("");
    setFilters((current) => filtersForConversation(current, conversationID));
  }

  function clearConversationFilter() {
    setError(null);
    setCursor(null);
    setCursorHistory([]);
    setFilters(({ conversation: _removed, ...rest }) => rest);
  }

  function setCollapseConversations(collapse: boolean) {
    setError(null);
    setCursor(null);
    setCursorHistory([]);
    setFilters((current) => ({ ...current, collapse }));
  }

  function nextPage() {
    if (!page.next_cursor) {
      return;
    }
    setCursorHistory((history) => [...history, cursor]);
    setCursor(page.next_cursor);
  }

  function previousPage() {
    const previous = cursorHistory.at(-1);
    if (previous === undefined) {
      return;
    }
    setCursorHistory((history) => history.slice(0, -1));
    setCursor(previous);
  }

  const rowFilterActive = hasRowFilters(filters);

  return (
    <div className="min-h-screen">
      <header className="sticky top-0 z-20 border-b bg-surface">
        <div className="mx-auto flex min-h-header max-w-page flex-wrap items-center justify-between gap-x-4 gap-y-2 px-gutter py-2">
          <div className="flex items-center gap-3">
            <BrandMark compact />
            <div>
              <h1 className="text-title font-semibold">LLM API Audit</h1>
              <p className="hidden text-caption text-subtle sm:block">本地 LLM 请求与响应证据</p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {isDeveloper ? <DeveloperBadge identity={session?.identity ?? null} /> : null}
            <nav className={segmentedTrackClassName} aria-label="主导航">
              <button type="button" className={segmentedItemClassName(view === "audits")} aria-current={view === "audits" ? "page" : undefined} onClick={() => setView("audits")}>
                审计记录
              </button>
              {hasInsights ? (
                <button type="button" className={segmentedItemClassName(view === "insights")} aria-current={view === "insights" ? "page" : undefined} onClick={() => setView("insights")}>
                  用量洞察
                </button>
              ) : null}
              {hasOrgReports ? (
                <button type="button" className={segmentedItemClassName(view === "org-report")} aria-current={view === "org-report" ? "page" : undefined} onClick={() => setView("org-report")}>
                  {isDeveloper ? "我的本周" : "项目周报"}
                </button>
              ) : null}
              {hasSessionAnalysis ? (
                <button type="button" className={segmentedItemClassName(view === "analysis")} aria-current={view === "analysis" ? "page" : undefined} onClick={() => setView("analysis")}>
                  会话分析
                </button>
              ) : null}
              {hasAgentAccess ? (
                <button type="button" className={segmentedItemClassName(view === "agent-access")} aria-current={view === "agent-access" ? "page" : undefined} onClick={() => setView("agent-access")}>
                  Agent 接入
                </button>
              ) : null}
              {isDeveloper ? null : (
                <button type="button" className={segmentedItemClassName(view === "settings")} aria-current={view === "settings" ? "page" : undefined} onClick={() => setView("settings")}>
                  系统配置
                </button>
              )}
            </nav>
            <ThemeSwitch />
            <Button variant="outline" size="sm" onClick={() => setRefreshKey((value) => value + 1)} disabled={loading}>
              <RefreshIcon />
              <span className="hidden sm:inline">刷新</span>
            </Button>
            <Button variant="ghost" size="sm" onClick={() => void onLogOut()}>
              退出
            </Button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-page space-y-section px-gutter py-section">
        {view === "settings" && !isDeveloper ? (
          <SystemSettings sections={settingsSections(client, hasOrgReports, hasSessionAnalysis)} />
        ) : view === "org-report" && hasOrgReports ? (
          <Suspense fallback={<Skeleton className="h-64 w-full" />}>
            <OrgReportView client={client} isDeveloper={isDeveloper} refreshKey={refreshKey} />
          </Suspense>
        ) : view === "analysis" && hasSessionAnalysis ? (
          <Suspense fallback={<Skeleton className="h-64 w-full" />}>
            <SessionAnalysisView client={client} isDeveloper={isDeveloper} refreshKey={refreshKey} />
          </Suspense>
        ) : view === "agent-access" && hasAgentAccess && session ? (
          <AgentAccessView client={client} session={session} refreshKey={refreshKey} />
        ) : view === "insights" && hasInsights ? (
          <Suspense fallback={<Skeleton className="h-64 w-full" />}>
            <InsightsView
              client={client}
              isDeveloper={isDeveloper}
              refreshKey={refreshKey}
              renderAuditDetail={(auditID) => (
                <AuditDetailPanel
                  key={auditID}
                  client={client}
                  insightsEnabled
                  auditID={auditID}
                  injectedUserTextPrefixes={injectedUserTextPrefixes}
                />
              )}
            />
          </Suspense>
        ) : (
          <>
        <AuditFiltersPanel
          path={draftPath}
          model={draftModel}
          userAgent={draftUserAgent}
		  newAPIUserID={draftNewAPIUserID}
          newAPITokenID={draftNewAPITokenID}
          tokenName={draftTokenName}
          fromTime={draftFromTime}
          toTime={draftToTime}
          forwardStatus={draftForwardStatus}
		  statusClass={draftStatusClass}
		  statusCode={draftStatusCode}
		  upstreamErrorClass={draftUpstreamErrorClass}
		  users={newAPIUsers}
          showCallerFilters={!isDeveloper}
          onPathChange={setDraftPath}
          onModelChange={setDraftModel}
          onUserAgentChange={setDraftUserAgent}
		  onNewAPIUserIDChange={setDraftNewAPIUserID}
          onNewAPITokenIDChange={setDraftNewAPITokenID}
          onTokenNameChange={setDraftTokenName}
          onFromTimeChange={setDraftFromTime}
          onToTimeChange={setDraftToTime}
          onForwardStatusChange={setDraftForwardStatus}
		  onStatusClassChange={setDraftStatusClass}
		  onUpstreamErrorClassChange={setDraftUpstreamErrorClass}
          statusCodeError={statusCodeError}
          onStatusCodeChange={(value) => {
            setDraftStatusCode(value);
            setStatusCodeError(null);
          }}
          onSubmit={applyFilters}
        />

        {filters.conversation ? (
          <Alert variant="info">
            <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
              <span className="min-w-0 truncate">
                仅显示同一会话：<span className="font-mono text-label" title={filters.conversation}>{filters.conversation}</span>
              </span>
              <Button variant="outline" size="sm" onClick={clearConversationFilter}>
                清除会话筛选
              </Button>
            </AlertDescription>
          </Alert>
        ) : null}

        {checkingSession ? (
          <Alert variant="info">
            <AlertDescription>正在检查已有管理会话…</AlertDescription>
          </Alert>
        ) : null}

        {error ? (
          <Alert variant="danger">
            <AlertTitle>无法读取审计列表</AlertTitle>
            <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
              <span>{error}</span>
              <Button variant="outline" size="sm" onClick={() => setRefreshKey((value) => value + 1)}>
                重试
              </Button>
            </AlertDescription>
          </Alert>
        ) : null}

        {/* The conversation is the primary reading surface, so the list is a
            compact rail and the detail takes the remaining width. */}
        <div className="grid items-start gap-section xl:grid-cols-[minmax(320px,25rem)_minmax(0,1fr)]">
          <AuditList
            items={page.items}
            loading={loading}
            selectedID={selectedID}
            onSelect={setSelectedID}
            collapse={Boolean(filters.collapse) && !filters.conversation && !rowFilterActive}
            onCollapseChange={filters.conversation || rowFilterActive ? undefined : setCollapseConversations}
            footer={
              <div className="flex items-center justify-between gap-2">
                <p className="text-caption text-subtle">当前页 {page.items.length} 条</p>
                <div className="flex gap-2">
                  <Button variant="outline" size="sm" disabled={loading || cursorHistory.length === 0} onClick={previousPage}>
                    上一页
                  </Button>
                  <Button variant="outline" size="sm" disabled={loading || !page.next_cursor} onClick={nextPage}>
                    下一页
                  </Button>
                </div>
              </div>
            }
          />
          <AuditDetailPanel
            key={selectedID ?? "none"}
            client={client}
            insightsEnabled={hasInsights}
            auditID={selectedID}
            onFilterConversation={filterByConversation}
            injectedUserTextPrefixes={injectedUserTextPrefixes}
          />
        </div>
          </>
        )}
      </main>
    </div>
  );
}

/**
 * The pages of the administrator's "系统配置" menu. Project groups need
 * organisation reports; the report parameters need either feature. The
 * capture write setting is always there.
 */
export function settingsSections(client: ApiClient, hasOrgReports: boolean, hasSessionAnalysis: boolean): SettingsSection[] {
  const sections: SettingsSection[] = [
    { id: "ua-rules", label: "UA 拦截规则", hint: "按 User-Agent 拒绝请求", render: () => <UserAgentRulesPanel client={client} /> },
    { id: "content-policy", label: "关键词拦截", hint: "按请求内容拦截", render: () => <ContentPolicyPanel client={client} /> },
    { id: "capture", label: "审计写入", hint: "终结提交失败时的重试", render: () => <CaptureSettingsCard client={client} /> },
  ];
  if (hasOrgReports) {
    sections.push({
      id: "org",
      label: "项目组与项目",
      hint: "分组、项目与归属规则",
      render: () => (
        <Suspense fallback={<Skeleton className="h-64 w-full" />}>
          <OrgAdminPanel client={client} />
        </Suspense>
      ),
    });
  }
  if (hasOrgReports || hasSessionAnalysis) {
    sections.push({
      id: "reports",
      label: "周报与分析",
      hint: "周报与分析的运行参数",
      render: () => <ReportSettingsPanel client={client} hasOrgReports={hasOrgReports} hasSessionAnalysis={hasSessionAnalysis} />,
    });
  }
  return sections;
}

const emptyRuleInput: UserAgentRuleInput = {
  name: "",
  enabled: true,
  model_pattern: "",
  user_agent_pattern: "",
};

export function UserAgentRulesPanel({ client }: { client: ApiClient }) {
  const [rules, setRules] = useState<UserAgentRule[]>([]);
  const [draft, setDraft] = useState<UserAgentRuleInput>(emptyRuleInput);
  const [editingID, setEditingID] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    client
      .listUserAgentRules(controller.signal)
      .then((result) => setRules(result.items))
      .catch((cause: unknown) => {
        if (!isAbortError(cause) && !(cause instanceof ApiError && cause.status === 401)) {
          setError(errorMessage(cause));
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      });
    return () => controller.abort();
  }, [client, reloadKey]);

  function edit(rule: UserAgentRule) {
    setEditingID(rule.id);
    setDraft({
      name: rule.name,
      enabled: rule.enabled,
      model_pattern: rule.model_pattern,
      user_agent_pattern: rule.user_agent_pattern,
    });
    setError(null);
    setNotice(null);
  }

  function resetForm() {
    setEditingID(null);
    setDraft(emptyRuleInput);
  }

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (saving) {
      return;
    }
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      if (editingID === null) {
        await client.createUserAgentRule(draft);
        setNotice("规则已创建并立即生效。");
      } else {
        await client.updateUserAgentRule(editingID, draft);
        setNotice("规则已保存并立即生效。");
      }
      resetForm();
      setReloadKey((value) => value + 1);
    } catch (cause: unknown) {
      if (!(cause instanceof ApiError && cause.status === 401)) {
        setError(errorMessage(cause));
      }
    } finally {
      setSaving(false);
    }
  }

  async function toggle(rule: UserAgentRule) {
    setError(null);
    setNotice(null);
    try {
      await client.updateUserAgentRule(rule.id, {
        name: rule.name,
        enabled: !rule.enabled,
        model_pattern: rule.model_pattern,
        user_agent_pattern: rule.user_agent_pattern,
      });
      setNotice(rule.enabled ? "规则已停用。" : "规则已启用并立即生效。");
      setReloadKey((value) => value + 1);
    } catch (cause: unknown) {
      if (!(cause instanceof ApiError && cause.status === 401)) {
        setError(errorMessage(cause));
      }
    }
  }

  async function remove(rule: UserAgentRule) {
    if (!window.confirm(`确认删除规则“${rule.name}”？删除后立即停止执行。`)) {
      return;
    }
    setError(null);
    setNotice(null);
    try {
      await client.deleteUserAgentRule(rule.id);
      if (editingID === rule.id) {
        resetForm();
      }
      setNotice("规则已删除。");
      setReloadKey((value) => value + 1);
    } catch (cause: unknown) {
      if (!(cause instanceof ApiError && cause.status === 401)) {
        setError(errorMessage(cause));
      }
    }
  }

  return (
    <div className="space-y-section">
      <PageHeader
        title="UA 拦截规则"
        description="当模型正则命中时，请求的 User-Agent 必须命中对应正则，否则返回 HTTP 401。多条命中规则全部需要通过。"
      />
      <Card>
        <CardHeader>
          <CardTitle>{editingID === null ? "新增规则" : "编辑规则"}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-stack">
          <Alert variant="info">
            <AlertDescription>
              正则使用 Go RE2 语法，默认区分大小写；修改成功后无需重启。无效正则会被拒绝，当前生效规则保持不变。
            </AlertDescription>
          </Alert>
          {error ? (
            <Alert variant="danger">
              <AlertTitle>操作失败</AlertTitle>
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}
          {notice ? (
            <Alert variant="success">
              <AlertDescription>{notice}</AlertDescription>
            </Alert>
          ) : null}
          <form className="grid gap-3 lg:grid-cols-[minmax(180px,0.8fr)_minmax(220px,1fr)_minmax(220px,1fr)_auto]" onSubmit={save}>
            <FilterField label="规则名称" htmlFor="rule-name">
              <Input
                id="rule-name"
                value={draft.name}
                onChange={(event) => setDraft((current) => ({ ...current, name: event.target.value }))}
                maxLength={128}
                required
                placeholder="例如：GPT 桌面客户端限定"
              />
            </FilterField>
            <FilterField label="模型正则" htmlFor="model-pattern">
              <Input
                id="model-pattern"
                className="font-mono"
                value={draft.model_pattern}
                onChange={(event) => setDraft((current) => ({ ...current, model_pattern: event.target.value }))}
                maxLength={2048}
                required
                placeholder="^gpt"
              />
            </FilterField>
            <FilterField label="User-Agent 正则" htmlFor="ua-pattern">
              <Input
                id="ua-pattern"
                className="font-mono"
                value={draft.user_agent_pattern}
                onChange={(event) => setDraft((current) => ({ ...current, user_agent_pattern: event.target.value }))}
                maxLength={2048}
                required
                placeholder="Codex Desktop"
              />
            </FilterField>
            <div className="flex flex-wrap items-end gap-2">
              <label className="flex h-9 items-center gap-2 rounded-md border border-border-strong bg-surface px-3 text-body shadow-xs">
                <input
                  className="accent-primary"
                  type="checkbox"
                  checked={draft.enabled}
                  onChange={(event) => setDraft((current) => ({ ...current, enabled: event.target.checked }))}
                />
                启用
              </label>
              <Button type="submit" disabled={saving || !draft.name.trim() || !draft.model_pattern.trim() || !draft.user_agent_pattern.trim()}>
                {saving ? "保存中…" : editingID === null ? "新增规则" : "保存修改"}
              </Button>
              {editingID !== null ? (
                <Button variant="outline" onClick={resetForm}>取消</Button>
              ) : null}
            </div>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <PageHeader
            level="panel"
            as="h2"
            title="当前规则"
            description={`${rules.length} 条 · 启用的规则即时参与请求判断`}
            actions={<Button variant="outline" size="sm" onClick={() => setReloadKey((value) => value + 1)} disabled={loading}>刷新</Button>}
          />
        </CardHeader>
        <CardContent>
          {loading ? (
            <Skeleton className="h-32 w-full" />
          ) : rules.length === 0 ? (
            <EmptyValue>当前没有 UA 拦截规则。</EmptyValue>
          ) : (
            <div className="overflow-x-auto rounded-md border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>状态</TableHead>
                    <TableHead>名称</TableHead>
                    <TableHead>模型正则</TableHead>
                    <TableHead>User-Agent 正则</TableHead>
                    <TableHead className="text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rules.map((rule) => (
                    <TableRow key={rule.id}>
                      <TableCell><Badge variant={rule.enabled ? "success" : "outline"}>{rule.enabled ? "启用" : "停用"}</Badge></TableCell>
                      <TableCell className="font-medium">{rule.name}</TableCell>
                      <TableCell className="font-mono text-label">{rule.model_pattern}</TableCell>
                      <TableCell className="font-mono text-label">{rule.user_agent_pattern}</TableCell>
                      <TableCell>
                        <div className="flex justify-end gap-2">
                          <Button variant="outline" size="sm" onClick={() => edit(rule)}>编辑</Button>
                          <Button variant="outline" size="sm" onClick={() => void toggle(rule)}>{rule.enabled ? "停用" : "启用"}</Button>
                          <Button variant="danger" size="sm" onClick={() => void remove(rule)}>删除</Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

/** Stable upstream policy rejection classes (doc/features/22-content-policy.md §9). */
const upstreamErrorClassOptions = [
  { value: "cyber_policy", label: "cyber_policy（网络安全策略）" },
  { value: "misalignment_policy", label: "misalignment_policy（意图偏离策略）" },
  { value: "content_policy", label: "content_policy（内容策略）" },
  { value: "content_filter", label: "content_filter（内容过滤）" },
  { value: "moderation_blocked", label: "moderation_blocked（审核拦截）" },
  { value: "safety_policy", label: "safety_policy（安全策略）" },
] as const;

export function AuditFiltersPanel({
  path,
  model,
  userAgent,
	newAPIUserID,
  newAPITokenID,
  tokenName,
  fromTime,
  toTime,
  forwardStatus,
	statusClass,
	statusCode,
	upstreamErrorClass,
  statusCodeError = null,
	users,
  showCallerFilters = true,
  onPathChange,
  onModelChange,
  onUserAgentChange,
	onNewAPIUserIDChange,
  onNewAPITokenIDChange,
  onTokenNameChange,
  onFromTimeChange,
  onToTimeChange,
  onForwardStatusChange,
	onStatusClassChange,
	onStatusCodeChange,
	onUpstreamErrorClassChange,
  onSubmit,
}: {
  path: string;
  model: string;
  userAgent: string;
	newAPIUserID: string;
  newAPITokenID: string;
  tokenName: string;
  fromTime: string;
  toTime: string;
  forwardStatus: string;
	statusClass: string;
	statusCode: string;
	upstreamErrorClass: string;
  statusCodeError?: string | null;
	users: NewAPIUser[];
  /** Hidden for a scoped session, whose caller is already fixed. */
  showCallerFilters?: boolean;
  onPathChange: (value: string) => void;
  onModelChange: (value: string) => void;
  onUserAgentChange: (value: string) => void;
	onNewAPIUserIDChange: (value: string) => void;
  onNewAPITokenIDChange: (value: string) => void;
  onTokenNameChange: (value: string) => void;
  onFromTimeChange: (value: string) => void;
  onToTimeChange: (value: string) => void;
  onForwardStatusChange: (value: string) => void;
	onStatusClassChange: (value: string) => void;
	onStatusCodeChange: (value: string) => void;
	onUpstreamErrorClassChange: (value: string) => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
}) {
  return (
    <Card>
      <CardContent className="p-3">
        <form className="space-y-2" aria-label="审计筛选" onSubmit={onSubmit}>
          <div className="grid items-end gap-2 sm:grid-cols-2 xl:grid-cols-[minmax(220px,1.2fr)_minmax(160px,0.8fr)_minmax(240px,1.25fr)_auto]">
			{showCallerFilters ? (
			<FilterField label="调用者" htmlFor="filter-caller">
              <Select
				id="filter-caller"
				value={newAPIUserID}
				onChange={(event) => onNewAPIUserIDChange(event.target.value)}
              >
                <option value="">全部调用者</option>
				{users.map((user) => (
				  <option key={user.id} value={String(user.id)}>
					{user.display_name?.trim() || user.username} · @{user.username}
                  </option>
                ))}
              </Select>
            </FilterField>
			) : null}
            <FilterField label="模型" htmlFor="filter-model">
              <Input
                id="filter-model"
                value={model}
                onChange={(event) => onModelChange(event.target.value)}
                placeholder="如 gpt-4o"
              />
            </FilterField>
            <FilterField label="User-Agent" htmlFor="filter-user-agent">
              <Input
                id="filter-user-agent"
                value={userAgent}
                onChange={(event) => onUserAgentChange(event.target.value)}
                placeholder="客户端标识"
              />
            </FilterField>
            <div className="flex h-9 items-center xl:justify-end">
              <Button className="w-full sm:w-auto" type="submit">
                应用筛选
              </Button>
            </div>
          </div>

          <details className={insetPanelClassName}>
            <summary className="cursor-pointer px-3 py-2 text-label font-medium text-muted hover:text-foreground">
			  {showCallerFilters ? "高级筛选（时间、路径、Token ID、转发状态、HTTP 状态、上游拒绝分类）" : "高级筛选（路径、转发状态、HTTP 状态、上游拒绝分类）"}
            </summary>
			<div className="grid gap-2 border-t px-3 py-2.5 sm:grid-cols-2 xl:grid-cols-4">
			  <FilterField label="起始时间" htmlFor="filter-from-time">
				<Input
				  id="filter-from-time"
				  type="datetime-local"
				  value={fromTime}
				  onChange={(event) => onFromTimeChange(event.target.value)}
				/>
			  </FilterField>
			  <FilterField label="结束时间" htmlFor="filter-to-time">
				<Input
				  id="filter-to-time"
				  type="datetime-local"
				  value={toTime}
				  onChange={(event) => onToTimeChange(event.target.value)}
				/>
			  </FilterField>
              <FilterField label="路径" htmlFor="filter-path">
                <Input
                  id="filter-path"
                  value={path}
                  onChange={(event) => onPathChange(event.target.value)}
                  placeholder="/v1/chat/completions"
                />
              </FilterField>
			  {showCallerFilters ? (
			  <FilterField label="NewAPI Token ID" htmlFor="filter-token-id">
				<Input
				  id="filter-token-id"
				  inputMode="numeric"
				  value={newAPITokenID}
				  onChange={(event) => onNewAPITokenIDChange(event.target.value)}
				  placeholder="如 42"
				/>
			  </FilterField>
			  ) : null}
			  {showCallerFilters ? (
			  <FilterField label="NewAPI Token Name" htmlFor="filter-token-name">
				<Input
				  id="filter-token-name"
				  value={tokenName}
				  onChange={(event) => onTokenNameChange(event.target.value)}
				  placeholder="如 key 名称"
				/>
			  </FilterField>
			  ) : null}
              <FilterField label="转发状态" htmlFor="filter-forward-status">
                <Select
                  id="filter-forward-status"
                  value={forwardStatus}
                  onChange={(event) => onForwardStatusChange(event.target.value)}
                >
                  <option value="">全部状态</option>
                  <option value="completed">正常完成</option>
                  <option value="rejected">已拦截</option>
                  <option value="client_cancelled">客户端取消</option>
                  <option value="newapi_error">上游错误</option>
                  <option value="proxy_error">代理错误</option>
                  <option value="interrupted">意外中断</option>
                </Select>
              </FilterField>
			  <FilterField label="HTTP 状态" htmlFor="filter-status-class">
				<Select
				  id="filter-status-class"
				  value={statusClass}
				  onChange={(event) => onStatusClassChange(event.target.value)}
				>
				  <option value="">全部</option>
				  <option value="error">≥400（4xx+5xx）</option>
				  <option value="4xx">4xx</option>
				  <option value="5xx">5xx</option>
				</Select>
			  </FilterField>
			  <FilterField label="状态码" htmlFor="filter-status-code">
				<Input
				  id="filter-status-code"
                  aria-invalid={Boolean(statusCodeError)}
                  aria-describedby={statusCodeError ? "filter-status-code-error" : undefined}
				  inputMode="numeric"
				  value={statusCode}
				  onChange={(event) => onStatusCodeChange(event.target.value)}
				  placeholder="如 503"
				/>
                {statusCodeError ? <p id="filter-status-code-error" role="alert" className="text-label text-danger-fg">{statusCodeError}</p> : null}
			  </FilterField>
			  <FilterField label="上游拒绝分类" htmlFor="filter-upstream-error-class">
				<Select
				  id="filter-upstream-error-class"
				  value={upstreamErrorClass}
				  onChange={(event) => onUpstreamErrorClassChange(event.target.value)}
				>
				  <option value="">全部</option>
				  {upstreamErrorClassOptions.map((option) => (
					<option key={option.value} value={option.value}>{option.label}</option>
				  ))}
				</Select>
			  </FilterField>
            </div>
          </details>
        </form>
      </CardContent>
    </Card>
  );
}

export function AuditList({
  items,
  loading,
  selectedID,
  onSelect,
  collapse = false,
  onCollapseChange,
  footer,
}: {
  items: AuditSummary[];
  loading: boolean;
  selectedID: string | null;
  onSelect: (id: string) => void;
  /** Whether the list keeps only the newest audit of every conversation. */
  collapse?: boolean;
  onCollapseChange?: (collapse: boolean) => void;
  /** Rendered pinned below the list, e.g. pagination controls. */
  footer?: ReactNode;
}) {
  return (
    <Card className="flex min-w-0 flex-col overflow-hidden xl:sticky xl:top-[calc(var(--spacing-header)+var(--spacing-section))] xl:max-h-[calc(100vh-var(--spacing-header)-2*var(--spacing-section))]">
      <PageHeader
        level="panel"
        className="shrink-0 border-b px-card py-3"
        title="审计记录"
        description="按调用者、模型和客户端查看"
        descriptionClassName="truncate"
        actions={
          <>
            {onCollapseChange ? (
              <label className="flex cursor-pointer select-none items-center gap-1.5 text-label text-muted">
                <input
                  type="checkbox"
                  className="h-3.5 w-3.5 accent-primary"
                  checked={collapse}
                  onChange={(event) => onCollapseChange(event.target.checked)}
                />
                按会话折叠
              </label>
            ) : null}
            {loading ? <Badge variant="neutral">加载中</Badge> : <Badge variant="outline">{items.length} 条</Badge>}
          </>
        }
      />
      <CardContent className="min-h-0 flex-1 overflow-y-auto p-0">
        {loading ? (
          <div className="space-y-2 p-3">
            {Array.from({ length: 7 }, (_, index) => (
              <Skeleton key={index} className="h-20 w-full" />
            ))}
          </div>
        ) : items.length === 0 ? (
          <div className="flex min-h-64 flex-col items-center justify-center px-6 text-center">
            <div className="mb-3 rounded-full bg-surface-sunken p-3 text-subtle">
              <DocumentIcon />
            </div>
            <p className="font-medium">没有符合条件的审计记录</p>
            <p className="mt-1 text-body-sm text-muted">发送一条白名单内的 LLM API 请求后再刷新。</p>
          </div>
        ) : (
          <ul className="divide-y" aria-label="审计记录列表">
            {items.map((audit) => {
              const selected = audit.audit_id === selectedID;
              const model = audit.response_model?.trim() || audit.request_model?.trim() || "未记录";
              const userAgent = audit.user_agent?.trim() || "未记录";
              const status = auditStatusSummary(audit);
              return (
                <li key={audit.audit_id}>
                  <button
                    type="button"
                    aria-current={selected ? "true" : undefined}
                    className={`block w-full min-w-0 border-l-2 px-card py-3 text-left transition-colors focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring ${
                      selected ? "border-l-primary bg-selected" : "border-l-transparent hover:bg-surface-muted"
                    }`}
                    onClick={() => onSelect(audit.audit_id)}
                  >
                    <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                      <span className="text-caption tabular-nums text-subtle">
                        {formatNanoTime(audit.started_at_ns)}
                      </span>
                      {status ? <span className="text-caption font-medium text-warning-fg">{status}</span> : null}
                      {audit.upstream_error_class ? (
                        <Badge variant="danger" title={`上游安全拒绝: ${audit.upstream_error_class}`}>
                          上游安全拒绝: {audit.upstream_error_class}
                        </Badge>
                      ) : null}
                      {audit.conversation_id ? (
                        <span className="font-mono text-caption text-subtle" title={audit.conversation_id}>
                          会话 {audit.conversation_id.startsWith("conv_") ? audit.conversation_id.slice(5, 15) : audit.conversation_id.slice(0, 10)}
                        </span>
                      ) : null}
                      {collapse && Number(audit.conversation_turns ?? 0) > 1 ? (
                        <Badge variant="neutral">
                          {String(audit.conversation_turns)} 轮
                        </Badge>
                      ) : null}
                    </span>
                    {/* Three columns while the list is full width, one stacked
                        column inside the narrow rail. */}
                    <span className="mt-2 grid min-w-0 gap-x-4 gap-y-2 sm:grid-cols-[minmax(10rem,0.85fr)_minmax(6.5rem,0.4fr)_minmax(16rem,2fr)] xl:grid-cols-1">
                      <CallerValue audit={audit} />
                      <ListValue label="模型" value={model} mono />
                      <ListValue label="User-Agent" value={userAgent} mono wrap />
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </CardContent>
      {footer ? <div className="shrink-0 border-t bg-surface-muted px-card py-2">{footer}</div> : null}
    </Card>
  );
}

function CallerValue({ audit }: { audit: AuditSummary }) {
  const name = audit.display_name?.trim() || audit.username?.trim();
  const tokenName = audit.token_name?.trim();
  const tokenID = audit.newapi_token_id;
  const hasTokenID = tokenID !== null && tokenID !== undefined && String(tokenID).trim() !== "";
  const fallback = audit.caller_status === "pending"
    ? "识别中"
    : audit.caller_status === "unresolved"
      ? "未识别"
      : "未关联";

  return (
    <span className="min-w-0">
      <span className="block text-caption text-subtle">调用者</span>
      <span className="block truncate text-body font-medium" title={name || fallback}>
        {name || fallback}
      </span>
      {tokenName ? (
        <span className="block break-words text-label text-muted" title={tokenName}>
          {tokenName}
        </span>
      ) : null}
      {hasTokenID ? (
        <span className="block font-mono text-caption text-subtle">ID: {tokenID}</span>
      ) : null}
    </span>
  );
}

function ListValue({
  label,
  value,
  mono = false,
  wrap = false,
}: {
  label: string;
  value: string;
  mono?: boolean;
  wrap?: boolean;
}) {
  return (
    <span className="min-w-0">
      <span className="block text-caption text-subtle">{label}</span>
      <span
        className={`block font-medium ${wrap ? "whitespace-normal break-words" : "truncate"} ${
          mono ? "font-mono text-label" : "text-body"
        }`}
        title={value}
      >
        {value}
      </span>
    </span>
  );
}

function auditStatusSummary(audit: AuditSummary): string | null {
  const httpFailure = typeof audit.status_code === "number" && audit.status_code >= 400;
  const forwardFailure = audit.forward_status !== "completed";
  if (!httpFailure && !forwardFailure) {
    return null;
  }

  const labels: Record<string, string> = {
    rejected: "已拦截",
    client_cancelled: "客户端取消",
    newapi_error: "上游错误",
    proxy_error: "代理错误",
    interrupted: "意外中断",
    in_progress: "处理中",
  };
  const parts = forwardFailure ? [labels[audit.forward_status] ?? "转发异常"] : [];
  if (httpFailure) {
    parts.push(`HTTP ${audit.status_code}`);
  }
  return parts.join(" · ");
}

function AuditDetailPanel({
  client,
  insightsEnabled: showComposition,
  auditID,
  onFilterConversation,
  injectedUserTextPrefixes,
}: {
  client: ApiClient;
  /** Whether the lazily loaded 上下文构成 section may be requested. */
  insightsEnabled: boolean;
  auditID: string | null;
  onFilterConversation?: (conversationID: string) => void;
  /** The session's injected_user_text_prefixes, for the user-input outline. */
  injectedUserTextPrefixes?: readonly string[];
}) {
  const [detail, setDetail] = useState<AuditDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [rawBodies, setRawBodies] = useState<Partial<Record<RawSide, LoadedRawBody>>>({});
  const [rawLoading, setRawLoading] = useState<RawSide | null>(null);
  const [rawNote, setRawNote] = useState<string | null>(null);
  const [reconstructedLoading, setReconstructedLoading] = useState<RawSide | null>(null);
  const [reconstructedNote, setReconstructedNote] = useState<string | null>(null);
  const [timelines, setTimelines] = useState<Partial<Record<RawSide, StreamTimeline>>>({});
  const [timelineLoading, setTimelineLoading] = useState<RawSide | null>(null);
  const [timelineNote, setTimelineNote] = useState<string | null>(null);
  const [exportNote, setExportNote] = useState<string | null>(null);
  const rawController = useRef<AbortController | null>(null);
  const reconstructedController = useRef<AbortController | null>(null);
  const timelineController = useRef<AbortController | null>(null);

  useEffect(() => {
    setRawNote(null);
    setRawBodies({});
    setRawLoading(null);
    setReconstructedNote(null);
    setReconstructedLoading(null);
    setTimelines({});
    setTimelineNote(null);
    setTimelineLoading(null);
    setExportNote(null);
    if (!auditID) {
      setDetail(null);
      setError(null);
      return;
    }

    const controller = new AbortController();
    setDetail(null);
    setLoading(true);
    setError(null);
    client
      .getAudit(auditID, controller.signal)
      .then(setDetail)
      .catch((cause: unknown) => {
        if (!isAbortError(cause) && !(cause instanceof ApiError && cause.status === 401)) {
          setDetail(null);
          setError(errorMessage(cause));
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      });

    return () => controller.abort();
  }, [auditID, client]);

  useEffect(() => {
    return () => {
      rawController.current?.abort();
      rawController.current = null;
      reconstructedController.current?.abort();
      reconstructedController.current = null;
      timelineController.current?.abort();
      timelineController.current = null;
    };
  }, [auditID, client]);

  async function loadRawBody(side: RawSide) {
    if (rawBodies[side]) {
      return;
    }
    await fetchRawBody(side, async (result) => {
      const preview = await createRawBodyPreview(result, capturedContentType(detail?.headers ?? [], side, detail ?? undefined));
      setRawBodies((current) => ({ ...current, [side]: { download: result, preview } }));
    });
  }

  async function downloadRawBody(side: RawSide) {
    const loaded = rawBodies[side];
    if (loaded) {
      saveDownload(loaded.download);
      setRawNote(downloadMessage(side, loaded.download));
      return;
    }
    await fetchRawBody(side, async (result) => {
      saveDownload(result);
      setRawNote(downloadMessage(side, result));
    });
  }

  async function fetchRawBody(side: RawSide, consume: (result: RawBodyDownload) => Promise<void>) {
    if (!auditID) {
      return;
    }
    rawController.current?.abort();
    const controller = new AbortController();
    rawController.current = controller;
    setRawLoading(side);
    setRawNote(null);
    try {
      const result = await client.getRawBody(auditID, side, controller.signal);
      if (controller.signal.aborted) {
        return;
      }
      await consume(result);
    } catch (cause: unknown) {
      if (!isAbortError(cause) && !(cause instanceof ApiError && cause.status === 401)) {
        setRawNote(errorMessage(cause));
      }
    } finally {
      if (rawController.current === controller) {
        rawController.current = null;
        setRawLoading(null);
      }
    }
  }

  function clearRawBody(side: RawSide) {
    setRawBodies((current) => {
      const next = { ...current };
      delete next[side];
      return next;
    });
    setRawNote(`${side === "request" ? "请求" : "响应"} Body 已从页面内存中清除。`);
  }

  async function downloadReconstructed(side: RawSide) {
    if (!auditID) {
      return;
    }
    reconstructedController.current?.abort();
    const controller = new AbortController();
    reconstructedController.current = controller;
    setReconstructedLoading(side);
    setReconstructedNote(null);
    try {
      const result = await client.getReconstructedBody(auditID, side, controller.signal);
      if (controller.signal.aborted) {
        return;
      }
      saveReconstructedDownload(result);
      setReconstructedNote(`${side === "request" ? "请求" : "响应"}已按内容对象和有序引用重建并下载。`);
    } catch (cause: unknown) {
      if (!isAbortError(cause) && !(cause instanceof ApiError && cause.status === 401)) {
        setReconstructedNote(errorMessage(cause));
      }
    } finally {
      if (reconstructedController.current === controller) {
        reconstructedController.current = null;
        setReconstructedLoading(null);
      }
    }
  }

  async function loadTimeline(side: RawSide) {
    if (!auditID || timelines[side]) {
      return;
    }
    timelineController.current?.abort();
    const controller = new AbortController();
    timelineController.current = controller;
    setTimelineLoading(side);
    setTimelineNote(null);
    try {
      const result = await client.getStreamTimeline(auditID, side, controller.signal);
      if (controller.signal.aborted) {
        return;
      }
      setTimelines((current) => ({ ...current, [side]: result }));
    } catch (cause: unknown) {
      if (!isAbortError(cause) && !(cause instanceof ApiError && cause.status === 401)) {
        setTimelineNote(errorMessage(cause));
      }
    } finally {
      if (timelineController.current === controller) {
        timelineController.current = null;
        setTimelineLoading(null);
      }
    }
  }

  function exportConversation() {
    if (!detail) {
      return;
    }
    const file = buildConversationExport(detail);
    if (!file) {
      setExportNote("当前记录没有可导出的解析会话。");
      return;
    }
    saveBlob(new Blob([file.json], { type: "application/json" }), file.filename);
    setExportNote(`会话记录已导出为 ${file.filename}。`);
  }

  if (!auditID) {
    return (
      <Card className="min-w-0">
        <CardContent className="flex min-h-80 items-center justify-center p-8 text-center text-body-sm text-subtle">
          从左侧选择一条记录查看详情。
        </CardContent>
      </Card>
    );
  }

  return (
    <Card className="min-w-0">
      <CardContent className="space-y-section pt-card">
        {loading ? <DetailSkeleton /> : null}
        {error ? (
          <Alert variant="danger">
            <AlertTitle>无法读取详情</AlertTitle>
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : null}
        {!loading && detail ? (
          <AuditDetailBody
            detail={detail}
            client={showComposition ? client : undefined}
            onFilterConversation={onFilterConversation}
            onExportConversation={exportConversation}
            exportNote={exportNote}
            reconstructedLoading={reconstructedLoading}
            reconstructedNote={reconstructedNote}
            onDownloadReconstructed={downloadReconstructed}
            timelines={timelines}
            timelineLoading={timelineLoading}
            timelineNote={timelineNote}
            onLoadTimeline={loadTimeline}
            rawBodies={rawBodies}
            rawLoading={rawLoading}
            rawNote={rawNote}
            onLoadRaw={loadRawBody}
            onDownloadRaw={downloadRawBody}
            onClearRaw={clearRawBody}
            injectedUserTextPrefixes={injectedUserTextPrefixes}
          />
        ) : null}
      </CardContent>
    </Card>
  );
}

/**
 * Detail layout: identity header, key facts, then the conversation as the
 * primary content; every HTTP / parsing / storage detail lives below it.
 */
export function AuditDetailBody({
  detail,
  client,
  onFilterConversation,
  onExportConversation,
  exportNote,
  reconstructedLoading,
  reconstructedNote,
  onDownloadReconstructed,
  timelines,
  timelineLoading,
  timelineNote,
  onLoadTimeline,
  rawBodies,
  rawLoading,
  rawNote,
  onLoadRaw,
  onDownloadRaw,
  onClearRaw,
  injectedUserTextPrefixes,
}: {
  detail: AuditDetail;
  /** Enables the lazily loaded 上下文构成 section; omitted in static renders. */
  client?: ApiClient;
  onFilterConversation?: (conversationID: string) => void;
  onExportConversation: () => void;
  exportNote: string | null;
  reconstructedLoading: RawSide | null;
  reconstructedNote: string | null;
  onDownloadReconstructed: (side: RawSide) => void;
  timelines: Partial<Record<RawSide, StreamTimeline>>;
  timelineLoading: RawSide | null;
  timelineNote: string | null;
  onLoadTimeline: (side: RawSide) => void;
  rawBodies: Partial<Record<RawSide, LoadedRawBody>>;
  rawLoading: RawSide | null;
  rawNote: string | null;
  onLoadRaw: (side: RawSide) => void;
  onDownloadRaw: (side: RawSide) => void;
  onClearRaw: (side: RawSide) => void;
  /** The session's injected_user_text_prefixes, for the user-input outline. */
  injectedUserTextPrefixes?: readonly string[];
}) {
  const audit = detail.audit;
  const hasConversation = (detail.conversation?.messages.length ?? 0) > 0;

  return (
    <div className="space-y-section">
      <header className="border-b pb-stack">
        <PageHeader
          level="panel"
          as="h2"
          title="审计详情"
          badges={<StatusBadge value={audit.forward_status} />}
          description={audit.audit_id}
          descriptionTitle={audit.audit_id}
          descriptionClassName="break-all font-mono text-label text-subtle"
          actions={
            <>
              {audit.conversation_id && onFilterConversation ? (
                <Button
                  variant="outline"
                  size="sm"
                  title={audit.conversation_id}
                  onClick={() => onFilterConversation(audit.conversation_id!)}
                >
                  查看同会话
                </Button>
              ) : null}
              <Button variant="outline" size="sm" onClick={onExportConversation} disabled={!hasConversation}>
                <DownloadIcon />
                <span>导出会话 JSON</span>
              </Button>
            </>
          }
        />
      </header>
      {exportNote ? <p className="text-caption text-subtle">{exportNote}</p> : null}

      {audit.forward_status === "rejected" ? (
        <Alert variant="danger">
          <AlertTitle className="flex flex-wrap items-center gap-2">
            请求已在发送至 NewAPI 前被拦截
            {audit.block_code ? <Badge variant="danger">{audit.block_code}</Badge> : null}
          </AlertTitle>
          <AlertDescription>
            拦截模块：{audit.blocked_by ?? "未知"}。该记录不会包含 NewAPI 请求或响应阶段。
          </AlertDescription>
        </Alert>
      ) : null}

      <DefinitionGrid
        columnsClassName="grid-cols-2 sm:grid-cols-3 2xl:grid-cols-6"
        items={[
          ["时间", formatNanoTime(audit.started_at_ns)],
          ["模型", monoValue(audit.response_model?.trim() || audit.request_model?.trim() || "未记录")],
          ["调用者", callerSummary(audit)],
          ["HTTP 状态", audit.status_code ?? "—"],
          ["TTFT", formatDurationNS(audit.ttft_ns)],
          ["User-Agent", monoValue(audit.user_agent?.trim() || "未记录")],
        ]}
      />

      <Section title="对话审计">
        <ConversationView conversation={detail.conversation} injectedUserTextPrefixes={injectedUserTextPrefixes} />
      </Section>

      {client ? (
        <Section title="上下文构成">
          <CompositionSection key={audit.audit_id} client={client} auditID={audit.audit_id} />
        </Section>
      ) : null}

      <Section title="HTTP 请求概览">
        <DefinitionGrid
          columnsClassName="sm:grid-cols-2 lg:grid-cols-3"
          items={[
            ["路由", audit.route_id],
            ["协议", audit.protocol],
            ["方法", audit.method],
            ["路径", audit.path],
            ["模式", audit.mode ?? "—"],
            ["Parser", audit.parser_name ?? "—"],
            ["捕获", <StatusBadge value={audit.capture_status} />],
            ["解析", <StatusBadge value={audit.parse_status} />],
            ["NewAPI Request ID", audit.newapi_request_id ?? "—"],
            ["身份关联", callerStatusLabel(audit.caller_status)],
            ...billingItems(detail.token_link),
          ]}
        />
      </Section>

      <Section title="解析摘要">
        <details className={cn(insetPanelClassName, "overflow-hidden")}>
          <summary className={summaryClassName}>
            原始解析键值
            <span className="ml-2 text-label font-normal text-subtle">默认折叠</span>
          </summary>
          <div className="border-t bg-surface p-card">
            {detail.parsed_result ? (
              <DefinitionGrid
                columnsClassName="sm:grid-cols-2 lg:grid-cols-3"
                items={Object.entries(detail.parsed_result)
                  .filter(([, value]) => value !== null && value !== "")
                  .map(([key, value]) => [key, displayValue(value)])}
              />
            ) : (
              <EmptyValue>当前没有解析摘要。</EmptyValue>
            )}
          </div>
        </details>
      </Section>

      <Section title="流式响应时序">
        <StreamTimingPanel
          detail={detail}
          timelines={timelines}
          loading={timelineLoading}
          note={timelineNote}
          onLoad={onLoadTimeline}
        />
      </Section>

      <Section title="存储与原始证据">
        <div className="space-y-3">
          <details className={cn(insetPanelClassName, "overflow-hidden")}>
            <summary className={summaryClassName}>
              轮次与内容存储
              <span className="ml-2 text-label font-normal text-subtle">重建校验与哈希 · 默认折叠</span>
            </summary>
            <div className="border-t bg-surface p-card">
              <TurnStoragePanel
                detail={detail}
                loading={reconstructedLoading}
                note={reconstructedNote}
                onDownload={onDownloadReconstructed}
              />
            </div>
          </details>
          <HTTPAuditEvidence
            detail={detail}
            rawBodies={rawBodies}
            rawLoading={rawLoading}
            rawNote={rawNote}
            onLoad={onLoadRaw}
            onDownload={onDownloadRaw}
            onClear={onClearRaw}
          />
        </div>
      </Section>
    </div>
  );
}

export function TurnStoragePanel({
  detail,
  loading,
  note,
  onDownload,
}: {
  detail: AuditDetail;
  loading: RawSide | null;
  note: string | null;
  onDownload: (side: RawSide) => void;
}) {
  const turn = detail.turn;
  if (!turn) {
    return <EmptyValue>当前请求没有可用的内容寻址轮次；没有轮次的记录和暂不支持的协议会继续保留完整原始证据。</EmptyValue>;
  }
  const verified = turn.reconstruction_status === "verified";
  // Raw retention is decided per side, so each side reports on its own whether
  // its raw body is still there and whether it can be rebuilt.
  const sides = (["request", "response"] as RawSide[]).map((side) => {
    const body = bodyForSide(detail, side);
    // A turn with response layout "none" holds no response to rebuild:
    // either none arrived, or the turn is request-only (the response was
    // incomplete or not normalized) and its raw body is the only evidence.
    const omitted = side === "response" && turn.response_layout === "none";
    return {
      side,
      raw: rawSideLabel(body),
      rebuildable: verified && !omitted,
      unavailable: omitted ? (body ? "轮次未收录响应，以原始 Body 为准" : "无响应可重建") : "不可用",
    };
  });

  return (
    <div className="space-y-4">
      <Alert variant={turn.reconstruction_status === "verified" ? "success" : "danger"}>
        <AlertTitle>{turn.reconstruction_status === "verified" ? "轮次已通过精确重建校验" : "轮次重建校验失败"}</AlertTitle>
        <AlertDescription>
          请求与响应由有序内容引用、二进制对象和协议 envelope 重建；哈希用于验证重建结果与当时的 HTTP Body 一致。
        </AlertDescription>
      </Alert>
      <DefinitionGrid
        items={[
          ["Conversation ID", monoValue(turn.conversation_id)],
          ["Turn ID", monoValue(turn.turn_id)],
          ["父轮次", turn.parent_turn_id ? monoValue(turn.parent_turn_id) : "根轮次"],
          ["父上下文基准", turn.parent_base],
          ["关联原因", turnLinkLabel(turn.link_reason)],
          ["关联置信度", `${turn.link_confidence}%`],
          ["请求 / 响应 item", `${turn.request_item_count} / ${turn.response_item_count}`],
          ["请求 / 响应布局", `${turn.request_layout} / ${turn.response_layout}`],
          ["Previous Response ID", turn.previous_response_id ? monoValue(turn.previous_response_id) : "—"],
          ["Response ID", turn.response_id ? monoValue(turn.response_id) : "—"],
          ["请求序列 SHA-256", hashValue(turn.request_sequence_sha256)],
          ["响应序列 SHA-256", hashValue(turn.response_sequence_sha256)],
          ["请求重建 SHA-256", hashValue(turn.request_reconstruction_sha256)],
          ["响应重建 SHA-256", hashValue(turn.response_reconstruction_sha256)],
          ...sides.map(({ side, raw, rebuildable, unavailable }): [string, ReactNode] => [
            side === "request" ? "请求侧证据" : "响应侧证据",
            `原始 Body：${raw} · 重建 JSON：${rebuildable ? "可下载" : unavailable}`,
          ]),
        ]}
      />
      <div className="flex flex-wrap gap-2">
        {sides.map(({ side, rebuildable }) => (
          <Button
            key={side}
            variant="outline"
            size="sm"
            onClick={() => onDownload(side)}
            disabled={loading !== null || !rebuildable}
          >
            <DownloadIcon />
            <span>{loading === side ? "重建中…" : side === "request" ? "下载重建请求 JSON" : "下载重建响应 JSON"}</span>
          </Button>
        ))}
      </div>
      {note ? <p className="text-caption text-subtle">{note}</p> : null}
    </div>
  );
}

export function StreamTimingPanel({
  detail,
  timelines,
  loading,
  note,
  onLoad,
}: {
  detail: AuditDetail;
  timelines: Partial<Record<RawSide, StreamTimeline>>;
  loading: RawSide | null;
  note: string | null;
  onLoad: (side: RawSide) => void;
}) {
  const streams = (["request", "response"] as RawSide[])
    .map((side) => ({ side, body: bodyForSide(detail, side) }))
    .filter((entry): entry is { side: RawSide; body: AuditBody } => Boolean(entry.body && entry.body.stream_event_count > 0));

  return (
    <div className="space-y-3">
      <DefinitionGrid items={[["首字节时间（TTFT）", formatDurationNS(detail.audit.ttft_ns)]]} />
      {streams.length === 0 ? (
        <EmptyValue>该记录没有逻辑 SSE 事件时间线。</EmptyValue>
      ) : (
        streams.map(({ side, body }) => {
          const timeline = timelines[side];
          return (
            <div key={side} className="rounded-md border bg-surface-muted p-3 text-label">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold">{side === "request" ? "请求流" : "响应流"}</span>
                <Badge variant={body.stream_timeline_complete ? "success" : "warning"}>
                  {body.stream_timeline_complete ? "时间线完整" : "时间点已截断"}
                </Badge>
              </div>
              <div className="mt-3 grid grid-cols-2 gap-x-4 gap-y-1 text-subtle sm:grid-cols-4">
                <span>逻辑事件</span>
                <span className="text-right tabular-nums text-foreground">{body.stream_event_count}</span>
                <span>已保存时间点</span>
                <span className="text-right tabular-nums text-foreground">{timeline?.points.length ?? "按需读取"}</span>
                <span>Body 首次观测</span>
                <span className="text-right text-foreground">{formatNanoTime(body.first_observed_at_ns)}</span>
                <span>Body 最后观测</span>
                <span className="text-right text-foreground">{formatNanoTime(body.last_observed_at_ns)}</span>
                {timeline ? (
                  <>
                    <span>首事件</span>
                    <span className="text-right text-foreground">{formatNanoTime(timeline.first_event_at_ns)}</span>
                    <span>末事件</span>
                    <span className="text-right text-foreground">{formatNanoTime(timeline.last_event_at_ns)}</span>
                  </>
                ) : null}
              </div>
              {!timeline ? (
                <Button variant="outline" size="sm" className="mt-3" onClick={() => onLoad(side)} disabled={loading !== null}>
                  <ViewIcon />
                  <span>{loading === side ? "读取中…" : "读取并校验事件时间线"}</span>
                </Button>
              ) : null}
            </div>
          );
        })
      )}
      {note ? <p className="text-caption text-subtle">{note}</p> : null}
    </div>
  );
}

export function HTTPAuditEvidence({
  detail,
  rawBodies,
  rawLoading,
  rawNote,
  onLoad,
  onDownload,
  onClear,
}: {
  detail: AuditDetail;
  rawBodies: Partial<Record<RawSide, LoadedRawBody>>;
  rawLoading: RawSide | null;
  rawNote: string | null;
  onLoad: (side: RawSide) => void;
  onDownload: (side: RawSide) => void;
  onClear: (side: RawSide) => void;
}) {
  return (
    <details className={cn(insetPanelClassName, "overflow-hidden")}>
      <summary className={summaryClassName}>
        原始 HTTP 证据与完整性
        <span className="ml-2 text-label font-normal text-subtle">辅助证据 · 默认折叠</span>
      </summary>
      <div className="space-y-section border-t bg-surface p-card">
        <Alert>
          <AlertDescription>
            这里按审计边界保存的字段重建 HTTP 视图，不是 TCP、TLS、HTTP/2 frame 或原始大小写/顺序级别的 wire dump。
            Header 值只随当前详情读取；Body 不会自动加载，点击查看后才会从本机管理 API 解密到页面内存。
          </AlertDescription>
        </Alert>

        <EvidenceSubsection title="原始请求与响应">
          <div className="space-y-3">
            <RawHTTPMessage
              side="request"
              detail={detail}
              loaded={rawBodies.request}
              loading={rawLoading === "request"}
              busy={rawLoading !== null}
              onLoad={() => onLoad("request")}
              onDownload={() => onDownload("request")}
              onClear={() => onClear("request")}
            />
            <RawHTTPMessage
              side="response"
              detail={detail}
              loaded={rawBodies.response}
              loading={rawLoading === "response"}
              busy={rawLoading !== null}
              onLoad={() => onLoad("response")}
              onDownload={() => onDownload("response")}
              onClear={() => onClear("response")}
            />
          </div>
          {rawNote ? <p className="mt-2 text-caption text-subtle">{rawNote}</p> : null}
        </EvidenceSubsection>

        <EvidenceSubsection title="HTTP 阶段">
          <StagesTable stages={detail.stages} />
        </EvidenceSubsection>

        <EvidenceSubsection title="Body 完整性">
          <BodiesTable bodies={detail.bodies} />
        </EvidenceSubsection>

        <EvidenceSubsection title={`Header / Trailer 值（${detail.headers.length}）`}>
          <HeadersTable headers={detail.headers} />
        </EvidenceSubsection>
      </div>
    </details>
  );
}

function EvidenceSubsection({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section>
      <h4 className="mb-2 text-label font-semibold text-muted">{title}</h4>
      {children}
    </section>
  );
}

function RawHTTPMessage({
  side,
  detail,
  loaded,
  loading,
  busy,
  onLoad,
  onDownload,
  onClear,
}: {
  side: RawSide;
  detail: AuditDetail;
  loaded: LoadedRawBody | undefined;
  loading: boolean;
  busy: boolean;
  onLoad: () => void;
  onDownload: () => void;
  onClear: () => void;
}) {
  const stageName = evidenceStage(side, detail);
  const stage = detail.stages.find((candidate) => candidate.stage === stageName);
  const headers = detail.headers.filter((header) => header.stage === stageName && header.kind === "header");
  const trailers = detail.headers.filter((header) => header.stage === stageName && header.kind === "trailer");
  const envelope = buildEvidenceEnvelope(detail, side);
  const body = bodyForSide(detail, side);
  const available = body?.retention_state === "full" && body.state !== "streaming";
  const title = humanizeStage(stageName);
  const envelopeText = [envelope.startLine, ...envelope.headerLines].join("\n");

  return (
    <div className="min-w-0 rounded-md border bg-surface p-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h4 className="text-body font-semibold">{title}</h4>
          <p className="truncate font-mono text-caption text-subtle" title={stageName}>
            {stageName}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          {body ? <Badge variant="outline">{retentionLabel(body.retention_state)}</Badge> : null}
          <StatusBadge value={stage?.state} />
        </div>
      </div>

      <div className="mt-3 grid gap-x-4 gap-y-2 text-label sm:grid-cols-2">
        {side === "request" ? (
          <>
            <EvidenceMeta label="Host" value={stage?.host || "—"} />
            <EvidenceMeta label="入站 Request-URI" value={detail.request_uri || detail.audit.path || "—"} mono />
          </>
        ) : (
          <>
            <EvidenceMeta label="HTTP 状态" value={stage?.status_code ?? detail.audit.status_code ?? "—"} />
            <EvidenceMeta label="协议" value={stage?.proto || "—"} mono />
          </>
        )}
        <EvidenceMeta label="Content-Length" value={stage?.content_length ?? "—"} />
        <EvidenceMeta label="捕获 Header" value={`${headers.length} 个`} />
      </div>

      <div className="mt-3">
        <p className={cn(blockLabelClassName, "mb-1")}>
          起始行与 Header（重建）
        </p>
        <pre className={cn(codeBlockClassName, "max-h-64")}>
          {envelopeText}
          {"\n\n"}
        </pre>
      </div>

      <div className="mt-3">
        <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
          <p className={blockLabelClassName}>原始 Body</p>
          {loaded ? (
            <div className="flex flex-wrap gap-x-3 text-caption text-subtle">
              <span>{formatBytes(loaded.download.storedLength)}</span>
              <span>{loaded.preview.contentType}</span>
              <span>{loaded.download.complete ? "完整" : "不完整"}</span>
            </div>
          ) : null}
        </div>

        {body?.error_code === "capture_chunk_missing" ? (
          <Alert variant="warning">
            <AlertTitle>原始证据存在缺失分块</AlertTitle>
            <AlertDescription>查看和下载仅包含按原顺序拼接的已保存片段，缺失字节无法恢复，不能视为完整的请求或响应。</AlertDescription>
          </Alert>
        ) : null}
        {!body ? (
          <EmptyValue>该审计边界没有捕获 Body。</EmptyValue>
        ) : body.retention_state === "metadata" ? (
          <Alert variant="success">
            <AlertTitle>原始 Body 已完成校验并释放</AlertTitle>
            <AlertDescription>
              长期保留原始长度、SHA-256、Content-Type 和完整性链；请求与响应可从内容对象精确重建，因此不再提供会返回 410 的 raw 下载。
            </AlertDescription>
          </Alert>
        ) : body.retention_state === "pending" || body.state === "streaming" ? (
          <Alert>
            <AlertTitle>Body 正在处理</AlertTitle>
            <AlertDescription>解析、重建验证和保留策略尚未完成，稍后刷新后再查看证据状态。</AlertDescription>
          </Alert>
        ) : loaded?.preview.kind === "text" ? (
          loaded.preview.text ? (
            <pre
              aria-label={`${title}原始 Body`}
              className={cn(codeBlockClassName, "max-h-96")}
            >
              {loaded.preview.text}
            </pre>
          ) : (
            <EmptyValue>已捕获空 Body（0 B）。</EmptyValue>
          )
        ) : loaded?.preview.kind === "binary" ? (
          <Alert variant="warning">
            <AlertTitle>二进制 Body 未在页面内渲染</AlertTitle>
            <AlertDescription>
              {loaded.preview.reason} 可使用下方下载按钮保存原始字节。
            </AlertDescription>
          </Alert>
        ) : (
          <div className={emptyStateClassName}>
            Body 尚未加载。列表与详情切换不会自动请求原始 Body。
          </div>
        )}
      </div>

      {trailers.length > 0 ? (
        <div className="mt-3">
          <p className={cn(blockLabelClassName, "mb-1")}>
            Trailer（独立捕获）
          </p>
          <pre className="max-h-40 overflow-auto rounded-md border bg-surface-muted p-3 font-mono text-code">
            {envelope.trailerLines.join("\n")}
          </pre>
        </div>
      ) : null}

      {available ? <div className="mt-3 flex flex-wrap gap-2">
        {!loaded ? (
          <Button variant="outline" size="sm" onClick={onLoad} disabled={busy}>
            <ViewIcon />
            <span>{loading ? "加载中…" : "加载并查看 Body"}</span>
          </Button>
        ) : (
          <Button variant="ghost" size="sm" onClick={onClear} disabled={busy}>
            从页面清除 Body
          </Button>
        )}
        <Button variant="outline" size="sm" onClick={onDownload} disabled={busy}>
          <DownloadIcon />
          <span>{loading ? "读取中…" : "下载原始 Body"}</span>
        </Button>
      </div> : null}
    </div>
  );
}

function EvidenceMeta({ label, value, mono = false }: { label: string; value: ReactNode; mono?: boolean }) {
  return (
    <div className="min-w-0">
      <div className="text-subtle">{label}</div>
      <div className={`mt-0.5 break-all font-medium ${mono ? "font-mono" : ""}`}>{value}</div>
    </div>
  );
}

function StagesTable({ stages }: { stages: AuditStage[] }) {
  if (stages.length === 0) {
    return <EmptyValue>没有已记录的 HTTP 阶段。</EmptyValue>;
  }
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>阶段</TableHead>
          <TableHead>状态</TableHead>
          <TableHead>HTTP</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {stages.map((stage) => (
          <TableRow key={stage.stage}>
            <TableCell className="text-label">{humanizeStage(stage.stage)}</TableCell>
            <TableCell>
              <StatusBadge value={stage.state} />
            </TableCell>
            <TableCell className="text-label">{stage.status_code ?? "—"}</TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

function BodiesTable({ bodies }: { bodies: AuditBody[] }) {
  if (bodies.length === 0) {
    return <EmptyValue>没有已捕获的 Body。</EmptyValue>;
  }
  return (
    <div className="space-y-2">
      {bodies.map((body) => (
        <div key={body.stage} className="rounded-md border bg-surface-muted p-3 text-label">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <span className="font-medium">{humanizeStage(body.stage)}</span>
            <div className="flex flex-wrap gap-2">
              <Badge variant="outline">{retentionLabel(body.retention_state)}</Badge>
              <StatusBadge value={body.state} />
            </div>
          </div>
          <div className="grid grid-cols-2 gap-x-4 gap-y-1 text-subtle">
            <span>字节来源阶段</span>
            <span className="text-right text-foreground">{humanizeStage(body.source_stage)}</span>
            <span>观察长度</span>
            <span className="text-right tabular-nums text-foreground">{formatBytes(body.observed_length)}</span>
            <span>长期 raw 字节</span>
            <span className="text-right tabular-nums text-foreground">{formatBytes(body.stored_length)}</span>
            <span>raw 分块</span>
            <span className="text-right tabular-nums text-foreground">{body.chunk_count}</span>
            <span>SSE 逻辑事件</span>
            <span className="text-right tabular-nums text-foreground">{body.stream_event_count}</span>
            <span>SHA-256</span>
            <span className="truncate text-right font-mono text-foreground" title={body.sha256 ?? undefined}>
              {shortHash(body.sha256)}
            </span>
            <span>完整</span>
            <span className="text-right text-foreground">{body.hash_complete && body.eof_seen ? "是" : "否"}</span>
            <span>首次 / 最后观测</span>
            <span className="text-right text-foreground">
              {formatNanoTime(body.first_observed_at_ns)} / {formatNanoTime(body.last_observed_at_ns)}
            </span>
          </div>
        </div>
      ))}
    </div>
  );
}

function HeadersTable({ headers }: { headers: AuditHeader[] }) {
  if (headers.length === 0) {
    return <EmptyValue>没有 Header 或 Trailer。</EmptyValue>;
  }
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>阶段</TableHead>
          <TableHead>类型</TableHead>
          <TableHead>名称</TableHead>
          <TableHead>值</TableHead>
          <TableHead className="text-right">长度</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {headers.map((header) => (
          <TableRow key={`${header.stage}-${header.kind}-${header.name}-${header.value_index}`}>
            <TableCell className="max-w-32 truncate text-label" title={humanizeStage(header.stage)}>
              {humanizeStage(header.stage)}
            </TableCell>
            <TableCell className="text-label">
              <Badge variant="outline" className="font-mono">
                {header.kind}
              </Badge>
            </TableCell>
            <TableCell className="font-mono text-label">{header.name}</TableCell>
            <TableCell className="min-w-64 max-w-lg whitespace-pre-wrap break-all font-mono text-label">
              {header.value || <span className="text-subtle">（空值）</span>}
            </TableCell>
            <TableCell className="text-right text-label tabular-nums">{formatBytes(header.value_length)}</TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section>
      <Separator className="mb-section" />
      <h3 className="mb-3 text-title font-semibold">{title}</h3>
      {children}
    </section>
  );
}

function datetimeLocalToNS(value: string): string | undefined {
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  const ms = new Date(trimmed).getTime();
  if (Number.isNaN(ms)) return undefined;
  // Millisecond integers stringified then padded keeps nanosecond precision
  // beyond Number.MAX_SAFE_INTEGER.
  return String(ms) + "000000";
}

function FilterField({ label, htmlFor, children }: { label: string; htmlFor: string; children: ReactNode }) {
  return (
    <label htmlFor={htmlFor} className="min-w-0 space-y-1">
      <span className="block text-label font-medium text-muted">{label}</span>
      {children}
    </label>
  );
}

function DefinitionGrid({
  items,
  columnsClassName = "sm:grid-cols-2",
}: {
  items: Array<[string, ReactNode]>;
  columnsClassName?: string;
}) {
  if (items.length === 0) {
    return <EmptyValue>没有可展示的数据。</EmptyValue>;
  }
  return (
    <dl className={`grid gap-x-4 gap-y-3 text-body ${columnsClassName}`}>
      {items.map(([label, value]) => (
        <div key={label} className="min-w-0">
          <dt className="text-label text-subtle">{label}</dt>
          <dd className="mt-0.5 break-words font-medium">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function monoValue(value: string): ReactNode {
  return <span className="break-all font-mono text-label" title={value}>{value}</span>;
}

function hashValue(value: string): ReactNode {
  return <span className="font-mono text-label" title={value}>{shortHash(value)}</span>;
}

function turnLinkLabel(reason: string): string {
  return ({
    root: "根轮次",
    continuation: "连续对话",
    retry: "重试",
    branch: "分支",
    context_edit: "上下文编辑 / 截断",
    retention_checkpoint: "保留期独立检查点",
  } as Record<string, string>)[reason] ?? reason;
}

// rawSideLabel says whether one side's raw body can be downloaded.
function rawSideLabel(body: AuditBody | undefined): string {
  if (!body) return "无";
  if (body.state === "streaming" || body.retention_state === "pending") return "处理中";
  if (body.retention_state === "metadata") return "已校验后释放";
  if (body.retention_state === "full") return "完整保留";
  return body.retention_state;
}

function retentionLabel(state: string): string {
  return ({
    pending: "保留策略处理中",
    metadata: "仅元数据 + 可重建对象",
    full: "完整原始证据",
  } as Record<string, string>)[state] ?? state;
}

function callerSummary(audit: AuditSummary): string {
  if (audit.caller_status === "pending") {
	return "识别中";
  }
  const callerName = audit.display_name?.trim() || audit.username?.trim();
  const token = audit.token_name?.trim();
  if (!callerName && !token) {
	return audit.caller_status === "unresolved" ? "未识别" : "未关联";
  }
	const tokenID = audit.newapi_token_id;
	const hasTokenID = tokenID !== null && tokenID !== undefined && String(tokenID).trim() !== "";
  return [callerName || "", token || "", hasTokenID ? `ID: ${tokenID}` : ""]
	.filter(Boolean)
	.join(" · ");
}

function billingItems(link: TokenLink | null | undefined): Array<[string, ReactNode]> {
  const state = link?.billing_state;
  if (!link || !state) {
    return [];
  }
  if (state === "unbilled") {
    return [["NewAPI 计费", "无消费记录"]];
  }
  if (state === "unchecked") {
    return [["NewAPI 计费", "待补查"]];
  }
  const count = (value: number | null | undefined) => (value === null || value === undefined ? "—" : value.toLocaleString("zh-CN"));
  return [
    ["实际计费", formatUSD(link.cost_usd)],
    ["NewAPI quota", count(link.newapi_quota)],
    ["计费 prompt Token", count(link.billed_prompt_tokens)],
    ["计费输出 Token", count(link.billed_completion_tokens)],
  ];
}

function callerStatusLabel(status: string | null | undefined): string {
  return ({ none: "未关联", pending: "识别中", resolved: "已关联", unresolved: "未识别" } as Record<string, string>)[status ?? "none"] ?? status ?? "未关联";
}

function EmptyValue({ children }: { children: ReactNode }) {
  return <div className={emptyStateClassName}>{children}</div>;
}

function StatusBadge({ value, labelPrefix }: { value: string | null | undefined; labelPrefix?: string }) {
  if (!value) {
    return <Badge variant="outline">—</Badge>;
  }
  return (
    <Badge variant={statusVariant(value)} className="font-mono">
      {labelPrefix ? `${labelPrefix}:` : ""}
      {value}
    </Badge>
  );
}

function DetailSkeleton() {
  return (
    <div className="space-y-4">
      <Skeleton className="h-20 w-full" />
      <div className="grid grid-cols-2 gap-3">
        {Array.from({ length: 6 }, (_, index) => (
          <Skeleton key={index} className="h-10 w-full" />
        ))}
      </div>
      <Skeleton className="h-36 w-full" />
    </div>
  );
}

// DeveloperBadge tells a scoped user whose traffic they are looking at, which
// is the whole answer to "why is this list shorter than I expected".
export function DeveloperBadge({ identity }: { identity: DeveloperIdentity | null }) {
  const name = identity?.token_name?.trim() || identity?.username?.trim();
  return (
    <div className="flex items-center gap-2" title="仅显示该 API Key 产生的调用记录">
      <Badge variant="info">开发者</Badge>
      <span className="hidden max-w-64 truncate text-label text-muted sm:inline">
        {name ? `${name} 的调用记录` : "本 API Key 的调用记录"}
      </span>
    </div>
  );
}

// Same artwork as public/favicon.svg: an LLM conversation bubble with log
// lines, inspected by a magnifier.
function BrandMark({ compact = false }: { compact?: boolean }) {
  const gradientId = useId();
  const size = compact ? 36 : 48;
  return (
    <svg
      aria-hidden="true"
      className={compact ? "shrink-0 rounded-lg shadow-xs" : "rounded-xl shadow-lg"}
      viewBox="0 0 64 64"
      width={size}
      height={size}
    >
      <defs>
        <linearGradient id={gradientId} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#3b6e9e" />
          <stop offset="1" stopColor="#2c5378" />
        </linearGradient>
      </defs>
      <rect width="64" height="64" rx="14" fill={`url(#${gradientId})`} />
      <path d="M14 16h28a6 6 0 0 1 6 6v12a6 6 0 0 1-6 6H26l-8 7v-7h-4a6 6 0 0 1-6-6V22a6 6 0 0 1 6-6z" fill="#fff" />
      <path d="M17 24h20M17 30h14" stroke="#2c5378" strokeWidth="3.5" strokeLinecap="round" />
      <circle cx="43" cy="41" r="9" fill="#1d3b57" stroke="#fff" strokeWidth="4" />
      <path d="M49.5 47.5l6 6" stroke="#fff" strokeWidth="5" strokeLinecap="round" />
    </svg>
  );
}

function RefreshIcon() {
  return (
    <svg aria-hidden="true" width="15" height="15" viewBox="0 0 24 24" fill="none">
      <path d="M20 11a8 8 0 1 0-2.34 5.66" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
      <path d="M20 5v6h-6" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function DownloadIcon() {
  return (
    <svg aria-hidden="true" width="15" height="15" viewBox="0 0 24 24" fill="none">
      <path d="M12 3v12m0 0 4-4m-4 4-4-4M5 20h14" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function ViewIcon() {
  return (
    <svg aria-hidden="true" width="15" height="15" viewBox="0 0 24 24" fill="none">
      <path d="M2.5 12s3.5-6 9.5-6 9.5 6 9.5 6-3.5 6-9.5 6-9.5-6-9.5-6Z" stroke="currentColor" strokeWidth="1.8" />
      <circle cx="12" cy="12" r="2.5" stroke="currentColor" strokeWidth="1.8" />
    </svg>
  );
}

function DocumentIcon() {
  return (
    <svg aria-hidden="true" width="24" height="24" viewBox="0 0 24 24" fill="none">
      <path d="M7 3h7l4 4v14H7z" stroke="currentColor" strokeWidth="1.7" strokeLinejoin="round" />
      <path d="M14 3v5h5M10 12h5M10 16h5" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" />
    </svg>
  );
}

function saveDownload(download: RawBodyDownload) {
  saveBlob(download.blob, download.filename);
}

function saveReconstructedDownload(download: ReconstructedBodyDownload) {
  saveBlob(download.blob, download.filename);
}

function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.hidden = true;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

function downloadMessage(side: RawSide, download: RawBodyDownload): string {
  if (download.missingChunks) {
    return `${side === "request" ? "请求" : "响应"}已保存片段已下载（${formatBytes(download.storedLength)}）。存在缺失分块，文件不是完整原始 Body。`;
  }
  return `${side === "request" ? "请求" : "响应"}原始 Body 已下载（${formatBytes(download.storedLength)}，${download.complete ? "完整" : "不完整"}）。`;
}


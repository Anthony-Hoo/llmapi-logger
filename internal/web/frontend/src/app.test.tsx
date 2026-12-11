import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import type { AuditDetail, AuditSummary, NewAPIUser, SessionInfo, TokenLink } from "./types";
import type { ApiClient } from "./api";
import {
  AuditDetailBody,
  AuditFiltersPanel,
  AuditList,
  DeveloperBadge,
  HTTPAuditEvidence,
  insightsEnabled,
  orgReportsEnabled,
  StreamTimingPanel,
  TurnStoragePanel,
  UserAgentRulesPanel,
} from "./app";
import { ContentPolicyPanel, parseKeywordLines } from "./components/content-policy-panel";

const detail: AuditDetail = {
  audit: {
    audit_id: "apx_evidence",
    started_at_ns: "1",
    route_id: "openai-chat-completions",
    protocol: "openai",
    method: "POST",
    path: "/v1/chat/completions",
    status_code: 200,
    forward_status: "completed",
    capture_status: "complete",
    parse_status: "ok",
  },
  request_uri: "/v1/chat/completions",
  stages: [],
  headers: [
    {
      stage: "request_sent_to_newapi",
      kind: "header",
      name: "Content-Type",
      value_index: 0,
      value_length: 16,
      value: "application/json",
    },
  ],
  bodies: [],
  conversation: null,
  parsed_result: null,
  turn: null,
  token_link: null,
};

function renderDetailBody(value: AuditDetail): string {
  return renderToStaticMarkup(
    <AuditDetailBody
      detail={value}
      onFilterConversation={() => undefined}
      onExportConversation={() => undefined}
      exportNote={null}
      reconstructedLoading={null}
      reconstructedNote={null}
      onDownloadReconstructed={() => undefined}
      timelines={{}}
      timelineLoading={null}
      timelineNote={null}
      onLoadTimeline={() => undefined}
      rawBodies={{}}
      rawLoading={null}
      rawNote={null}
      onLoadRaw={() => undefined}
      onDownloadRaw={() => undefined}
      onClearRaw={() => undefined}
    />,
  );
}

describe("audit detail layout", () => {
  const conversationDetail: AuditDetail = {
    ...detail,
    audit: {
      ...detail.audit,
      response_model: "gpt-4o",
      user_agent: "codex-cli/1.0",
      conversation_id: "conv_demo",
    },
    conversation: {
      schema_version: 1,
      messages: [
        {
          index: 0,
          role: "user",
          phase: "request",
          direction: "client_to_upstream",
          content: [{ index: 0, type: "text", text: "What is the weather?" }],
        },
        {
          index: 1,
          role: "assistant",
          phase: "response",
          direction: "upstream_to_client",
          content: [{ index: 0, type: "text", text: "Sunny." }],
        },
      ],
    },
  };

  it("shows the conversation first and every HTTP / storage detail below it", () => {
    const html = renderDetailBody(conversationDetail);

    expect(html.indexOf("对话审计")).toBeGreaterThan(-1);
    expect(html.indexOf("对话审计")).toBeLessThan(html.indexOf("HTTP 请求概览"));
    expect(html.indexOf("HTTP 请求概览")).toBeLessThan(html.indexOf("解析摘要"));
    expect(html.indexOf("解析摘要")).toBeLessThan(html.indexOf("流式响应时序"));
    expect(html.indexOf("流式响应时序")).toBeLessThan(html.indexOf("轮次与内容存储"));
    expect(html.indexOf("轮次与内容存储")).toBeLessThan(html.indexOf("原始 HTTP 证据与完整性"));
    // Key facts appear above the conversation for orientation.
    expect(html.indexOf("gpt-4o")).toBeLessThan(html.indexOf("对话审计"));
    expect(html).toContain("codex-cli/1.0");
    expect(html).toContain("查看同会话");
  });

  it("keeps turn storage and raw HTTP evidence in collapsed disclosures", () => {
    const html = renderDetailBody(conversationDetail);

    expect(html).toContain("<details");
    expect(html).not.toContain("<details open");
    expect(html).toContain("轮次与内容存储");
    expect(html).toContain("原始 HTTP 证据与完整性");
  });

  it("offers a conversation JSON export exactly when a parsed conversation exists", () => {
    const withConversation = renderDetailBody(conversationDetail);
    expect(withConversation).toContain("导出会话 JSON");
    expect(withConversation).not.toContain('disabled=""');

    const withoutConversation = renderDetailBody({ ...conversationDetail, conversation: null });
    expect(withoutConversation).toContain("导出会话 JSON");
    expect(withoutConversation).toContain('disabled=""');
  });
});

describe("audit detail billing", () => {
  function withBilling(extra: Partial<TokenLink> | null): AuditDetail {
    return { ...detail, token_link: extra === null ? null : { newapi_user_id: 7, username: "alice", token_name: "laptop", ...extra } };
  }

  it("shows the actual cost, quota and billed tokens for a billed request", () => {
    const html = renderDetailBody(
      withBilling({
        billing_state: "billed",
        cost_usd: 0.0123,
        newapi_quota: 6150,
        billed_prompt_tokens: 1200,
        billed_completion_tokens: 340,
      }),
    );
    expect(html).toContain("实际计费");
    expect(html).toContain("$0.01");
    expect(html).toContain("6,150");
    expect(html).toContain("1,200");
    expect(html).toContain("340");
  });

  it("explains unbilled and unchecked states and hides billing without a NewAPI link", () => {
    expect(renderDetailBody(withBilling({ billing_state: "unbilled" }))).toContain("无消费记录");
    expect(renderDetailBody(withBilling({ billing_state: "unchecked" }))).toContain("待补查");
    const none = renderDetailBody(withBilling(null));
    expect(none).not.toContain("NewAPI 计费");
    expect(none).not.toContain("实际计费");
  });
});

describe("HTTP audit evidence", () => {
  it("keeps raw HTTP and Header values in a secondary disclosure collapsed by default", () => {
    const html = renderToStaticMarkup(
      <HTTPAuditEvidence
        detail={detail}
        rawBodies={{}}
        rawLoading={null}
        rawNote={null}
        onLoad={() => undefined}
        onDownload={() => undefined}
        onClear={() => undefined}
      />,
    );

    expect(html).toContain("原始 HTTP 证据与完整性");
    expect(html).toContain("辅助证据 · 默认折叠");
    expect(html).toContain("Header / Trailer 值（1）");
    expect(html).toContain("Content-Type");
    expect(html).toContain("<details");
    expect(html).not.toContain("<details open");
  });

  it("explains metadata-only retention without offering a raw download that would return 410", () => {
    const metadataDetail: AuditDetail = {
      ...detail,
      bodies: [{
        stage: "request_sent_to_newapi",
        source_stage: "request_for_newapi_received_from_nginx",
        observed_length: 4096,
        stored_length: 0,
        sha256: "a".repeat(64),
        hash_complete: true,
        eof_seen: true,
        state: "complete",
        retention_state: "metadata",
        first_observed_at_ns: "10",
        last_observed_at_ns: "20",
        chunk_count: 0,
        stream_event_count: 0,
        stream_timeline_complete: true,
      }],
    };
    const html = renderToStaticMarkup(
      <HTTPAuditEvidence
        detail={metadataDetail}
        rawBodies={{}}
        rawLoading={null}
        rawNote={null}
        onLoad={() => undefined}
        onDownload={() => undefined}
        onClear={() => undefined}
      />,
    );

    expect(html).toContain("原始 Body 已完成校验并释放");
    expect(html).toContain("仅元数据 + 可重建对象");
    expect(html).not.toContain("下载原始 Body");
    expect(html).not.toContain("加载并查看 Body");

    const damagedDetail: AuditDetail = { ...metadataDetail, bodies: metadataDetail.bodies.map((body) => ({
      ...body, state: "partial", retention_state: "full", error_code: "capture_chunk_missing",
      hash_complete: false, eof_seen: false,
    })) };
    const damagedHTML = renderToStaticMarkup(
      <HTTPAuditEvidence detail={damagedDetail} rawBodies={{}} rawLoading={null} rawNote={null}
        onLoad={() => undefined} onDownload={() => undefined} onClear={() => undefined} />,
    );
    expect(damagedHTML).toContain("原始证据存在缺失分块");
    expect(damagedHTML).toContain("缺失字节无法恢复");
    expect(damagedHTML).toContain("下载原始 Body");
    for (const fallbackStage of ["request_for_newapi_received_from_nginx", "response_from_newapi_sent_to_nginx"]) {
      const fallbackDetail: AuditDetail = { ...damagedDetail, bodies: damagedDetail.bodies.map((body) => ({
        ...body, stage: fallbackStage, source_stage: fallbackStage,
      })) };
      const fallbackHTML = renderToStaticMarkup(
        <HTTPAuditEvidence detail={fallbackDetail} rawBodies={{}} rawLoading={null} rawNote={null}
          onLoad={() => undefined} onDownload={() => undefined} onClear={() => undefined} />,
      );
      expect(fallbackHTML).toContain("原始证据存在缺失分块");
      expect(fallbackHTML).toContain("下载原始 Body");
      expect(fallbackHTML).toContain("加载并查看 Body");
      const actualBoundary = fallbackStage === "request_for_newapi_received_from_nginx" ? "接收入站请求" : "返回响应";
      expect(fallbackHTML).toMatch(new RegExp(`<h4\\b[^>]*>${actualBoundary}</h4>`));
    }
  });
});

describe("content-addressed turn evidence", () => {
  const turnDetail: AuditDetail = {
    ...detail,
    audit: { ...detail.audit, ttft_ns: "125000000" },
    turn: {
      turn_id: "turn-example",
      conversation_id: "conversation-example",
      parent_turn_id: "turn-parent",
      parent_base: "post_turn",
      link_reason: "branch",
      link_confidence: 85,
      request_layout: "responses",
      response_layout: "responses",
      request_item_count: 12,
      response_item_count: 3,
      request_sequence_sha256: "1".repeat(64),
      response_sequence_sha256: "2".repeat(64),
      request_reconstruction_sha256: "3".repeat(64),
      response_reconstruction_sha256: "4".repeat(64),
      reconstruction_status: "verified",
      previous_response_id: "resp-parent",
      response_id: "resp-current",
      created_at_ns: "30",
    },
    bodies: [{
      stage: "response_received_from_newapi",
      source_stage: "response_received_from_newapi",
      observed_length: 100,
      stored_length: 0,
      sha256: "5".repeat(64),
      hash_complete: true,
      eof_seen: true,
      state: "complete",
      retention_state: "metadata",
      first_observed_at_ns: "10",
      last_observed_at_ns: "20",
      chunk_count: 0,
      stream_event_count: 2,
      stream_timeline_complete: true,
    }],
  };

  it("shows graph linkage and reconstructed JSON download actions", () => {
    const html = renderToStaticMarkup(
      <TurnStoragePanel detail={turnDetail} loading={null} note={null} onDownload={() => undefined} />,
    );

    expect(html).toContain("轮次已通过精确重建校验");
    expect(html).toContain("conversation-example");
    expect(html).toContain("分支");
    expect(html).toContain("下载重建请求 JSON");
    expect(html).toContain("下载重建响应 JSON");
  });

  it("reports raw and reconstruction availability per side", () => {
    const body = turnDetail.bodies[0];
    // An upstream failure releases the verified request and keeps the response.
    const mixed: AuditDetail = {
      ...turnDetail,
      bodies: [
        { ...body, stage: "request_for_newapi_received_from_nginx", source_stage: "request_for_newapi_received_from_nginx", retention_state: "metadata" },
        { ...body, stage: "response_received_from_newapi", source_stage: "response_received_from_newapi", retention_state: "full", stored_length: 100, chunk_count: 1 },
      ],
    };
    const html = renderToStaticMarkup(
      <TurnStoragePanel detail={mixed} loading={null} note={null} onDownload={() => undefined} />,
    );
    expect(html).toContain("请求侧证据");
    expect(html).toContain("原始 Body：已校验后释放 · 重建 JSON：可下载");
    expect(html).toContain("原始 Body：完整保留 · 重建 JSON：可下载");

    // A client gone before any response: the request rebuilds, the response
    // does not exist, so its download is disabled rather than giving null.
    const noResponse: AuditDetail = {
      ...mixed,
      turn: { ...turnDetail.turn!, response_layout: "none" },
      bodies: [mixed.bodies[0]],
    };
    const noResponseHTML = renderToStaticMarkup(
      <TurnStoragePanel detail={noResponse} loading={null} note={null} onDownload={() => undefined} />,
    );
    expect(noResponseHTML).toContain("原始 Body：无 · 重建 JSON：无响应可重建");
    const responseButton = noResponseHTML.match(/<button[^>]*>(?:(?!<\/button>).)*下载重建响应 JSON/)?.[0] ?? "";
    expect(responseButton).toContain('disabled=""');
    const requestButton = noResponseHTML.match(/<button[^>]*>(?:(?!<\/button>).)*下载重建请求 JSON/)?.[0] ?? "";
    expect(requestButton).toContain("<button");
    expect(requestButton).not.toContain('disabled=""');

    // A request-only turn: the response arrived only in part, so the turn
    // does not carry it; its raw body is kept and is the evidence.
    const requestOnly: AuditDetail = { ...mixed, turn: { ...turnDetail.turn!, response_layout: "none" } };
    const requestOnlyHTML = renderToStaticMarkup(
      <TurnStoragePanel detail={requestOnly} loading={null} note={null} onDownload={() => undefined} />,
    );
    expect(requestOnlyHTML).toContain("原始 Body：完整保留 · 重建 JSON：轮次未收录响应，以原始 Body 为准");
    expect(requestOnlyHTML.match(/<button[^>]*>(?:(?!<\/button>).)*下载重建响应 JSON/)?.[0] ?? "").toContain('disabled=""');
  });

  it("shows TTFT and verifies first/last logical SSE event times", () => {
    const html = renderToStaticMarkup(
      <StreamTimingPanel
        detail={turnDetail}
        timelines={{ response: {
          stage: "response_received_from_newapi",
          observed_length: 100,
          event_count: 2,
          first_event_at_ns: "10",
          last_event_at_ns: "20",
          complete: true,
          points: [{ offset: 40, at_ns: "10" }, { offset: 100, at_ns: "20" }],
        } }}
        loading={null}
        note={null}
        onLoad={() => undefined}
      />,
    );

    expect(html).toContain("125 ms");
    expect(html).toContain("逻辑事件");
    expect(html).toContain("已保存时间点");
    expect(html).toContain("首事件");
    expect(html).toContain("末事件");
  });
});

describe("audit list", () => {
  it("shows only time, caller, model, and User-Agent in compact native list buttons", () => {
    const audit: AuditSummary = {
      audit_id: "apx_selected",
      started_at_ns: "1",
      route_id: "openai-chat-completions",
      protocol: "openai",
      method: "POST",
      path: "/v1/chat/completions",
      status_code: 200,
      forward_status: "completed",
      capture_status: "complete",
      parse_status: "ok",
	  response_model: "gpt-4o",
	  caller_status: "resolved",
	  newapi_user_id: 7,
	  username: "alice-long-username",
	  display_name: "Alice",
	  newapi_token_id: 42,
	  token_name: "personal",
      user_agent: "codex-cli/1.0",
    };

    const html = renderToStaticMarkup(
      <AuditList items={[audit]} loading={false} selectedID={audit.audit_id} onSelect={() => undefined} />,
    );

    expect(html).toContain("<ul");
    expect(html).toContain("<li");
    expect(html).toContain('<button type="button" aria-current="true"');
    expect(html).toContain("调用者");
	expect(html).toContain("personal");
	expect(html).toContain("Alice");
	expect(html).toContain("ID: 42");
	expect(html).not.toContain("alice-long-username");
    expect(html).toContain("模型");
    expect(html).toContain("gpt-4o");
    expect(html).toContain("User-Agent");
    expect(html).toContain("codex-cli/1.0");
    expect(html).toContain("whitespace-normal break-words");
    expect(html).not.toContain("apx_selected");
    expect(html).not.toContain("/v1/chat/completions");
    expect(html).not.toContain("openai-chat-completions");
	expect(html).not.toContain("api_key");
    expect(html).not.toContain("completed");
    expect(html).not.toContain("capture");
    expect(html).not.toContain("parse");
    expect(html).not.toContain("<table");
  });

  it("uses fallbacks and renders one short anomaly hint", () => {
    const audit: AuditSummary = {
      audit_id: "apx_rejected",
      started_at_ns: "1",
      route_id: "anthropic-messages",
      protocol: "anthropic",
      method: "POST",
      path: "/v1/messages",
      status_code: 403,
      forward_status: "rejected",
      capture_status: "complete",
      parse_status: "skipped",
      request_model: "claude-test",
    };

    const html = renderToStaticMarkup(
      <AuditList items={[audit]} loading={false} selectedID={null} onSelect={() => undefined} />,
    );

    expect(html).toContain("未关联");
    expect(html).toContain("claude-test");
    expect(html).toContain("User-Agent");
    expect(html).toContain("未记录");
    expect(html.match(/已拦截/g)).toHaveLength(1);
    expect(html.match(/HTTP 403/g)).toHaveLength(1);
    expect(html).not.toContain("skipped");
  });

  it("labels a derived upstream policy rejection with its stable class", () => {
    const audit: AuditSummary = {
      audit_id: "apx_cyber",
      started_at_ns: "1",
      route_id: "openai-responses",
      protocol: "openai",
      method: "POST",
      path: "/v1/responses",
      status_code: 400,
      forward_status: "newapi_error",
      capture_status: "complete",
      parse_status: "ok",
      parsed_error_type: "invalid_request_error",
      parsed_error_code: "cyber_policy",
      upstream_error_class: "cyber_policy",
      request_model: "gpt-test",
    };

    const html = renderToStaticMarkup(
      <AuditList items={[audit]} loading={false} selectedID={null} onSelect={() => undefined} />,
    );

    expect(html).toContain("上游安全拒绝: cyber_policy");
    // The label stays a short hint; the full parsed envelope lives in the detail.
    expect(html).not.toContain("invalid_request_error");
  });
});

describe("audit filters", () => {
  it("puts caller, model, and User-Agent first while keeping diagnostics in collapsed advanced filters", () => {
	const users: NewAPIUser[] = [
	  {
		id: 7,
		username: "alice",
		display_name: "Alice",
		status: 1,
		group: "default",
	  },
    ];
    const html = renderToStaticMarkup(
      <AuditFiltersPanel
        path=""
        model=""
		userAgent=""
		newAPIUserID=""
		newAPITokenID=""
		tokenName=""
		fromTime=""
		toTime=""
		forwardStatus=""
		statusClass=""
		statusCode=""
		upstreamErrorClass=""
		users={users}
        onPathChange={() => undefined}
        onModelChange={() => undefined}
		onUserAgentChange={() => undefined}
		onNewAPIUserIDChange={() => undefined}
        onNewAPITokenIDChange={() => undefined}
        onTokenNameChange={() => undefined}
        onFromTimeChange={() => undefined}
        onToTimeChange={() => undefined}
        onForwardStatusChange={() => undefined}
		onStatusClassChange={() => undefined}
		onStatusCodeChange={() => undefined}
		onUpstreamErrorClassChange={() => undefined}
        onSubmit={() => undefined}
      />,
    );

    expect(html.indexOf("调用者")).toBeLessThan(html.indexOf("模型"));
    expect(html.indexOf("模型")).toBeLessThan(html.indexOf("User-Agent"));
    expect(html.indexOf("User-Agent")).toBeLessThan(html.indexOf("高级筛选"));
    expect(html.indexOf("高级筛选")).toBeLessThan(html.lastIndexOf("转发状态"));
	expect(html).toContain("Alice · @alice");
	expect(html).toContain("NewAPI Token ID");
    expect(html).toContain("应用筛选");
    expect(html).toContain("高级筛选");
    expect(html).toContain("路径");
    expect(html).toContain("<details");
    expect(html).not.toContain("<details open");
  });

  it("hides the caller filters from a scoped developer session", () => {
    const html = renderToStaticMarkup(
      <AuditFiltersPanel
        path=""
        model=""
        userAgent=""
        newAPIUserID=""
        newAPITokenID=""
        tokenName=""
        fromTime=""
        toTime=""
        forwardStatus=""
		statusClass=""
		statusCode=""
		upstreamErrorClass=""
        users={[]}
        showCallerFilters={false}
        onPathChange={() => undefined}
        onModelChange={() => undefined}
        onUserAgentChange={() => undefined}
        onNewAPIUserIDChange={() => undefined}
        onNewAPITokenIDChange={() => undefined}
        onTokenNameChange={() => undefined}
        onFromTimeChange={() => undefined}
        onToTimeChange={() => undefined}
        onForwardStatusChange={() => undefined}
		onStatusClassChange={() => undefined}
		onStatusCodeChange={() => undefined}
		onUpstreamErrorClassChange={() => undefined}
        onSubmit={() => undefined}
      />,
    );

    // A scoped session is pinned to one caller, and the API rejects these
    // filters outright, so offering them would only mislead.
    expect(html).not.toContain("全部调用者");
    expect(html).not.toContain("NewAPI Token ID");
    // Everything not tied to caller identity stays available.
    expect(html).toContain("模型");
    expect(html).toContain("User-Agent");
    expect(html).toContain("路径");
    expect(html).toContain("转发状态");
  });

  it.each([null, "状态码须为 100–599 的整数"])("renders HTTP status filters and inline validation (%s)", (statusCodeError) => {
    const html = renderToStaticMarkup(
      <AuditFiltersPanel
        path=""
        model=""
        userAgent=""
        newAPIUserID=""
        newAPITokenID=""
        tokenName=""
        fromTime=""
        toTime=""
        forwardStatus=""
        statusClass="5xx"
        statusCode="503"
        upstreamErrorClass="cyber_policy"
        statusCodeError={statusCodeError}
        users={[]}
        onPathChange={() => undefined}
        onModelChange={() => undefined}
        onUserAgentChange={() => undefined}
        onNewAPIUserIDChange={() => undefined}
        onNewAPITokenIDChange={() => undefined}
        onTokenNameChange={() => undefined}
        onFromTimeChange={() => undefined}
        onToTimeChange={() => undefined}
        onForwardStatusChange={() => undefined}
        onStatusClassChange={() => undefined}
        onStatusCodeChange={() => undefined}
        onUpstreamErrorClassChange={() => undefined}
        onSubmit={() => undefined}
      />,
    );

    expect(html).toContain('id="filter-status-class"');
    expect(html).toContain('id="filter-status-code"');
    expect(html).toContain("≥400（4xx+5xx）");
    expect(html).toContain(">4xx<");
    expect(html).toContain(">5xx<");
    expect(html).toMatch(/<option(?=[^>]*value="5xx")(?=[^>]*selected="")[^>]*>/);
    expect(html).toContain('value="503"');
    if (statusCodeError) {
      expect(html).toContain('aria-invalid="true"');
      expect(html).toContain('aria-describedby="filter-status-code-error"');
      expect(html).toMatch(/<p(?=[^>]*id="filter-status-code-error")(?=[^>]*role="alert")[^>]*>/);
      expect(html).toContain(statusCodeError);
    } else {
      expect(html).not.toContain('id="filter-status-code-error"');
    }
  });

  it("offers the stable upstream rejection classes as an exact advanced filter", () => {
    const html = renderToStaticMarkup(
      <AuditFiltersPanel
        path=""
        model=""
        userAgent=""
        newAPIUserID=""
        newAPITokenID=""
        tokenName=""
        fromTime=""
        toTime=""
        forwardStatus=""
        statusClass=""
        statusCode=""
        upstreamErrorClass="cyber_policy"
        users={[]}
        showCallerFilters={false}
        onPathChange={() => undefined}
        onModelChange={() => undefined}
        onUserAgentChange={() => undefined}
        onNewAPIUserIDChange={() => undefined}
        onNewAPITokenIDChange={() => undefined}
        onTokenNameChange={() => undefined}
        onFromTimeChange={() => undefined}
        onToTimeChange={() => undefined}
        onForwardStatusChange={() => undefined}
        onStatusClassChange={() => undefined}
        onStatusCodeChange={() => undefined}
        onUpstreamErrorClassChange={() => undefined}
        onSubmit={() => undefined}
      />,
    );

    expect(html).toContain('id="filter-upstream-error-class"');
    for (const upstreamClass of [
      "cyber_policy",
      "misalignment_policy",
      "content_policy",
      "content_filter",
      "moderation_blocked",
      "safety_policy",
    ]) {
      expect(html).toContain(`value="${upstreamClass}"`);
    }
    expect(html).toMatch(/<option(?=[^>]*value="cyber_policy")(?=[^>]*selected="")[^>]*>/);
    expect(html).toContain("上游拒绝分类");
  });
});

describe("developer session badge", () => {
  it("names the token whose traffic is being shown", () => {
    const html = renderToStaticMarkup(
      <DeveloperBadge identity={{ user_id: 7, username: "developer", token_id: 42, token_name: "agent-token" }} />,
    );
    expect(html).toContain("开发者");
    expect(html).toContain("agent-token");
  });

  it("stays meaningful for a key NewAPI could not identify yet", () => {
    const html = renderToStaticMarkup(<DeveloperBadge identity={null} />);
    expect(html).toContain("开发者");
    expect(html).toContain("本 API Key 的调用记录");
  });
});

describe("User-Agent rule configuration", () => {
  it("renders regex semantics and the default active rule", () => {
    const client = {
      listUserAgentRules: async () => ({
        items: [{
          id: 1,
          name: "GPT models require Codex clients",
          enabled: true,
          model_pattern: "^gpt",
          user_agent_pattern: "^(codex-tui|Codex Desktop)",
          created_at_ns: "1",
          updated_at_ns: "1",
        }],
      }),
    } as ApiClient;
    const html = renderToStaticMarkup(<UserAgentRulesPanel client={client} />);

    expect(html).toContain("UA 拦截规则");
    expect(html).toContain("Go RE2");
    expect(html).toContain("模型正则");
    expect(html).toContain("User-Agent 正则");
    expect(html).toContain("多条命中规则全部需要通过");
  });
});

describe("content policy configuration", () => {
  it("renders keyword editing, every scan class by default, and the false-positive warning", () => {
    const client = {
      listContentPolicyRules: async () => ({
        items: [{
          id: 1,
          name: "cyber keywords",
          enabled: true,
          action: "dry_run",
          model_pattern: "",
          scan_scopes: ["system", "latest_user", "user_history", "assistant", "tool_calls", "tool_results", "tool_definitions"],
          keywords: ["cybersecurity risk", "high-risk cyber activity"],
          created_at_ns: "1",
          updated_at_ns: "1",
        }],
      }),
    } as ApiClient;
    const html = renderToStaticMarkup(<ContentPolicyPanel client={client} />);

    expect(html).toContain("关键词拦截");
    expect(html).toContain("误报");
    expect(html).toContain("仅记录");
    expect(html).toContain("关键词（每行一个");
    expect(html).toContain("模型正则（可选）");
    expect(html).toContain("全部 7 类");
    expect(html).toContain("当前关键词规则");
    // A new rule defaults to scanning every supported class.
    expect(html.match(/checked=""/g)?.length ?? 0).toBeGreaterThanOrEqual(7);
    expect(html).toContain('value="block"');
    expect(html).toContain('value="dry_run"');
  });

  it("rejects empty keyword lists and lines above the 200 byte budget", () => {
    expect(parseKeywordLines("\n   \n\t\n")).toEqual({ keywords: [], error: "至少填写一个关键词" });
    expect(parseKeywordLines("alpha\r\n beta \n\ngamma")).toEqual({ keywords: ["alpha", "beta", "gamma"], error: null });
    expect(parseKeywordLines("中".repeat(67)).error).toContain("200 字节");
  });
});

describe("insights capability", () => {
  const base: SessionInfo = { status: "authenticated", role: "admin" };

  it("is on only when the server reports insights_enabled", () => {
    expect(insightsEnabled(null)).toBe(false);
    expect(insightsEnabled(base)).toBe(false);
    expect(insightsEnabled({ ...base, insights_enabled: false })).toBe(false);
    expect(insightsEnabled({ ...base, insights_enabled: true })).toBe(true);
  });

  it("shows organisation reports only when the server reports org_reports_enabled", () => {
    expect(orgReportsEnabled(null)).toBe(false);
    expect(orgReportsEnabled(base)).toBe(false);
    expect(orgReportsEnabled({ ...base, org_reports_enabled: false })).toBe(false);
    expect(orgReportsEnabled({ ...base, org_reports_enabled: true })).toBe(true);
  });

  it("omits the 上下文构成 section without a client, which the dashboard withholds when disabled", () => {
    const body = (client?: ApiClient) =>
      renderToStaticMarkup(
        <AuditDetailBody
          detail={detail}
          client={client}
          onExportConversation={() => undefined}
          exportNote={null}
          reconstructedLoading={null}
          reconstructedNote={null}
          onDownloadReconstructed={() => undefined}
          timelines={{}}
          timelineLoading={null}
          timelineNote={null}
          onLoadTimeline={() => undefined}
          rawBodies={{}}
          rawLoading={null}
          rawNote={null}
          onLoadRaw={() => undefined}
          onDownloadRaw={() => undefined}
          onClearRaw={() => undefined}
        />,
      );
    expect(body()).not.toContain("上下文构成");
    expect(body({} as ApiClient)).toContain("上下文构成");
  });
});
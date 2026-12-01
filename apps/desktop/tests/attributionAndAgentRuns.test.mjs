import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const { I18nProvider } = await import("../src/i18n.tsx");
const { default: BoardTab } = await import("../src/components/BoardTab.tsx");
const { default: IssuesAgentsTab } = await import("../src/components/IssuesAgentsTab.tsx");
const { DiagnosticsExportSummary } = await import("../src/App.tsx");
const { listAgentRuns } = await import("../src/services/bridge.ts");

function renderWithLocale(locale, element) {
  return renderToStaticMarkup(
    createElement(I18nProvider, { initialLocale: locale }, element)
  );
}

test("BoardTab renders 3 distinct attribution buckets and separates legacy changed_files into heuristic only", () => {
  const cards = [
    {
      card_id: "card-verified-1",
      title: "Implement Auth",
      description: "Add OAuth",
      column: "testing",
      priority: "P1",
      tags: ["auth"],
      changed_files: ["src/auth.ts", "src/session.ts", "README.md"],
      attributed_files: ["src/auth.ts"],
      heuristic_mtime_files: ["src/session.ts"],
      unattributed_dirty_files: ["README.md"],
      unattributed_dirty_count: 1,
      test_passed: false,
      rejection_reason: null,
      test_report_path: null,
      updated_at: "2026-12-01T12:00:00Z",
    },
    {
      card_id: "card-legacy-2",
      title: "Legacy Card",
      description: "Only changed_files populated",
      column: "doing",
      priority: "P2",
      tags: [],
      changed_files: ["src/legacy_only.ts"],
      test_passed: false,
      rejection_reason: null,
      test_report_path: null,
      updated_at: "2026-12-01T12:05:00Z",
    },
  ];

  const runs = [
    {
      run_id: "run-001",
      agent_id: "codex",
      card_id: "card-verified-1",
      issue_id: "ISS-9",
      session_id: "sess-abc",
      worktree_path: "/tmp/wt-1",
      status: "active",
      started_at_ms: 1733050000000,
      ended_at_ms: null,
      updated_at_ms: 1733050060000,
      command_count: 4,
    },
  ];

  const htmlEn = renderWithLocale(
    "en",
    createElement(BoardTab, {
      projectDir: "/workspace/demo",
      refreshToken: 0,
      initialCards: cards,
      initialAgentRuns: runs,
    })
  );

  // Card 1: all 3 distinct buckets
  assert.match(htmlEn, /data-testid="card-attributed-files-card-verified-1"/);
  assert.match(htmlEn, /Worktree\/Run Verified \(1\)/);
  assert.match(htmlEn, /auth\.ts/);

  assert.match(htmlEn, /data-testid="card-heuristic-files-card-verified-1"/);
  assert.match(htmlEn, /Mtime Heuristic \(1\)/);
  assert.match(htmlEn, /session\.ts/);

  assert.match(htmlEn, /data-testid="card-unattributed-dirty-card-verified-1"/);
  assert.match(htmlEn, /Unattributed Pre-existing \(1\)/);
  assert.match(htmlEn, /README\.md/);

  // Card 1 linked external agent run badge
  assert.match(htmlEn, /data-testid="card-agent-runs-card-verified-1"/);
  assert.match(htmlEn, /run-001/);
  assert.match(htmlEn, /codex/);
  assert.match(htmlEn, /4 cmds/);

  // Card 2 legacy changed_files must NEVER appear in attributed/verified
  assert.doesNotMatch(htmlEn, /data-testid="card-attributed-files-card-legacy-2"/);
  assert.match(htmlEn, /data-testid="card-heuristic-files-card-legacy-2"/);
  assert.match(htmlEn, /Mtime Heuristic \(1\)/);
  assert.match(htmlEn, /legacy_only\.ts/);

  const htmlZh = renderWithLocale(
    "zh",
    createElement(BoardTab, {
      projectDir: "/workspace/demo",
      refreshToken: 0,
      initialCards: cards,
      initialAgentRuns: runs,
    })
  );
  assert.match(htmlZh, /Worktree\/Run 已验证 \(1\)/);
  assert.match(htmlZh, /Mtime 时间启发式 \(1\)/);
  assert.match(htmlZh, /未归因历史改动 \(1\)/);
  assert.match(htmlZh, /4 次调用/);
});

test("IssuesAgentsTab separates static adapters from external AgentRunRecord rows including unknown status", () => {
  const adapters = [
    {
      id: "codex",
      name: "OpenAI Codex CLI",
      region: "global",
      status: "connected_healthy",
      install_mode: "auto_cli",
      config_path: "~/.codex/config.toml",
      guided_snippet: null,
      skills_synced: true,
      mcp_binary_exists: true,
      mcp_handshake_ok: true,
      recommended: true,
    },
  ];

  const runs = [
    {
      run_id: "run-active-1",
      agent_id: "codex",
      card_id: "card-1",
      issue_id: "ISS-1",
      session_id: "sess-1",
      worktree_path: "/workspace/.worktrees/card-1",
      status: "active",
      started_at_ms: 1733050000000,
      ended_at_ms: null,
      updated_at_ms: 1733050010000,
      command_count: 7,
    },
    {
      run_id: "run-unknown-2",
      agent_id: "claude-code",
      card_id: null,
      issue_id: null,
      session_id: "sess-orphan",
      worktree_path: null,
      status: "unknown",
      started_at_ms: 1733040000000,
      ended_at_ms: 1733040050000,
      updated_at_ms: 1733040050000,
      command_count: 2,
    },
  ];

  const htmlEn = renderWithLocale(
    "en",
    createElement(IssuesAgentsTab, {
      projectDir: "/workspace/demo",
      refreshToken: 0,
      initialAdapters: adapters,
      initialAgentRuns: runs,
    })
  );

  assert.match(htmlEn, /data-testid="adapter-card-codex"/);
  assert.match(htmlEn, /data-testid="agent-runs-section"/);
  assert.match(htmlEn, /data-testid="agent-runs-status-filter"/);
  assert.match(htmlEn, /data-testid="agent-runs-refresh-btn"/);
  assert.match(htmlEn, /data-testid="agent-run-row-run-active-1"/);
  assert.match(htmlEn, /data-testid="agent-run-row-run-unknown-2"/);
  assert.match(htmlEn, /sess-1/);
  assert.match(htmlEn, /card-1/);
  assert.match(htmlEn, /ISS-1/);
  assert.match(htmlEn, /\/workspace\/\.worktrees\/card-1/);
  assert.match(htmlEn, /Active \(active\)/);
  assert.match(htmlEn, /Unknown \(unknown\)/);

  const htmlZh = renderWithLocale(
    "zh",
    createElement(IssuesAgentsTab, {
      projectDir: "/workspace/demo",
      refreshToken: 0,
      initialAdapters: adapters,
      initialAgentRuns: runs,
    })
  );
  assert.match(htmlZh, /运行中 \(active\)/);
  assert.match(htmlZh, /状态未知 \(unknown\)/);
  assert.match(htmlZh, /外部 Agent 运行会话可观测面板/);
});

test("listAgentRuns supports browser-preview fallback and UI bridge dispatch", async () => {
  const prevWindow = globalThis.window;
  const prevFetch = globalThis.fetch;
  try {
    // 1. Browser preview fallback (no window)
    delete globalThis.window;
    const previewRes = await listAgentRuns("/workspace/demo", {
      status: "active",
      limit: 10,
    });
    assert.equal(previewRes.ok, true);
    assert.deepStrictEqual(previewRes.runs, []);

    // 2. UI Bridge dispatch path (/api/ui/dispatch via fetch + token header)
    const fetchCalls = [];
    globalThis.window = {
      __WPMMCC_UI_BRIDGE__: { token: "test-ui-token" },
    };
    globalThis.fetch = async (url, init) => {
      fetchCalls.push({ url, init });
      return {
        ok: true,
        status: 200,
        json: async () => ({
          protocol_version: "1.0",
          ok: true,
          command_id: "agent_run_list",
          project_id: null,
          advisory_warnings: [],
          data: {
            runs: [
              {
                run_id: "run-bridge-1",
                agent_id: "codex",
                card_id: "c-1",
                issue_id: null,
                session_id: "s-1",
                worktree_path: null,
                status: "completed",
                started_at_ms: 1733050000000,
                ended_at_ms: 1733050090000,
                updated_at_ms: 1733050090000,
                command_count: 3,
              },
            ],
          },
          error: null,
          meta: {
            duration_ms: 2,
            truncated: false,
            untrusted_log_excerpt: null,
            full_log_path: null,
          },
        }),
      };
    };

    const bridgeRes = await listAgentRuns("/workspace/demo", {
      status: "completed",
      limit: 25,
    });
    assert.equal(bridgeRes.ok, true);
    assert.equal(fetchCalls.length, 1);
    assert.equal(fetchCalls[0].url, "/api/ui/dispatch");
    assert.equal(fetchCalls[0].init.headers["X-Wpmmcc-Ui-Token"], "test-ui-token");
    assert.deepStrictEqual(JSON.parse(fetchCalls[0].init.body), {
      project_dir: "/workspace/demo",
      request: {
        command: "agent_run_list",
        params: { status: "completed", limit: 25 },
      },
    });
    assert.equal(bridgeRes.runs.length, 1);
    assert.equal(bridgeRes.runs[0].run_id, "run-bridge-1");
  } finally {
    if (prevWindow === undefined) {
      delete globalThis.window;
    } else {
      globalThis.window = prevWindow;
    }
    if (prevFetch === undefined) {
      delete globalThis.fetch;
    } else {
      globalThis.fetch = prevFetch;
    }
  }
});

test("DiagnosticsExportSummary surfaces path, size, redactions, file count, and desktop-shell.log badge in ZH and EN", () => {
  const reportWithLogs = {
    output_path: "/Users/demo/.wpmmcc-dev/diagnostics/diag-2026.zip",
    archive_bytes: 18432,
    redacted_entries: 5,
    files_included: ["system-info.json", "profile-logs.txt"],
  };

  const zhHtml = renderWithLocale(
    "zh",
    createElement(DiagnosticsExportSummary, { report: reportWithLogs })
  );
  assert.match(zhHtml, /data-testid="diag-export-summary"/);
  assert.match(zhHtml, /diag-2026\.zip/);
  assert.match(zhHtml, /18432 B/);
  assert.match(zhHtml, /已优先包含脱敏 desktop-shell\.log/);
  assert.match(zhHtml, /已脱敏项: <strong[^>]*>5<\/strong>/);

  const enHtml = renderWithLocale(
    "en",
    createElement(DiagnosticsExportSummary, { report: reportWithLogs })
  );
  assert.match(enHtml, /Diagnostics Export Details/);
  assert.match(enHtml, /Includes redacted desktop-shell\.log/);
  assert.match(enHtml, /18432 B/);
  assert.match(enHtml, /Redacted Secrets: <strong[^>]*>5<\/strong>/);

  const reportWithoutLogs = {
    ...reportWithLogs,
    files_included: ["system-info.json"],
  };
  const enMissingHtml = renderWithLocale(
    "en",
    createElement(DiagnosticsExportSummary, { report: reportWithoutLogs })
  );
  assert.match(enMissingHtml, /No desktop-shell\.log present in profile logs/);
});

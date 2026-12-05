import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const { I18nProvider, MESSAGES } = await import("../src/i18n.tsx");
const { default: SetupHealthBanner } = await import("../src/components/SetupHealthBanner.tsx");
const { default: MachineView } = await import("../src/views/MachineView.tsx");
const { default: BoardTab } = await import("../src/components/BoardTab.tsx");
const {
  buildCollabAgentPrompt,
  checkCapabilityHostCompat,
  groupP2pDiffEntries,
} = await import("../src/utils/capabilityCompat.ts");

function renderWithLocale(locale, element) {
  return renderToStaticMarkup(createElement(I18nProvider, { initialLocale: locale }, element));
}

test("W6 SetupHealthBanner renders 5 lights cleanly and surfaces <20 GiB low-disk alert without blocking", () => {
  const report = {
    overall_status: "needs_attention",
    runtimes_dir: "C:\\wpmmcc\\runtimes",
    runtimes_disk_free_mb: 12_288,
    disk_low_warning: true,
    storage_override_configured: false,
    daemon_mirrors_configured: false,
    mirror_probe_checked: false,
    mirror_reachable: null,
    mirror_best_url: null,
    installed_agents: ["Codex CLI"],
    checks: [
      { id: "disk", label: "Disk", status: "warn", summary: "12.0 GiB free", target_action: "machine:hardware" },
      { id: "virtualization", label: "Virt", status: "pass", summary: "WSL2 ready", target_action: "machine:hardware" },
      { id: "docker", label: "Docker", status: "fail", summary: "Docker missing", target_action: "machine:docker" },
      { id: "mirrors", label: "Mirrors", status: "warn", summary: "Not configured", target_action: "machine:docker" },
      { id: "agents", label: "Agents", status: "pass", summary: "Codex ready", target_action: "agents" },
    ],
  };

  const zhHtml = renderWithLocale("zh", createElement(SetupHealthBanner, { report }));
  for (const id of ["disk", "virtualization", "docker", "mirrors", "agents"]) {
    assert.ok(zhHtml.includes(`data-testid="setup-light-${id}"`), `missing light ${id}`);
  }
  assert.ok(zhHtml.includes('data-testid="setup-low-disk-warning"'));
  assert.ok(zhHtml.includes("12.0 GiB"));

  const enHtml = renderWithLocale("en", createElement(SetupHealthBanner, { report, compact: false }));
  assert.equal(/[\u4E00-\u9FFF]/.test(enHtml), false, `EN SetupHealthBanner leaked CJK: ${enHtml}`);
});

test("W7 MachineView isolates 4 mutually-exclusive SubTabs cleanly", () => {
  const baseProps = {
    refreshToken: 0,
    profileInfo: null,
    hwReport: null,
    runningServices: [],
    stoppingServices: false,
    servicesNotice: null,
    servicesError: null,
    onStopAllServices: () => {},
    onSelectProjectDir: () => {},
    onProjectsChanged: () => {},
    onProfileChanged: () => {},
  };

  const tabHardware = renderWithLocale(
    "zh",
    createElement(MachineView, { ...baseProps, activeTab: "hardware" })
  );
  assert.ok(tabHardware.includes('data-testid="machine-panel-hardware"'));
  assert.ok(tabHardware.includes('data-testid="running-services-panel"'));
  assert.equal(tabHardware.includes('data-testid="machine-panel-docker"'), false);
  assert.equal(tabHardware.includes('data-testid="registry-refresh-btn"'), false);

  const tabDocker = renderWithLocale(
    "zh",
    createElement(MachineView, { ...baseProps, activeTab: "docker" })
  );
  assert.ok(tabDocker.includes('data-testid="machine-panel-docker"'));
  assert.ok(tabDocker.includes('data-testid="registry-refresh-btn"'));
  assert.equal(tabDocker.includes('data-testid="running-services-panel"'), false);
  assert.equal(tabDocker.includes('data-testid="machine-panel-catalog"'), false);

  const tabCatalog = renderWithLocale(
    "zh",
    createElement(MachineView, { ...baseProps, activeTab: "catalog" })
  );
  assert.ok(tabCatalog.includes('data-testid="machine-panel-catalog"'));
  assert.ok(tabCatalog.includes('data-testid="machine-images-prune-btn"'));
  assert.ok(tabCatalog.includes('data-testid="machine-catalog-search"'));
  assert.equal(tabCatalog.includes('data-testid="machine-panel-runtimes"'), false);

  const tabRuntimes = renderWithLocale(
    "zh",
    createElement(MachineView, { ...baseProps, activeTab: "runtimes" })
  );
  assert.ok(tabRuntimes.includes('data-testid="machine-panel-runtimes"'));
  assert.equal(tabRuntimes.includes('data-testid="machine-panel-catalog"'), false);
});

test("W7/W8 helpers: capability host compat, P2P 3-bucket diff grouping, and collab prompt copy", () => {
  const lowRamCompat = checkCapabilityHostCompat(
    { capability_id: "ai.vllm", image: "vllm/vllm-openai:v0.6.4", default_resources: { mem_limit_mb: 16384 } },
    { os: "linux", ram_total_mb: 16384, gpus: [{ name: "RTX 4090" }], docker_status: { daemon_reachable: true } }
  );
  assert.deepEqual(lowRamCompat, { ok: false, reason: "low_ram" });

  const noGpuCompat = checkCapabilityHostCompat(
    { capability_id: "ai.vllm", image: "vllm/vllm-openai:v0.6.4", default_resources: { mem_limit_mb: 4096 } },
    { os: "windows", ram_total_mb: 32768, gpus: [{ name: "Intel UHD" }], docker_status: { daemon_reachable: true } }
  );
  assert.deepEqual(noGpuCompat, { ok: false, reason: "no_nvidia" });

  const noDockerCompat = checkCapabilityHostCompat(
    { capability_id: "db.postgres", image: "postgres:16.4-alpine", default_resources: { mem_limit_mb: 512 } },
    { os: "macos", ram_total_mb: 16384, gpus: [], docker_status: { daemon_reachable: false } }
  );
  assert.deepEqual(noDockerCompat, { ok: false, reason: "needs_docker" });

  const grouped = groupP2pDiffEntries([
    { path: "src/App.tsx", action: "modified", conflict: false },
    { path: "deploy/docker-compose.yml", action: "modified", conflict: true },
    { path: ".env.prod.example", action: "added", conflict: false },
    { path: "specs/baseline.json", action: "modified", conflict: false },
    { path: "board/TASK-1.json", action: "added", conflict: false },
  ]);
  assert.equal(grouped.code.length, 1);
  assert.equal(grouped.env.length, 2);
  assert.equal(grouped.specs.length, 2);

  const prompt = buildCollabAgentPrompt({
    projectId: "proj_alpha",
    card: {
      card_id: "TASK-7",
      title: "Fix P2P check",
      column: "doing",
      note: "Verify zero plaintext",
      checklist: [{ passed: false }, { passed: true }],
    },
    worktreeId: "TASK-7",
    instructionText: MESSAGES.en.boardCopyCollabPromptInstruction,
  });
  assert.ok(prompt.includes("[proj:proj_alpha][card:TASK-7][worktree:TASK-7]"));
  assert.ok(prompt.includes("pending_checks=1"));

  const boardHtml = renderWithLocale(
    "en",
    createElement(BoardTab, {
      projectDir: "/tmp/demo",
      projectId: "proj_alpha",
      initialCards: [
        {
          card_id: "TASK-7",
          title: "Fix P2P check",
          column: "todo",
          note: null,
          updated_by: "human",
          updated_at: "2026-12-05T00:00:00Z",
          checklist: [],
        },
      ],
    })
  );
  assert.ok(boardHtml.includes('data-testid="copy-collab-prompt-btn-TASK-7"'));
});

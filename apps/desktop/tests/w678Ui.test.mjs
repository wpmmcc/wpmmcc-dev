import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const { I18nProvider, MESSAGES } = await import("../src/i18n.tsx");
const { default: SetupHealthBanner } = await import("../src/components/SetupHealthBanner.tsx");
const { default: MachineView } = await import("../src/views/MachineView.tsx");
const { default: TemplatesView } = await import("../src/views/TemplatesView.tsx");
const { default: BoardTab } = await import("../src/components/BoardTab.tsx");
const {
  buildCollabAgentPrompt,
  checkCapabilityHostCompat,
  groupP2pDiffEntries,
} = await import("../src/utils/capabilityCompat.ts");
const {
  TEMPLATE_CATEGORY_TAXONOMY,
  inferPrimaryCategory,
  resolveCategoryLabelKeys,
} = await import("../src/utils/templateTaxonomy.ts");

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

test("W7 MachineView isolates 5 mutually-exclusive SubTabs cleanly", () => {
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
  assert.equal(tabHardware.includes('data-testid="machine-panel-capacity"'), false);

  const tabCapacity = renderWithLocale(
    "zh",
    createElement(MachineView, { ...baseProps, activeTab: "capacity" })
  );
  assert.ok(tabCapacity.includes('data-testid="machine-panel-capacity"'));
  assert.ok(tabCapacity.includes('data-testid="machine-capacity-summary"'));
  assert.ok(tabCapacity.includes('data-testid="machine-capacity-tri-state"'));
  assert.equal(tabCapacity.includes('data-testid="machine-panel-hardware"'), false);
  assert.equal(tabCapacity.includes('data-testid="machine-panel-docker"'), false);
  assert.equal(tabCapacity.includes('data-testid="machine-panel-catalog"'), false);

  const tabDocker = renderWithLocale(
    "zh",
    createElement(MachineView, { ...baseProps, activeTab: "docker" })
  );
  assert.ok(tabDocker.includes('data-testid="machine-panel-docker"'));
  assert.ok(tabDocker.includes('data-testid="registry-refresh-btn"'));
  assert.equal(tabDocker.includes('data-testid="running-services-panel"'), false);
  assert.equal(tabDocker.includes('data-testid="machine-panel-catalog"'), false);
  assert.equal(tabDocker.includes('data-testid="machine-panel-capacity"'), false);

  const tabCatalog = renderWithLocale(
    "zh",
    createElement(MachineView, { ...baseProps, activeTab: "catalog" })
  );
  assert.ok(tabCatalog.includes('data-testid="machine-panel-catalog"'));
  assert.ok(tabCatalog.includes('data-testid="machine-images-prune-btn"'));
  assert.ok(tabCatalog.includes('data-testid="machine-orphan-volumes-panel"'));
  assert.ok(tabCatalog.includes('data-testid="machine-catalog-search"'));
  assert.equal(tabCatalog.includes('data-testid="machine-panel-runtimes"'), false);
  assert.equal(tabCatalog.includes('data-testid="machine-panel-capacity"'), false);

  const tabRuntimes = renderWithLocale(
    "zh",
    createElement(MachineView, { ...baseProps, activeTab: "runtimes" })
  );
  assert.ok(tabRuntimes.includes('data-testid="machine-panel-runtimes"'));
  assert.ok(tabRuntimes.includes('data-testid="runtime-offline-toggle-btn"'));
  assert.ok(tabRuntimes.includes('data-testid="agent-adapters-section"'));
  assert.equal(tabRuntimes.includes('data-testid="machine-panel-catalog"'), false);
  assert.equal(tabRuntimes.includes('data-testid="machine-panel-capacity"'), false);

  const enRuntimes = renderWithLocale(
    "en",
    createElement(MachineView, { ...baseProps, activeTab: "runtimes" })
  );
  assert.equal(/[\u4E00-\u9FFF]/.test(enRuntimes), false, `EN MachineView runtimes leaked CJK: ${enRuntimes}`);

  const tabDockerWithHw = renderWithLocale(
    "en",
    createElement(MachineView, {
      ...baseProps,
      activeTab: "docker",
      hwReport: {
        os: "macos",
        arch: "aarch64",
        hostname: "mac",
        cpu_brand: "M3",
        cpu_physical_cores: 8,
        cpu_logical_cores: 8,
        ram_total_mb: 16384,
        ram_available_mb: 8192,
        disks: [],
        tools: [],
        proxy: { http_proxy: null, https_proxy: null, no_proxy: null },
        gpus: [],
        wsl2_status: null,
        recommendations: [],
        docker_status: {
          cli_available: true,
          daemon_reachable: true,
          compose_available: true,
          context_name: "colima",
          detected_providers: ["colima"],
          recommended_oss_plan: "colima_lima",
          recommended_vm_memory_mb: 4096,
          recommended_vm_cpus: 4,
          cn_registry_mirrors: ["https://docker.m.daocloud.io", "https://docker.1ms.run"],
          native_os_boundaries: [],
          summary: "Colima ready",
        },
      },
    })
  );
  assert.ok(tabDockerWithHw.includes("https://docker.m.daocloud.io"));
  assert.ok(tabDockerWithHw.includes("https://docker.1ms.run"));

  const tplGlobalEmpty = renderWithLocale(
    "en",
    createElement(TemplatesView, {
      projectDir: "",
      refreshToken: 0,
      profileInfo: null,
      onSelectProjectDir: () => {},
      onProjectsChanged: () => {},
      onOpenWizard: () => {},
    })
  );
  assert.ok(tplGlobalEmpty.includes("No active project selected"));
  assert.equal(tplGlobalEmpty.includes(MESSAGES.en.safetyTplTitle), false);

  const tplWithProj = renderWithLocale(
    "en",
    createElement(TemplatesView, {
      projectDir: "/tmp/demo",
      refreshToken: 0,
      profileInfo: null,
      onSelectProjectDir: () => {},
      onProjectsChanged: () => {},
      onOpenWizard: () => {},
    })
  );
  assert.ok(tplWithProj.includes(MESSAGES.en.safetyTplTitle));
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

test("Two-tier template taxonomy parity & TemplatesView unified marketplace + creator controls", () => {
  assert.equal(TEMPLATE_CATEGORY_TAXONOMY.length, 8);
  const subIds = new Set();
  for (const group of TEMPLATE_CATEGORY_TAXONOMY) {
    assert.ok(group.labelKey in MESSAGES.zh, `Missing ZH key ${group.labelKey}`);
    assert.ok(group.labelKey in MESSAGES.en, `Missing EN key ${group.labelKey}`);
    for (const sub of group.subcategories) {
      assert.ok(!subIds.has(sub.id), `Duplicate sub id ${sub.id}`);
      subIds.add(sub.id);
      assert.ok(sub.labelKey in MESSAGES.zh, `Missing ZH sub key ${sub.labelKey}`);
      assert.ok(sub.labelKey in MESSAGES.en, `Missing EN sub key ${sub.labelKey}`);
    }
  }
  assert.equal(subIds.size, 33);
  assert.equal(inferPrimaryCategory("mcp-agent"), "ai-agents");
  assert.equal(inferPrimaryCategory("llm"), "ai-agents");
  assert.equal(resolveCategoryLabelKeys(null, "embedded-esp32").primaryId, "hardware-iot");

  const marketHtml = renderWithLocale(
    "en",
    createElement(TemplatesView, {
      projectDir: "/tmp/demo",
      refreshToken: 0,
      profileInfo: null,
      onSelectProjectDir: () => {},
      onProjectsChanged: () => {},
      onOpenWizard: () => {},
      onUseTemplateInWizard: () => {},
    })
  );
  assert.ok(marketHtml.includes('data-testid="tpl-l1-filter-all"'));
  assert.ok(marketHtml.includes('data-testid="tpl-l1-filter-ai-agents"'));
  assert.ok(marketHtml.includes('data-testid="templates-import-local-btn"'));
  assert.ok(marketHtml.includes('data-testid="templates-import-git-btn"'));
  assert.ok(marketHtml.includes('data-testid="project-template-lineage-card"'));
  assert.ok(marketHtml.includes('data-testid="template-pack-primary-category"'));
  assert.ok(marketHtml.includes('data-testid="template-pack-subcategory"'));
  assert.ok(marketHtml.includes('data-testid="template-pack-browse-dir-btn"'));
  assert.ok(marketHtml.includes('data-testid="template-publish-license-input"'));
  assert.ok(marketHtml.includes('data-testid="template-publish-upstream-input"'));
  assert.ok(marketHtml.includes('data-testid="template-cloud-publish-panel"'));
  assert.equal(
    /[\u4E00-\u9FFF]/.test(marketHtml),
    false,
    `EN TemplatesView leaked CJK: ${marketHtml}`
  );
});

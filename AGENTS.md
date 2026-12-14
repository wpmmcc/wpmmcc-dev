# AGENTS.md — `wpmmcc-dev` Repository Contributor & AI Agent Guide

> **Scope**: This file governs engineering contributors and AI coding agents working on the **`wpmmcc-dev` monorepo itself**. It is distinct from the compact `< 1.5KB` per-project `AGENTS.md` generated inside user workspaces by `crates/pm-engine` (see [DOC-06](./docs/06-agent-integration-skills-and-plugins.md)).

---

## 1. Non-Negotiable Architecture & Security Boundaries

Violating any rule below is an automatic release blocker:

1. **Zero Built-In LLM**: `wpmmcc-dev` is a neutral bipartite platform connecting non-technical users with external AI Agents (Claude Code, Codex, TRAE, Cursor, etc.). Never bundle LLM SDKs, model chat loops, or embedded inference API keys into the desktop/CLI/MCP client.
2. **Local Dev/Test + Offline Delivery Baseline; Secret-Brokered Remote Optional (Q26–Q29)**:
   - **Offline delivery remains permanent**: `release.preflight` / `prepare` / `export` (`.tar.gz` + `DEPLOY.md` + `deploy/init-env.sh`) must always work without any remote connection.
   - **Secret-Brokered remote deploy is allowed only inside this app**: SSH/panel credentials may be stored in `SecretBackend::OsKeyring` and used in-memory by `crates/remote-deploy` via `remote.*` commands. Prefer Apache-2.0 `russh` + `russh-sftp` (no OpenSSL).
   - **NEVER** put production hostnames, SSH private keys/passwords, or panel API tokens into project files, `.tplpkg`, MCP tool results, Agent context, or unsanitized logs. Agents must call `wpmmcc-dev remote …` — never shell `ssh`/`curl` with plaintext secrets.
   - **`release.trigger` remains forbidden.** MCP stays **11 L0–L2 tools / 0 L3**; all remote write/deploy paths are L3 human-approved (`--ui-ticket`).
3. **MCP Zero-L3 Firewall & Single-Project `cwd` Jail**:
   - `crates/app-mcp` (`wpmmcc-dev-mcp`) is **stdio-first** (`rmcp` `transport-io`, `MCP_CONTRACT_VERSION = "2.1"`). **NEVER** expose a fixed-port static-token HTTP (`Streamable HTTP`) MCP listener.
   - Exposes strictly **11 L0–L2 tools** (the 10 domain tools + orthogonal `manage_operation`), with **0 L3 tools**.
   - Startup resolves `wpmmcc.json` strictly upward from `cwd` (or `--project-dir`) and binds a single-project Scoped Session Token; never follow Desktop GUI focus.
   - Untrusted external projects (`opened_existing`, third-party `.tplpkg`, `p2p_sync`) are gated by the `B3` hybrid execution trust check (`exec_trusted_by_human` in `index.sqlite`, never stored in project files) before MCP may execute `env_control(prepare|up|exec)` or `test.run`.
4. **Single-Writer Runtime Owner (`Fail-Closed`)**:
   - All surfaces (`apps/desktop`, `crates/app-cli`, `crates/app-mcp`) route exclusively through `OwnerClient` to the per-profile `wpmmcc-dev __owner` process (`owner.lock` + `0600` `daemon.json`).
   - If the Owner is unreachable or exits abnormally, return `ErrorCode::OwnerUnavailable` fail-closed. **NEVER** fall back to direct `fs2` kernel access or concurrent SQLite writes.
5. **Memory Safety & Open-Source License Firewall**:
   - Root `Cargo.toml` enforces `[workspace.lints.rust] unsafe_code = "forbid"`. Do not weaken or override it.
   - Zero OpenSSL (`openssl` / `openssl-sys` banned in `deny.toml`; use pure `rustls` everywhere) and zero GPL/AGPL dependency contagion (`docs/THIRD_PARTY_LICENSES.md` must stay synchronized via `scripts/generate-third-party-licenses.py`).
6. **Strict `iss/` Directory Prohibition**:
   - **NEVER** create, modify, delete, stage (`git add`), or commit ANY file under `iss/`. Treat `iss/` as completely off-limits.

---

## 2. Contract-Change Synchronization Rule (Single Source of Truth)

Any change that adds, renames, removes, or alters a **Command ID, request/response struct, `ErrorCode`, `run.json`/`wpmmcc.json`/`workspace.toml` schema, MCP tool, or Cloud HTTP route** MUST atomically update all affected contract surfaces in the same change:

1. **Rust Protocol Source**: `crates/protocol/src/lib.rs` (`ALL_COMMAND_DESCRIPTORS`, `ErrorCode`, `PROTOCOL_VERSION` / `MCP_CONTRACT_VERSION`, `tauri-specta` + `schemars` derives).
2. **Architecture & Protocol Docs**:
   - Update [docs/05-unified-control-plane-cli-mcp-protocol.md](./docs/05-unified-control-plane-cli-mcp-protocol.md) (or the owning `DOC-xx` per [docs/README.md](./docs/README.md)).
   - Keep all JSON/TOML fenced blocks in `DOC-05` strictly valid (`json.loads`/`tomllib.loads` checked by `scripts/public-beta-go-nogo.py`) and preserve the 12-doc bidirectional `上游依赖文档` / `下游关联文档` headers.
3. **Cloud & Desktop Bindings**:
   - If any Cloud API route/payload/status changes: update `apps/cloud-api/openapi.yaml` (and SQLite + PostgreSQL stores/migrations in lockstep).
   - If any Tauri command/type changes: regenerate `apps/desktop/src/bindings.ts` (`pnpm export:bindings`) and keep `apps/desktop/src/i18n.tsx` ZH/EN keys 100% symmetric.
4. **Regression Tests**: Add targeted unit/integration tests covering both happy path and fail-closed/adversarial paths, and update matching `scripts/` verifiers if applicable.

---

## 3. Error-Handling, Atomic I/O & Secret-Hygiene Iron Rules

1. **NEVER Swallow State-Critical Errors with `let _ =`**:
   - Persistence of sync baselines/inboxes, credential deletions, rollback/recovery markers, lock releases, and safety-checkpoint operations MUST propagate structured errors.
   - **Lessons from `K21` & `K28`**:
     - `K21`: Silently dropping local P2P baseline/inbox persistence errors caused clients to report false-success digests to Cloud API and desynchronize subsequent pulls. Baseline/inbox write failures MUST block cloud digest reporting and return a structured error carrying `safety_checkpoint_id`.
     - `K28`: Silently ignoring local secret-deletion errors during `cloud.logout` left stale credentials behind while reporting logout success. Logout MUST revoke the server session, delete local credentials with error propagation, and emit explicit warnings on offline logout.
2. **Unified Atomic File Writers (`pm-engine::fs_atomic`)**:
   - Always use the shared atomic writer in `crates/pm-engine` (`fs_atomic`) instead of ad-hoc `fs::write` or `.tmp` renames:
     - UUID-suffixed temp files with RAII drop cleanup (zero orphaned `.tmp` files on error/panic).
     - Explicit Unix permission mode set **before** writing payload bytes (`OpenOptionsExt::mode(m & 0o777)`, e.g. `0o600` for tokens, vaults, `daemon.json`, and user-global agent configs).
     - `File::sync_all()` + Windows rename retry policy.
     - Explicit symlink policy per call site: **follow-global** for user-global external tool configs (`~/.claude.json`, `~/.codex/config.toml`) vs. **reject-symlink-escape** for all project-sandbox writes and security stores (`trusted-template-registries.json`, `secrets-vault.json`).
3. **Secret Redaction & Environment Isolation**:
   - Run `redact_secrets` **before** truncating long logs (>64 KiB) so trailing secrets are never exposed via partial truncation; cover `~` home paths, URL credentials/query/fragment, cookies, and bearer/API tokens.
   - Spawned project subprocesses MUST pass through `project_process_env()` (strip inherited `WPMMCC_*` vars first, then re-inject allowlisted contract vars only).
   - Never expose raw `.env` values or OS keyring values in briefs, MCP tool output, or diagnostics bundles.

---

## 4. Data, Config & Protocol Compatibility Discipline

All persisted SQLite databases, flat JSON/TOML files, checkpoint formats, and wire protocols are governed by **[docs/compatibility.md](./docs/compatibility.md)**:

- Explicit `PRAGMA user_version` (`index.sqlite` v6, `control.sqlite` v5) and `schema_version` fields on all flat config/state files.
- Sequential load-time migrations (`v(N) -> v(N+1)`) inside atomic transactions.
- **Fail-closed on corrupt or future-version files**: NEVER silently overwrite corrupt stores (`CorruptTrustStore`, `secrets-vault.json` guard) or downgrade files from newer versions.
- Tag every temporary backward-compatibility shim with:
  ```rust
  // compat: since <version/date>, remove from <milestone>
  ```

---

## 5. Navigation & Quick Verification Commands

- **Subsystem Map (`Code -> Doc -> Test`)**: See [docs/README.md](./docs/README.md).
- **Compatibility Spec**: See [docs/compatibility.md](./docs/compatibility.md).
- **Modular workspace evolution (active batch)**: See [docs/modular-workspace-evolution/11-active-execution-plan.md](./docs/modular-workspace-evolution/11-active-execution-plan.md). Evidence JSON lives under `docs/modular-workspace-evolution/evidence/` (validate with `python3 scripts/evidence_manifest.py check-dir …`). **Never** write under `iss/`. A07/M2 non-dev walkthrough template: `evidence/a07-human-walkthrough-checklist.md` (JSON stub `blocked` until a real human run). T10 Claude Code/Codex real-workspace session template: `evidence/t10-adapter-session-checklist.md` (R0 JSON stub `t10-adapter-session.json` `blocked` until real dual-client sessions; **not** an R4 pass; MCP stays 11/0).

### Focused slice pointers (first cuts)

| ID | Code / doc entry | Focused test filter |
|---|---|---|
| T08 | demo CLI/UI `ErrorCode` wire parity (`template.demo.*` + bridge) | `cargo test -p wpmmcc-protocol --lib -- t08_` · `cargo test -p wpmmcc-app-cli --bin wpmmcc-dev -- t08_` · `node --test apps/desktop/tests/t08CliUiParity.test.mjs` |
| T09 | core-bus human-only verify + cross-card step isolation + reverify→revision | `cargo test -p wpmmcc-core-bus --lib -- t09_human_only_verify` |
| T13 | platform/signoff scaffolding: matrix deferred\|pass\|fail + Portal `available:false` until packs; unsigned `verify-6platform-runner` ≠ R4 | `python3 scripts/verify-t13-platform-signoff.py` · `node --test apps/web-portal/tests/desktop-download.test.mjs` · `cargo test -p wpmmcc-pm-engine --lib -- t13_` |
| T04 | Desktop independent workbench rails: global `containers` / `servers` / `agents` + assoc jumps; overview note | `node --test apps/desktop/tests/t04WorkbenchRails.test.mjs associatedResources.test.mjs shellNavigation.test.mjs` |
| T11 | `remote-deploy::config` host-key pin + plaintext secret refuse; Desktop `RemoteDeployPanel` + project `resources` AssociationMappingPanel | `cargo test -p wpmmcc-remote-deploy t11_` · `node --test apps/desktop/tests/t11RemoteRegistration.test.mjs` |
| T12 | lab Broker Direct SSH deploy+rollback (`verify-t12-lab-direct-ssh-compose`; prefers UI Staging lease → ticketless deploy; lab down → `--prefer-lease` mock auth-gate, not production); Owner Staging lease UI (`StagingLeaseBar` + `remote.lease.grant` UI-only) | `python3 scripts/verify-t12-lab-direct-ssh-compose.py --help` · `cargo test -p wpmmcc-protocol --lib -- t12_staging_lease` · `node --test apps/desktop/tests/t12StagingLeaseUi.test.mjs` |
| T14 | `env_contrast` + CLI/UI `env.contrast.build` (`SURFACES_UI_CLI`; Desktop `EnvContrastPanel`) | `cargo test -p wpmmcc-pm-engine env_contrast` · `cargo test -p wpmmcc-protocol t14_t15_cli_only` · `node --test apps/desktop/tests/envContrastPanel.test.mjs` |
| T15 | `managed_env` + CLI/UI `env.managed.bind\|unbind` (`require_stopped`∥`retain_running`; refuse `delete_volumes`; Desktop `ManagedEnvPanel` retain) | `cargo test -p wpmmcc-pm-engine managed_env` · `cargo test -p wpmmcc-protocol t14_t15_cli_only` · `node --test apps/desktop/tests/managedEnvPanel.test.mjs` |
| R11 | `asset.upsert` baseline: existing file missing/stale `expected_sha256` → `VersionConflict`; Overview conflict UI | `cargo test -p wpmmcc-core-bus --lib -- r11_asset_upsert_baseline` · `node --test apps/desktop/tests/r11AssetBaselineUi.test.mjs` |
| H05 | cloud-api acquire/CDN `wpmmcc-cloud-tpl-v2.1` (`is_official`+`owner_id`+`visibility`) + distinct official signing key (PUB-05) + client pin rotation list (PUB-06, no KMS) + CDN uid+nonce HMAC bind (PUB-09) + pre-body unpaid/quota/rate-limit reject (+ chunked no-CL; PUB-02-CHUNKED) + admin upload pre-body auth (quota intentionally skipped) + version ownership pre-body (PUB-02-OWN) + scan `spawn_blocking`/semaphores/`window_log_max`/per-entry stream (PUB-02-SCAN) + core-bus verify (v2.1→v2→v1 install-only) | `cargo test -p wpmmcc-cloud-api h05_` · `cargo test -p wpmmcc-cloud-api --lib -- pub05_` · `cargo test -p wpmmcc-cloud-api --lib -- pub06_` · `cargo test -p wpmmcc-cloud-api --lib -- pub02_chunked_` · `cargo test -p wpmmcc-core-bus h05_signature_v2` · `cargo test -p wpmmcc-core-bus pub06_official_pubkey` |
| H06 | `DigestPinPolicy` in `crates/runtime-mgr` (+ env-providers lock `policy`) — B8 镜像钉扎；docs/10 H06 注册表见 H06b | `cargo test -p wpmmcc-runtime-mgr t03_https_only_mirrors_and_digest_pinning` |
| H06b | `signed_registry` envelope `key_id`/`expires_at` + check-before-write (docs/10 / backlog H06) | `cargo test -p wpmmcc-runtime-mgr h06b_registry_envelope` |
| REG-02 | registry envelope `issued_at`/`sequence` + bundle `bundle_signature_b64`/`bundle_sequence` (fail-closed when present); ETag over sig/issued_at/sequence; `schema_version` dual-read default 1 | `cargo test -p wpmmcc-runtime-mgr --lib -- reg_02_` · `cargo test -p wpmmcc-cloud-api --lib -- reg_02_` |
| H07 | `redact_secrets` in `crates/env-providers` | `cargo test -p wpmmcc-env-providers h07_redact` |
| H08 | `validate_compose_least_privilege` in `crates/recipe-parser` | `cargo test -p wpmmcc-recipe-parser h08_least_privilege` |
| PERF-01 | cloud-api `stage_package_bytes` / `commit_staged_object` (publish temp object) | `cargo test -p wpmmcc-cloud-api perf01_` |
| PERF-02 | template list keyset `limit`/`cursor` + openapi + `idx_templates_list_keyset` + protocol/CLI/core-bus forward | `cargo test -p wpmmcc-cloud-api perf02_` · `cargo test -p wpmmcc-protocol --lib -- cloud_templates_list` · `cargo test -p wpmmcc-app-cli --bin wpmmcc-dev -- templates` · `cargo test -p wpmmcc-core-bus --lib -- beta1_cloud_templates_list` |
| PERF-03 | CSV grant set-based / chunked `spawn_blocking` (`CSV_GRANT_CHUNK_SIZE`) | `cargo test -p wpmmcc-cloud-api perf03_` |
| PERF-04 | core-bus stream download + CDN `ReaderStream` (no whole-file `fs::read`) | `cargo test -p wpmmcc-core-bus perf04_` |
| PERF-05 | import/instantiate/upgrade/adopt via `perf05_spawn_blocking` marker | `cargo test -p wpmmcc-core-bus --lib -- perf05_` · `cargo test -p wpmmcc-pm-engine perf06_` |
| PERF-06 | `create_upgrade_safety_checkpoint` incremental + full fallback | `cargo test -p wpmmcc-pm-engine perf06_` |
| STAB-04 | import `ProjectWriteLock` + empty-dir fallback checkpoint/rollback | `cargo test -p wpmmcc-pm-engine --lib -- stab04_` |
| STAB-07 | cloud install index write errors propagate (no swallow) | `cargo test -p wpmmcc-pm-engine --lib -- stab07_` |
| COMP-04 | Validation Bundle attest against original JSON bytes + known schema | `cargo test -p wpmmcc-protocol --lib -- comp04_` · `cargo test -p wpmmcc-cloud-api --lib -- lc_attestation_` |
| COMP-05 | openapi `primary_category` on list/publish/admin schemas | openapi.yaml `TemplateCatalogItem` / `PublishTemplateReq` |
| COMP-01-REMAIN | `TemplateManifest` / `TemplateLock` preserve unknown JSON via `extra_unknown_fields` (inspect+upgrade round-trip) | `cargo test -p wpmmcc-pm-engine --lib -- comp01_remain_` |
| AGT-01-REINDEX | core-bus reindex after write: no `let _ =` swallow; `PROJECT_INDEX_REINDEX_FAILED` warning or hard error | `cargo test -p wpmmcc-core-bus --lib -- agt01_reindex_` |
| PUB-02-CHUNKED | unauth/unpaid chunked upload (no Content-Length) pre-body reject; honest TCP stream limit documented | `cargo test -p wpmmcc-cloud-api --lib -- pub02_chunked_` |
| REG-03 | registry UUID stage + promote backup rollback; `reset_official_registry_state` (force sync) | `cargo test -p wpmmcc-runtime-mgr --lib -- reg_03_` · `h06b_registry` |
| PUB-09-TX | webhook nonce + grant same TX | `cargo test -p wpmmcc-cloud-api --lib -- pub09_tx_` |
| PUB-09-CDN | one-time CDN nonce + revoke invalidates TTL URLs | `cargo test -p wpmmcc-cloud-api --lib -- pub09_cdn_` · `h05_cdn_` |
| RUN-SEC | reject custom seccomp file / dangerous labels | `cargo test -p wpmmcc-recipe-parser --lib -- run_sec_` |

```bash
# 1. Rust workspace tests & zero-warning clippy (with unsafe_code = "forbid")
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# 2. MCP contract self-check (11 L0-L2 tools, 0 L3, stdio-first)
cargo run -p wpmmcc-app-mcp -- --self-check

# 3. Desktop TS bindings, unit tests & production build
pnpm export:bindings
pnpm --filter wpmmcc-desktop test
pnpm --filter wpmmcc-desktop build

# 4. Web Portal unit tests & production build
node --test apps/web-portal/tests/api.test.mjs
pnpm --filter wpmmcc-web-portal build

# 5. Static compliance, release signing/strip & license gates
python3 scripts/public-beta-go-nogo.py
python3 scripts/verify-release-signing.py --self-test
python3 scripts/verify-release-strip.py

# 6. Q01 evidence manifests (redaction gate)
python3 scripts/evidence_manifest.py check-dir docs/modular-workspace-evolution/evidence
```

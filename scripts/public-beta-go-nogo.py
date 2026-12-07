#!/usr/bin/env python3
"""Engineering Asset & Static Compliance Audit (NOT a Production Public Beta Sign-Off).

Maps the 10 DOC-11 static engineering asset checks, indexes the runnable local
dynamic/mock/adversarial verification suites (with optional `--evidence` ingestion),
and explicitly reports the external/production release blockers that local mocks
cannot verify.

Usage:
  python3 scripts/public-beta-go-nogo.py
  python3 scripts/public-beta-go-nogo.py --json --output /tmp/go-nogo.json
  python3 scripts/public-beta-go-nogo.py --evidence /path/to/dynamic-evidence.json --json
"""

from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import os
import pathlib
import plistlib
import re
import shutil
import subprocess
import sys
import tomllib
sys.dont_write_bytecode = True
from dataclasses import asdict, dataclass
from typing import Any


@dataclass
class CheckItem:
    name: str
    passed: bool
    detail: str
    status: str = ""
    promtool_verified: bool | None = None

    def __post_init__(self) -> None:
        if not self.status:
            self.status = "PASS" if self.passed else "FAIL"


@dataclass
class GateResult:
    gate_id: int
    key: str
    title: str
    status: str
    checks: list[CheckItem]


def _make_gate(gate_id: int, key: str, title: str, checks: list[CheckItem]) -> GateResult:
    status = "PASS" if all(c.passed for c in checks) else "FAIL"
    return GateResult(gate_id=gate_id, key=key, title=title, status=status, checks=checks)


def _read_text(path: pathlib.Path) -> str:
    return path.read_text(encoding="utf-8")


def _read_dir_rs(dir_path: pathlib.Path) -> dict[pathlib.Path, str]:
    out: dict[pathlib.Path, str] = {}
    if not dir_path.is_dir():
        return out
    for p in sorted(dir_path.rglob("*.rs")):
        out[p] = _read_text(p)
    return out


def _load_license_module(scripts_dir: pathlib.Path) -> Any:
    mod_path = scripts_dir / "generate-third-party-licenses.py"
    spec = importlib.util.spec_from_file_location("generate_third_party_licenses", mod_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {mod_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["generate_third_party_licenses"] = module
    spec.loader.exec_module(module)
    return module


DUMMY_SEQUENTIAL_UPDATER_PUBKEY = (
    "dW50cnVzdGVkIGNvbW1lbnQ6IHdwbW1jYy1kZXYgdXBkYXRlciBwdWJsaWMga2V5"
    "ClJXUUFBUUlEQkFVR0J3QUJBZ01FQlFZSENBa0tDd3dORGc4UUVSSVRGQlVXRnhnWkdoc2NIUjRm"
)


def _validate_minisign_pubkey_str(pubkey: str) -> tuple[bool, str]:
    trimmed = pubkey.strip()
    if not trimmed:
        return True, "empty (awaiting CI TAURI_UPDATER_PUBKEY injection)"
    if trimmed == DUMMY_SEQUENTIAL_UPDATER_PUBKEY:
        return False, "forbidden dummy sequential test pubkey detected"
    try:
        outer = base64.b64decode(trimmed, validate=True).decode("utf-8")
        lines = [ln.strip() for ln in outer.splitlines() if ln.strip()]
        if len(lines) < 2 or not lines[0].startswith("untrusted comment:"):
            return False, "missing Minisign untrusted comment header"
        raw_key = base64.b64decode(lines[1], validate=True)
        if len(raw_key) != 42 or raw_key[:2] not in (b"Ed", b"ED"):
            return False, "invalid 42-byte Minisign Ed25519 key payload"
        key_id = raw_key[2:10]
        pk = raw_key[10:42]
        if pk == bytes(range(32)) or key_id == bytes(range(8)):
            return False, "dummy sequential bytes detected in Minisign pubkey"
        if len(set(pk)) <= 1:
            return False, "uniform/all-zero Minisign pubkey rejected"
        return True, "valid non-dummy Minisign pubkey"
    except Exception as exc:
        return False, f"malformed Minisign pubkey: {exc}"


def check_gate_01_packaging_deeplinks(
    root: pathlib.Path, *, release_strict: bool = False
) -> GateResult:
    checks: list[CheckItem] = []
    tauri_dir = root / "apps" / "desktop" / "src-tauri"

    conf_path = tauri_dir / "tauri.conf.json"
    sign_script = root / "scripts" / "verify-release-signing.py"
    if conf_path.is_file():
        conf = json.loads(_read_text(conf_path))
        updater = conf.get("plugins", {}).get("updater", {})
        endpoints = updater.get("endpoints", [])
        pubkey = str(updater.get("pubkey") or "").strip()
        csp = conf.get("app", {}).get("security", {}).get("csp", "")
        pubkey_ok, pubkey_detail = _validate_minisign_pubkey_str(pubkey)
        effective_pub = pubkey
        if release_strict:
            if not effective_pub:
                effective_pub = (
                    os.environ.get("TAURI_UPDATER_PUBKEY", "").strip()
                    or os.environ.get("WPMMCC_RELEASE_PUBKEY", "").strip()
                )
            if effective_pub:
                pubkey_ok, pubkey_detail = _validate_minisign_pubkey_str(effective_pub)
            else:
                pubkey_ok = False
                pubkey_detail = "empty pubkey rejected under --release-strict"
            priv_env = os.environ.get("TAURI_SIGNING_PRIVATE_KEY", "").strip()
            if pubkey_ok and priv_env:
                if not sign_script.is_file():
                    pubkey_ok = False
                    pubkey_detail = f"missing {sign_script} for --release-strict keypair pairing"
                else:
                    pair_env = os.environ.copy()
                    pair_env["TAURI_UPDATER_PUBKEY"] = effective_pub
                    pair_proc = subprocess.run(
                        [sys.executable, str(sign_script), "--enforce-env"],
                        cwd=root,
                        env=pair_env,
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    if pair_proc.returncode == 0:
                        pubkey_detail = f"{pubkey_detail}; pairing={pair_proc.stdout.strip() or 'VERIFIED'}"
                    else:
                        pubkey_ok = False
                        err_msg = (pair_proc.stderr or pair_proc.stdout).strip()
                        pubkey_detail = f"keypair pairing FAILED under --release-strict: {err_msg}"
            elif pubkey_ok and not priv_env:
                pubkey_detail = f"{pubkey_detail}; keypair_pairing=SKIPPED_NO_PRIVATE_KEY_IN_ENV"
        checks.append(
            CheckItem(
                "tauri.conf.json updater artifacts, endpoints & non-dummy pubkey",
                bool(conf.get("bundle", {}).get("createUpdaterArtifacts"))
                and pubkey_ok
                and any("https://releases.wpmmcc.dev/" in ep for ep in endpoints),
                f"endpoints={endpoints}, pubkey_status={pubkey_detail}",
            )
        )
        checks.append(
            CheckItem(
                "tauri.conf.json hardened CSP",
                "default-src 'self'" in csp and "default-src *" not in csp,
                f"csp_len={len(csp)}",
            )
        )
    else:
        checks.append(CheckItem("tauri.conf.json exists", False, f"Missing {conf_path}"))

    if sign_script.is_file():
        sign_proc = subprocess.run(
            [sys.executable, str(sign_script), "--self-test"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=30,
        )
        first_line = (sign_proc.stdout.strip().splitlines() or [""])[0]
        checks.append(
            CheckItem(
                "scripts/verify-release-signing.py --self-test (Ed25519 + Minisign keypair pairing)",
                sign_proc.returncode == 0 and "VERIFY_RELEASE_SIGNING_SELF_TEST_OK" in sign_proc.stdout,
                first_line if sign_proc.returncode == 0 else (sign_proc.stderr.strip() or sign_proc.stdout.strip()),
            )
        )
    else:
        checks.append(
            CheckItem("scripts/verify-release-signing.py exists", False, f"Missing {sign_script}")
        )

    strip_script = root / "scripts" / "verify-release-strip.py"
    checks.append(
        CheckItem(
            "scripts/verify-release-strip.py executable release IPC strip verifier exists",
            strip_script.is_file() and os.access(strip_script, os.X_OK),
            str(strip_script.relative_to(root))
            if strip_script.is_file()
            else f"Missing {strip_script}",
        )
    )

    rel_conf_path = tauri_dir / "tauri.release.conf.json"
    if rel_conf_path.is_file():
        rel_txt = _read_text(rel_conf_path)
        rel_conf = json.loads(rel_txt)
        ext_bins = set(rel_conf.get("bundle", {}).get("externalBin", []))
        has_bins = {"binaries/wpmmcc-dev", "binaries/wpmmcc-dev-mcp"}.issubset(ext_bins)
        has_hooks = (
            rel_conf.get("bundle", {}).get("macOS", {}).get("infoPlist") == "Info.plist"
            and rel_conf.get("bundle", {}).get("windows", {}).get("nsis", {}).get("installerHooks")
            == "windows/hooks.nsh"
        )
        rel_pub = str(rel_conf.get("plugins", {}).get("updater", {}).get("pubkey") or "").strip()
        rel_pub_ok, _ = _validate_minisign_pubkey_str(rel_pub)
        no_dummy = DUMMY_SEQUENTIAL_UPDATER_PUBKEY not in rel_txt and rel_pub_ok
        checks.append(
            CheckItem(
                "tauri.release.conf.json sidecars, OS hooks & zero dummy keys",
                has_bins and has_hooks and no_dummy,
                f"externalBin={sorted(ext_bins)}, clean_signing={no_dummy}",
            )
        )
    else:
        checks.append(CheckItem("tauri.release.conf.json exists", False, f"Missing {rel_conf_path}"))

    plist_path = tauri_dir / "Info.plist"
    if plist_path.is_file():
        plist_data = plistlib.loads(plist_path.read_bytes())
        schemes: set[str] = set()
        for url_type in plist_data.get("CFBundleURLTypes", []):
            schemes.update(url_type.get("CFBundleURLSchemes", []))
        checks.append(
            CheckItem(
                "macOS Info.plist deeplink schemes",
                {"wpmmcc", "wpmmcc-dev"}.issubset(schemes),
                f"schemes={sorted(schemes)}",
            )
        )
    else:
        checks.append(CheckItem("macOS Info.plist exists", False, f"Missing {plist_path}"))

    nsis_path = tauri_dir / "windows" / "hooks.nsh"
    if nsis_path.is_file():
        nsis_text = _read_text(nsis_path)
        has_nsis = (
            'Software\\Classes\\wpmmcc"' in nsis_text
            and 'Software\\Classes\\wpmmcc-dev"' in nsis_text
            and "NSIS_HOOK_POSTINSTALL" in nsis_text
            and "NSIS_HOOK_PREUNINSTALL" in nsis_text
        )
        checks.append(
            CheckItem(
                "Windows NSIS HKCU deeplink hooks",
                has_nsis,
                str(nsis_path.relative_to(root)),
            )
        )
    else:
        checks.append(CheckItem("Windows hooks.nsh exists", False, f"Missing {nsis_path}"))

    stage_script = root / "scripts" / "stage-sidecars.py"
    if stage_script.is_file():
        proc = subprocess.run(
            [sys.executable, str(stage_script), "--dry-run", "--target", "x86_64-pc-windows-msvc"],
            cwd=root,
            capture_output=True,
            text=True,
        )
        ok_stage = proc.returncode == 0 and "wpmmcc-dev-x86_64-pc-windows-msvc.exe" in proc.stdout
        checks.append(
            CheckItem(
                "scripts/stage-sidecars.py dry-run",
                ok_stage,
                proc.stdout.strip() or proc.stderr.strip(),
            )
        )
    else:
        checks.append(CheckItem("scripts/stage-sidecars.py exists", False, f"Missing {stage_script}"))

    rel_wf = root / ".github" / "workflows" / "release-6platform.yml"
    if rel_wf.is_file():
        wf_text = _read_text(rel_wf)
        expected_targets = [
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
            "x86_64-apple-darwin",
            "aarch64-apple-darwin",
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
        ]
        missing = [t for t in expected_targets if t not in wf_text]
        tag_step_m = re.search(
            r"Build & Publish Tauri 2 Desktop Release Bundle \(tag push\).*?(?=\n\s*-\s*name:|\Z)",
            wf_text,
            re.S,
        )
        tag_step_body = tag_step_m.group(0) if tag_step_m else ""
        enforce_step_m = re.search(
            r"Enforce fail-closed release signing keys on tag builds.*?(?=\n\s*-\s*name:|\Z)",
            wf_text,
            re.S,
        )
        enforce_step_body = enforce_step_m.group(0) if enforce_step_m else ""
        has_fail_closed_guard = (
            "Enforce fail-closed release signing keys on tag builds" in wf_text
            and "scripts/verify-release-signing.py --self-test" in wf_text
            and "scripts/verify-release-signing.py --enforce-env" in enforce_step_body
            and "TAURI_SIGNING_PRIVATE_KEY" in enforce_step_body
            and "TAURI_SIGNING_PRIVATE_KEY_PASSWORD" in enforce_step_body
            and "TAURI_UPDATER_PUBKEY" in enforce_step_body
            and "<<" not in enforce_step_body
            and "scripts/verify-release-strip.py" in wf_text
            and "createUpdaterArtifacts" not in tag_step_body
        )
        checks.append(
            CheckItem(
                "6-platform release CI workflow, cross-OS signing pairing & strip gate",
                not missing and has_fail_closed_guard,
                "all 6 targets + cross-OS signing self-test/enforce-env (no Bash heredoc on Windows) + strip gate"
                if (not missing and has_fail_closed_guard)
                else f"missing={missing}, fail_closed_tag_signing={has_fail_closed_guard}",
            )
        )
    else:
        checks.append(CheckItem("release-6platform.yml exists", False, f"Missing {rel_wf}"))

    return _make_gate(
        1,
        "packaging_signing_deeplinks",
        "DOC-11 Gate 1: Cross-Platform Packaging, Sidecars, Signing & DeepLink Hooks",
        checks,
    )


def check_gate_02_free_tier_desktop_ux(root: pathlib.Path) -> GateResult:
    checks: list[CheckItem] = []

    i18n_path = root / "apps" / "desktop" / "src" / "i18n.tsx"
    if i18n_path.is_file():
        text = _read_text(i18n_path)
        zh_m = re.search(r"zh:\s*\{(.*?)\n  \},", text, re.S)
        en_m = re.search(r"en:\s*\{(.*?)\n  \},", text, re.S)
        if zh_m and en_m:
            zh_k = set(re.findall(r"^\s*([A-Za-z0-9_]+)\s*:", zh_m.group(1), re.M))
            en_k = set(re.findall(r"^\s*([A-Za-z0-9_]+)\s*:", en_m.group(1), re.M))
            parity_ok = zh_k == en_k and len(zh_k) >= 50
            detail = (
                f"keys={len(zh_k)}"
                if parity_ok
                else f"zh-en={sorted(zh_k - en_k)}, en-zh={sorted(en_k - zh_k)}"
            )
            checks.append(CheckItem("Desktop i18n.tsx ZH/EN key parity", parity_ok, detail))
        else:
            checks.append(CheckItem("Desktop i18n.tsx ZH/EN blocks", False, "Missing zh/en blocks"))
    else:
        checks.append(CheckItem("Desktop i18n.tsx exists", False, f"Missing {i18n_path}"))

    comp_dir = root / "apps" / "desktop" / "src" / "components"
    tmp_hits: list[str] = []
    if comp_dir.is_dir():
        for p in sorted(comp_dir.rglob("*.ts*")):
            txt = _read_text(p)
            for idx, line in enumerate(txt.splitlines(), start=1):
                if re.search(r"""['"`]/tmp/""", line):
                    tmp_hits.append(f"{p.name}:{idx}")
        checks.append(
            CheckItem(
                "Zero hardcoded /tmp/ defaults in desktop components",
                len(tmp_hits) == 0,
                "0 hits" if not tmp_hits else f"hits={tmp_hits}",
            )
        )
    else:
        checks.append(CheckItem("Desktop components directory exists", False, f"Missing {comp_dir}"))

    mirrors_path = root / "registry" / "mirrors.json"
    adapters_path = root / "registry" / "agent-adapters.json"
    cap_catalog_path = root / "registry" / "capability-catalog.json"
    mirrors_raw = _read_text(mirrors_path) if mirrors_path.is_file() else ""
    mirrors_data = json.loads(mirrors_raw) if mirrors_raw else {}
    catalog = mirrors_data.get("catalog", []) if isinstance(mirrors_data, dict) else []
    mirrors_ok = mirrors_path.is_file() and len(catalog) >= 4
    adapters_ok = adapters_path.is_file() and len(json.loads(_read_text(adapters_path)).get("adapters", [])) >= 4
    checks.append(
        CheckItem(
            "Official runtime mirrors & agent adapters registry",
            mirrors_ok and adapters_ok,
            f"mirrors_ok={mirrors_ok}, adapters_ok={adapters_ok}",
        )
    )

    cap_data = json.loads(_read_text(cap_catalog_path)) if cap_catalog_path.is_file() else {}
    cap_items = cap_data.get("capabilities", []) if isinstance(cap_data, dict) else []
    latest_tag_imgs: list[str] = []
    unpinned_imgs: list[str] = []
    for cap in cap_items:
        img = str(cap.get("image") or "").strip()
        if not img:
            continue
        last_seg = img.rsplit("/", 1)[-1]
        if img.endswith(":latest") or last_seg == "latest":
            latest_tag_imgs.append(f"{cap.get('capability_id')}:{img}")
        elif ":" not in last_seg and "@" not in img:
            unpinned_imgs.append(f"{cap.get('capability_id')}:{img}")
    mirrors_lower = mirrors_raw.lower()
    closed_engine_bundle = any(
        bad in mirrors_lower
        for bad in ("desktop.docker.com", "orbstack.dev", "docker-desktop")
    )
    checks.append(
        CheckItem(
            "Capability catalog zero-:latest pinning & zero closed-source engine bundling",
            len(cap_items) >= 30 and not latest_tag_imgs and not unpinned_imgs and not closed_engine_bundle,
            (
                f"capabilities={len(cap_items)}, latest_hits={latest_tag_imgs}, "
                f"unpinned={unpinned_imgs}, closed_engine_bundle={closed_engine_bundle}"
            ),
        )
    )

    layers = mirrors_data.get("layers", {}) if isinstance(mirrors_data, dict) else {}
    containers = layers.get("containers", {}) if isinstance(layers, dict) else {}
    prefix_mirrors_cn = containers.get("prefix_mirrors_cn", {}) if isinstance(containers, dict) else {}
    registries_cn = containers.get("registries_cn", []) if isinstance(containers, dict) else []
    pm_cn = (layers.get("package_managers") or {}).get("cn", {}) if isinstance(layers, dict) else {}
    models_cn = (layers.get("models") or {}).get("cn", {}) if isinstance(layers, dict) else {}

    required_prefix_hosts = {
        "ghcr.io",
        "mcr.microsoft.com",
        "lscr.io",
        "quay.io",
        "registry.k8s.io",
    }
    missing_prefixes = sorted(required_prefix_hosts - set(prefix_mirrors_cn.keys()))
    required_pm_keys = {
        "NPM_CONFIG_REGISTRY",
        "PIP_INDEX_URL",
        "UV_INDEX_URL",
        "UV_PYTHON_INSTALL_MIRROR",
        "GOPROXY",
        "MISE_NODE_MIRROR_URL",
        "CARGO_REGISTRIES_CRATES_IO_INDEX",
        "RUSTUP_DIST_SERVER",
        "COMPOSER_MIRROR_URL",
        "NUGET_MIRROR_URL",
        "PIXI_CONDA_FORGE_MIRROR",
    }
    missing_pm_keys = sorted(required_pm_keys - set(pm_cn.keys()))
    missing_model_keys = sorted({"HF_ENDPOINT", "MODELSCOPE_MIRROR"} - set(models_cn.keys()))
    public_docker_mirrors = [
        i for i, url in enumerate(registries_cn) if "docker.m.daocloud.io" in url or "docker.1ms.run" in url
    ]
    tencent_idx = next(
        (i for i, url in enumerate(registries_cn) if "mirror.ccs.tencentyun.com" in url),
        None,
    )
    registry_priority_ok = (
        len(public_docker_mirrors) >= 2
        and (tencent_idx is None or max(public_docker_mirrors) < tencent_idx)
    )
    weaviate_hits: list[str] = []
    for rel_path in (
        root / "registry" / "capability-catalog.json",
        root / "crates" / "pm-engine" / "src" / "official_templates_batch2.rs",
        root / "scripts" / "codegen" / "gen_official_templates_batch2.py",
    ):
        if rel_path.is_file() and "cr.weaviate.io" in _read_text(rel_path):
            weaviate_hits.append(str(rel_path.relative_to(root)))

    checks.append(
        CheckItem(
            "Multi-layer CN mirror coverage, public Docker Hub priority & zero cr.weaviate.io",
            not missing_prefixes
            and not missing_pm_keys
            and not missing_model_keys
            and registry_priority_ok
            and not weaviate_hits,
            (
                f"missing_prefixes={missing_prefixes}, missing_pm={missing_pm_keys}, "
                f"missing_models={missing_model_keys}, registry_priority_ok={registry_priority_ok}, "
                f"cr_weaviate_hits={weaviate_hits}"
            ),
        )
    )

    proto_path = root / "crates" / "protocol" / "src" / "lib.rs"
    bridge_path = root / "apps" / "desktop" / "src" / "services" / "bridge.ts"
    pure_read_parity_ok = False
    pure_read_detail = "missing protocol/bridge files"
    if proto_path.is_file() and bridge_path.is_file():
        proto_txt = _read_text(proto_path)
        bridge_txt = _read_text(bridge_path)
        desc_modes = {
            name: mode
            for name, body in re.findall(
                r"const\s+(DESC_[A-Z0-9_]+)\s*:\s*CommandDescriptor\s*=\s*desc\(([^;]+)\);",
                proto_txt,
            )
            for mode in re.findall(r"IdempotencyMode::(PureRead|IdempotentWithKey|NonIdempotent)", body)
        }
        impl_block = proto_txt.split("pub fn descriptor(&self)", 1)[-1].split("pub fn command_id(&self)", 1)[0]
        rust_pure_reads = {
            re.sub(r"(?<!^)(?=[A-Z])", "_", variant).lower()
            for variant, desc_name in re.findall(
                r"Self::([A-Za-z0-9_]+)(?:\s*\{[^}]*\})?\s*=>\s*&(DESC_[A-Z0-9_]+)",
                impl_block,
            )
            if desc_modes.get(desc_name) == "PureRead"
        }
        ts_match = re.search(
            r"const\s+PURE_READ_REQUEST_COMMANDS\s*=\s*new\s+Set<string>\(\[(.*?)\]\);",
            bridge_txt,
            re.DOTALL,
        )
        ts_pure_reads = set(re.findall(r'"([a-z0-9_]+)"', ts_match.group(1))) if ts_match else set()
        missing_in_ts = sorted(rust_pure_reads - ts_pure_reads)
        extra_in_ts = sorted(ts_pure_reads - rust_pure_reads)
        pure_read_parity_ok = bool(rust_pure_reads) and not missing_in_ts and not extra_in_ts
        pure_read_detail = (
            f"count={len(rust_pure_reads)}, missing_in_ts={missing_in_ts}, extra_in_ts={extra_in_ts}"
        )
    checks.append(
        CheckItem(
            "Protocol PureRead vs bridge.ts PURE_READ_REQUEST_COMMANDS strict parity",
            pure_read_parity_ok,
            pure_read_detail,
        )
    )

    sha256_re = re.compile(r"^[0-9a-fA-F]{64}$")
    managed_tools = [
        item
        for item in catalog
        if (item.get("install_kind") or item.get("install_strategy")) == "managed_archive"
    ]
    bad_sha_entries: list[str] = []
    verified_plat_count = 0
    for item in managed_tools:
        tool_id = item.get("tool_id", "<unknown>")
        platforms = item.get("platforms")
        if not isinstance(platforms, dict) or not platforms:
            bad_sha_entries.append(f"{tool_id}:missing_platforms")
            continue
        for plat_key, spec in platforms.items():
            sha = spec.get("sha256", "") if isinstance(spec, dict) else ""
            if not isinstance(sha, str) or not sha256_re.match(sha.strip()):
                bad_sha_entries.append(f"{tool_id}/{plat_key}")
            else:
                verified_plat_count += 1
    runtime_mgr_lib = root / "crates" / "runtime-mgr" / "src" / "lib.rs"
    unverified_hits = (
        _read_text(runtime_mgr_lib).count("download_unverified_with_resume")
        if runtime_mgr_lib.is_file()
        else -1
    )
    checks.append(
        CheckItem(
            "Runtime managed_archive per-platform 64-hex SHA256 & zero unverified downloader",
            len(managed_tools) >= 4 and not bad_sha_entries and unverified_hits == 0,
            (
                f"managed_tools={len(managed_tools)}, verified_platform_digests={verified_plat_count}, "
                f"download_unverified_with_resume_hits={unverified_hits}"
                if not bad_sha_entries and unverified_hits == 0
                else f"bad_sha={bad_sha_entries}, download_unverified_with_resume_hits={unverified_hits}"
            ),
        )
    )

    cloud_lib = root / "apps" / "cloud-api" / "src" / "lib.rs"
    free_ok = cloud_lib.is_file() and '"free_tier_requires_login": false' in _read_text(cloud_lib)
    checks.append(
        CheckItem(
            "Cloud /health declares free_tier_requires_login=false",
            free_ok,
            "verified in apps/cloud-api/src/lib.rs",
        )
    )

    r01_suite = root / "scripts" / "verify-fix-review-r01-17.py"
    plat6_suite = root / "scripts" / "verify-6platform-runner.py"
    beginner_suite = root / "scripts" / "verify-beginner-workflow-e2e.py"
    checks.append(
        CheckItem(
            "R-01..R-17 adversarial, 6-platform cross-OS & beginner workflow E2E suites exist",
            r01_suite.is_file() and plat6_suite.is_file() and beginner_suite.is_file(),
            (
                f"verify-fix-review-r01-17.py={r01_suite.is_file()}, "
                f"verify-6platform-runner.py={plat6_suite.is_file()}, "
                f"verify-beginner-workflow-e2e.py={beginner_suite.is_file()}"
            ),
        )
    )

    return _make_gate(
        2,
        "free_tier_offline_e2e",
        "DOC-11 Gate 2: Free-Tier Offline/No-Login UX, i18n Parity & Zero /tmp Defaults",
        checks,
    )


def check_gate_03_mcp_zero_l3_firewall(root: pathlib.Path) -> GateResult:
    checks: list[CheckItem] = []

    proto_path = root / "crates" / "protocol" / "src" / "lib.rs"
    mcp_path = root / "crates" / "app-mcp" / "src" / "main.rs"

    expected_tools = {
        "get_project_brief",
        "manage_spec",
        "request_user_decision",
        "env_control",
        "update_board_card",
        "submit_for_testing",
        "manage_issues",
        "sync_project_assets",
        "vcs_checkpoint",
        "prepare_release_artifacts",
        "manage_operation",
    }
    forbidden_keywords = (
        "freeze",
        "secret",
        "trigger",
        "export",
        "delete",
        "restore",
        "verify",
        "complete",
        "install",
        "uninstall",
    )

    if proto_path.is_file():
        proto_text = _read_text(proto_path)
        block_m = re.search(
            r"pub const ALL_COMMAND_DESCRIPTORS:\s*&\[CommandDescriptor\]\s*=\s*&\[(.*?)\];",
            proto_text,
            re.S,
        )
        if block_m:
            desc_defs = {
                name: (cid, perm, mcp)
                for name, cid, perm, _, mcp in re.findall(
                    r'const\s+(DESC_[A-Z0-9_]+)\s*:\s*CommandDescriptor\s*=\s*desc\(\s*"([^"]+)",\s*PermissionLevel::(\w+),\s*(None|Some\("([^"]+)"\))',
                    proto_text,
                )
            }
            inline_entries = [
                (cid, perm, mcp)
                for cid, perm, _, mcp in re.findall(
                    r'CommandDescriptor\s*\{\s*command_id:\s*"([^"]+)",\s*permission:\s*PermissionLevel::(\w+),\s*mcp_tool_name:\s*(None|Some\("([^"]+)"\))',
                    block_m.group(1),
                )
            ]
            const_refs = re.findall(r"\b(DESC_[A-Z0-9_]+)\b", block_m.group(1))
            entries = (
                [desc_defs[ref] for ref in const_refs if ref in desc_defs]
                + inline_entries
            )
            missing_refs = [ref for ref in const_refs if ref not in desc_defs]
            l3_with_mcp = [cid for cid, perm, mcp in entries if perm == "L3HumanOnly" and mcp]
            proto_tools = {mcp for _, _, mcp in entries if mcp}
            checklist_l3 = any(
                cid == "board.checklist.toggle" and perm == "L3HumanOnly" and not mcp
                for cid, perm, mcp in entries
            )
            mcp_contract_m = re.search(
                r'pub const MCP_CONTRACT_VERSION:\s*&str\s*=\s*"([^"]+)";',
                proto_text,
            )
            mcp_contract_ver = mcp_contract_m.group(1) if mcp_contract_m else None
            checks.append(
                CheckItem(
                    "Protocol ALL_COMMAND_DESCRIPTORS zero L3 MCP exposure, contract v2.1 & P4 L3 checklist toggle",
                    len(entries) >= 30
                    and not missing_refs
                    and len(l3_with_mcp) == 0
                    and proto_tools == expected_tools
                    and mcp_contract_ver == "2.1"
                    and checklist_l3,
                    f"descriptors={len(entries)}, missing_refs={len(missing_refs)}, l3_exposed={len(l3_with_mcp)}, mcp_tools={len(proto_tools)}, mcp_contract_version={mcp_contract_ver}, checklist_l3={checklist_l3}",
                )
            )
        else:
            checks.append(CheckItem("ALL_COMMAND_DESCRIPTORS found", False, "Unable to parse array"))
    else:
        checks.append(CheckItem("crates/protocol/src/lib.rs exists", False, f"Missing {proto_path}"))

    if mcp_path.is_file():
        mcp_text = _read_text(mcp_path)
        tool_fns = re.findall(
            r"#\[tool\([^\]]*\)\]\s*async fn\s+([a-zA-Z0-9_]+)\s*\(",
            mcp_text,
            re.S,
        )
        tool_set = set(tool_fns)
        bad_kw = [t for t in tool_fns if any(kw in t for kw in forbidden_keywords)]
        checks.append(
            CheckItem(
                "MCP server registers strictly 11 L0-L2 tools",
                len(tool_fns) == 11 and tool_set == expected_tools and not bad_kw,
                f"registered={len(tool_fns)}, bad_keywords={bad_kw}",
            )
        )
    else:
        checks.append(CheckItem("crates/app-mcp/src/main.rs exists", False, f"Missing {mcp_path}"))

    confirm_modal = root / "apps" / "desktop" / "src" / "components" / "ConfirmL3Modal.tsx"
    checks.append(
        CheckItem(
            "Desktop ConfirmL3Modal human confirmation component exists",
            confirm_modal.is_file(),
            str(confirm_modal.relative_to(root)),
        )
    )

    cli_main = root / "crates" / "app-cli" / "src" / "main.rs"
    if cli_main.is_file():
        cli_txt = _read_text(cli_main)
        no_pty_l3 = "prompt_interactive_l3_confirmation" not in cli_txt
        checks.append(
            CheckItem(
                "R-01: CLI zero interactive PTY L3 confirmation bypass",
                no_pty_l3,
                "prompt_interactive_l3_confirmation removed from crates/app-cli/src/main.rs"
                if no_pty_l3
                else "FOUND forbidden prompt_interactive_l3_confirmation in crates/app-cli/src/main.rs",
            )
        )
    else:
        checks.append(CheckItem("crates/app-cli/src/main.rs exists", False, f"Missing {cli_main}"))

    # Secret-Broker remote deploy (Q26–Q29): allowed in-kernel, never as MCP L3.
    if proto_path.is_file():
        proto_text = _read_text(proto_path)
        remote_cmds = re.findall(
            r'CommandId::Remote[A-Za-z]+|"remote\.[a-z_.]+"',
            proto_text,
        )
        remote_l3_mcp = re.findall(
            r'DESC_REMOTE_[A-Z0-9_]+\s*=\s*desc\([^)]*PermissionLevel::L3HumanOnly[^)]*Some\(',
            proto_text,
            re.S,
        )
        checks.append(
            CheckItem(
                "Remote commands never expose L3 via MCP surfaces",
                len(remote_l3_mcp) == 0,
                f"remote_refs≈{len(remote_cmds)}, forbidden_l3_mcp_desc={len(remote_l3_mcp)}",
            )
        )
    agents_md = root / "AGENTS.md"
    if agents_md.is_file():
        agents_txt = _read_text(agents_md)
        checks.append(
            CheckItem(
                "AGENTS.md allows Secret-Broker remote (not blanket russh ban)",
                "Secret-Broker" in agents_txt or "Secret-Brokered" in agents_txt,
                "Q26–Q29 wording present in AGENTS.md",
            )
        )
        checks.append(
            CheckItem(
                "AGENTS.md still forbids release.trigger",
                "release.trigger" in agents_txt and "forbidden" in agents_txt.lower(),
                "release.trigger remains forbidden",
            )
        )
    lib_rs = root / "crates" / "pm-engine" / "src" / "lib.rs"
    if lib_rs.is_file():
        lib_txt = _read_text(lib_rs)
        checks.append(
            CheckItem(
                "tplpkg pack excludes remote-plan / remote-targets",
                "remote-plan.json" in lib_txt and "remote-targets.json" in lib_txt,
                "is_workspace_excluded lists remote-plan.json & remote-targets.json",
            )
        )

    return _make_gate(
        3,
        "mcp_11_tools_zero_l3_firewall",
        "DOC-11 Gate 3: 11 MCP Tools (Contract v2.1), Zero L3 Exposure & Human Confirmation Guard",
        checks,
    )


def check_gate_04_postgres_s3_and_dr(root: pathlib.Path) -> GateResult:
    checks: list[CheckItem] = []

    mig_01 = root / "apps" / "cloud-api" / "migrations" / "0001_initial_postgres.sql"
    core_tables = (
        "users",
        "sessions",
        "memberships",
        "relay_quotas",
        "billing_orders",
        "templates",
        "template_grants",
        "shared_projects",
    )
    if mig_01.is_file():
        sql1 = _read_text(mig_01)
        missing_t = [t for t in core_tables if f"CREATE TABLE IF NOT EXISTS {t}" not in sql1]
        has_pragma = "PRAGMA " in sql1.upper()
        checks.append(
            CheckItem(
                "0001_initial_postgres.sql core schema",
                not missing_t and not has_pragma,
                "all 8 core tables present" if not missing_t else f"missing={missing_t}",
            )
        )
    else:
        checks.append(CheckItem("0001_initial_postgres.sql exists", False, f"Missing {mig_01}"))

    mig_02 = root / "apps" / "cloud-api" / "migrations" / "0002_beta1_beta2_admin_audit.sql"
    if mig_02.is_file():
        sql2 = _read_text(mig_02)
        checks.append(
            CheckItem(
                "0002_beta1_beta2_admin_audit.sql defines admin_audit_logs",
                "admin_audit_logs" in sql2 and "PRAGMA " not in sql2.upper(),
                str(mig_02.relative_to(root)),
            )
        )
    else:
        checks.append(CheckItem("0002_beta1_beta2_admin_audit.sql exists", False, f"Missing {mig_02}"))

    mig_04 = root / "apps" / "cloud-api" / "migrations" / "0004_order_entitlement_batches.sql"
    if mig_04.is_file():
        sql4 = _read_text(mig_04)
        has_batches = (
            "CREATE TABLE IF NOT EXISTS membership_grants" in sql4
            and "CREATE TABLE IF NOT EXISTS quota_topup_batches" in sql4
            and "PRAGMA " not in sql4.upper()
        )
        checks.append(
            CheckItem(
                "0004_order_entitlement_batches.sql defines membership_grants & quota_topup_batches",
                has_batches,
                str(mig_04.relative_to(root)),
            )
        )
    else:
        checks.append(
            CheckItem("0004_order_entitlement_batches.sql exists", False, f"Missing {mig_04}")
        )

    mig_05 = (
        root / "apps" / "cloud-api" / "migrations" / "0005_currency_partial_refund_and_backfill.sql"
    )
    if mig_05.is_file():
        sql5 = _read_text(mig_05)
        has_05 = (
            "CREATE TABLE IF NOT EXISTS billing_refund_events" in sql5
            and "mgr_legacy_" in sql5
            and "bat_legacy_" in sql5
            and "PRAGMA " not in sql5.upper()
        )
        checks.append(
            CheckItem(
                "0005_currency_partial_refund_and_backfill.sql defines billing_refund_events & legacy backfill",
                has_05,
                str(mig_05.relative_to(root)),
            )
        )
    else:
        checks.append(
            CheckItem(
                "0005_currency_partial_refund_and_backfill.sql exists",
                False,
                f"Missing {mig_05}",
            )
        )

    mig_06 = (
        root / "apps" / "cloud-api" / "migrations" / "0006_legacy_order_links_currency_and_gdpr.sql"
    )
    if mig_06.is_file():
        sql6 = _read_text(mig_06)
        has_06 = (
            "SET currency = 'CNY'" in sql6
            and "mgr_legacy_" in sql6
            and "bat_legacy_" in sql6
            and "PRAGMA " not in sql6.upper()
        )
        checks.append(
            CheckItem(
                "0006_legacy_order_links_currency_and_gdpr.sql repairs legacy CNY currency & order_id links",
                has_06,
                str(mig_06.relative_to(root)),
            )
        )
    else:
        checks.append(
            CheckItem(
                "0006_legacy_order_links_currency_and_gdpr.sql exists",
                False,
                f"Missing {mig_06}",
            )
        )

    pg_store = root / "apps" / "cloud-api" / "src" / "pg_store.rs"
    storage_rs = root / "apps" / "cloud-api" / "src" / "storage.rs"
    pg_txt = _read_text(pg_store) if pg_store.is_file() else ""
    storage_txt = _read_text(storage_rs) if storage_rs.is_file() else ""

    mig_07 = (
        root / "apps" / "cloud-api" / "migrations" / "0007_billing_and_collab_hardening.sql"
    )
    if mig_07.is_file():
        sql7 = _read_text(mig_07)
        has_07 = (
            "stripe_cum:" in sql7
            and "mgr_legacy_%" in sql7
            and "shared_project_members" in sql7
            and "PRAGMA " not in sql7.upper()
            and "0007_billing_and_collab_hardening.sql" in pg_txt
            and "PG_MIGRATION_0007" in pg_txt
        )
        checks.append(
            CheckItem(
                "0007_billing_and_collab_hardening.sql exists & referenced in pg_store.rs",
                has_07,
                str(mig_07.relative_to(root)) + " (referenced in apps/cloud-api/src/pg_store.rs)"
                if has_07
                else f"sql_ok={'PRAGMA ' not in sql7.upper()}, pg_store_ref={'0007_billing_and_collab_hardening.sql' in pg_txt}",
            )
        )
    else:
        checks.append(
            CheckItem(
                "0007_billing_and_collab_hardening.sql exists",
                False,
                f"Missing {mig_07}",
            )
        )

    mig_08 = (
        root / "apps" / "cloud-api" / "migrations" / "0008_reconcile_legacy_refund_grants.sql"
    )
    if mig_08.is_file():
        sql8 = _read_text(mig_08)
        has_08 = (
            "mgr_legacy_%" in sql8
            and "bat_legacy_%" in sql8
            and "make_interval" in sql8
            and "PRAGMA " not in sql8.upper()
            and "0008_reconcile_legacy_refund_grants.sql" in pg_txt
            and "PG_MIGRATION_0008" in pg_txt
        )
        checks.append(
            CheckItem(
                "0008_reconcile_legacy_refund_grants.sql exists & referenced in pg_store.rs",
                has_08,
                str(mig_08.relative_to(root)) + " (referenced in apps/cloud-api/src/pg_store.rs)"
                if has_08
                else f"sql_ok={'PRAGMA ' not in sql8.upper()}, pg_store_ref={'0008_reconcile_legacy_refund_grants.sql' in pg_txt}",
            )
        )
    else:
        checks.append(
            CheckItem(
                "0008_reconcile_legacy_refund_grants.sql exists",
                False,
                f"Missing {mig_08}",
            )
        )

    mig_09 = root / "apps" / "cloud-api" / "migrations" / "0009_refund_attempt_id.sql"
    if mig_09.is_file():
        sql9 = _read_text(mig_09)
        has_09 = (
            "refund_attempt_id" in sql9
            and "PRAGMA " not in sql9.upper()
            and "0009_refund_attempt_id.sql" in pg_txt
            and "PG_MIGRATION_0009" in pg_txt
        )
        checks.append(
            CheckItem(
                "0009_refund_attempt_id.sql exists & referenced in pg_store.rs",
                has_09,
                str(mig_09.relative_to(root)) + " (referenced in apps/cloud-api/src/pg_store.rs)"
                if has_09
                else f"sql_ok={'refund_attempt_id' in sql9 and 'PRAGMA ' not in sql9.upper()}, pg_store_ref={'0009_refund_attempt_id.sql' in pg_txt and 'PG_MIGRATION_0009' in pg_txt}",
            )
        )
    else:
        checks.append(
            CheckItem(
                "0009_refund_attempt_id.sql exists",
                False,
                f"Missing {mig_09}",
            )
        )

    mig_12 = root / "apps" / "cloud-api" / "migrations" / "0012_relay_reservation_instance_claim.sql"
    if mig_12.is_file():
        sql12 = _read_text(mig_12)
        has_12 = (
            "claimed_instance_id" in sql12
            and "PRAGMA " not in sql12.upper()
            and "0012_relay_reservation_instance_claim.sql" in pg_txt
            and "PG_MIGRATION_0012" in pg_txt
        )
        checks.append(
            CheckItem(
                "0012_relay_reservation_instance_claim.sql exists & referenced in pg_store.rs",
                has_12,
                str(mig_12.relative_to(root)) + " (referenced in apps/cloud-api/src/pg_store.rs)"
                if has_12
                else f"sql_ok={'claimed_instance_id' in sql12 and 'PRAGMA ' not in sql12.upper()}, pg_store_ref={'0012_relay_reservation_instance_claim.sql' in pg_txt and 'PG_MIGRATION_0012' in pg_txt}",
            )
        )
    else:
        checks.append(
            CheckItem(
                "0012_relay_reservation_instance_claim.sql exists",
                False,
                f"Missing {mig_12}",
            )
        )

    checks.append(
        CheckItem(
            "PostgreSQL sqlx store (pg_advisory_xact_lock) & S3/R2 SigV4 object store",
            pg_store.is_file()
            and "PgPool" in pg_txt
            and "pg_advisory_xact_lock" in pg_txt
            and storage_rs.is_file()
            and "S3Compatible" in storage_txt
            and "presign_get_url" in storage_txt,
            f"pg_store.rs (advisory_locks={pg_txt.count('pg_advisory_xact_lock')}) + storage.rs verified",
        )
    )

    backup_sh = root / "scripts" / "backup-postgres.sh"
    drill_sh = root / "scripts" / "restore-drill.sh"
    scripts_ok = True
    script_notes: list[str] = []
    for sh in (backup_sh, drill_sh):
        if not sh.is_file():
            scripts_ok = False
            script_notes.append(f"missing {sh.name}")
            continue
        if not os.access(sh, os.X_OK):
            scripts_ok = False
            script_notes.append(f"not executable: {sh.name}")
        syn = subprocess.run(["bash", "-n", str(sh)], capture_output=True, text=True)
        if syn.returncode != 0:
            scripts_ok = False
            script_notes.append(f"bash -n failed for {sh.name}: {syn.stderr.strip()}")
    if drill_sh.is_file():
        drill_txt = _read_text(drill_sh)
        expected_drill_tables = (
            *core_tables,
            "admin_audit_logs",
            "membership_grants",
            "quota_topup_batches",
            "billing_refund_events",
        )
        missing_drill = [t for t in expected_drill_tables if t not in drill_txt]
        if missing_drill:
            scripts_ok = False
            script_notes.append(f"restore-drill missing tables: {missing_drill}")
    checks.append(
        CheckItem(
            "PostgreSQL backup & restore drill scripts",
            scripts_ok,
            "bash -n & 12-table assertions OK" if scripts_ok else "; ".join(script_notes),
        )
    )

    compose_path = root / "deploy" / "docker-compose.prod.yml"
    if compose_path.is_file():
        comp_txt = _read_text(compose_path)
        required_services = ("postgres:", "cloud-api:", "relay-server:", "caddy:", "prometheus:", "grafana:")
        missing_svc = [s.rstrip(":") for s in required_services if s not in comp_txt]
        has_pg16 = "postgres:16-alpine" in comp_txt
        checks.append(
            CheckItem(
                "deploy/docker-compose.prod.yml production stack",
                not missing_svc and has_pg16,
                "all 6 services + postgres:16-alpine" if not missing_svc else f"missing={missing_svc}",
            )
        )
    else:
        checks.append(CheckItem("deploy/docker-compose.prod.yml exists", False, f"Missing {compose_path}"))

    runbook_path = root / "docs" / "ops-dr-runbook.md"
    if runbook_path.is_file():
        rb_txt = _read_text(runbook_path)
        rb_ok = all(
            tok in rb_txt
            for tok in ("RPO", "RTO", "backup-postgres.sh", "restore-drill.sh", "alerts.yml")
        )
        checks.append(
            CheckItem(
                "docs/ops-dr-runbook.md documents RPO/RTO, backup/restore drills & alerts",
                rb_ok,
                "docs/ops-dr-runbook.md verified" if rb_ok else "missing required DR sections",
            )
        )
    else:
        checks.append(CheckItem("docs/ops-dr-runbook.md exists", False, f"Missing {runbook_path}"))

    return _make_gate(
        4,
        "cloud_postgres_s3_and_dr",
        "DOC-11 Gate 4: Production PostgreSQL, S3/R2 Storage & Backup/Restore Drills",
        checks,
    )


def check_gate_05_billing_and_refunds(root: pathlib.Path) -> GateResult:
    checks: list[CheckItem] = []
    billing_rs = root / "apps" / "cloud-api" / "src" / "billing.rs"
    providers_rs = root / "apps" / "cloud-api" / "src" / "payment_providers.rs"

    if billing_rs.is_file():
        b_txt = _read_text(billing_rs)
        billing_ok = all(
            sym in b_txt
            for sym in ("pub async fn checkout", "pub async fn billing_webhook", "apply_paid_order_settlement", "apply_order_refund")
        )
        checks.append(
            CheckItem(
                "Cloud billing checkout, settlement & refund ledger",
                billing_ok,
                "checkout + settlement + refund verified",
            )
        )
    else:
        checks.append(CheckItem("billing.rs exists", False, f"Missing {billing_rs}"))

    if providers_rs.is_file():
        p_txt = _read_text(providers_rs)
        required_tokens = (
            "Stripe-Signature",
            "RSA2",
            "RSA_PKCS1_2048_8192_SHA256",
            "Wechatpay-Signature",
            "AEAD_AES_256_GCM",
        )
        missing_tokens = [tok for tok in required_tokens if tok not in p_txt]
        checks.append(
            CheckItem(
                "Official Stripe-Signature, Alipay RSA2 & WeChat Pay v3 RSA2048/AEAD_AES_256_GCM verification",
                not missing_tokens,
                "Stripe + Alipay RSA2 + WeChat Pay v3 RSA2048/AES-256-GCM verified"
                if not missing_tokens
                else f"missing={missing_tokens}",
            )
        )
        alipay_plain_ok = '"text/plain; charset=utf-8"' in p_txt and '"success"' in p_txt
        b_txt_cny = _read_text(billing_rs) if billing_rs.is_file() else ""
        cny_pricing_ok = (
            "PRICE_MEMBERSHIP_CNY_FEN" in b_txt_cny
            and "PRICE_TOPUP_1TB_CNY_FEN" in b_txt_cny
            and '"CNY"' in b_txt_cny
        )
        checks.append(
            CheckItem(
                "R-13 & R-14: Separated USD/CNY pricing & Alipay raw text/plain 'success' ACK",
                alipay_plain_ok and cny_pricing_ok,
                f"alipay_text_plain_success={alipay_plain_ok}, cny_pricing={cny_pricing_ok}",
            )
        )
    else:
        checks.append(CheckItem("payment_providers.rs exists", False, f"Missing {providers_rs}"))

    env_ex = root / "deploy" / ".env.prod.example"
    if env_ex.is_file():
        env_txt = _read_text(env_ex)
        checks.append(
            CheckItem(
                "deploy/.env.prod.example documents billing secrets",
                "WPMMCC_BILLING_HMAC_SECRET=" in env_txt and "STRIPE_SECRET_KEY=" in env_txt,
                "billing env vars documented",
            )
        )
    else:
        checks.append(CheckItem("deploy/.env.prod.example exists", False, f"Missing {env_ex}"))

    return _make_gate(
        5,
        "commercial_billing_webhooks",
        "DOC-11 Gate 5: Commercial Billing, Multi-Provider Webhooks & Refund Consistency",
        checks,
    )


_PROM_DURATION_RE = re.compile(r"^(?:\d+(?:ms|y|w|d|h|m|s))+$")
_PROM_LABEL_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
_PROM_ALERT_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_PROM_RANGE_FUNCS = frozenset(
    {
        "rate",
        "irate",
        "increase",
        "delta",
        "idelta",
        "changes",
        "resets",
        "deriv",
        "predict_linear",
        "avg_over_time",
        "min_over_time",
        "max_over_time",
        "sum_over_time",
        "count_over_time",
        "quantile_over_time",
        "stddev_over_time",
        "stdvar_over_time",
        "last_over_time",
        "present_over_time",
    }
)
_PROM_ZERO_ARG_FUNCS = frozenset({"time", "pi"})
_PROM_BINOP_KEYWORDS = frozenset({"and", "or", "unless", "atan2"})
_PROM_MODIFIER_KEYWORDS = frozenset(
    {"by", "without", "on", "ignoring", "group_left", "group_right", "bool", "offset"}
)
_PROM_COMP_OPS = frozenset({"==", "!=", "<=", ">=", "<", ">"})
_PROM_BIN_OPS = frozenset({"+", "-", "*", "/", "%", "^", "==", "!=", "<=", ">=", "<", ">"})
_PROM_MATCH_OPS = frozenset({"=", "!=", "=~", "!~"})


def _unquote_yaml_scalar(raw: str) -> tuple[bool, str]:
    s = raw.strip()
    if not s:
        return True, ""
    if s.startswith('"'):
        if len(s) < 2 or not s.endswith('"'):
            return False, "unterminated double-quoted YAML scalar"
        try:
            val = json.loads(s)
        except Exception as exc:
            return False, f"invalid double-quoted YAML scalar: {exc}"
        if not isinstance(val, str):
            return False, "expected string scalar"
        return True, val
    if s.startswith("'"):
        if len(s) < 2 or not s.endswith("'"):
            return False, "unterminated single-quoted YAML scalar"
        return True, s[1:-1].replace("''", "'")
    # Strip trailing unquoted YAML comment (whitespace + #)
    in_dq = False
    in_sq = False
    for idx, ch in enumerate(s):
        if ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == "#" and not in_dq and not in_sq and idx > 0 and s[idx - 1].isspace():
            s = s[:idx].rstrip()
            break
    return True, s


def _tokenize_promql(expr: str) -> tuple[bool, list[tuple[str, str]] | str]:
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "#":
            while i < n and expr[i] != "\n":
                i += 1
            continue
        if ch in ('"', "'", "`"):
            quote = ch
            j = i + 1
            escaped = False
            closed = False
            while j < n:
                c = expr[j]
                if quote != "`" and escaped:
                    escaped = False
                    j += 1
                    continue
                if quote != "`" and c == "\\":
                    escaped = True
                    j += 1
                    continue
                if c == quote:
                    closed = True
                    j += 1
                    break
                j += 1
            if not closed:
                return False, f"unterminated string literal starting at col {i + 1}"
            tokens.append(("STRING", expr[i:j]))
            i = j
            continue
        if expr[i : i + 2] in ("==", "!=", "<=", ">=", "=~", "!~"):
            tokens.append(("OP", expr[i : i + 2]))
            i += 2
            continue
        if ch in "()[]{}":
            tokens.append((ch, ch))
            i += 1
            continue
        if ch in "+-*/%^<>=,:@":
            tokens.append(("OP", ch))
            i += 1
            continue
        if ch.isdigit() or (ch == "." and i + 1 < n and expr[i + 1].isdigit()):
            m = re.match(
                r"(?:0[xX][0-9a-fA-F]+|\d+(?:\.\d*)?(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?)(?:ms|[ywdhms])*",
                expr[i:],
            )
            if not m:
                return False, f"malformed numeric/duration literal at col {i + 1}"
            lit = m.group(0)
            tok_kind = "DURATION" if _PROM_DURATION_RE.match(lit) else "NUMBER"
            tokens.append((tok_kind, lit))
            i += len(lit)
            continue
        if ch.isalpha() or ch in "_:":
            m = re.match(r"[A-Za-z_:][A-Za-z0-9_:]*", expr[i:])
            assert m is not None
            word = m.group(0)
            lower = word.lower()
            if lower in _PROM_BINOP_KEYWORDS:
                tokens.append(("BINOP_KW", lower))
            elif lower in _PROM_MODIFIER_KEYWORDS:
                tokens.append(("MOD_KW", lower))
            else:
                tokens.append(("IDENT", word))
            i += len(word)
            continue
        return False, f"unexpected character {ch!r} at col {i + 1}"
    return True, tokens


def _validate_promql_tokens(tokens: list[tuple[str, str]], *, allow_empty: bool = False) -> tuple[bool, str]:
    if not tokens:
        return (True, "ok") if allow_empty else (False, "empty PromQL expression")

    # 1. Balanced delimiters stack check
    pairs = {")": "(", "]": "[", "}": "{"}
    stack: list[str] = []
    for kind, val in tokens:
        if kind in ("(", "[", "{"):
            stack.append(kind)
        elif kind in pairs:
            if not stack or stack[-1] != pairs[kind]:
                return False, f"unmatched closing '{val}'"
            stack.pop()
    if stack:
        return False, f"unclosed delimiter '{stack[-1]}'"

    # Reject bare string literal expression
    if len(tokens) == 1 and tokens[0][0] == "STRING":
        return False, "bare string literal is not a valid PromQL alert expression"

    # 2. Validate token flow and nested constructs recursively
    expect_operand = True
    i = 0
    n = len(tokens)
    while i < n:
        kind, val = tokens[i]

        if expect_operand:
            if kind == "OP" and val in ("+", "-"):
                i += 1
                continue
            if kind == "IDENT":
                # Check function call or metric selector
                if i + 1 < n and tokens[i + 1][0] == "(":
                    # Find matching ')'
                    depth = 0
                    j = i + 1
                    while j < n:
                        if tokens[j][0] == "(":
                            depth += 1
                        elif tokens[j][0] == ")":
                            depth -= 1
                            if depth == 0:
                                break
                        j += 1
                    inner = tokens[i + 2 : j]
                    if not inner:
                        if val.lower() not in _PROM_ZERO_ARG_FUNCS:
                            return False, f"empty argument list for function '{val}()'"
                    else:
                        # Split top-level comma args
                        args_toks: list[list[tuple[str, str]]] = []
                        cur: list[tuple[str, str]] = []
                        d = 0
                        for tk in inner:
                            if tk[0] in ("(", "[", "{"):
                                d += 1
                                cur.append(tk)
                            elif tk[0] in (")", "]", "}"):
                                d -= 1
                                cur.append(tk)
                            elif d == 0 and tk == ("OP", ","):
                                args_toks.append(cur)
                                cur = []
                            else:
                                cur.append(tk)
                        args_toks.append(cur)
                        for arg_idx, arg_list in enumerate(args_toks):
                            if not arg_list:
                                return False, f"empty argument #{arg_idx + 1} in '{val}(...)'"
                            ok_a, err_a = _validate_promql_tokens(arg_list)
                            if not ok_a:
                                return False, f"in '{val}(...)' arg #{arg_idx + 1}: {err_a}"
                        if val.lower() in _PROM_RANGE_FUNCS and not any(t[0] == "[" for t in inner):
                            return False, f"range function '{val}(...)' requires a range selector '[duration]'"
                    i = j + 1
                    expect_operand = False
                    continue
                i += 1
                expect_operand = False
                continue
            if kind == "NUMBER":
                i += 1
                expect_operand = False
                continue
            if kind == "{":
                # Label-only instant vector selector `{job="foo"}`
                j = i + 1
                while j < n and tokens[j][0] != "}":
                    j += 1
                ok_m, err_m = _validate_label_matchers(tokens[i + 1 : j], allow_empty=False)
                if not ok_m:
                    return False, err_m
                i = j + 1
                expect_operand = False
                continue
            if kind == "(":
                depth = 0
                j = i
                while j < n:
                    if tokens[j][0] == "(":
                        depth += 1
                    elif tokens[j][0] == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    j += 1
                inner = tokens[i + 1 : j]
                if not inner:
                    return False, "empty parentheses '()'"
                ok_sub, err_sub = _validate_promql_tokens(inner)
                if not ok_sub:
                    return False, err_sub
                i = j + 1
                expect_operand = False
                continue
            if kind == "MOD_KW" and val in ("by", "without"):
                # Prefix aggregation modifier: `sum by (job) (...)` handled after IDENT, invalid standalone
                return False, f"unexpected modifier '{val}' where operand expected"
            return False, f"expected PromQL operand, found '{val}'"

        else:
            # Post-operand: label selector `{...}`, range `[...]`, modifiers, or binary operator
            if kind == "{":
                j = i + 1
                while j < n and tokens[j][0] != "}":
                    j += 1
                ok_m, err_m = _validate_label_matchers(tokens[i + 1 : j], allow_empty=True)
                if not ok_m:
                    return False, err_m
                i = j + 1
                continue
            if kind == "[":
                j = i + 1
                while j < n and tokens[j][0] != "]":
                    j += 1
                ok_r, err_r = _validate_range_selector(tokens[i + 1 : j])
                if not ok_r:
                    return False, err_r
                i = j + 1
                continue
            if kind == "MOD_KW" and val == "offset":
                if i + 1 < n and tokens[i + 1] == ("OP", "-"):
                    i += 1
                if i + 1 >= n or tokens[i + 1][0] != "DURATION":
                    return False, "'offset' must be followed by a valid duration"
                i += 2
                continue
            if kind == "MOD_KW" and val in ("by", "without"):
                if i + 1 >= n or tokens[i + 1][0] != "(":
                    return False, f"'{val}' must be followed by '(label, ...)'"
                j = i + 2
                while j < n and tokens[j][0] != ")":
                    j += 1
                i = j + 1
                # Optional following aggregation call `sum by (x) (expr)`
                if i < n and tokens[i][0] == "(":
                    depth = 0
                    k = i
                    while k < n:
                        if tokens[k][0] == "(":
                            depth += 1
                        elif tokens[k][0] == ")":
                            depth -= 1
                            if depth == 0:
                                break
                        k += 1
                    ok_sub, err_sub = _validate_promql_tokens(tokens[i + 1 : k])
                    if not ok_sub:
                        return False, err_sub
                    i = k + 1
                continue
            if kind == "OP" and val == "@":
                if i + 1 >= n or tokens[i + 1][0] not in ("NUMBER", "IDENT"):
                    return False, "'@' modifier requires timestamp or start()/end()"
                i += 2
                if i + 1 < n and tokens[i][0] == "(" and tokens[i + 1][0] == ")":
                    i += 2
                continue
            if (kind == "OP" and val in _PROM_BIN_OPS) or kind == "BINOP_KW":
                is_comp = kind == "OP" and val in _PROM_COMP_OPS
                i += 1
                # Optional `bool` modifier after comparison op
                if is_comp and i < n and tokens[i] == ("MOD_KW", "bool"):
                    i += 1
                # Optional vector matching modifiers: on/ignoring/group_left/group_right
                while i < n and tokens[i][0] == "MOD_KW" and tokens[i][1] in (
                    "on",
                    "ignoring",
                    "group_left",
                    "group_right",
                ):
                    i += 1
                    if i < n and tokens[i][0] == "(":
                        j = i + 1
                        while j < n and tokens[j][0] != ")":
                            j += 1
                        i = j + 1
                expect_operand = True
                continue
            return False, f"unexpected token '{val}' after operand"

    if expect_operand:
        return False, f"dangling trailing operator '{tokens[-1][1]}'"
    return True, "ok"


def _validate_label_matchers(inner: list[tuple[str, str]], *, allow_empty: bool) -> tuple[bool, str]:
    if not inner:
        return (True, "ok") if allow_empty else (False, "empty label selector '{}'")
    items: list[list[tuple[str, str]]] = []
    cur: list[tuple[str, str]] = []
    for tk in inner:
        if tk == ("OP", ","):
            items.append(cur)
            cur = []
        else:
            cur.append(tk)
    if cur:
        items.append(cur)
    if not items:
        return False, "empty label matcher list"
    for idx, item in enumerate(items):
        if len(item) != 3:
            return False, f"malformed label matcher #{idx + 1} inside '{{...}}'"
        (k0, v0), (k1, v1), (k2, _v2) = item
        if k0 != "IDENT" or not _PROM_LABEL_NAME_RE.match(v0):
            return False, f"invalid label name '{v0}' in matcher"
        if k1 != "OP" or v1 not in _PROM_MATCH_OPS:
            return False, f"invalid label matcher operator '{v1}'"
        if k2 != "STRING":
            return False, f"label matcher value for '{v0}' must be a quoted string"
    return True, "ok"


def _validate_range_selector(inner: list[tuple[str, str]]) -> tuple[bool, str]:
    if not inner:
        return False, "empty range selector '[]'"
    if len(inner) == 1 and inner[0][0] == "DURATION":
        return True, "ok"
    # Subquery syntax: [5m:1m] or [5m:]
    if len(inner) == 2 and inner[0][0] == "DURATION" and inner[1] == ("OP", ":"):
        return True, "ok"
    if (
        len(inner) == 3
        and inner[0][0] == "DURATION"
        and inner[1] == ("OP", ":")
        and inner[2][0] == "DURATION"
    ):
        return True, "ok"
    return False, f"invalid range/subquery selector '[{''.join(v for _, v in inner)}]'"


def _validate_promql_expr(expr: str) -> tuple[bool, str]:
    ok_tok, tok_res = _tokenize_promql(expr)
    if not ok_tok:
        return False, str(tok_res)
    assert isinstance(tok_res, list)
    return _validate_promql_tokens(tok_res)


def _validate_prometheus_alerts_file(alerts_txt: str) -> tuple[bool, list[dict[str, Any]], list[str]]:
    """Structurally parse & validate Prometheus YAML alert rules and PromQL expressions."""
    errors: list[str] = []
    rules: list[dict[str, Any]] = []
    lines = alerts_txt.splitlines()

    for line_no, raw_line in enumerate(lines, start=1):
        if raw_line.startswith("\t") or re.match(r"^ +\t", raw_line):
            errors.append(f"line {line_no}: tab character in YAML indentation")

    has_groups = any(re.match(r"^groups:\s*(#.*)?$", ln) for ln in lines)
    has_rules_key = any(re.match(r"^\s+rules:\s*(#.*)?$", ln) for ln in lines)
    if not has_groups or not has_rules_key:
        errors.append("missing top-level 'groups:' or group 'rules:' section")
        return False, rules, errors

    cur_rule: dict[str, Any] | None = None
    cur_section: str | None = None  # "labels" | "annotations"
    cur_section_indent = -1
    i = 0
    while i < len(lines):
        raw_line = lines[i]
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        m_alert = re.match(r"^(\s*)-\s+alert:\s*(.*)$", raw_line)
        if m_alert:
            if cur_rule is not None:
                rules.append(cur_rule)
            ok_u, val_u = _unquote_yaml_scalar(m_alert.group(2))
            if not ok_u:
                errors.append(f"line {i + 1}: invalid alert name scalar ({val_u})")
                val_u = ""
            cur_rule = {
                "line": i + 1,
                "indent": len(m_alert.group(1)),
                "alert": val_u,
                "expr": None,
                "for": None,
                "labels": {},
                "annotations": {},
            }
            cur_section = None
            cur_section_indent = -1
            i += 1
            continue

        if cur_rule is not None:
            if cur_section in ("labels", "annotations") and indent > cur_section_indent:
                kv = re.match(r"^\s*([A-Za-z0-9_-]+)\s*:\s*(.*)$", raw_line)
                if kv:
                    k_name = kv.group(1)
                    ok_v, v_str = _unquote_yaml_scalar(kv.group(2))
                    if not ok_v:
                        errors.append(f"line {i + 1}: invalid {cur_section}.{k_name} scalar ({v_str})")
                    cur_rule[cur_section][k_name] = v_str
                else:
                    errors.append(f"line {i + 1}: malformed {cur_section} mapping entry")
                i += 1
                continue
            else:
                cur_section = None
                cur_section_indent = -1

            m_field = re.match(r"^\s*(expr|for|labels|annotations)\s*:\s*(.*)$", raw_line)
            if m_field:
                fname = m_field.group(1)
                frest = m_field.group(2).strip()
                if fname in ("labels", "annotations"):
                    cur_section = fname
                    cur_section_indent = indent
                    if frest and not frest.startswith("#"):
                        errors.append(f"line {i + 1}: expected block mapping under '{fname}:'")
                    i += 1
                    continue
                if fname == "expr" and frest in ("|", "|-", "|+", ">", ">-", ">+"):
                    block_lines: list[str] = []
                    j = i + 1
                    block_indent: int | None = None
                    while j < len(lines):
                        bl = lines[j]
                        if not bl.strip():
                            block_lines.append("")
                            j += 1
                            continue
                        bl_indent = len(bl) - len(bl.lstrip(" "))
                        if bl_indent <= indent:
                            break
                        if block_indent is None:
                            block_indent = bl_indent
                        block_lines.append(bl[block_indent:] if len(bl) >= block_indent else bl.lstrip())
                        j += 1
                    joiner = "\n" if frest.startswith("|") else " "
                    cur_rule["expr"] = joiner.join(block_lines).strip()
                    i = j
                    continue
                ok_v, v_str = _unquote_yaml_scalar(frest)
                if not ok_v:
                    errors.append(f"line {i + 1}: invalid '{fname}' scalar ({v_str})")
                    cur_rule[fname] = ""
                else:
                    cur_rule[fname] = v_str
                i += 1
                continue

        i += 1

    if cur_rule is not None:
        rules.append(cur_rule)

    if not rules:
        errors.append("no alert rules found in alerts.yml")
        return False, rules, errors

    for rule in rules:
        rname = str(rule.get("alert") or "").strip()
        rline = rule["line"]
        if not rname or not _PROM_ALERT_NAME_RE.match(rname):
            errors.append(f"line {rline}: invalid or empty alert name {rname!r}")
        expr_val = rule.get("expr")
        if expr_val is None or not str(expr_val).strip():
            errors.append(f"alert '{rname or f'line {rline}'}': missing or empty expr")
        else:
            ok_expr, err_expr = _validate_promql_expr(str(expr_val))
            if not ok_expr:
                errors.append(f"alert '{rname or f'line {rline}'}': invalid PromQL expr ({err_expr})")
        for_val = rule.get("for")
        if for_val is not None:
            if not str(for_val).strip() or not _PROM_DURATION_RE.match(str(for_val).strip()):
                errors.append(f"alert '{rname}': invalid duration for={for_val!r}")
        labels_map = rule.get("labels") or {}
        if not labels_map:
            errors.append(f"alert '{rname}': missing required labels mapping")
        else:
            for lk, lv in labels_map.items():
                if not _PROM_LABEL_NAME_RE.match(lk):
                    errors.append(f"alert '{rname}': invalid label name {lk!r}")
                if not str(lv).strip():
                    errors.append(f"alert '{rname}': empty label value for {lk!r}")

    return len(errors) == 0, rules, errors


def check_gate_06_relay_and_observability(
    root: pathlib.Path, *, release_strict: bool = False
) -> GateResult:
    checks: list[CheckItem] = []

    relay_dir = root / "apps" / "relay-server" / "src"
    relay_files = _read_dir_rs(relay_dir)
    relay_combined = "\n".join(relay_files.values())
    relay_ok = (
        (relay_dir / "limiter.rs").is_file()
        and (relay_dir / "metering.rs").is_file()
        and (relay_dir / "ticket.rs").is_file()
        and "10_000_000" in relay_combined
    )
    checks.append(
        CheckItem(
            "Relay 10 Mbps limiter, Ed25519 ticket & metering",
            relay_ok,
            "limiter + metering + ticket + 10 Mbps verified",
        )
    )

    store_txt = relay_files.get(relay_dir / "store.rs", "")
    outbox_and_ns_ok = (
        "relay_usage_outbox" in relay_combined
        and "CREATE TABLE IF NOT EXISTS relay_transfers" in store_txt
        and "PRIMARY KEY (shared_project_id, transfer_id)" in store_txt
        and "CREATE TABLE IF NOT EXISTS relay_chunks" in store_txt
        and "PRIMARY KEY (shared_project_id, transfer_id, chunk_index)" in store_txt
    )
    checks.append(
        CheckItem(
            "Relay durable relay_usage_outbox & project-namespaced relay_transfers/relay_chunks",
            outbox_and_ns_ok,
            "relay_usage_outbox + project-namespaced PKs verified"
            if outbox_and_ns_ok
            else "missing durable outbox or project-namespaced PK",
        )
    )

    for df_name, bin_name in (
        ("Dockerfile.cloud-api", "wpmmcc-cloud-api"),
        ("Dockerfile.relay-server", "wpmmcc-relay-server"),
    ):
        df_path = root / "deploy" / df_name
        if df_path.is_file():
            df_txt = _read_text(df_path)
            ok_df = (
                "rust:1-bookworm" in df_txt
                and "debian:bookworm-slim" in df_txt
                and "ca-certificates" in df_txt
                and "USER wpmmcc" in df_txt
                and bin_name in df_txt
                and "libssl" in df_txt
            )
            checks.append(
                CheckItem(
                    f"deploy/{df_name} non-root zero-OpenSSL container",
                    ok_df,
                    "multi-stage rustls non-root image verified",
                )
            )
        else:
            checks.append(CheckItem(f"deploy/{df_name} exists", False, f"Missing {df_path}"))

    prom_path = root / "deploy" / "prometheus.yml"
    if prom_path.is_file():
        prom_txt = _read_text(prom_path)
        prom_ok = (
            "15s" in prom_txt
            and "cloud-api:8787" in prom_txt
            and "relay-server:8788" in prom_txt
            and "/metrics" in prom_txt
            and "rule_files" in prom_txt
            and "alerts.yml" in prom_txt
        )
        checks.append(
            CheckItem(
                "deploy/prometheus.yml 15s scrape targets & alerts.yml rule_files",
                prom_ok,
                "cloud-api:8787 + relay-server:8788 /metrics + rule_files: [alerts.yml]",
            )
        )
    else:
        checks.append(CheckItem("deploy/prometheus.yml exists", False, f"Missing {prom_path}"))

    cloud_combined = "\n".join(_read_dir_rs(root / "apps" / "cloud-api" / "src").values())
    cloud_metrics = '"/metrics"' in cloud_combined
    relay_metrics = '"/metrics"' in relay_combined
    checks.append(
        CheckItem(
            "Cloud API & Relay Server expose /metrics endpoints",
            cloud_metrics and relay_metrics,
            f"cloud_api_metrics={cloud_metrics}, relay_server_metrics={relay_metrics}",
        )
    )

    alerts_path = root / "deploy" / "alerts.yml"
    compose_path = root / "deploy" / "docker-compose.prod.yml"
    compose_mounts_alerts = (
        compose_path.is_file()
        and "./alerts.yml:/etc/prometheus/alerts.yml" in _read_text(compose_path)
    )
    if alerts_path.is_file():
        alerts_txt = _read_text(alerts_path)
        required_alerts = (
            "WpmmccCloudApiDown",
            "WpmmccRelayServerDown",
            "WpmmccCloudApiHigh5xxRate",
            "WpmmccRelayUsageOutboxBacklog",
        )
        structural_ok, parsed_rules, structural_errors = _validate_prometheus_alerts_file(alerts_txt)
        parsed_alert_names = {str(r.get("alert") or "") for r in parsed_rules}
        missing_alerts = [a for a in required_alerts if a not in parsed_alert_names]
        emitted_metrics = set(
            re.findall(r"\b(wpmmcc_(?:cloud|relay)_[a-z0-9_]+)\b", cloud_combined + "\n" + relay_combined)
        )
        expr_combined = "\n".join(str(r.get("expr") or "") for r in parsed_rules)
        referenced_metrics = sorted(
            set(re.findall(r"\b(wpmmcc_(?:cloud|relay)_[a-z0-9_]+)\b", expr_combined))
        )
        unknown_metrics = [m for m in referenced_metrics if m not in emitted_metrics]

        base_ok = (
            structural_ok
            and not missing_alerts
            and not unknown_metrics
            and compose_mounts_alerts
        )

        promtool_bin = shutil.which("promtool")
        if promtool_bin:
            proc = subprocess.run(
                [promtool_bin, "check", "rules", str(alerts_path)],
                cwd=root,
                capture_output=True,
                text=True,
            )
            promtool_verified = proc.returncode == 0
            promtool_detail = (
                "promtool_verified=True, promtool=PASS"
                if promtool_verified
                else f"promtool_verified=False, promtool=FAIL({(proc.stderr or proc.stdout).strip()})"
            )
            alerts_ok = base_ok and promtool_verified
            check_status = "PASS" if alerts_ok else "FAIL"
        else:
            promtool_verified = False
            if not base_ok:
                alerts_ok = False
                check_status = "FAIL"
                promtool_detail = "promtool_verified=False, status=UNVERIFIED_WITHOUT_PROMTOOL"
            elif release_strict:
                alerts_ok = False
                check_status = "FAIL"
                promtool_detail = (
                    "promtool_verified=False, status=UNVERIFIED_WITHOUT_PROMTOOL "
                    "(hard FAIL under --release-strict: install promtool)"
                )
            else:
                alerts_ok = True
                check_status = "UNVERIFIED_WITHOUT_PROMTOOL"
                promtool_detail = "promtool_verified=False, status=UNVERIFIED_WITHOUT_PROMTOOL"

        checks.append(
            CheckItem(
                "deploy/alerts.yml Prometheus rule syntax, compose mount & /metrics parity",
                alerts_ok,
                (
                    f"rules={len(parsed_rules)}, structural_promql=PASS, "
                    f"referenced_metrics={len(referenced_metrics)}, unknown_metrics={unknown_metrics}, "
                    f"compose_mounted={compose_mounts_alerts}, {promtool_detail}"
                )
                if base_ok and alerts_ok
                else (
                    f"structural_promql={'PASS' if structural_ok else 'FAIL'}, "
                    f"structural_errors={structural_errors}, missing_alerts={missing_alerts}, "
                    f"unknown_metrics={unknown_metrics}, compose_mounted={compose_mounts_alerts}, {promtool_detail}"
                ),
                status=check_status,
                promtool_verified=promtool_verified,
            )
        )
    else:
        checks.append(
            CheckItem(
                "deploy/alerts.yml exists",
                False,
                f"Missing {alerts_path}",
                promtool_verified=False,
            )
        )

    return _make_gate(
        6,
        "relay_metering_and_observability",
        "DOC-11 Gate 6: Relay Metering, Production Dockerfiles & Prometheus Metrics",
        checks,
    )


def check_gate_07_template_security_and_cdn(root: pathlib.Path) -> GateResult:
    checks: list[CheckItem] = []

    scan_rs = root / "apps" / "cloud-api" / "src" / "template_scan.rs"
    tpl_rs = root / "apps" / "cloud-api" / "src" / "templates.rs"
    admin_rs = root / "apps" / "cloud-api" / "src" / "admin.rs"
    cloud_lib_rs = root / "apps" / "cloud-api" / "src" / "lib.rs"
    scan_ok = scan_rs.is_file() and "MAX_TPLPKG_BYTES" in _read_text(scan_rs)
    tpl_txt = _read_text(tpl_rs) if tpl_rs.is_file() else ""
    admin_txt = _read_text(admin_rs) if admin_rs.is_file() else ""
    cloud_lib_txt = _read_text(cloud_lib_rs) if cloud_lib_rs.is_file() else ""
    tpl_ok = (
        tpl_rs.is_file()
        and "admin_suspend_template" in tpl_txt
        and "cdn_download" in tpl_txt
    )
    checks.append(
        CheckItem(
            "Template .tplpkg security scanner & moderation hooks",
            scan_ok and tpl_ok,
            f"template_scan={scan_ok}, moderation_cdn={tpl_ok}",
        )
    )

    suspend_guard_ok = (
        'matches!(target.status.as_str(), "suspended" | "banned")' in tpl_txt
        and "status NOT IN ('suspended', 'banned')" in tpl_txt
        and "pub async fn unsuspend_template" in admin_txt
        and "/unsuspend" in cloud_lib_txt
    )
    checks.append(
        CheckItem(
            "Suspended template blocks author republish & admin exposes unsuspend route",
            suspend_guard_ok,
            "templates.rs publish guard + admin.rs unsuspend_template + /unsuspend route verified"
            if suspend_guard_ok
            else "missing suspended publish guard or admin unsuspend route",
        )
    )

    caddy_path = root / "deploy" / "Caddyfile.prod"
    if caddy_path.is_file():
        caddy_txt = _read_text(caddy_path)
        hosts = ("wpmmcc.dev", "api.wpmmcc.dev", "admin.wpmmcc.dev", "mirrors.wpmmcc.dev", "releases.wpmmcc.dev")
        missing_hosts = [h for h in hosts if h not in caddy_txt]
        sec_headers = ("Strict-Transport-Security", "X-Content-Type-Options", "Referrer-Policy")
        missing_hdrs = [h for h in sec_headers if h not in caddy_txt]
        has_cors_sha = "Access-Control-Allow-Origin" in caddy_txt and "Sha256" in caddy_txt
        blocks_metrics = "@metrics" in caddy_txt and "403" in caddy_txt
        strips_cf_ip = "header_up -CF-Connecting-IP" in caddy_txt
        checks.append(
            CheckItem(
                "deploy/Caddyfile.prod domains, security headers, CORS, /metrics & CF-Connecting-IP strip guard",
                not missing_hosts and not missing_hdrs and has_cors_sha and blocks_metrics and strips_cf_ip,
                f"missing_hosts={missing_hosts}, missing_headers={missing_hdrs}, cors_sha={has_cors_sha}, metrics_guard={blocks_metrics}, strip_cf_ip={strips_cf_ip}",
            )
        )
    else:
        checks.append(CheckItem("deploy/Caddyfile.prod exists", False, f"Missing {caddy_path}"))

    return _make_gate(
        7,
        "template_security_and_cdn",
        "DOC-11 Gate 7: Template Security Scan, Caddy Edge TLS, Mirrors & Releases",
        checks,
    )


def check_gate_08_admin_rbac_cors_ratelimit(root: pathlib.Path) -> GateResult:
    checks: list[CheckItem] = []

    cloud_dir = root / "apps" / "cloud-api" / "src"
    cloud_files = _read_dir_rs(cloud_dir)
    cloud_all = "\n".join(cloud_files.values())
    lib_txt = cloud_files.get(cloud_dir / "lib.rs", "")

    has_admin = "/v1/admin/" in cloud_all and (
        "admin_audit_logs" in cloud_all or "Admin" in cloud_all
    )
    checks.append(
        CheckItem(
            "Cloud API admin RBAC & audit endpoints",
            has_admin,
            f"has_admin_routes={has_admin}",
        )
    )

    has_totp = "WPMMCC_ADMIN_TOTP_SECRET" in cloud_all or "totp" in cloud_all.lower()
    checks.append(
        CheckItem(
            "Admin TOTP MFA support",
            has_totp,
            f"has_totp={has_totp}",
        )
    )

    build_router_m = re.search(r"pub fn build_router\b.*?\n\}", lib_txt, re.S)
    build_router_body = build_router_m.group(0) if build_router_m else lib_txt
    unconditional_permissive = ".layer(CorsLayer::permissive())" in build_router_body
    has_cors_allowlist = "WPMMCC_CORS_ORIGINS" in cloud_all and "allow_origin" in cloud_all.lower()
    checks.append(
        CheckItem(
            "Strict CORS allowlist (WPMMCC_CORS_ORIGINS)",
            has_cors_allowlist and not unconditional_permissive,
            f"has_allowlist={has_cors_allowlist}, unconditional_permissive={unconditional_permissive}",
        )
    )

    has_rate_limit = bool(re.search(r"(rate_limit|RateLimiter|RateLimit)", cloud_all))
    checks.append(
        CheckItem(
            "API rate limiter middleware",
            has_rate_limit,
            f"has_rate_limit={has_rate_limit}",
        )
    )

    env_ex = root / "deploy" / ".env.prod.example"
    env_txt = _read_text(env_ex) if env_ex.is_file() else ""
    env_admin_ok = all(
        k in env_txt
        for k in ("WPMMCC_ADMIN_SECRET=", "WPMMCC_ADMIN_TOTP_SECRET=", "WPMMCC_CORS_ORIGINS=")
    )
    checks.append(
        CheckItem(
            "deploy/.env.prod.example documents admin/TOTP/CORS vars",
            env_admin_ok,
            "admin/TOTP/CORS env vars documented" if env_admin_ok else "missing admin/TOTP/CORS vars",
        )
    )

    return _make_gate(
        8,
        "admin_rbac_cors_ratelimit_audit",
        "DOC-11 Gate 8: Admin RBAC/TOTP MFA, Strict CORS, Rate Limit & Audit Logs",
        checks,
    )


def check_gate_09_docs_and_licenses(root: pathlib.Path, lic_mod: Any) -> GateResult:
    checks: list[CheckItem] = []

    packages = lic_mod.collect_third_party_packages(root)
    audit = lic_mod.audit_packages(packages)
    lic_ok = not audit.openssl_violations and not audit.license_violations
    checks.append(
        CheckItem(
            "Cargo third-party zero-OpenSSL & zero-GPL audit",
            lic_ok,
            f"crates={len(packages)}, openssl={len(audit.openssl_violations)}, violations={len(audit.license_violations)}",
        )
    )

    lic_doc = root / "docs" / "THIRD_PARTY_LICENSES.md"
    if lic_doc.is_file():
        expected_md = lic_mod.render_markdown(audit)
        in_sync = _read_text(lic_doc) == expected_md
        checks.append(
            CheckItem(
                "docs/THIRD_PARTY_LICENSES.md present and synchronized",
                in_sync,
                f"bytes={lic_doc.stat().st_size}, in_sync={in_sync}",
            )
        )
    else:
        checks.append(CheckItem("docs/THIRD_PARTY_LICENSES.md exists", False, f"Missing {lic_doc}"))

    deny_path = root / "deny.toml"
    if deny_path.is_file():
        deny_txt = _read_text(deny_path)
        checks.append(
            CheckItem(
                "deny.toml bans openssl & openssl-sys",
                '"openssl"' in deny_txt and '"openssl-sys"' in deny_txt,
                "deny.toml verified",
            )
        )
    else:
        checks.append(CheckItem("deny.toml exists", False, f"Missing {deny_path}"))

    docs_dir = root / "docs"
    numbered = sorted(f for f in os.listdir(docs_dir) if re.match(r"^\d{2}-.*\.md$", f))
    sym_ok = len(numbered) == 12
    sym_detail = f"count={len(numbered)}"
    if sym_ok:
        up_map: dict[str, set[str]] = {}
        down_map: dict[str, set[str]] = {}
        for name in numbered:
            num = name[:2]
            text = _read_text(docs_dir / name)
            up_m = re.search(r"^\|\s*\*\*上游依赖文档\*\*\s*\|\s*(.+?)\s*\|$", text, re.M)
            down_m = re.search(r"^\|\s*\*\*下游关联文档\*\*\s*\|\s*(.+?)\s*\|$", text, re.M)
            if not up_m or not down_m:
                sym_ok = False
                sym_detail = f"Missing dependency header in {name}"
                break
            up_map[num] = {t[:2] for t in re.findall(r"\(\./(\d{2}-[^)]+\.md)\)", up_m.group(1))}
            down_map[num] = {t[:2] for t in re.findall(r"\(\./(\d{2}-[^)]+\.md)\)", down_m.group(1))}
        if sym_ok:
            asymmetries: list[str] = []
            for a in up_map:
                for b in down_map[a]:
                    if a not in up_map.get(b, set()):
                        asymmetries.append(f"{a}->{b}")
                for u in up_map[a]:
                    if a not in down_map.get(u, set()):
                        asymmetries.append(f"{u}<-{a}")
            if asymmetries:
                sym_ok = False
                sym_detail = f"asymmetries={asymmetries}"
            else:
                sym_detail = "12 numbered docs, bidirectional symmetry verified"
    checks.append(CheckItem("Docs exact 12-doc bidirectional symmetry", sym_ok, sym_detail))

    doc05_path = docs_dir / "05-unified-control-plane-cli-mcp-protocol.md"
    if doc05_path.is_file():
        doc05_txt = _read_text(doc05_path)
        doc05_errors: list[str] = []
        blocks = re.findall(r"```(json|toml)\s*\n(.*?)```", doc05_txt, re.S | re.I)
        if not blocks:
            doc05_errors.append("no JSON/TOML code blocks found in DOC-05")
        run_manifest_blocks = 0
        envelope_v2_found = False
        allowed_run_top = {"schema_version", "targets", "extensions"}
        allowed_run_target = {
            "id",
            "label",
            "description",
            "command",
            "inputs",
            "smoke_command",
            "service_id",
            "workdir",
            "cwd",
            "extensions",
        }
        allowed_run_input = {
            "name",
            "label",
            "type",
            "input_type",
            "required",
            "default",
            "options",
            "extensions",
        }
        for idx, (lang, body) in enumerate(blocks, start=1):
            lang_l = lang.lower()
            try:
                parsed_obj = json.loads(body) if lang_l == "json" else tomllib.loads(body)
            except Exception as exc:
                doc05_errors.append(f"block #{idx} ({lang_l}) parse failed: {exc}")
                continue
            if not isinstance(parsed_obj, dict):
                continue
            # Check run.json manifest blocks strictly against crates/protocol rules
            if "targets" in parsed_obj and isinstance(parsed_obj.get("targets"), list):
                run_manifest_blocks += 1
                if parsed_obj.get("schema_version") not in (None, "1.0"):
                    doc05_errors.append(f"block #{idx}: unsupported run.json schema_version={parsed_obj.get('schema_version')!r}")
                bad_top = sorted(k for k in parsed_obj if k not in allowed_run_top)
                if bad_top:
                    doc05_errors.append(f"block #{idx}: banned/unknown run.json top-level fields={bad_top}")
                for t_idx, target in enumerate(parsed_obj["targets"]):
                    if not isinstance(target, dict):
                        doc05_errors.append(f"block #{idx}: target[{t_idx}] must be object")
                        continue
                    if "kind" in target:
                        doc05_errors.append(f"block #{idx}: target[{t_idx}] contains banned field 'kind'")
                    bad_t = sorted(k for k in target if k not in allowed_run_target)
                    if bad_t:
                        doc05_errors.append(f"block #{idx}: target[{t_idx}] unknown fields={bad_t}")
                    for req_k in ("id", "label", "command"):
                        if not isinstance(target.get(req_k), str) or not target[req_k].strip():
                            doc05_errors.append(f"block #{idx}: target[{t_idx}] missing required '{req_k}'")
                    wd = target.get("workdir") or target.get("cwd")
                    if isinstance(wd, str) and (wd.startswith("/") or wd.startswith("\\") or ".." in wd.replace("\\", "/").split("/")):
                        doc05_errors.append(f"block #{idx}: target[{t_idx}] unsafe workdir={wd!r}")
                    for i_idx, inp in enumerate(target.get("inputs") or []):
                        if not isinstance(inp, dict):
                            doc05_errors.append(f"block #{idx}: target[{t_idx}].inputs[{i_idx}] must be object")
                            continue
                        if "kind" in inp:
                            doc05_errors.append(f"block #{idx}: target[{t_idx}].inputs[{i_idx}] contains banned field 'kind'")
                        bad_i = sorted(k for k in inp if k not in allowed_run_input)
                        if bad_i:
                            doc05_errors.append(f"block #{idx}: target[{t_idx}].inputs[{i_idx}] unknown fields={bad_i}")
                        if inp.get("default") is not None and not isinstance(inp["default"], str):
                            doc05_errors.append(
                                f"block #{idx}: target[{t_idx}].inputs[{i_idx}].default must be string (got {type(inp['default']).__name__})"
                            )
            # Check CommandEnvelope / ProtocolHandshake blocks for protocol_version 2.0
            if "protocol_version" in parsed_obj:
                if parsed_obj["protocol_version"] == "2.0":
                    envelope_v2_found = True
                else:
                    doc05_errors.append(
                        f"block #{idx}: stale protocol_version={parsed_obj['protocol_version']!r} (expected '2.0')"
                    )
        if run_manifest_blocks == 0:
            doc05_errors.append("DOC-05 missing run.json example block")
        if not envelope_v2_found:
            doc05_errors.append("DOC-05 missing protocol_version='2.0' JSON example")
        for req_tok in ("OwnerUnavailable", "epoch", "instance_id", "seq", "bus.resync_required"):
            if req_tok not in doc05_txt:
                doc05_errors.append(f"DOC-05 missing required v2.0/owner term '{req_tok}'")
        if "自动降级为带" in doc05_txt or "降级为带 `fs2` 跨进程文件锁直连内核" in doc05_txt:
            doc05_errors.append("DOC-05 still contains stale direct file-lock fallback claim")
        checks.append(
            CheckItem(
                "DOC-05 JSON/TOML code blocks strictly parsed, zero banned 'kind' & v2.0 no-fallback contract",
                len(doc05_errors) == 0,
                f"parsed_blocks={len(blocks)}, run_manifest_blocks={run_manifest_blocks}, protocol_v2=True, no_fallback=True"
                if not doc05_errors
                else "; ".join(doc05_errors),
            )
        )
    else:
        checks.append(CheckItem("DOC-05 exists", False, f"Missing {doc05_path}"))

    return _make_gate(
        9,
        "legal_docs_and_license_compliance",
        "DOC-11 Gate 9: Third-Party License Manifest, OpenSSL Ban & 12-Doc Symmetry",
        checks,
    )


def check_gate_10_diagnostics_and_deploy_hygiene(root: pathlib.Path) -> GateResult:
    checks: list[CheckItem] = []

    proto_txt = _read_text(root / "crates" / "protocol" / "src" / "lib.rs")
    i18n_txt = _read_text(root / "apps" / "desktop" / "src" / "i18n.tsx")
    checks.append(
        CheckItem(
            "Redacted diagnostics bundle export command & UI support",
            "diagnostics.export" in proto_txt and "exportDiagnostics" in i18n_txt,
            "diagnostics.export + exportDiagnostics verified",
        )
    )

    deploy_dir = root / "deploy"
    secret_patterns = (
        ("Stripe live key", re.compile(r"sk_live_[0-9A-Za-z]{16,}")),
        ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
        (
            "PEM private key",
            re.compile(
                r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----(?:\\n|\s+)(?!REPLACE_WITH_)[A-Za-z0-9+/=]{16,}"
            ),
        ),
    )
    leaks: list[str] = []
    if deploy_dir.is_dir():
        for p in sorted(deploy_dir.rglob("*")):
            if not p.is_file():
                continue
            txt = _read_text(p)
            for label, pat in secret_patterns:
                if pat.search(txt):
                    leaks.append(f"{p.relative_to(root)}:{label}")
    checks.append(
        CheckItem(
            "Zero real secret leaks in deploy/ templates",
            len(leaks) == 0,
            "clean" if not leaks else f"leaks={leaks}",
        )
    )

    env_ex = deploy_dir / ".env.prod.example"
    required_env_vars = (
        "POSTGRES_USER",
        "POSTGRES_PASSWORD",
        "POSTGRES_DB",
        "WPMMCC_BILLING_HMAC_SECRET",
        "WPMMCC_INTERNAL_HMAC_SECRET",
        "WPMMCC_CDN_HMAC_SECRET",
        "WPMMCC_ADMIN_SECRET",
        "WPMMCC_ADMIN_TOTP_SECRET",
        "WPMMCC_CORS_ORIGINS",
        "WPMMCC_TRUST_PROXY_HEADERS",
        "WPMMCC_RELAY_ID",
        "STRIPE_SECRET_KEY",
        "CLOUD_S3_ENDPOINT",
        "CLOUD_S3_BUCKET",
        "CLOUD_S3_ACCESS_KEY",
        "CLOUD_S3_SECRET_KEY",
    )
    if env_ex.is_file():
        env_txt = _read_text(env_ex)
        missing_vars = [v for v in required_env_vars if f"{v}=" not in env_txt]
        checks.append(
            CheckItem(
                "deploy/.env.prod.example documents all required prod env vars",
                not missing_vars,
                f"all {len(required_env_vars)} vars documented" if not missing_vars else f"missing={missing_vars}",
            )
        )
    else:
        checks.append(CheckItem("deploy/.env.prod.example exists", False, f"Missing {env_ex}"))

    grafana_ds = deploy_dir / "grafana-provisioning" / "datasources" / "prometheus.yml"
    checks.append(
        CheckItem(
            "Grafana Prometheus datasource provisioning config",
            grafana_ds.is_file() and "http://prometheus:9090" in _read_text(grafana_ds),
            str(grafana_ds.relative_to(root)),
        )
    )

    return _make_gate(
        10,
        "diagnostics_and_ops_readiness",
        "DOC-11 Gate 10: Redacted Diagnostics, Secret Hygiene & Observability Provisioning",
        checks,
    )


def run_all_gates(root: pathlib.Path, *, release_strict: bool = False) -> list[GateResult]:
    lic_mod = _load_license_module(root / "scripts")
    return [
        check_gate_01_packaging_deeplinks(root, release_strict=release_strict),
        check_gate_02_free_tier_desktop_ux(root),
        check_gate_03_mcp_zero_l3_firewall(root),
        check_gate_04_postgres_s3_and_dr(root),
        check_gate_05_billing_and_refunds(root),
        check_gate_06_relay_and_observability(root, release_strict=release_strict),
        check_gate_07_template_security_and_cdn(root),
        check_gate_08_admin_rbac_cors_ratelimit(root),
        check_gate_09_docs_and_licenses(root, lic_mod),
        check_gate_10_diagnostics_and_deploy_hygiene(root),
    ]


REPORT_TITLE = "Engineering Asset & Static Compliance Audit (NOT a Production Public Beta Sign-Off)"

DYNAMIC_LOCAL_SUITES: tuple[tuple[str, str], ...] = (
    (
        "scripts/verify-beginner-workflow-e2e.py",
        "Beginner full-lifecycle, Round 3 + Phase 1/2 hardening E2E suite (T1–T6, T8, TL-01..TL-09, P1–P7, P9, F1–F3, F6, F9, MCP env exec, SA-01..SA-06, IL-01..IL-06, R4-01..R4-16 offline delivery bundles, A1–A4, R-10 + 0008/0009 billing, R-11, S1–S3, N-01–N-42 + multi-template live container delivery)",
    ),
    (
        "scripts/verify-fix-review-r01-17.py",
        "Adversarial verification suite for R-01..R-17, Round 2 & P0 hardening (R-04-FRESH, R-10-LEGACY-REFUND, R-11-MIXED, R-13-LEGACY-CNY, R-15-STRICT-STRIPE, R-17-UNMATCHED-NO-UV, P0-01-02-03-SECURITY, P0-04-TPL-SIG, P0-10-MISSING-COMPOSE-CLI, P0-12-GDPR), S-01..S-05, ISS-09-CONCURRENT & P3 (SQLite + PostgreSQL 16)",
    ),
    (
        "scripts/verify-6platform-runner.py",
        "True cross-OS 6-platform live verification runner (PLAT-01..PLAT-07; Windows/macOS/Linux x64+ARM64)",
    ),
    (
        "scripts/verify-iss-01-23.py",
        "Adversarial & regression verification suite covering ISS-01..ISS-23",
    ),
    (
        "scripts/run-external-api-mock-e2e.py",
        "External API protocol mock & offline delivery E2E (Stripe, Alipay RSA2 CNY, WeChat v3 AEAD CNY, Mail, S3, Board, Offline Delivery Bundle + Zero-Server-Connection, Track-B)",
    ),
    (
        "scripts/run-local-mock-e2e.py",
        "Local live stack E2E (Free/Paid/Admin/P2P E2EE Relay metering/Desktop UI Bridge L3 gates)",
    ),
    (
        "scripts/run-postgres-prod-e2e.py",
        "Production PostgreSQL 16 + S3/R2 + 12-table backup/restore drill E2E",
    ),
    (
        "scripts/run-mcp-full-e2e.py",
        "Live MCP stdio (11 L0-L2 tools, contract v2.1, 0 L3) + Desktop UI Bridge L3 CLI E2E",
    ),
    (
        "scripts/run-native-window-e2e.py",
        "Native Tauri desktop window smoke & Track-B signed registry E2E",
    ),
    (
        "scripts/run-web-portal-browser-e2e.py",
        "Web portal browser E2E (USD/CNY billing, S4 stale export race isolation, templates, admin console, legal compliance)",
    ),
    (
        "scripts/verify-all-profile-containers.py",
        "All ProjectProfile templates & container runtime verification",
    ),
)

PRODUCTION_RELEASE_BLOCKERS: tuple[dict[str, str], ...] = (
    {
        "id": "prod_gate_updater_signing_keys",
        "title": "production Minisign updater keypair & CI tag-release signing secrets",
        "status": "REQUIRED_BEFORE_PUBLIC_BETA",
        "target_maturity": "生产实测已验证",
        "detail": (
            "Provision offline/CI TAURI_SIGNING_PRIVATE_KEY and matching non-dummy TAURI_UPDATER_PUBKEY "
            "before cutting any v* release tag (test keys are strictly excluded from tauri.conf.json)."
        ),
    },
    {
        "id": "prod_gate_6os_signed_installers",
        "title": "6-OS clean-machine signed installer install/upgrade/uninstall",
        "status": "REQUIRED_BEFORE_PUBLIC_BETA",
        "target_maturity": "干净真机已验证",
        "detail": (
            "Verify signed/notarized installers on clean Windows x64/ARM64 (Azure Trusted Signing), "
            "macOS x64/ARM64 (Apple Developer Notarization), and Linux x64/ARM64 (.AppImage/.deb) "
            "including cold install, v0.1->v0.2 Ed25519 updater upgrade, and user-project-preserving uninstall."
        ),
    },
    {
        "id": "prod_gate_real_merchant_payments",
        "title": "real merchant sandbox/live Stripe/Alipay/WeChat small-amount payment & refund",
        "status": "REQUIRED_BEFORE_PUBLIC_BETA",
        "target_maturity": "生产实测已验证",
        "detail": (
            "Execute real small-amount checkout, official webhook settlement, and upstream refund "
            "against live/sandbox Stripe, Alipay RSA2, and WeChat Pay v3 merchant credentials."
        ),
    },
    {
        "id": "prod_gate_public_symmetric_nat_p2p_relay",
        "title": "public cross-symmetric-NAT P2P/Relay trial",
        "status": "REQUIRED_BEFORE_PUBLIC_BETA",
        "target_maturity": "生产实测已验证",
        "detail": (
            "Validate real multi-region cross-symmetric-NAT E2EE P2P direct punch / Relay fallback, "
            "10 Mbps limiter accuracy, and durable relay usage outbox reconciliation on public hosts."
        ),
    },
    {
        "id": "prod_gate_live_cloud_infra_compliance",
        "title": "production PostgreSQL + R2/S3 + ICP/WAF live domain deployment",
        "status": "REQUIRED_BEFORE_PUBLIC_BETA",
        "target_maturity": "生产实测已验证",
        "detail": (
            "Deploy live production PostgreSQL 16 with scheduled restore drills, Cloudflare R2/S3, "
            "WAF/Turnstile, and official domains (wpmmcc.dev, api/admin/mirrors/releases.wpmmcc.dev) "
            "including mainland China ICP filing for domestic mirror nodes."
        ),
    },
)


def _index_evidence_records(raw_evidence: Any) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}

    def _register(key_hint: str | None, rec: dict[str, Any]) -> None:
        raw_key = key_hint or rec.get("script") or rec.get("path") or rec.get("suite") or ""
        if not isinstance(raw_key, str) or not raw_key.strip():
            return
        norm = raw_key.strip().replace("\\", "/")
        indexed[norm] = rec
        indexed[pathlib.PurePosixPath(norm).name] = rec

    if isinstance(raw_evidence, list):
        for item in raw_evidence:
            if isinstance(item, dict):
                _register(None, item)
        return indexed

    if isinstance(raw_evidence, dict):
        container = raw_evidence.get("suites")
        if container is None:
            container = raw_evidence.get("runs")
        if container is None:
            container = raw_evidence.get("dynamic_local_verification_suites")
        if isinstance(container, list):
            for item in container:
                if isinstance(item, dict):
                    _register(None, item)
            return indexed
        if isinstance(container, dict):
            for k, v in container.items():
                if isinstance(v, dict):
                    _register(str(k), v)
            return indexed
        for k, v in raw_evidence.items():
            if isinstance(v, dict):
                _register(str(k), v)
    return indexed


def build_dynamic_suites_report(
    root: pathlib.Path, evidence_path: pathlib.Path | None
) -> list[dict[str, Any]]:
    evidence_index: dict[str, dict[str, Any]] = {}
    top_meta: dict[str, Any] = {}
    if evidence_path is not None:
        raw_ev = json.loads(_read_text(evidence_path))
        if isinstance(raw_ev, dict):
            top_meta = {
                "timestamp": raw_ev.get("timestamp"),
                "git_commit": raw_ev.get("git_commit"),
                "artifact_hash": raw_ev.get("artifact_hash"),
                "environment": raw_ev.get("environment"),
            }
        evidence_index = _index_evidence_records(raw_ev)

    suites_out: list[dict[str, Any]] = []
    for script_rel, description in DYNAMIC_LOCAL_SUITES:
        basename = pathlib.PurePosixPath(script_rel).name
        rec = evidence_index.get(script_rel) or evidence_index.get(basename)
        script_exists = (root / script_rel).is_file()
        if rec is not None:
            status = str(rec.get("status") or "RECORDED").upper()
            suites_out.append(
                {
                    "script": script_rel,
                    "description": description,
                    "script_exists": script_exists,
                    "status": status,
                    "timestamp": rec.get("timestamp") or top_meta.get("timestamp"),
                    "git_commit": rec.get("git_commit") or top_meta.get("git_commit"),
                    "artifact_hash": rec.get("artifact_hash") or top_meta.get("artifact_hash"),
                    "environment": rec.get("environment") or top_meta.get("environment"),
                    "detail": rec.get("detail") or rec.get("summary") or "ingested from --evidence",
                }
            )
        else:
            suites_out.append(
                {
                    "script": script_rel,
                    "description": description,
                    "script_exists": script_exists,
                    "status": "UNVERIFIED_IN_STATIC_RUN",
                    "timestamp": None,
                    "git_commit": None,
                    "artifact_hash": None,
                    "environment": None,
                    "detail": "Not executed in static audit; supply --evidence <path.json> with dynamic run records.",
                }
            )
    return suites_out


def build_audit_payload(
    root: pathlib.Path,
    results: list[GateResult],
    evidence_path: pathlib.Path | None,
) -> dict[str, Any]:
    passed_count = sum(1 for g in results if g.status == "PASS")
    failed_count = len(results) - passed_count
    eng_verdict = "PASS" if failed_count == 0 else "FAIL"
    # Static file checks NEVER authorize a Public Beta "GO".
    public_beta_verdict = (
        "PENDING_DYNAMIC_AND_PROD_GATES" if eng_verdict == "PASS" else "NO_GO"
    )
    dynamic_suites = build_dynamic_suites_report(root, evidence_path)
    promtool_flags = [
        c.promtool_verified
        for g in results
        for c in g.checks
        if c.promtool_verified is not None
    ]
    promtool_verified = bool(promtool_flags) and all(promtool_flags)
    return {
        "report_title": REPORT_TITLE,
        "engineering_assets_verdict": eng_verdict,
        "public_beta_verdict": public_beta_verdict,
        "promtool_verified": promtool_verified,
        "evidence_file": str(evidence_path.resolve()) if evidence_path is not None else None,
        "static_engineering_assets": {
            "status": eng_verdict,
            "promtool_verified": promtool_verified,
            "passed_gates": passed_count,
            "failed_gates": failed_count,
            "total_gates": len(results),
            "gates": [asdict(g) for g in results],
        },
        "dynamic_local_verification_suites": dynamic_suites,
        "production_release_blockers_not_covered_by_local_mocks": list(
            PRODUCTION_RELEASE_BLOCKERS
        ),
    }


def format_text_report(payload: dict[str, Any]) -> str:
    static_sec = payload["static_engineering_assets"]
    eng_verdict = payload["engineering_assets_verdict"]
    beta_verdict = payload["public_beta_verdict"]
    lines = [
        REPORT_TITLE,
        "=" * 84,
        f"Engineering Assets Static Verdict : {eng_verdict} ({static_sec['passed_gates']}/{static_sec['total_gates']} static gates passed)",
        f"Public Beta Launch Verdict        : {beta_verdict} (static checks NEVER emit Public Beta GO)",
        f"Promtool Alerts Verification      : {'VERIFIED' if payload.get('promtool_verified') else 'UNVERIFIED_WITHOUT_PROMTOOL'}",
    ]
    if payload.get("evidence_file"):
        lines.append(f"Dynamic Evidence File             : {payload['evidence_file']}")

    lines.extend(
        [
            "",
            "[Section 1/3] Static Engineering Assets (10 Automated Repository Checks)",
            "-" * 84,
        ]
    )
    for g in static_sec["gates"]:
        lines.append(f"[{g['status']}] Gate {g['gate_id']:02d}: {g['title']}")
        for c in g["checks"]:
            mark = c.get("status") or ("PASS" if c["passed"] else "FAIL")
            lines.append(f"    - [{mark}] {c['name']}: {c['detail']}")

    lines.extend(
        [
            "",
            "[Section 2/3] Dynamic Local Verification Suites (Live / Mock / Adversarial)",
            "-" * 84,
        ]
    )
    for suite in payload["dynamic_local_verification_suites"]:
        exists_tag = "present" if suite["script_exists"] else "missing"
        meta_parts = [f"file={exists_tag}"]
        if suite.get("timestamp"):
            meta_parts.append(f"ts={suite['timestamp']}")
        if suite.get("git_commit"):
            meta_parts.append(f"commit={suite['git_commit']}")
        if suite.get("artifact_hash"):
            meta_parts.append(f"hash={suite['artifact_hash']}")
        if suite.get("environment"):
            meta_parts.append(f"env={suite['environment']}")
        lines.append(f"  - [{suite['status']}] {suite['script']} ({', '.join(meta_parts)})")
        lines.append(f"      {suite['description']}")

    lines.extend(
        [
            "",
            "[Section 3/3] Production Release Blockers NOT Covered by Local Mocks",
            "-" * 84,
        ]
    )
    for blocker in payload["production_release_blockers_not_covered_by_local_mocks"]:
        lines.append(
            f"  - [{blocker['status']}] {blocker['title']} (target: {blocker['target_maturity']})"
        )
        lines.append(f"      {blocker['detail']}")

    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Run the Engineering Asset & Static Compliance Audit (NOT a Production Public Beta Sign-Off) "
            "for wpmmcc-dev."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent,
        help="Repository root directory (default: parent of scripts/)",
    )
    parser.add_argument(
        "--evidence",
        type=pathlib.Path,
        default=None,
        help="Optional JSON file containing timestamped dynamic local verification run records.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    parser.add_argument(
        "--output",
        type=pathlib.Path,
        default=None,
        help="Write the formatted report (JSON if --json is set, otherwise text) to PATH.",
    )
    parser.add_argument(
        "--release-strict",
        action="store_true",
        help=(
            "Enforce strict release checks: non-empty production Minisign pubkey "
            "(+ real Ed25519 keypair pairing if TAURI_SIGNING_PRIVATE_KEY is supplied) "
            "and hard-fail Gate 6 if promtool is unavailable."
        ),
    )
    args = parser.parse_args()

    root = args.repo_root.resolve()
    results = run_all_gates(root, release_strict=args.release_strict)
    payload = build_audit_payload(root, results, args.evidence)

    if args.json:
        rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    else:
        rendered = format_text_report(payload) + "\n"

    if args.output is not None:
        out_path = args.output.resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")

    sys.stdout.write(rendered)
    return 0 if payload["engineering_assets_verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())

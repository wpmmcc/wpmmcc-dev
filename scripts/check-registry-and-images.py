#!/usr/bin/env python3
"""Static SSOT validator, mirror health prober, and Docker manifest/digest inspector
for `registry/mirrors.json`, `registry/capability-catalog.json`, `registry/agent-adapters.json`,
and the built-in official templates (`crates/pm-engine/src/official_templates*.rs`).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
MIRRORS_PATH = ROOT / "registry" / "mirrors.json"
CAPABILITY_PATH = ROOT / "registry" / "capability-catalog.json"
ADAPTERS_PATH = ROOT / "registry" / "agent-adapters.json"
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def image_repo(image: str) -> str:
    without_digest = image.split("@", 1)[0]
    last_slash = without_digest.rfind("/")
    last_colon = without_digest.rfind(":")
    if last_colon > last_slash:
        return without_digest[:last_colon]
    return without_digest


def image_has_explicit_tag(image: str) -> bool:
    last_seg = image.split("@", 1)[0].rsplit("/", 1)[-1]
    return ":" in last_seg and not image.endswith(":latest")


def validate_static_ssot(
    mirrors: dict[str, Any],
    catalog: dict[str, Any],
    adapters: dict[str, Any],
) -> tuple[list[str], list[str], set[str]]:
    errors: list[str] = []
    warnings: list[str] = []

    if not isinstance(mirrors.get("layers"), dict):
        errors.append("registry/mirrors.json missing object `layers`")
    for entry in mirrors.get("catalog", []):
        tid = entry.get("tool_id", "")
        if not tid:
            errors.append("registry/mirrors.json catalog entry missing tool_id")
            continue
        for plat, pspec in entry.get("platforms", {}).items():
            sha = (pspec.get("sha256") or "").strip()
            if not SHA256_RE.match(sha):
                errors.append(f"mirrors.json tool={tid} platform={plat} invalid sha256 `{sha}`")

    if not isinstance(adapters.get("adapters"), list) or not adapters["adapters"]:
        errors.append("registry/agent-adapters.json missing non-empty `adapters`")

    cap_by_repo: dict[str, list[tuple[str, str]]] = {}
    seen_ids: set[str] = set()
    all_images: set[str] = set()
    for cap in catalog.get("capabilities", []):
        cid = (cap.get("capability_id") or "").strip()
        img = (cap.get("image") or "").strip()
        if not cid:
            errors.append("capability-catalog.json contains empty capability_id")
            continue
        if cid in seen_ids:
            errors.append(f"duplicate capability_id `{cid}`")
        seen_ids.add(cid)
        if not img or not image_has_explicit_tag(img):
            errors.append(f"capability `{cid}` image `{img}` must pin non-latest tag")
        all_images.add(img)
        cap_by_repo.setdefault(image_repo(img), []).append((cid, img))
        if not cap.get("profile_affinity"):
            warnings.append(f"capability `{cid}` missing profile_affinity")
        digest = cap.get("verified_digest")
        if digest is not None:
            if not isinstance(digest, str) or not digest.startswith("sha256:") or not SHA256_RE.match(digest[7:]):
                errors.append(f"capability `{cid}` invalid verified_digest `{digest}`")

    for rs in sorted((ROOT / "crates" / "pm-engine" / "src").glob("official_templates*.rs")):
        text = rs.read_text(encoding="utf-8")
        for match in re.finditer(r"image:\s*([^\s\"']+)", text):
            raw_img = match.group(1).strip()
            if not raw_img or "${" in raw_img:
                continue
            if not image_has_explicit_tag(raw_img):
                errors.append(f"{rs.name}: floating/unpinned image `{raw_img}`")
            all_images.add(raw_img)
            repo = image_repo(raw_img)
            if repo in cap_by_repo and not any(ci == raw_img for _, ci in cap_by_repo[repo]):
                errors.append(
                    f"SSOT drift: {rs.name} uses `{raw_img}` while capability-catalog uses `{cap_by_repo[repo]}`"
                )

    return errors, warnings, all_images


def probe_http_url(label: str, url: str, timeout_s: float = 4.0) -> dict[str, Any]:
    started = time.monotonic()
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "wpmmcc-registry-sync/1.0"})
    is_v2 = url.rstrip("/").endswith("/v2") or "/v2/" in url
    try:
        # Windows ARM runners occasionally raise ssl.SSLError (malloc failure) while
        # constructing the HTTPS context inside build_opener — keep that inside try.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout_s) as resp:
            status = int(resp.status)
            ok = 200 <= status < 400 or (is_v2 and status == 401)
            return {
                "label": label,
                "url": url,
                "ok": ok,
                "status": status,
                "latency_ms": round((time.monotonic() - started) * 1000),
            }
    except urllib.error.HTTPError as err:
        status = int(err.code)
        ok = (is_v2 and status == 401) or (status == 405)
        if status == 405:
            # Fallback to GET header range/short request when server disallows HEAD
            try:
                req_get = urllib.request.Request(url, method="GET", headers={"User-Agent": "wpmmcc-registry-sync/1.0"})
                with opener.open(req_get, timeout=timeout_s) as resp2:
                    st2 = int(resp2.status)
                    return {
                        "label": label,
                        "url": url,
                        "ok": (200 <= st2 < 400) or (is_v2 and st2 in (401, 403)),
                        "status": st2,
                        "latency_ms": round((time.monotonic() - started) * 1000),
                    }
            except urllib.error.HTTPError as err2:
                st2 = int(err2.code)
                return {
                    "label": label,
                    "url": url,
                    "ok": is_v2 and st2 in (401, 403),
                    "status": st2,
                    "latency_ms": round((time.monotonic() - started) * 1000),
                }
            except Exception as err2:  # noqa: BLE001
                return {
                    "label": label,
                    "url": url,
                    "ok": False,
                    "error": str(err2),
                    "latency_ms": round((time.monotonic() - started) * 1000),
                }
        return {
            "label": label,
            "url": url,
            "ok": ok,
            "status": status,
            "latency_ms": round((time.monotonic() - started) * 1000),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "label": label,
            "url": url,
            "ok": False,
            "error": str(exc),
            "latency_ms": round((time.monotonic() - started) * 1000),
        }


def probe_all_mirrors(mirrors: dict[str, Any]) -> list[dict[str, Any]]:
    targets: list[tuple[str, str, bool]] = []
    layers = mirrors.get("layers", {})

    caddy = layers.get("binaries", {}).get("caddy", {})
    if caddy.get("official"):
        targets.append(("binary_caddy_official", caddy["official"].replace("/releases/download", "/releases"), False))
    for idx, url in enumerate(caddy.get("cn_mirrors") or ([caddy["cn_mirror"]] if caddy.get("cn_mirror") else [])):
        targets.append((f"binary_caddy_cn_{idx}", url.replace("/releases/download", "/releases"), False))

    docker_bin = layers.get("binaries", {}).get("docker", {})
    if docker_bin.get("official"):
        targets.append(("binary_docker_official", f"{docker_bin['official'].rstrip('/')}/linux/static/stable/x86_64/", False))
    for idx, url in enumerate(docker_bin.get("cn_mirrors") or ([docker_bin["cn_mirror"]] if docker_bin.get("cn_mirror") else [])):
        targets.append((f"binary_docker_cn_{idx}", f"{url.rstrip('/')}/linux/static/stable/x86_64/", False))

    containers = layers.get("containers", {})
    for host in containers.get("registries_cn", []):
        is_vpc_only = "tencentyun.com" in host
        targets.append((f"container_cn_{host}", f"https://{host}/v2/", is_vpc_only))
    for host in containers.get("registries_official", []):
        probe_host = "registry-1.docker.io" if host == "docker.io" else host
        targets.append((f"container_official_{host}", f"https://{probe_host}/v2/", False))
    if containers.get("apt_mirror_cn"):
        targets.append(("container_cn_apt", containers["apt_mirror_cn"].rstrip("/") + "/", False))
    for idx, url in enumerate(containers.get("ubuntu_mirrors_cn", [])[:2]):
        targets.append((f"container_cn_ubuntu_{idx}", url.rstrip("/") + "/", False))
    for idx, url in enumerate(containers.get("ubuntu_ports_mirrors_cn", [])[:2]):
        targets.append((f"container_cn_ubuntu_ports_{idx}", url.rstrip("/") + "/", False))
    if containers.get("alpine_mirror_cn"):
        targets.append(("container_cn_alpine", containers["alpine_mirror_cn"].rstrip("/") + "/", False))
    for idx, url in enumerate(containers.get("rocky_mirrors_cn", [])[:2]):
        targets.append((f"container_cn_rocky_{idx}", url.rstrip("/") + "/", False))
    for idx, url in enumerate(containers.get("fedora_mirrors_cn", [])[:2]):
        targets.append((f"container_cn_fedora_{idx}", url.rstrip("/") + "/", False))

    for prefix, proxies in containers.get("prefix_mirror_candidates_cn", {}).items():
        if isinstance(proxies, list) and proxies:
            targets.append((f"prefix_cn_{prefix}_{proxies[0]}", f"https://{proxies[0]}/v2/", False))

    for region_name, reg_prof in mirrors.get("regions", {}).items():
        if not isinstance(reg_prof, dict):
            continue
        for idx, url in enumerate(reg_prof.get("probe_anchors", [])[:3]):
            targets.append((f"region_{region_name}_anchor_{idx}", url, False))
        for idx, url in enumerate(reg_prof.get("apt_mirrors", [])[:2]):
            targets.append((f"region_{region_name}_apt_{idx}", url.rstrip("/") + "/", False))
        for idx, url in enumerate(reg_prof.get("ubuntu_mirrors", [])[:2]):
            targets.append((f"region_{region_name}_ubuntu_{idx}", url.rstrip("/") + "/", False))
        for idx, url in enumerate(reg_prof.get("alpine_mirrors", [])[:1]):
            targets.append((f"region_{region_name}_alpine_{idx}", url.rstrip("/") + "/", False))

    probe_pm_keys = (
        "NPM_CONFIG_REGISTRY",
        "PIP_INDEX_URL",
        "GOPROXY",
        "PUB_HOSTED_URL",
        "NUGET_MIRROR_URL",
        "COMPOSER_MIRROR_URL",
        "GEM_SOURCE",
        "ELECTRON_MIRROR",
        "PLAYWRIGHT_DOWNLOAD_HOST",
        "PUPPETEER_DOWNLOAD_BASE_URL",
        "TORCH_CUDA_INDEX_URL",
        "CONDA_MAIN_MIRROR",
        "CONDA_FORGE_MIRROR",
        "CONDA_PYTORCH_MIRROR",
        "CONDA_BIOCONDA_MIRROR",
        "CRAN_MIRROR_URL",
        "BIOCONDUCTOR_MIRROR_URL",
        "JULIA_PKG_SERVER",
        "HOMEBREW_API_DOMAIN",
        "HOMEBREW_BOTTLE_DOMAIN",
        "ANDROID_MAVEN_GOOGLE_URL",
        "GRADLE_PLUGIN_MIRROR_URL",
        "ESP32_BOARD_INDEX_URL",
    )
    def _normalize_pm_probe_url(raw_val: str, env_key: str = "") -> str:
        val = raw_val.split(",", 1)[0].strip()
        if val.startswith("sparse+"):
            val = val[len("sparse+"):]
        base = val.rstrip("/")
        if env_key in {"NPM_CONFIG_REGISTRY", "YARN_REGISTRY", "YARN_NPM_REGISTRY_SERVER", "BUN_CONFIG_REGISTRY"}:
            return f"{base}/-/ping"
        if env_key in {"MAVEN_MIRROR_URL", "GRADLE_MIRROR_URL"}:
            return f"{base}/org/apache/maven/maven-core/maven-metadata.xml"
        if env_key == "ANDROID_MAVEN_GOOGLE_URL":
            return f"{base}/com/android/tools/build/gradle/maven-metadata.xml"
        if env_key == "GRADLE_PLUGIN_MIRROR_URL":
            return f"{base}/org/springframework/boot/spring-boot-gradle-plugin/maven-metadata.xml"
        if env_key == "HOMEBREW_API_DOMAIN":
            return f"{base}/formula.jws.json"
        if env_key == "HOMEBREW_BOTTLE_DOMAIN":
            return f"{base}/api/formula.jws.json"
        if env_key == "RUSTUP_UPDATE_ROOT":
            return f"{base}/release-stable.toml"
        if env_key == "FLUTTER_STORAGE_BASE_URL":
            return f"{base}/flutter_infra_release/releases/releases_macos.json"
        if env_key == "ESP32_BOARD_INDEX_URL":
            return val
        if val.startswith("https://playwright.azureedge.net"):
            # Azure Blob root rejects bare HEAD without a blob path; probe Playwright docs CDN instead
            val = "https://playwright.dev/"
        elif val.startswith("https://npmmirror.com/mirrors/"):
            val = base + "/"
        elif env_key in {
            "CONDA_MAIN_MIRROR",
            "CONDA_FORGE_MIRROR",
            "CONDA_PYTORCH_MIRROR",
            "CONDA_BIOCONDA_MIRROR",
            "CRAN_MIRROR_URL",
            "BIOCONDUCTOR_MIRROR_URL",
            "JULIA_PKG_SERVER",
        }:
            return f"{base}/"
        return val

    for region in ("cn", "official"):
        pm = layers.get("package_managers", {}).get(region, {})
        for k in probe_pm_keys:
            if pm.get(k):
                targets.append((f"pm_{region}_{k}", _normalize_pm_probe_url(pm[k], k), False))
        if pm.get("MAVEN_MIRROR_URL"):
            mv = _normalize_pm_probe_url(pm["MAVEN_MIRROR_URL"], "MAVEN_MIRROR_URL")
            targets.append((f"pm_{region}_MAVEN", mv, False))
        if pm.get("FLUTTER_STORAGE_BASE_URL"):
            fl = _normalize_pm_probe_url(pm["FLUTTER_STORAGE_BASE_URL"], "FLUTTER_STORAGE_BASE_URL")
            targets.append((f"pm_{region}_FLUTTER_STORAGE", fl, False))
        pm_cands = layers.get("package_manager_candidates", {}).get(region, {})
        for env_key, urls in pm_cands.items():
            if not isinstance(urls, list):
                continue
            for idx, raw_url in enumerate(urls[:3]):
                norm_url = _normalize_pm_probe_url(raw_url, env_key)
                targets.append((f"pm_cand_{region}_{env_key}_{idx}", norm_url, False))
        torch_map = layers.get("pytorch_wheels", {}).get(region, {})
        if isinstance(torch_map, dict):
            for variant, urls in torch_map.items():
                if isinstance(urls, list):
                    for idx, u in enumerate(urls[:2]):
                        targets.append((f"pytorch_{region}_{variant}_{idx}", u.rstrip("/") + "/", False))
        models = layers.get("models", {}).get(region, {})
        if models.get("HF_ENDPOINT"):
            targets.append((f"model_{region}_HF", models["HF_ENDPOINT"], False))

    def _run_one(item: tuple[str, str, bool]) -> dict[str, Any]:
        label, url, optional_vpc = item
        res = probe_http_url(label, url, timeout_s=6.0)
        if optional_vpc:
            res["optional_vpc_only"] = True
        return res

    # Cap concurrency on Windows ARM where parallel SSL context creation can OOM.
    workers = 4 if os.name == "nt" else 16
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(_run_one, targets))


def inspect_docker_manifest(image: str) -> dict[str, Any]:
    if not shutil.which("docker"):
        return {"image": image, "ok": False, "error": "docker CLI not available"}
    try:
        proc = subprocess.run(
            ["docker", "manifest", "inspect", "-v", image],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            return {"image": image, "ok": False, "error": proc.stderr.strip()[:240]}
        raw = json.loads(proc.stdout)
        entries = raw if isinstance(raw, list) else [raw]
        platforms: list[str] = []
        digest: str | None = None
        for item in entries:
            if not isinstance(item, dict):
                continue
            desc = item.get("Descriptor") or {}
            if isinstance(desc, dict):
                if not digest and isinstance(desc.get("digest"), str):
                    digest = desc["digest"]
                plat = desc.get("platform") or {}
                os_name = plat.get("os")
                arch = plat.get("architecture")
                if os_name and arch and os_name != "unknown" and arch != "unknown":
                    pa = f"{os_name}/{arch}"
                    if pa not in platforms:
                        platforms.append(pa)
            for mf in (item.get("OCIManifest") or item.get("SchemaV2Manifest") or {}).get("manifests", []):
                plat = mf.get("platform") or {}
                os_name = plat.get("os")
                arch = plat.get("architecture")
                if os_name and arch and os_name != "unknown" and arch != "unknown":
                    pa = f"{os_name}/{arch}"
                    if pa not in platforms:
                        platforms.append(pa)
        return {
            "image": image,
            "ok": True,
            "platforms": platforms,
            "digest": digest,
        }
    except Exception as exc:  # noqa: BLE001
        return {"image": image, "ok": False, "error": str(exc)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--probe-mirrors", action="store_true", help="Probe upstream & CN mirror URLs")
    ap.add_argument("--inspect-images", action="store_true", help="Inspect OCI multi-arch manifests & digests")
    ap.add_argument("--write-digests", action="store_true", help="Update verified_digest & host_arch_verified in capability-catalog.json")
    ap.add_argument("--emit-report", default="", help="Write JSON summary report path")
    args = ap.parse_args()

    mirrors = json.loads(MIRRORS_PATH.read_text(encoding="utf-8"))
    catalog = json.loads(CAPABILITY_PATH.read_text(encoding="utf-8"))
    adapters = json.loads(ADAPTERS_PATH.read_text(encoding="utf-8"))

    errors, warnings, all_images = validate_static_ssot(mirrors, catalog, adapters)
    mirror_results: list[dict[str, Any]] = []
    if args.probe_mirrors:
        mirror_results = probe_all_mirrors(mirrors)

    image_results: dict[str, dict[str, Any]] = {}
    if args.inspect_images:
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            futs = {pool.submit(inspect_docker_manifest, img): img for img in sorted(all_images)}
            for fut in concurrent.futures.as_completed(futs):
                img = futs[fut]
                image_results[img] = fut.result()

        if args.write_digests:
            updated = 0
            for cap in catalog.get("capabilities", []):
                info = image_results.get(cap["image"])
                if not info or not info.get("ok"):
                    continue
                if info.get("digest") and str(info["digest"]).startswith("sha256:"):
                    if cap.get("verified_digest") != info["digest"]:
                        cap["verified_digest"] = info["digest"]
                        updated += 1
                if info.get("platforms"):
                    cap["host_arch_verified"] = sorted(set(info["platforms"]))
            if updated > 0:
                catalog["updated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                CAPABILITY_PATH.write_text(
                    json.dumps(catalog, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                )

    report = {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "mirrors_version": mirrors.get("updated_at"),
        "capability_count": len(catalog.get("capabilities", [])),
        "unique_images_count": len(all_images),
        "ssot_errors": errors,
        "ssot_warnings": warnings,
        "mirror_probes": mirror_results,
        "image_manifests": image_results,
    }
    if args.emit_report:
        out_p = pathlib.Path(args.emit_report)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(
        json.dumps(
            {
                "ok": len(errors) == 0,
                "capability_count": report["capability_count"],
                "unique_images_count": report["unique_images_count"],
                "ssot_errors": errors,
                "ssot_warnings": warnings,
                "mirror_probes_ok": sum(1 for m in mirror_results if m.get("ok")),
                "mirror_probes_total": len(mirror_results),
                "images_inspected_ok": sum(1 for v in image_results.values() if v.get("ok")),
                "images_inspected_total": len(image_results),
            },
            ensure_ascii=False,
        )
    )
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

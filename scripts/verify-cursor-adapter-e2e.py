#!/usr/bin/env python3
"""Verify real Cursor Agent discovery using product-generated project MCP configuration."""

import argparse
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TOOLS = {
    "env_control", "get_project_brief", "manage_issues", "manage_operation", "manage_spec",
    "prepare_release_artifacts", "request_user_decision", "submit_for_testing", "sync_project_assets",
    "update_board_card", "vcs_checkpoint",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cursor", type=Path, required=True, help="Actual Cursor Agent CLI executable")
    args = parser.parse_args()
    cursor = args.cursor.absolute()
    if not cursor.is_file() or not os.access(cursor, os.X_OK):
        parser.error("Cursor Agent executable is unavailable")

    # Do not inherit accounts, profiles, API keys, Git config, or MCP overrides.
    clean = {k: os.environ[k] for k in ("LANG", "LC_ALL", "TMPDIR") if k in os.environ}
    os.environ.clear()
    os.environ.update(clean, PATH=os.defpath)
    helpers = runpy.run_path(str(ROOT / "scripts/verify-beginner-workflow-e2e.py"))
    git_checks = runpy.run_path(str(ROOT / "scripts/verify-git-import-e2e.py"))
    cli = ROOT / "target/debug/wpmmcc-dev"
    desktop = ROOT / "target/debug/wpmmcc-desktop"

    with tempfile.TemporaryDirectory(prefix="wpmmcc-cursor-e2e-") as tmp:
        fixture = Path(tmp).resolve()
        profile = "cursor-adapter-e2e"
        home, bin_dir, project = (fixture / key for key in ("home", "bin", "project"))
        home.mkdir(mode=0o700)
        bin_dir.mkdir()
        (bin_dir / "cursor-agent").symlink_to(cursor)
        env = helpers["clean_env"](home, {
            "PATH": os.pathsep.join([str(bin_dir), os.defpath]),
            "AGENT_CLI_CREDENTIAL_STORE": "file", "DO_NOT_TRACK": "1",
            "XDG_CACHE_HOME": str(home / ".cache"), "NODE_DISABLE_COMPILE_CACHE": "1", "NO_COLOR": "1",
        })
        base = [str(cli), "--json", "--profile", profile]
        owner = subprocess.Popen([*base, "__owner"], env=env, stdout=subprocess.DEVNULL)
        bridge = helpers["DesktopUiBridge"](desktop, home, profile)

        def cli_call(*command):
            proc = subprocess.run([*base, *command], env=env, capture_output=True, text=True, timeout=20)
            data = json.loads(proc.stdout)
            assert proc.returncode == 0 and data["ok"], data.get("error")
            return data["data"]

        def adapter(status):
            result = bridge.dispatch(project, {"command": f"agent_{status}", "params": {
                "agent_id": "cursor", "scope": "project",
            }})
            assert result["ok"], result.get("error")
            return result["data"]

        try:
            git_checks["wait_owner"](home, profile, owner)
            detected = next(row for row in cli_call("agents", "scan") if row["id"] == "cursor")
            assert detected["status"] == "installed_not_connected", detected["status"]
            print("PASS Owner detects a Cursor Agent CLI-only installation", flush=True)

            cli_call("init", "--dir", str(project), "--name", "Cursor fixture", "--project-type", "script")
            subprocess.run(["git", "init", "-q", str(project)], env=env, check=True, timeout=10)
            nested = project / "src" / "nested"
            nested.mkdir(parents=True)
            cfg = project / ".cursor/mcp.json"
            cfg.parent.mkdir()
            other = {"command": "/usr/bin/false", "args": []}
            cfg.write_text(json.dumps({"mcpServers": {"user-fixture": other}}))

            bridge.start()
            status = adapter("install")
            assert status["status"] == "connected_healthy", status["status"]
            saved = json.loads(cfg.read_text())["mcpServers"]
            assert saved["user-fixture"] == other and Path(saved["wpmmcc-dev"]["command"]).is_file()
            assert (project / ".cursor/rules/wpmmcc-dev.mdc").is_file()

            def cursor_call(*command):
                proc = subprocess.run(
                    [str(cursor), "--workspace", str(project), "mcp", *command],
                    cwd=nested, env=env, capture_output=True, text=True, timeout=25,
                )
                assert proc.returncode == 0, (command, proc.stdout[-1500:], proc.stderr[-1500:])
                return proc.stdout

            cursor_call("enable", "wpmmcc-dev")
            result = cursor_call("list-tools", "wpmmcc-dev")
            assert all(re.search(rf"\b{tool}\b", result) for tool in TOOLS), result
            assert not re.search(r"\b(project_delete|release_export|agent_install)\b", result), result
            print("PASS actual Cursor Agent from a nested cwd loaded 11 tools from Desktop-installed config", flush=True)

            adapter("uninstall")
            assert json.loads(cfg.read_text())["mcpServers"] == {"user-fixture": other}
            assert not (project / ".cursor/rules/wpmmcc-dev.mdc").exists()
            assert not (home / ".cursor/mcp.json").exists()
            print("PASS project uninstall preserved the other server and did not write global MCP config", flush=True)
        finally:
            bridge.stop()
            helpers["stop_proc"](owner)


if __name__ == "__main__":
    main()

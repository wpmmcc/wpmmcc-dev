#!/usr/bin/env python3
"""Play a deterministic browser game through the real Desktop local preview proxy."""

import argparse
import json
import runpy
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
PROFILE = "game-preview-e2e"
HTTP = build_opener(ProxyHandler({}))

GAME = """<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Treasure Steps</title>
<link rel="icon" href="data:,">
<style>main{max-width:30rem;margin:4rem auto;font:1.3rem system-ui}
pre{padding:1rem;background:#eef;line-height:1.4}</style>
<main>
<h1>Treasure Steps</h1>
<p>Use the arrow keys to reach T. X blocks your path.</p>
<pre id="board" aria-label="Board"></pre>
<p id="status" role="status"></p>
<p id="best"></p>
<button id="reset">New game</button>
</main>
<script>
const bestKey = "treasure-steps-best";
let x, y, moves, won;
function draw(message) {
  document.querySelector("#board").textContent = [0,1,2].map(row =>
    [0,1,2].map(col => col === x && row === y ? "P" :
      row === 1 && col === 1 ? "X" : row === 2 && col === 2 ? "T" : ".").join(" ")
  ).join("\\n");
  document.querySelector("#status").textContent = message;
  document.querySelector("#best").textContent = "Best: " + (localStorage.getItem(bestKey) || "none");
}
function reset() { x = y = moves = 0; won = false; draw("Moves: 0"); }
document.querySelector("#reset").addEventListener("click", reset);
document.addEventListener("keydown", event => {
  const step = {ArrowRight:[1,0], ArrowDown:[0,1], ArrowLeft:[-1,0], ArrowUp:[0,-1]}[event.key];
  if (!step || won) return;
  event.preventDefault();
  const nx = x + step[0], ny = y + step[1];
  if (nx < 0 || nx > 2 || ny < 0 || ny > 2 || (nx === 1 && ny === 1)) {
    draw("Blocked; moves: " + moves);
    return;
  }
  x = nx; y = ny; moves++;
  won = x === 2 && y === 2;
  if (won && moves < Number(localStorage.getItem(bestKey) || Infinity)) localStorage.setItem(bestKey, moves);
  draw(won ? `Treasure found in ${moves} moves` : `Moves: ${moves}`);
});
reset();
</script>
"""


def run(cli, desktop, browser, scratch):
    helper = runpy.run_path(str(ROOT / "scripts/verify-beginner-workflow-e2e.py"))
    home = scratch / "home"
    home.mkdir(mode=0o700)
    env = helper["clean_env"](home)
    base = [str(cli), "--json", "--profile", PROFILE]
    owner = subprocess.Popen([*base, "__owner"], env=env, stdout=subprocess.DEVNULL)
    bridge = helper["DesktopUiBridge"](desktop, home, PROFILE)
    project = scratch / "treasure"
    daemon = home / f".wpmmcc-dev-{PROFILE}" / "daemon.json"
    session = f"wpmmcc-game-{secrets.token_hex(6)}"
    opened, preview, started = False, False, False

    def call(*args, scoped=True):
        scope = ["--project-dir", str(project)] if scoped else []
        proc = subprocess.run([*base, *scope, *map(str, args)], env=env,
                              capture_output=True, text=True, timeout=40)
        response = json.loads(proc.stdout)
        assert proc.returncode == 0 and response["ok"], (args, response.get("error"))
        return response["data"]

    def web(*args):
        result = subprocess.run([browser, "--session", session, *args],
                                capture_output=True, text=True, timeout=35)
        if result.returncode:
            raise RuntimeError(f"Browser {args[0]} failed: {result.stderr.strip()}")
        return result.stdout.strip()

    def shutdown_request():
        info = json.loads(daemon.read_text(encoding="utf-8"))
        return Request(f"http://{info['listen_addr']}/v1/owner/shutdown", method="POST",
                       headers={"Authorization": f"Bearer {info['token']}"})

    try:
        deadline = time.monotonic() + 12
        while not daemon.is_file():
            assert owner.poll() is None and time.monotonic() < deadline, "Isolated Owner did not start"
            time.sleep(0.05)
        call("init", "--dir", project, "--name", "Treasure Steps", "--project-type", "web", scoped=False)
        (project / "site").mkdir()
        (project / "site/index.html").write_text(GAME, encoding="utf-8")
        (project / "serve.py").write_text(
            "import os\nfrom functools import partial\n"
            "from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer\n"
            "class Handler(SimpleHTTPRequestHandler):\n"
            "    protocol_version = 'HTTP/1.1'\n"
            "handler = partial(Handler, directory='site')\n"
            "ThreadingHTTPServer(('127.0.0.1', int(os.environ['WPMMCC_PORT'])), handler).serve_forever()\n",
            encoding="utf-8",
        )
        start = f"{shlex.quote(sys.executable)} serve.py"
        (project / "workspace.toml").write_text(
            'schema_version = "1.0"\nprofile = "web"\n[[services]]\n'
            'id = "game"\nlabel = "Treasure Steps"\nprovider = "local-process"\n'
            f"port = {helper['reserve_port']()}\nstart_cmd = {json.dumps(start)}\n",
            encoding="utf-8",
        )
        started = True
        port = call("env", "up", "--service", "game")["port"]
        upstream = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + 10
        while True:
            try:
                with HTTP.open(upstream, timeout=2) as response:
                    assert response.read().decode("utf-8") == GAME
                break
            except URLError:
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"Game origin did not start: {call('env', 'logs', '--service', 'game')}")
                time.sleep(0.1)
        bridge.start()
        assert owner.poll() is None, "Desktop attachment replaced the Owner with a running native service"
        try:
            with HTTP.open(shutdown_request(), timeout=5):
                raise AssertionError("Owner shut down despite a running native service")
        except HTTPError as error:
            with error:
                details = json.load(error)
                assert error.code == 409 and details["code"] == "RESOURCE_BUSY" and details["retryable"]
        status, body = helper["http_json"](
            f"{bridge.base_url}/api/ui/owner/restart", method="POST",
            json_body={"safe_mode": False}, headers={"X-Wpmmcc-Ui-Token": bridge.token},
        )
        assert status == 503 and body["error"]["code"] == "RESOURCE_BUSY", (status, body)
        print("PASS Desktop attachment and refused restart preserve the running CLI Owner", flush=True)
        url = bridge.preview_start("game", upstream)["proxy_url"]
        preview = True
        proxy = urlsplit(url)
        assert proxy.hostname == "127.0.0.1" and proxy.port != port, url
        try:
            with HTTP.open(url, timeout=5) as response:
                assert b"<h1>Treasure Steps</h1>" in response.read()
        except HTTPError as error:
            detail = error.read(1024).decode("utf-8")
            try:
                with HTTP.open(upstream, timeout=2) as response:
                    origin_status = str(response.status)
            except URLError as origin_error:
                origin_status = str(origin_error)
            logs = call("env", "logs", "--service", "game")["logs"]["excerpt"]
            raise RuntimeError(f"Preview proxy returned {error.code}: {detail}\n"
                               f"Direct origin afterward: {origin_status}\nOrigin log:\n{logs}") from error
        opened = True
        web("--allowed-domains", "127.0.0.1", "open", url)
        try:
            web("wait", "--text", "Moves: 0")
        except RuntimeError as error:
            raise RuntimeError(f"{error}\n{web('snapshot')}\n{web('errors', '--json')}") from error
        web("press", "ArrowRight")
        web("wait", "--text", "Moves: 1")
        web("press", "ArrowDown")
        web("wait", "--text", "Blocked; moves: 1")
        for key in ("ArrowRight", "ArrowDown", "ArrowDown"):
            web("press", key)
        web("wait", "--text", "Treasure found in 4 moves")
        web("find", "role", "button", "click", "--name", "New game")
        web("wait", "--text", "Moves: 0")
        web("reload")
        web("wait", "--text", "Best: 4")
        print("PASS Chromium played moves, hit an obstacle, won, restarted and retained the best score via Desktop preview",
              flush=True)

        bridge.preview_stop("game")
        preview = False
        call("env", "down", "--service", "game")
        started = False
        for stopped_port in (port, proxy.port):
            try:
                with socket.create_connection(("127.0.0.1", stopped_port), timeout=2):
                    raise AssertionError("Fixture port is still listening after stop")
            except ConnectionRefusedError:
                pass
        assert (project / "site/index.html").read_text(encoding="utf-8") == GAME
        with HTTP.open(shutdown_request(), timeout=5) as response:
            assert json.load(response)["shutting_down"]
        assert owner.wait(timeout=10) == 0
        print("PASS native game and preview stopped, with source retained", flush=True)
    finally:
        try:
            if opened:
                web("close")
        finally:
            try:
                if preview:
                    bridge.preview_stop("game")
                if started:
                    call("env", "down", "--service", "game")
            finally:
                bridge.stop()
                helper["stop_proc"](owner)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/debug")
    args = parser.parse_args()
    cli = args.bin_dir.resolve() / "wpmmcc-dev"
    desktop = cli.with_name("wpmmcc-desktop")
    browser = shutil.which("agent-browser")
    if not browser or not cli.is_file() or not desktop.is_file():
        parser.error("requires agent-browser and built wpmmcc-dev and wpmmcc-desktop")
    with tempfile.TemporaryDirectory(prefix="wpmmcc-game-preview-") as tmp:
        run(cli, desktop, browser, Path(tmp))


if __name__ == "__main__":
    main()

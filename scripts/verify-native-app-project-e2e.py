#!/usr/bin/env python3
"""Build and exercise two independent AppKit projects through a real local Owner."""

import argparse
import hashlib
import json
import os
import plistlib
import runpy
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROFILE = "native-app-project-e2e"
EXECUTABLE = "ParcelCounter.app/Contents/MacOS/ParcelCounter"

OBJECTIVE_C = r"""#import <AppKit/AppKit.h>

@interface ParcelCounter : NSObject <NSApplicationDelegate>
@property(nonatomic, strong) NSTextField *countLabel;
@property(nonatomic, strong) NSButton *packButton;
@property(nonatomic, strong) NSButton *resetButton;
@property(nonatomic, strong) NSWindow *window;
@property(nonatomic, assign) NSInteger count;
@property(nonatomic, assign) NSInteger sequence;
@end

@implementation ParcelCounter

- (NSURL *)fixtureURL:(NSString *)name {
    return [NSURL fileURLWithPath:name];
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    NSString *saved = [NSString stringWithContentsOfURL:[self fixtureURL:@"count.txt"]
                                               encoding:NSUTF8StringEncoding
                                                  error:NULL];
    self.count = saved.integerValue;
    self.countLabel = [NSTextField labelWithString:@""];
    self.packButton = [NSButton buttonWithTitle:@"Pack one"
                                         target:self
                                         action:@selector(increment:)];
    self.resetButton = [NSButton buttonWithTitle:@"Reset count"
                                          target:self
                                          action:@selector(clear:)];
    NSStackView *layout = [NSStackView stackViewWithViews:@[
        self.countLabel, self.packButton, self.resetButton,
    ]];
    layout.orientation = NSUserInterfaceLayoutOrientationVertical;
    layout.spacing = 14;
    layout.translatesAutoresizingMaskIntoConstraints = NO;
    NSView *content = [[NSView alloc] init];
    [content addSubview:layout];
    [NSLayoutConstraint activateConstraints:@[
        [layout.centerXAnchor constraintEqualToAnchor:content.centerXAnchor],
        [layout.centerYAnchor constraintEqualToAnchor:content.centerYAnchor],
    ]];
    self.window = [[NSWindow alloc]
        initWithContentRect:NSMakeRect(0, 0, 360, 180)
                  styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable
                    backing:NSBackingStoreBuffered
                      defer:NO];
    self.window.contentView = content;
    self.window.title = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleName"];
    [self.window center];
    [self render];
    [self.window orderFrontRegardless];
    [NSTimer scheduledTimerWithTimeInterval:0.1
                                     target:self
                                   selector:@selector(poll:)
                                   userInfo:nil
                                    repeats:YES];
}

- (void)render {
    self.countLabel.stringValue = [NSString stringWithFormat:@"Packed parcels: %ld",
                                   (long)self.count];
}

- (void)save {
    NSString *value = [NSString stringWithFormat:@"%ld", (long)self.count];
    NSError *error = nil;
    if (![value writeToURL:[self fixtureURL:@"count.txt"]
                atomically:YES
                  encoding:NSUTF8StringEncoding
                     error:&error]) {
        [NSApp presentError:error];
        [NSApp terminate:nil];
    }
    [self render];
}

- (void)increment:(id)sender {
    self.count += 1;
    [self save];
}

- (void)clear:(id)sender {
    self.count = 0;
    [self save];
}

- (void)poll:(NSTimer *)timer {
    NSURL *request = [self fixtureURL:@"action.txt"];
    NSString *action = [NSString stringWithContentsOfURL:request
                                                encoding:NSUTF8StringEncoding
                                                   error:NULL];
    if (action != nil) {
        NSError *error = nil;
        if (![[NSFileManager defaultManager] removeItemAtURL:request error:&error]) {
            [NSApp presentError:error];
            [NSApp terminate:nil];
            return;
        }
        if ([action isEqualToString:@"pack"]) {
            [self.packButton performClick:nil];
        } else if ([action isEqualToString:@"reset"]) {
            [self.resetButton performClick:nil];
        } else {
            [NSApp terminate:nil];
            return;
        }
        self.sequence += 1;
    }
    NSDictionary *fields = @{
        @"count": @(self.count),
        @"label": self.countLabel.stringValue,
        @"title": self.window.title,
        @"visible": @(self.window.visible),
        @"window_number": @(self.window.windowNumber),
        @"sequence": @(self.sequence),
        @"pid": @([NSProcessInfo processInfo].processIdentifier),
    };
    NSError *error = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:fields options:0 error:&error];
    if (data == nil || ![data writeToURL:[self fixtureURL:@"window.json"]
                                 options:NSDataWritingAtomic
                                   error:&error]) {
        [NSApp presentError:error];
        [NSApp terminate:nil];
    }
}

@end

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        NSApplication *application = [NSApplication sharedApplication];
        [application setActivationPolicy:NSApplicationActivationPolicyAccessory];
        ParcelCounter *delegate __attribute__((objc_precise_lifetime)) =
            [[ParcelCounter alloc] init];
        application.delegate = delegate;
        [application run];
    }
    return 0;
}
"""


def run(cli, scratch):
    home = scratch / "home"
    home.mkdir(mode=0o700)
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": str(home), "USERPROFILE": str(home),
           "XDG_CONFIG_HOME": str(home / ".config"), "XDG_DATA_HOME": str(home / ".local/share"),
           "WPMMCC_SECRET_BACKEND": "file"}
    base = [str(cli), "--json", "--profile", PROFILE]
    helpers = runpy.run_path(str(ROOT / "scripts/verify-git-import-e2e.py"))

    def call(*args, project=None):
        scope = ["--project-dir", str(project)] if project else []
        proc = subprocess.run([*base, *scope, *args], cwd=scratch, env=env,
                              capture_output=True, text=True, timeout=70)
        response = json.loads(proc.stdout)
        if not response["ok"] or proc.returncode:
            raise RuntimeError(f"{args[:2]}: {response.get('error')}")
        return response["data"]

    def wait(check, timeout=10):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            result = check()
            if result:
                return result
            time.sleep(0.15)
        raise AssertionError(f"Timed out waiting for {check.__name__}")

    def setup(project):
        call("init", "--dir", str(project), "--name", f"Parcel Counter {project.name}", "--project-type", "app")
        binary = project / EXECUTABLE
        binary.parent.mkdir(parents=True)
        source = project / "main.m"
        source.write_text(OBJECTIVE_C, encoding="utf-8")
        info = binary.parents[1] / "Info.plist"
        info.write_bytes(plistlib.dumps({
            "CFBundleExecutable": "ParcelCounter", "CFBundleIdentifier": f"dev.wpmmcc.fixture.parcels.{project.name}",
            "CFBundleName": f"Parcel Counter {project.name}", "CFBundlePackageType": "APPL",
            "CFBundleShortVersionString": "1.0.0", "CFBundleVersion": "1",
        }))
        compile_app = f"/usr/bin/xcrun clang -fobjc-arc -framework AppKit main.m -o {EXECUTABLE}"
        (project / "workspace.toml").write_text(
            'schema_version = "1.0"\nprofile = "app"\n[[services]]\n'
            'id = "counter"\nlabel = "Parcel Counter"\nprovider = "local-process"\n'
            f"prepare_cmd = {json.dumps(compile_app)}\nstart_cmd = {json.dumps('exec ./' + EXECUTABLE)}\n", encoding="utf-8",
        )
        sign = "/usr/bin/plutil -lint ParcelCounter.app/Contents/Info.plist && "
        sign += "/usr/bin/codesign --force --sign - ParcelCounter.app && "
        sign += "/usr/bin/codesign --verify --deep --strict ParcelCounter.app"
        (project / "run.json").write_text(json.dumps({"schema_version": "1.0", "targets": [
            {"id": "verify_bundle", "label": "Verify local ad hoc bundle", "command": sign, "inputs": []},
        ]}), encoding="utf-8")
        call("env", "prepare", "--service", "counter", project=project)
        assert binary.is_file() and binary.stat().st_size > 0
        result = call("test", "run", "--target", "verify_bundle", project=project)
        assert result["exit_code"] == 0, "Bundle verification failed"
        return hashlib.sha256(source.read_bytes()).hexdigest()

    def window(project, sequence, count):
        def observed():
            try:
                row = json.loads((project / "window.json").read_text())
            except FileNotFoundError:
                return None
            if row["sequence"] != sequence or row["count"] != count:
                return None
            assert row["title"] == f"Parcel Counter {project.name}" and row["label"] == f"Packed parcels: {count}"
            assert row["visible"] and row["window_number"] > 0 and row["pid"] > 0
            return row
        return wait(observed)

    def click(project, action, sequence, count):
        marker = project / "action.txt"
        assert not marker.exists()
        temporary = marker.with_suffix(".tmp")
        temporary.write_text(action, encoding="utf-8")
        temporary.replace(marker)
        return window(project, sequence, count)

    attempted = set()

    def start(project, count):
        (project / "window.json").unlink(missing_ok=True)
        attempted.add(project)
        t0 = time.monotonic()
        call("env", "up", "--service", "counter", project=project)
        start_row = window(project, 0, count)
        ready = call("env", "status", project=project)["services"]
        assert any(s["service_id"] == "counter" and s["healthy"] for s in ready), ready
        return start_row, round(time.monotonic() - t0, 3)

    def stop(project, pid=None):
        call("env", "down", "--service", "counter", project=project)
        if pid:
            def exited():
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    return True
                return False
            wait(exited)
        attempted.discard(project)

    owner = subprocess.Popen([*base, "__owner"], cwd=scratch, env=env, stdout=subprocess.DEVNULL)
    a, b = scratch / "a", scratch / "b"
    try:
        helpers["wait_owner"](home, PROFILE, owner)
        source_hashes = {project: setup(project) for project in (a, b)}
        assert len(set(source_hashes.values())) == 1
        start_a, time_a = start(a, 0)
        start_b, time_b = start(b, 0)
        assert start_a["pid"] != start_b["pid"] and start_a["window_number"] != start_b["window_number"]
        live = call("env", "running")["services"]
        assert {row["pid"] for row in live} == {start_a["pid"], start_b["pid"]}, live
        click(a, "pack", 1, 1)
        click(a, "pack", 2, 2)
        click(b, "pack", 1, 1)
        click(b, "reset", 2, 0)
        assert window(a, 2, 2)["pid"] == start_a["pid"]
        print("PASS two real AppKit windows and separate click state", flush=True)
        stop(a, start_a["pid"])
        assert click(b, "pack", 3, 1)["pid"] == start_b["pid"]
        restart_a, time_restart = start(a, 2)
        assert restart_a["pid"] != start_a["pid"]
        assert window(b, 3, 1)["pid"] == start_b["pid"]
        stop(a, restart_a["pid"])
        stop(b, start_b["pid"])
        assert call("env", "running")["services"] == []
        for project, count in [(a, "2"), (b, "1")]:
            assert (project / "count.txt").read_text() == count
            assert hashlib.sha256((project / "main.m").read_bytes()).hexdigest() == source_hashes[project]
            assert (project / "workspace.toml").is_file() and (project / EXECUTABLE).is_file()
        print("PASS one app stopped without affecting its neighbor; restart retained data; both stopped", flush=True)
        return {
            "host": subprocess.check_output(["/usr/bin/sw_vers", "-productVersion"], text=True).strip(),
            "arch": os.uname().machine, "bundle_signature": "ad hoc", "visible_appkit_windows": 2,
            "initial_to_ready_seconds": [time_a, time_b], "restart_to_ready_seconds": time_restart,
            "a_counts": [0, 1, 2, 2], "b_counts": [0, 1, 0, 1], "remaining_owner_services": 0,
        }
    finally:
        try:
            for project in list(attempted):
                stop(project)
        finally:
            owner.terminate()
            owner.wait(timeout=12)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=ROOT / "target/debug/wpmmcc-dev")
    parser.add_argument("--report", type=Path, help="New output JSON file")
    args = parser.parse_args()
    if sys.platform != "darwin" or not __debug__ or not args.cli.is_file():
        parser.error("requires macOS, Python assertions and a built wpmmcc-dev CLI")
    if args.report and (args.report.exists() or args.report.is_symlink() or not args.report.parent.is_dir()):
        parser.error("--report must name a new file in an existing directory")
    with tempfile.TemporaryDirectory(prefix="wpmmcc-native-app-project-") as temp:
        result = run(args.cli.resolve(), Path(temp).resolve())
    if args.report:
        with args.report.open("x", encoding="utf-8") as report:
            json.dump(result, report, indent=2, ensure_ascii=False)
            report.write("\n")
    print("RESULT " + json.dumps(result, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()

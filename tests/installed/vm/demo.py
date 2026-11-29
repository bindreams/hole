# /// script
# requires-python = ">=3.12"
# ///
"""Run the release demonstration of a Hole MSI in a Windows 11 devvm guest, against a real Postern server.

The four bars: connect and disconnect five times per plugin, reboot connected and disconnected, routing rules, and
uninstall. Each check prints `PASS <id> <evidence>` or `FAIL <id> <evidence>`; the run ends with a tally and exits 1
on any FAIL. The person-facing steps go through the dashboard's own page, reached over WebView2's DevTools port
(guest/Demo.psm1). The install opens the MSI from Explorer at the signed-in user's own level and clicks through its
wizard (`--install wizard`, the default), or runs `msiexec /qn` from an elevated shell (`--install quiet`). The
wizard needs the recipe's `set: { uac: auto-approve }`: UAC's own prompt takes no input from the user's desktop, so
nothing here can click it, on the secure desktop or off it. The uninstall goes through Settings (guest/settings-uninstall.ps1), or `msiexec /x /qb` when Settings cannot be driven.

A run needs a fresh guest: `--fresh` removes the instance and creates it again from the recipe, a few minutes when the
image is cached. Logs of the run, Hole's own logs among them, land in `--out`.

    uv run tests/installed/vm/demo.py --msi target/release/hole.msi --configs <dir of Postern configs> \
        --server-ssh <ssh host of the server> --devvm "bash <path>/dv.sh" --fresh <recipe>.devvm.yaml

`--configs` holds one sslocal config per plugin, as Postern's portal serves them (`postern-<label>.json`). They hold a
password: keep them out of the repository. Every line printed and logged has the configs' server names and the
server's exit addresses replaced by `<server>` and `<server-ip>`.
"""

import argparse
import json
import re
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TextIO

GUEST_DIR = "C:/demo"
HERE = Path(__file__).resolve().parent
# Failure bound on a guest reboot, from the shutdown order to a signed-in desktop answering over SSH.
REBOOT_BOUND_SECONDS = 900
BARS = ("connect", "reboot", "routing", "uninstall")
_CHECK = re.compile(r"^(PASS|FAIL) (\S+) ?(.*)$")


@dataclass
class Run:
    devvm: list[str]
    vm: str
    out: Path
    redactions: dict[str, str]
    log: TextIO
    results: list[tuple[str, str, str]] = field(default_factory=list)

    def say(self, line: str) -> None:
        line = self.redact(line)
        print(line, flush=True)
        self.log.write(line + "\n")
        self.log.flush()

    def redact(self, text: str) -> str:
        for secret, token in self.redactions.items():
            text = text.replace(secret, token)
        return text

    def devvm_run(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            [*self.devvm, *args], check=False, capture_output=True, text=True, encoding="utf-8", errors="replace"
        )
        if check and result.returncode != 0:
            raise RuntimeError(f"devvm {args[0]} failed ({result.returncode}): {self.redact(result.stderr.strip())}")
        return result

    def copy(self, source: Path, guest_path: str) -> None:
        self.devvm_run("cp", str(source), f"{self.vm}:{guest_path}")

    def step(self, name: str, *args: str, elevated: bool = True) -> None:
        """Run one guest step, streaming its lines, and record its checks. Not elevated, it runs at the signed-in
        user's own level in their session."""
        self.say(f"== {name} {' '.join(args)}")
        command = [
            *self.devvm,
            "ssh",
            self.vm,
            *(["--elevated"] if elevated else []),
            "--",
            "pwsh",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            f"{GUEST_DIR}/steps.ps1",
            "-Step",
            name,
            *args,
        ]
        with subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace"
        ) as child:
            assert child.stdout is not None  # piped above
            for raw in child.stdout:
                line = re.sub(r"\x1b\[[0-9;]*m", "", raw.rstrip())
                if not line:
                    continue
                self.say(line)
                if m := _CHECK.match(self.redact(line)):
                    self.results.append((m[1], m[2], m[3]))
        if child.returncode != 0:
            self.results.append(("FAIL", f"{name}.step", f"the guest step exited with {child.returncode}"))
            self.say(f"FAIL {name}.step the guest step exited with {child.returncode}")

    def collect_logs(self, moment: str) -> None:
        """Copy Hole's and the installer's logs out of the guest, into `<out>/logs/<moment>`."""
        self.step("collect-logs", "-Plugin", moment)
        target = self.out / "logs"
        target.mkdir(parents=True, exist_ok=True)
        result = self.devvm_run("cp", f"{self.vm}:{GUEST_DIR}/collected/{moment}", str(target / moment), check=False)
        self.say(
            f"INFO logs at {target / moment}"
            if result.returncode == 0
            else f"INFO could not copy logs: {result.stderr.strip()}"
        )

    def boot_time(self) -> str | None:
        result = self.devvm_run(
            "ssh",
            self.vm,
            "--",
            "powershell",
            "-NoProfile",
            "-Command",
            "if ((Get-CimInstance Win32_ComputerSystem).UserName -and (Get-Process explorer -ErrorAction "
            "SilentlyContinue)) { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o') }",
            check=False,
        )
        text = result.stdout.strip()
        return text if result.returncode == 0 and text else None

    def reboot(self) -> bool:
        """Restart the guest and wait for a new boot with a user signed in. False after the bound."""
        before = self.boot_time()
        self.say(f"INFO rebooting the guest (booted {before})")
        self.devvm_run("ssh", self.vm, "--elevated", "--", "shutdown.exe", "/r", "/t", "0", check=False)
        deadline = time.monotonic() + REBOOT_BOUND_SECONDS
        while time.monotonic() < deadline:
            now = self.boot_time()
            if now and now != before:
                self.say(f"INFO the guest is back (booted {now})")
                return True
            time.sleep(5)
        self.results.append(("FAIL", "reboot.guest-back", f"no signed-in guest within {REBOOT_BOUND_SECONDS}s"))
        self.say(f"FAIL reboot.guest-back no signed-in guest within {REBOOT_BOUND_SECONDS}s")
        return False


def server_ips(host: str) -> list[str]:
    """The addresses the server's own outbound connections leave from, as an echo service sees them."""
    found = []
    for flag, url in (("-4", "https://api.ipify.org"), ("-6", "https://api64.ipify.org")):
        result = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", host, f"curl -X GET -s {flag} --max-time 20 {url}"],
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode == 0 and result.stdout.strip():
            found.append(result.stdout.strip())
    if not found:
        raise SystemExit(f"could not learn the server's exit address over ssh {host}")
    return found


def load_configs(folder: Path) -> dict[str, Path]:
    """One config file per plugin, keyed by the plugin its server names."""
    configs = {}
    for path in sorted(folder.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not data.get("servers"):
            continue
        configs[data["servers"][0].get("plugin") or "none"] = path
    if not configs:
        raise SystemExit(f"no sslocal config with a `servers` list in {folder}")
    return configs


def config_names(configs: dict[str, Path]) -> set[str]:
    names = set()
    for path in configs.values():
        for server in json.loads(path.read_text(encoding="utf-8"))["servers"]:
            names.add(server.get("address") or server.get("server"))
    return names


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--msi", type=Path, required=True)
    parser.add_argument("--configs", type=Path, required=True, help="folder of Postern client configs, one per plugin")
    parser.add_argument("--server-ssh", required=True, help="ssh host of the Postern server, to learn its exit address")
    parser.add_argument("--devvm", default="devvm", help="the devvm command, split as a shell would")
    parser.add_argument("--vm", default="hole-rel072", help="instance name")
    parser.add_argument("--fresh", type=Path, help="remove the instance and create it again from this recipe first")
    parser.add_argument("--bars", default=",".join(BARS), help=f"comma-separated subset of {','.join(BARS)}")
    parser.add_argument("--cycles", type=int, default=5)
    parser.add_argument(
        "--install",
        choices=("wizard", "quiet"),
        default="wizard",
        help="wizard: open the MSI from Explorer as the user and click through it; quiet: elevated msiexec /qn",
    )
    parser.add_argument(
        "--msi-property",
        action="append",
        default=[],
        metavar="NAME=VALUE",
        help="a property for a quiet install's msiexec, e.g. SUPPRESS_LAUNCH=1 (the app is then started at the user's own level)",
    )
    parser.add_argument("--out", type=Path, default=Path(".tmp/demo") / datetime.now().strftime("%Y%m%d-%H%M%S"))
    args = parser.parse_args()

    bars = [b for b in args.bars.split(",") if b]
    if unknown := set(bars) - set(BARS):
        parser.error(f"unknown bar(s): {', '.join(sorted(unknown))}")
    if args.msi_property and args.install != "quiet":
        parser.error("--msi-property needs --install quiet: a person opening the MSI passes no properties")
    configs = load_configs(args.configs)
    ips = server_ips(args.server_ssh)
    redactions = {name: "<server>" for name in config_names(configs)} | {ip: "<server-ip>" for ip in ips}
    args.out.mkdir(parents=True, exist_ok=True)
    log = (args.out / "demo.log").open("w", encoding="utf-8")
    run = Run(devvm=shlex.split(args.devvm), vm=args.vm, out=args.out, redactions=redactions, log=log)
    run.say(f"INFO msi {args.msi}, plugins {', '.join(configs)}, bars {', '.join(bars)}, log {args.out / 'demo.log'}")

    if args.fresh:
        run.devvm_run("rm", args.vm, check=False)
        run.say(f"INFO creating {args.vm} from {args.fresh}")
        subprocess.run(
            [*run.devvm, "up", "--name", args.vm, args.fresh.name],
            cwd=args.fresh.parent,
            check=True,
            stdout=subprocess.DEVNULL,
        )
    run.devvm_run(
        "ssh",
        args.vm,
        "--",
        "powershell",
        "-NoProfile",
        "-Command",
        f"New-Item -ItemType Directory -Force {GUEST_DIR}/configs | Out-Null",
    )
    for name in ("Demo.psm1", "Uia.psm1", "steps.ps1", "settings-uninstall.ps1"):
        run.copy(HERE / "guest" / name, f"{GUEST_DIR}/{name}")
    run.copy(args.msi, f"{GUEST_DIR}/hole.msi")
    for plugin, path in configs.items():
        run.copy(path, f"{GUEST_DIR}/configs/postern-{plugin}.json")

    run.step("baseline", "-ServerIps", ",".join(ips))
    if args.install == "wizard":
        run.step("install-wizard", elevated=False)
    properties = ["-MsiProperties", ",".join(args.msi_property)] if args.msi_property else []
    run.step("install", "-InstallMode", args.install, *properties)
    if "connect" in bars:
        for plugin in configs:
            run.step("connect", "-Plugin", plugin, "-Cycles", str(args.cycles))
    if "reboot" in bars:
        plugin = "galoshes" if "galoshes" in configs else next(iter(configs))
        for state in ("connected", "disconnected"):
            run.step("reboot-prepare", "-Expect", state, "-Plugin", plugin)
            if run.reboot():
                run.step("reboot-check", "-Expect", state)
    if "routing" in bars:
        for plugin in configs:
            run.step("routing", "-Plugin", plugin)
    run.collect_logs("before-uninstall")
    if "uninstall" in bars:
        run.step("uninstall")
        run.collect_logs("after-uninstall")

    failed = [r for r in run.results if r[0] == "FAIL"]
    run.say(f"== {len(run.results) - len(failed)} PASS, {len(failed)} FAIL")
    for _, check, evidence in failed:
        run.say(f"FAIL {check} {evidence}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

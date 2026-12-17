"""A macOS machine as the full-tunnel journey (`connect_journey.full_tunnel_journey`) sees it.

What it reads is the output of `route`, `netstat`, `ifconfig`, `scutil` and, as root, `pfctl`, which Hole's tunnel
and its Lockdown change; the `curl` is this process's own, run as the user of the test.
"""

import ctypes
import ipaddress
import os
import re
import select
import socket
import struct
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TypeVar

from connect_journey import (
    DEFAULT_ROUTE,
    ChangeWatch,
    MachineReadError,
    Resolver,
    Route,
    Settled,
    Snapshot,
    settle_on_notices,
)

from dmg_installer.installed_bridge import describe, sudo

# `scutil --dns` prints the resolvers of two sections; the second, for scoped queries, is the per-interface view of the
# same configuration and is left out.
_SCOPED_SECTION = "DNS configuration (for scoped queries)"

# configd posts this each time it has rebuilt the DNS configuration `scutil --dns` prints, which it does on its own
# run loop, after the call that changed a setting has returned.
_DNS_CHANGED = b"com.apple.system.SystemConfiguration.dns_configuration"

# The routing socket (`socket(PF_ROUTE, SOCK_RAW)`) is sent a message for each change to a route, an interface or an
# address. Each starts with the header every kind shares (`rt_msghdr`, `if_msghdr` and `ifa_msghdr`: `u_short` length,
# `u_char` version, `u_char` type), so the type is the byte at offset 3. Values from XNU's `net/route.h` (RTM_*); a Mac
# could not run this, CI is its measurement.
_ROUTE_HEADER = struct.Struct("=HBB")
_RTM_ADD, _RTM_DELETE, _RTM_CHANGE, _RTM_NEWADDR, _RTM_DELADDR, _RTM_IFINFO = 0x1, 0x2, 0x3, 0xC, 0xD, 0xE
# What the snapshot reads: routes (`netstat`), interfaces and addresses (`ifconfig`). `route -n get`, which the snapshot
# runs too, sends RTM_GET, which XNU delivers to every routing socket, so it is not a notice.
_ROUTE_CHANGES = frozenset({_RTM_ADD, _RTM_DELETE, _RTM_CHANGE, _RTM_IFINFO, _RTM_NEWADDR, _RTM_DELADDR})

# The label of the block-all rule Lockdown loads into pf (`tun_engine::routing::failclosed::macos::LOCKDOWN_PF_LABEL`).
LOCKDOWN_PF_LABEL = "hole-lockdown"

# What a full tunnel is asked to reach from outside the machine; a route lookup for it says which way it would leave.
_PROBE_ADDRESS = "1.1.1.1"

# The installed bridge's route record. Its directory is root's alone, so only root can tell whether it is there.
_ROUTE_RECORD = "/var/db/hole/state/bridge-routes.json"

T = TypeVar("T")

Read = Callable[..., str]


class _Transcript:
    """The commands one snapshot ran, each with what it printed in full: the text its parsers read."""

    def __init__(self) -> None:
        self._parts: list[str] = []

    def _run(self, command: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(command, capture_output=True, text=True, errors="replace")
        self._parts.append(f"$ {' '.join(command)}    (exit {result.returncode})\n{result.stdout}{result.stderr}")
        return result

    def output(self, *command: str) -> str:
        """The output of `command`; a failure raises."""
        result = self._run(command)
        if result.returncode != 0:
            raise MachineReadError(
                f"`{' '.join(command)}` exited {result.returncode}:\n{result.stdout}\n{result.stderr}"
            )
        return result.stdout

    def record(self, *command: str) -> None:
        """Run `command` for the transcript alone: what it says is not parsed, and a failure is part of what it says."""
        self._run(command)

    def note(self, text: str) -> None:
        self._parts.append(text)

    def text(self) -> str:
        return "\n".join(self._parts)


def _default_interface(read: Read) -> str:
    """`interface: en0` in `route -n get default`."""
    match = re.search(r"^\s*interface:\s*(\S+)", read("route", "-n", "get", "default"), re.MULTILINE)
    if match is None:
        raise MachineReadError("`route -n get default` names no interface: the machine has no default route")
    return match.group(1)


def _ipv4_network(destination: str) -> str:
    """`netstat` leaves the trailing zero octets of a network out (`128.0/1`), leaves out the length of a network whose
    length is 8 for each octet it prints (`1` is `1.0.0.0/8`) and of a host (`1.2.3.4`), and calls the whole of IPv4
    `default`; written in full it is the text every platform has for it."""
    if destination == "default":
        return DEFAULT_ROUTE
    address, slash, length = destination.partition("/")
    octets = address.split(".")
    if not all(octet.isdigit() for octet in octets) or len(octets) > 4:
        return destination
    if not slash:
        length = str(8 * len(octets))
    return ".".join(octets + ["0"] * (4 - len(octets))) + "/" + length


def _ipv6_network(destination: str) -> str:
    """`netstat` names the interface of a link-local destination (`fe80::%lo0/64`) and calls the whole of IPv6
    `default`; without them it is the text every platform has for it."""
    if destination == "default":
        return "::/0"
    address, slash, length = destination.partition("/")
    return address.partition("%")[0] + slash + length


def _routes(read: Read) -> list[Route]:
    """The rows of `netstat -rn`, without the neighbour entries (flag `L`) and the routes cloned for one destination
    (flag `W`), which the system adds and expires by itself. Static host routes stay."""
    routes = []
    for family in ("inet", "inet6"):
        for line in read("netstat", "-rn", "-f", family).splitlines():
            columns = line.split()
            # The title lines have fewer columns.
            if len(columns) < 4 or columns[0] == "Destination":
                continue
            destination, gateway, flags, interface = columns[:4]
            if {"L", "W"} & set(flags):
                continue
            network = _ipv4_network(destination) if family == "inet" else _ipv6_network(destination)
            routes.append(Route(network, gateway, interface, flags))
    return routes


def _interfaces(read: Read) -> tuple[list[str], list[str]]:
    """The interfaces of `ifconfig -a` and their addresses, without the temporary IPv6 ones, which the system replaces
    on its own timer."""
    interfaces: list[str] = []
    addresses = []
    for line in read("ifconfig", "-a").splitlines():
        if (heading := re.match(r"(\S+): flags=", line)) is not None:
            interfaces.append(heading.group(1))
        elif re.match(r"\s+inet6? ", line) is not None:
            # `inet 10.0.0.1 netmask 0xff000000`, `inet 10.0.0.1 --> 10.0.0.2 netmask ...`, `inet6 fe80::1%lo0 prefixlen 64`
            address = re.match(r"\s+inet6? (\S+) (?:--> \S+ )?(?:netmask|prefixlen) (\S+)", line)
            if address is None or not interfaces:
                raise MachineReadError(f"`ifconfig -a` printed an address line this reader does not know: {line!r}")
            if " temporary" not in line:
                addresses.append(f"{interfaces[-1]} {address.group(1)}/{address.group(2)}")
    return interfaces, addresses


def _resolvers(read: Read) -> list[Resolver]:
    """The resolvers of `scutil --dns`.

    A resolver's scope is its lines other than the nameservers. Four more are left out: the `resolver #N` heading and
    the `order` line, which place it among the others and so change when a resolver is added, and `flags` and `reach`, which say what the network
    can do now.
    """
    section = read("scutil", "--dns").split(_SCOPED_SECTION)[0]
    resolvers = []
    for block in re.split(r"^resolver #\d+\s*$", section, flags=re.MULTILINE)[1:]:
        fields = [
            (key.strip(), value.strip()) for key, _, value in (line.partition(":") for line in block.splitlines())
        ]
        scope = [
            f"{key}: {value}"
            for key, value in fields
            if key and not re.match(r"nameserver\[|flags$|reach$|order$", key)
        ]
        interface = next((re.search(r"\((\S+)\)", value) for key, value in fields if key == "if_index"), None)
        resolvers.append(
            Resolver(
                scope="; ".join(scope),
                servers=tuple(value for key, value in fields if key.startswith("nameserver[")),
                interface=interface.group(1) if interface is not None else "",
            )
        )
    return resolvers


def _firewall(read: Read) -> list[str]:
    """pf's state as root reads it: whether it is enabled (`pfctl -s info`), then its filter rules (`pfctl -s rules`)
    and its translation rules (`pfctl -s nat`), each in pf's order. The counters `pfctl -s info` prints change with
    every packet and are left out."""
    status = re.search(r"^Status: (Enabled|Disabled)\b", read("sudo", "-n", "pfctl", "-s", "info"), re.MULTILINE)
    if status is None:
        raise MachineReadError("`pfctl -s info` printed no `Status: Enabled` or `Status: Disabled` line")
    rules = [
        f"pf rule {line.strip()}" for line in read("sudo", "-n", "pfctl", "-s", "rules").splitlines() if line.strip()
    ]
    nat = [f"pf nat {line.strip()}" for line in read("sudo", "-n", "pfctl", "-s", "nat").splitlines() if line.strip()]
    return [f"pf {status.group(1)}", *rules, *nat]


class _MacChangeWatch:
    """Registrations for configd's DNS-changed post (`notify(3)`), as the bridge's own macOS tests wait on it
    (`tun_engine::test_utils::DnsConfigNotify`), and for the routing socket's messages about routes, interfaces and
    addresses, the other tables a snapshot reads."""

    def __init__(self) -> None:
        routes: socket.socket | None = None
        try:
            routes = socket.socket(socket.AF_ROUTE, socket.SOCK_RAW)
            notify = ctypes.CDLL(None)
            descriptor, token = ctypes.c_int(-1), ctypes.c_int(0)
            status = notify.notify_register_file_descriptor(
                ctypes.c_char_p(_DNS_CHANGED), ctypes.byref(descriptor), ctypes.c_int(0), ctypes.byref(token)
            )
            if status != 0:
                raise MachineReadError(
                    f"notify_register_file_descriptor for configd's DNS-changed post returned {status}"
                )
        except Exception as e:
            if routes is not None:
                routes.close()
            if isinstance(e, MachineReadError):
                raise
            raise MachineReadError(f"the change notices could not be set up: {type(e).__name__}: {e}") from e
        self._routes, self._notify = routes, notify
        self._descriptor, self._token = descriptor.value, token.value

    def close(self) -> None:
        """Release both registrations. A failure raises `MachineReadError`, after both were tried."""
        failures = []
        try:
            self._routes.close()
        except OSError as e:
            failures.append(f"closing the routing socket failed: {e}")
        # Cancelling closes the descriptor.
        status = self._notify.notify_cancel(ctypes.c_int(self._token))
        if status != 0:
            failures.append(f"notify_cancel returned {status}")
        if failures:
            raise MachineReadError("; ".join(failures))

    def _wait(self, seconds: float) -> bool:
        """Wait for a notice: configd's post, or a routing message of a kind in `_ROUTE_CHANGES`; other routing messages
        are read and passed over. `False` when none came within `seconds`. Messages still queued after a notice cost at
        most a reading each: the settle ends at the first reading that holds, however many are left."""
        deadline = time.monotonic() + seconds
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            ready = select.select([self._descriptor, self._routes], [], [], remaining)[0]
            noticed = False
            if self._descriptor in ready:
                # Each post writes the 4-byte token.
                os.read(self._descriptor, 4)
                noticed = True
            if self._routes in ready:
                _, _, kind = _ROUTE_HEADER.unpack_from(self._routes.recv(65536))
                noticed = noticed or kind in _ROUTE_CHANGES
            if noticed:
                return True

    def settle(self, read: Callable[[], T], settled: Callable[[T], bool]) -> Settled[T]:
        # A message waits in its socket or descriptor until it is read, so none is lost between a reading and the wait.
        return settle_on_notices(
            read, settled, arm=lambda: None, wait=self._wait, source="configd (a DNS change) or the routing socket"
        )


class MacMachine:
    def default_interface(self) -> str:
        return _default_interface(_Transcript().output)

    def default_interface_address(self) -> str:
        address = _Transcript().output("ipconfig", "getifaddr", self.default_interface()).strip()
        if not address:
            raise MachineReadError("`ipconfig getifaddr` printed no address for the default interface")
        return address

    def far_side_address(self) -> str:
        """The default interface's own IPv4 address.

        For an address of its own the system delivers locally whatever the host route for it says, and the product
        installs and removes that route all the same.
        """
        return self.default_interface_address()

    def snapshot(self) -> Snapshot:
        transcript = _Transcript()
        interfaces, addresses = _interfaces(transcript.output)
        routes = _routes(transcript.output)
        resolvers = _resolvers(transcript.output)
        firewall = _firewall(transcript.output)
        # Not parsed: where the system would send a packet for an address, by the default interface's own scope and by
        # the whole table, which the split routes of a tunnel answer differently.
        try:
            transcript.record("route", "-n", "get", "-ifscope", _default_interface(transcript.output), _PROBE_ADDRESS)
        except MachineReadError as e:
            transcript.note(f"no scoped route lookup: {e}")
        transcript.record("route", "-n", "get", _PROBE_ADDRESS)
        return Snapshot(
            interfaces=tuple(sorted(interfaces)),
            routes=tuple(sorted(routes)),
            addresses=tuple(sorted(addresses)),
            resolvers=tuple(sorted(resolvers)),
            firewall=tuple(firewall),
            raw=transcript.text(),
        )

    @contextmanager
    def watch_changes(self) -> Iterator[ChangeWatch]:
        watch = _MacChangeWatch()
        try:
            yield watch
        finally:
            watch.close()

    def lockdown_block_problems(self, snapshot: Snapshot) -> list[str]:
        """What keeps `snapshot` from showing Lockdown's block in force: pf enabled, with the rule that carries its
        label."""
        problems = []
        if "pf Enabled" not in snapshot.firewall:
            problems.append(
                f"pf is not enabled: {[line for line in snapshot.firewall if not line.startswith('pf rule')]}"
            )
        if not any(line.startswith("pf rule ") and LOCKDOWN_PF_LABEL in line for line in snapshot.firewall):
            problems.append(f"pf holds no rule labelled {LOCKDOWN_PF_LABEL!r}: {list(snapshot.firewall)}")
        return problems

    def left_out_of_tunnel(self) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        """`0.0.0.0/8` and `::/16`: a split holding the unspecified address would take the scoped default-route
        lookup of a socket bound to an interface."""
        return (ipaddress.IPv4Network("0.0.0.0/8"), ipaddress.IPv6Network("::/16"))

    def route_record_present(self) -> bool:
        check = sudo("sh", "-c", 'if [ -e "$1" ]; then echo present; else echo absent; fi', "sh", _ROUTE_RECORD)
        answer = check.stdout.strip()
        if check.returncode != 0 or answer not in ("present", "absent"):
            raise MachineReadError(f"whether {_ROUTE_RECORD} is there could not be read as root:\n{describe(check)}")
        return answer == "present"

    def run_curl(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["curl", *args], capture_output=True, text=True, encoding="utf-8", errors="replace")

    def run_python(self, script: Path, *args: str) -> subprocess.CompletedProcess[str]:
        command = [sys.executable, str(script), *args]
        return subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace")

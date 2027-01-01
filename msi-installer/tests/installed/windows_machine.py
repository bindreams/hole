"""A Windows machine as the full-tunnel journey (`connect_journey.full_tunnel_journey`) sees it.

What the operating system says is read by `.github/scripts/network-state.ps1`, from this elevated process: the
answers do not depend on who asks. The `curl` is the person's, run by the de-elevated child of `member.py`.
"""

import ctypes
import ipaddress
import json
import os
import re
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TypeVar

from connect_journey import (
    PING_SECONDS,
    ChangeWatch,
    MachineReadError,
    Resolver,
    Route,
    Settled,
    Snapshot,
    settle_on_notices,
)
from member import UnelevatedMember
from support import SCRIPTS, STATE_DIR, run_bounded

NETWORK_STATE = SCRIPTS / "network-state.ps1"

# The `curl` Windows ships, not whichever one a `PATH` names first.
CURL = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "curl.exe"
# The `ping` Windows ships, likewise.
PING = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "PING.EXE"

# What Windows lists as the IPv6 DNS servers of an interface that was given none.
_NO_IPV6_SERVER = ("fec0:0:0:ffff::1", "fec0:0:0:ffff::2", "fec0:0:0:ffff::3")

T = TypeVar("T")

_AF_UNSPEC = 0
# `PIPINTERFACE_CHANGE_CALLBACK`, `PIPFORWARD_CHANGE_CALLBACK` and `PUNICAST_IPADDRESS_CHANGE_CALLBACK` share one
# shape: (context, the changed row or NULL, the notification type).
_CHANGE_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int)

# What `ConvertInterfaceAliasToLuid` returns when no interface's alias is or begins with the one given
# (ERROR_INVALID_PARAMETER).
_ALIAS_NOT_FOUND = 87
# What `ConvertInterfaceLuidToAlias` returns when no interface has the LUID (ERROR_FILE_NOT_FOUND).
_LUID_NOT_FOUND = 2
# `NDIS_IF_MAX_STRING_SIZE`, and the NUL that ends the alias.
_ALIAS_SIZE = 256
# What `CompareStringOrdinal` returns for equal strings.
_CSTR_EQUAL = 2

# Callbacks of registrations whose cancel failed: IP Helper may still call them, so they are never freed.
_UNCANCELLED_CALLBACKS: list = []


class _IpChangeWatch:
    """Registrations for IP Helper's notices of a change to an IP interface, a route or a unicast address
    (`NotifyIpInterfaceChange`, `NotifyRouteChange2`, `NotifyUnicastIpAddressChange`), made before the command whose
    changes they wait for runs.

    These are the tables `network-state.ps1` reads its interfaces, routes and addresses from. Windows publishes no
    notice for a change of an interface's DNS servers; DNS needs no wait of its own (see `network-state.ps1`).
    """

    def __init__(self) -> None:
        library = ctypes.WinDLL("iphlpapi")
        library.CancelMibChangeNotify2.argtypes = [ctypes.c_void_p]
        library.CancelMibChangeNotify2.restype = ctypes.c_ulong
        self._cancel = library.CancelMibChangeNotify2
        self._changed = threading.Event()
        # Held for as long as the registrations are: IP Helper calls it from its own threads.
        self._callback = _CHANGE_CALLBACK(lambda context, row, kind: self._changed.set())
        self._handles: list[ctypes.c_void_p] = []
        try:
            for name in ("NotifyIpInterfaceChange", "NotifyRouteChange2", "NotifyUnicastIpAddressChange"):
                register = getattr(library, name)
                register.argtypes = [
                    ctypes.c_ushort,
                    _CHANGE_CALLBACK,
                    ctypes.c_void_p,
                    ctypes.c_ubyte,
                    ctypes.POINTER(ctypes.c_void_p),
                ]
                register.restype = ctypes.c_ulong
                handle = ctypes.c_void_p()
                status = register(_AF_UNSPEC, self._callback, None, 0, ctypes.byref(handle))
                if status != 0:
                    raise MachineReadError(f"{name} returned error {status}")
                self._handles.append(handle)
        except BaseException as registration:
            try:
                self.close()
            except MachineReadError as e:
                # The registration's own text stays in what `watching` gets.
                if isinstance(registration, MachineReadError):
                    raise MachineReadError(f"{registration}; {e}") from registration
                if isinstance(registration, Exception):
                    raise MachineReadError(f"{type(registration).__name__}: {registration}; {e}") from registration
            raise

    def close(self) -> None:
        """Cancel every registration. A cancel that fails raises `MachineReadError`, after the others were tried."""
        statuses = [self._cancel(handle) for handle in self._handles]
        self._handles.clear()
        if any(statuses):
            _UNCANCELLED_CALLBACKS.append(self._callback)
            raise MachineReadError(f"CancelMibChangeNotify2 returned {statuses}")

    def settle(self, read: Callable[[], T], settled: Callable[[T], bool]) -> Settled[T]:
        return settle_on_notices(
            read,
            settled,
            # A notice that comes after this is seen by the wait; one before it is in the reading that follows.
            arm=self._changed.clear,
            wait=self._changed.wait,
            source="IP Helper (interface, route or address)",
        )


# The installed bridge's route record: one that names a start of the computer, or none.
_ROUTE_RECORD_NAME = re.compile(r"bridge-routes(\.[A-Za-z0-9-]+)?\.json")


@dataclass(frozen=True)
class WindowsMachine:
    person: UnelevatedMember

    def _state(self, what: str) -> str:
        command = ["pwsh", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(NETWORK_STATE)]
        try:
            result = run_bounded([*command, "-What", what], f"network-state.ps1 -What {what}")
        except TimeoutError as e:
            raise MachineReadError(str(e)) from e
        if result.returncode != 0:
            raise MachineReadError(f"network-state.ps1 -What {what} exited {result.returncode}:\n{result.stderr}")
        return result.stdout

    def default_interface(self) -> str:
        return self._state("default-interface").strip()

    def default_interface_address(self) -> str:
        return self._state("default-address").strip()

    def snapshot(self) -> Snapshot:
        text = self._state("snapshot")
        try:
            state = json.loads(text)
        except json.JSONDecodeError as e:
            raise MachineReadError(f"network-state.ps1 -What snapshot printed no JSON ({e}):\n{text}") from e
        return Snapshot(
            # One entry per interface and address family.
            interfaces=tuple(sorted(set(state["interfaces"]))),
            routes=tuple(
                sorted(
                    Route(route["destination"], route["gateway"], route["interface"], f"metric {route['metric']}")
                    for route in state["routes"]
                )
            ),
            addresses=tuple(sorted(state["addresses"])),
            resolvers=tuple(
                sorted(
                    Resolver(
                        scope=f"{dns['interface']} {dns['family']}",
                        servers=() if tuple(dns["servers"]) == _NO_IPV6_SERVER else tuple(dns["servers"]),
                        interface=dns["interface"],
                    )
                    for dns in state["dns"]
                )
            ),
            raw=f"$ network-state.ps1 -What snapshot\n{text}",
        )

    def persistent_routes(self) -> tuple[Route, ...]:
        """The routes of the persistent store, which Windows adds back to an adapter when it comes back. The snapshot
        reads the active store only."""
        text = self._state("persistent-routes")
        try:
            routes = json.loads(text)
        except json.JSONDecodeError as e:
            raise MachineReadError(f"network-state.ps1 -What persistent-routes printed no JSON ({e}):\n{text}") from e
        return tuple(
            Route(route["destination"], route["gateway"], route["interface"], f"metric {route['metric']}")
            for route in routes
        )

    def interface_named(self, alias: str) -> bool:
        """Whether an interface, one with no IP on it included, has the whole alias `alias`, in any case."""
        iphlpapi = ctypes.WinDLL("iphlpapi")
        luid = ctypes.c_uint64()
        status = iphlpapi.ConvertInterfaceAliasToLuid(ctypes.c_wchar_p(alias), ctypes.byref(luid))
        if status == _ALIAS_NOT_FOUND:
            return False
        if status != 0:
            raise MachineReadError(f"ConvertInterfaceAliasToLuid({alias!r}) returned error {status}")
        # Where no interface has the alias, the call answers one whose alias begins with it.
        found = ctypes.create_unicode_buffer(_ALIAS_SIZE)
        status = iphlpapi.ConvertInterfaceLuidToAlias(ctypes.byref(luid), found, ctypes.c_size_t(_ALIAS_SIZE))
        if status == _LUID_NOT_FOUND:
            return False
        if status != 0:
            raise MachineReadError(f"ConvertInterfaceLuidToAlias({luid.value:#x}) returned error {status}")
        same = ctypes.WinDLL("kernel32").CompareStringOrdinal(found, -1, ctypes.c_wchar_p(alias), -1, True)
        return same == _CSTR_EQUAL

    @contextmanager
    def watch_changes(self) -> Iterator[ChangeWatch]:
        watch = _IpChangeWatch()
        try:
            yield watch
        finally:
            watch.close()

    def left_out_of_tunnel(self) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        """None: the split routes are the halves of each family."""
        return ()

    def route_record_present(self) -> bool:
        try:
            names = os.listdir(STATE_DIR)
        except FileNotFoundError:
            return False
        except OSError as e:
            raise MachineReadError(f"{STATE_DIR} could not be listed: {type(e).__name__}: {e}") from e
        return any(_ROUTE_RECORD_NAME.fullmatch(name) for name in names)

    def run_curl(self, *args: str) -> subprocess.CompletedProcess[str]:
        return self._run_as_person([str(CURL), *args])

    def run_ping(self, address: str) -> subprocess.CompletedProcess[str]:
        # Measured: ping returns as soon as an answer arrives, an ICMP error too, so `-w` is only the failure bound.
        return self._run_as_person([str(PING), "-n", "1", "-w", str(PING_SECONDS * 1000), address])

    def run_python(self, script: Path, *args: str) -> subprocess.CompletedProcess[str]:
        return self._run_as_person([sys.executable, str(script), *args])

    def _run_as_person(self, command: list[str]) -> subprocess.CompletedProcess[str]:
        """Run `command` in the person's de-elevated child (`UnelevatedMember.recorded_command`)."""
        exe, *args = command
        try:
            record = self.person.recorded_command(Path(exe), *args)
        except TimeoutError as e:
            # Returned as a failed command, not raised: the journey reports it, with the bridge's log.
            return subprocess.CompletedProcess(command, returncode=-1, stdout="", stderr=f"(killed: {e})")
        return subprocess.CompletedProcess(command, record["exit_code"], record["stdout"], record["stderr"])

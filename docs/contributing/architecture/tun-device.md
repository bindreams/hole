# The TUN device: its name and its IPv6 address

`Device::build` ({src}`crates/tun-engine/src/device.rs`) opens the {term}`TUN` device the datapath reads. A change to it
has to respect two things: where the device's name comes from, and why the device holds an IPv6
address on the operating system's interface as well as inside Hole's own network stack. For the routes that point
traffic at the device, and what a user sees, read [the TUN device and the
routes](../../how-it-works/tun.md) first.

## The device name has one source

After the device is open, the only correct source of its name is `Device::identity().alias()`, a `TunIdentity`
({src}`crates/tun-engine/src/device/identity.rs`). A `TunIdentity` holds the adapter's LUID and alias, and nothing but an
opened `Device` can produce one (the `synthetic` constructor is test-only), so a name that was merely requested cannot
stand in for an opened device. The `Arc` that owns it belongs to the open `Device`, which the packet engine consumes.
Everything else gets a `Weak` (`Dispatcher::identity_while_open`) and upgrades it at the moment it uses the identity
(`TunIdentity::of_open_device`), because the LUID and the name of an adapter that has gone away do not name Hole's
device any more. An upgrade that fails is `RoutingError::TunClosed`.

On Windows the name is for people, and for records that hold nothing else: a person or another program can change it
while the device is open. Hole knows its own adapter by the LUID while it is open and by its GUID (`HOLE_ADAPTER_GUID`)
otherwise, and looks up only other adapters by name.

The name is requested differently per platform, through `TunName`
({src}`crates/tun-engine/src/device/config.rs`):

| Platform | Variant                 | What happens                                                                                                                                               |
| -------- | ----------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Windows  | `Requested("hole-tun")` | wintun creates an adapter with that name, or opens the one it created with it. The name is `WINDOWS_TUN_ALIAS` ({src}`crates/bridge/src/proxy/config.rs`). |
| macOS    | `KernelAssigned`        | The `tun` crate leaves the name unset, and the kernel picks the next free `utunN`.                                                                         |

On both, `Device::build` then reads the name the opened device has. A failed read fails the open only where the kernel
chose the name. On Windows nothing finds the adapter by its name, so the requested one stands in.

`Device::build` refuses `KernelAssigned` on any other platform with `DeviceError::InvalidConfig`. On macOS the `tun`
crate, not Hole, refuses a requested name that does not already look like `utunN`, which is why `hole-tun` cannot be
asked for there.

Who reads the identity afterwards:

- `Routing::install` adds the split routes on it: on Windows by the LUID, on macOS by the alias. It is handed the
  `Weak`, which dies right after the device closes, also when the packet loop ends by itself. `SystemRouting` keeps the
  `Weak` from before its first route command: until the device closes, `Routing::upstream` leaves the TUN out of the
  machine's default routes, and `Routing::enters_tun` answers for it. An install into a closed device fails with
  `RoutingError::TunClosed` before its first route command. One that finds no interface to add a split on fails with
  `RoutingError::RouteSetup`, and whether [Windows removed the adapter](#when-windows-removes-the-adapter) is decided
  afterwards.
- `Routing::install_lockdown` permits the TUN interface in the cover: on Windows by the LUID, on macOS by the alias
  ([what the cover permits](kill-switch.md#what-the-cover-permits)).
- On Windows, the LUID goes to the DNS-egress confinement and to the interface-metric call in `Dispatcher::new`.
- The macOS DNS apply takes the identity as a parameter and does not read it: the steering key it publishes covers the
  machine, not one interface ([the DNS forwarder](dns-forwarder.md#how-the-operating-system-reaches-it)).

```{dropdown} Windows: an adapter already named hole-tun
Hole asks wintun to open an adapter by the requested name and creates one only when there is none, so a leftover from a
crashed run is used again. Someone else's adapter must not be. wintun looks for the name an adapter was *created* with
([`WintunOpenAdapter`](https://github.com/WireGuard/wintun/blob/0.14.1/api/adapter.c)): it finds one that has been
renamed since. Where another adapter has the name at a create, wintun renames that adapter and takes the name.

Hole asks for a fixed adapter GUID on every create, and `hold_own_adapter`
({src}`crates/tun-engine/src/device/windows.rs`) judges two adapters by it: the one that has exactly the requested name
(`probe_incumbent`), and the one wintun opened, through the handle that Hole goes on with (`judge_held`). Either one with
another GUID is refused with `DeviceError::ForeignAdapter`, before Hole has given it a session, an address or an MTU. A
GUID that cannot be read is an error of its own, never `ForeignAdapter`: "cannot read the GUID" and "the GUID is not
ours" are different facts, and only the second may refuse on ownership grounds. Where wintun cannot open the adapter it
finds, because it is disabled or going away, Hole creates its own.

An adapter that Hole created is judged too (`judge_new`), once its IPv4 interface is there and before it gets an address:
right after the creation Windows may not know its GUID yet. Another GUID is refused. One that still cannot be read is
logged and the open goes on, because the adapter is the one Hole has just created. On Windows 10 and later wintun asks
Windows for the GUID it was given, and the privileged tests check that the adapter has it. [The recovery of the kill
switch](kill-switch-recovery.md#what-adopt-does) relies on a running bridge's adapter having that GUID.

Nothing sweeps adapters at startup. A sweep of leftover adapters would rest on the belief that only one bridge runs on
the machine, which is false.
```

## IPv6 in the tunnel

IPv6 traffic is meant to travel through the tunnel. The IPv6 [split
routes](route-failure-policy.md#the-split-routes) capture it, `Socks5Endpoint` carries
any IPv6 destination (`supports_dst_family` is always true), and the cascade drops IPv6 only for a bypass flow
([the cascade](datapath.md#the-cascade)): a `Proxy` decision on an IPv6 flow goes to the proxy.

### The device holds the address twice

`TUN_SUBNET6` ({src}`crates/tun-engine/src/device/addresses.rs`) is configured in two places: on the operating system's
interface, and in the address list of the smoltcp interface (`SocketStack::new`). The second is what the packet loop's own stack answers
for. The first is what lets the kernel pick a source address for a packet that matches an IPv6 split route.
Without it a host with no global IPv6 address has nothing to put in the source field, and every IPv6 flow fails instead
of travelling.

On Windows `OpenAdapter::assign_ipv6` ({src}`crates/tun-engine/src/device/windows.rs`) assigns it. On macOS the `tun`
crate's `Configuration` holds a single address, the IPv4 one, so `ipv6_addr::assign`
({src}`crates/tun-engine/src/device/ipv6_addr.rs`) assigns the IPv6 address afterwards.

`TUN_SUBNET6` is a unique local address ({term}`ULA`) whose 40-bit global ID was generated pseudo-randomly as RFC 4193
section 3.2.2 prescribes, not the easily typed `fd00::`. Hole's prefix becomes a real on-link route on the interface, so a
user whose own network used the same prefix would find it swallowed by the tunnel; WireGuard examples, Docker, Proxmox and
NAS defaults all hand out `fd00::`.

### Windows: waiting for an interface, then assigning its address

On Windows the adapter's IPv4 and IPv6 interfaces do not exist yet when wintun has created it. `device::windows::open`
opens the packet session first and then waits for each of them with `condition`
({src}`crates/tun-engine/src/device/interface.rs`), which ends in one of these ways:

| What happens first                         | IPv4                   | IPv6                                              |
| ------------------------------------------ | ---------------------- | ------------------------------------------------- |
| The interface is there                     | The open goes on       | The address is assigned                           |
| Windows ends the session                   | `DeviceError::Lost`    | `DeviceError::Lost`                               |
| A read of the session fails otherwise      | `DeviceError::TunOpen` | `DeviceError::TunOpen`                            |
| Neither, for 5 seconds (`INTERFACE_BOUND`) | `DeviceError::NoIpv4`  | `Assigned::Ipv6StackAbsent`, and the open goes on |
| The settings say that it does not come     | Not asked              | `Assigned::Ipv6StackAbsent`, and the open goes on |

wintun ends the session with `ERROR_HANDLE_EOF` on a read when the adapter is removed or disabled. Until the packet
engine runs, the wait reads the session itself and drops the packets that arrive. No route leads to the adapter yet.

The 5 seconds bound an event that may never come: a program or a policy can switch IPv4 or IPv6 off for new adapters.
They prove nothing about the adapter, so their end is never taken for a removal. An IPv6 interface that Windows publishes
after them gets no address, and the start only warns. The computer's IPv6 is then
[blocked](route-failure-policy.md#a-tunnel-adapter-without-ipv6) for the whole session.

An IPv6 interface that is not coming is not waited for. Windows adds the two interfaces within milliseconds of each other
and in either order, so once the IPv4 one is there, `ipv6_binding::may_come`
({src}`crates/tun-engine/src/device/windows/ipv6_binding.rs`) reads two registry values under
`HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6`, and the table of IPv6 interfaces:

- `Linkage\Bind` lists the adapters that IPv6 is bound to. Hole's is not among them: IPv6 is switched off in its
  properties, and the interface does not come.
- `Parameters\DisabledComponents` has the bit `0x10`, IPv6 off for all adapters, and no network adapter has IPv6: the
  interface does not come. One of the two alone does not say so. The value takes effect only at the next start of Windows,
  and IPv6 can be switched off for each of the other adapters and still be on for a new one.

If a value cannot be read, the interface is waited for. Microsoft does not document when `Bind` changes. Measured with
Hole 0.7.2 in a Windows 11 virtual machine, at the moment the IPv4 interface appeared:

| IPv6 on the computer                        | Connects | Hole's adapter in `Bind` | Network adapters with IPv6 | The IPv6 interface |
| ------------------------------------------- | -------- | ------------------------ | -------------------------- | ------------------ |
| On                                          | 23       | Yes, each time           | Some                       | Comes              |
| On, under load                              | 12       | Yes, each time           | Some                       | Comes              |
| Switched off for every other adapter        | 4        | Yes, each time           | None                       | Comes              |
| `DisabledComponents` `0xFF` or `0x10`       | 8        | Yes, each time           | None                       | Does not come      |
| `0xFF` written, Windows not restarted since | 4        | Yes, each time           | Some                       | Comes              |

When IPv6 was switched off for Hole's adapter after that moment, the adapter left `Bind` about 5 milliseconds before its
IPv6 interface went, in 5 of 5 connects. The privileged test
`tun_identity_global_net_state_ipv6_that_is_off_for_the_adapter_is_not_waited_for` checks an adapter that has it off already.

A wrong "not coming" leaks nothing: that session blocks IPv6. It can happen where the bit was written since Windows started
and IPv6 is switched off for every other adapter.

The order inside `appearance` ({src}`crates/tun-engine/src/device/windows/interface.rs`) is load-bearing: it registers
the `NotifyIpInterfaceChange` callback first and then asks `GetIpInterfaceEntry` whether the interface exists. An
interface that Windows published before the registration causes no later `MibAddInstance`, so without the question it
would be waited for in vain.

The address is then created with `CreateUnicastIpAddressEntry` and `DadState = IpDadStatePreferred`, which skips duplicate
address detection for this address alone. Both addresses are given this way. IP Helper is used and not
`netsh`, because `netsh interface ipv6 add address` stores the address persistently, keyed by the adapter GUID, and Hole
requests the same GUID on every create. A crash would leave the address waiting for the next `hole-tun`.
`CreateUnicastIpAddressEntry` has no persistence parameter, so by its contract nothing outlives the adapter and route
recovery has nothing to sweep. That is reasoned from the API, not measured.

Windows answers `ERROR_OBJECT_ALREADY_EXISTS` when this adapter has the address already, as a leftover can, and also when
another adapter has it, connected or not and with any prefix. A disabled adapter does not hold its address. `create_address`
({src}`crates/tun-engine/src/device/windows/interface.rs`) therefore looks up who has it:

- This adapter, by its LUID, with the wanted prefix: success.
- Another adapter: `DeviceError::AddressConflict`, which names it. Hole leaves that adapter as it is.
- Nobody, because the other adapter has gone since: Hole asks again (`ask_for_address`), until there is another answer, the
  session ends or the start is cancelled. The log says once that it does.

The holder is never Hole's own last adapter. Windows takes an adapter's address away before the close of the adapter
returns, and the next one has the same LUID.

### macOS: `ifconfig`, and a failure only warns

The macOS assignment runs `ifconfig <interface> inet6 <address> prefixlen <n> alias` through `SystemTool::Ifconfig`, since
`libc` has no `in6_aliasreq`. A spawn failure, a failed `if_indextoname` or a non-zero exit logs a warning and returns
`Assigned::Ipv6StackAbsent`; on success it also reads back, with a routing lookup for a different address inside the prefix,
whether the alias created a prefix route, and logs the answer.

The whole path is unproven on a real macOS run: no test asserts that the assignment succeeds, which is why a failure only
warns while Windows fails the start. The module doc names the condition for making macOS fatal too: the path has run
green on the darwin TUN lane. Whether the alias creates a prefix route in every case stays unmeasured even then.

### What is fatal

On Windows, an IPv6 interface that [does not come](#windows-waiting-for-an-interface-then-assigning-its-address) and a missing IPv6 stack reported by
`CreateUnicastIpAddressEntry` (`ERROR_NOT_SUPPORTED`) both give `Assigned::Ipv6StackAbsent`, which only warns. Any other
IP Helper failure fails the start. On macOS every `ifconfig` failure is `Ipv6StackAbsent`. On both
platforms, before any assignment, a device whose interface index is unavailable or not positive also fails the start with
`DeviceError::Ipv6Assign`.

`Device::build` logs a warning for `Ipv6StackAbsent` and records it; `Dispatcher::ipv6_assigned()` exposes it, and
`ProxyManager::bring_up_tunnel` logs it with the routes it installed.

**The open decides once whether the tunnel carries IPv6.** `TunIdentity::has_ipv6` holds the answer, and the route
installation goes by it: see [a tunnel adapter without IPv6](route-failure-policy.md#a-tunnel-adapter-without-ipv6).

- On Windows the last step of the open, `OpenAdapter::settle`, looks whether the adapter still has the address it was
  given. Security software can take IPv6 off a new adapter a moment after Hole gave it its address. Such an adapter counts
  as one without IPv6, also if the interface is back by then, since it comes back without the address. If the addresses
  cannot be read, the open fails.
- On macOS it is whether the kernel has IPv6 at all, and not whether `ifconfig` succeeded.

### The build is cooperative

`Device::build` blocks, and it takes the start's cancel token. On a covered (auto-connect) start the whole host is blocked
by [the cover](kill-switch.md) during this phase, so a wait that did not see the cancel would extend the window. On Windows
the whole open is one future that `drive` ({src}`crates/tun-engine/src/device/windows.rs`) runs on the calling thread
against the token. So a cancel ends every wait of the open: for IPv4, for IPv6, after a failed step, and between two
questions for the address. Dropping the future closes what it had opened. `Device::build` then returns
`DeviceError::Cancelled`.

A system call cannot be interrupted, so the token is looked at between two of them. This is what a Disconnect can still
wait for, without a bound: the call that is running, and then the close of the adapter. `WintunCreateAdapter` takes as long
as Windows needs to remove the previous adapter ([NetBIOS is off](#netbios-is-off-for-the-adapter-windows)). On macOS the
open has no other waits.

The dispatcher runs `Device::build` on `spawn_blocking` through `open_or_cancel`
({src}`crates/bridge/src/dispatcher.rs`), which awaits that thread also after a cancel. A cancel or a failure while the
metric is set sends the device back to a blocking thread to be closed there. So when `Tun::open` answers without a device,
none is open. The next start needs that: it would otherwise find this one's adapter, and wintun gives an adapter one
session.

## When Windows removes the adapter

Windows can remove Hole's adapter while Hole uses it. Only the end of the packet session tells that: a route, a metric
or an address that finds no interface gets the same answer when IPv4 or IPv6 is switched off for the adapter. So when a
step of a start fails and an interface that Hole needs is missing, or the session has ended, the start asks the
same `condition` as the open does, and it waits there. It needs the IPv4 interface, and the IPv6 one if the adapter had its
address [when the open ended](#what-is-fatal). So a start whose session blocks IPv6 goes on without it.

| What happens first                                   | A step failed               | Every step succeeded        |
| ---------------------------------------------------- | --------------------------- | --------------------------- |
| Windows ends the session                             | `ProxyError::DeviceLost`    | `ProxyError::DeviceLost`    |
| The packet engine ends for another reason, or panics | `ProxyError::EngineStopped` | `ProxyError::EngineStopped` |
| The interface comes                                  | The error of the step       | The wait goes on            |
| Nothing for 5 seconds, and there is no IPv4          | `ProxyError::NoIpv4`        | `ProxyError::AddressTaken`  |
| Nothing for 5 seconds, otherwise                     | The error of the step       | `ProxyError::AddressTaken`  |
| The person clicks Disconnect                         | `ProxyError::Cancelled`     | `ProxyError::Cancelled`     |

Windows drops the address, the routes and the metric of an interface together with it, and an interface that comes back
has none of them. So a start commits only if each address that the open gave is still on the adapter with its prefix
(`AdapterInterfaces`). An interface that went away and came back between two looks is missing its address, and so counts
as missing. That an interface without its address is there does not end the wait, whether or not a step failed: during a
removal Windows may take the address before the interface, and only the end of the session tells a lost device. That the
address does not come back by itself follows from `CreateUnicastIpAddressEntry`'s contract, and the privileged test
`tun_identity_global_net_state_an_interface_that_was_away_and_is_back_is_missing` checks it.

Three places ask:

| Step                                                                  | Where                                                             | Who reads the session                                  |
| --------------------------------------------------------------------- | ----------------------------------------------------------------- | ------------------------------------------------------ |
| A step of the open                                                    | `step_failed` in {src}`crates/tun-engine/src/device/interface.rs` | The open                                               |
| The interface metric                                                  | `set_metric` in {src}`crates/bridge/src/dispatcher/windows.rs`    | `Device::step_failed`                                  |
| Every later phase that fails, and the moment before the start commits | `over_device` in {src}`crates/bridge/src/proxy_manager.rs`        | The packet engine, whose `EngineEnd` says why it ended |

`condition` is the one place that tells these cases apart; the three only map its answer to their errors. An error that
the start does not return is in the log: the failure of the step when another one replaces it or the start is cancelled,
how the packet engine ended, and a failed read that is not the end of the session.

Opening the session can fail as well. wintun's codes for an adapter that is no longer there, `ERROR_FILE_NOT_FOUND` and
`ERROR_NO_SUCH_DEVICE`, are `DeviceError::Lost`. Any other code is an ordinary failure, and so is a removal while
`WintunCreateAdapter` itself runs.

A disabled adapter ends the session like a removed one, so it counts as lost too. On macOS the `utun` exists for as long
as Hole holds its descriptor, so no start loses its device there.

After `NoIpv4` and `AddressTaken` the start does not run again: a program or a policy that switched IPv4 or IPv6 off may
do so for the next adapter too. The person is told what Windows did, and [what may cause
it](../../getting-started/troubleshooting.md#connection-failures).

What follows a lost device depends on who made the start (`StartedBy::after_lost_device` in
{src}`crates/bridge/src/started_by.rs`). A person's own Connect runs again, with no limit on the number of runs, until it
succeeds, fails for another reason, or is cancelled by Disconnect. The connection that the bridge makes at boot fails.

Before the next run everything the last one held is released, in the order of `Session::teardown`. The [kill
switch's](kill-switch.md) standing cover is released too, as after any other failed connect, so traffic can leave
directly until the next run installs its own. The manager stays locked from the first run to the last, so a change of the
kill switch or of the filters, an update, and the startup choice of a power-on that the bridge process outlived (Fast
Startup) wait until the start ends.

## Closing the adapter (Windows)

`PacketIo` ({src}`crates/tun-engine/src/device/windows/packet_io.rs`) waits for packets on a thread of its own, which
owns a reference to the packet session. wintun frees the session's events when the session ends, so no wait may outlast
it. Dropping the `PacketIo` closes everything in this order:

1. It signals the session's shutdown event, which ends the wait that runs and any that has not begun.
1. It joins the thread. The thread does nothing but wait on that event and on the reader, so the join ends.
1. The session ends, and then the adapter closes.
1. For Hole's own adapter, `HoleNetwork` ({src}`crates/tun-engine/src/device/windows/network.rs`) deletes the network
   profile that Windows keeps for it in the registry, under `NetworkList`, and the signature that leads to the profile.
   Windows writes one of each within a second of the first connect. It finds them again by the adapter's GUID, and so does
   Hole: by name it could delete the profile of another program's network.

The drop blocks until all of it is done, and the device's `TunIdentity` goes after it. When the event cannot be signalled,
the drop logs an error and does not join. The thread then keeps the session, the adapter and the network profile for as
long as it waits.

## NetBIOS is off for the adapter (Windows)

Windows removes a closed adapter after the close has returned, and `WintunCreateAdapter` waits until the previous one is
gone. When an adapter gets an IPv4 address, Windows registers the computer's NetBIOS names on it, and cannot remove the
adapter for the next 3 seconds. A Connect right after a short connection would wait for the rest of that time.

`netbios::turn_off` ({src}`crates/tun-engine/src/device/windows/netbios.rs`) therefore sets `NetbiosOptions` to 2 under
`HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_{GUID}`, for Hole's adapter alone. Windows
reads the value when the IPv4 address comes, so the open sets it before it gives the address. If the value cannot be set,
the log has a warning and the open goes on.

The open does not wait for the key. The Network Setup Service (`NetSetupSvc`) makes it and writes the first value, 0,
before Windows can bind IPv4 to a new adapter, so it is there once the IPv4 interface is. Windows deletes the key with the
adapter. Microsoft does not document this. Measured in a Windows 11 virtual machine:

| What was done                                                | Opens | The key                                                        |
| ------------------------------------------------------------ | ----- | -------------------------------------------------------------- |
| Nothing else                                                 | 50    | There when the IPv4 interface appears, each time               |
| All processors busy                                          | 58    | There when the open sets the value, each time                  |
| `NetSetupSvc` suspended for 2 seconds before it made the key | 25    | Not there, and no IPv4 interface either, until it went on      |
| `NetSetupSvc` suspended right after it made the key          | 10    | There, and no IPv4 interface until it went on                  |
| NetBIOS off on every other adapter                           | 9     | There, as always                                               |
| The NetBT driver disabled                                    | 9     | There, as always                                               |
| The computer lost power with the adapter open                | 3     | Still there with Hole's 2, and the next adapter starts with it |

Windows did not write the value again in a session of 60 seconds in which the adapter was renamed, got a DNS server, had
IPv4 and IPv6 switched off and on, and `NetSetupSvc` was restarted.

A missing key is therefore not waited for. It was missing only when the computer had lost power with the adapter open and
the key was then deleted by hand: Windows did not make it again for the next adapter. That open logs the warning, and the
one after it has the key again.

Measured in a Windows 11 virtual machine, the median of ten opens that each follow a close at once:

| The adapter was open for | NetBIOS on | Off before the address | Off after the address |
| ------------------------ | ---------- | ---------------------- | --------------------- |
| 0.2 s                    | 3.0 s      | 0.3 s                  | 3.0 s                 |
| 1 s                      | 2.1 s      | 0.2 s                  | Not measured          |
| 4 s                      | 0.3 s      | 0.4 s                  | Not measured          |

Hole therefore does not carry Windows file sharing over NetBIOS (port 139): a share behind the tunnel must answer on
port 445. Tailscale turns NetBIOS off on its adapter too.

Giving the address before the session starts only moves the 3 seconds: they then begin about 3.4 seconds after the open,
when Windows has checked the address for a conflict.

## The interface metric (Windows)

`Dispatcher::new` gives `hole-tun` the lowest interface metric (`TUNNEL_INTERFACE_METRIC`) with `set_interface_metric`
({src}`crates/tun-engine/src/net/metric.rs`), for IPv4 and for IPv6. An interface that is not there is a returned value,
`MetricOutcome::NoInterfaceRow`. Without an IPv6 interface the start goes on with a `warn`; when the adapter was removed,
the start has [lost its device](#when-windows-removes-the-adapter). `Device::build` [waits for the IPv6
interface](#windows-waiting-for-an-interface-then-assigning-its-address) before `Dispatcher::new` sets the metric, so a
missing one usually means that the device reported `Assigned::Ipv6StackAbsent`.

## Related pages

- [TCP accept refusal](tcp-admission.md): the TCP side of the packet loop.

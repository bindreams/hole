# The seams: how tests stay off the machine

Everything in the {term}`bridge` that changes the machine goes through one of four traits, so a unit test can swap the
real operating system for a mock. The [architecture overview](overview.md#the-trait-seams) names the traits.

A unit test that reached the real route calls, `route` or `pfctl` would change the routes of the machine it runs on, and
on a shared CI runner that machine is every other job's machine too. The rule is therefore absolute for what changes the
machine: **production I/O that changes the host's network state goes through the seam, including the cleanup in a
`Drop`.** Reads are held to it only where they decide something.

## The four traits

| Trait     | Defined in                              | Mock                                                           |
| --------- | --------------------------------------- | -------------------------------------------------------------- |
| `Proxy`   | {src}`crates/bridge/src/proxy.rs`       | `MockProxy` in {src}`crates/bridge/src/proxy_manager_tests.rs` |
| `Routing` | {src}`crates/tun-engine/src/routing.rs` | `MockRouting` in the same file                                 |
| `Dns`     | {src}`crates/bridge/src/dns/system.rs`  | `MockDns` in {src}`crates/bridge/src/test_support/mock_dns.rs` |
| `Tun`     | {src}`crates/bridge/src/dispatcher.rs`  | `MockTun` in {src}`crates/bridge/src/test_support/mock_tun.rs` |

- `Proxy::start` returns a single-use `RunningProxy` handle. Starting a shadowsocks server, and stopping it, go
  through it.
- `Routing` owns route installation, the delete of what an earlier session left (`delete_leftover_routes`), the question
  "which gateway reaches this address" (`default_gateway`) and the kill-switch covers ([the kill
  switch](kill-switch.md)). `Routing::install` returns a `Splits` guard and a `Bypass` guard, each removing its routes
  when dropped. `upstream` reads the machine's own default routes, leaving out Hole's {term}`TUN`, whether or not routes
  are installed. `enters_tun` says whether an address would enter the tunnel.
- `Dns` owns pointing the operating system's resolvers at the {term}`TUN` device. `Dns::apply` returns an `Applied` guard.
- `Tun` opens the {term}`TUN` device and runs the packet engine over it. `Tun::open` takes a `TunSpec` and returns a
  `Dispatcher`, which both `SystemTun` and `MockTun` build with `Dispatcher::spawn`. The `Dispatcher` also tells
  which interfaces its device is missing and how its packet engine ended: the system's answers from `SystemTun`, and what
  the test states from `MockTun`. Every device that `MockTun` opens has a LUID of its own, so a test can tell which
  device the routes, the cover and the DNS settings were made for.

`ProxyManager` is generic over the first three and holds the fourth as a `Box<dyn Tun>`. `ProxyManager::new_with_dns` is
the constructor a test uses to hand it all four mocks. A mock keeps its state in an `Arc` that the test clones out before
moving the mock into the manager.

## Cleanup goes through the trait too

A type whose `Drop` undoes an operating-system change must reach that change through the trait's guard, not by calling
the underlying function. The real guards (`SystemSplitRoutes`, `SystemServerBypass`) are where route teardown happens,
so a mock's guard can count its drops, and a test can assert that a failed start released everything. A helper that
bypassed the guard would run the real teardown from a unit test, where no mock can see it.

## What enforces it

{src}`clippy.toml` lists the free functions behind each seam as disallowed methods, so a call from anywhere else fails
the lint:

- `setup_routes` in `tun_engine::routing`. `SystemRouting::install` is its one caller. Routes are deleted by the guards'
  drops and by the rollback of a failed install, which shares the guards' release; neither is a free function. Crash
  recovery of routes is a different path: `recover_routes` is a free function that the bridge calls directly and not
  through the trait.
- The Win32 DNS calls `SetInterfaceDnsSettings`, `GetInterfaceDnsSettings` and `DnsFlushResolverCache`, banned by their
  `windows` crate paths. Only the `Win32Real` backend in {src}`crates/bridge/src/dns/system/windows.rs` calls them.
  `DnsFlushResolverCache` is the exception to the guarantee: `windows-rs` does not expose it, so `Win32Real` declares it
  with an inline `extern` block, and the ban names a path that this declaration does not have. Nothing makes the lint
  fire on a second caller of that `extern` function ([#1308](https://github.com/bindreams/hole/issues/1308)).
- The FWPM calls that install and remove firewall filters. The sanctioned callers are in
  [the kill switch](kill-switch-windows.md) and the DNS-egress confinement.
- `tun_engine::Device::build`, which opens the device. `Dispatcher::new` is its one caller, and it is private to the
  module of `SystemTun::open`. Privileged tests open a device with `tun_engine::test_utils::open_device`.
- Spawning a process: the spawn of an OS tool goes through `util::system_tool::SystemTool`, and a spawn of anything else
  takes an `#[allow]` with its reason.

A legitimate caller takes a per-site `#[allow(clippy::disallowed_methods)]` with a comment. The test
`proxy_manager_tests_never_issue_a_route_operation` is the runtime half: it asserts that start and stop cycles issue no
route operation, so a path that bypassed the `Routing` trait shows up there too.

## `Dns` has two layers

`Dns` has a second seam below it. The outer mock (`MockDns`, handed to `ProxyManager::new_with_dns`) replaces
`SystemDns::apply` whole, so it cannot show what `SystemDns::apply` itself does, such as checking the cancel token
between engaging the confinement and setting the resolvers. The inner seam substitutes the per-platform backend under
the real `SystemDns`:

| Platform | Backend traits                      | Constructor                       |
| -------- | ----------------------------------- | --------------------------------- |
| Windows  | `WinDnsBackend` and `DnsConfiner`   | `SystemDns::new_with_backend`     |
| macOS    | `MacDnsBackend` and `MacDnsSteerer` | `SystemDns::new_with_mac_backend` |

Both layers are needed: the outer one tests the manager against a `Dns`, the inner one tests `SystemDns` against a
backend.

## Where to read next

- [Cancellation and teardown](cancellation.md): the guards these traits return, and the order they are released in.
- [Testing](../testing.md#which-lane-proves-what): which lane proves what, including the datapath seams.

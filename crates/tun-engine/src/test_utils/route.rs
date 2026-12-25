//! Routes a test owns for exactly as long as it needs them: a probe route it adds, and the scoped default routes it
//! hides.

#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;

use super::command::{describe_output, ps_capture, ps_output};

/// Whether `out` confirms a `route add`/`netsh add route` actually went in.
/// `netsh` exits non-zero on failure — verified empirically. macOS `route(8)`
/// exits 0 unconditionally for `add`/`delete`/`change` once it dispatches at
/// all, so `status.success()` alone cannot tell a real failure (e.g. a
/// pre-existing conflicting route this harness's own `assert_no_pre_existing`
/// guard did not catch) from success; see `routing::macos_route_command_succeeded`'s
/// doc for the verified mechanism.
fn route_added(out: &std::process::Output) -> bool {
    if cfg!(target_os = "windows") {
        out.status.success()
    } else {
        crate::routing::macos_route_command_succeeded(out).is_ok()
    }
}

/// Whether `out` confirms a `route delete`/`netsh delete route` left the
/// route gone — same macOS exit-0 problem as [`route_added`], mirrored for
/// deletes via `routing::macos_route_confirmed_absent`.
fn route_removed(out: &std::process::Output) -> bool {
    if cfg!(target_os = "windows") {
        out.status.success()
    } else {
        crate::routing::macos_route_confirmed_absent(out).is_ok()
    }
}

fn is_v6(prefix: &str) -> bool {
    prefix.contains(':')
}

/// `netsh interface`'s context for the family.
fn netsh_family(v6: bool) -> &'static str {
    if v6 {
        "ipv6"
    } else {
        "ipv4"
    }
}

/// macOS `route(8)`'s family flag: `-net` reads an IPv4 prefix, `-inet6` an IPv6 one.
fn route_family(v6: bool) -> &'static str {
    if v6 {
        "-inet6"
    } else {
        "-net"
    }
}

/// Whether `dest`, an IPv4 destination as `netstat -rn` prints it, is exactly the network `prefix`.
///
/// `netstat` prints BSD's classful `netname`: a network whose mask is its class's natural mask prints that many
/// octets and no length (`1` is `1.0.0.0/8`, `192.168.0` is `192.168.0.0/24`), any other mask prints the class's
/// octets and `/len` (`128.0/1`, `172.16/12`), and a host prints four octets. So the printed octets are padded with
/// zeros to four, and the length is the printed one, else 8 per octet printed.
pub fn netstat_v4_dest_is(dest: &str, prefix: &str) -> bool {
    fn network(s: &str) -> Option<(Ipv4Addr, u8)> {
        let (address, len) = match s.split_once('/') {
            Some((address, len)) => (address, Some(len.parse().ok()?)),
            None => (s, None),
        };
        let octets: Vec<u8> = address.split('.').map(|o| o.parse().ok()).collect::<Option<_>>()?;
        if octets.len() > 4 {
            return None;
        }
        let mut padded = [0; 4];
        padded[..octets.len()].copy_from_slice(&octets);
        Some((padded.into(), len.unwrap_or(8 * octets.len() as u8)))
    }
    network(dest).is_some_and(|dest| network(prefix) == Some(dest))
}

/// Whether `dest`, an IPv6 destination as `netstat -rn` prints it (`2001:db8::/32`; a host without a length; an
/// optional `%scope`), is exactly the network `prefix`.
pub fn netstat_v6_dest_is(dest: &str, prefix: &str) -> bool {
    fn network(s: &str) -> Option<(Ipv6Addr, u8)> {
        let (address, len) = match s.split_once('/') {
            Some((address, len)) => (address, len.parse().ok()?),
            None => (s, 128),
        };
        let address = address.split('%').next()?.parse().ok()?;
        Some((address, len))
    }
    network(dest).is_some_and(|dest| network(prefix) == Some(dest))
}

/// A route this harness added, removed on `Drop` — and only ever a route it
/// confirmed adding (own only what we install).
///
/// Ownership is taken the instant the add succeeds and BEFORE any
/// verification, so a panic in the read-back still unwinds through `Drop`. A
/// route that escapes outlives the process (`store=active` on Windows keeps
/// it until reboot) and every later run then trips the pre-existence guard,
/// wedging the test on that machine until someone deletes it by hand.
///
/// `Drop` never panics: a failed removal is announced, so a developer whose
/// box is left modified finds out, without risking a double panic during an
/// unwind that would skip the release guards downstream.
pub struct OwnedRoute {
    prefix: String,
    interface: String,
    v6: bool,
    /// macOS: only sockets bound to `interface` look the route up.
    scoped: bool,
}

impl OwnedRoute {
    /// Add `prefix`, IPv4 or IPv6, on `interface`, via `nexthop` when the
    /// route is not on-link, after refusing to double up on a pre-existing
    /// route to the same prefix.
    pub fn add(prefix: &str, interface: &str, nexthop: Option<IpAddr>) -> Self {
        let v6 = is_v6(prefix);
        assert_no_pre_existing(prefix);
        let out = if cfg!(target_os = "windows") {
            // NOTE: no manual quotes around the interface value. `Command::args`
            // already escapes each element as ONE argv token for the standard
            // Windows argv parser netsh's own C runtime startup uses; wrapping
            // the value in literal `"` characters makes THEM part of the
            // delivered value (`"Ethernet 3"`, quotes included) instead of
            // delimiting it, and netsh then fails to resolve a nonexistent
            // adapter literally named with quote marks — confirmed empirically
            // against a runner interface name containing a space.
            let mut args = vec![
                "interface".to_string(),
                netsh_family(v6).to_string(),
                "add".to_string(),
                "route".to_string(),
                format!("prefix={prefix}"),
                format!("interface={interface}"),
            ];
            if let Some(nh) = nexthop {
                args.push(format!("nexthop={nh}"));
            }
            args.push("store=active".to_string());
            Command::new("netsh").args(&args).output()
        } else {
            let mut add = Command::new("route");
            add.args(["-n", "add", route_family(v6), prefix]);
            match nexthop {
                Some(IpAddr::V6(nexthop)) if nexthop.is_unicast_link_local() => {
                    add.arg(format!("{nexthop}%{interface}"))
                }
                Some(nexthop) => add.arg(nexthop.to_string()),
                None => add.args(["-interface", interface]),
            };
            add.output()
        };
        let out = out.unwrap_or_else(|e| panic!("HARNESS: failed to spawn the route-add command: {e}"));
        if !route_added(&out) {
            panic!(
                "HARNESS: adding route {prefix} on '{interface}' failed: {}",
                describe_output(&out)
            );
        }

        Self {
            prefix: prefix.to_string(),
            interface: interface.to_string(),
            v6,
            scoped: false,
        }
    }

    /// Add this route's network a second time, for sockets bound to `interface` only. macOS only.
    #[cfg(target_os = "macos")]
    pub fn add_scoped_twin(&self, interface: &str) -> Self {
        let twin = Self {
            prefix: self.prefix.clone(),
            interface: interface.to_string(),
            v6: self.v6,
            scoped: true,
        };
        let out = twin
            .route_command("add")
            .output()
            .unwrap_or_else(|e| panic!("HARNESS: failed to spawn the route-add command: {e}"));
        if !route_added(&out) {
            // `Drop` would report a route that never went in.
            std::mem::forget(twin);
            panic!(
                "HARNESS: adding a scoped route on '{interface}' failed: {}",
                describe_output(&out)
            );
        }
        twin
    }

    /// macOS's `route <verb>` for this route by its interface.
    fn route_command(&self, verb: &str) -> Command {
        let mut command = Command::new("route");
        command.args(["-n", verb]);
        if self.scoped {
            command.args(["-ifscope", &self.interface]);
        }
        command.args([route_family(self.v6), &self.prefix, "-interface", &self.interface]);
        command
    }

    /// Assert the kernel's OWN lookup for `dest` now leaves via this route's
    /// interface. The add can succeed while a pre-existing same-length prefix
    /// elsewhere still wins the lookup, which no exit status reports; asking
    /// the kernel is the only answer that matches what a probe will do.
    pub fn assert_wins_for(&self, dest: IpAddr) {
        let winner = self.winner_for(dest).unwrap_or_else(|e| panic!("HARNESS: {e}"));
        assert_eq!(
            winner, self.interface,
            "HARNESS: after adding {}, traffic to {dest} would actually leave via '{winner}', not '{}' — \
             a pre-existing route may be winning a metric tiebreak",
            self.prefix, self.interface
        );
    }

    /// The interface the kernel would send `dest` out of, right now, or a
    /// rendered diagnostic. Never panics, so it can also be read inside a
    /// covered window as a same-instant check that the path is still there.
    pub fn winner_for(&self, dest: IpAddr) -> Result<String, String> {
        match lookup_route(dest, None) {
            RouteLookup::Interface(interface) => Ok(interface),
            RouteLookup::NotInTable(stderr) => Err(format!("no route to {dest}: {stderr}")),
            RouteLookup::Unreadable(why) => Err(why),
        }
    }

    /// The interface this route names.
    pub fn interface(&self) -> &str {
        &self.interface
    }
}

/// What the kernel's own lookup of a destination answered.
#[derive(Debug, PartialEq, Eq)]
pub enum RouteLookup {
    /// The interface the destination leaves by.
    Interface(String),
    /// No route matches. Holds `route`'s stderr.
    NotInTable(String),
    /// Neither: a rendered diagnostic.
    Unreadable(String),
}

/// The kernel's lookup of `dest`, right now: `route -n get` on macOS, in `scope`'s table (`-ifscope`, the lookup a
/// socket bound to that interface makes) when given; `Find-NetRoute` on Windows, which has no scoped lookup, so
/// `scope` must be `None` there. Never panics except on that contract, so it can be read inside a covered window.
pub fn lookup_route(dest: IpAddr, scope: Option<&str>) -> RouteLookup {
    if cfg!(target_os = "windows") {
        assert!(scope.is_none(), "HARNESS: Windows has no scoped route lookup");
        return ps_capture(&format!(
            "(Find-NetRoute -RemoteIPAddress '{dest}' -ErrorAction Stop | Select-Object -First 1 -ExpandProperty InterfaceAlias)"
        ))
        .map_or_else(RouteLookup::Unreadable, RouteLookup::Interface);
    }
    let mut get = Command::new("route");
    get.args(["-n", "get"]);
    if dest.is_ipv6() {
        get.arg("-inet6");
    }
    if let Some(scope) = scope {
        get.args(["-ifscope", scope]);
    }
    let command = format!(
        "route -n get{} -host {dest}",
        scope.map(|s| format!(" -ifscope {s}")).unwrap_or_default()
    );
    // Without `-host`, route(8) reads an address whose classful host part is zero (`3.0.0.0`) as a network and sends
    // a netmask, and an IPv6 global address with a zero interface ID (`3000::`) as a /64: the kernel then looks up
    // that exact network, not the address. `-host` must come before an IPv4 address to be read.
    let out = match get.args(["-host", &dest.to_string()]).output() {
        Ok(out) => out,
        Err(e) => return RouteLookup::Unreadable(format!("failed to spawn {command}: {e}")),
    };
    // `not in table` is read whatever the exit status, which route(8) does not set reliably (`routing`'s success
    // oracle).
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        if let Some(interface) = stdout.lines().find_map(|l| l.trim().strip_prefix("interface:")) {
            return RouteLookup::Interface(interface.trim().to_string());
        }
    }
    if stderr.contains("not in table") {
        return RouteLookup::NotInTable(stderr.trim().to_string());
    }
    RouteLookup::Unreadable(format!(
        "{command} answered neither an interface nor `not in table`: {}",
        describe_output(&out)
    ))
}

impl Drop for OwnedRoute {
    fn drop(&mut self) {
        let prefix = &self.prefix;
        let interface = &self.interface;
        let out = if cfg!(target_os = "windows") {
            // See `add`'s note: no manual quoting around the interface value.
            Command::new("netsh")
                .args([
                    "interface",
                    netsh_family(self.v6),
                    "delete",
                    "route",
                    &format!("prefix={prefix}"),
                    &format!("interface={interface}"),
                    "store=active",
                ])
                .output()
        } else {
            self.route_command("delete").output()
        };
        match out {
            Ok(o) if route_removed(&o) => {}
            Ok(o) => super::escape::announce(&format!(
                "HARNESS: removing route {prefix} on '{interface}' failed: {} — the host is left modified",
                describe_output(&o)
            )),
            Err(e) => super::escape::announce(&format!(
                "HARNESS: failed to spawn the route-delete command for {prefix} on '{interface}': {e} — the host is \
                 left modified"
            )),
        }
    }
}

/// Refuse to add a second route to `prefix`: a route this harness did not
/// create must never be doubled up on, nor deleted out from under whatever
/// did create it.
fn assert_no_pre_existing(prefix: &str) {
    if let Some(existing) = route_in_table(prefix) {
        panic!("HARNESS: a pre-existing route to {prefix} already exists — refusing to add a second:\n{existing}");
    }
}

/// The machine's route to exactly the network `prefix`, IPv4 or IPv6, as the platform's own tool prints it.
pub fn route_in_table(prefix: &str) -> Option<String> {
    if cfg!(target_os = "windows") {
        let existing = ps_output(&format!(
            "(Get-NetRoute -DestinationPrefix '{prefix}' -ErrorAction SilentlyContinue | Format-Table -AutoSize | Out-String).Trim()"
        ));
        return (!existing.is_empty()).then_some(existing);
    }
    let v6 = is_v6(prefix);
    let is_prefix = if v6 { netstat_v6_dest_is } else { netstat_v4_dest_is };
    netstat_routes(v6)
        .lines()
        .find(|line| {
            line.split_whitespace()
                .next()
                .is_some_and(|dest| is_prefix(dest, prefix))
        })
        .map(str::to_string)
}

/// `netstat -rn -f inet` (`inet6` for `v6`): macOS's routing table, one route per row.
fn netstat_routes(v6: bool) -> String {
    let family = if v6 { "inet6" } else { "inet" };
    let out = Command::new("netstat")
        .args(["-rn", "-f", family])
        .output()
        .unwrap_or_else(|e| panic!("HARNESS: failed to spawn netstat -rn -f {family}: {e}"));
    assert!(
        out.status.success(),
        "HARNESS: netstat -rn -f {family} failed: {}",
        describe_output(&out)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A `default` row of a [`netstat_routes`] table.
struct DefaultRow {
    gateway: String,
    flags: String,
    interface: String,
}

impl DefaultRow {
    /// Scoped to its interface (`RTF_IFSCOPE`, printed `I`): only a socket bound to that interface looks it up.
    fn is_scoped(&self) -> bool {
        self.flags.contains('I')
    }
}

fn default_rows(table: &str) -> impl Iterator<Item = DefaultRow> + '_ {
    table.lines().filter_map(|line| {
        let mut columns = line.split_whitespace();
        if columns.next()? != "default" {
            return None;
        }
        Some(DefaultRow {
            gateway: columns.next()?.to_string(),
            flags: columns.next()?.to_string(),
            interface: columns.next()?.to_string(),
        })
    })
}

/// The default routes scoped to one interface that [`hide_scoped_defaults`] deleted, put back on `Drop`.
///
/// With such a route, a socket bound to the interface (`IP_BOUND_IF`) resolves every destination in the interface's
/// own scope and never reaches the kernel's fallback to the unscoped table, which is the lookup a test of that
/// fallback needs. `Drop` never panics: a failed re-add is announced, as [`OwnedRoute`]'s is.
pub struct HiddenScopedDefaults {
    interface: String,
    /// `(v6, gateway)` of each route deleted.
    deleted: Vec<(bool, String)>,
}

/// Print both routing tables, then delete every default route scoped to `interface`, IPv4 and IPv6, for as long as
/// the returned guard lives. On Windows it reads and holds nothing: Windows has no interface-scoped routes.
///
/// Only a route whose gateway is an address is deleted, since the guard re-adds it through that gateway; any other
/// fails the test before anything is deleted from that family.
///
/// [`HiddenScopedDefaults::assert_still_hidden`] sees only the routes present when it reads: one re-added and removed
/// again between two reads goes unseen. CI runners have no scoped default (GitHub's macOS runners list en0's default
/// without the `I` flag), so nothing can reappear there.
pub fn hide_scoped_defaults(interface: &str) -> HiddenScopedDefaults {
    let mut hidden = HiddenScopedDefaults {
        interface: interface.to_string(),
        deleted: Vec::new(),
    };
    if cfg!(target_os = "windows") {
        return hidden;
    }
    for v6 in [false, true] {
        let table = netstat_routes(v6);
        let family = if v6 { "inet6" } else { "inet" };
        println!("[hide_scoped_defaults] netstat -rn -f {family}:\n{table}");
        let scoped: Vec<DefaultRow> = default_rows(&table)
            .filter(|row| row.interface == interface && row.is_scoped())
            .collect();
        for row in &scoped {
            let address = row.gateway.split('%').next().unwrap_or_default();
            assert!(
                address.parse::<IpAddr>().is_ok(),
                "HARNESS: the default route scoped to {interface} has gateway '{}', which this guard cannot re-add \
                 through, so it is not deleted",
                row.gateway
            );
        }
        for row in scoped {
            let mut delete = Command::new("route");
            delete.args(["-n", "delete"]);
            if v6 {
                delete.arg("-inet6");
            }
            let out = delete
                .args(["-ifscope", interface, "default"])
                .output()
                .unwrap_or_else(|e| panic!("HARNESS: failed to spawn the scoped default's delete: {e}"));
            assert!(
                crate::routing::macos_route_confirmed_absent(&out).is_ok(),
                "HARNESS: deleting the default route scoped to {interface} (gateway {}) failed: {}",
                row.gateway,
                describe_output(&out)
            );
            // `not in table` is absent too, but then something else removed it, and it is not this guard's to add.
            if crate::routing::macos_route_command_succeeded(&out).is_ok() {
                println!(
                    "[hide_scoped_defaults] deleted the {} default route scoped to {interface}, gateway {}",
                    if v6 { "IPv6" } else { "IPv4" },
                    row.gateway
                );
                hidden.deleted.push((v6, row.gateway));
            }
        }
    }
    hidden
}

impl HiddenScopedDefaults {
    /// `Err`, a `HARNESS:` failure naming the route, if a default route scoped to the interface is back in `measured`'s
    /// family: a measurement of `measured` taken while one was there resolved in the interface's own scope, not
    /// through the fallback. Reads the table once and changes nothing. On Windows it reads nothing.
    pub fn assert_still_hidden(&self, measured: IpAddr) -> Result<(), String> {
        if cfg!(target_os = "windows") {
            return Ok(());
        }
        let interface = &self.interface;
        let table = netstat_routes(measured.is_ipv6());
        let reappeared = default_rows(&table).find(|row| row.interface == *interface && row.is_scoped());
        match reappeared {
            None => Ok(()),
            Some(row) => Err(format!(
                "HARNESS: a default route scoped to {interface} (gateway {}, flags {}) reappeared during the \
                 measurement; rerun:\n{table}",
                row.gateway, row.flags
            )),
        }
    }
}

impl Drop for HiddenScopedDefaults {
    fn drop(&mut self) {
        let interface = &self.interface;
        for (v6, gateway) in &self.deleted {
            let mut add = Command::new("route");
            add.args(["-n", "add"]);
            if *v6 {
                add.arg("-inet6");
            }
            match add.args(["-ifscope", interface, "default", gateway]).output() {
                Ok(o) if crate::routing::macos_route_command_succeeded(&o).is_ok() => {}
                // Something else (configd) put a scoped default back while it was hidden.
                Ok(o) if String::from_utf8_lossy(&o.stderr).contains("writing to routing socket: File exists") => {
                    println!(
                        "[hide_scoped_defaults] a default route scoped to {interface} was back already, so the one \
                         through {gateway} was not re-added"
                    );
                }
                Ok(o) => super::escape::announce(&format!(
                    "HARNESS: re-adding the default route scoped to {interface} through {gateway} failed: {} — the \
                     host is left modified",
                    describe_output(&o)
                )),
                Err(e) => super::escape::announce(&format!(
                    "HARNESS: failed to spawn the re-add of the default route scoped to {interface} through {gateway}: \
                     {e} — the host is left modified"
                )),
            }
        }
    }
}

/// Hold an unscoped IPv6 default route on `interface` for as long as the returned route lives: `None` when one is
/// there already. macOS only: it reads macOS's `netstat`. Fails the test when the unscoped IPv6 default is on another
/// interface, where adding a second would change where the host's own IPv6 traffic goes.
pub fn hold_unscoped_default_v6(interface: &str) -> Option<OwnedRoute> {
    let table = netstat_routes(true);
    let unscoped: Vec<DefaultRow> = default_rows(&table).filter(|row| !row.is_scoped()).collect();
    if unscoped.iter().any(|row| row.interface == interface) {
        return None;
    }
    if let Some(other) = unscoped.first() {
        panic!(
            "HARNESS: the unscoped IPv6 default route is on '{}' (gateway {}), not on '{interface}'",
            other.interface, other.gateway
        );
    }
    let route = OwnedRoute::add("::/0", interface, None);
    // RFC 3849 documentation prefix: nothing on a runner routes it more specifically.
    route.assert_wins_for(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));
    Some(route)
}

#[cfg(test)]
#[path = "route_tests.rs"]
mod route_tests;

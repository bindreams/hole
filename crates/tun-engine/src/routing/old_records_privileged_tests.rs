//! The routes an older release's session left are deleted from each store they are in, on real adapters.
//!
//! COUPLED NAMES: `.config/nextest.toml`'s `global_net_state` group matches `routing_global_net_state_`.

#![allow(clippy::disallowed_methods)] // attended test: PowerShell

use std::cell::Cell;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

use crate::device::identity::alias_luid;
use crate::device::wintun::resolve_wintun_path;
use crate::gateway::rows_to;
use crate::routing::failclosed::lockdown_state::Intent;
use crate::routing::route_table::route_table_privileged_tests::{in_store, netsh, netsh_family};
use crate::routing::route_table::{create, CreateOutcome};
use crate::routing::state::STATE_FILE_NAME;
use crate::routing::{exec_teardown, recover_routes_with, CoverPresence, RouteKey};
use crate::test_utils::adapter_cleanup::open_adapter;
use crate::test_utils::{describe_output, ps_capture, ps_output};
use crate::{GLOBAL_NET_STATE, TUN};

const SERVER: &str = "2001:db8::8";
const BYPASS: &str = "2001:db8::8/128";
const SPLITS: [&str; 4] = ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"];

/// The process that holds a session's adapters. If it is killed, as a crashed bridge is, Windows keeps its adapters'
/// names and stored routes. An adapter that is closed takes both with it.
struct AdapterHolder {
    process: Child,
}

/// Names the holder's devices, for their removal.
const TUNNEL_TYPE: &str = "HoleOldSession";

impl AdapterHolder {
    fn open(names: &[&str]) -> Self {
        let script = format!(
            r#"$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class Wintun {{
  [DllImport(@"{dll}", CharSet=CharSet.Unicode, SetLastError=true)] public static extern IntPtr WintunCreateAdapter(string name, string type, IntPtr guid);
  [DllImport(@"{dll}", SetLastError=true)] public static extern IntPtr WintunStartSession(IntPtr adapter, uint capacity);
}}
'@
foreach ($name in {names}) {{
  $adapter = [Wintun]::WintunCreateAdapter($name, '{TUNNEL_TYPE}', [IntPtr]::Zero)
  if ($adapter -eq [IntPtr]::Zero) {{ throw "WintunCreateAdapter: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())" }}
  if ([Wintun]::WintunStartSession($adapter, 0x400000) -eq [IntPtr]::Zero) {{ throw 'WintunStartSession' }}
}}
[Console]::Out.WriteLine('open')
[Console]::In.ReadToEnd()
"#,
            dll = resolve_wintun_path().expect("HARNESS: wintun.dll").display(),
            names = names
                .iter()
                .map(|name| format!("'{name}'"))
                .collect::<Vec<_>>()
                .join(", "),
        );
        let mut process = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("HARNESS: spawn powershell");
        let mut line = String::new();
        BufReader::new(process.stdout.take().expect("piped"))
            .read_line(&mut line)
            .expect("HARNESS: the holder's answer");
        let holder = Self { process };
        assert_eq!(line.trim(), "open", "HARNESS: the holder opened no adapters");
        holder
    }

    fn crash(&mut self) {
        self.process.kill().expect("HARNESS: kill the holder");
        self.process.wait().expect("HARNESS: wait for the holder");
    }
}

impl Drop for AdapterHolder {
    fn drop(&mut self) {
        // An error is a holder that has ended already.
        let _ = self.process.kill();
        let _ = self.process.wait();
        let removed = ps_capture(&format!(
            "Get-PnpDevice -Class Net | Where-Object FriendlyName -like '{TUNNEL_TYPE}*' | \
             ForEach-Object {{ pnputil /remove-device $_.InstanceId }}"
        ));
        println!("[AdapterHolder] {removed:?}");
    }
}

/// A 0.7.2 session. Dropping it removes what the test left of its routes.
struct OldSession {
    server_adapter: String,
    tun: String,
}

impl OldSession {
    /// Each route's prefix, and the name of its interface.
    fn routes(&self) -> Vec<(&'static str, &str)> {
        let splits = SPLITS.map(|prefix| (prefix, self.tun.as_str()));
        [&splits[..], &[(BYPASS, self.server_adapter.as_str())]].concat()
    }

    /// Adds each route as 0.7.2 did: by the interface, with no `store=`.
    fn add_routes(&self) {
        for (prefix, interface) in self.routes() {
            let out = netsh(&["interface", netsh_family(prefix), "add", "route", prefix, interface]);
            assert!(out.status.success(), "HARNESS: {prefix}: {}", describe_output(&out));
        }
    }

    fn record(&self) -> String {
        serde_json::json!({
            "version": 4,
            "tun_name": self.tun,
            "server_ip": SERVER,
            "interface_name": self.server_adapter,
            "original_gateway": "fe80::1",
            "route_form": "via",
            "installed": ["server-bypass", "split-v4-low", "split-v4-high", "split-v6-low", "split-v6-high"],
            "stale": [],
        })
        .to_string()
    }
}

impl Drop for OldSession {
    fn drop(&mut self) {
        let renamed = renamed(&self.server_adapter);
        for (prefix, interface) in self.routes().into_iter().chain([(BYPASS, renamed.as_str())]) {
            let args = ["interface", netsh_family(prefix), "delete", "route", prefix, interface];
            println!("[OldSession] {args:?} {}", describe_output(&netsh(&args)));
        }
    }
}

/// It does not begin with `adapter`: Windows also finds an adapter by the first part of its name. So the TUN's does not
/// begin with it either.
fn renamed(adapter: &str) -> String {
    format!("renamed-{adapter}")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Since {
    Nothing,
    ServerAdapterRenamed,
    AdaptersGone,
}

/// A 0.7.2 session crashed, `since` happened, and this release recovers twice. Each test names its own
/// `server_adapter`: Windows remembers the name of an adapter that is gone.
fn recover_after(since: Since, server_adapter: &str) {
    let state_dir = tempfile::tempdir().expect("HARNESS: tempdir for the route record");
    let tun = format!("tun-{server_adapter}");
    // Dropped after the session, whose routes it holds.
    let mut adapters = AdapterHolder::open(&[server_adapter, &tun]);
    let session = OldSession {
        server_adapter: server_adapter.into(),
        tun,
    };
    session.add_routes();
    std::fs::write(state_dir.path().join(STATE_FILE_NAME), session.record()).expect("HARNESS: the record");

    match since {
        Since::Nothing => {}
        Since::ServerAdapterRenamed => {
            let to = renamed(server_adapter);
            ps_output(&format!(
                "$ErrorActionPreference = 'Stop'; Rename-NetAdapter -Name '{server_adapter}' -NewName '{to}'"
            ));
            let now = |name: &str| alias_luid(name).expect("HARNESS: alias_luid");
            assert_eq!(
                now(server_adapter),
                None,
                "HARNESS: the old name still names an adapter"
            );
            assert!(now(&to).is_some(), "HARNESS: the new name names no adapter");
        }
        Since::AdaptersGone => {
            adapters.crash();
            // Paced re-check: Windows takes the adapters' routes out of force after their holder has ended. No cap.
            while session.routes().iter().any(|(prefix, _)| in_store("active", prefix)) {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }
    for (prefix, _) in session.routes() {
        assert_eq!(
            in_store("active", prefix),
            since != Since::AdaptersGone,
            "HARNESS: {prefix} in force"
        );
        assert!(in_store("persistent", prefix), "HARNESS: {prefix} would come back");
    }

    let deletes = Cell::new(0);
    let recover = || {
        recover_routes_with(
            state_dir.path(),
            None,
            None,
            |delete, phase| {
                deletes.set(deletes.get() + 1);
                exec_teardown(delete, phase)
            },
            |_, _| {},
            || Intent::Off,
            || CoverPresence::Absent,
            |_, _, _| {},
        );
    };
    recover();
    for (prefix, _) in session.routes() {
        // The bypass is on an adapter the record does not name.
        let stays = since == Since::ServerAdapterRenamed && prefix == BYPASS;
        for store in ["active", "persistent"] {
            assert_eq!(in_store(store, prefix), stays, "{prefix} in the {store} store");
        }
    }
    assert!(
        !state_dir.path().join(STATE_FILE_NAME).exists(),
        "a route no recovery can delete is still recorded"
    );
    let once = session.routes().len();
    assert_eq!(deletes.get(), once);

    recover();
    assert_eq!(deletes.get(), once, "the second recovery deleted again");
}

#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_recovery_deletes_an_old_sessions_routes_from_both_stores() {
    recover_after(Since::Nothing, "routing-test-old");
}

/// Nothing tells Hole's route on the renamed adapter from another program's equal one.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_recovery_leaves_an_equal_route_on_an_adapter_the_old_record_does_not_name() {
    recover_after(Since::ServerAdapterRenamed, "routing-test-before");
}

#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_recovery_deletes_the_old_routes_of_adapters_that_are_gone() {
    recover_after(Since::AdaptersGone, "routing-test-gone");
}

/// A 0.5.0 session that crashed: its record names no gateway, so each route to the server on its adapter goes. Another
/// program's route on its own adapter stays.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_recovery_deletes_every_old_ipv4_bypass_on_the_recorded_adapter() {
    const SERVER: &str = "203.0.113.8";
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("HARNESS: build tokio runtime");
    let _entered = runtime.enter();
    let state_dir = tempfile::tempdir().expect("HARNESS: tempdir for the route record");
    let (recorded, another) = ("routing-test-v4-a", "routing-test-v4-b");
    // Their routes are in the active store only, and go with them.
    let _adapters = [
        open_adapter(recorded, "10.255.233.1", "255.255.255.0"),
        open_adapter(another, "10.255.232.1", "255.255.255.0"),
    ];
    let prefix = format!("{SERVER}/32").parse().expect("literal");
    let luid = |adapter: &str| {
        alias_luid(adapter)
            .expect("HARNESS: alias_luid")
            .expect("HARNESS: the adapter")
    };
    for (adapter, gateway) in [
        (recorded, "10.255.233.2"),
        (recorded, "10.255.233.3"),
        (another, "10.255.232.2"),
    ] {
        let key = RouteKey {
            luid: luid(adapter),
            destination: prefix,
            next_hop: Some(gateway.parse().expect("literal")),
        };
        assert_eq!(create(&key), CreateOutcome::Created, "HARNESS: {key}");
    }
    let record = serde_json::json!({
        "version": 2,
        "tun_name": "routing-test-no-tun",
        "server_ip": SERVER,
        "interface_name": recorded,
        "installed": ["server-bypass"],
        "stale": [],
    });
    std::fs::write(state_dir.path().join(STATE_FILE_NAME), record.to_string()).expect("HARNESS: the record");

    recover_routes_with(
        state_dir.path(),
        None,
        None,
        exec_teardown,
        |_, _| {},
        || Intent::Off,
        || CoverPresence::Absent,
        |_, _, _| {},
    );

    let left: Vec<u64> = rows_to(prefix)
        .expect("HARNESS: the route table")
        .iter()
        .map(|row| row.luid)
        .collect();
    assert_eq!(left, [luid(another)]);
    assert!(!state_dir.path().join(STATE_FILE_NAME).exists());
}

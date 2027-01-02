use super::*;
use std::net::IpAddr;

use pf_record::PfRecord;

use crate::GLOBAL_NET_STATE;

fn v4() -> IpAddr {
    "203.0.113.7".parse().unwrap()
}
fn v6() -> IpAddr {
    "2001:db8::1".parse().unwrap()
}
fn resolver() -> IpAddr {
    "198.51.100.5".parse().unwrap()
}
fn resolver_v6() -> IpAddr {
    "2001:db8::abcd".parse().unwrap()
}

/// [`StateFile::Unusable`] with nothing salvaged — bytes that held no `pf_token`. The
/// version-skew vector, which is the reachable one in production, carries
/// `Some(token)` instead (see `StateFile::unusable`).
fn unusable<T>() -> StateFile<T> {
    StateFile::Unusable { pf_token: None }
}

/// A record whose read failed: no bytes were seen, so there is nothing to salvage and nothing may remove it.
fn unreadable<T>() -> StateFile<T> {
    StateFile::Unreadable
}

#[skuld::test]
fn ruleset_blocks_all_outbound() {
    let r = build_pf_ruleset(v4(), None);
    assert!(
        r.contains("block") && r.contains("out") && r.contains("all"),
        "ruleset must block all outbound:\n{r}"
    );
}

/// Every lo0 `pass` line in `r`, by direction, asserting each is `quick` and
/// `no state`. Shared by the transient and the lockdown builder's case so the
/// two-exemption rule (see [`loopback_is_exempted_twice_over`]) has one
/// statement, not two that can drift.
fn assert_stateless_loopback_passes(r: &str) {
    let lo_passes: Vec<&str> = r
        .lines()
        .filter(|l| l.trim_start().starts_with("pass") && l.contains("lo0"))
        .collect();
    for dir in ["out", "in"] {
        let rule = lo_passes
            .iter()
            .find(|l| l.trim_start().starts_with(&format!("pass {dir} ")))
            .unwrap_or_else(|| panic!("no `pass {dir}` rule on lo0 — loopback is unprotected across the next load's skip-flag-clear window:\n{r}"));
        assert!(rule.contains("quick"), "lo0 pass must be quick: {rule}");
        assert!(
            rule.contains("no state"),
            "a lo0 pass WITHOUT `no state` is defaulted to `flags S/SA keep state` by pfctl, so it \
             matches only a SYN and creates an entry the state purge flushes — it cannot carry a \
             mid-stream segment: {rule}"
        );
    }
}

/// Loopback needs BOTH exemptions, because they cover two different failures.
///
/// `set skip on lo0` is the steady-state one: it passes loopback "as if pf was
/// disabled", with no state entry for this cover's own `pfctl -F states` purge
/// (`purges_state(Transient) == true`) to flush.
///
/// The `pass` rules cover the window `set skip` cannot cover for itself.
/// `pfctl` clears every interface's skip flag in `main()` — BEFORE it parses
/// and BEFORE `DIOCXBEGIN` — so from that clear until this ruleset's own
/// `set skip` ioctl lands, lo0 is filtered again while the PREVIOUS ruleset is
/// still the authoritative one. Rules live inside the ticket and stay
/// authoritative to `DIOCXCOMMIT`, so it is the lo0 `pass` in the OUTGOING
/// ruleset that carries loopback across the next load's flag-clear window — on
/// a cover transition, on the `/etc/pf.conf` restore, and on lockdown
/// engage/disengage alike.
///
/// `no state` is load-bearing: `pfctl -vn -f -` normalizes a bare
/// `pass out quick on lo0 all` to `... flags S/SA keep state`, which matches
/// only a SYN. A mid-stream segment would fall through to the block and be
/// silently discarded under `block-policy drop`.
#[skuld::test]
fn loopback_is_exempted_twice_over() {
    let r = build_pf_ruleset(v4(), None);
    assert!(r.contains("set skip on lo0"), "transient cover must skip lo0:\n{r}");
    assert_stateless_loopback_passes(&r);
}

#[skuld::test]
fn ruleset_passes_server_ip() {
    let r = build_pf_ruleset(v4(), None);
    assert!(r.contains("203.0.113.7"), "ruleset must pass server IP:\n{r}");
}

#[skuld::test]
fn ruleset_pass_rules_are_quick() {
    // `quick` makes the pass rules win over the earlier block-all without
    // relying on pf's last-match semantics.
    let r = build_pf_ruleset(v4(), None);
    for line in r.lines().filter(|l| l.trim_start().starts_with("pass")) {
        assert!(line.contains("quick"), "pass rule must be quick: {line}");
    }
}

#[skuld::test]
fn ruleset_handles_ipv6_server() {
    let r = build_pf_ruleset(v6(), None);
    assert!(r.contains("2001:db8::1"), "ipv6 server must appear:\n{r}");
}

// resolver permit =====================================================================================================

#[skuld::test]
fn ruleset_passes_resolver_ip_when_given() {
    let r = build_pf_ruleset(v4(), Some(resolver()));
    assert!(r.contains("198.51.100.5"), "ruleset must pass the resolver IP:\n{r}");
}

#[skuld::test]
fn ruleset_omits_resolver_when_none() {
    // Negative direction: no resolver means the only "pass ... to <addr>" line
    // targets the server — proves the widening is opt-in.
    let r = build_pf_ruleset(v4(), None);
    let pass_to_lines: Vec<&str> = r
        .lines()
        .filter(|l| l.trim_start().starts_with("pass out quick") && l.contains(" to "))
        .collect();
    assert_eq!(pass_to_lines.len(), 1, "server only, no resolver pass rule:\n{r}");
}

#[skuld::test]
fn ruleset_resolver_pass_rule_is_quick() {
    let r = build_pf_ruleset(v4(), Some(resolver()));
    for line in r.lines().filter(|l| l.contains("198.51.100.5")) {
        assert!(line.contains("quick"), "resolver pass rule must be quick: {line}");
    }
}

#[skuld::test]
fn ruleset_handles_ipv6_resolver() {
    let r = build_pf_ruleset(v4(), Some(resolver_v6()));
    assert!(r.contains("2001:db8::abcd"), "ipv6 resolver must appear:\n{r}");
}

#[skuld::test]
fn ruleset_resolver_pass_is_scoped_to_tcp_443_not_unrestricted() {
    // NOT the server permit's unrestricted shape — see build_pf_ruleset's doc.
    let r = build_pf_ruleset(v4(), Some(resolver()));
    let resolver_line = r
        .lines()
        .find(|l| l.contains("198.51.100.5"))
        .expect("resolver pass rule must exist");
    let port_clause = format!("port {RESOLVER_PERMIT_PORT}");
    assert!(
        resolver_line.contains("proto tcp") && resolver_line.contains(&port_clause),
        "resolver pass rule must be scoped to proto tcp {port_clause}, unlike the server permit: {resolver_line}"
    );
    let server_line = r
        .lines()
        .find(|l| l.contains(&v4().to_string()))
        .expect("server pass rule must exist");
    assert!(
        !server_line.contains("port"),
        "server permit stays unrestricted: {server_line}"
    );
}

// permit state policy, read off the real pfctl ========================================================================

/// Run `ruleset` through the real `/sbin/pfctl -vn -f -` and return the rules
/// exactly as pfctl NORMALIZED them.
///
/// `-n` is parse-only — it stages nothing, commits nothing, and needs no root —
/// so this belongs on the unprivileged lane. It is also the only way to see
/// what pf will actually MATCH on: the qualifiers pfctl appends to a bare
/// `pass` (`flags S/SA keep state`) are invisible in the text these builders
/// emit, which is exactly how [`permit`]'s bug survived a suite of
/// `r.contains(..)` assertions.
///
/// Fails loudly on a missing or failing `pfctl`, never skips: a cover ruleset
/// this host's own `pfctl` will not parse is a bug on its own terms.
#[cfg(target_os = "macos")]
fn pfctl_normalized(ruleset: &str) -> Vec<String> {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = SystemTool::Pfctl
        .command()
        .unwrap()
        .args(["-vn", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("pfctl must be present to normalize a cover ruleset: {e}"));
    // Dropped at the end of this statement, closing the pipe — `pfctl` reads to
    // EOF before it prints, and a cover ruleset is far under a pipe buffer, so
    // the write cannot block against the stdout this thread is not yet reading.
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(ruleset.as_bytes())
        .expect("write the ruleset to pfctl's stdin");
    let out = child.wait_with_output().expect("pfctl -vn must run to completion");
    assert!(
        out.status.success(),
        "pfctl rejected a cover ruleset:\n{ruleset}\n---\n{}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect()
}

/// `ruleset` with the `no state` qualifier stripped from every permit that is
/// not a loopback pass — the pre-fix shape of both cover rulesets, and the
/// positive control for the assertion below.
#[cfg(target_os = "macos")]
fn without_permit_no_state(ruleset: &str) -> String {
    ruleset
        .lines()
        .map(|l| {
            if l.trim_start().starts_with("pass") && !l.contains("lo0") {
                format!("{}\n", l.trim_end().trim_end_matches(" no state"))
            } else {
                format!("{l}\n")
            }
        })
        .collect()
}

/// Assert that NOTHING pf will actually match in `ruleset` is SYN-only, with
/// the control that proves the assertion is not vacuous.
///
/// pfctl normalizes a bare `pass out quick from any to 1.1.1.1` to
/// `... flags S/SA keep state`: it matches only a SYN, and it creates a state
/// entry. Both halves sever an established flow that the permit names, by two
/// different routes — the transient cover follows its load with a HOST-WIDE
/// `pfctl -F states` ([`purges_state`]), and the standing lockdown engages on a
/// pf that may have been disabled until that very engage, so the flows it
/// permits never held an entry to begin with. Either way the next mid-stream
/// segment matches no permit and dies against the block-all base.
///
/// The CONTROL is the same ruleset with `no state` stripped from its permits:
/// it MUST normalize to `flags S/SA keep state`. Without it a green here could
/// mean "this pfctl appends no default" rather than "these permits suppressed
/// it", and the guarded assertion would certify nothing.
///
/// The control is asserted AFTER the guarded ruleset, not before: it is DERIVED
/// from it, so on the very regression this exists to catch — a permit that
/// never carried `no state` — the strip is a no-op and a control-first order
/// would report "the control proves nothing" over the real, named defect.
#[cfg(target_os = "macos")]
fn assert_no_permit_is_syn_only(ruleset: &str, what: &str) {
    let is_pass = |l: &&String| l.trim_start().starts_with("pass");

    let rules = pfctl_normalized(ruleset);
    let passes: Vec<&String> = rules.iter().filter(is_pass).collect();
    assert!(
        !passes.is_empty(),
        "{what} normalized to no `pass` rule at all, so there is nothing here to certify:\n{}",
        rules.join("\n")
    );
    for rule in passes {
        assert!(
            rule.contains("no state") && !rule.contains("keep state") && !rule.contains("flags"),
            "{what} carries a STATEFUL permit. pfctl defaults it to `flags S/SA keep state`, so it \
             matches only a SYN: an already-established flow to that address loses its state entry \
             (the transient cover's purge is host-wide) or never had one (the lockdown engages on a \
             possibly-cold pf), its next mid-stream segment matches no permit, and it is discarded \
             by the block-all base under `block-policy drop`. Every permit in a cover ruleset goes \
             through `permit`: {rule}"
        );
    }

    let pre_fix = without_permit_no_state(ruleset);
    assert_ne!(
        pre_fix, ruleset,
        "POSITIVE CONTROL FAILED: stripping `no state` off {what}'s permits changed nothing, so \
         the control below is the ruleset under test and proves nothing about it:\n{ruleset}"
    );
    let control = pfctl_normalized(&pre_fix);
    assert!(
        control
            .iter()
            .filter(is_pass)
            .any(|l| l.contains("flags S/SA keep state")),
        "POSITIVE CONTROL FAILED: {what}'s permits WITHOUT `no state` did not normalize to \
         `flags S/SA keep state`. Either this pfctl no longer applies that default (and the \
         assertion above is vacuous) or the strip hit the wrong lines — establish which, do not \
         weaken the assertion above:\n{}",
        control.join("\n")
    );
}

/// The transient cover's permits — see [`assert_no_permit_is_syn_only`]. The
/// resolver permit is the sharper half of the two: `resolver_ip` comes from the
/// caller's own `ech-doh` URL, typically a well-known public DoH address a
/// browser on the same host already holds a TLS connection to, and the engage
/// purges that connection's state host-wide.
#[cfg(target_os = "macos")]
#[skuld::test]
fn transient_cover_permits_are_never_syn_only() {
    assert_no_permit_is_syn_only(&build_pf_ruleset(v4(), Some(resolver())), "the transient cover");
}

/// The standing lockdown's permits — see [`assert_no_permit_is_syn_only`].
/// `engage_lockdown` runs AFTER `routing.install`, so the tunnel it permits is
/// already carrying traffic when the ruleset commits; on a stock macOS whose pf
/// this engage's own `pfctl -E` enabled, those flows hold no state entry for
/// [`purges_state`]'s non-purge to preserve.
#[cfg(target_os = "macos")]
#[skuld::test]
fn lockdown_permits_are_never_syn_only() {
    assert_no_permit_is_syn_only(
        &build_lockdown_main_ruleset(TUN_IF, v4(), "", Some(&HOLES)),
        "the standing lockdown",
    );
    let admitting = build_admitting_ruleset(&HOLES, &live_rules(OLDER_COVER));
    assert_no_permit_is_syn_only(&admitting, "the lockdown with Hole's own programs admitted");
}

/// `listed`, a listing of a cover after an admission, without the two rules (TCP and UDP) that the permit for `gid` lists
/// as. The rest is sorted: `pfctl` may reorder rules when it loads them, which changes nothing among permits that are
/// all `quick`. A block before a permit would, so it fails here.
#[cfg(target_os = "macos")]
pub(crate) fn rules_besides_the_permit(listed: &[String], gid: u32) -> Vec<String> {
    let last_pass = listed.iter().rposition(|rule| rule.starts_with("pass"));
    let first_block = listed.iter().position(|rule| rule.starts_with("block"));
    assert!(last_pass < first_block, "a block comes before a permit: {listed:#?}");
    let (permits, mut others): (Vec<String>, Vec<String>) = listed
        .iter()
        .cloned()
        .partition(|rule| ruleset_permits_own_programs(rule, &programs_of(gid)));
    for protocol in ["tcp", "udp"] {
        let of_protocol = permits.iter().filter(|p| p.contains(&format!("proto {protocol} ")));
        assert_eq!(of_protocol.count(), 1, "{protocol}: {listed:#?}");
    }
    assert_eq!(permits.len(), 2, "{listed:#?}");
    others.sort();
    others
}

/// What pf would list for a cover is what a start reads, so it must load again as the same rules.
#[cfg(target_os = "macos")]
#[skuld::test]
fn pfs_own_listing_of_a_cover_loads_again_as_the_same_rules() {
    let listed = |ruleset: &str| -> Vec<String> {
        pfctl_normalized(ruleset)
            .into_iter()
            .filter(|l| l.starts_with("pass") || l.starts_with("block"))
            .collect()
    };
    for server in [v4(), "2001:db8::7".parse().unwrap()] {
        let mut cover = listed(&build_lockdown_main_ruleset(TUN_IF, server, "", None));
        assert_eq!(cover.len(), 6, "guard: the listing has the cover's rules: {cover:?}");

        let filter: String = cover.iter().map(|rule| format!("{rule}\n")).collect();
        let admitted = listed(&build_admitting_ruleset(&HOLES, &live_rules(&filter)));

        cover.sort();
        assert_eq!(rules_besides_the_permit(&admitted, HOLE_GID), cover);
        assert!(ruleset_carries_our_label(&admitted.join("\n")));
    }
}

#[skuld::test]
fn parse_enable_token_extracts_token() {
    // `pfctl -E` prints to stderr e.g. "pf enabled\nToken : 12345678901234567890\n"
    let out = "pf enabled\nToken : 12345678901234567890\n";
    assert_eq!(parse_enable_token(out).as_deref(), Some("12345678901234567890"));
}

#[skuld::test]
fn parse_enable_token_none_when_absent() {
    assert_eq!(parse_enable_token("pf already enabled\n"), None);
}

#[skuld::test]
fn parse_pf_enabled_reads_status() {
    assert!(parse_pf_enabled("Status: Enabled for 0 days...\n"));
    assert!(!parse_pf_enabled("Status: Disabled\n"));
}

// disengage_lockdown_with (gate on presence, not on the file) =========================================================
//
// An absent state file alone is not proof of nothing to disengage: that would conflate "confirmed absent" with "could
// not tell", and a corrupt or lost file must not read the same as a host pf confirmed clear. These tests gate on
// `CoverPresence` (pf's own answer folded with the file), which `disengage_lockdown` consults, via the same
// `RecordingPfOps` seam `release_all_with` uses, so none of this touches a real `pfctl`.

#[skuld::test]
fn disengage_lockdown_confirmed_absent_is_ok_and_spawns_no_pfctl() {
    // Both sources agree there is nothing: no pfctl spawned.
    let mut ops = RecordingPfOps::default();
    assert!(disengage_lockdown_with(fold_presence(LabelAnswer::NotLoaded, StateFile::Absent), &mut ops).is_ok());
    assert!(ops.log.is_empty(), "a confirmed-absent cover must spawn no pfctl");
}

#[skuld::test]
fn an_absent_state_file_with_a_live_pf_label_still_disengages() {
    // pf's own label says the cover IS loaded even though the state file is
    // gone (lost, or never written this run) — presence is established
    // independently of the file. A file-only gate would read this as
    // "nothing to disengage" and return Ok having done nothing.
    // With no snapshot to restore from, the fallback is the blind
    // `/etc/pf.conf` reload.
    let mut ops = RecordingPfOps::default();
    let result = disengage_lockdown_with(fold_presence(LabelAnswer::Loaded, StateFile::Absent), &mut ops);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(
        ops.log,
        vec!["reload_default", "clear_standing"],
        "a live pf label with no persisted snapshot must still attempt the restore"
    );
}

#[skuld::test]
fn an_unestablished_presence_reports_doing_nothing() {
    // Neither source could confirm anything either way — refuse loud rather
    // than silently claim success, and name the manual recovery command.
    let mut ops = RecordingPfOps::default();
    let result = disengage_lockdown_with(fold_presence(LabelAnswer::Unanswered, StateFile::Absent), &mut ops);
    let err = result.expect_err("a pf that could not be asked, with no record, must not report success");
    assert!(
        err.to_string().contains("pfctl -f /etc/pf.conf"),
        "must name the manual recovery command: {err}"
    );
    assert!(ops.log.is_empty(), "an unestablished presence must spawn no pfctl");
}

/// The manual escape hatch's half of the rule `release_all_with` already
/// obeys: an UNUSABLE record still names the `pf_token` it must release.
///
/// Driven from persisted bytes through the real [`pf_record::read`], so the `Unusable` arm is pinned to a payload a
/// rolled-back bridge really produces rather than hand-constructed at the seam. The production cause is a version skew:
/// `serde_json` produced a complete record, token intact, and only the version check rejected it. Reading it as absent
/// would skip `pfctl -X` and let `clear_standing` delete the only copy of the ticket, leaving pf enabled under an
/// unreferenced refcount until reboot.
#[skuld::test]
fn disengage_lockdown_drops_the_token_salvaged_from_an_unusable_record() {
    let dir = tempfile::tempdir().unwrap();
    let skewed = r#"{"version":2,"pf_token":"9","main_snapshot":"","nat_snapshot":"","main_snapshot_captured":true}"#;
    std::fs::write(dir.path().join(lockdown_state::STATE_FILE_NAME), skewed).unwrap();

    let file = pf_record::read::<lockdown_state::LockdownPfState>(dir.path());
    assert!(
        matches!(file, StateFile::Unusable { pf_token: Some(ref t) } if t == "9"),
        "this test's premise: a record one schema version ahead must read as `Unusable` WITH its \
         token salvaged — on any other arm the assertion below exercises some other path: \
         {skewed} -> {file:?}"
    );
    // pf says no, so the gate is the file alone — and it must not
    // short-circuit, or the drop below is never reached for a different reason.
    let evidence = fold_presence(LabelAnswer::NotLoaded, file);
    assert_eq!(evidence.presence(), CoverPresence::Recorded { os_answered: true });

    let mut ops = RecordingPfOps::default();
    let result = disengage_lockdown_with(evidence, &mut ops);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(
        ops.dropped,
        vec!["9".to_owned()],
        "the escape hatch must release the refcount its unusable record still names, once \
         `clear_standing` took that record: {:?}",
        ops.log
    );
}

/// An unusable record with NO readable token is still a cover to clear: the
/// restore runs, and the unreleasable refcount is disclosed rather than
/// passed off as a clean release.
#[skuld::test]
fn disengage_lockdown_with_an_unusable_record_and_no_token_still_restores() {
    let mut ops = RecordingPfOps::default();
    let result = disengage_lockdown_with(fold_presence(LabelAnswer::NotLoaded, unusable()), &mut ops);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(
        ops.log,
        vec!["reload_default", "clear_standing"],
        "no snapshot to restore from means the default-ruleset fallback, and no token means no \
         `pfctl -X` — but never a no-op"
    );
    assert!(ops.dropped.is_empty(), "there was no token to drop: {:?}", ops.dropped);
}

#[skuld::test]
fn a_live_presence_with_a_captured_snapshot_restores_it_and_drops_the_token() {
    let mut ops = RecordingPfOps::default();
    let result = disengage_lockdown_with(
        fold_presence(LabelAnswer::Loaded, StateFile::Present(standing_state())),
        &mut ops,
    );
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(ops.log, vec!["load_ruleset", "clear_standing", "drop_token"]);
}

// pfctl_stdout (non-zero exit must not read as an empty success) ======================================================
//
// A failed `pfctl -sr`/`-sn` read via `.stdout` with no status check would persist an empty snapshot as the host's
// pre-lockdown policy. `pfctl_stdout` is the single place every status-bearing read goes through.

fn exit_output(code: i32, stdout: &str, stderr: &str) -> std::process::Output {
    std::process::Output {
        status: exit_status(if code == 0 { 0 } else { code << 8 }),
        stdout: stdout.as_bytes().to_vec(),
        stderr: stderr.as_bytes().to_vec(),
    }
}

#[skuld::test]
fn pfctl_stdout_returns_stdout_on_success() {
    let out = pfctl_stdout(Ok(exit_output(0, "block out all\n", "")), "pfctl -sr");
    assert_eq!(out.unwrap(), "block out all\n");
}

#[skuld::test]
fn pfctl_stdout_errs_on_nonzero_exit() {
    let err = pfctl_stdout(Ok(exit_output(1, "", "pfctl: permission denied\n")), "pfctl -sr").unwrap_err();
    let rendered = err.to_string();
    assert!(rendered.contains("pfctl -sr"), "got {rendered}");
    assert!(rendered.contains("permission denied"), "got {rendered}");
}

#[skuld::test]
fn pfctl_stdout_does_not_surface_stdout_text_from_a_failed_run() {
    // The regression this guards: a non-zero exit must never be read as if it
    // were a (possibly empty) successful snapshot.
    let out = pfctl_stdout(Ok(exit_output(1, "stale snapshot text", "")), "pfctl -sn");
    assert!(out.is_err(), "a failed pfctl run must not report Ok, got {out:?}");
}

/// What `pfctl` prints on stderr on every healthy run on macOS.
const ALTQ_LINES: &str = "No ALTQ support in kernel\nALTQ related functions disabled\n";

/// `pfctl` exits 0 when reading the rules failed, with an empty or cut-off listing; only stderr says so. The two lines
/// it prints on every run are no failure.
#[skuld::test]
fn pfctl_stdout_errs_on_a_read_that_failed_with_exit_zero() {
    let listing = "scrub-anchor \"com.apple/*\" all fragment reassemble\n";
    let healthy = pfctl_stdout(Ok(exit_output(0, listing, ALTQ_LINES)), "pfctl -sr");
    assert_eq!(healthy.unwrap(), listing);

    for failure in [
        "pfctl: DIOCGETRULES: Invalid argument",
        "pfctl: DIOCGETRULE: Device not configured",
    ] {
        let out = exit_output(0, listing, &format!("{ALTQ_LINES}{failure}\n"));
        let err = pfctl_stdout(Ok(out), "pfctl -sr").expect_err(failure).to_string();
        assert!(err.contains("pfctl -sr") && err.contains(failure), "got {err}");
    }
    for changed in [
        "pfctl: DIOCGETRULE: Resource busy",
        "pfctl: DIOCGETADDRS: Resource busy",
    ] {
        let out = exit_output(0, listing, &format!("{ALTQ_LINES}{changed}\n"));
        let err = pfctl_stdout(Ok(out), "pfctl -sr").expect_err(changed);
        assert!(matches!(err, RoutingError::RulesChanged), "got {err}");
    }
}

// engage_pf_action (idempotent-enable decision) =======================================================================

#[skuld::test]
fn engage_action_no_persisted_state_is_fresh_enable() {
    // First engage: snapshot the host + `pfctl -E`, regardless of pf's current state.
    assert_eq!(engage_pf_action(false, false), PfEngageAction::FreshEnable);
    assert_eq!(engage_pf_action(true, false), PfEngageAction::FreshEnable);
}

#[skuld::test]
fn engage_action_persisted_but_pf_disabled_reenables() {
    // Reboot reset pf + its refcount but the state file survived: the old token is
    // stale, so re-enable and capture a fresh one — else the ruleset loads inert.
    assert_eq!(engage_pf_action(false, true), PfEngageAction::Reenable);
}

#[skuld::test]
fn engage_action_persisted_and_pf_enabled_reuses_token() {
    // Live Adopt re-engage within one boot: pf still enabled and we hold the token —
    // reuse it, do NOT double `-E` (that would inflate the refcount).
    assert_eq!(engage_pf_action(true, true), PfEngageAction::ReuseToken);
}

// ensure_trailing_nl ==================================================================================================

#[skuld::test]
fn ensure_trailing_nl_empty_stays_empty() {
    // Empty NAT snapshot must contribute NOTHING — not a stray blank line that
    // would land between the `set` options and the first filter rule.
    assert_eq!(ensure_trailing_nl(""), "");
}

#[skuld::test]
fn ensure_trailing_nl_adds_missing_newline() {
    assert_eq!(
        ensure_trailing_nl("nat on en0 from any to any -> (en0)"),
        "nat on en0 from any to any -> (en0)\n"
    );
}

#[skuld::test]
fn ensure_trailing_nl_keeps_single_newline() {
    assert_eq!(
        ensure_trailing_nl("nat-anchor \"com.apple/*\" all\n"),
        "nat-anchor \"com.apple/*\" all\n"
    );
}

// build_lockdown_main_ruleset (authoritative main-ruleset replace) ====================================================

/// The interface-name fixture. Named `TUN_IF`, not `TUN`: `TUN` is the crate's
/// skuld label, and `#[skuld::test(serial = ...)]` takes a bare `Ident` that it
/// stringifies rather than resolves, so shadowing or aliasing that name yields a
/// serial filter matching nothing — silently unserialized, not a compile error.
const TUN_IF: &str = "hole-tun";

fn lockdown(ip: IpAddr, nat: &str) -> String {
    build_lockdown_main_ruleset(TUN_IF, ip, nat, None)
}

#[skuld::test]
fn lockdown_main_has_block_drop_out_quick_all_base() {
    // The fail-closed base: every outbound packet is dropped unless an earlier
    // `quick` permit already matched.
    let r = lockdown(v4(), "");
    assert!(
        r.contains("block drop out quick all"),
        "lockdown main must have the block-drop base:\n{r}"
    );
}

#[skuld::test]
fn lockdown_main_blocks_ipv6() {
    // No IPv6 permit exists for app traffic, so v6 egress is dropped wholesale
    // to prevent a v6 leak around the v4 tunnel.
    let r = lockdown(v4(), "");
    assert!(
        r.contains("block drop out quick inet6 all"),
        "lockdown main must block IPv6 egress:\n{r}"
    );
}

#[skuld::test]
fn lockdown_main_passes_tun_interface() {
    // The defining difference from the transient cover: app traffic flows
    // through the TUN while connected.
    let r = lockdown(v4(), "");
    assert!(
        r.contains("pass out quick on hole-tun all"),
        "lockdown main must pass the TUN interface:\n{r}"
    );
}

/// The gid of Hole's group in these fixtures.
const HOLE_GID: u32 = 501;
const HOLES: OwnPrograms = programs_of(HOLE_GID);

pub(crate) const fn programs_of(gid: u32) -> OwnPrograms {
    OwnPrograms::of_group(NonZeroU32::new(gid).unwrap())
}

const NAT: &str = "nat on en0 from any to any -> (en0)\n";

/// The whole text: a rule more or less, or in another place, changes what leaves the machine.
#[skuld::test]
fn the_tunnels_ruleset_lets_out_the_server_the_tunnel_and_holes_own_programs() {
    assert_eq!(
        build_lockdown_main_ruleset(TUN_IF, v4(), NAT, Some(&HOLES)),
        "set block-policy drop\n\
         set skip on lo0\n\
         nat on en0 from any to any -> (en0)\n\
         pass out quick on lo0 all no state\n\
         pass in quick on lo0 all no state\n\
         pass out quick from any to 203.0.113.7 no state\n\
         pass out quick proto { tcp udp } from any to any port 1:65535 user root group 501 label \"hole-programs-501\" no state\n\
         pass out quick on hole-tun all no state\n\
         block drop out quick inet6 all\n\
         block drop out quick all label \"hole-lockdown\"\n"
    );
}

/// A bridge that could not take the group has no socket the rule would match.
#[skuld::test]
fn the_tunnels_ruleset_without_a_group_names_no_program() {
    assert_eq!(
        build_lockdown_main_ruleset(TUN_IF, v4(), "", None),
        "set block-policy drop\n\
         set skip on lo0\n\
         pass out quick on lo0 all no state\n\
         pass in quick on lo0 all no state\n\
         pass out quick from any to 203.0.113.7 no state\n\
         pass out quick on hole-tun all no state\n\
         block drop out quick inet6 all\n\
         block drop out quick all label \"hole-lockdown\"\n"
    );
}

// admit_own_traffic (a cover that is already live) --------------------------------------------------------------------

/// `pfctl -sr` over a cover that names a server and a TUN and has no permit for Hole's own programs.
const OLDER_COVER: &str = "pass out quick on lo0 all no state\n\
                           pass in quick on lo0 all no state\n\
                           pass out quick inet from any to 203.0.113.7 no state\n\
                           pass out quick on utun4 all no state\n\
                           block drop out quick inet6 all\n\
                           block drop out quick all label \"hole-lockdown\"\n";

fn live_rules(filter: &str) -> RulesInForce {
    RulesInForce {
        filter: filter.to_owned(),
        nat: NAT.to_owned(),
    }
}

/// The rulesets an admission loads over a host whose filter rules are `filter`.
fn loaded_by_an_admission(own: Option<&OwnPrograms>, filter: &str) -> Vec<String> {
    let mut ops = RecordingEngageOps::default();
    admit_own_traffic_with(own, || Ok(live_rules(filter)), &mut ops).unwrap();
    assert!(!ops.log.contains(&"flush_states") && !ops.log.contains(&"drop_token"));
    ops.loaded
}

/// The server and the TUN may be those of another bridge's running tunnel, and a later bridge without the group reaches
/// its server only through the server's permit.
#[skuld::test]
fn an_admission_adds_holes_own_programs_and_keeps_every_rule_in_force() {
    assert_eq!(
        loaded_by_an_admission(Some(&HOLES), OLDER_COVER),
        ["set require-order no\n\
          set block-policy drop\n\
          set skip on lo0\n\
          nat on en0 from any to any -> (en0)\n\
          pass out quick proto { tcp udp } from any to any port 1:65535 user root group 501 label \"hole-programs-501\" no state\n\
          pass out quick on lo0 all no state\n\
          pass in quick on lo0 all no state\n\
          pass out quick inet from any to 203.0.113.7 no state\n\
          pass out quick on utun4 all no state\n\
          block drop out quick inet6 all\n\
          block drop out quick all label \"hole-lockdown\"\n"]
    );
}

/// [`OLDER_COVER`] after an admission under gid 501, as pf lists it.
fn admitted_cover() -> String {
    let permit = |protocol| {
        format!(
            "pass out quick proto {protocol} from any to any port 1:65535 user = 0 group = 501 no state \
             label \"hole-programs-501\"\n"
        )
    };
    format!("{}{}{OLDER_COVER}", permit("tcp"), permit("udp"))
}

#[skuld::test]
fn a_second_admission_loads_nothing() {
    assert_eq!(
        loaded_by_an_admission(Some(&HOLES), &admitted_cover()),
        Vec::<String>::new()
    );
}

/// A permit without the port condition lets out everybody's fragments, so it does not stand in for this one.
#[skuld::test]
fn an_admission_over_a_permit_without_ports_adds_the_one_with_them() {
    let without_ports = admitted_cover().replace("from any to any port 1:65535", "all");
    let loaded = loaded_by_an_admission(Some(&HOLES), &without_ports);
    assert_eq!(loaded.len(), 1);
    assert!(
        loaded[0].contains(" port 1:65535 user root group 501 "),
        "{}",
        loaded[0]
    );
}

/// The `hole` group made anew has another id. 50 is a prefix of the one the cover names.
#[skuld::test]
fn an_admission_under_another_gid_adds_that_one() {
    for gid in [50, 502] {
        let loaded = loaded_by_an_admission(Some(&programs_of(gid)), &admitted_cover());
        assert_eq!(loaded.len(), 1, "{gid}");
        assert!(
            loaded[0].contains(&format!("user root group {gid} label")),
            "{}",
            loaded[0]
        );
        assert!(loaded[0].ends_with(&admitted_cover()), "{}", loaded[0]);
    }
}

/// The rules are then the host's own. Loading a ruleset over them would install a cover.
#[skuld::test]
fn an_admission_loads_nothing_where_no_cover_is_in_force() {
    for hosts_own in ["", "pass out all flags S/SA keep state\n"] {
        assert_eq!(
            loaded_by_an_admission(Some(&HOLES), hosts_own),
            Vec::<String>::new(),
            "{hosts_own:?}"
        );
    }
}

/// The rules in force still let the server out that they name.
#[skuld::test]
fn an_admission_without_the_group_keeps_the_rules_in_force() {
    assert_eq!(loaded_by_an_admission(None, OLDER_COVER), Vec::<String>::new());
}

#[skuld::test]
fn an_admission_fails_and_keeps_the_cover_when_its_ruleset_does_not_load() {
    let mut ops = RecordingEngageOps {
        fail_load_ruleset: true,
        ..Default::default()
    };
    let rules = || Ok(live_rules(OLDER_COVER));
    assert!(admit_own_traffic_with(Some(&HOLES), rules, &mut ops).is_err());
    assert_eq!(
        ops.log,
        ["load_ruleset"],
        "nothing restores the host or drops the token"
    );
}

#[skuld::test]
fn an_admission_loads_nothing_when_the_rules_in_force_cannot_be_read() {
    let mut ops = RecordingEngageOps::default();
    let result = admit_own_traffic_with(Some(&HOLES), || Err(RoutingError::RulesChanged), &mut ops);
    assert!(matches!(result, Err(RoutingError::RulesChanged)));
    assert_eq!(ops.log, [""; 0]);
}

#[skuld::test]
fn lockdown_main_exempts_loopback_twice_over() {
    // Same two-exemption rule as the transient cover — see
    // [`loopback_is_exempted_twice_over`]. The lockdown ruleset engages and
    // disengages over a still-live blocking ruleset just as the transient one
    // does, so its skip-flag-clear window is the same window.
    let r = lockdown(v4(), "");
    assert!(r.contains("set skip on lo0"), "lockdown main must skip lo0:\n{r}");
    assert_stateless_loopback_passes(&r);
}

#[skuld::test]
fn lockdown_main_passes_loopback_before_it_blocks_inet6() {
    // `block drop out quick inet6 all` is `quick`, so it would terminate
    // evaluation on a `::1` packet before any later lo0 pass could match. The
    // lo0 passes are only an exemption if they LEAD it.
    let r = lockdown(v4(), "");
    let lo = r.find("pass out quick on lo0").expect("lo0 pass out rule");
    let inet6 = r.find("block drop out quick inet6 all").expect("inet6 block");
    assert!(
        lo < inet6,
        "lo0 must be passed before the quick inet6 block, or ::1 is dropped during the \
         skip-flag-clear window:\n{r}"
    );
}

#[skuld::test]
fn lockdown_main_every_filter_rule_is_quick() {
    // Every pass/block filter rule must be `quick` so it is order-independent
    // and beats any carried-forward host rule once we own the ruleset.
    let r = lockdown(v4(), "nat-anchor \"com.apple/*\" all\n");
    for line in r.lines().filter(|l| {
        let t = l.trim_start();
        t.starts_with("pass") || t.starts_with("block")
    }) {
        assert!(line.contains("quick"), "filter rule must be quick: {line}");
    }
}

#[skuld::test]
fn lockdown_main_set_options_lead() {
    // `set` is main-ruleset-only and `require-order` puts Options first.
    let r = lockdown(v4(), "");
    assert!(
        r.starts_with("set block-policy drop\n"),
        "must open with block-policy:\n{r}"
    );
    assert!(r.contains("set skip on lo0\n"), "must set skip on lo0:\n{r}");
}

#[skuld::test]
fn lockdown_main_no_set_after_first_filter_rule() {
    // No stray `set` may appear after filtering begins — `set` is illegal once
    // the ruleset moves past the Options section.
    let r = lockdown(v4(), "nat-anchor \"com.apple/*\" all\n");
    let first_filter = r
        .find("pass")
        .or_else(|| r.find("block"))
        .expect("a filter rule must exist");
    assert!(
        !r[first_filter..].contains("set "),
        "no `set ` may follow the first filter rule:\n{r}"
    );
}

#[skuld::test]
fn lockdown_main_nat_precedes_filter() {
    // `require-order`: Options -> Translation (nat) -> Filter. The carried NAT
    // must sit before the first filter rule.
    let nat = "nat on en0 from any to any -> (en0)\n";
    let r = lockdown(v4(), nat);
    let nat_at = r.find("nat on en0").expect("nat must appear");
    let first_filter = r.find("block drop out quick inet6 all").expect("filter must appear");
    assert!(nat_at < first_filter, "nat must precede the first filter rule:\n{r}");
}

#[skuld::test]
fn lockdown_main_empty_nat_has_no_blank_line() {
    // An empty NAT snapshot must not inject a blank line between the `set`
    // options and the first filter rule.
    let r = lockdown(v4(), "");
    assert!(!r.contains("\n\n"), "empty nat must not produce a blank line:\n{r}");
}

#[skuld::test]
fn lockdown_main_carries_nat_verbatim() {
    let nat = "nat-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple/*\" all\n";
    let r = lockdown(v4(), nat);
    assert!(r.contains(nat), "nat snapshot must be carried verbatim:\n{r}");
}

#[skuld::test]
fn lockdown_main_v6_server_permit_precedes_inet6_block() {
    // A v6 server must be permitted BEFORE the wholesale inet6 block, or the
    // tunnel's own onward connection is killed.
    let r = lockdown(v6(), "");
    let permit_at = r.find("to 2001:db8::1").expect("v6 server permit must appear");
    let block_at = r
        .find("block drop out quick inet6 all")
        .expect("inet6 block must appear");
    assert!(
        permit_at < block_at,
        "v6 server permit must precede the inet6 block:\n{r}"
    );
}

// build_lockdown_restore_ruleset (Sweep restore) ======================================================================

// `pfctl -sr` on macOS emits a normalization line (`scrub-anchor`) interleaved
// with filter rules; with require-order enforced, `{nat}{filter}` would put
// translation before normalization and the restore would fail to parse.
const FILTER_SNAP: &str = "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n";
const NAT_SNAP: &str = "nat-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple/*\" all\n";

#[skuld::test]
fn restore_disables_require_order() {
    // Without this the restore parse-fails on a stock host (scrub after nat).
    let r = build_lockdown_restore_ruleset(NAT_SNAP, FILTER_SNAP);
    assert!(
        r.contains("set require-order no"),
        "restore must disable require-order so the captured snapshot loads verbatim:\n{r}"
    );
}

#[skuld::test]
fn restore_require_order_leads() {
    // `set` is options-section-only; the require-order toggle must precede any
    // captured rule, or it cannot relax the order check for what follows.
    let r = build_lockdown_restore_ruleset(NAT_SNAP, FILTER_SNAP);
    assert!(
        r.starts_with("set require-order no\n"),
        "require-order toggle must lead:\n{r}"
    );
}

#[skuld::test]
fn restore_carries_both_snapshots_verbatim() {
    let r = build_lockdown_restore_ruleset(NAT_SNAP, FILTER_SNAP);
    assert!(r.contains(NAT_SNAP), "nat snapshot must be carried verbatim:\n{r}");
    assert!(
        r.contains(FILTER_SNAP),
        "filter snapshot must be carried verbatim:\n{r}"
    );
}

#[skuld::test]
fn restore_empty_nat_has_no_blank_line() {
    // An empty nat snapshot must not inject a blank line into the restore.
    let r = build_lockdown_restore_ruleset("", FILTER_SNAP);
    assert!(!r.contains("\n\n"), "empty nat must not produce a blank line:\n{r}");
}

// exit statuses =======================================================================================================

/// A status from the host's raw encoding; only zero (success) and non-zero are read, so the two encodings need not
/// agree on anything else.
#[cfg(unix)]
fn exit_status(raw: i32) -> std::process::ExitStatus {
    use std::os::unix::process::ExitStatusExt;
    std::process::ExitStatus::from_raw(raw)
}

#[cfg(windows)]
fn exit_status(raw: i32) -> std::process::ExitStatus {
    use std::os::windows::process::ExitStatusExt;
    std::process::ExitStatus::from_raw(raw as u32)
}

fn output_with_status(code: i32) -> Result<std::process::Output, RoutingError> {
    Ok(std::process::Output {
        status: exit_status(code),
        stdout: Vec::new(),
        stderr: Vec::new(),
    })
}

// recover_cover_with ==================================================================================================

/// A recorded transient cover holding `token`.
fn recorded_cover(token: &str) -> state::FailClosedState {
    state::FailClosedState {
        pf_token: token.to_owned(),
        pf_was_enabled: false,
    }
}

#[skuld::test]
fn recover_cover_with_no_state_file_does_nothing() {
    let mut ops = RecordingPfOps::default();
    recover_cover_with(StateFile::Absent, false, &mut ops).unwrap();
    assert!(
        ops.log.is_empty(),
        "an absent file means no cover was ever engaged; a sweep must spawn nothing: {:?}",
        ops.log
    );
}

/// A cover being adopted is the standing one's, so the sweep must not reload `/etc/pf.conf` over its ruleset; the
/// transient token is dropped all the same.
#[skuld::test]
fn recover_cover_with_a_recorded_cover_drops_its_token_and_skips_the_reload_when_adopting() {
    let mut ops = RecordingPfOps::default();
    recover_cover_with(StateFile::Present(recorded_cover("42")), true, &mut ops).unwrap();
    assert_eq!(ops.log, vec!["clear_transient", "drop_token"]);
    assert_eq!(ops.dropped, vec!["42".to_owned()]);
}

#[skuld::test]
fn recover_cover_with_a_recorded_cover_restores_then_drops_its_token() {
    let mut ops = RecordingPfOps::default();
    recover_cover_with(StateFile::Present(recorded_cover("42")), false, &mut ops).unwrap();
    assert_eq!(ops.log, vec!["reload_default", "clear_transient", "drop_token"]);
    assert_eq!(ops.dropped, vec!["42".to_owned()]);
}

/// The sweep reports whether it released the cover: a failed restore keeps the record and token, so a guard that
/// still holds the cover must keep its stamp and retry.
#[skuld::test]
fn recover_cover_with_reports_a_failed_restore_and_a_clean_sweep() {
    let mut failing = RecordingPfOps {
        fail_reload_default: true,
        ..Default::default()
    };
    assert!(recover_cover_with(StateFile::Present(recorded_cover("42")), false, &mut failing).is_err());

    let mut clean = RecordingPfOps::default();
    assert!(recover_cover_with(StateFile::Present(recorded_cover("42")), false, &mut clean).is_ok());
    assert!(recover_cover_with(StateFile::Absent, false, &mut RecordingPfOps::default()).is_ok());
}

/// An UNUSABLE record that named no token is a cover to clear, not an absence. (A record whose read failed is the
/// settle tests' `a_record_that_could_not_be_read_still_drives_a_restore_of_the_host`.)
///
/// `Absent` and `Unusable` are opposite facts for a sweep: the first says no
/// cover was ever engaged, the second is Hole's own unreconciled record that
/// one WAS and was never confirmed released. The reachable production cause is
/// a ROLLBACK across a bumped schema version, or a corrupt file — the sweep must
/// not read it as "nothing to recover" while the crashed run's `block out all`
/// still holds the host. Only the manual `bridge unlock` would escape it.
#[skuld::test]
fn recover_cover_with_an_unusable_record_naming_no_token_still_restores_the_host() {
    let mut ops = RecordingPfOps::default();
    let _ = recover_cover_with(unusable(), false, &mut ops);
    assert_eq!(
        ops.log,
        vec!["reload_default", "clear_transient"],
        "an unusable record naming no token must still drive a restore, never a no-op"
    );
    assert!(ops.dropped.is_empty(), "no token to drop: {:?}", ops.dropped);
}

/// An unusable record that STILL HOLDS a readable `pf_token` must hand it to
/// the restore, not throw it away.
///
/// Version skew — the reachable vector — reaches `Unusable` only AFTER
/// `serde_json` produced a complete record whose token is intact; the version
/// check is the last thing to reject it. Dropping the record there discards the
/// only copy of the `pfctl -E` ticket that exists, and `release_transient(Ok(None), ..)`
/// then skips `pfctl -X` and, on a confirmed restore, CLEARS the file — so
/// pf stays enabled until reboot with nothing left to release it.
#[skuld::test]
fn recover_cover_with_an_unusable_record_still_drops_the_token_it_could_read() {
    let mut ops = RecordingPfOps::default();
    let _ = recover_cover_with(
        StateFile::Unusable {
            pf_token: Some("7".into()),
        },
        false,
        &mut ops,
    );
    assert_eq!(
        ops.dropped,
        vec!["7".to_owned()],
        "a salvaged token is the only one there is: the sweep must drop it or the refcount leaks"
    );
    assert_eq!(ops.log, vec!["reload_default", "clear_transient", "drop_token"]);
}

/// [`StateFile::unusable`]'s two answers, driven from bytes.
///
/// The salvage is deliberately lenient where the typed deserialize is strict,
/// so it must still refuse to invent a token: bytes that are not JSON, JSON
/// with no `pf_token`, and an empty token all yield `None`, which is what makes
/// `Some(..)` downstream mean "there really is a refcount to release".
#[skuld::test]
fn a_pf_token_is_salvaged_from_unusable_bytes_only_when_one_is_really_there() {
    let token = |bytes: &str| match StateFile::<state::FailClosedState>::unusable(bytes.as_bytes()) {
        StateFile::Unusable { pf_token } => pf_token,
        other => panic!("`unusable` must always produce `Unusable`: {other:?}"),
    };
    assert_eq!(
        token(r#"{"version":99,"pf_token":"7","pf_was_enabled":false,"future_field":1}"#),
        Some("7".to_owned()),
        "a version skew and an unknown field are exactly where the record is unusable and the token \
         is still readable"
    );
    assert_eq!(token("not json at all"), None);
    assert_eq!(token(r#"{"version":1}"#), None);
    assert_eq!(token(r#"{"pf_token":""}"#), None, "an empty token is not a token");
    assert_eq!(token(r#"{"pf_token":42}"#), None, "a non-string token is not a token");
}

/// A rolled-back bridge's sweep, driven from persisted bytes through the REAL
/// [`pf_record::read`] into [`recover_cover_with`] — so `Unusable` is
/// pinned to a payload rather than hand-constructed at the seam. The payload is
/// a record one schema version ahead, which this binary classifies as
/// `Unusable`.
#[skuld::test]
fn a_rolled_back_bridges_sweep_reads_a_newer_record_as_a_cover_to_clear() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(state::STATE_FILE_NAME);
    let newer = r#"{"version":2,"pf_token":"7","pf_was_enabled":false}"#;
    std::fs::write(&path, newer).unwrap();

    let file = pf_record::read::<state::FailClosedState>(dir.path());
    assert!(
        matches!(file, StateFile::Unusable { .. }),
        "a record one schema version ahead must read as `Unusable` — on any other arm the \
         assertion below is exercising some other path: {newer} -> {file:?}"
    );

    let mut ops = RecordingPfOps::default();
    let _ = recover_cover_with(file, false, &mut ops);
    assert_eq!(
        ops.dropped,
        vec!["7".to_owned()],
        "the token the newer record still holds"
    );
    assert_eq!(ops.log, vec!["reload_default", "clear_transient", "drop_token"]);
}

// engage_with =========================================================================================================

/// [`EngageOps`] test double: records every call by method name and returns a
/// per-method injectable result, so an engage's ordering, its state purge and
/// its unwind on a failed persist are asserted without shelling out to
/// `pfctl`. `token` is what `enable_capture_token` hands back, so the unwind
/// assertions can check the refcount that was dropped is the one that was
/// taken.
#[derive(Default)]
struct RecordingEngageOps {
    log: Vec<&'static str>,
    pf_enabled: bool,
    token: String,
    dropped: Vec<String>,
    restored: Vec<String>,
    /// Every state handed to `save_transient`, so what the engage RECORDS is
    /// assertable, not just that it recorded something.
    saved: Vec<state::FailClosedState>,
    /// The text of every ruleset that loaded, in order.
    loaded: Vec<String>,
    /// The token the record `save_transient` replaced named, if any.
    displaced: Option<String>,
    /// What `pfctl -sr` lists.
    filter_in_force: String,
    fail_pf_enabled: bool,
    fail_enable_capture_token: bool,
    fail_save_transient: bool,
    fail_load_ruleset: bool,
    fail_flush_states: bool,
    fail_drop_token: bool,
}

impl CoverRulesetOps for RecordingEngageOps {
    fn load_ruleset(&mut self, text: &str) -> Result<(), RoutingError> {
        self.log.push("load_ruleset");
        if self.fail_load_ruleset {
            Err(RoutingError::RouteSetup("mock load_ruleset failure".into()))
        } else {
            self.loaded.push(text.to_owned());
            Ok(())
        }
    }

    fn flush_states(&mut self) -> Result<(), RoutingError> {
        self.log.push("flush_states");
        if self.fail_flush_states {
            Err(RoutingError::RouteSetup("mock flush_states failure".into()))
        } else {
            Ok(())
        }
    }

    fn drop_token(&mut self, token: &str) -> Result<(), RoutingError> {
        self.log.push("drop_token");
        self.dropped.push(token.to_owned());
        if self.fail_drop_token {
            Err(RoutingError::RouteSetup("mock drop_token failure".into()))
        } else {
            Ok(())
        }
    }
}

impl EngageOps for RecordingEngageOps {
    fn pf_enabled(&mut self) -> Result<bool, RoutingError> {
        self.log.push("pf_enabled");
        if self.fail_pf_enabled {
            Err(RoutingError::RouteSetup("mock pf_enabled failure".into()))
        } else {
            Ok(self.pf_enabled)
        }
    }

    fn enable_capture_token(&mut self) -> Result<String, RoutingError> {
        self.log.push("enable_capture_token");
        if self.fail_enable_capture_token {
            Err(RoutingError::RouteSetup("mock enable_capture_token failure".into()))
        } else {
            Ok(self.token.clone())
        }
    }

    fn save_transient(&mut self, st: &state::FailClosedState) -> Result<Option<String>, RoutingError> {
        self.log.push("save_transient");
        self.saved.push(st.clone());
        if self.fail_save_transient {
            Err(RoutingError::RouteSetup("mock save_transient failure".into()))
        } else {
            Ok(self.displaced.clone())
        }
    }

    fn transient_restore(&mut self, token: &str) {
        self.log.push("transient_restore");
        self.restored.push(token.to_owned());
    }

    fn rules_in_force(&mut self) -> Result<RulesInForce, RoutingError> {
        self.log.push("rules_in_force");
        Ok(RulesInForce {
            filter: self.filter_in_force.clone(),
            nat: String::new(),
        })
    }

    fn standing_restore(&mut self) {
        self.log.push("standing_restore");
    }
}

fn recording_engage_ops() -> RecordingEngageOps {
    RecordingEngageOps {
        token: "424242".into(),
        ..Default::default()
    }
}

#[skuld::test]
fn the_state_purge_is_decided_per_cover_kind() {
    // The transient cover engages in `hold_pending`, BEFORE `start_inner`, so a
    // host-wide flush has no tunnel of ours to kill. `engage_lockdown` runs with
    // the tunnel live and `DIOCCLRSTATES` is host-wide, so it must not purge
    // until a targeted kill is reachable (bindreams/hole#1015 / #1002).
    assert!(
        purges_state(CoverKind::Transient),
        "the transient cover must purge pf state: pf matches state before rules, so a flow \
         established before it engages otherwise keeps flowing past `block out all`"
    );
    assert!(
        !purges_state(CoverKind::Lockdown),
        "the standing lockdown must NOT purge pf state: the flush is host-wide and the tunnel \
         it protects is already live"
    );
}

#[skuld::test]
fn a_transient_engage_purges_pf_state_after_loading_its_ruleset() {
    // Order is the assertion, not just presence. Purging BEFORE the load leaves
    // a window where state is gone but the permissive ruleset being replaced is
    // still live, so packets simply re-create their state under it.
    let mut ops = recording_engage_ops();
    let token = engage_with(v4(), None, &mut ops).expect("engage_with");

    assert_eq!(token, "424242");
    assert_eq!(
        ops.log,
        vec![
            "pf_enabled",
            "enable_capture_token",
            "save_transient",
            "load_ruleset",
            "flush_states",
        ],
        "the transient engage must read, enable, persist, load, THEN purge: {:?}",
        ops.log
    );
}

#[skuld::test]
fn a_lockdown_engage_loads_its_ruleset_without_purging_pf_state() {
    // The negative half of the same rule, on the code both engages share.
    let mut ops = recording_engage_ops();
    load_cover_ruleset(CoverKind::Lockdown, "block drop out quick all\n", &mut ops).expect("load");
    assert_eq!(
        ops.log,
        vec!["load_ruleset"],
        "the standing lockdown must load and stop — a host-wide purge there kills the live \
         tunnel (bindreams/hole#1015, deferred to #1002): {:?}",
        ops.log
    );
}

#[skuld::test]
fn a_failed_ruleset_load_never_purges_pf_state() {
    // A failed load never committed, so there is no new policy for a purge to
    // enforce — and the engage is about to reload /etc/pf.conf, under which the
    // flows a purge would have killed are permitted anyway.
    let mut ops = RecordingEngageOps {
        fail_load_ruleset: true,
        ..recording_engage_ops()
    };
    let err = engage_with(v4(), None, &mut ops).expect_err("a failed load must fail the engage");
    assert!(err.to_string().contains("load_ruleset"), "{err}");
    assert!(
        !ops.log.contains(&"flush_states"),
        "a load that never committed must not be followed by a purge: {:?}",
        ops.log
    );
    assert_eq!(
        ops.restored,
        vec!["424242".to_string()],
        "the failed engage must still restore the host"
    );
}

#[skuld::test]
fn a_failed_state_purge_does_not_fail_the_engage() {
    // The cover is already live and blocking. Failing here would unwind to a
    // fully open host — strictly worse than the #1015 residue the failed purge
    // leaves behind.
    let mut ops = RecordingEngageOps {
        fail_flush_states: true,
        ..recording_engage_ops()
    };
    let result = engage_with(v4(), None, &mut ops);
    assert!(
        result.is_ok(),
        "a failed purge must not unwind a live, blocking cover into an open host: {result:?}"
    );
    assert!(ops.restored.is_empty(), "nothing to restore: {:?}", ops.restored);
}

#[skuld::test]
fn a_failed_persist_unwinds_the_pf_enable_refcount() {
    // `enable_capture_token` has already taken a refcount. `pf_record::swap` fails
    // on a real, enumerated set of causes — unwritable state dir, full disk;
    // NOT a failed chown, which `util::ownership::chown_if_some` logs and
    // swallows. Without this unwind pf stays ENABLED under an unreferenced
    // token until reboot, with no `bridge-failclosed.json` for
    // `recover_cover` to return it from. `engage_lockdown`'s FreshEnable and
    // Reenable arms already unwind on exactly this failure; this is the
    // transient path's half of that symmetry.
    let mut ops = RecordingEngageOps {
        fail_save_transient: true,
        ..recording_engage_ops()
    };
    let err = engage_with(v4(), None, &mut ops).expect_err("a failed persist must fail the engage");
    assert!(err.to_string().contains("save_transient"), "{err}");
    assert_eq!(
        ops.dropped,
        vec!["424242".to_string()],
        "the refcount taken by `pfctl -E` must be dropped again: {:?}",
        ops.log
    );
    assert!(
        !ops.log.contains(&"load_ruleset"),
        "persist-before-mutate: nothing may load once the persist failed: {:?}",
        ops.log
    );
}

#[skuld::test]
fn a_failed_unwind_of_a_failed_persist_still_returns_the_original_error_and_logs() {
    // The unwind-of-an-unwind branch: `save_transient` fails, and the
    // `drop_token` call that should undo the `-E` refcount ALSO fails. The
    // refcount now genuinely leaks with no state file to recover it from
    // (see `engage_with`'s doc) — that must be logged, not silently dropped —
    // and the caller must still see the ORIGINAL failure (`save_transient`'s),
    // not the unwind's, since that is the actionable one.
    use tracing_subscriber::layer::{Layer, SubscriberExt};

    let writer = garter::test_utils::WaitableWriter::new();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(writer.clone())
            .with_ansi(false)
            .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
    );
    let err = {
        let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
        let mut ops = RecordingEngageOps {
            fail_save_transient: true,
            fail_drop_token: true,
            ..recording_engage_ops()
        };
        engage_with(v4(), None, &mut ops).expect_err("a failed persist must fail the engage")
    };
    assert!(
        err.to_string().contains("save_transient"),
        "the ORIGINAL failure must be returned, not the unwind's: {err}"
    );
    let log = writer.snapshot();
    assert!(
        log.contains("pfctl -X failed unwinding a failed transient engage"),
        "the failed unwind must be logged, not silently dropped: {log}"
    );
}

/// The transition residual (bindreams/hole#1004) must fire audibly, not silently.
///
/// `engage_with`'s failed-load path calls `transient_restore`, which reloads
/// `/etc/pf.conf` — the fully-open baseline — over whatever ruleset was live.
/// When this engage is a TRANSITION, that ruleset was a still-good prior cover
/// blocking the host until this instant. `disengage` warns only when a step of
/// its own fails, so the SUCCESSFUL restore — the one that opens the host — is
/// the quietest path in the module. Every other disclosed gap here logs where
/// it fires; without this, nothing in the log tells an ordinary cold-engage
/// failure over an already-open host apart from a transition failure that just
/// unblocked one.
#[skuld::test]
fn a_failed_transient_load_warns_that_the_restore_reopens_the_host() {
    use tracing_subscriber::layer::{Layer, SubscriberExt};

    let writer = garter::test_utils::WaitableWriter::new();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(writer.clone())
            .with_ansi(false)
            .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
    );
    let restored = {
        let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
        let mut ops = RecordingEngageOps {
            fail_load_ruleset: true,
            ..recording_engage_ops()
        };
        engage_with(v4(), None, &mut ops).expect_err("a failed load must fail the engage");
        ops.restored
    };
    assert_eq!(
        restored,
        vec!["424242".to_string()],
        "this test's premise: the failed load must have driven the /etc/pf.conf restore"
    );
    let log = writer.snapshot();
    assert!(
        log.contains("bindreams/hole#1004"),
        "the restore that reopens the host must name the residual it is: {log}"
    );
    // The warn is emitted BEFORE `transient_restore`, so it may not report the
    // reopening as accomplished: a restore that itself fails leaves the host
    // behind the prior cover's block-all, and a categorical "the host is now
    // OPEN" is then a falsehood stated as fact, with only `disengage`'s own
    // failure lines further down to contradict it. The disclosure must be
    // prospective and must point at those lines.
    assert!(
        !log.contains("is now OPEN"),
        "the disclosure precedes the restore, so it must not report the reopening as already \
         done: {log}"
    );
    assert!(
        log.contains("logs its own failure"),
        "a prospective disclosure has to say how to tell the two outcomes apart: {log}"
    );
}

#[skuld::test]
fn a_failed_pf_enabled_read_records_not_enabled_and_still_engages() {
    // Step 1 (`pf_enabled`) is DIAGNOSTIC ONLY — `pf_was_enabled`'s single
    // reader is a `tracing::info!` field in `recover_cover`. Aborting the
    // engage on it fails the cover OPEN: `install_failclosed_cover`'s caller
    // logs "host NOT blocked, proceeding open" and starts the session
    // uncovered, even though every step that actually establishes the cover
    // (`-E`, persist, `-f -`) would have succeeded. Only the
    // cover-ESTABLISHING steps may be fatal.
    let mut ops = RecordingEngageOps {
        fail_pf_enabled: true,
        ..recording_engage_ops()
    };
    let token = engage_with(v4(), None, &mut ops).expect("a diagnostic read must not fail the engage");

    assert_eq!(token, "424242");
    assert_eq!(
        ops.log,
        vec![
            "pf_enabled",
            "enable_capture_token",
            "save_transient",
            "load_ruleset",
            "flush_states",
        ],
        "a failed diagnostic read must not stop the engage sequence: {:?}",
        ops.log
    );
    assert_eq!(
        ops.saved.iter().map(|st| st.pf_was_enabled).collect::<Vec<_>>(),
        vec![false],
        "a failed read is recorded as `false` (the field is a `bool` so a rolled-back binary can parse it): {:?}",
        ops.saved
    );
    assert!(
        ops.dropped.is_empty(),
        "a successful engage unwinds nothing: {:?}",
        ops.dropped
    );
}

/// The previous release's `FailClosedState`, verbatim from `c66ceebf`: a `bool`
/// `pf_was_enabled` under `deny_unknown_fields`. A binary rolled back to it
/// reads whatever this one wrote, and a file it cannot parse is `Unusable` to it,
/// which an older release's `state::load` collapses into "nothing to recover" — the crashed run's
/// `block out all` then stays on the host.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct PreviousReleaseFailClosedState {
    version: u32,
    pf_token: String,
    pf_was_enabled: bool,
}

/// What an engage persists must parse under [`PreviousReleaseFailClosedState`],
/// whether or not the `pfctl -s info` read succeeded. Driven through
/// `engage_with` and the real `pf_record::swap`, so it covers what the engage
/// writes, not a hand-built value.
#[skuld::test]
fn what_an_engage_persists_parses_under_the_previous_releases_schema() {
    for (fail_pf_enabled, pf_enabled) in [(false, true), (false, false), (true, false)] {
        let mut ops = RecordingEngageOps {
            fail_pf_enabled,
            pf_enabled,
            ..recording_engage_ops()
        };
        engage_with(v4(), None, &mut ops).expect("engage_with");
        let [saved] = ops.saved.as_slice() else {
            panic!("an engage persists exactly once: {:?}", ops.saved);
        };

        let dir = tempfile::tempdir().unwrap();
        let lock = CoverLock::acquire(dir.path());
        pf_record::swap(&lock, saved, None).expect("persist");
        let bytes = std::fs::read(dir.path().join(state::STATE_FILE_NAME)).unwrap();
        let parsed = serde_json::from_slice::<PreviousReleaseFailClosedState>(&bytes);
        assert!(
            parsed.is_ok(),
            "the previous release must be able to read this record (pf_enabled read \
             failed: {fail_pf_enabled}, read value: {pf_enabled}): {} -> {:?}",
            String::from_utf8_lossy(&bytes),
            parsed.err()
        );
    }
}

#[skuld::test]
fn a_successful_pf_enabled_read_is_recorded_as_read() {
    let mut ops = RecordingEngageOps {
        pf_enabled: true,
        ..recording_engage_ops()
    };
    engage_with(v4(), None, &mut ops).expect("engage_with");
    assert_eq!(
        ops.saved.iter().map(|st| st.pf_was_enabled).collect::<Vec<_>>(),
        vec![true],
        "a read that succeeded must be recorded as the value it read: {:?}",
        ops.saved
    );
}

#[skuld::test]
fn a_failed_enable_capture_token_fails_the_engage_without_a_spurious_unwind() {
    // Step 2 (`enable_capture_token`, the `pfctl -E` call) is what takes the
    // refcount `drop_token` would later undo. When taking it fails outright,
    // there is nothing to unwind — a `drop_token` call here would be dropping
    // a refcount that was never actually acquired (the same shape as
    // `engage_lockdown`'s `FreshEnable`/`Reenable` arms, which only unwind
    // AFTER `enable_pf_capture_token` returns `Ok`).
    let mut ops = RecordingEngageOps {
        fail_enable_capture_token: true,
        ..recording_engage_ops()
    };
    let err = engage_with(v4(), None, &mut ops).expect_err("a failed enable_capture_token must fail the engage");
    assert!(err.to_string().contains("enable_capture_token"), "{err}");
    assert_eq!(
        ops.log,
        vec!["pf_enabled", "enable_capture_token"],
        "step 2 failing must stop the sequence before step 3 (`save_transient`) ever runs: {:?}",
        ops.log
    );
    assert!(
        ops.dropped.is_empty(),
        "an `enable_capture_token` failure must NOT attempt a `drop_token` unwind — there is no \
         refcount to undo: {:?}",
        ops.dropped
    );
}

// drop_or_warn (pfctl -X exit status must not be silently swallowed) ==================================================

/// [`drop_or_warn`] over the real ops routes `pfctl -X` through [`pfctl_status`] so a
/// non-zero EXIT is caught, not just a spawn failure: a spawn succeeds even
/// when `pfctl` itself rejects the call (e.g. a token that is already gone),
/// so reading the spawn `Result` alone leaks the refcount while the log claims
/// nothing happened. This pins THAT check with a REAL (unmocked) failing
/// `pfctl -X`, root-free.
///
/// The operative reason it fails is the TOKEN, not the privilege: `pfctl`
/// rejects a non-numeric `-X` argument while parsing arguments, before it ever
/// opens `/dev/pf` (confirmed: `/sbin/pfctl -X not-a-real-token` prints
/// `pfctl: Invalid token value 'not-a-real-token'` plus usage, exit 1, spawn
/// itself succeeds). A *numeric* token would instead reach the open and fail
/// there — `/sbin/pfctl -X 12345` prints `pfctl: /dev/pf: Permission denied`,
/// which is the privilege-dependent failure this test deliberately does not
/// rely on. Since the parse precedes the open, the failure here is identical
/// under root: the test cannot go vacuous if it is ever run elevated, and it
/// needs no `TUN`/`GLOBAL_NET_STATE` label and no root.
#[cfg(target_os = "macos")]
#[skuld::test]
fn drop_or_warn_logs_a_pfctl_x_that_spawned_but_exited_non_zero() {
    use tracing_subscriber::layer::{Layer, SubscriberExt};

    let writer = garter::test_utils::WaitableWriter::new();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(writer.clone())
            .with_ansi(false)
            .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
    );
    {
        let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
        // Not a real pf token, and not even a well-formed one: `pfctl` rejects
        // it while parsing arguments, before `/dev/pf` is opened, so the
        // non-zero exit does not depend on this process being unprivileged
        // (see the doc comment above).
        drop_or_warn("not-a-real-token", "test sentinel: drop_or_warn pin", |t| {
            RealCoverRulesetOps.drop_token(t)
        });
    }
    let log = writer.snapshot();
    assert!(
        log.contains("test sentinel: drop_or_warn pin"),
        "a `pfctl -X` with an invalid token exits non-zero (spawn succeeds, status fails) — that \
         must be logged via pfctl_status's exit-code check, not read as an `Ok` spawn result and \
         silently swallowed: {log}"
    );
}

// release_all_with ====================================================================================================

/// `PfOps` test double: records every call (by method name) and returns a
/// per-method injectable result, so the sequencer's ordering, the
/// no-short-circuit property, and the clear-only-on-confirm rule are
/// table-tested without shelling out to `pfctl`.
#[derive(Default)]
struct RecordingPfOps<'a> {
    log: Vec<&'static str>,
    /// Every token handed to `drop_token`, so WHICH refcount was released is
    /// assertable and not merely that one was.
    dropped: Vec<String>,
    fail_reload_default: bool,
    /// `reload_default` succeeds this many times, then fails: the transient block reloads first, so a test can
    /// let it succeed and fail the standing block's fallback.
    reload_default_ok_calls: Option<usize>,
    fail_load_ruleset: bool,
    fail_clear_transient: bool,
    fail_clear_standing: bool,
    fail_drop_token: bool,
    /// Every token handed to `clear_transient` / `clear_standing`, so WHICH record a clear was keyed to is assertable.
    cleared: Vec<Option<String>>,
    /// What every clear reports finding; `Removed` when unset.
    cleared_as: Option<Cleared>,
    /// The state dir whose real records the clears act on, and `drop_token` reads: it fails the test when a
    /// record still names the token being dropped, the one thing a call-order assertion cannot show (a crash between
    /// the drop and the write leaves exactly that record).
    records: Option<&'a CoverLock>,
}

impl<'a> RecordingPfOps<'a> {
    /// A double over the real records in `lock`'s state dir.
    fn over_records(lock: &'a CoverLock) -> Self {
        Self {
            records: Some(lock),
            ..Default::default()
        }
    }

    fn assert_no_record_names(&self, token: &str) {
        let Some(lock) = self.records else { return };
        let dir = lock.state_dir();
        let named = [
            pf_record::read::<state::FailClosedState>(dir)
                .pf_token()
                .map(str::to_owned),
            pf_record::read::<lockdown_state::LockdownPfState>(dir)
                .pf_token()
                .map(str::to_owned),
        ];
        assert!(
            !named.iter().flatten().any(|named| named == token),
            "pfctl -X {token} while a record still names it: {named:?}; a crash here leaves a record for a token pf \
             may hand to another app; calls so far: {:?}",
            self.log
        );
    }
}

impl PfOps for RecordingPfOps<'_> {
    fn reload_default(&mut self) -> Result<(), RoutingError> {
        let earlier_reloads = self.log.iter().filter(|call| **call == "reload_default").count();
        self.log.push("reload_default");
        if self.fail_reload_default || self.reload_default_ok_calls.is_some_and(|ok| earlier_reloads >= ok) {
            Err(RoutingError::RouteSetup("mock reload_default failure".into()))
        } else {
            Ok(())
        }
    }

    fn load_ruleset(&mut self, _text: &str) -> Result<(), RoutingError> {
        self.log.push("load_ruleset");
        if self.fail_load_ruleset {
            Err(RoutingError::RouteSetup("mock load_ruleset failure".into()))
        } else {
            Ok(())
        }
    }

    fn drop_token(&mut self, token: &str) -> Result<(), RoutingError> {
        self.assert_no_record_names(token);
        self.log.push("drop_token");
        self.dropped.push(token.to_owned());
        if self.fail_drop_token {
            Err(RoutingError::RouteSetup("mock drop_token failure".into()))
        } else {
            Ok(())
        }
    }

    fn clear_transient(&mut self, token: Option<&str>) -> Result<Cleared, RoutingError> {
        self.log.push("clear_transient");
        self.cleared.push(token.map(str::to_owned));
        match (&self.records, self.fail_clear_transient) {
            (_, true) => Err(RoutingError::RouteSetup("mock clear_transient failure".into())),
            (Some(lock), false) => RealPfOps { lock }.clear_transient(token),
            (None, false) => Ok(self.cleared_as.unwrap_or(Cleared::Removed)),
        }
    }

    fn clear_standing(&mut self, token: Option<&str>) -> Result<Cleared, RoutingError> {
        self.log.push("clear_standing");
        self.cleared.push(token.map(str::to_owned));
        match (&self.records, self.fail_clear_standing) {
            (_, true) => Err(RoutingError::RouteSetup("mock clear_standing failure".into())),
            (Some(lock), false) => RealPfOps { lock }.clear_standing(token),
            (None, false) => Ok(self.cleared_as.unwrap_or(Cleared::Removed)),
        }
    }
}

fn transient_state() -> state::FailClosedState {
    state::FailClosedState {
        pf_token: "111".into(),
        pf_was_enabled: false,
    }
}

fn standing_state() -> lockdown_state::LockdownPfState {
    lockdown_state::LockdownPfState {
        pf_token: "222".into(),
        main_snapshot: String::new(),
        nat_snapshot: String::new(),
        main_snapshot_captured: true,
    }
}

/// `release_all_with` where pf answers that Hole's label is not loaded, so the records alone decide.
fn release_all_unlabelled(
    transient: StateFile<state::FailClosedState>,
    standing: StateFile<lockdown_state::LockdownPfState>,
    ops: &mut dyn PfOps,
) -> SweepOutcome {
    release_all_with(transient, fold_presence(LabelAnswer::NotLoaded, standing), ops)
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn release_all_attempts_the_standing_cover_after_a_transient_failure() {
    // The short-circuit that would strand the standing cover — the cover that
    // blocks indefinitely — must not exist.
    let mut ops = RecordingPfOps {
        fail_reload_default: true,
        ..Default::default()
    };
    let result = release_all_unlabelled(
        StateFile::Present(transient_state()),
        StateFile::Present(standing_state()),
        &mut ops,
    )
    .into_result();
    assert!(
        ops.log.contains(&"load_ruleset"),
        "the standing cover must still be attempted: {:?}",
        ops.log
    );
    assert!(result.is_err());
}

// `release_all`'s per-kind release ------------------------------------------------------------------------------------
//
// A held guard stops deleting once a sweep released its kind (its pf token is dropped and `/etc/pf.conf` reloaded,
// so a second `pfctl -X` and reload would hit another install's state) and keeps retrying while a sweep did not.

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn release_all_whose_standing_block_failed_still_releases_the_transient_kind() {
    // The transient reload is `reload_default` call 0 and succeeds; the standing snapshot load fails and its
    // fallback `reload_default` (call 1) fails too.
    let mut ops = RecordingPfOps {
        fail_load_ruleset: true,
        reload_default_ok_calls: Some(1),
        ..Default::default()
    };
    let outcome = release_all_unlabelled(
        StateFile::Present(transient_state()),
        StateFile::Present(standing_state()),
        &mut ops,
    );
    assert_eq!(outcome.released(), [CoverKind::Transient]);
    assert_eq!(outcome.failed_kinds(), [CoverKind::Lockdown]);
    assert!(outcome.into_result().is_err(), "the standing failure still travels");
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn release_all_whose_transient_block_failed_still_releases_the_lockdown_kind() {
    // The transient reload fails; the standing snapshot loads, so its block never reloads.
    let mut ops = RecordingPfOps {
        fail_reload_default: true,
        ..Default::default()
    };
    let outcome = release_all_unlabelled(
        StateFile::Present(transient_state()),
        StateFile::Present(standing_state()),
        &mut ops,
    );
    assert_eq!(outcome.released(), [CoverKind::Lockdown]);
    assert_eq!(outcome.failed_kinds(), [CoverKind::Transient]);
    assert!(outcome.into_result().is_err(), "the transient failure still travels");
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn release_all_whose_both_blocks_failed_releases_neither_kind() {
    let mut ops = RecordingPfOps {
        fail_load_ruleset: true,
        fail_reload_default: true,
        ..Default::default()
    };
    let outcome = release_all_unlabelled(
        StateFile::Present(transient_state()),
        StateFile::Present(standing_state()),
        &mut ops,
    );
    assert_eq!(outcome.released(), []);
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn release_all_that_cleared_both_covers_releases_both_kinds() {
    let mut ops = RecordingPfOps::default();
    let outcome = release_all_unlabelled(
        StateFile::Present(transient_state()),
        StateFile::Present(standing_state()),
        &mut ops,
    );
    assert_eq!(outcome.released(), [CoverKind::Transient, CoverKind::Lockdown]);
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn release_all_keeps_the_transient_state_file_when_the_restore_fails() {
    // Erasing the cover's only record here would make the NEXT call return Ok
    // over a still-blocked host — a permanent lockout.
    let mut ops = RecordingPfOps {
        fail_reload_default: true,
        ..Default::default()
    };
    let _ = release_all_unlabelled(StateFile::Present(transient_state()), StateFile::Absent, &mut ops);
    assert!(
        !ops.log.contains(&"clear_transient"),
        "must not clear the state file over an unconfirmed restore: {:?}",
        ops.log
    );
    assert!(
        ops.dropped.is_empty() && !ops.log.contains(&"drop_token"),
        "the record names the token, so it is kept with the record: {:?}",
        ops.log
    );
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn release_all_keeps_the_standing_state_file_when_restore_and_fallback_both_fail() {
    let mut ops = RecordingPfOps {
        fail_load_ruleset: true,
        fail_reload_default: true,
        ..Default::default()
    };
    let result =
        release_all_unlabelled(StateFile::Absent, StateFile::Present(standing_state()), &mut ops).into_result();
    assert!(
        !ops.log.contains(&"clear_standing"),
        "must not clear the state file when both the snapshot restore and the fallback failed: {:?}",
        ops.log
    );
    assert!(
        ops.dropped.is_empty() && !ops.log.contains(&"drop_token"),
        "the record names the token, so it is kept with the record: {:?}",
        ops.log
    );
    assert!(result.is_err());
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn release_all_falls_back_to_the_default_ruleset_when_the_snapshot_will_not_load() {
    let mut ops = RecordingPfOps {
        fail_load_ruleset: true,
        ..Default::default()
    };
    let result =
        release_all_unlabelled(StateFile::Absent, StateFile::Present(standing_state()), &mut ops).into_result();
    assert!(result.is_ok(), "a successful fallback is not an error: {result:?}");
    assert!(
        ops.log.contains(&"clear_standing"),
        "a confirmed fallback must still clear the state file: {:?}",
        ops.log
    );
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn release_all_treats_an_unusable_state_file_as_a_cover_to_clear() {
    // A corrupt or version-skewed file must never be read as "nothing to clear".
    let mut ops = RecordingPfOps::default();
    let _ = release_all_unlabelled(StateFile::Absent, unusable(), &mut ops);
    assert!(
        ops.log.contains(&"reload_default"),
        "an Unusable standing state must still trigger the default-ruleset fallback: {:?}",
        ops.log
    );
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn release_all_touches_nothing_when_both_state_files_are_absent() {
    // A blanket /etc/pf.conf reload here would destroy a healthy host's live
    // third-party ruleset.
    let mut ops = RecordingPfOps::default();
    let result = release_all_unlabelled(StateFile::Absent, StateFile::Absent, &mut ops).into_result();
    assert!(ops.log.is_empty(), "must touch nothing on a clean host: {:?}", ops.log);
    assert!(result.is_ok());
}

/// `guard_retries`: the session guard's stamp stays current until a sweep releases the cover.
#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn release_all_lifts_a_labelled_cover_whatever_became_of_its_record() {
    struct Case {
        what: &'static str,
        pf_label: LabelAnswer,
        record: fn() -> StateFile<lockdown_state::LockdownPfState>,
        calls: &'static [&'static str],
        ok: bool,
        guard_retries: bool,
    }
    let mut wrong = Vec::new();
    for case in [
        Case {
            what: "the label is live and the record is gone",
            pf_label: LabelAnswer::Loaded,
            record: || StateFile::Absent,
            calls: &["reload_default", "clear_standing"],
            ok: true,
            guard_retries: false,
        },
        Case {
            what: "the label is live and the record is corrupt",
            pf_label: LabelAnswer::Loaded,
            record: unusable,
            calls: &["reload_default", "clear_standing"],
            ok: true,
            guard_retries: false,
        },
        Case {
            what: "the label is live and the record cannot be read: lifted, but the record stays, so not confirmed",
            pf_label: LabelAnswer::Loaded,
            record: unreadable,
            calls: &["reload_default"],
            ok: false,
            guard_retries: true,
        },
        Case {
            what: "pf cannot be asked and there is no record",
            pf_label: LabelAnswer::Unanswered,
            record: || StateFile::Absent,
            calls: &[],
            ok: false,
            guard_retries: true,
        },
        Case {
            what: "pf refuses a process that is not root and there is no record: a release is still refused",
            pf_label: LabelAnswer::NotPermitted,
            record: || StateFile::Absent,
            calls: &[],
            ok: false,
            guard_retries: true,
        },
        Case {
            what: "pf cannot be asked and there is a record",
            pf_label: LabelAnswer::Unanswered,
            record: || StateFile::Present(standing_state()),
            calls: &["load_ruleset", "clear_standing", "drop_token"],
            ok: true,
            guard_retries: false,
        },
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let lock = CoverLock::acquire(tmp.path());
        let guard = lock.stamp_install(CoverKind::Lockdown);
        let evidence = fold_presence(case.pf_label, (case.record)());
        let mut ops = RecordingPfOps::default();

        let result =
            super::super::sweep_with_witness(&lock, |_| release_all_with(StateFile::Absent, evidence, &mut ops));

        let got = (ops.log.as_slice(), result.is_ok(), guard.is_current());
        let expected = (case.calls, case.ok, case.guard_retries);
        if got != expected {
            wrong.push(format!(
                "{}: (calls, ok, guard retries) is {got:?}, expected {expected:?}",
                case.what
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A lost record names no snapshot, so the restore is `/etc/pf.conf`; when that fails the host is still blocked, and
/// the escape says so.
#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn release_all_reports_a_labelled_cover_it_could_not_lift() {
    let mut ops = RecordingPfOps {
        fail_reload_default: true,
        ..Default::default()
    };
    let outcome = release_all_with(
        StateFile::Absent,
        fold_presence(LabelAnswer::Loaded, StateFile::Absent),
        &mut ops,
    );
    assert_eq!(outcome.released(), [CoverKind::Transient]);
    assert!(outcome.into_result().is_err(), "{:?}", ops.log);
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn release_all_without_records_loads_the_computers_rules_once_and_leaves_every_record() {
    for fails in [false, true] {
        let mut ops = RecordingPfOps {
            fail_reload_default: fails,
            ..Default::default()
        };
        let outcome = release_all_without_records_with(&mut ops);
        assert_eq!(ops.log, ["reload_default"]);
        let both = [CoverKind::Transient, CoverKind::Lockdown];
        let (released, failed): (&[CoverKind], &[CoverKind]) = if fails { (&[], &both) } else { (&both, &[]) };
        assert_eq!((outcome.released(), outcome.failed_kinds()), (released, failed));
    }
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn release_all_treats_an_unusable_transient_state_file_as_a_cover_to_clear() {
    // The transient-side Unusable arm is separately coded (its own warn!
    // wording about a leaked pf enable refcount, and it unconditionally
    // reloads the default ruleset rather than trying a restore first) — the
    // standing-side counterpart above does not exercise it.
    let mut ops = RecordingPfOps::default();
    let result = release_all_unlabelled(unusable(), StateFile::Absent, &mut ops).into_result();
    assert!(
        ops.log.contains(&"reload_default"),
        "an Unusable transient state must still trigger the default-ruleset reload: {:?}",
        ops.log
    );
    assert!(
        ops.log.contains(&"clear_transient"),
        "a confirmed reload must still clear the state file: {:?}",
        ops.log
    );
    assert!(result.is_ok());
}

/// `release_all` is the escape hatch whose whole job is to leave no cover
/// behind — so an unusable record that still names a `pf_token` must have that
/// refcount released, on BOTH arms. Neither dropped one before the token was
/// carried on the variant: the transient arm warned that it could not, and the
/// standing arm did not even mention it.
#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn release_all_drops_the_token_salvaged_from_an_unusable_record_on_both_arms() {
    fn with_token<T>(t: &str) -> StateFile<T> {
        StateFile::Unusable {
            pf_token: Some(t.to_owned()),
        }
    }

    let mut ops = RecordingPfOps::default();
    let _ = release_all_unlabelled(with_token("111"), StateFile::Absent, &mut ops)
        .into_result()
        .expect("a clean transient release");
    assert_eq!(
        ops.dropped,
        vec!["111".to_owned()],
        "the transient arm must release the refcount its unusable record still names: {:?}",
        ops.log
    );

    let mut ops = RecordingPfOps::default();
    let _ = release_all_unlabelled(StateFile::Absent, with_token("222"), &mut ops)
        .into_result()
        .expect("a clean standing release");
    assert_eq!(
        ops.dropped,
        vec!["222".to_owned()],
        "the standing arm must release it too: {:?}",
        ops.log
    );
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn release_all_clears_both_covers_end_to_end_on_a_clean_run() {
    // The most common real case release_all exists to handle — both covers
    // stranded, nothing fails — asserted at the sequencer level (not just the
    // slow, real-firewall privileged test), pinning the full call sequence.
    let mut ops = RecordingPfOps::default();
    let result = release_all_unlabelled(
        StateFile::Present(transient_state()),
        StateFile::Present(standing_state()),
        &mut ops,
    )
    .into_result();
    assert!(result.is_ok(), "everything succeeded: {result:?}");
    assert_eq!(
        ops.log,
        vec![
            "reload_default",
            "clear_transient",
            "drop_token",
            "load_ruleset",
            "clear_standing",
            "drop_token",
        ],
        "the full transient-then-standing sequence must run in order: {:?}",
        ops.log
    );
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn release_all_reports_a_transient_clear_failure() {
    let mut ops = RecordingPfOps {
        fail_clear_transient: true,
        ..Default::default()
    };
    let result =
        release_all_unlabelled(StateFile::Present(transient_state()), StateFile::Absent, &mut ops).into_result();
    assert!(
        result.is_err(),
        "a record left over a restored host is the cover's error, not a success: {result:?}"
    );
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn release_all_reports_a_standing_clear_failure() {
    let mut ops = RecordingPfOps {
        fail_clear_standing: true,
        ..Default::default()
    };
    let result =
        release_all_unlabelled(StateFile::Absent, StateFile::Present(standing_state()), &mut ops).into_result();
    assert!(
        result.is_err(),
        "a record left over a restored host is the cover's error, not a success: {result:?}"
    );
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn release_all_logs_every_failed_token_drop_instead_of_discarding_it() {
    // `release_all` is the emergency clear-every-cover path (`bridge unlock`,
    // the crash-recovery sweep), so a pf enable refcount that fails to drop
    // here leaks exactly as it would anywhere else. Non-propagation is the
    // documented contract (a failed drop is logged, never the release's error); silence is not — a `let _ =`
    // leaves the operator no trace that pf stayed enabled. Each cover has its
    // own message so a warn in the log still says which one it came from.
    use tracing_subscriber::layer::{Layer, SubscriberExt};

    let writer = garter::test_utils::WaitableWriter::new();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(writer.clone())
            .with_ansi(false)
            .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
    );
    {
        let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
        // The transient cover, and the standing cover restored from its captured snapshot.
        let mut ops = RecordingPfOps {
            fail_drop_token: true,
            ..Default::default()
        };
        let _ = release_all_unlabelled(
            StateFile::Present(transient_state()),
            StateFile::Present(standing_state()),
            &mut ops,
        );
        // The standing cover with no captured baseline, which restores the default ruleset instead of a snapshot.
        let mut ops = RecordingPfOps {
            fail_drop_token: true,
            ..Default::default()
        };
        let _ = release_all_unlabelled(
            StateFile::Absent,
            StateFile::Present(lockdown_state::LockdownPfState {
                main_snapshot_captured: false,
                ..standing_state()
            }),
            &mut ops,
        );
    }
    let log = writer.snapshot();
    for site in [
        "pfctl -X failed releasing the transient failclosed-state pf refcount",
        "pfctl -X failed releasing the standing lockdown-pf-state pf refcount",
    ] {
        assert!(
            log.contains(site),
            "a failed `pfctl -X` must be logged, not discarded by a `let _ =`; missing {site:?} in: {log}"
        );
    }
}

// Cover presence ======================================================================================================

use crate::routing::CoverPresence;

#[skuld::test]
fn presence_fold_is_closed_over_the_probe_and_the_state_file() {
    // (pf label answer, state file, expected)
    let cases: [(LabelAnswer, StateFile<lockdown_state::LockdownPfState>, CoverPresence); 16] = [
        (LabelAnswer::Loaded, StateFile::Absent, CoverPresence::Live),
        (
            LabelAnswer::Loaded,
            StateFile::Present(standing_state()),
            CoverPresence::Live,
        ),
        (LabelAnswer::Loaded, unusable(), CoverPresence::Live),
        (LabelAnswer::Loaded, unreadable(), CoverPresence::Live),
        (LabelAnswer::NotLoaded, StateFile::Absent, CoverPresence::Absent),
        (
            LabelAnswer::NotLoaded,
            StateFile::Present(standing_state()),
            CoverPresence::Recorded { os_answered: true },
        ),
        (
            LabelAnswer::NotLoaded,
            unusable(),
            CoverPresence::Recorded { os_answered: true },
        ),
        (
            LabelAnswer::NotLoaded,
            unreadable(),
            CoverPresence::Recorded { os_answered: false },
        ),
        (LabelAnswer::Unanswered, StateFile::Absent, CoverPresence::Unreachable),
        (
            LabelAnswer::Unanswered,
            StateFile::Present(standing_state()),
            CoverPresence::Recorded { os_answered: false },
        ),
        (
            LabelAnswer::Unanswered,
            unusable(),
            CoverPresence::Recorded { os_answered: false },
        ),
        (
            LabelAnswer::Unanswered,
            unreadable(),
            CoverPresence::Recorded { os_answered: false },
        ),
        (
            LabelAnswer::NotPermitted,
            StateFile::Absent,
            CoverPresence::NotPermitted,
        ),
        (
            LabelAnswer::NotPermitted,
            StateFile::Present(standing_state()),
            CoverPresence::Recorded { os_answered: true },
        ),
        (
            LabelAnswer::NotPermitted,
            unusable(),
            CoverPresence::Recorded { os_answered: true },
        ),
        (
            LabelAnswer::NotPermitted,
            unreadable(),
            CoverPresence::Recorded { os_answered: false },
        ),
    ];
    for (label, file, expected) in cases {
        let evidence = fold_presence(label, file);
        assert_eq!(evidence.presence(), expected, "pf_label={label:?}, {evidence:?}");
    }
}

#[skuld::test]
fn file_only_presence_never_reports_live() {
    // With no pf answer the fold cannot reach `Live`, so a state file alone cannot trigger an intent repair write.
    for label in [LabelAnswer::Unanswered, LabelAnswer::NotPermitted] {
        for file in [
            StateFile::Absent,
            StateFile::Present(standing_state()),
            unusable(),
            unreadable(),
        ] {
            assert_ne!(
                fold_presence(label, file).presence(),
                CoverPresence::Live,
                "a file-only answer must never claim the OS confirmed a cover"
            );
        }
    }
}

// pf ruleset label ====================================================================================================

#[skuld::test]
fn lockdown_ruleset_labels_its_block_all_rule() {
    let r = build_lockdown_main_ruleset("utun4", v4(), "", None);
    let labelled: Vec<&str> = r.lines().filter(|l| l.contains("label")).collect();
    assert_eq!(
        labelled.len(),
        1,
        "exactly one rule may carry our label, got {labelled:?}"
    );
    let line = labelled[0];
    assert!(
        line.trim() == format!("block drop out quick all label \"{LOCKDOWN_PF_LABEL}\""),
        "the label must sit on the block-all base rule, got: {line}"
    );
    assert_eq!(
        r.lines().rfind(|l| !l.trim().is_empty()).map(str::trim),
        Some(line.trim()),
        "the labelled block-all must stay the LAST rule:\n{r}"
    );
}

#[skuld::test]
fn lockdown_restore_ruleset_never_carries_our_label() {
    // The restore reloads the HOST's captured rules. Our label appearing there
    // would make a restored host read back as a live Hole cover forever.
    let r = build_lockdown_restore_ruleset("nat-anchor \"com.apple/*\" all\n", "pass out all\n");
    assert!(
        !r.contains(LOCKDOWN_PF_LABEL),
        "the restore ruleset must not carry our label:\n{r}"
    );
}

#[skuld::test]
fn labels_listing_matcher_is_anchored_to_the_first_field() {
    assert!(labels_listing_carries_our_label(&format!(
        "{LOCKDOWN_PF_LABEL} 0 0 0 0 0 0 0 0\n"
    )));
    assert!(
        !labels_listing_carries_our_label(""),
        "an empty listing carries nothing"
    );
    assert!(
        !labels_listing_carries_our_label("com.apple.internet-sharing 0 0 0 0\n"),
        "another rule's label is not ours"
    );
    assert!(
        !labels_listing_carries_our_label(&format!("{LOCKDOWN_PF_LABEL}-staging 0 0 0 0\n")),
        "a label that merely CONTAINS ours is not ours"
    );
    assert!(
        !labels_listing_carries_our_label(&format!("someone-else {LOCKDOWN_PF_LABEL} 0 0\n")),
        "the label is the FIRST field; a counter column that happens to match is not it"
    );
}

#[skuld::test]
fn pf_label_answer_maps_a_failed_pfctl_to_unanswered() {
    // The wiring a fold table cannot reach: mapping a spawn failure or a
    // non-success exit to `NotLoaded` would collapse the two-source design to
    // file-only and let a live cover read as absent.
    assert_eq!(
        pf_label_answer(true, || Err(RoutingError::RouteSetup("pfctl spawn failed".into()))),
        LabelAnswer::Unanswered
    );
    assert_eq!(
        pf_label_answer(true, || output_with_status(1)),
        LabelAnswer::Unanswered,
        "a non-success exit"
    );

    let mut ok = output_with_status(0).unwrap();
    ok.stdout = format!("{LOCKDOWN_PF_LABEL} 0 0 0 0\n").into_bytes();
    assert_eq!(pf_label_answer(true, || Ok(ok.clone())), LabelAnswer::Loaded);

    let mut clean = output_with_status(0).unwrap();
    clean.stdout = b"com.apple.something 0 0\n".to_vec();
    assert_eq!(pf_label_answer(true, || Ok(clean.clone())), LabelAnswer::NotLoaded);
}

/// A listing that broke off proves only what it shows: a label in it is loaded, and a label missing from it may be
/// loaded all the same.
#[skuld::test]
fn pf_label_answer_reads_a_failed_read_as_no_answer_unless_the_label_was_seen() {
    let ours = format!("{LOCKDOWN_PF_LABEL} 0 0 0 0 0 0 0 0\n");
    let failed = format!("{ALTQ_LINES}pfctl: DIOCGETRULES: Invalid argument\n");
    let changed = format!("{ALTQ_LINES}pfctl: DIOCGETRULE: Resource busy\n");
    for (what, stdout, stderr, expected) in [
        (
            "the read failed, no label",
            "",
            failed.as_str(),
            LabelAnswer::Unanswered,
        ),
        (
            "the read failed after our label",
            ours.as_str(),
            failed.as_str(),
            LabelAnswer::Loaded,
        ),
        (
            "the rules changed after our label",
            ours.as_str(),
            changed.as_str(),
            LabelAnswer::Loaded,
        ),
        ("a healthy read, no label", "", ALTQ_LINES, LabelAnswer::NotLoaded),
        (
            "a healthy read, our label",
            ours.as_str(),
            ALTQ_LINES,
            LabelAnswer::Loaded,
        ),
    ] {
        let mut runs = 0;
        let answer = pf_label_answer(true, || {
            runs += 1;
            Ok(exit_output(0, stdout, stderr))
        });
        assert_eq!((answer, runs), (expected, 1), "{what}");
    }

    let mut outputs = vec![exit_output(0, "", ALTQ_LINES), exit_output(0, "", &changed)];
    let answer = pf_label_answer(true, || Ok(outputs.pop().expect("a whole listing is not made again")));
    assert_eq!(
        (answer, outputs.len()),
        (LabelAnswer::NotLoaded, 0),
        "the rules changed before any label"
    );
}

/// A `pfctl -s labels` that another program's changes cut off `cut_offs` times before a listing goes through. Returns
/// when each listing was made.
fn label_listings_cut_off(cut_offs: usize) -> Vec<std::time::Instant> {
    let changed = format!("{ALTQ_LINES}pfctl: DIOCGETRULE: Resource busy\n");
    let mut listed = Vec::new();
    let answer = pf_label_answer(true, || {
        listed.push(std::time::Instant::now());
        let stderr = if listed.len() > cut_offs { ALTQ_LINES } else { &changed };
        Ok(exit_output(0, "", stderr))
    });
    assert_eq!(answer, LabelAnswer::NotLoaded);
    listed
}

#[skuld::test]
fn pf_label_answer_logs_once_that_it_makes_a_listing_again() {
    use tracing_subscriber::layer::{Layer, SubscriberExt};

    let writer = garter::test_utils::WaitableWriter::new();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(writer.clone())
            .with_ansi(false)
            .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
    );
    let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);

    let listed = label_listings_cut_off(3);

    let log = writer.snapshot();
    assert_eq!(listed.len(), 4);
    assert_eq!(
        log.matches("another program changed the firewall rules").count(),
        1,
        "{log}"
    );
}

/// A program that keeps changing the rules is waited out at a pace, not in a spin.
#[skuld::test]
fn pf_label_answer_pauses_before_it_makes_a_listing_again() {
    for pair in label_listings_cut_off(3).windows(2) {
        let pause = pair[1] - pair[0];
        assert!(pause >= RELIST_PAUSE, "{pause:?}");
    }
}

/// Without root, no answer from pf means that pf refuses the process. Which it is comes from the process, never from
/// what pfctl printed, and an answer pf does give stays an answer.
#[skuld::test]
fn pf_label_answer_without_root_reads_no_answer_as_not_permitted() {
    let ours = format!("{LOCKDOWN_PF_LABEL} 0 0 0 0 0 0 0 0\n");
    let refused = "pfctl: /dev/pf: Permission denied\n";
    for (what, privileged, out, expected) in [
        (
            "not root, pf refuses",
            false,
            Some((1, "", refused)),
            LabelAnswer::NotPermitted,
        ),
        (
            "root, the same words",
            true,
            Some((1, "", refused)),
            LabelAnswer::Unanswered,
        ),
        ("not root, pfctl did not run", false, None, LabelAnswer::NotPermitted),
        (
            "not root, a healthy read",
            false,
            Some((0, "", ALTQ_LINES)),
            LabelAnswer::NotLoaded,
        ),
        (
            "not root, our label",
            false,
            Some((0, ours.as_str(), ALTQ_LINES)),
            LabelAnswer::Loaded,
        ),
    ] {
        let answer = pf_label_answer(privileged, || match out {
            Some((code, stdout, stderr)) => Ok(exit_output(code, stdout, stderr)),
            None => Err(RoutingError::RouteSetup("pfctl spawn failed".into())),
        });
        assert_eq!(answer, expected, "{what}");
    }
}

/// Both ways pf can fail to answer must be DISCLOSED, and disclosed apart.
///
/// `Unanswered` is the right semantic answer, but in a log it is indistinguishable
/// from a `pfctl` that ran and found nothing. This feeds
/// `standing_evidence` and from there `disengage_lockdown_with`'s
/// presence-based dispatch, so without a line here an operator debugging a
/// stuck disengage has no trace that pf was never asked — while every other
/// `pfctl` call site in this module warns where it fails.
///
/// A spawn failure and a non-success exit are different causes with different
/// remedies, so they get different lines rather than one shared "could not ask".
/// So do a root and a non-root process, which give opposite Disconnect answers.
#[skuld::test]
fn pf_label_answer_warns_which_way_pfctl_failed_to_answer() {
    use tracing_subscriber::layer::{Layer, SubscriberExt};

    let capture = |privileged, list: fn() -> Result<std::process::Output, RoutingError>, expected| {
        let writer = garter::test_utils::WaitableWriter::new();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_writer(writer.clone())
                .with_ansi(false)
                .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
        );
        {
            let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
            assert_eq!(pf_label_answer(privileged, list), expected, "this test's premise");
        }
        writer.snapshot()
    };

    let spawned = capture(
        true,
        || Err(RoutingError::RouteSetup("mock pfctl spawn failure".into())),
        LabelAnswer::Unanswered,
    );
    assert!(
        spawned.contains("pfctl -s labels") && spawned.contains("mock pfctl spawn failure"),
        "a pfctl that never ran must be disclosed, carrying the error that stopped it: {spawned}"
    );

    let exited = capture(true, || output_with_status(1), LabelAnswer::Unanswered);
    assert!(
        exited.contains("pfctl -s labels"),
        "a pfctl that ran and exited non-zero must be disclosed too: {exited}"
    );

    // The distinctness is the point: one line reused for both would leave the
    // operator unable to tell "pf was never asked" from "pf refused to answer".
    let only_in = |a: &str, b: &str| {
        a.split_whitespace()
            .filter(|w| !b.contains(*w))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert!(
        !only_in(&spawned, &exited).is_empty() && !only_in(&exited, &spawned).is_empty(),
        "the two causes must not share one disclosure:\nspawn: {spawned}\nexit: {exited}"
    );

    let refused = capture(false, || output_with_status(1), LabelAnswer::NotPermitted);
    assert!(
        exited.contains("pf gave no answer") && refused.contains("this process is not root"),
        "the same failure must say which it was:\nroot: {exited}\nnot root: {refused}"
    );
}

// Self-capture guard ==================================================================================================

#[skuld::test]
fn self_capture_persists_no_baseline_but_keeps_the_nat_rules() {
    // Our label in what `pfctl -sr` returned means it is OUR OWN cover, so
    // there is no host baseline to record. The NAT rules
    // are a different matter: they are the host's own translation rules, fed
    // verbatim into the ruleset engage loads, so zeroing them would flush a
    // live host NAT (Internet Sharing, a VM bridge) the moment the cover
    // engages, with nothing on disk to restore it from.
    let tmp = tempfile::tempdir().unwrap();
    let lock = CoverLock::acquire(tmp.path());
    let nat = "nat on en0 from any to any -> (en0)\n";
    let returned = persist_baseline(
        "tok",
        &lock,
        None,
        "block drop out quick all label \"hole-lockdown\"\n".into(),
        nat.into(),
    )
    .expect("the persist must succeed");

    assert_eq!(
        returned.0, nat,
        "the nat snapshot must reach the ruleset builder unchanged"
    );
    let st = persisted(tmp.path());
    assert!(!st.main_snapshot_captured, "no host baseline was captured");
    assert!(st.main_snapshot.is_empty(), "our own ruleset must not be recorded");
    assert_eq!(st.nat_snapshot, nat, "the host NAT rules must be persisted verbatim");
}

/// The standing record on disk, which must be a usable one.
fn persisted(dir: &std::path::Path) -> lockdown_state::LockdownPfState {
    match pf_record::read::<lockdown_state::LockdownPfState>(dir) {
        StateFile::Present(st) => st,
        other => panic!("state must be persisted: {other:?}"),
    }
}

#[skuld::test]
fn a_measured_clean_host_captures_its_baseline() {
    let tmp = tempfile::tempdir().unwrap();
    let lock = CoverLock::acquire(tmp.path());
    let main = "scrub-anchor \"com.apple/*\" all fragment reassemble\n";
    let nat = "nat-anchor \"com.apple/*\" all\n";
    persist_baseline("tok", &lock, None, main.into(), nat.into()).unwrap();

    let st = persisted(tmp.path());
    assert!(st.main_snapshot_captured);
    assert_eq!(st.main_snapshot, main);
    assert_eq!(st.nat_snapshot, nat);
}

#[skuld::test]
fn an_uncaptured_baseline_restores_the_default_ruleset() {
    let mut st = standing_state();
    st.main_snapshot_captured = false;
    st.main_snapshot = String::new();
    let mut ops = RecordingPfOps::default();
    let _ = release_all_unlabelled(StateFile::Absent, StateFile::Present(st), &mut ops)
        .into_result()
        .unwrap();

    assert!(
        ops.log.contains(&"reload_default"),
        "with no captured baseline, /etc/pf.conf IS the restore target: {:?}",
        ops.log
    );
    assert!(
        !ops.log.contains(&"load_ruleset"),
        "an empty snapshot must never be loaded as a ruleset — that is a pass-all host: {:?}",
        ops.log
    );
    assert!(ops.log.contains(&"clear_standing"));
}

#[skuld::test]
fn an_empty_but_captured_baseline_still_restores_the_snapshot() {
    // The discriminating case for the bool sentinel: a host really can have an
    // empty filter ruleset, and that IS its policy. Keying on `main_snapshot
    // .is_empty()` instead of the flag would silently reload /etc/pf.conf over it.
    let mut st = standing_state();
    st.main_snapshot = String::new();
    assert!(st.main_snapshot_captured, "sample state is a captured baseline");
    let mut ops = RecordingPfOps::default();
    let _ = release_all_unlabelled(StateFile::Absent, StateFile::Present(st), &mut ops)
        .into_result()
        .unwrap();

    assert!(
        ops.log.contains(&"load_ruleset"),
        "a captured baseline is restored from the snapshot even when empty: {:?}",
        ops.log
    );
}

// The best-effort disengage must not reach another host's sweep. Through the cfg-dispatched facade, a build of this
// module on another host would run that host's sweep (the WFP one on Windows) instead of reaching the `pfctl` stub.
#[cfg(not(target_os = "macos"))]
#[skuld::test(should_panic = "pfctl exists only on macOS")]
fn lockdown_disengage_never_reaches_the_host_platforms_sweep() {
    let tmp = tempfile::tempdir().unwrap();
    let lock = CoverLock::acquire(tmp.path());
    lockdown_disengage(&lock);
}

// The order a release and an engage work in, as whole operations over the doubles above.
#[path = "macos_matrix_tests.rs"]
mod macos_matrix_tests;
#[path = "macos_reengage_tests.rs"]
mod macos_reengage_tests;
#[path = "macos_settle_tests.rs"]
mod macos_settle_tests;

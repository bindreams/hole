use crate::plugin;

#[skuld::test]
fn lookup_v2ray_plugin_returns_descriptor() {
    let desc = plugin::lookup("v2ray-plugin").expect("v2ray-plugin should be known");
    assert_eq!(desc.name, "v2ray-plugin");
    // The friendly wire name resolves to the `ex-ray` binary.
    assert_eq!(desc.binary_name, "ex-ray");
    assert!(desc.user_visible);
}

#[skuld::test]
fn lookup_ex_ray_returns_descriptor() {
    let desc = plugin::lookup("ex-ray").expect("ex-ray should be known");
    assert_eq!(desc.name, "ex-ray");
    assert_eq!(desc.binary_name, "ex-ray");
    // Impl detail — hidden from the user-facing supported list.
    assert!(!desc.user_visible);
}

#[skuld::test]
fn lookup_galoshes_returns_descriptor() {
    let desc = plugin::lookup("galoshes").expect("galoshes should be known");
    assert_eq!(desc.name, "galoshes");
    assert_eq!(desc.binary_name, "galoshes");
    assert!(desc.user_visible);
}

#[skuld::test]
fn lookup_unknown_returns_none() {
    assert!(plugin::lookup("xyzzy").is_none());
}

#[skuld::test]
fn is_known_true_for_known_plugins() {
    assert!(plugin::is_known("v2ray-plugin"));
    assert!(plugin::is_known("ex-ray"));
    assert!(plugin::is_known("galoshes"));
}

#[skuld::test]
fn known_plugin_names_includes_all_descriptors() {
    let names: Vec<&str> = plugin::known_plugin_names().collect();
    assert_eq!(names, vec!["v2ray-plugin", "ex-ray", "galoshes"]);
}

#[skuld::test]
fn user_visible_plugin_names_omits_ex_ray() {
    let names: Vec<&str> = plugin::user_visible_plugin_names().collect();
    // `ex-ray` is the impl-detail binary and must NOT appear.
    assert_eq!(names, vec!["v2ray-plugin", "galoshes"]);
}

#[skuld::test]
fn known_plugin_names_joined_is_user_visible_only() {
    // The import error message advertises only switchable plugins.
    assert_eq!(plugin::known_plugin_names_joined(), "v2ray-plugin, galoshes");
}

#[skuld::test]
fn is_known_false_for_unknown() {
    assert!(!plugin::is_known("foobar"));
    assert!(!plugin::is_known(""));
}

#[skuld::test]
fn alloc_protocols_ex_ray_is_tcp_only() {
    use util::port_alloc::Protocols;
    // `v2ray-plugin` resolves to the `ex-ray` binary, which is TCP-only.
    assert_eq!(plugin::lookup("v2ray-plugin").unwrap().alloc_protocols, Protocols::TCP);
    assert_eq!(plugin::lookup("ex-ray").unwrap().alloc_protocols, Protocols::TCP);
}

#[skuld::test]
fn alloc_protocols_galoshes_is_tcp_and_udp() {
    use util::port_alloc::Protocols;
    // galoshes binds UDP for YAMUX, so its handoff port must be
    // UDP-capable to avoid the Windows cross-protocol excluded-port race.
    assert_eq!(
        plugin::lookup("galoshes").unwrap().alloc_protocols,
        Protocols::TCP | Protocols::UDP
    );
}

#[skuld::test]
fn a_half_close_survives_galoshes_and_the_way_without_a_plugin() {
    use plugin::HalfClose;
    for (name, expected) in [
        ("v2ray-plugin", HalfClose::Lost),
        ("ex-ray", HalfClose::Lost),
        ("galoshes", HalfClose::Carried),
    ] {
        assert_eq!(HalfClose::through(plugin::lookup(name)), expected, "{name}");
    }
    assert_eq!(HalfClose::through(None), HalfClose::Carried);
}

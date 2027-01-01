use super::EchMode;

/// The words ex-ray reads, from its own source: each with the name of the constant it stands for.
fn ex_ray_words() -> Vec<(String, String)> {
    let source = include_str!("../../../../ex-ray/echmode.go");
    let quoted = |text: &str| text.trim().trim_end_matches(',').trim_matches('"').to_string();
    source
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.starts_with("ech") {
                // echDisabled   = "disabled"
                let (constant, word) = line.split_once(" = \"")?;
                return Some((quoted(word), constant.trim().to_string()));
            }
            // "never":  echDisabled,
            let (word, constant) = line.strip_prefix('"')?.split_once("\":")?;
            Some((word.to_string(), quoted(constant)))
        })
        .collect()
}

#[skuld::test]
fn every_word_ex_ray_reads_names_the_same_mode_here() {
    let words = ex_ray_words();
    let modes: Vec<(&str, Option<EchMode>)> = words
        .iter()
        .map(|(word, _)| (word.as_str(), EchMode::from_word(word)))
        .collect();
    assert_eq!(
        modes,
        [
            ("disabled", Some(EchMode::Disabled)),
            ("advertised", Some(EchMode::Advertised)),
            ("required", Some(EchMode::Required)),
            ("never", Some(EchMode::Disabled)),
            ("auto", Some(EchMode::Advertised)),
            ("always", Some(EchMode::Required)),
        ]
    );
    let constants: Vec<&str> = words.iter().map(|(_, constant)| constant.as_str()).collect();
    assert_eq!(
        constants,
        [
            "echDisabled",
            "echAdvertised",
            "echRequired",
            "echDisabled",
            "echAdvertised",
            "echRequired"
        ]
    );
}

#[skuld::test]
fn the_first_ech_option_decides_and_no_option_is_ex_rays_default() {
    assert!(include_str!("../../../../ex-ray/config.go").contains(r#"flag.String("ech", echAdvertised,"#));
    for (opts, mode) in [
        ("tls", Some(EchMode::Advertised)),
        ("ech=disabled;ech=required", Some(EchMode::Disabled)),
        ("ech=always;ech=never", Some(EchMode::Required)),
        ("ech=Required", None),
        ("ech=", None),
        ("ech", None),
        ("ech=no-such-mode;ech=required", None),
    ] {
        let segments = garter::split_plugin_options(opts).unwrap();
        assert_eq!(EchMode::of(&segments), mode, "{opts}");
    }
}

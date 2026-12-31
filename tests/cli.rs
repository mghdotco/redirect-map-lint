use std::process::Command;

use redirect_map_lint::{
    detect_format, flatten_rules, format_report, lint_rules, parse_map, simulate_path, InputFormat,
    LintOptions, OutputFormat,
};

#[test]
fn detects_all_supported_formats() {
    assert_eq!(detect_format(Some("site.csv"), ""), InputFormat::Csv);
    assert_eq!(detect_format(Some(".htaccess"), ""), InputFormat::Htaccess);
    assert_eq!(detect_format(Some("nginx.conf"), ""), InputFormat::Nginx);
    assert_eq!(
        detect_format(None, "Redirect 301 /a /b\n"),
        InputFormat::Htaccess
    );
    assert_eq!(
        detect_format(None, "rewrite ^/a$ /b permanent;\n"),
        InputFormat::Nginx
    );
    assert_eq!(detect_format(None, "/a /b 301\n"), InputFormat::Redirects);
}

#[test]
fn parses_htaccess_and_nginx_rules() {
    let ht =
        "RedirectPermanent /old /new\nRedirect 302 /temp /dest\nRedirect 410 /removed /ignored\n";
    let parsed_ht = parse_map(ht, InputFormat::Htaccess, None);
    assert_eq!(parsed_ht.rules.len(), 3);
    assert_eq!(parsed_ht.rules[0].status, Some(301));
    assert_eq!(parsed_ht.rules[1].status, Some(302));
    assert_eq!(parsed_ht.rules[2].status, Some(410));
    assert_eq!(parsed_ht.rules[2].destination, "");

    let ng = "rewrite ^/blog$ /articles permanent;\nlocation = /v1 {\n  return 308 /v2#latest; # trailing comment\n}\nlocation ~* ^/legacy {\n  return 301 /modern;\n}\n";
    let parsed_ng = parse_map(ng, InputFormat::Nginx, None);
    assert_eq!(parsed_ng.rules.len(), 3);
    assert_eq!(parsed_ng.rules[0].source, "/blog");
    assert_eq!(parsed_ng.rules[0].status, Some(301));
    assert_eq!(parsed_ng.rules[1].source, "/v1");
    assert_eq!(parsed_ng.rules[1].destination, "/v2#latest");
    assert_eq!(parsed_ng.rules[1].status, Some(308));
    assert_eq!(parsed_ng.rules[2].source, "^/legacy");
    assert_eq!(parsed_ng.rules[2].status, Some(301));
}

#[test]
fn detects_chains_loops_duplicates_unsafe_and_shadowing() {
    let raw = "\
/a /b 301
/b /c 301
/l1 /l2 301
/l2 /l1 301
/self /self 301
/dup /one 301
/dup /two 301
/bad javascript:alert(1) 301
/open //evil.example 302
/* /fallback 302
/under /target 301
";
    let parsed = parse_map(raw, InputFormat::Redirects, None);
    let report = lint_rules(
        "test._redirects",
        &parsed.rules,
        &parsed.parse_issues,
        &LintOptions::default(),
    );
    assert!(!report.valid);
    let rules: Vec<&str> = report.diagnostics.iter().map(|d| d.rule.as_str()).collect();
    for expected in [
        "redirect-chain",
        "redirect-loop",
        "self-redirect",
        "duplicate-source",
        "unsafe-scheme",
        "open-redirect",
        "wildcard-shadowing",
    ] {
        assert!(
            rules.contains(&expected),
            "missing rule {expected} in {rules:?}"
        );
    }

    let json = format_report(&report, OutputFormat::Json);
    assert!(json.contains("\"valid\": false"));
    let gh = format_report(&report, OutputFormat::Github);
    assert!(gh.contains("::error file=test._redirects"));
}

#[test]
fn flattens_chains_and_simulates_splats() {
    let raw = "/a /b 301\n/b /c 301\n/old/* /new/:splat 301\n";
    let parsed = parse_map(raw, InputFormat::Redirects, None);
    let flat = flatten_rules(&parsed.rules);
    assert_eq!(flat[0].destination, "/c");

    let trace = simulate_path(&parsed.rules, "/a");
    assert_eq!(trace.hops.len(), 2);
    assert_eq!(trace.final_destination, "/c");
    assert!(!trace.looped);

    let splat = simulate_path(&parsed.rules, "/old/docs/page");
    assert_eq!(splat.final_destination, "/new/docs/page");
}

#[test]
fn enforces_allowed_hosts_and_prefer_permanent() {
    let raw = "/out https://evil.example/x 302\n/ok https://mghdotco.ir/ 301\n";
    let parsed = parse_map(raw, InputFormat::Redirects, None);
    let opts = LintOptions {
        strict: true,
        prefer_permanent: true,
        allowed_hosts: vec!["mghdotco.ir".to_string()],
        max_hops: 10,
    };
    let report = lint_rules(
        "hosts._redirects",
        &parsed.rules,
        &parsed.parse_issues,
        &opts,
    );
    assert!(!report.valid);
    assert!(report
        .diagnostics
        .iter()
        .any(|d| d.rule == "disallowed-host"));
    assert!(report
        .diagnostics
        .iter()
        .any(|d| d.rule == "prefer-permanent"));
}

#[test]
fn cli_binary_passes_valid_and_fails_issues_example() {
    let bin = env!("CARGO_BIN_EXE_redirect-map-lint");
    let ok = Command::new(bin)
        .args(["--strict", "examples/valid._redirects"])
        .output()
        .expect("run valid example");
    assert!(
        ok.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );

    let bad = Command::new(bin)
        .args(["--output", "json", "examples/issues._redirects"])
        .output()
        .expect("run issues example");
    assert_eq!(bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad.stdout).contains("\"redirect-loop\""));
}

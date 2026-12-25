use std::collections::{HashMap, HashSet};

use crate::parser::{ParseIssue, RedirectRule};

/// Diagnostic severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Error,
    Warning,
    Info,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "info",
        }
    }
}

/// Actionable lint diagnostic tied to a rule line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub rule: String,
    pub severity: Severity,
    pub line: usize,
    pub message: String,
    pub suggestion: Option<String>,
}

/// Summary statistics for a lint run.
#[derive(Debug, Clone, Default)]
pub struct LintStats {
    pub total_rules: usize,
    pub errors: usize,
    pub warnings: usize,
    pub info: usize,
    pub loops: usize,
    pub chains: usize,
    pub duplicates: usize,
}

/// Complete report returned by `lint_rules`.
#[derive(Debug, Clone)]
pub struct LintReport {
    pub source_name: String,
    pub valid: bool,
    pub stats: LintStats,
    pub diagnostics: Vec<Diagnostic>,
}

/// Configurable linting rules.
#[derive(Debug, Clone, Default)]
pub struct LintOptions {
    pub strict: bool,
    pub prefer_permanent: bool,
    pub allowed_hosts: Vec<String>,
    pub max_hops: usize,
}

/// One hop in a simulated redirect path trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceHop {
    pub line: usize,
    pub from: String,
    pub to: String,
    pub status: Option<u16>,
}

/// Result of simulating a URL path against a redirect map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceResult {
    pub start: String,
    pub final_destination: String,
    pub hops: Vec<TraceHop>,
    pub looped: bool,
}

fn is_valid_status(code: u16) -> bool {
    matches!(
        code,
        200 | 301 | 302 | 303 | 304 | 307 | 308 | 404 | 410 | 451
    )
}

fn is_terminal_status(code: Option<u16>) -> bool {
    matches!(code, Some(404 | 410 | 451))
}

fn extract_host(url: &str) -> Option<String> {
    let stripped = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .or_else(|| url.strip_prefix("//"))?;
    let host_port = stripped.split(['/', '?', '#']).next()?;
    let host = host_port.split('@').next_back()?;
    let bare = host.split(':').next()?;
    if bare.is_empty() {
        None
    } else {
        Some(bare.to_lowercase())
    }
}

fn is_wildcard_source(src: &str) -> bool {
    src.contains('*') || src.contains(":splat")
}

fn wildcard_prefix(src: &str) -> Option<&str> {
    if let Some(pos) = src.find('*') {
        Some(&src[..pos])
    } else {
        None
    }
}

/// Evaluate all lint checks across parsed rules.
pub fn lint_rules(
    source_name: &str,
    rules: &[RedirectRule],
    parse_issues: &[ParseIssue],
    opts: &LintOptions,
) -> LintReport {
    let max_hops = if opts.max_hops == 0 {
        10
    } else {
        opts.max_hops
    };
    let mut diagnostics = Vec::new();
    let mut stats = LintStats {
        total_rules: rules.len(),
        ..LintStats::default()
    };

    for pi in parse_issues {
        diagnostics.push(Diagnostic {
            rule: "parse-error".to_string(),
            severity: Severity::Error,
            line: pi.line,
            message: format!("{} ({})", pi.message, pi.raw_line),
            suggestion: None,
        });
    }

    let allowed_hosts: HashSet<String> = opts
        .allowed_hosts
        .iter()
        .map(|h| h.trim().to_lowercase())
        .filter(|h| !h.is_empty())
        .collect();

    // Build lookup map of exact literal rules (first match wins in most servers).
    let mut exact_map: HashMap<&str, &RedirectRule> = HashMap::new();
    let mut seen_wildcards: Vec<&RedirectRule> = Vec::new();
    let mut slash_variants: HashMap<String, Vec<&RedirectRule>> = HashMap::new();

    for rule in rules {
        // Source checks
        if !rule.source.starts_with('/') && !rule.source.starts_with("http") {
            diagnostics.push(Diagnostic {
                rule: "missing-leading-slash".to_string(),
                severity: Severity::Warning,
                line: rule.line,
                message: format!("Source path \"{}\" should start with '/'.", rule.source),
                suggestion: Some(format!("/{}", rule.source)),
            });
        }

        // Status validation
        match rule.status {
            Some(code) if !is_valid_status(code) => {
                diagnostics.push(Diagnostic {
                    rule: "invalid-status".to_string(),
                    severity: Severity::Error,
                    line: rule.line,
                    message: format!("Unsupported HTTP redirect status code {code}."),
                    suggestion: Some("Use 301, 308, 302, 307, or 410.".to_string()),
                });
            }
            None => {
                if let Some(raw) = &rule.raw_status {
                    diagnostics.push(Diagnostic {
                        rule: "invalid-status".to_string(),
                        severity: Severity::Error,
                        line: rule.line,
                        message: format!("Unrecognized status token \"{raw}\"."),
                        suggestion: Some(
                            "Use a numeric code like 301, 302, 308, or 410.".to_string(),
                        ),
                    });
                }
            }
            Some(302 | 307) if opts.prefer_permanent => {
                diagnostics.push(Diagnostic {
                    rule: "prefer-permanent".to_string(),
                    severity: Severity::Warning,
                    line: rule.line,
                    message: format!(
                        "Temporary redirect ({}) used for \"{}\".",
                        rule.status.unwrap_or(302),
                        rule.source
                    ),
                    suggestion: Some(
                        "Use 301 or 308 for permanent SEO-equity-preserving moves.".to_string(),
                    ),
                });
            }
            _ => {}
        }

        // Destination checks
        let terminal = is_terminal_status(rule.status);
        if !terminal && rule.destination.trim().is_empty() {
            diagnostics.push(Diagnostic {
                rule: "missing-destination".to_string(),
                severity: Severity::Error,
                line: rule.line,
                message: format!(
                    "Rule for \"{}\" is missing a destination URL/path.",
                    rule.source
                ),
                suggestion: Some("Provide a destination path or use status 410/404.".to_string()),
            });
        } else if !rule.destination.is_empty() {
            let lower_dest = rule.destination.to_lowercase();
            if lower_dest.starts_with("javascript:")
                || lower_dest.starts_with("data:")
                || lower_dest.starts_with("vbscript:")
            {
                diagnostics.push(Diagnostic {
                    rule: "unsafe-scheme".to_string(),
                    severity: Severity::Error,
                    line: rule.line,
                    message: format!(
                        "Unsafe redirect scheme in destination \"{}\".",
                        rule.destination
                    ),
                    suggestion: Some("Use a relative path or an https:// URL.".to_string()),
                });
            } else if rule.destination.starts_with("//") {
                diagnostics.push(Diagnostic {
                    rule: "open-redirect".to_string(),
                    severity: Severity::Error,
                    line: rule.line,
                    message: format!(
                        "Protocol-relative destination \"{}\" can cause unexpected open redirects.",
                        rule.destination
                    ),
                    suggestion: Some(
                        "Use an explicit https:// URL or relative path starting with '/'."
                            .to_string(),
                    ),
                });
            } else if !allowed_hosts.is_empty() {
                if let Some(host) = extract_host(&rule.destination) {
                    if !allowed_hosts.contains(&host) {
                        diagnostics.push(Diagnostic {
                            rule: "disallowed-host".to_string(),
                            severity: Severity::Error,
                            line: rule.line,
                            message: format!(
                                "Destination host \"{host}\" is not in --allowed-hosts."
                            ),
                            suggestion: Some(
                                "Verify this external redirect is intentional.".to_string(),
                            ),
                        });
                    }
                }
            }

            if rule.destination.contains('#') {
                diagnostics.push(Diagnostic {
                    rule: "fragment-in-destination".to_string(),
                    severity: Severity::Info,
                    line: rule.line,
                    message: format!(
                        "Destination \"{}\" contains a URL fragment; some crawlers/proxies handle fragments inconsistently.",
                        rule.destination
                    ),
                    suggestion: None,
                });
            }

            if rule.source == rule.destination {
                stats.loops += 1;
                diagnostics.push(Diagnostic {
                    rule: "self-redirect".to_string(),
                    severity: Severity::Error,
                    line: rule.line,
                    message: format!("Rule redirects \"{}\" directly to itself.", rule.source),
                    suggestion: Some(
                        "Remove this rule or point it to a distinct target.".to_string(),
                    ),
                });
            }
        }

        // Wildcard shadowing check (e.g., `/*` declared before `/pricing`)
        for wc in &seen_wildcards {
            if let Some(prefix) = wildcard_prefix(&wc.source) {
                if rule.source != wc.source && rule.source.starts_with(prefix) {
                    diagnostics.push(Diagnostic {
                        rule: "wildcard-shadowing".to_string(),
                        severity: Severity::Warning,
                        line: rule.line,
                        message: format!(
                            "Rule \"{}\" may be shadowed by earlier wildcard \"{}\" on line {}.",
                            rule.source, wc.source, wc.line
                        ),
                        suggestion: Some(
                            "Place more specific rules above broad wildcard rules.".to_string(),
                        ),
                    });
                    break;
                }
            }
        }
        if is_wildcard_source(&rule.source) {
            seen_wildcards.push(rule);
        }

        // Duplicate source check
        if let Some(prev) = exact_map.get(rule.source.as_str()) {
            stats.duplicates += 1;
            let conflict = prev.destination != rule.destination || prev.status != rule.status;
            diagnostics.push(Diagnostic {
                rule: "duplicate-source".to_string(),
                severity: if conflict {
                    Severity::Error
                } else {
                    Severity::Warning
                },
                line: rule.line,
                message: if conflict {
                    format!(
                        "Conflicting duplicate source \"{}\" (previously mapped to \"{}\" on line {}).",
                        rule.source, prev.destination, prev.line
                    )
                } else {
                    format!(
                        "Redundant duplicate rule for \"{}\" (already defined on line {}).",
                        rule.source, prev.line
                    )
                },
                suggestion: Some("Keep a single canonical rule per source path.".to_string()),
            });
        } else if !is_wildcard_source(&rule.source) {
            exact_map.insert(rule.source.as_str(), rule);
        }

        // Track trailing-slash pairs
        if !is_wildcard_source(&rule.source) && rule.source.len() > 1 {
            let key = rule.source.trim_end_matches('/').to_string();
            slash_variants.entry(key).or_default().push(rule);
        }
    }

    // Trailing slash conflicts
    for variants in slash_variants.values() {
        if variants.len() == 2
            && variants[0].source != variants[1].source
            && variants[0].destination != variants[1].destination
        {
            diagnostics.push(Diagnostic {
                rule: "trailing-slash-conflict".to_string(),
                severity: Severity::Warning,
                line: variants[1].line,
                message: format!(
                    "Trailing-slash variants \"{}\" and \"{}\" redirect to different targets (\"{}\" vs \"{}\").",
                    variants[0].source,
                    variants[1].source,
                    variants[0].destination,
                    variants[1].destination
                ),
                suggestion: Some("Normalize both variants to the same canonical target.".to_string()),
            });
        }
    }

    // Chain and loop detection on exact rules
    for rule in rules {
        if is_wildcard_source(&rule.source)
            || is_terminal_status(rule.status)
            || rule.source == rule.destination
            || rule.destination.is_empty()
        {
            continue;
        }
        let mut visited: HashSet<String> = HashSet::new();
        visited.insert(rule.source.clone());
        let mut cur = rule.destination.clone();
        let mut hops = 1usize;
        let mut looped = false;

        while hops <= max_hops {
            if visited.contains(&cur) {
                looped = true;
                break;
            }
            let Some(next_rule) = exact_map.get(cur.as_str()) else {
                break;
            };
            if is_terminal_status(next_rule.status) || next_rule.destination.is_empty() {
                break;
            }
            visited.insert(cur.clone());
            cur = next_rule.destination.clone();
            hops += 1;
        }

        if looped {
            stats.loops += 1;
            diagnostics.push(Diagnostic {
                rule: "redirect-loop".to_string(),
                severity: Severity::Error,
                line: rule.line,
                message: format!(
                    "Redirect loop detected starting at \"{}\" (cycles back via \"{}\").",
                    rule.source, cur
                ),
                suggestion: Some(
                    "Break the cycle so every redirect terminates at a live 200 URL.".to_string(),
                ),
            });
        } else if hops > 1 {
            stats.chains += 1;
            diagnostics.push(Diagnostic {
                rule: "redirect-chain".to_string(),
                severity: Severity::Warning,
                line: rule.line,
                message: format!(
                    "Redirect chain ({hops} hops): \"{}\" eventually resolves to \"{}\".",
                    rule.source, cur
                ),
                suggestion: Some(format!("Flatten directly to \"{} {}\".", rule.source, cur)),
            });
        }
    }

    diagnostics.sort_by_key(|d| (d.line, d.severity));
    for d in &diagnostics {
        match d.severity {
            Severity::Error => stats.errors += 1,
            Severity::Warning => stats.warnings += 1,
            Severity::Info => stats.info += 1,
        }
    }

    let valid = stats.errors == 0 && (!opts.strict || stats.warnings == 0);
    LintReport {
        source_name: source_name.to_string(),
        valid,
        stats,
        diagnostics,
    }
}

/// Resolve redirect chains directly to their final targets (deduplicating exact sources).
pub fn flatten_rules(rules: &[RedirectRule]) -> Vec<RedirectRule> {
    let mut exact_map: HashMap<&str, &RedirectRule> = HashMap::new();
    for rule in rules {
        if !is_wildcard_source(&rule.source) {
            exact_map.entry(rule.source.as_str()).or_insert(rule);
        }
    }

    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for rule in rules {
        if !is_wildcard_source(&rule.source) && !seen.insert(rule.source.clone()) {
            continue;
        }
        let mut flat = rule.clone();
        if !is_wildcard_source(&rule.source)
            && !is_terminal_status(rule.status)
            && !rule.destination.is_empty()
        {
            let mut visited = HashSet::new();
            visited.insert(rule.source.clone());
            let mut cur = rule.destination.clone();
            for _ in 0..16 {
                if visited.contains(&cur) {
                    break;
                }
                let Some(next) = exact_map.get(cur.as_str()) else {
                    break;
                };
                if is_terminal_status(next.status) || next.destination.is_empty() {
                    flat.status = next.status;
                    flat.destination = String::new();
                    break;
                }
                visited.insert(cur.clone());
                cur = next.destination.clone();
                flat.destination = cur.clone();
            }
        }
        out.push(flat);
    }
    out
}

/// Trace how an incoming request path resolves through the redirect rules.
pub fn simulate_path(rules: &[RedirectRule], input_path: &str) -> TraceResult {
    let mut current = input_path.to_string();
    let mut visited = HashSet::new();
    let mut hops = Vec::new();
    let mut looped = false;

    for _ in 0..20 {
        if visited.contains(&current) {
            looped = true;
            break;
        }
        let matched = rules.iter().find_map(|rule| {
            if rule.source == current {
                return Some((rule, rule.destination.clone()));
            }
            if let Some(prefix) = wildcard_prefix(&rule.source) {
                if let Some(rest) = current.strip_prefix(prefix) {
                    let target = rule.destination.replace(":splat", rest);
                    return Some((rule, target));
                }
            }
            None
        });

        let Some((rule, next)) = matched else {
            break;
        };
        visited.insert(current.clone());
        hops.push(TraceHop {
            line: rule.line,
            from: current.clone(),
            to: next.clone(),
            status: rule.status,
        });
        if is_terminal_status(rule.status) || next.is_empty() {
            current = next;
            break;
        }
        current = next;
    }

    TraceResult {
        start: input_path.to_string(),
        final_destination: current,
        hops,
        looped,
    }
}

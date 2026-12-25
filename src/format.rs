use crate::lint::{LintReport, TraceResult};
use crate::parser::RedirectRule;

/// Output report format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Json,
    Github,
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn escape_gh_value(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn escape_gh_prop(s: &str) -> String {
    escape_gh_value(s).replace(':', "%3A").replace(',', "%2C")
}

/// Render a `LintReport` in text, JSON, or GitHub Actions annotation format.
pub fn format_report(report: &LintReport, fmt: OutputFormat) -> String {
    match fmt {
        OutputFormat::Text => {
            let status = if report.valid { "PASS" } else { "FAIL" };
            let mut lines = vec![format!(
                "{status} {} ({} rules: {} error(s), {} warning(s), {} info)",
                report.source_name,
                report.stats.total_rules,
                report.stats.errors,
                report.stats.warnings,
                report.stats.info
            )];
            for d in &report.diagnostics {
                let mut row = format!(
                    "  line {:<4} {:<7} {} [{}]",
                    d.line,
                    d.severity.as_str(),
                    d.message,
                    d.rule
                );
                if let Some(s) = &d.suggestion {
                    row.push_str(&format!("\n           hint: {s}"));
                }
                lines.push(row);
            }
            lines.join("\n")
        }
        OutputFormat::Github => {
            let file = escape_gh_prop(&report.source_name);
            report
                .diagnostics
                .iter()
                .map(|d| {
                    let level = match d.severity.as_str() {
                        "info" => "notice",
                        other => other,
                    };
                    format!(
                        "::{level} file={file},line={}::{}",
                        d.line,
                        escape_gh_value(&format!("[{}] {}", d.rule, d.message))
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        }
        OutputFormat::Json => {
            let diags: Vec<String> = report
                .diagnostics
                .iter()
                .map(|d| {
                    let sug = match &d.suggestion {
                        Some(s) => format!("\"{}\"", escape_json(s)),
                        None => "null".to_string(),
                    };
                    format!(
                        "    {{\"rule\":\"{}\",\"severity\":\"{}\",\"line\":{},\"message\":\"{}\",\"suggestion\":{sug}}}",
                        escape_json(&d.rule),
                        d.severity.as_str(),
                        d.line,
                        escape_json(&d.message)
                    )
                })
                .collect();
            format!(
                "{{\n  \"source\": \"{}\",\n  \"valid\": {},\n  \"stats\": {{\"totalRules\": {}, \"errors\": {}, \"warnings\": {}, \"info\": {}, \"loops\": {}, \"chains\": {}, \"duplicates\": {}}},\n  \"diagnostics\": [\n{}\n  ]\n}}",
                escape_json(&report.source_name),
                report.valid,
                report.stats.total_rules,
                report.stats.errors,
                report.stats.warnings,
                report.stats.info,
                report.stats.loops,
                report.stats.chains,
                report.stats.duplicates,
                diags.join(",\n")
            )
        }
    }
}

/// Format flattened rules in Netlify/Cloudflare `_redirects` syntax.
pub fn format_flattened(rules: &[RedirectRule]) -> String {
    rules
        .iter()
        .map(|r| {
            let code = r.status.unwrap_or(301);
            if r.destination.is_empty() {
                format!("{} {code}", r.source)
            } else {
                format!("{} {} {code}", r.source, r.destination)
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Render a simulated path trace as readable text.
pub fn format_trace(trace: &TraceResult) -> String {
    if trace.hops.is_empty() {
        return format!("{} -> (no redirect rule matched)", trace.start);
    }
    let mut lines = Vec::new();
    for (idx, hop) in trace.hops.iter().enumerate() {
        lines.push(format!(
            "  hop {}: {} -> {} [{}] (line {})",
            idx + 1,
            hop.from,
            if hop.to.is_empty() { "(none)" } else { &hop.to },
            hop.status
                .map(|c| c.to_string())
                .unwrap_or_else(|| "?".to_string()),
            hop.line
        ));
    }
    if trace.looped {
        lines.push(format!("LOOP DETECTED at {}", trace.final_destination));
    } else {
        lines.push(format!("Final: {}", trace.final_destination));
    }
    lines.join("\n")
}

/// Input redirect map format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputFormat {
    Auto,
    Redirects,
    Csv,
    Htaccess,
    Nginx,
}

/// A parsed redirect rule normalized across formats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectRule {
    pub line: usize,
    pub source: String,
    pub destination: String,
    pub status: Option<u16>,
    pub raw_status: Option<String>,
    pub format: InputFormat,
    pub raw_line: String,
}

/// Parse errors that prevent extracting a rule from a non-comment line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseIssue {
    pub line: usize,
    pub message: String,
    pub raw_line: String,
}

/// Result of parsing a redirect map file.
#[derive(Debug, Clone, Default)]
pub struct ParseResult {
    pub format: Option<InputFormat>,
    pub rules: Vec<RedirectRule>,
    pub parse_issues: Vec<ParseIssue>,
}

/// Detect input format from filename hints or content heuristics.
pub fn detect_format(filename: Option<&str>, content: &str) -> InputFormat {
    if let Some(name) = filename {
        let lower = name.to_lowercase();
        if lower.ends_with(".csv") {
            return InputFormat::Csv;
        }
        if lower.ends_with(".htaccess") || lower.ends_with("htaccess") {
            return InputFormat::Htaccess;
        }
        if lower.ends_with(".conf") || lower.contains("nginx") {
            return InputFormat::Nginx;
        }
        if lower.ends_with("_redirects") || lower.ends_with(".redirects") {
            return InputFormat::Redirects;
        }
    }

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let lower = line.to_lowercase();
        if lower.starts_with("redirect ")
            || lower.starts_with("redirectpermanent ")
            || lower.starts_with("redirecttemp ")
            || lower.starts_with("redirectmatch ")
        {
            return InputFormat::Htaccess;
        }
        if lower.starts_with("rewrite ")
            || lower.starts_with("return ")
            || lower.starts_with("location ")
        {
            return InputFormat::Nginx;
        }
        if line.contains(',') && !line.contains(' ') {
            return InputFormat::Csv;
        }
        if lower == "source,destination,status" || lower == "from,to,status" {
            return InputFormat::Csv;
        }
    }

    InputFormat::Redirects
}

/// Parse redirect rules using the selected or auto-detected input format.
pub fn parse_map(content: &str, format: InputFormat, filename: Option<&str>) -> ParseResult {
    let resolved = match format {
        InputFormat::Auto => detect_format(filename, content),
        other => other,
    };

    let mut result = match resolved {
        InputFormat::Redirects | InputFormat::Auto => parse_redirects(content),
        InputFormat::Csv => parse_csv(content),
        InputFormat::Htaccess => parse_htaccess(content),
        InputFormat::Nginx => parse_nginx(content),
    };
    result.format = Some(resolved);
    result
}

fn strip_bom(input: &str) -> &str {
    input.strip_prefix('\u{feff}').unwrap_or(input)
}

fn parse_status_token(tok: &str) -> (Option<u16>, Option<String>) {
    let cleaned = tok.trim().trim_end_matches('!').trim_end_matches(';');
    if cleaned.is_empty() {
        return (None, None);
    }
    match cleaned.parse::<u16>() {
        Ok(code) => (Some(code), Some(cleaned.to_string())),
        Err(_) => (None, Some(cleaned.to_string())),
    }
}

fn parse_redirects(content: &str) -> ParseResult {
    let mut out = ParseResult::default();
    for (idx, raw) in strip_bom(content).lines().enumerate() {
        let line_num = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 2 {
            out.parse_issues.push(ParseIssue {
                line: line_num,
                message: "Expected at least '<source> <destination> [status]'.".to_string(),
                raw_line: line.to_string(),
            });
            continue;
        }
        let source = tokens[0].to_string();
        let destination = tokens[1].to_string();
        let (status, raw_status) = if let Some(tok) = tokens.get(2) {
            parse_status_token(tok)
        } else {
            (Some(301), None)
        };
        out.rules.push(RedirectRule {
            line: line_num,
            source,
            destination,
            status,
            raw_status,
            format: InputFormat::Redirects,
            raw_line: line.to_string(),
        });
    }
    out
}

fn parse_csv_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '"' if in_quotes => {
                if chars.peek() == Some(&'"') {
                    cur.push('"');
                    let _ = chars.next();
                } else {
                    in_quotes = false;
                }
            }
            '"' if !in_quotes && cur.is_empty() => {
                in_quotes = true;
            }
            ',' if !in_quotes => {
                fields.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    fields.push(cur.trim().to_string());
    fields
}

fn parse_csv(content: &str) -> ParseResult {
    let mut out = ParseResult::default();
    let mut saw_content = false;

    for (idx, raw) in strip_bom(content).lines().enumerate() {
        let line_num = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields = parse_csv_fields(line);
        if !saw_content {
            saw_content = true;
            let h0 = fields.first().map(|s| s.to_lowercase()).unwrap_or_default();
            if matches!(h0.as_str(), "source" | "from" | "old" | "old_url" | "src") {
                continue;
            }
        }
        if fields.len() < 2 {
            out.parse_issues.push(ParseIssue {
                line: line_num,
                message: "Expected CSV columns 'source,destination[,status]'.".to_string(),
                raw_line: line.to_string(),
            });
            continue;
        }
        let (status, raw_status) = match fields.get(2) {
            Some(tok) if !tok.is_empty() => parse_status_token(tok),
            _ => (Some(301), None),
        };
        out.rules.push(RedirectRule {
            line: line_num,
            source: fields[0].clone(),
            destination: fields[1].clone(),
            status,
            raw_status,
            format: InputFormat::Csv,
            raw_line: line.to_string(),
        });
    }
    out
}

fn parse_htaccess(content: &str) -> ParseResult {
    let mut out = ParseResult::default();
    for (idx, raw) in strip_bom(content).lines().enumerate() {
        let line_num = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let directive = tokens[0].to_lowercase();
        match directive.as_str() {
            "redirectpermanent" if tokens.len() >= 3 => {
                out.rules.push(RedirectRule {
                    line: line_num,
                    source: tokens[1].to_string(),
                    destination: tokens[2].to_string(),
                    status: Some(301),
                    raw_status: Some("permanent".to_string()),
                    format: InputFormat::Htaccess,
                    raw_line: line.to_string(),
                });
            }
            "redirecttemp" if tokens.len() >= 3 => {
                out.rules.push(RedirectRule {
                    line: line_num,
                    source: tokens[1].to_string(),
                    destination: tokens[2].to_string(),
                    status: Some(302),
                    raw_status: Some("temp".to_string()),
                    format: InputFormat::Htaccess,
                    raw_line: line.to_string(),
                });
            }
            "redirect" | "redirectmatch" => {
                if tokens.len() == 3 {
                    let lower_t1 = tokens[1].to_lowercase();
                    if matches!(lower_t1.as_str(), "gone" | "410" | "404" | "451") {
                        let (status, raw_status) = if lower_t1 == "gone" {
                            (Some(410), Some("gone".to_string()))
                        } else {
                            parse_status_token(tokens[1])
                        };
                        out.rules.push(RedirectRule {
                            line: line_num,
                            source: tokens[2].to_string(),
                            destination: String::new(),
                            status,
                            raw_status,
                            format: InputFormat::Htaccess,
                            raw_line: line.to_string(),
                        });
                    } else {
                        // Redirect /old /new (defaults to 302 in Apache)
                        out.rules.push(RedirectRule {
                            line: line_num,
                            source: tokens[1].to_string(),
                            destination: tokens[2].to_string(),
                            status: Some(302),
                            raw_status: None,
                            format: InputFormat::Htaccess,
                            raw_line: line.to_string(),
                        });
                    }
                } else if tokens.len() >= 4 {
                    let (status, raw_status) = match tokens[1].to_lowercase().as_str() {
                        "permanent" => (Some(301), Some("permanent".to_string())),
                        "temp" => (Some(302), Some("temp".to_string())),
                        "seeother" => (Some(303), Some("seeother".to_string())),
                        "gone" => (Some(410), Some("gone".to_string())),
                        _ => parse_status_token(tokens[1]),
                    };
                    let dest = if matches!(status, Some(410 | 404 | 451)) {
                        String::new()
                    } else {
                        tokens[3].to_string()
                    };
                    out.rules.push(RedirectRule {
                        line: line_num,
                        source: tokens[2].to_string(),
                        destination: dest,
                        status,
                        raw_status,
                        format: InputFormat::Htaccess,
                        raw_line: line.to_string(),
                    });
                } else {
                    out.parse_issues.push(ParseIssue {
                        line: line_num,
                        message: "Incomplete Apache Redirect directive.".to_string(),
                        raw_line: line.to_string(),
                    });
                }
            }
            _ => {}
        }
    }
    out
}

fn clean_nginx_regex(pattern: &str) -> String {
    let p = pattern.trim_start_matches('^').trim_end_matches('$');
    p.replace("\\.", ".").replace("(.*)", "*")
}

fn strip_nginx_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut in_quote: Option<u8> = None;
    for (i, &b) in bytes.iter().enumerate() {
        match in_quote {
            Some(q) if b == q => in_quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => in_quote = Some(b),
            None if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                return raw[..i].trim();
            }
            None => {}
        }
    }
    raw.trim()
}

fn parse_nginx(content: &str) -> ParseResult {
    let mut out = ParseResult::default();
    let mut active_location: Option<String> = None;

    for (idx, raw) in strip_bom(content).lines().enumerate() {
        let line_num = idx + 1;
        let line = strip_nginx_comment(raw);
        if line.is_empty() {
            continue;
        }

        if line.starts_with("location ") {
            let parts: Vec<&str> = line.trim_end_matches('{').split_whitespace().collect();
            if parts.len() >= 2 {
                let loc = if matches!(parts[1], "=" | "~" | "~*" | "^~") && parts.len() >= 3 {
                    parts[2]
                } else {
                    parts[1]
                };
                active_location = Some(loc.to_string());
            }
            if line.contains('}') {
                if let Some(loc) = active_location.take() {
                    if let Some(ret_idx) = line.find("return ") {
                        let sub = line[ret_idx..].trim_end_matches('}').trim();
                        if let Some(rule) = parse_nginx_return(line_num, sub, &loc, line) {
                            out.rules.push(rule);
                        }
                    }
                }
            }
            continue;
        }

        if line.starts_with('}') {
            active_location = None;
            continue;
        }

        if line.starts_with("rewrite ") {
            let cleaned = line.trim_end_matches(';');
            let tokens: Vec<&str> = cleaned.split_whitespace().collect();
            if tokens.len() >= 3 {
                let src = clean_nginx_regex(tokens[1]);
                let dst = tokens[2].to_string();
                let (status, raw_status) = match tokens.get(3).map(|s| s.to_lowercase()).as_deref()
                {
                    Some("permanent") => (Some(301), Some("permanent".to_string())),
                    Some("redirect") => (Some(302), Some("redirect".to_string())),
                    Some(other) => (None, Some(other.to_string())),
                    None => (Some(302), None),
                };
                out.rules.push(RedirectRule {
                    line: line_num,
                    source: src,
                    destination: dst,
                    status,
                    raw_status,
                    format: InputFormat::Nginx,
                    raw_line: line.to_string(),
                });
            }
            continue;
        }

        if line.starts_with("return ") {
            let loc = active_location.clone().unwrap_or_else(|| "/".to_string());
            if let Some(rule) = parse_nginx_return(line_num, line, &loc, line) {
                out.rules.push(rule);
            }
        }
    }
    out
}

fn parse_nginx_return(
    line_num: usize,
    stmt: &str,
    loc: &str,
    raw_line: &str,
) -> Option<RedirectRule> {
    let cleaned = stmt.trim_end_matches(';');
    let tokens: Vec<&str> = cleaned.split_whitespace().collect();
    if tokens.len() < 2 {
        return None;
    }
    let (status, raw_status) = parse_status_token(tokens[1]);
    let destination = tokens.get(2).map(|s| s.to_string()).unwrap_or_default();
    Some(RedirectRule {
        line: line_num,
        source: loc.to_string(),
        destination,
        status,
        raw_status,
        format: InputFormat::Nginx,
        raw_line: raw_line.to_string(),
    })
}

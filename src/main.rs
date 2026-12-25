use std::env;
use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

use redirect_map_lint::format::{format_flattened, format_report, format_trace, OutputFormat};
use redirect_map_lint::lint::{flatten_rules, lint_rules, simulate_path, LintOptions};
use redirect_map_lint::parser::{parse_map, InputFormat};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn help_text() -> String {
    format!(
        "redirect-map-lint v{VERSION}\n\
Zero-dependency CLI to lint, flatten, and simulate HTTP redirect maps.\n\n\
Usage:\n  redirect-map-lint [options] <file | ->\n\n\
Options:\n\
  --format-in <auto|redirects|csv|htaccess|nginx>  Input format (default: auto)\n\
  --output <text|json|github>                      Report format (default: text)\n\
  --strict                                         Fail (exit code 1) on warnings\n\
  --prefer-permanent                               Warn on 302/307 temporary redirects\n\
  --allowed-hosts <h1,h2>                          Flag external redirects outside allowlist\n\
  --flatten                                        Emit chain-free _redirects output\n\
  --test <path>                                    Trace how an incoming path resolves\n\
  -h, --help                                       Show help\n\
  -v, --version                                    Show version\n\n\
Built by MGH.CO — https://mghdotco.ir\n"
    )
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut format_in = InputFormat::Auto;
    let mut output_fmt = OutputFormat::Text;
    let mut opts = LintOptions::default();
    let mut do_flatten = false;
    let mut test_path: Option<String> = None;
    let mut target: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{}", help_text());
                return ExitCode::SUCCESS;
            }
            "-v" | "--version" => {
                println!("{VERSION}");
                return ExitCode::SUCCESS;
            }
            "--strict" => opts.strict = true,
            "--prefer-permanent" => opts.prefer_permanent = true,
            "--flatten" => do_flatten = true,
            "--format-in" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Error: --format-in requires a value");
                    return ExitCode::from(2);
                };
                format_in = match val.to_lowercase().as_str() {
                    "auto" => InputFormat::Auto,
                    "redirects" | "_redirects" => InputFormat::Redirects,
                    "csv" => InputFormat::Csv,
                    "htaccess" | "apache" => InputFormat::Htaccess,
                    "nginx" => InputFormat::Nginx,
                    _ => {
                        eprintln!("Error: invalid --format-in \"{val}\"");
                        return ExitCode::from(2);
                    }
                };
            }
            "--output" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Error: --output requires a value");
                    return ExitCode::from(2);
                };
                output_fmt = match val.to_lowercase().as_str() {
                    "text" => OutputFormat::Text,
                    "json" => OutputFormat::Json,
                    "github" => OutputFormat::Github,
                    _ => {
                        eprintln!("Error: invalid --output \"{val}\"");
                        return ExitCode::from(2);
                    }
                };
            }
            "--allowed-hosts" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Error: --allowed-hosts requires a comma-separated host list");
                    return ExitCode::from(2);
                };
                opts.allowed_hosts = val.split(',').map(|s| s.trim().to_string()).collect();
            }
            "--test" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Error: --test requires a URL path");
                    return ExitCode::from(2);
                };
                test_path = Some(val.clone());
            }
            "-" => target = Some("-".to_string()),
            flag if flag.starts_with('-') => {
                eprintln!("Error: unknown option \"{flag}\"");
                return ExitCode::from(2);
            }
            path => {
                target = Some(path.to_string());
            }
        }
        i += 1;
    }

    let Some(source) = target else {
        eprintln!("Error: missing input file path or '-' for stdin. Run with --help.");
        return ExitCode::from(2);
    };

    let (source_label, content) = if source == "-" {
        let mut buf = String::new();
        if let Err(err) = io::stdin().read_to_string(&mut buf) {
            eprintln!("Error reading stdin: {err}");
            return ExitCode::from(2);
        }
        ("stdin".to_string(), buf)
    } else {
        match fs::read_to_string(&source) {
            Ok(data) => (source.clone(), data),
            Err(err) => {
                eprintln!("Error reading \"{source}\": {err}");
                return ExitCode::from(2);
            }
        }
    };

    let filename_hint = if source == "-" {
        None
    } else {
        Some(source.as_str())
    };
    let parsed = parse_map(&content, format_in, filename_hint);

    if let Some(path) = test_path {
        let trace = simulate_path(&parsed.rules, &path);
        println!("{}", format_trace(&trace));
        return if trace.looped {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        };
    }

    if do_flatten {
        println!("{}", format_flattened(&flatten_rules(&parsed.rules)));
        return ExitCode::SUCCESS;
    }

    let report = lint_rules(&source_label, &parsed.rules, &parsed.parse_issues, &opts);
    let rendered = format_report(&report, output_fmt);
    if !rendered.is_empty() {
        println!("{rendered}");
    }
    if report.valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

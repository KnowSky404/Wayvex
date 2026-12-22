mod config;
#[cfg(test)]
mod fixture;
mod policy;
#[cfg(test)]
mod vless_header;

use config::Target;
use policy::{Action, Policy, Visit};
use std::{
    env,
    ffi::OsString,
    fs,
    io::{self, Read},
    path::Path,
    process::ExitCode,
};

const HELP: &str = "Wayvex — offline policy evaluation

Usage: wayvex [--help]
       wayvex validate FILE
       wayvex explain FILE host NAME [--trace]
       wayvex explain FILE ip ADDRESS [--trace]

Exit codes: 0 success, 2 usage, 3 invalid or unreadable input, 4 unavailable";

const LIMIT_HELP: &str = "  --max-config-bytes N  Set the input cap (1 through 67108864 bytes).
                        Place last. Omit for no input size limit.";

const VALIDATE_HELP: &str = "Usage: wayvex validate FILE [--diagnostics] [--max-config-bytes N]
       wayvex validate FILE --summary [--max-config-bytes N]

  --diagnostics         Show the line and field for a malformed header.
  --summary             Show rule and group counts after validation.
                        Use in place of --diagnostics.";

const EXPLAIN_HELP: &str = "Usage: wayvex explain FILE host NAME [--trace] [--max-config-bytes N]
       wayvex explain FILE ip ADDRESS [--trace] [--max-config-bytes N]

  --trace               Show the rule and choices after the decision.";

#[derive(PartialEq)]
enum Mode {
    Plain,
    Diagnostics,
    Summary,
    Trace,
}

fn options(flags: &[OsString], command: &std::ffi::OsStr) -> Option<(Mode, Option<u32>)> {
    let (mode, rest) = match flags {
        [flag, rest @ ..] if command == "validate" && flag == "--diagnostics" => {
            (Mode::Diagnostics, rest)
        }
        [flag, rest @ ..] if command == "validate" && flag == "--summary" => (Mode::Summary, rest),
        [flag, rest @ ..] if command == "explain" && flag == "--trace" => (Mode::Trace, rest),
        _ => (Mode::Plain, flags),
    };
    match rest {
        [] => Some((mode, None)),
        [flag, value] if flag == "--max-config-bytes" => {
            let digits = value.to_str()?;
            if !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let limit = digits.parse::<u32>().ok()?;
            (1..=64 * 1024 * 1024)
                .contains(&limit)
                .then_some((mode, Some(limit)))
        }
        _ => None,
    }
}

fn read_config(path: &Path, limit: Option<u32>) -> io::Result<String> {
    let Some(limit) = limit else {
        return fs::read_to_string(path);
    };
    // Read one extra byte to distinguish an exact fit from a truncated snapshot.
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(u64::from(limit) + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "configuration exceeds byte limit",
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8"))
}

fn usage_error() -> Result<u8, String> {
    eprintln!("Unsupported arguments. Try wayvex --help.");
    Ok(2)
}

fn run(args: &[OsString]) -> Result<u8, String> {
    let (file, target, mode, limit) = match args {
        [] => {
            println!("{HELP}");
            return Ok(0);
        }
        [flag] if flag == "-h" || flag == "--help" => {
            println!("{HELP}");
            return Ok(0);
        }
        [flag] if flag == "--version" => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            return Ok(0);
        }
        [cmd, topic] if cmd == "help" => {
            let help = match topic.to_str() {
                Some("validate") => VALIDATE_HELP,
                Some("explain") => EXPLAIN_HELP,
                _ => return usage_error(),
            };
            println!("{help}\n{LIMIT_HELP}");
            return Ok(0);
        }
        [cmd, file, flags @ ..] if cmd == "validate" => {
            let Some((mode, limit)) = options(flags, cmd) else {
                return usage_error();
            };
            (file, None, mode, limit)
        }
        [cmd, file, kind, value, flags @ ..] if cmd == "explain" => {
            let Some((mode, limit)) = options(flags, cmd) else {
                return usage_error();
            };
            let target = Target::parse(
                kind.to_str().unwrap_or_default(),
                value.to_str().unwrap_or_default(),
            )?;
            (file, Some(target), mode, limit)
        }
        _ => return usage_error(),
    };
    let input =
        read_config(file.as_ref(), limit).map_err(|e| format!("cannot read configuration: {e}"))?;
    // Legacy validation errors can contain raw reference tokens.
    let config_error = |error: String| {
        if mode != Mode::Plain {
            "invalid configuration".to_owned()
        } else {
            error
        }
    };
    let config = if mode == Mode::Diagnostics {
        config::parse_with_diagnostics(&input)?
    } else {
        config::parse(&input).map_err(config_error)?
    };
    let policy = Policy::compile(&config.graph).map_err(config_error)?;
    let snapshot = policy
        .runtime()
        .capture(config.health, || config.now)
        .map_err(config_error)?;
    let Some(target) = target else {
        if mode == Mode::Summary {
            println!(
                "rules={} groups={}",
                config.graph.rules.len(),
                config.graph.groups.len()
            );
        } else {
            println!("valid");
        }
        return Ok(0);
    };
    let decision = snapshot.explain(&target);
    let (action, code) = match decision.action {
        Action::Direct => ("direct", 0),
        Action::Reject => ("reject", 0),
        Action::Route => ("route", 0),
        Action::Unavailable => ("unavailable", 4),
    };
    let rule = decision.rule.unwrap_or("-");
    let source = if decision.rule.is_some() {
        "first-match"
    } else {
        "default"
    };
    println!(
        "rule={rule} group={} candidate={} action={action} reason={source}/{}",
        decision.group, decision.candidate, decision.reason
    );
    if mode == Mode::Trace {
        print_trace(rule, source, decision.trace());
    }
    Ok(code)
}

fn print_trace<'a>(
    rule: &str,
    source: &str,
    visits: impl Iterator<Item = (usize, &'a str, Visit)>,
) {
    const MAX_EVENTS: usize = 64;
    const MAX_ID_BYTES: usize = 64;

    if rule.len() > MAX_ID_BYTES {
        println!("trace truncated");
        return;
    }
    println!("trace rule={rule} source={source}");
    for (index, (depth, id, visit)) in visits.enumerate() {
        if index == MAX_EVENTS - 1 || id.len() > MAX_ID_BYTES {
            println!("trace truncated");
            break;
        }
        match visit {
            Visit::Group => println!("trace depth={depth} group={id}"),
            Visit::Candidate { selected, reason } => {
                let status = if selected { "selected" } else { "skipped" };
                println!("trace depth={depth} candidate={id} status={status} reason={reason}");
            }
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).take(8).collect();
    match run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(3)
        }
    }
}

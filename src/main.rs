mod config;
mod policy;
#[cfg(test)]
mod vless_header;

use config::Target;
use policy::{Action, Policy, Visit};
use std::{env, ffi::OsString, fs, process::ExitCode};

const HELP: &str = "Wayvex — offline policy evaluation

Usage: wayvex [--help]
       wayvex validate FILE
       wayvex explain FILE host NAME [--trace]
       wayvex explain FILE ip ADDRESS [--trace]

Exit codes: 0 success, 2 usage, 3 invalid or unreadable input, 4 unavailable";

fn run(args: &[OsString]) -> Result<u8, String> {
    let (file, target, trace, diagnostics) = match args {
        [] => {
            println!("{HELP}");
            return Ok(0);
        }
        [flag] if flag == "-h" || flag == "--help" => {
            println!("{HELP}");
            return Ok(0);
        }
        [cmd, file, flags @ ..]
            if cmd == "validate" && (flags.is_empty() || flags == ["--diagnostics"]) =>
        {
            (file, None, false, !flags.is_empty())
        }
        [cmd, file, kind, value, flags @ ..]
            if cmd == "explain" && (flags.is_empty() || flags == ["--trace"]) =>
        {
            let target = Target::parse(
                kind.to_str().unwrap_or_default(),
                value.to_str().unwrap_or_default(),
            )?;
            (file, Some(target), !flags.is_empty(), false)
        }
        _ => {
            eprintln!("Unsupported arguments. Try wayvex --help.");
            return Ok(2);
        }
    };
    let input = fs::read_to_string(file).map_err(|e| format!("cannot read configuration: {e}"))?;
    // Legacy validation errors can contain raw reference tokens.
    let config_error = |error: String| {
        if trace || diagnostics {
            "invalid configuration".to_owned()
        } else {
            error
        }
    };
    let config = if diagnostics {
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
        println!("valid");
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
    if trace {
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
    let args: Vec<_> = env::args_os().skip(1).take(6).collect();
    match run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(3)
        }
    }
}

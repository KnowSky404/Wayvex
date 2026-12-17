mod config;
mod policy;

use config::Target;
use policy::{Action, Policy};
use std::{env, ffi::OsString, fs, process::ExitCode};

const HELP: &str = "Wayvex — offline policy evaluation

Usage: wayvex [--help]
       wayvex validate FILE
       wayvex explain FILE host NAME
       wayvex explain FILE ip ADDRESS

Exit codes: 0 success, 2 usage, 3 invalid or unreadable input, 4 unavailable";

fn run(args: &[OsString]) -> Result<u8, String> {
    let (file, target) = match args {
        [] => {
            println!("{HELP}");
            return Ok(0);
        }
        [flag] if flag == "-h" || flag == "--help" => {
            println!("{HELP}");
            return Ok(0);
        }
        [cmd, file] if cmd == "validate" => (file, None),
        [cmd, file, kind, value] if cmd == "explain" => {
            let target = Target::parse(
                kind.to_str().unwrap_or_default(),
                value.to_str().unwrap_or_default(),
            )?;
            (file, Some(target))
        }
        _ => {
            eprintln!("Unsupported arguments. Try wayvex --help.");
            return Ok(2);
        }
    };
    let input = fs::read_to_string(file).map_err(|e| format!("cannot read configuration: {e}"))?;
    let config = config::parse(&input)?;
    let policy = Policy::compile(&config)?;
    let Some(target) = target else {
        println!("valid");
        return Ok(0);
    };
    let decision = policy.explain(&target);
    let (action, code) = match decision.action {
        Action::Direct => ("direct", 0),
        Action::Reject => ("reject", 0),
        Action::Route => ("route", 0),
        Action::Unavailable => ("unavailable", 4),
    };
    println!(
        "rule={} group={} candidate={} action={} reason={}/{}",
        decision.rule.unwrap_or("-"),
        decision.group,
        decision.candidate,
        action,
        if decision.rule.is_some() {
            "first-match"
        } else {
            "default"
        },
        decision.reason
    );
    Ok(code)
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).take(5).collect();
    match run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(3)
        }
    }
}

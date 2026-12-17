use std::{env, process::ExitCode};

const HELP: &str = "Wayvex — offline foundation for routing and health monitoring

Usage: wayvex [--help]

  -h, --help  Show this help and exit";

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    match (args.next(), args.next()) {
        (None, None) => (),
        (Some(flag), None) if flag == "-h" || flag == "--help" => (),
        _ => {
            eprintln!("Unsupported arguments. Try wayvex --help.");
            return ExitCode::from(2);
        }
    }

    println!("{HELP}");
    ExitCode::SUCCESS
}

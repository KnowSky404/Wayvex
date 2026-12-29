//! Render only fixed labels and declaration ordinals, never input text.
use super::{Config, Destination, Listener, RoutePlan};
use std::{fmt::Write, path::Path};

impl Config {
    pub fn inspect(path: &Path) -> Result<String, &'static str> {
        let mut report = String::new();
        Self::load_with_report(path, Some(&mut report))?;
        Ok(report)
    }
}

pub(super) fn record(
    report: &mut String,
    index: usize,
    listener: &Listener,
    requested: &Destination,
    dns: bool,
    result: &Result<(RoutePlan, Option<usize>), &'static str>,
) {
    let protocols: &[&str] = match listener {
        Listener::Http | Listener::Https(..) => &["http"],
        Listener::Socks(_) => &["socks5"],
        Listener::Mixed => &["http", "socks5"],
    };
    let dns = if dns { "granted" } else { "off" };
    for &protocol in protocols {
        // HTTP parses authorities before it consults the route table.
        let decision = match result {
            _ if protocol == "http"
                && matches!(requested, Destination::Name(host, _) if !Destination::http_name(host)) =>
            {
                "deny-http-name"
            }
            Err(reason) => *reason,
            Ok((plan, _)) if !plan.permits(requested, protocol == "http") => "deny-http-pin",
            Ok((_, None)) => "direct",
            Ok((_, Some(ordinal))) => &format!("outlet-{ordinal}"),
        };
        writeln!(
            report,
            "grant={index} protocol={protocol} decision={decision} dns={dns} runtime=unknown"
        )
        .expect("writing to a String cannot fail");
    }
}

#[test]
fn reported_decisions_match_the_startup_route_table() {
    use super::Route;
    let text = "proxy 1\nlisten mixed [::1]:1\nallow [::1]:2\n\
                outlet first http [::1]:3\noutlet second http [::1]:4\npolicy p";
    let dest = Destination::authority("[::1]:2").unwrap();
    for (candidate, label, expected) in [
        (
            "second route 100 up",
            "outlet-2",
            Some(Route::Http("[::1]:4".parse().unwrap())),
        ),
        (
            "a direct",
            "direct",
            Some(Route::Direct("[::1]:2".parse().unwrap())),
        ),
        ("a route 100 up", "deny-unmapped", None),
        ("a route 100 down", "deny-unavailable", None),
        ("a reject", "deny-reject", None),
    ] {
        let id = candidate.split_whitespace().next().unwrap();
        let policy = |_: &str| {
            Some(format!(
                "wayvex 1 100 10\ncandidate {candidate}\ncandidate b reject\ngroup g {id}\ngroup fallback b\nrule match ip ::1 g\ndefault fallback"
            ))
        };
        let startup = Config::parse(text, policy).unwrap();
        let mut report = String::new();
        Config::parse_in(text, Path::new("."), policy, Some(&mut report)).unwrap();
        assert_eq!(
            startup.routes.get(&dest).and_then(RoutePlan::fixed),
            expected
        );
        assert_eq!(report.lines().count(), 2);
        for line in report.lines() {
            assert!(line.contains(&format!(" decision={label} ")));
        }
    }
}

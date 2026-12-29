#[path = "../../tests/support/mod.rs"]
mod support;

use std::{path::Path, process::Command};
use support::Fixture;

fn run(dir: &Path, args: &[&str], code: i32, stdout: &str, stderr: &str) {
    let result = Command::new(env!("CARGO_BIN_EXE_wayvex"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(code));
    assert_eq!(String::from_utf8(result.stdout).unwrap(), stdout);
    assert_eq!(String::from_utf8(result.stderr).unwrap(), stderr);
}

fn inspect(text: &str, expected: Result<&str, &str>) {
    let file = Fixture::new("sentinel.conf", text);
    let dir = file.path().parent().unwrap();
    let args = &["inspect", "sentinel.conf"];
    match expected {
        Ok(report) => {
            run(dir, args, 0, report, "");
            run(
                dir,
                &["check", "sentinel.conf"],
                0,
                "valid proxy configuration\n",
                "",
            );
        }
        Err(category) => {
            run(
                dir,
                args,
                3,
                "",
                &format!("invalid proxy configuration: {category}\n"),
            );
            run(
                dir,
                &["check", "sentinel.conf"],
                3,
                "",
                "invalid proxy configuration\n",
            );
        }
    }
}

#[test]
fn mixed_pin_and_dns_use_declaration_order_and_never_print_names() {
    inspect(
        "proxy 1\nlisten mixed 127.0.0.1:1080\nresolver 127.0.0.1:15353\n\
             allow sentinel.test:80 127.0.0.2\nallow private.test:81 dns A 127.0.0.3\ndefault direct",
        Ok(
            "grant=1 protocol=http decision=deny-http-pin dns=off runtime=unknown\n\
         grant=1 protocol=socks5 decision=direct dns=off runtime=unknown\n\
         grant=2 protocol=http decision=direct dns=granted runtime=unknown\n\
         grant=2 protocol=socks5 decision=direct dns=granted runtime=unknown\n",
        ),
    );
}

fn with_policy(config: &str, policy: &str, expected: &str) {
    let file = Fixture::new("sentinel.wvx", policy);
    let path = file
        .path()
        .strip_prefix(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    inspect(
        &format!("{config}policy ../{}", path.display()),
        Ok(expected),
    );
}

#[test]
fn distinguish_same_kind_outlets_and_policy_denials() {
    let config = "proxy 1\nlisten socks5h [::1]:1080\nallow [::1]:80\n\
                  outlet private socks5 [::1]:81\noutlet sentinel socks5 [::1]:82\n";
    inspect(
        &format!("{config}default via private"),
        Ok("grant=1 protocol=socks5 decision=outlet-1 dns=off runtime=unknown\n"),
    );
    for (candidate, decision) in [
        ("sentinel route 100 up", "outlet-2"),
        ("missing route 100 up", "deny-unmapped"),
        ("sentinel reject", "deny-reject"),
        ("sentinel route 100 down", "deny-unavailable"),
        ("sentinel direct", "direct"),
    ] {
        let id = candidate.split_whitespace().next().unwrap();
        let policy = format!(
            "wayvex 1 100 10\ncandidate {candidate}\ncandidate fallback reject\ngroup g {id}\ngroup safe fallback\nrule match ip ::1 g\ndefault safe"
        );
        with_policy(
            config,
            &policy,
            &format!("grant=1 protocol=socks5 decision={decision} dns=off runtime=unknown\n"),
        );
    }
}

#[test]
fn dns_must_agree_on_every_ip_and_use_a_compatible_hop() {
    let config = "proxy 1\nlisten http [::1]:1080\nresolver [::1]:15353\n\
                  allow sentinel.test:80 dns A 127.0.0.2 127.0.0.3\noutlet private http [::1]:81\n";
    with_policy(
        config,
        "wayvex 1 100 10\ncandidate a direct\ncandidate b reject\ngroup yes a\ngroup no b\nrule deny ip 127.0.0.3 no\ndefault yes",
        "grant=1 protocol=http decision=deny-disagreement dns=granted runtime=unknown\n",
    );
    with_policy(
        config,
        "wayvex 1 100 10\ncandidate private route 100 up\ngroup g private\ndefault g",
        "grant=1 protocol=http decision=deny-incompatible dns=granted runtime=unknown\n",
    );
}

#[test]
fn category_only_errors_cover_both_streams_and_never_emit_partial_results() {
    let file = Fixture::new("unused", "");
    let dir = file.path().parent().unwrap();
    for args in [&["inspect"][..], &["inspect", "sentinel", "secret"]] {
        run(dir, args, 2, "", "Usage: wayvex inspect FILE\n");
    }
    run(
        dir,
        &["inspect", "sentinel"],
        3,
        "",
        "invalid proxy configuration: input\n",
    );
    let valid = "proxy 1\nlisten http [::1]:1080\nallow [::1]:80\ndefault direct";
    for (bad, category) in [
        ("sentinel".to_string(), "header"),
        (
            valid
                .replace("http", "https")
                .replace(":1080", ":1080 sentinel.pem private.key"),
            "listener",
        ),
        (
            valid.replace("http [::1]:1080", "socks5 [::1]:1080 auth rfc1929 sentinel"),
            "listener",
        ),
        (
            valid.replace("allow", "resolver sentinel\nallow"),
            "resolver",
        ),
        (valid.replace("[::1]:80", "sentinel"), "grant"),
        (
            valid.replace("default", "outlet sentinel socks5 invalid\ndefault"),
            "outlet",
        ),
        (valid.replace("default direct", "policy sentinel"), "policy"),
        (
            valid.replace("default direct", "default via sentinel"),
            "selection",
        ),
        (
            valid.replace("default", "allow sentinel.test:90 127.0.0.2\ndefault"),
            "selection",
        ),
    ] {
        inspect(&bad, Err(category));
    }
}

#[test]
fn http_authority_rejection_precedes_a_valid_socks_pin() {
    inspect(
        "proxy 1\nlisten mixed 127.0.0.1:1080\nallow sentinel.invalid:80 127.0.0.2\n\
         outlet private socks5 127.0.0.1:1081\ndefault via private",
        Ok(
            "grant=1 protocol=http decision=deny-http-name dns=off runtime=unknown\n\
            grant=1 protocol=socks5 decision=outlet-1 dns=off runtime=unknown\n",
        ),
    );
}

#[test]
fn deferred_protocols_cannot_select_a_listener_or_outlet() {
    for host in ["127.0.0.1", "[::1]"] {
        let config = format!(
            "proxy 1\nlisten socks5 {host}:1080\nallow {host}:80\n\
             outlet sentinel socks5 {host}:1081\ndefault via sentinel"
        );
        inspect(
            &config,
            Ok("grant=1 protocol=socks5 decision=outlet-1 dns=off runtime=unknown\n"),
        );
        for kind in ["udp", "socks5-udp", "vless", "reality", "vless-reality"] {
            let listener = config.replace("listen socks5", &format!("listen {kind}"));
            inspect(&listener, Err("listener"));
            let outlet =
                config.replace("outlet sentinel socks5", &format!("outlet sentinel {kind}"));
            inspect(&outlet, Err("outlet"));
        }
    }
}

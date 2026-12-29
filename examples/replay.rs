//! Compare three v2 strategies on the same complete, synthetic observations.
use wayvex::generation::{Frame, Generations, Observation, Step, replay};
use wayvex::import::Imported;
use wayvex::{Action, Target};

fn sample(route: &str, at: u64, up: bool, latency_ms: Option<u64>) -> Observation<'_> {
    Observation {
        route,
        at,
        up,
        latency_ms,
    }
}

fn describe(step: &Step) -> String {
    let Some(decision) = &step.decision else {
        return "unusable default".into();
    };
    // An unavailable result may name a failed candidate. Never show it as a winner.
    match decision.action() {
        Action::Route => format!("route {}", decision.candidate().unwrap()),
        Action::Unavailable => format!("unavailable ({})", decision.reason()),
        Action::Reject => "reject".into(),
        Action::Direct => "direct".into(),
    }
}

fn main() {
    let initial = [
        sample("a", 10, true, Some(20)),
        sample("b", 12, true, Some(5)),
    ];
    let outage = [sample("a", 17, false, None)]; // Omission removes b's sample.
    let recovery = [
        sample("a", 18, true, Some(5)),
        sample("b", 18, true, Some(5)),
    ];
    let frames = [
        (15, &initial[..]),
        (16, &initial),
        (17, &outage),
        (18, &recovery),
    ]
    .map(|(now, observations)| Frame { now, observations });

    let target = Target::parse("host", "demo.test").unwrap();
    let [first, pinned, latency] = ["first", "explicit a", "latency"].map(|strategy| {
        let policy = format!(
            "wayvex 2 10 5
candidate a route
candidate b route
candidate stop reject
group pool {strategy} a b
group safe first stop
rule demo host demo.test pool
default safe"
        );
        let input = Imported::parse(policy.as_bytes()).unwrap();
        let generation = Generations::new(input).active();
        replay(&generation, &target, &frames).unwrap()
    });

    println!("time  {:<21} {:<21} latency", "first", "explicit a");
    for (i, frame) in frames.iter().enumerate() {
        println!(
            "{:<5} {:<21} {:<21} {}",
            frame.now,
            describe(&first[i]),
            describe(&pinned[i]),
            describe(&latency[i])
        );
    }
}

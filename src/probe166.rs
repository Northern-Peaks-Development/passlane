//! TEMPORARY (passlane#166). Removed before review.
//!
//! In the last run one of two processes that used the store without a
//! pause made a single round in 20 and in 40 seconds: which call waited,
//! and does it take a store that is used without a pause?

use keyring::Entry;
use std::time::{Duration, Instant};

#[derive(Default)]
struct Slowest {
    call: &'static str,
    took: Duration,
    over_a_second: u32,
}

impl Slowest {
    fn time<T>(&mut self, call: &'static str, f: impl FnOnce() -> T) -> T {
        let started = Instant::now();
        let out = f();
        let took = started.elapsed();
        if took > self.took {
            (self.call, self.took) = (call, took);
        }
        self.over_a_second += (took > Duration::from_secs(1)) as u32;
        out
    }
}

/// Write, read and delete items for `seconds`, pausing `pause_ms` after
/// each round; what was seen, in one line.
fn work(service: &str, seconds: u64, pause_ms: u64) -> String {
    let started = Instant::now();
    let mut slowest = Slowest::default();
    let (mut rounds, mut odd, mut errors) = (0u32, 0u32, 0u32);
    let first_call_at = Instant::now();
    let mut first_call = Duration::ZERO;
    while started.elapsed() < Duration::from_secs(seconds) {
        let entry = Entry::new(service, &format!("n{}", rounds % 8)).unwrap();
        let w = slowest.time("write", || entry.set_password("noise"));
        if rounds == 0 {
            first_call = first_call_at.elapsed();
        }
        let r = slowest.time("read", || entry.get_password());
        let d = slowest.time("delete", || entry.delete_credential());
        let r2 = slowest.time("read", || entry.get_password());
        errors += w.is_err() as u32;
        odd += !(r.is_ok() && d.is_ok() && matches!(r2, Err(keyring::Error::NoEntry))) as u32;
        rounds += 1;
        if pause_ms > 0 {
            std::thread::sleep(Duration::from_millis(pause_ms));
        }
    }
    format!(
        "rounds={rounds} odd={odd} write_errors={errors} first_call={first_call:?} \
         slowest={} {:?} calls_over_1s={}",
        slowest.call, slowest.took, slowest.over_a_second
    )
}

#[test]
#[ignore = "temporary probe"]
fn probe166_child() {
    let (Ok(seconds), Ok(pause), Ok(service)) = (
        std::env::var("PROBE166_SECONDS"),
        std::env::var("PROBE166_PAUSE_MS"),
        std::env::var("PROBE166_SERVICE"),
    ) else {
        return;
    };
    println!(
        "CHILD {}",
        work(&service, seconds.parse().unwrap(), pause.parse().unwrap())
    );
}

fn processes(name: &str, count: usize, seconds: u64, pause_ms: u64, stagger_ms: u64) {
    let children: Vec<_> = (0..count)
        .map(|t| {
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", "--nocapture"])
                .arg("probe166::probe166_child")
                .env("PROBE166_SECONDS", seconds.to_string())
                .env("PROBE166_PAUSE_MS", pause_ms.to_string())
                .env(
                    "PROBE166_SERVICE",
                    format!("passlane_probe166_{}_{name}_{t}", std::process::id()),
                )
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            std::thread::sleep(Duration::from_millis(stagger_ms));
            child
        })
        .collect();
    for (t, child) in children.into_iter().enumerate() {
        let out = child.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let line = text
            .lines()
            .find_map(|l| l.split("CHILD ").nth(1))
            .unwrap_or("no answer");
        println!("PROBE166 {name}: process {t}: {line}");
    }
}

#[test]
#[ignore = "temporary probe"]
fn probe166_processes() {
    // As in the last run: two at once, no pause.
    processes("2-no-pause", 2, 12, 0, 0);
    // The second starts when the first is well under way.
    processes("2-no-pause-staggered", 2, 12, 0, 3000);
    processes("3-no-pause", 3, 12, 0, 0);
    // A pause of 5 ms after each round, then of 50 ms: a store in use,
    // not a store under load.
    processes("2-pause-5ms", 2, 12, 5, 0);
    processes("3-pause-50ms", 3, 12, 50, 0);
    // One alone, for the pace of a quiet store.
    processes("1-alone", 1, 6, 0, 0);
}

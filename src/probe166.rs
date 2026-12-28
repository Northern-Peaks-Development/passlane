//! TEMPORARY (passlane#166). Removed before review.
//!
//! 1. Does the store answer one process wrongly while other processes
//!    use it (`lock`, then the next command, with others running)?
//! 2. Does one call at a time (`keychain::store_call`) end the wrong
//!    answers that threads of one process get?

use crate::keychain::store_call;
use keyring::Entry;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

fn service() -> String {
    format!("passlane_probe166_{}", std::process::id())
}

fn gate<T>(gated: bool, f: impl FnOnce() -> T) -> T {
    if gated { store_call(f) } else { f() }
}

fn read(entry: &Entry, gated: bool) -> char {
    match gate(gated, || entry.get_password()) {
        Ok(_) => 'P',
        Err(keyring::Error::NoEntry) => 'A',
        Err(e) => {
            println!("    read failed: {e:?}");
            'E'
        }
    }
}

fn delete(entry: &Entry, gated: bool) -> char {
    match gate(gated, || entry.delete_credential()) {
        Ok(()) => 'D',
        Err(keyring::Error::NoEntry) => 'N',
        Err(e) => {
            println!("    delete failed: {e:?}");
            'E'
        }
    }
}

fn write(entry: &Entry, gated: bool) -> char {
    match gate(gated, || entry.set_password("probe value 166")) {
        Ok(()) => 'W',
        Err(e) => {
            println!("    write failed: {e:?}");
            'E'
        }
    }
}

/// Reads at 0, 2, 10, 50, 200 and 500 ms from now.
fn watch(entry: &Entry, gated: bool) -> String {
    let started = Instant::now();
    [0u64, 2, 10, 50, 200, 500]
        .iter()
        .map(|&at| {
            let at = Duration::from_millis(at);
            if started.elapsed() < at {
                std::thread::sleep(at - started.elapsed());
            }
            read(entry, gated)
        })
        .collect()
}

/// Write, read and delete other items until `stop`; the number of rounds.
fn noise(service: &str, gated: bool, stop: impl Fn() -> bool) -> u32 {
    let mut rounds = 0u32;
    while !stop() {
        let entry = Entry::new(service, &format!("n{}", rounds % 8)).unwrap();
        let _ = gate(gated, || entry.set_password("noise"));
        let _ = gate(gated, || entry.get_password());
        let _ = gate(gated, || entry.delete_credential());
        rounds += 1;
    }
    rounds
}

fn run_child(what: &str, service: &str, account: &str) -> std::process::Child {
    std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "--nocapture"])
        .arg("probe166::probe166_child")
        .env("PROBE166_DO", what)
        .env("PROBE166_SERVICE", service)
        .env("PROBE166_ACCOUNT", account)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap()
}

fn answer(child: std::process::Child) -> String {
    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    text.lines()
        .find_map(|l| l.split("CHILD ").nth(1).map(str::to_string))
        .unwrap_or_else(|| format!("no answer: {text}"))
}

/// Child of the cross-process probes.
#[test]
#[ignore = "temporary probe"]
fn probe166_child() {
    let (Ok(what), Ok(service), Ok(account)) = (
        std::env::var("PROBE166_DO"),
        std::env::var("PROBE166_SERVICE"),
        std::env::var("PROBE166_ACCOUNT"),
    ) else {
        return;
    };
    let entry = Entry::new(&service, &account).unwrap();
    match what.as_str() {
        "read" => println!("CHILD {}", read(&entry, false)),
        "delete" => println!("CHILD {}", delete(&entry, false)),
        seconds => {
            let (started, limit) = (Instant::now(), seconds.parse().unwrap());
            let rounds = noise(&service, false, || {
                started.elapsed() > Duration::from_secs(limit)
            });
            println!("CHILD {rounds}");
        }
    }
}

/// Two processes that use the store for `seconds`.
fn noise_processes(name: &str, seconds: u64) -> Vec<std::process::Child> {
    let children = (0..2)
        .map(|t| {
            run_child(
                &seconds.to_string(),
                &format!("{}_noise_{name}_{t}", service()),
                "-",
            )
        })
        .collect();
    std::thread::sleep(Duration::from_millis(700));
    children
}

fn noise_report(children: Vec<std::process::Child>) -> String {
    children
        .into_iter()
        .map(answer)
        .collect::<Vec<_>>()
        .join(" + ")
}

/// This process alone on its item, one thread; two other processes on
/// theirs.
#[test]
#[ignore = "temporary probe"]
fn probe166_a_one_process_among_others() {
    let children = noise_processes("a", 20);
    let service = service();
    let started = Instant::now();
    let (mut n, mut odd) = (0u32, 0u32);
    while started.elapsed() < Duration::from_secs(18) {
        let entry = Entry::new(&service, &format!("among-{}", n % 4)).unwrap();
        let seen: String = [
            write(&entry, false),
            read(&entry, false),
            delete(&entry, false),
            read(&entry, false),
        ]
        .iter()
        .collect();
        n += 1;
        if seen != "WPDA" {
            odd += 1;
            if odd <= 10 {
                println!("    round {n}: {seen}; then {}", watch(&entry, false));
            }
            let _ = entry.delete_credential();
        }
    }
    println!(
        "PROBE166 one process among others: rounds={n} odd={odd}; noise rounds of the other \
         processes: {}",
        noise_report(children)
    );
}

/// `passlane lock` and the next command: the item is deleted by one new
/// process and read by the next, with two other processes in the store.
#[test]
#[ignore = "temporary probe"]
fn probe166_b_lock_then_next_command() {
    let children = noise_processes("b", 40);
    let service = service();
    let started = Instant::now();
    let (mut n, mut odd, mut stale) = (0u32, 0u32, 0u32);
    while started.elapsed() < Duration::from_secs(38) {
        let account = format!("lock-{}", n % 4);
        let entry = Entry::new(&service, &account).unwrap();
        let w = write(&entry, false);
        let r = read(&entry, false);
        let d = answer(run_child("delete", &service, &account));
        let r2 = answer(run_child("read", &service, &account));
        n += 1;
        if (w, r, d.as_str(), r2.as_str()) != ('W', 'P', "D", "A") {
            odd += 1;
            stale += (r2 == "P") as u32;
            println!(
                "    round {n}: {w}{r}, the lock process {d}, the next process {r2}; then {}",
                watch(&entry, false)
            );
            let _ = entry.delete_credential();
        }
    }
    println!(
        "PROBE166 lock then next command: rounds={n} odd={odd} present_after_delete={stale}; \
         noise rounds of the other processes: {}",
        noise_report(children)
    );
}

/// One thread on its item, three other threads of this process on
/// theirs: with every call made directly, or every call through the gate.
fn among_threads(name: &str, gated: bool) {
    let stop = Arc::new(AtomicBool::new(false));
    let noise_rounds = Arc::new(AtomicU32::new(0));
    let threads: Vec<_> = (0..3)
        .map(|t| {
            let (stop, total) = (stop.clone(), noise_rounds.clone());
            let service = format!("{}_noise_{name}_{t}", service());
            std::thread::spawn(move || {
                let rounds = noise(&service, gated, || stop.load(Ordering::Relaxed));
                total.fetch_add(rounds, Ordering::Relaxed);
            })
        })
        .collect();
    let service = service();
    let started = Instant::now();
    let (mut n, mut odd) = (0u32, 0u32);
    while n < 6000 && started.elapsed() < Duration::from_secs(40) {
        let entry = Entry::new(&service, &format!("{name}-same")).unwrap();
        let seen: String = [
            write(&entry, gated),
            read(&entry, gated),
            delete(&entry, gated),
            read(&entry, gated),
        ]
        .iter()
        .collect();
        n += 1;
        if seen != "WPDA" {
            odd += 1;
            if odd <= 10 {
                println!("    round {n}: {seen}; then {}", watch(&entry, gated));
            }
            let _ = entry.delete_credential();
        }
    }
    stop.store(true, Ordering::Relaxed);
    for t in threads {
        t.join().unwrap();
    }
    println!(
        "PROBE166 {name}: rounds={n} odd={odd} in {:?}; noise rounds of the other threads: {}",
        started.elapsed(),
        noise_rounds.load(Ordering::Relaxed)
    );
}

#[test]
#[ignore = "temporary probe"]
fn probe166_c_threads_through_the_gate() {
    among_threads("gated-1", true);
    among_threads("gated-2", true);
}

#[test]
#[ignore = "temporary probe"]
fn probe166_d_threads_calling_directly() {
    among_threads("direct", false);
}

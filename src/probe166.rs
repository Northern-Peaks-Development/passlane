//! TEMPORARY (passlane#166): measures whether the store answers a read
//! with an item that was just deleted. Removed before review.

use keyring::Entry;
use std::time::{Duration, Instant};

fn service() -> String {
    format!("passlane_probe166_{}", std::process::id())
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Seen {
    Present,
    Absent,
    Failed,
}

fn read(entry: &Entry) -> Seen {
    match entry.get_password() {
        Ok(_) => Seen::Present,
        Err(keyring::Error::NoEntry) => Seen::Absent,
        Err(e) => {
            println!("    read failed: {e:?}");
            Seen::Failed
        }
    }
}

fn read_on_thread(service: &str, account: &str) -> Seen {
    let (service, account) = (service.to_string(), account.to_string());
    std::thread::spawn(move || read(&Entry::new(&service, &account).unwrap()))
        .join()
        .unwrap()
}

#[derive(Default)]
struct Tally {
    runs: u32,
    stale_after_delete: u32,
    missing_after_set: u32,
    delete_said_no_entry: u32,
    delete_failed: u32,
    read_failed: u32,
    longest_lag: Duration,
    never_went_away: u32,
}

impl Tally {
    fn report(&self, name: &str) {
        println!(
            "PROBE166 {name}: runs={} stale_after_delete={} missing_after_set={} \
             delete_said_no_entry={} delete_failed={} read_failed={} longest_lag={:?} \
             never_went_away={}",
            self.runs,
            self.stale_after_delete,
            self.missing_after_set,
            self.delete_said_no_entry,
            self.delete_failed,
            self.read_failed,
            self.longest_lag,
            self.never_went_away
        );
    }
}

/// One round: write, (read), delete, read. `threaded` reads on a new
/// thread, as `answer_within` does.
fn round(tally: &mut Tally, service: &str, account: &str, threaded: bool) {
    let entry = Entry::new(service, account).unwrap();
    let look = |entry: &Entry| {
        if threaded {
            read_on_thread(service, account)
        } else {
            read(entry)
        }
    };
    tally.runs += 1;
    entry.set_password("probe value 166").unwrap();
    match look(&entry) {
        Seen::Present => {}
        Seen::Absent => tally.missing_after_set += 1,
        Seen::Failed => tally.read_failed += 1,
    }
    match entry.delete_credential() {
        Ok(()) => {}
        Err(keyring::Error::NoEntry) => tally.delete_said_no_entry += 1,
        Err(e) => {
            println!("    delete failed: {e:?}");
            tally.delete_failed += 1;
        }
    }
    let deleted = Instant::now();
    match look(&entry) {
        Seen::Absent => {}
        Seen::Failed => tally.read_failed += 1,
        Seen::Present => {
            tally.stale_after_delete += 1;
            // How long does the item stay?
            let mut gone = false;
            while deleted.elapsed() < Duration::from_secs(3) {
                if look(&entry) == Seen::Absent {
                    gone = true;
                    break;
                }
            }
            let lag = deleted.elapsed();
            tally.longest_lag = tally.longest_lag.max(lag);
            if !gone {
                tally.never_went_away += 1;
                println!(
                    "    item still there after {lag:?}; a second delete says {:?}",
                    entry.delete_credential()
                );
            } else {
                println!("    stale read; gone after {lag:?}");
            }
        }
    }
}

fn rounds(name: &str, n: u32, threaded: bool, same_account: bool, contention: bool) {
    let service = service();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let noise: Vec<_> = (0..if contention { 3 } else { 0 })
        .map(|t| {
            let stop = stop.clone();
            let service = format!("{service}_noise_{name}_{t}");
            std::thread::spawn(move || {
                let mut i = 0u32;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let entry = Entry::new(&service, &format!("n{}", i % 8)).unwrap();
                    let _ = entry.set_password("noise");
                    let _ = entry.get_password();
                    let _ = entry.delete_credential();
                    i += 1;
                }
            })
        })
        .collect();
    let mut tally = Tally::default();
    for i in 0..n {
        let account = if same_account {
            format!("{name}-same")
        } else {
            format!("{name}-{i}")
        };
        round(&mut tally, &service, &account, threaded);
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for t in noise {
        t.join().unwrap();
    }
    tally.report(name);
}

#[test]
#[ignore = "temporary probe"]
fn probe166_a_in_process() {
    rounds("same-thread/own-account", 5000, false, false, false);
    rounds("same-thread/same-account", 5000, false, true, false);
    rounds("new-thread/own-account", 5000, true, false, false);
    rounds("new-thread/same-account", 5000, true, true, false);
    rounds(
        "same-thread/own-account/contention",
        5000,
        false,
        false,
        true,
    );
    rounds("new-thread/own-account/contention", 5000, true, false, true);
    rounds("new-thread/same-account/contention", 5000, true, true, true);
}

/// Child of the cross-process probe: does what PROBE166_DO says to the
/// item PROBE166_SERVICE/PROBE166_ACCOUNT and prints what it saw.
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
        "read" => println!("CHILD {:?}", read(&entry)),
        "delete" => println!(
            "CHILD {:?}",
            entry.delete_credential().map_err(|e| e.to_string())
        ),
        _ => unreachable!(),
    }
}

fn child(what: &str, service: &str, account: &str) -> String {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["probe166_child", "--ignored", "--exact", "--nocapture"])
        .arg("probe166::probe166_child")
        .env("PROBE166_DO", what)
        .env("PROBE166_SERVICE", service)
        .env("PROBE166_ACCOUNT", account)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    text.lines()
        .find_map(|l| l.split("CHILD ").nth(1).map(str::to_string))
        .unwrap_or_else(|| format!("no answer: {text}"))
}

/// `passlane lock` and the next command are two processes.
#[test]
#[ignore = "temporary probe"]
fn probe166_b_across_processes() {
    let service = service();
    let n = 400;
    // Deleted here, read by a child started at once.
    let (mut stale, mut other) = (0, 0);
    let mut spawn = Duration::ZERO;
    for i in 0..n {
        let account = format!("xp-read-{i}");
        let entry = Entry::new(&service, &account).unwrap();
        entry.set_password("probe value 166").unwrap();
        entry.delete_credential().unwrap();
        let started = Instant::now();
        match child("read", &service, &account).as_str() {
            "Absent" => {}
            "Present" => {
                stale += 1;
                let _ = entry.delete_credential();
            }
            answer => {
                other += 1;
                println!("    child: {answer}");
            }
        }
        spawn += started.elapsed();
    }
    println!(
        "PROBE166 parent-deletes/child-reads: runs={n} stale={stale} other={other} \
         mean_child_time={:?}",
        spawn / n
    );
    // Deleted by a child (the `lock` process), read here when it exits.
    let (mut stale, mut other) = (0, 0);
    for i in 0..n {
        let account = format!("xp-delete-{i}");
        let entry = Entry::new(&service, &account).unwrap();
        entry.set_password("probe value 166").unwrap();
        let answer = child("delete", &service, &account);
        let seen = read(&entry);
        if answer != "Ok(())" {
            other += 1;
            println!("    child: {answer}");
        }
        if seen != Seen::Absent {
            stale += 1;
            println!("    after the child's delete: {seen:?}");
            let _ = entry.delete_credential();
        }
    }
    println!("PROBE166 child-deletes/parent-reads: runs={n} stale={stale} other={other}");
}

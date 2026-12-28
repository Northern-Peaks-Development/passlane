//! TEMPORARY (passlane#166): what the two real-store tests do, at their
//! own pace, with every answer of the store written down. Removed before
//! review.

use keyring::Entry;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

fn read(entry: &Entry) -> char {
    match entry.get_password() {
        Ok(_) => 'P',
        Err(keyring::Error::NoEntry) => 'A',
        Err(e) => {
            println!("    read failed: {e:?}");
            'E'
        }
    }
}

/// A read on a thread of its own, as `answer_within` makes it.
fn read_t(service: &str, account: &str) -> char {
    let (service, account) = (service.to_string(), account.to_string());
    crate::keychain::answer_within(Duration::from_secs(5), move || {
        read(&Entry::new(&service, &account).unwrap())
    })
    .unwrap_or('T')
}

fn delete(entry: &Entry) -> char {
    match entry.delete_credential() {
        Ok(()) => 'D',
        Err(keyring::Error::NoEntry) => 'N',
        Err(e) => {
            println!("    delete failed: {e:?}");
            'E'
        }
    }
}

fn write(entry: &Entry) -> char {
    match entry.set_password("probe value 166") {
        Ok(()) => 'W',
        Err(e) => {
            println!("    write failed: {e:?}");
            'E'
        }
    }
}

/// Reads at 0, 2, 10, 50, 200 and 500 ms from now.
fn watch(entry: &Entry) -> String {
    let started = Instant::now();
    [0u64, 2, 10, 50, 200, 500]
        .iter()
        .map(|&at| {
            let at = Duration::from_millis(at);
            if started.elapsed() < at {
                std::thread::sleep(at - started.elapsed());
            }
            read(entry)
        })
        .collect()
}

/// The store calls of the identity test: one write, reads on threads of
/// their own, one delete, a read. Expected: "WPPPDA".
fn like_the_identity_test(service: &str, account: &str) -> (String, Entry) {
    let entry = Entry::new(service, account).unwrap();
    let mut seen = String::new();
    seen.push(write(&entry));
    for _ in 0..3 {
        seen.push(read_t(service, account));
    }
    seen.push(delete(&entry));
    seen.push(read_t(service, account));
    (seen, entry)
}

/// The store calls of the master-password test. Expected: "ANWPPWPDAA".
fn like_the_master_password_test(service: &str, account: &str) -> (String, Entry) {
    let entry = Entry::new(service, account).unwrap();
    let mut seen = String::new();
    seen.push(read(&entry));
    seen.push(delete(&entry));
    seen.push(write(&entry));
    seen.push(read(&entry));
    seen.push(read(&entry));
    seen.push(write(&entry));
    seen.push(read(&entry));
    seen.push(delete(&entry));
    seen.push(read(&entry));
    seen.push(read_t(service, account));
    (seen, entry)
}

/// One pair, on two threads that start together when `together`. Prints
/// the pair when either saw something unexpected; true when it did.
fn pair(service: &str, round: u32, together: bool) -> bool {
    let barrier = Arc::new(Barrier::new(2));
    let (s1, b1) = (service.to_string(), barrier.clone());
    let identity = std::thread::spawn(move || {
        b1.wait();
        let (seen, entry) = like_the_identity_test(&s1, &format!("identity-{round}"));
        let odd = seen != "WPPPDA";
        let then = if odd { watch(&entry) } else { String::new() };
        let _ = entry.delete_credential();
        (seen, then, odd)
    });
    let s2 = service.to_string();
    let master = move || {
        let (seen, entry) = like_the_master_password_test(&s2, &format!("master-{round}"));
        let odd = seen != "ANWPPWPDAA";
        let then = if odd { watch(&entry) } else { String::new() };
        let _ = entry.delete_credential();
        (seen, then, odd)
    };
    let (i, m) = if together {
        let master = std::thread::spawn(move || {
            barrier.wait();
            master()
        });
        (identity.join().unwrap(), master.join().unwrap())
    } else {
        barrier.wait();
        let i = identity.join().unwrap();
        (i, master())
    };
    if i.2 || m.2 {
        println!(
            "    ODD round {round}: identity-like {} (WPPPDA) then '{}'; \
             master-like {} (ANWPPWPDAA) then '{}'",
            i.0, i.1, m.0, m.1
        );
    }
    i.2 || m.2
}

fn pairs(name: &str, n: u32, together: bool) {
    let service = format!("passlane_probe166_{}_{name}", std::process::id());
    let started = Instant::now();
    let mut odd = 0;
    let mut done = 0;
    for round in 0..n {
        if started.elapsed() > Duration::from_secs(60) {
            break;
        }
        odd += pair(&service, round, together) as u32;
        done += 1;
    }
    println!(
        "PROBE166 {name}: pairs={done} odd={odd} in {:?}",
        started.elapsed()
    );
}

/// One pair in a new process: run many times by the CI step.
#[test]
#[ignore = "temporary probe"]
fn probe166_one_pair_together() {
    let service = format!("passlane_probe166_{}_fresh", std::process::id());
    assert!(!pair(&service, 0, true), "the store answered unexpectedly");
}

#[test]
#[ignore = "temporary probe"]
fn probe166_pairs_in_turn() {
    pairs("in-turn", 300, false);
}

#[test]
#[ignore = "temporary probe"]
fn probe166_pairs_together() {
    pairs("together", 300, true);
}

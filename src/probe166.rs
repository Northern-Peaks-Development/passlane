//! TEMPORARY (passlane#166): measures whether the store answers a read
//! with an item that was just deleted. Removed before review.

use keyring::Entry;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// What the probe is doing right now, for the watchdog.
static PHASE: std::sync::Mutex<(String, Option<Instant>)> =
    std::sync::Mutex::new((String::new(), None));

fn call<T>(what: &str, f: impl FnOnce() -> T) -> T {
    *PHASE.lock().unwrap() = (what.to_string(), Some(Instant::now()));
    let out = f();
    PHASE.lock().unwrap().1 = None;
    out
}

/// Ends the process, naming the call, when one store call of the
/// measuring thread has not returned in 20 seconds.
fn watchdog() {
    std::thread::spawn(|| {
        loop {
            std::thread::sleep(Duration::from_secs(1));
            let (what, since) = PHASE.lock().unwrap().clone();
            if let Some(since) = since {
                if since.elapsed() > Duration::from_secs(20) {
                    println!("PROBE166 BLOCKED CALL: {what}, {:?}", since.elapsed());
                    std::process::exit(3);
                }
            }
        }
    });
}

fn service() -> String {
    format!("passlane_probe166_{}", std::process::id())
}

/// 'P' present, 'A' absent, 'E' error.
fn read(entry: &Entry) -> char {
    match call("read", || entry.get_password()) {
        Ok(_) => 'P',
        Err(keyring::Error::NoEntry) => 'A',
        Err(e) => {
            println!("    read failed: {e:?}");
            'E'
        }
    }
}

/// 'D' deleted, 'N' no entry, 'E' error.
fn delete(entry: &Entry) -> char {
    match call("delete", || entry.delete_credential()) {
        Ok(()) => 'D',
        Err(keyring::Error::NoEntry) => 'N',
        Err(e) => {
            println!("    delete failed: {e:?}");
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

#[derive(Clone, Copy, PartialEq)]
enum Noise {
    None,
    /// Threads of this process that write, read and delete other items.
    Threads,
    /// Threads of this process that only read (items that do not exist).
    ReadingThreads,
    /// Other processes that write, read and delete other items.
    Processes,
}

fn noise_loop(service: &str, reads_only: bool, stop: impl Fn() -> bool) {
    let mut i = 0u32;
    while !stop() {
        let entry = Entry::new(service, &format!("n{}", i % 8)).unwrap();
        if !reads_only {
            let _ = entry.set_password("noise");
        }
        let _ = entry.get_password();
        if !reads_only {
            let _ = entry.delete_credential();
        }
        i += 1;
    }
}

struct Racket {
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
    children: Vec<std::process::Child>,
}

fn start(noise: Noise, name: &str) -> Racket {
    let stop = Arc::new(AtomicBool::new(false));
    let mut racket = Racket {
        stop: stop.clone(),
        threads: vec![],
        children: vec![],
    };
    for t in 0..3 {
        let service = format!("{}_noise_{name}_{t}", service());
        match noise {
            Noise::None => {}
            Noise::Threads | Noise::ReadingThreads => {
                let stop = stop.clone();
                racket.threads.push(std::thread::spawn(move || {
                    noise_loop(&service, noise == Noise::ReadingThreads, || {
                        stop.load(Ordering::Relaxed)
                    })
                }));
            }
            Noise::Processes => racket.children.push(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["probe166_child", "--ignored", "--exact", "--nocapture"])
                    .arg("probe166::probe166_child")
                    .env("PROBE166_DO", "noise")
                    .env("PROBE166_SERVICE", &service)
                    .env("PROBE166_ACCOUNT", "-")
                    .stdout(std::process::Stdio::null())
                    .spawn()
                    .unwrap(),
            ),
        }
    }
    if noise == Noise::Processes {
        std::thread::sleep(Duration::from_millis(500));
    }
    racket
}

impl Racket {
    fn end(self) {
        self.stop.store(true, Ordering::Relaxed);
        for t in self.threads {
            t.join().unwrap();
        }
        for mut c in self.children {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// Every store call of the rounds is made on this one thread. A round:
/// write, read, delete, read. Anything but "present, deleted, absent" is
/// printed with what the item did afterwards.
fn rounds(name: &str, noise: Noise, same_account: bool) {
    let racket = start(noise, name);
    let service = service();
    let started = Instant::now();
    let (mut n, mut odd, mut lost_write, mut stale) = (0u32, 0u32, 0u32, 0u32);
    while n < 20000 && started.elapsed() < Duration::from_secs(40) {
        let account = if same_account {
            format!("{name}-same")
        } else {
            format!("{name}-{n}")
        };
        let entry = Entry::new(&service, &account).unwrap();
        call("write", || entry.set_password("probe value 166")).unwrap();
        let (r1, d, r2) = (read(&entry), delete(&entry), read(&entry));
        n += 1;
        if (r1, d, r2) != ('P', 'D', 'A') {
            odd += 1;
            lost_write += (r1 == 'A') as u32;
            stale += (r2 == 'P') as u32;
            if odd <= 12 {
                let then = watch(&entry);
                let d2 = delete(&entry);
                let after = watch(&entry);
                println!(
                    "    round {n}: read={r1} delete={d} read={r2}; then {then}; \
                     second delete={d2}; then {after}"
                );
            }
            let _ = entry.delete_credential();
        }
    }
    racket.end();
    println!(
        "PROBE166 {name}: rounds={n} in {:?}; odd={odd} write_not_seen={lost_write} \
         present_after_delete={stale}",
        started.elapsed()
    );
}

/// What a fix would do: delete, and delete again until the item has been
/// read absent twice. Then: is it still absent 5, 50 and 300 ms later?
fn checked_delete_rounds(name: &str, noise: Noise) {
    let racket = start(noise, name);
    let service = service();
    let started = Instant::now();
    let (mut n, mut retried, mut gave_up, mut back) = (0u32, 0u32, 0u32, 0u32);
    while n < 20000 && started.elapsed() < Duration::from_secs(40) {
        let entry = Entry::new(&service, &format!("{name}-{n}")).unwrap();
        // Written until it is seen, so that the delete has something to do.
        let mut writes = 0;
        loop {
            call("write", || entry.set_password("probe value 166")).unwrap();
            writes += 1;
            if read(&entry) == 'P' || writes == 5 {
                break;
            }
        }
        let mut deletes = 0;
        let gone = loop {
            delete(&entry);
            deletes += 1;
            if read(&entry) == 'A' && read(&entry) == 'A' {
                break true;
            }
            if deletes == 5 {
                break false;
            }
        };
        n += 1;
        retried += (deletes > 1) as u32;
        gave_up += (!gone) as u32;
        // Sampled, or the rounds would be few.
        if gone && (deletes > 1 || n % 50 == 0) {
            let later: String = [5u64, 45, 250]
                .iter()
                .map(|&ms| {
                    std::thread::sleep(Duration::from_millis(ms));
                    read(&entry)
                })
                .collect();
            if later != "AAA" {
                back += 1;
                println!("    round {n}: {deletes} delete(s), read absent twice, then {later}");
            }
        }
        let _ = entry.delete_credential();
    }
    racket.end();
    println!(
        "PROBE166 {name}: rounds={n} in {:?}; needed_a_second_delete={retried} \
         never_gone={gave_up} came_back_after_checked_absent={back}",
        started.elapsed()
    );
}

#[test]
#[ignore = "temporary probe"]
fn probe166_a_quiet() {
    watchdog();
    rounds("quiet/own-account", Noise::None, false);
    rounds("quiet/same-account", Noise::None, true);
}

#[test]
#[ignore = "temporary probe"]
fn probe166_c_noise_threads() {
    watchdog();
    rounds("noise-threads/own-account", Noise::Threads, false);
    rounds("noise-threads/same-account", Noise::Threads, true);
    rounds("reading-threads/own-account", Noise::ReadingThreads, false);
}

#[test]
#[ignore = "temporary probe"]
fn probe166_d_noise_processes() {
    watchdog();
    rounds("noise-processes/own-account", Noise::Processes, false);
    rounds("noise-processes/same-account", Noise::Processes, true);
}

#[test]
#[ignore = "temporary probe"]
fn probe166_e_checked_delete() {
    watchdog();
    checked_delete_rounds("checked/noise-threads", Noise::Threads);
    checked_delete_rounds("checked/noise-processes", Noise::Processes);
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
    if what == "noise" {
        // Killed by the parent; ends by itself if the parent is gone.
        let started = Instant::now();
        noise_loop(&service, false, || {
            started.elapsed() > Duration::from_secs(60)
        });
        return;
    }
    let entry = Entry::new(&service, &account).unwrap();
    match what.as_str() {
        "read" => println!("CHILD {}", read(&entry)),
        "delete" => println!("CHILD {}", delete(&entry)),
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

/// `passlane lock` and the next command are two processes; here with
/// other processes using the store at the same time.
#[test]
#[ignore = "temporary probe"]
fn probe166_b_across_processes() {
    watchdog();
    let racket = start(Noise::Processes, "xp");
    let service = service();
    let started = Instant::now();
    let (mut n, mut stale, mut other) = (0u32, 0u32, 0u32);
    while n < 2000 && started.elapsed() < Duration::from_secs(60) {
        let account = format!("xp-{n}");
        let entry = Entry::new(&service, &account).unwrap();
        call("write", || entry.set_password("probe value 166")).unwrap();
        let r1 = read(&entry);
        // Deleted by a child (the `lock` process), read by another (the
        // next command).
        let d = child("delete", &service, &account);
        let r2 = child("read", &service, &account);
        n += 1;
        if (r1, d.as_str(), r2.as_str()) != ('P', "D", "A") {
            other += 1;
            stale += (r2 == "P") as u32;
            println!(
                "    round {n}: read={r1} child delete={d} child read={r2}; then {}",
                watch(&entry)
            );
            let _ = entry.delete_credential();
        }
    }
    racket.end();
    println!(
        "PROBE166 lock-process/next-process, noise processes: rounds={n} in {:?}; odd={other} \
         present_after_delete={stale}",
        started.elapsed()
    );
}

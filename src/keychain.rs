use keyring::Entry;
use log::debug;
use passlane_core::vault::entities::Error;
use std::sync::mpsc;
use std::time::Duration;
use zeroize::Zeroizing;

/// One master-password entry per vault: the vault name is the keychain
/// account name under a single service.
const SERVICE_NAME: &str = "passlane_master_pwd";
/// The pre-multi-vault entry used a fixed "passlane" account name.
const LEGACY_USERNAME: &str = "passlane";

/// Whether this build has a store that keeps an item after the process
/// ends: the Keychain on macOS, Credential Manager on Windows, the Secret
/// Service on Linux and the BSDs (the features of `keyring` in
/// `Cargo.toml`). On any other system `keyring` falls back to a store in
/// the process's memory, which accepts every write and forgets it at
/// exit — that must never be reported as a stored password.
const STORE_IN_THIS_BUILD: bool = cfg!(any(
    target_os = "macos",
    target_os = "windows",
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd"
));

/// Whether the store of this build is one that may not be running: the
/// Secret Service is a D-Bus service of the desktop session, and a
/// headless login, a container or a bare SSH session has none.
const STORE_MAY_BE_ABSENT: bool = cfg!(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd"
));

/// What the user is told, once, when there is nowhere to keep a password.
pub const NO_KEYCHAIN: &str = "no keychain on this system: the password is not stored";

/// `Error` lives in passlane-core, so the orphan rule forbids a `From`
/// impl here; keychain call sites convert explicitly instead.
fn keyring_error(e: keyring::Error) -> Error {
    Error {
        message: e.to_string(),
    }
}

/// Whether `error` says that there is no store to talk to, as opposed to
/// a store that refused or failed. Only the Secret Service can be
/// missing at run time, and it is missing in two ways: there is no
/// session bus to reach it on, or nothing on the bus provides
/// `org.freedesktop.secrets`. Every other failure — a daemon that
/// crashed or did not reply, a bus that refused the call, a locked
/// collection, a dismissed unlock prompt — is a store that is there, and
/// stays the error it is.
#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd"))]
fn store_is_missing(error: &keyring::Error) -> bool {
    use dbus_secret_service::Error as SecretService;
    let keyring::Error::PlatformFailure(cause) = error else {
        return false;
    };
    match cause.downcast_ref::<SecretService>() {
        Some(SecretService::Unavailable) => true,
        Some(SecretService::Dbus(bus)) => bus_error_means_no_service(bus.name()),
        _ => false,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd")))]
fn store_is_missing(_error: &keyring::Error) -> bool {
    false
}

/// The D-Bus errors of "no session bus" and of "no such service on the
/// bus", by name.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd")),
    allow(dead_code)
)]
fn bus_error_means_no_service(name: Option<&str>) -> bool {
    const PREFIX: &str = "org.freedesktop.DBus.Error.";
    let Some(name) = name.and_then(|name| name.strip_prefix(PREFIX)) else {
        return false;
    };
    matches!(
        name,
        // No session bus: no address and no way to start one, or an
        // address nobody listens on.
        "NotSupported" | "NoServer" | "FileNotFound"
        // A bus, and nothing on it that provides the Secret Service.
        | "ServiceUnknown" | "NameHasNoOwner" | "Spawn.ServiceNotFound"
    )
}

/// Whether the store of this build must be used by one thread at a time.
///
/// Credential Manager gives wrong answers to calls that overlap in one
/// process (passlane#166, measured on GitHub's `windows-latest`): with
/// several threads in the store at once, a thread that used an item of
/// its own read it back after its delete had succeeded, or did not find
/// it after its write had succeeded — about one round of write, read,
/// delete, read in 200. The two real-store tests failed that way when
/// they ran in parallel (2 runs in 200) and never in turn or alone (600
/// runs). With one call at a time no round went wrong in 3000 and the
/// tests passed 1500 parallel runs. Calls of other processes did not
/// have this effect: an item deleted by one process was never there for
/// the next (1291 rounds, with a third process using the store all the
/// while).
const STORE_TAKES_ONE_CALL_AT_A_TIME: bool = cfg!(target_os = "windows");

/// Make one call to the store. Every use of `keyring` in this program
/// goes through here, so that calls never overlap where the store cannot
/// take that ([`STORE_TAKES_ONE_CALL_AT_A_TIME`]); a new call to
/// `keyring` belongs inside one too.
///
/// A call waits for the one before it at most [`TURN_TIMEOUT`] and then
/// fails, without having reached the store: a read that
/// [`answer_within`] gave up on is left behind on its thread, and if the
/// store never answers it, the calls after it must end with an error and
/// not wait with it.
///
/// On the other systems the calls are not held up by each other: a
/// Keychain read can wait on a permission dialog for as long as nobody
/// answers it, and that is no reason to fail the calls after it.
pub(crate) fn store_call<T>(call: impl FnOnce() -> keyring::Result<T>) -> keyring::Result<T> {
    static TURNS: Turns = Turns::new();
    one_at_a_time(STORE_TAKES_ONE_CALL_AT_A_TIME, &TURNS, TURN_TIMEOUT, call)
}

/// How long a call waits for the call before it to come back from the
/// store. A call to Credential Manager takes milliseconds; the longest
/// one measured on a store under load took 0.2 seconds.
const TURN_TIMEOUT: Duration = Duration::from_secs(10);

/// Whose turn it is in the store: one call's, or nobody's.
struct Turns {
    taken: std::sync::Mutex<bool>,
    given_back: std::sync::Condvar,
}

/// A turn in the store, given back when the call ends — also when it
/// panics: it did not leave the store half-used, and the next call goes
/// ahead.
struct Turn<'a>(&'a Turns);

impl Turns {
    const fn new() -> Self {
        Self {
            taken: std::sync::Mutex::new(false),
            given_back: std::sync::Condvar::new(),
        }
    }

    /// The turn, or `None` when the call that has it did not give it
    /// back within `patience`.
    fn take(&self, patience: Duration) -> Option<Turn<'_>> {
        let taken = self.taken.lock().unwrap_or_else(|e| e.into_inner());
        let (mut taken, _) = self
            .given_back
            .wait_timeout_while(taken, patience, |taken| *taken)
            .unwrap_or_else(|e| e.into_inner());
        if *taken {
            return None;
        }
        *taken = true;
        Some(Turn(self))
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        *self.0.taken.lock().unwrap_or_else(|e| e.into_inner()) = false;
        self.0.given_back.notify_one();
    }
}

fn one_at_a_time<T>(
    serialized: bool,
    turns: &Turns,
    patience: Duration,
    call: impl FnOnce() -> keyring::Result<T>,
) -> keyring::Result<T> {
    if !serialized {
        return call();
    }
    let Some(_turn) = turns.take(patience) else {
        return Err(keyring::Error::PlatformFailure(
            format!(
                "an earlier call to the keychain has not returned after {} seconds",
                patience.as_secs()
            )
            .into(),
        ));
    };
    call()
}

fn entry(vault: &str) -> Result<Entry, Error> {
    Entry::new(SERVICE_NAME, vault).map_err(keyring_error)
}

/// Why a master password was not stored.
#[derive(Debug)]
pub enum SaveError {
    /// There is no keychain on this system.
    NoKeychain,
    /// The keychain is there and did not take the password.
    Failed(Error),
}

impl SaveError {
    /// The error of a command whose purpose was to store the password of
    /// `vault`: it says that nothing was stored and what to do instead.
    pub fn for_vault(self, vault: &str) -> Error {
        match self {
            SaveError::NoKeychain => Error::new(&format!(
                "Vault '{vault}' opens with this password, but there is {NO_KEYCHAIN}. The \
                 vault stays locked and the next command asks for the password again. \
                 'passlane --vault {vault} unlock --session' holds it in memory instead \
                 (docs/features/session-agent.md)."
            )),
            SaveError::Failed(error) => Error::new(&format!(
                "The master password of vault '{vault}' could not be stored in the keychain \
                 ({}). The vault stays locked.",
                error.message.trim_end_matches('.')
            )),
        }
    }
}

/// Whether a password stored now is still there for the next command.
/// Asks the store for an entry that does not exist: no write, and on
/// macOS and Windows no question at all.
///
/// The question is given [`PROBE_TIMEOUT`], with or without a terminal:
/// a Secret Service that is waiting for a prompt nobody can see (an SSH
/// login has a terminal and no display) must not hold the command up
/// here. One that has not answered by then is there — a missing one
/// fails at once — so the answer is yes, and the read or write that
/// follows reports what it runs into.
pub fn is_available() -> bool {
    if !STORE_IN_THIS_BUILD {
        return false;
    }
    if !STORE_MAY_BE_ABSENT {
        return true;
    }
    answer_within(PROBE_TIMEOUT, probe_finds_a_store).unwrap_or(true)
}

/// How long [`is_available`] waits for the store.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

fn probe_finds_a_store() -> bool {
    let probe = match Entry::new(SERVICE_NAME, "passlane-availability-probe") {
        Ok(entry) => entry,
        Err(_) => return false,
    };
    match store_call(|| probe.get_password()) {
        Err(error) if store_is_missing(&error) => {
            debug!("No keychain: {error}");
            false
        }
        _ => true,
    }
}

/// Store a vault's master password, and say which kind of failure it was
/// when it is not stored.
pub fn store_master_password(vault: &str, pwd: &str) -> Result<(), SaveError> {
    if !STORE_IN_THIS_BUILD {
        return Err(SaveError::NoKeychain);
    }
    let entry = entry(vault).map_err(SaveError::Failed)?;
    store_call(|| entry.set_password(pwd)).map_err(|error| {
        if store_is_missing(&error) {
            debug!("No keychain: {error}");
            SaveError::NoKeychain
        } else {
            SaveError::Failed(keyring_error(error))
        }
    })
}

/// [`store_master_password`] with the error a command reports.
pub fn save_master_password(vault: &str, pwd: &str) -> Result<(), Error> {
    store_master_password(vault, pwd).map_err(|error| error.for_vault(vault))
}

/// The outcome of looking up a vault's stored master password.
pub enum PasswordLookup {
    /// The stored password.
    Found(Zeroizing<String>),
    /// Nothing is stored for the vault.
    Absent,
    /// The keychain did not answer within the bound given to
    /// [`lookup_master_password`]: almost certainly a permission dialog
    /// waiting to be clicked.
    TimedOut,
    /// The keychain could not be read.
    Failed(Error),
}

/// Get a vault's stored master password from the keychain, waiting as
/// long as the keychain takes. An absent entry is an error, as it always
/// was for this function.
pub fn get_master_password(vault: &str) -> Result<String, Error> {
    match read_stored_password(vault) {
        PasswordLookup::Found(password) => Ok(password.to_string()),
        PasswordLookup::Absent => Err(keyring_error(keyring::Error::NoEntry)),
        PasswordLookup::Failed(error) => Err(error),
        PasswordLookup::TimedOut => unreachable!("an unbounded lookup does not time out"),
    }
}

/// Look up a vault's stored master password. With a `bound`, a keychain
/// that has not answered when it elapses is given up on and reported as
/// [`PasswordLookup::TimedOut`].
///
/// Reading the keychain is normally instant, but on macOS it blocks for
/// as long as a "wants to use your confidential information" dialog
/// stays unanswered — forever, when the command runs from a daemon or a
/// scheduled job and nobody is at the screen. Commands that may run
/// without a terminal therefore bound the wait; the lookup is left behind
/// on its own thread and dies with the process.
pub fn lookup_master_password(vault: &str, bound: Option<Duration>) -> PasswordLookup {
    let Some(bound) = bound else {
        return read_stored_password(vault);
    };
    let vault = vault.to_string();
    match answer_within(bound, move || read_stored_password(&vault)) {
        Some(lookup) => lookup,
        None => PasswordLookup::TimedOut,
    }
}

/// Reading and deleting treat a system without a keychain as one where
/// nothing is stored — which is what it is — so that only the commands
/// that would store something say that there is no keychain.
fn read_stored_password(vault: &str) -> PasswordLookup {
    debug!("Getting master password of vault '{}' from keychain", vault);
    if !STORE_IN_THIS_BUILD {
        return PasswordLookup::Absent;
    }
    let entry = match entry(vault) {
        Ok(entry) => entry,
        Err(error) => return PasswordLookup::Failed(error),
    };
    match store_call(|| entry.get_password()) {
        Ok(password) => PasswordLookup::Found(Zeroizing::new(password)),
        Err(keyring::Error::NoEntry) => PasswordLookup::Absent,
        Err(e) if store_is_missing(&e) => {
            debug!("No keychain: {e}");
            PasswordLookup::Absent
        }
        Err(e) => PasswordLookup::Failed(keyring_error(e)),
    }
}

/// Run `work` on its own thread and wait for its answer at most `bound`.
/// `None` when it has not answered by then (the thread is left to finish
/// or linger on its own).
pub(crate) fn answer_within<T: Send + 'static>(
    bound: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("passlane-keychain-lookup".into())
        .spawn(move || {
            let _ = tx.send(work());
        })
        .ok()?;
    rx.recv_timeout(bound).ok()
}

/// Whether a master password is stored for the vault. `Ok(false)` means
/// genuinely absent; keychain backend errors propagate so callers can tell
/// "locked" from "keychain unavailable".
pub fn has_master_password(vault: &str) -> Result<bool, Error> {
    match read_stored_password(vault) {
        PasswordLookup::Found(_) => Ok(true),
        PasswordLookup::Absent => Ok(false),
        PasswordLookup::Failed(error) => Err(error),
        PasswordLookup::TimedOut => unreachable!("an unbounded lookup does not time out"),
    }
}

/// Delete a vault's stored master password. `Ok(false)` when nothing was
/// stored; real errors propagate so callers can tell "already locked" from
/// "could not lock".
pub fn delete_master_password_if_stored(vault: &str) -> Result<bool, Error> {
    if !STORE_IN_THIS_BUILD {
        return Ok(false);
    }
    let entry = entry(vault)?;
    match store_call(|| entry.delete_credential()) {
        Ok(()) => Ok(true),
        Err(keyring::Error::NoEntry) => Ok(false),
        Err(e) if store_is_missing(&e) => {
            debug!("No keychain: {e}");
            Ok(false)
        }
        Err(e) => Err(keyring_error(e)),
    }
}

/// Move a pre-multi-vault keychain entry (the fixed "passlane" account under
/// one of the old service names) to the given vault's entry. Ok(false) when
/// the old entry is absent — the machine was locked and the user just
/// re-enters the password at the next unlock. Any other keychain error
/// propagates: hiding it would let the migration silently skip moving a
/// stored password.
pub(crate) fn migrate_legacy_password(from_service: &str, to_vault: &str) -> Result<bool, Error> {
    if !STORE_IN_THIS_BUILD {
        return Ok(false);
    }
    let legacy = Entry::new(from_service, LEGACY_USERNAME).map_err(keyring_error)?;
    let password = match store_call(|| legacy.get_password()) {
        Ok(pwd) => pwd,
        Err(keyring::Error::NoEntry) => return Ok(false),
        // No keychain, so no old entry either: nothing to move.
        Err(e) if store_is_missing(&e) => return Ok(false),
        Err(e) => return Err(keyring_error(e)),
    };
    let moved = entry(to_vault)?;
    store_call(|| moved.set_password(&password)).map_err(keyring_error)?;
    match store_call(|| legacy.delete_credential()) {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(true),
        Err(e) => Err(keyring_error(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn platform_failure() -> keyring::Error {
        keyring::Error::PlatformFailure("org.freedesktop.DBus.Error.ServiceUnknown".into())
    }

    #[test]
    fn only_a_missing_bus_or_service_means_no_keychain() {
        let named = |name: &str| {
            bus_error_means_no_service(Some(&format!("org.freedesktop.DBus.Error.{name}")))
        };
        // No session bus (what a container gives), or an address nobody
        // listens on.
        assert!(named("NotSupported"));
        assert!(named("NoServer"));
        assert!(named("FileNotFound"));
        // A bus without a Secret Service.
        assert!(named("ServiceUnknown"));
        assert!(named("NameHasNoOwner"));
        assert!(named("Spawn.ServiceNotFound"));
        // A service that is there and failed is a failure.
        for failure in [
            "NoReply",
            "Timeout",
            "AccessDenied",
            "Disconnected",
            "Failed",
        ] {
            assert!(!named(failure), "{failure}");
        }
        assert!(!bus_error_means_no_service(Some(
            "org.freedesktop.Secret.Error.IsLocked"
        )));
        assert!(!bus_error_means_no_service(Some("ServiceUnknown")));
        assert!(!bus_error_means_no_service(None));
    }

    /// A platform failure that is not one of the Secret Service's "not
    /// there" errors is never "no keychain" — on macOS and Windows no
    /// failure is.
    #[test]
    fn a_store_that_failed_is_not_a_missing_store() {
        assert!(!store_is_missing(&platform_failure()));
        assert!(!store_is_missing(&keyring::Error::NoStorageAccess(
            "locked".into()
        )));
        assert!(!store_is_missing(&keyring::Error::NoEntry));
    }

    #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd"))]
    #[test]
    fn the_secret_services_own_errors_are_read_from_the_platform_failure() {
        use dbus_secret_service::Error as SecretService;
        let failure = |cause: SecretService| keyring::Error::PlatformFailure(Box::new(cause));
        assert!(store_is_missing(&failure(SecretService::Unavailable)));
        assert!(!store_is_missing(&failure(SecretService::Parse)));
        assert!(!store_is_missing(&failure(SecretService::Locked)));
    }

    #[test]
    fn a_password_that_was_not_stored_is_never_reported_as_an_unlocked_vault() {
        let none = SaveError::NoKeychain.for_vault("work");
        assert!(none.message.contains(NO_KEYCHAIN), "{}", none.message);
        assert!(none.message.contains("stays locked"), "{}", none.message);
        assert!(
            none.message
                .contains("passlane --vault work unlock --session"),
            "{}",
            none.message
        );
        assert!(!none.message.contains("unlocked"), "{}", none.message);

        let failed = SaveError::Failed(Error::new("the collection is locked.")).for_vault("work");
        assert_eq!(
            failed.message,
            "The master password of vault 'work' could not be stored in the keychain (the \
             collection is locked). The vault stays locked."
        );
    }

    /// The real store of whoever runs it — Credential Manager on Windows,
    /// the Secret Service on Linux, the Keychain on macOS — under a vault
    /// name no vault has, removed again at the end. CI runs it where a
    /// store is known to be there:
    /// `cargo test --bin passlane the_real_ -- --ignored`.
    #[test]
    #[ignore = "writes to (and cleans up in) the keychain of whoever runs it"]
    fn the_real_store_keeps_a_master_password_until_it_is_deleted() {
        let vault = format!("passlane-test-{}", uuid::Uuid::new_v4());
        assert!(is_available(), "this test needs a keychain");
        assert!(!has_master_password(&vault).unwrap());
        assert!(!delete_master_password_if_stored(&vault).unwrap());

        save_master_password(&vault, "correct horse battery staple").unwrap();
        assert!(has_master_password(&vault).unwrap());
        assert_eq!(
            get_master_password(&vault).unwrap(),
            "correct horse battery staple"
        );
        // A second write replaces the first (passwd keeps the entry in step).
        save_master_password(&vault, "another one").unwrap();
        assert_eq!(get_master_password(&vault).unwrap(), "another one");

        assert!(delete_master_password_if_stored(&vault).unwrap());
        assert!(!has_master_password(&vault).unwrap());
        assert!(matches!(
            lookup_master_password(&vault, Some(Duration::from_secs(5))),
            PasswordLookup::Absent
        ));
    }

    /// How many of `threads` threads were inside their call at once, at
    /// most, when each call goes through [`one_at_a_time`].
    fn most_calls_at_once(serialized: bool, threads: usize) -> usize {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Barrier};
        let turns = Arc::new(Turns::new());
        let inside = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        // Every thread is inside its call before any leaves it, unless
        // the calls are made one at a time.
        let all_inside = Arc::new(Barrier::new(threads));
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                let (turns, inside, most, all_inside) = (
                    turns.clone(),
                    inside.clone(),
                    most.clone(),
                    all_inside.clone(),
                );
                std::thread::spawn(move || {
                    one_at_a_time(serialized, &turns, Duration::from_secs(30), || {
                        most.fetch_max(inside.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                        if serialized {
                            std::thread::sleep(Duration::from_millis(20));
                        } else {
                            all_inside.wait();
                        }
                        inside.fetch_sub(1, Ordering::SeqCst);
                        Ok(())
                    })
                    .unwrap()
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        most.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[test]
    fn calls_to_a_store_that_takes_one_at_a_time_never_overlap() {
        assert_eq!(most_calls_at_once(true, 4), 1);
        // Where the store takes them, calls are not held up by each other
        // (a Keychain read may be waiting on a dialog).
        assert_eq!(most_calls_at_once(false, 4), 4);
    }

    #[test]
    fn a_call_that_panicked_does_not_close_the_store() {
        let turns = Turns::new();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            one_at_a_time(
                true,
                &turns,
                Duration::from_secs(30),
                || -> keyring::Result<()> { panic!("a store call that panics") },
            )
        }));
        assert!(panicked.is_err());
        let next = one_at_a_time(true, &turns, Duration::from_millis(10), || Ok(42));
        assert_eq!(next.unwrap(), 42);
    }

    /// A read that was given up on stays in the store on its thread. The
    /// call after it fails when its patience runs out — it neither waits
    /// as long as the store takes nor goes in beside the first.
    #[test]
    fn a_call_behind_one_that_does_not_return_fails_instead_of_waiting() {
        use std::sync::{Arc, mpsc};
        let turns = Arc::new(Turns::new());
        let (inside, is_inside) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let stuck = {
            let turns = turns.clone();
            std::thread::spawn(move || {
                one_at_a_time(true, &turns, Duration::from_secs(30), || {
                    inside.send(()).unwrap();
                    // The store answers only when the test lets it.
                    let _ = released.recv();
                    Ok(())
                })
            })
        };
        is_inside.recv().unwrap();

        let started = Instant::now();
        let mut reached_the_store = false;
        let behind = one_at_a_time(true, &turns, Duration::from_millis(100), || {
            reached_the_store = true;
            Ok(())
        });
        let error = behind.unwrap_err().to_string();
        assert!(error.contains("has not returned"), "{error}");
        assert!(!reached_the_store);
        assert!(started.elapsed() < Duration::from_secs(5));

        // Once the first call is back, the store is open again.
        release.send(()).unwrap();
        stuck.join().unwrap().unwrap();
        assert!(one_at_a_time(true, &turns, Duration::from_millis(100), || Ok(())).is_ok());
    }

    #[test]
    fn this_build_serializes_store_calls_on_windows_only() {
        assert_eq!(STORE_TAKES_ONE_CALL_AT_A_TIME, cfg!(windows));
        assert_eq!(store_call(|| Ok(7)).unwrap(), 7);
    }

    #[test]
    fn a_bounded_wait_returns_the_answer_when_it_comes_in_time() {
        assert_eq!(answer_within(Duration::from_secs(5), || 42), Some(42));
    }

    #[test]
    fn a_bounded_wait_gives_up_rather_than_block() {
        let started = Instant::now();
        // The worker never answers while we are waiting on it.
        let answer = answer_within(Duration::from_millis(100), || {
            std::thread::sleep(Duration::from_secs(3));
            "late"
        });
        assert_eq!(answer, None);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the wait must end at the bound, not with the worker"
        );
    }
}

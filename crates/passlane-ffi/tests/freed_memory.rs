//! What a search leaves in the memory it frees.
//!
//! A search returns names and ids, and a caller reads one secret field
//! later, on request. This test holds the search to that: it runs with an
//! allocator that looks into every block as it is freed, over a vault
//! whose secret fields are marker texts, and no block freed during a
//! search of any kind may hold a marker.
//!
//! The same instrument is then pointed at core's entity lists, which
//! build whole entries, to show that it finds a marker where there is one.
//!
//! One test function: the allocator is the test binary's, and the counts
//! are meant for one thing at a time.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use passlane_core::vault::entities::{Credential, Expiry, Note, PaymentCard, Totp};
use passlane_core::vault::keepass_vault::KeepassVault;
use passlane_core::vault::vault_trait::{NoteVault, PasswordVault, PaymentVault, TotpVault};
use passlane_ffi::{ItemType, PasslaneVault};

const PASSWORD: &str = "MARKER-PASSWORD-7f3a91c2";
const CREDENTIAL_NOTE: &str = "MARKER-CREDENTIAL-NOTE-55ab";
const CARD_NUMBER: &str = "9900112233445566";
const CARD_CVV: &str = "847261905";
const LEGACY_CARD_NUMBER: &str = "9911223344556677";
const LEGACY_CARD_CVV: &str = "305918274";
const NOTE_BODY: &str = "MARKER-NOTE-BODY-c41d77e0";
/// The seed `abcdefghijklmno`, as the `otpauth://` URL carries it.
const SEED_BASE32: &str = "MFRGGZDFMZTWQ2LKNNWG23TP";
const SEED_BYTES: &str = "abcdefghijklmno";
/// A second seed, stored in lower case: `ponmlkjihgfedcb`.
const LOWER_SEED_BASE32: &str = "obxw43lmnnvgs2dhmzswiy3c";
const LOWER_SEED_BYTES: &str = "ponmlkjihgfedcb";
/// The same seed in upper case, as a read of the URL normalizes it.
const LOWER_SEED_NORMALIZED: &str = "OBXW43LMNNVGS2DHMZSWIY3C";

const MARKERS: [&str; 12] = [
    PASSWORD,
    CREDENTIAL_NOTE,
    CARD_NUMBER,
    CARD_CVV,
    LEGACY_CARD_NUMBER,
    LEGACY_CARD_CVV,
    NOTE_BODY,
    SEED_BASE32,
    SEED_BYTES,
    LOWER_SEED_BASE32,
    LOWER_SEED_BYTES,
    LOWER_SEED_NORMALIZED,
];

/// The system allocator, looking into each block before it is freed
/// while `WATCHING` is set. A block that moves when it grows is freed
/// through `dealloc` too (`realloc` is the trait's own: allocate, copy,
/// free).
///
/// Every block is handed out zeroed. An allocator gives a freed block
/// out again as it is, and its new owner need not write all of it (a
/// buffer with room to spare): what an earlier owner left there, such as
/// the vault's text while the file was parsed, would then be counted
/// against a search that never wrote it. Zeroed on the way out, a block
/// holds what its own owner put there and nothing else.
struct WatchingAllocator;

static WATCHING: AtomicBool = AtomicBool::new(false);
static FREED_WITH_MARKER: [AtomicUsize; MARKERS.len()] =
    [const { AtomicUsize::new(0) }; MARKERS.len()];
static FREED_BLOCKS: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for WatchingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if WATCHING.load(Ordering::SeqCst) {
            // Nothing in here allocates.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            FREED_BLOCKS.fetch_add(1, Ordering::SeqCst);
            for (marker, count) in MARKERS.iter().zip(&FREED_WITH_MARKER) {
                if contains(block, marker.as_bytes()) {
                    count.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: WatchingAllocator = WatchingAllocator;

fn contains(block: &[u8], marker: &[u8]) -> bool {
    block.windows(marker.len()).any(|window| window == marker)
}

/// Run `work` with the allocator watching, and return the markers found
/// in the blocks it freed, with the number of blocks freed in all.
fn markers_freed_during(work: impl FnOnce()) -> (Vec<&'static str>, usize) {
    for count in &FREED_WITH_MARKER {
        count.store(0, Ordering::SeqCst);
    }
    FREED_BLOCKS.store(0, Ordering::SeqCst);
    WATCHING.store(true, Ordering::SeqCst);
    work();
    WATCHING.store(false, Ordering::SeqCst);
    let found = MARKERS
        .iter()
        .zip(&FREED_WITH_MARKER)
        .filter(|(_, count)| count.load(Ordering::SeqCst) > 0)
        .map(|(marker, _)| *marker)
        .collect();
    (found, FREED_BLOCKS.load(Ordering::SeqCst))
}

/// A vault whose every secret field is a marker: two credentials, a
/// login that carries its one-time-password URL, two one-time-password
/// entries, a note, a card, and a card in the older note-lines format.
fn marker_vault(path: &str) {
    let mut vault = KeepassVault::new_with_challenge_factor(path, "pw", None, None).unwrap();
    vault
        .save_credentials(&vec![
            Credential::new(
                None,
                PASSWORD,
                "GitHub",
                "user@example.com",
                Some(CREDENTIAL_NOTE),
                None,
            )
            .with_url(Some("https://github.com")),
            Credential::new(None, PASSWORD, "Example", "alice", None, None),
        ])
        .unwrap();
    let totp = |label: &str, seed: &str| {
        let url = format!("otpauth://totp/{label}?secret={seed}&issuer=GitHub&digits=6");
        Totp::new(None, &url, label, "GitHub", seed, "SHA1", 30, 6, None)
    };
    vault
        .save_totp(&totp("GitHub:user@example.com", SEED_BASE32))
        .unwrap();
    vault
        .save_totp(&totp("gitlab.com:alice", LOWER_SEED_BASE32))
        .unwrap();
    vault
        .save_note(&Note::new(None, "Wifi password", NOTE_BODY, None))
        .unwrap();
    let card = |name: &str, number: &str, cvv: &str| {
        PaymentCard::new(
            None,
            name,
            "John Doe",
            number,
            cvv,
            Expiry {
                month: 12,
                year: 2030,
            },
            None,
            None,
            None,
        )
    };
    vault
        .save_payment(card("Personal", CARD_NUMBER, CARD_CVV))
        .unwrap();
    // Entries passlane does not write itself, made with what it does
    // write: a card in the older format is a note whose lines are the
    // card's fields, and a login that carries its one-time-password URL
    // is a one-time-password entry given a user name and a password.
    vault
        .save_note(&Note::new(
            None,
            "Legacy card",
            &format!(
                "Name on card: Jane\nNumber: {LEGACY_CARD_NUMBER}\nCVV: {LEGACY_CARD_CVV}\n\
                 Expiry: 01/29\nColor: \n"
            ),
            None,
        ))
        .unwrap();
    vault.save_totp(&totp("Both:bob", SEED_BASE32)).unwrap();
    let both = *vault.find_totp(Some("Both:bob"))[0].id();
    vault
        .update_credential(Credential::new(
            Some(&both),
            PASSWORD,
            "Login with code",
            "bob",
            None,
            None,
        ))
        .unwrap();
}

#[test]
fn a_search_frees_no_block_that_holds_a_secret_field() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("markers.kdbx");
    let path = path.to_str().unwrap();
    marker_vault(path);

    let vault = PasslaneVault::open(path.to_string(), "pw".to_string(), None, None, None).unwrap();
    let kinds = [
        (ItemType::Credential, 3),
        (ItemType::Payment, 2),
        (ItemType::Note, 1),
        (ItemType::Totp, 3),
    ];
    // The fixture is what it is meant to be: every kind is listed.
    for (kind, count) in kinds {
        let found = vault.search(String::new(), kind).unwrap();
        assert_eq!(found.len(), count, "{kind:?}: {found:?}");
    }

    let (found, freed) = markers_freed_during(|| {
        for (kind, _) in kinds {
            // The whole list, a query that matches and one that does not.
            for query in ["", "git", "e", "no such entry"] {
                vault.search(query.to_string(), kind).unwrap();
            }
        }
    });
    assert!(freed > 0, "the searches freed nothing that was looked at");
    assert_eq!(found, Vec::<&str>::new(), "freed with a marker in it");

    // The instrument finds the markers where whole entries are built and
    // dropped: core's entity lists of the same vault.
    let entities = KeepassVault::open("pw", path, None, None).unwrap();
    let (found, _) = markers_freed_during(|| {
        drop(entities.grep(None));
        drop(entities.find_payments());
        drop(entities.find_notes());
        drop(entities.find_totp(None));
    });
    for marker in [
        PASSWORD,
        CREDENTIAL_NOTE,
        CARD_NUMBER,
        CARD_CVV,
        LEGACY_CARD_NUMBER,
        LEGACY_CARD_CVV,
        NOTE_BODY,
        SEED_BASE32,
        LOWER_SEED_NORMALIZED,
    ] {
        assert!(found.contains(&marker), "{marker} not seen in {found:?}");
    }
}

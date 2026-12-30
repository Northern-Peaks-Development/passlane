use rustyline::completion::{Completer, Pair};
use rustyline::error::ReadlineError;
use rustyline::highlight::Highlighter;
use rustyline::hint::{Hinter, HistoryHinter};
use rustyline::validate::Validator;
use rustyline::{Config, Editor, Result as RustylineResult};
use rustyline_derive::Helper;

use chrono::{DateTime, NaiveDate, Utc};
use inquire::validator::Validation;
use inquire::{Confirm, Password, Select, Text};
use passlane_core::vault::entities::{
    Address, Credential, Expiry, ExpiryEntryError, Note, PaymentCard,
    RESERVED_CUSTOM_ATTRIBUTE_KEYS, Totp, parse_tags,
};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

use super::cancel::{self, OrCancel, Stop};
use super::path_input::{self, PathContext};

#[derive(Helper)]
struct MultilineHelper {
    hinter: HistoryHinter,
}

impl Validator for MultilineHelper {}
impl Highlighter for MultilineHelper {}

impl Hinter for MultilineHelper {
    type Hint = String;

    fn hint(&self, line: &str, pos: usize, ctx: &rustyline::Context<'_>) -> Option<String> {
        self.hinter.hint(line, pos, ctx)
    }
}

impl Completer for MultilineHelper {
    type Candidate = Pair;

    fn complete(
        &self,
        _: &str,
        pos: usize,
        _: &rustyline::Context<'_>,
    ) -> RustylineResult<(usize, Vec<Self::Candidate>)> {
        Ok((pos, vec![])) // No completion, just return an empty vector
    }
}

pub fn ask_multiline_with_initial(question: &str, default_answer: Option<&str>) -> String {
    let config = Config::builder()
        .edit_mode(rustyline::EditMode::Emacs)
        .auto_add_history(true)
        .build();
    let mut rl = Editor::with_config(config).unwrap();
    let helper = MultilineHelper {
        hinter: HistoryHinter {},
    };
    rl.set_helper(Some(helper));

    let initial_prompt = format!(
        "{}\n(Press Enter on an empty line to finish, Ctrl+D to finish editing, use \\\\n for newlines)\n> ",
        question
    );
    let continuation_prompt = "| ";

    let default = default_answer.unwrap_or("");

    let mut full_input = String::new();
    let mut is_first_line = true;

    loop {
        let prompt = if is_first_line {
            &initial_prompt
        } else {
            continuation_prompt
        };
        let readline = if is_first_line && !default.is_empty() {
            rl.readline_with_initial(prompt, (default, ""))
        } else {
            rl.readline(prompt)
        };

        match readline {
            Ok(line) => {
                if !full_input.is_empty() {
                    full_input.push('\n');
                }
                full_input.push_str(&line.replace("\\\\n", "\n"));
                is_first_line = false;
            }
            // Ctrl+C ends the command: an empty answer here would be saved
            // as the note's content.
            Err(ReadlineError::Interrupted) => cancel::stop(Stop::Interrupted),
            Err(ReadlineError::Eof) => {
                if !full_input.trim().is_empty() {
                    break;
                } else if default_answer.is_some() {
                    return default_answer.unwrap().to_string();
                } else {
                    return String::new();
                }
            }
            // Any other failure ends the command too: an empty answer
            // would be saved as the note's content.
            Err(err) => cancel::stop(Stop::Failed(err.to_string())),
        }
    }
    full_input.trim_end().to_string()
}

pub fn ask(question: &str) -> String {
    Text::new(question).prompt().or_cancel()
}

pub fn ask_with_initial(
    question: &str,
    default_answer: Option<&str>,
    help_message: Option<&str>,
) -> String {
    let mut prompt = Text::new(question);
    if let Some(default) = default_answer {
        prompt = prompt.with_default(default);
    }
    if let Some(message) = help_message {
        prompt = prompt.with_help_message(message);
    }
    prompt.prompt().or_cancel()
}

pub fn ask_with_initial_optional(
    question: &str,
    default_answer: Option<&str>,
    help_message: Option<&str>,
    optional: bool,
) -> Option<String> {
    let mut prompt = Text::new(question);
    if let Some(default) = default_answer {
        prompt = prompt.with_default(default);
    }
    if let Some(message) = help_message {
        prompt = prompt.with_help_message(message);
    }
    let result = prompt.prompt().or_cancel();
    if !optional && result.is_empty() {
        ask_with_initial_optional(question, default_answer, help_message, optional)
    } else {
        if result == "" { None } else { Some(result) }
    }
}

pub fn ask_password(question: &str, help_message: Option<&str>) -> String {
    let mut prompt = Password::new(question).without_confirmation();
    if let Some(message) = help_message {
        prompt = prompt.with_help_message(message);
    }
    prompt.prompt().or_cancel()
}

pub fn ask_new_password(question: &str) -> Option<String> {
    if ask_with_options("Do you want to change the password?", vec!["y", "n"]) == "n" {
        return None;
    }
    let prompt = Password::new(question);
    Some(prompt.prompt().or_cancel())
}

/// Ask for a payment card's expiry, the month and then the year, with
/// the card's current values as the defaults when it is being edited.
/// Each part is checked by `passlane-core` (`Expiry::entered_month`,
/// `Expiry::entered_year`: the rule of the CSV import as well), and an
/// answer it refuses is asked again with the reason under the prompt.
fn ask_card_expiry(current: Option<&Expiry>) -> Expiry {
    let month = ask_expiry_part(
        "Enter card expiration month",
        current.map(|expiry| expiry.month),
        Expiry::MONTH_FORMAT,
        Expiry::entered_month,
    );
    let year = ask_expiry_part(
        "Enter card expiration year",
        current.map(|expiry| expiry.year),
        Expiry::YEAR_FORMAT,
        Expiry::entered_year,
    );
    Expiry { month, year }
}

/// One part of a card's expiry: asked until `parse` takes the answer.
fn ask_expiry_part(
    question: &str,
    current: Option<u32>,
    format: &str,
    parse: fn(&str) -> Result<u32, ExpiryEntryError>,
) -> u32 {
    ask_checked(
        question,
        current.map(|value| value.to_string()),
        format,
        parse,
    )
}

/// A field with a rule of `passlane-core`: asked until `parse` takes the
/// answer. The validator keeps a refused answer at the prompt with the
/// reason under it; the loop is what yields the value, so an unchecked
/// answer is never used (Enter on a default the rule refuses asks again).
fn ask_checked<T, E>(
    question: &str,
    default: Option<String>,
    format: &str,
    parse: fn(&str) -> Result<T, E>,
) -> T
where
    T: 'static,
    E: std::fmt::Display + 'static,
{
    loop {
        let mut prompt = Text::new(question)
            .with_help_message(format)
            .with_validator(move |answer: &str| Ok(checked_validation(parse(answer))));
        if let Some(default) = &default {
            prompt = prompt.with_default(default);
        }
        match parse(&prompt.prompt().or_cancel()) {
            Ok(value) => return value,
            Err(reason) => eprintln!("{reason}"),
        }
    }
}

/// A checked answer as inquire's validation: the reason is the line
/// shown under the prompt.
fn checked_validation<T, E: std::fmt::Display>(parsed: Result<T, E>) -> Validation {
    match parsed {
        Ok(_) => Validation::Valid,
        Err(reason) => Validation::Invalid(reason.to_string().into()),
    }
}

/// The digit count of a one-time-password entry's codes, with the
/// entry's current count as the default when it is being edited. The
/// rule is `Totp::entered_digits` of `passlane-core`.
fn ask_totp_digits(question: &str, current: Option<u32>) -> u32 {
    ask_checked(
        question,
        current.map(|digits| digits.to_string()),
        Totp::DIGITS_FORMAT,
        Totp::entered_digits,
    )
}

/// The period of a one-time-password entry, in seconds; the rule is
/// `Totp::entered_period`.
fn ask_totp_period(question: &str, current: Option<u64>) -> u64 {
    ask_checked(
        question,
        current.map(|period| period.to_string()),
        Totp::PERIOD_FORMAT,
        Totp::entered_period,
    )
}

pub fn ask_credentials(password: &str) -> Credential {
    let title = ask("Enter title");
    let url = ask_with_initial_optional(
        "Enter URL (optional)",
        None,
        Some("Press enter to skip"),
        true,
    );
    let username = ask("Enter username");
    let note = ask_with_initial_optional(
        "Enter note (optional)",
        None,
        Some("Press enter to skip"),
        true,
    );
    let credential = Credential::new(None, password, &title, &username, note.as_deref(), None)
        .with_url(url.as_deref());
    ask_advanced_fields(credential)
}

pub(crate) fn ask_modified_credential(the_match: &Credential) -> Credential {
    let title = ask_with_initial(
        "Enter title",
        Some(the_match.title()),
        Some("Press enter and leave empty to keep the current value shown in parentheses"),
    );
    let url = ask_with_initial_optional(
        "Enter URL (optional)",
        the_match.url(),
        Some("Press enter to keep current value, or type clear to remove"),
        true,
    );
    let username = ask_with_initial(
        "Enter username",
        Some(the_match.username()),
        Some("Press enter and leave empty to keep the current value shown in parentheses"),
    );
    let password = ask_new_password("Enter new password");
    let note = ask_with_initial_optional(
        "Enter note (optional)",
        the_match.note(),
        Some("Press enter to keep current value, or type clear to remove"),
        true,
    );

    let credential = Credential::new(
        Some(the_match.uuid()),
        password.as_deref().unwrap_or(the_match.password()),
        &title,
        &username,
        edited_optional_field(note, the_match.note()).as_deref(),
        None,
    )
    .with_url(edited_optional_field(url, the_match.url()).as_deref())
    // Carry the advanced fields over so skipping the advanced step below
    // preserves them; opting in re-prompts with these as the defaults.
    .with_tags(the_match.tags())
    .with_expiry(the_match.expires(), the_match.expiry_time())
    .with_custom_attributes(the_match.custom_attributes());
    ask_advanced_fields(credential)
}

/// Interpret optional-field input during edit: an unchanged prompt keeps the
/// current value, the literal word "clear" removes it, anything else is the
/// new value.
fn edited_optional_field(input: Option<String>, current: Option<&str>) -> Option<String> {
    match input {
        None => current.map(|value| value.to_string()),
        Some(value) if value.eq_ignore_ascii_case("clear") => None,
        Some(value) => Some(value),
    }
}

/// Offer the advanced credential fields (tags, expiry date, custom
/// attributes). Skipped unless the user opts in; fields the user never sees
/// keep the values already stored on the credential.
fn ask_advanced_fields(credential: Credential) -> Credential {
    let configure =
        Confirm::new("Configure advanced fields (tags, expiry date, custom attributes)?")
            .with_default(false)
            .prompt()
            .or_cancel();
    if !configure {
        return credential;
    }
    let tags = ask_tags(Some(credential.tags()));
    let (expires, expiry_time) = ask_expiry(credential.expires(), credential.expiry_time());
    let attributes = ask_custom_attributes(Some(credential.custom_attributes()));
    credential
        .with_tags(&tags)
        .with_expiry(expires, expiry_time)
        .with_custom_attributes(&attributes)
}

fn ask_tags(current: Option<&[String]>) -> Vec<String> {
    let default = current.map(|tags| tags.join(";"));
    let input = ask_with_initial_optional(
        "Enter tags, separated by semicolons",
        default.as_deref(),
        Some("Press enter to keep current value, or type clear to remove all tags"),
        true,
    );
    match input {
        Some(text) if text.eq_ignore_ascii_case("clear") => Vec::new(),
        Some(text) => parse_tags(&text),
        None => Vec::new(),
    }
}

fn ask_expiry(
    current_expires: bool,
    current_expiry: Option<DateTime<Utc>>,
) -> (bool, Option<DateTime<Utc>>) {
    let expires = Confirm::new("Does this credential expire?")
        .with_default(current_expires)
        .prompt()
        .or_cancel();
    if !expires {
        return (false, None);
    }
    let default = current_expiry.map(|dt| dt.format("%Y-%m-%d").to_string());
    loop {
        // optional=false re-prompts on empty input when there is no default
        let input = ask_with_initial_optional(
            "Enter expiry date (YYYY-MM-DD)",
            default.as_deref(),
            Some("Press enter to keep the current value"),
            default.is_none(),
        );
        let Some(raw) = input else {
            continue;
        };
        match NaiveDate::parse_from_str(&raw, "%Y-%m-%d") {
            Ok(date) => return (true, Some(date.and_hms_opt(0, 0, 0).unwrap().and_utc())),
            Err(_) => println!("Invalid date '{}', please use the YYYY-MM-DD format", raw),
        }
    }
}

fn ask_custom_attributes(current: Option<&[(String, String)]>) -> Vec<(String, String)> {
    let mut attributes: Vec<(String, String)> =
        current.map(|attrs| attrs.to_vec()).unwrap_or_default();
    loop {
        if !attributes.is_empty() {
            println!("Custom attributes:");
            for (key, value) in &attributes {
                println!("  {} = {}", key, value);
            }
        }
        let mut options = vec!["Add attribute"];
        if !attributes.is_empty() {
            options.push("Remove attribute");
        }
        options.push("Done");
        match ask_with_options("Custom attributes", options).as_str() {
            "Add attribute" => {
                let key = ask_attribute_name(&attributes);
                let value = ask("Enter attribute value");
                attributes.push((key, value));
            }
            "Remove attribute" => {
                let keys: Vec<String> = attributes.iter().map(|(key, _)| key.clone()).collect();
                match Select::new("Which attribute should be removed?", keys).prompt() {
                    Ok(key) => attributes.retain(|(k, _)| k != &key),
                    // Esc steps back to the menu; Ctrl+C ends the command.
                    Err(inquire::InquireError::OperationCanceled) => {
                        println!("No attribute removed")
                    }
                    Err(other) => cancel::stop(other.into()),
                }
            }
            _ => return attributes,
        }
    }
}

fn ask_attribute_name(existing: &[(String, String)]) -> String {
    loop {
        let name = ask("Enter attribute name");
        let name = name.trim().to_string();
        if name.is_empty() {
            continue;
        }
        if RESERVED_CUSTOM_ATTRIBUTE_KEYS.contains(&name.as_str()) {
            println!(
                "'{}' is a reserved KeePass field name, please choose another",
                name
            );
            continue;
        }
        if existing.iter().any(|(key, _)| key == &name) {
            println!("An attribute named '{}' already exists", name);
            continue;
        }
        return name;
    }
}

pub(crate) fn ask_modified_address(address: &Address) -> Address {
    let street = ask_with_initial("Enter street", Some(address.street()), None);
    let city = ask_with_initial("Enter city", Some(address.city()), None);
    let zip = ask_with_initial("Enter ZIP code", Some(address.zip()), None);
    let country = ask_with_initial("Enter country", Some(address.country()), None);
    let state = ask_with_initial_optional(
        "Enter state",
        address.state().map(|s| s.as_str()),
        None,
        true,
    );

    Address::new(
        Some(address.id()),
        &street,
        &city,
        &country,
        state.as_deref(),
        &zip,
    )
}

pub(crate) fn ask_modified_payment_info<'a>(payment_card: &'a PaymentCard) -> PaymentCard {
    let name = ask_with_initial("Enter card name", Some(payment_card.name()), None);
    let color = ask_with_initial_optional(
        "Enter color",
        payment_card.color().map(|s| s.as_str()),
        None,
        true,
    );
    let cardholder_name = ask_with_initial(
        "Enter card holder name",
        Some(payment_card.name_on_card()),
        None,
    );
    let card_number = ask_with_initial("Enter card number", Some(payment_card.number()), None);
    // A card that was saved with a month or a year the rule refuses shows
    // it as the default, and Enter on it asks again.
    let expiry = ask_card_expiry(Some(payment_card.expiry()));
    let security_code = ask_with_initial("Enter card cvv", Some(payment_card.cvv()), None);
    println!("Billing address:");
    let address = match payment_card.billing_address() {
        Some(address) => ask_modified_address(&address),
        None => ask_address(),
    };

    PaymentCard::new(
        Some(payment_card.id()),
        &name,
        &cardholder_name,
        &card_number,
        &security_code,
        expiry,
        color.as_deref(),
        Some(&address),
        None,
    )
}

pub(crate) fn ask_modified_note<'a>(the_match: &'a Note) -> Note {
    let title = ask_with_initial("Enter title", Some(the_match.title()), None);
    let content = ask_multiline_with_initial("Enter content", Some(the_match.content()));

    Note::new(
        Some(&the_match.id()),
        &title,
        &content,
        Some(the_match.last_modified()),
    )
}

pub(crate) fn ask_modified_totp<'a>(the_match: &'a Totp) -> Totp {
    let label = ask_with_initial("Enter label", Some(the_match.label()), None);
    let issuer = ask_with_initial("Enter issuer", Some(the_match.issuer()), None);
    let secret = ask_with_initial("Secret", Some(the_match.secret()), None);
    // An entry that was saved with a count or a period the rule refuses
    // shows it as the default, and Enter on it asks again.
    let digits = ask_totp_digits("Digits:", Some(the_match.digits()));
    let period = ask_totp_period("Period:", Some(the_match.period()));
    let algorithm = ask_totp_algorithm("Algorithm:", Some(the_match.algorithm()));
    let website = ask_with_initial_optional(
        "Enter website (optional):",
        the_match.stored_website(),
        Some("Press enter to keep current value, or type clear to remove"),
        true,
    );

    Totp::new(
        Some(the_match.id()),
        &format_totp_url(&label, &secret, &issuer, period, &algorithm, digits),
        &label,
        &issuer,
        &secret,
        &algorithm,
        period,
        digits,
        None,
    )
    .with_website(edited_optional_field(website, the_match.stored_website()).as_deref())
}

fn ask_master_password_with<F: Fn(&str) -> String>(question: Option<&str>, reader: F) -> String {
    let q = question.unwrap_or("Please enter master password");
    reader(q)
}

pub fn ask_master_password(question: Option<&str>) -> String {
    ask_master_password_with(question, |q| ask_password(q, None))
}

/// The two questions a new master password is asked with: the password,
/// then the same again.
type NewPasswordQuestions = (&'static str, &'static str);

/// Changing the master password of a vault that exists ('passwd').
const CHANGED_PASSWORD_QUESTIONS: NewPasswordQuestions = (
    "Please enter new master password",
    "Retype new master password",
);

/// Setting the master password of a vault being created ('vault add',
/// 'init'): there is no old password to tell it from, so it is not "new".
const VAULT_SETUP_PASSWORD_QUESTIONS: NewPasswordQuestions =
    (VAULT_SETUP_PASSWORD_QUESTION, "Repeat master password:");

/// The master-password question of 'vault add' and 'init', the same for a
/// vault being created and one being added.
const VAULT_SETUP_PASSWORD_QUESTION: &str = "Master password:";

fn ask_new_master_password_with<F: FnMut(&str) -> String>(
    questions: NewPasswordQuestions,
    mut reader: F,
) -> String {
    let pwd1 = reader(questions.0);
    let pwd2 = reader(questions.1);
    if pwd1 != pwd2 {
        println!("Passwords do not match, please try again");
        ask_new_master_password_with(questions, reader)
    } else {
        pwd1
    }
}

pub fn ask_new_master_password() -> String {
    ask_new_master_password_with(CHANGED_PASSWORD_QUESTIONS, |q| ask_password(q, None))
}

/// Ask for the master password of a vault being created, twice.
pub fn ask_new_vault_master_password() -> String {
    ask_new_master_password_with(VAULT_SETUP_PASSWORD_QUESTIONS, |q| ask_password(q, None))
}

/// Ask for the master password of an existing vault being added.
pub fn ask_vault_master_password() -> String {
    ask_master_password(Some(VAULT_SETUP_PASSWORD_QUESTION))
}

/// The answer to a "row number from the table above" prompt that also
/// takes "all" (see [`ask_index_or_all`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowAnswer {
    /// One row of the table.
    Row(usize),
    /// Every row of the table: the answer `a`.
    All,
}

const QUITTING: &str = "Quitting";
const INVALID_INDEX: &str = "Invalid index";

/// Ask for one row of the table above. `q` quits; any other answer that
/// is not a row number, `a` included, is an invalid index.
pub fn ask_index(
    question: &str,
    max_index: i16,
    help_message: Option<&str>,
) -> Result<usize, String> {
    parse_index(&ask_with_initial(question, None, help_message), max_index)
}

/// [`ask_index`] for a prompt where "all rows" has a meaning: the answer
/// `a` is [`RowAnswer::All`]. The help message must name that answer.
pub fn ask_index_or_all(
    question: &str,
    max_index: i16,
    help_message: &str,
) -> Result<RowAnswer, String> {
    parse_index_or_all(
        &ask_with_initial(question, None, Some(help_message)),
        max_index,
    )
}

fn parse_index(answer: &str, max_index: i16) -> Result<usize, String> {
    if answer == "q" {
        return Err(String::from(QUITTING));
    }
    match answer.parse::<usize>() {
        Ok(num) if i16::try_from(num).is_ok_and(|num| num <= max_index) => Ok(num),
        _ => Err(String::from(INVALID_INDEX)),
    }
}

fn parse_index_or_all(answer: &str, max_index: i16) -> Result<RowAnswer, String> {
    if answer == "a" {
        return Ok(RowAnswer::All);
    }
    parse_index(answer, max_index).map(RowAnswer::Row)
}

/// The confirmation of the answer `a` of the delete prompt: it states
/// how many entries go, and No is the default.
pub fn ask_delete_all_listed(question: &str) -> bool {
    Confirm::new(question)
        .with_default(false)
        .with_help_message("Only the entries in the table above are deleted.")
        .prompt()
        .or_cancel()
}

/// The question after a save that failed, once its error was shown: the
/// entry that was typed is still in memory. Yes is the default.
pub fn ask_save_again() -> bool {
    Confirm::new("Try to save again?")
        .with_default(true)
        .with_help_message(
            "What you typed is kept until you answer. Connect the hardware key or have \
             your phone at hand first.",
        )
        .prompt()
        .or_cancel()
}

/// The question after the save of a delete failed, once its error was
/// shown: the entries are still in the vault. Yes is the default.
pub fn ask_save_delete_again() -> bool {
    Confirm::new("Try to save again?")
        .with_default(true)
        .with_help_message(
            "Nothing is deleted until the save goes through. Connect the hardware key or \
             have your phone at hand first.",
        )
        .prompt()
        .or_cancel()
}

/// The question of an edit whose entry was changed by another writer
/// while it was edited: the prompts showed the older version. No is the
/// default.
pub fn ask_replace_changed_entry(name: &str) -> bool {
    Confirm::new(&format!(
        "'{name}' was also changed elsewhere. Save your edit over it?"
    ))
    .with_default(false)
    .with_help_message("No keeps the entry as it is in the vault now; your edit is not saved.")
    .prompt()
    .or_cancel()
}

fn ask_address() -> Address {
    println!("Enter billing address");
    let street = ask("Enter street address");
    let city = ask("Enter city");
    let state = ask_with_initial_optional(
        "Enter state",
        None,
        Some("leave empty if not applicable"),
        true,
    );
    let zip = ask("Enter postal code");
    let country = ask("Enter country");

    Address::new(None, &street, &city, &country, state.as_deref(), &zip)
}

pub fn ask_payment_info() -> PaymentCard {
    let name = ask_with_initial("Enter card name", None, None);
    let color = ask_with_initial_optional("Enter card color", None, None, true);
    let number = ask_with_initial("Enter card number", None, None);
    let name_on_card = ask_with_initial("Enter card holder name", None, None);
    let expiry = ask_card_expiry(None);
    let cvv = ask_with_initial(
        "Enter card cvv",
        None,
        Some(
            "Card Verification Value: 3 or 4 digits that are usually located on the back of the card in the signature panel",
        ),
    );
    let address = ask_address();

    PaymentCard::new(
        None,
        &name,
        &name_on_card,
        &number,
        &cvv,
        expiry,
        color.as_deref(),
        Some(&address),
        None,
    )
}

pub(crate) fn ask_note_info() -> Note {
    let title = ask_with_initial("Enter note title", None, None);
    let content = ask_multiline_with_initial("Enter note content", None);

    Note::new(None, &title, &content, None)
}

/// Query values are percent-decoded by otpauth parsers; the label is a URL
/// path segment where ':' and '@' are legal, so those stay readable.
const TOTP_URL_QUERY: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');
/// The secret keeps '=' literal: it is base32 padding, and the vault-side
/// normalize_otp_url re-pads the raw secret substring, so encoding it as
/// %3D would make that normalization append bogus padding.
const TOTP_URL_SECRET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~')
    .remove(b'=');
const TOTP_URL_LABEL: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~')
    .remove(b':')
    .remove(b'@');

pub(crate) fn format_totp_url(
    label: &str,
    secret: &str,
    issuer: &str,
    period: u64,
    algo: &str,
    digits: u32,
) -> String {
    format!(
        "otpauth://totp/{}?secret={}&issuer={}&period={}&algorithm={}&digits={}",
        utf8_percent_encode(label, TOTP_URL_LABEL),
        utf8_percent_encode(secret, TOTP_URL_SECRET),
        utf8_percent_encode(issuer, TOTP_URL_QUERY),
        period,
        algo,
        digits
    )
}

pub(crate) fn ask_totp_info() -> Totp {
    let label = ask_with_initial(
        "Enter label, typically formatted like <issuer:username>:",
        None,
        None,
    );

    let issuer = ask_with_initial("Enter issuer:", None, None);
    let website = ask_with_initial_optional(
        "Enter website (optional):",
        None,
        Some("The site the codes are for, such as https://github.com. Press enter to skip"),
        true,
    );
    let secret = ask_with_initial(
        "Enter secret, or leave empty to keep the current secret:",
        None,
        None,
    );

    println!(
        "Add TOTP using settings settings (number of digits: 6, algo: SHA1, period: 30 seconds), or proceed to specify algorithm and other details (y/n)?"
    );
    let proceed = ask_with_initial(
        "Press y (yes) to add with defaults, n (no) to specify details.",
        Some("y"),
        None,
    );

    if proceed.to_lowercase() == "n" || proceed.to_lowercase() == "no" {
        let digits = ask_totp_digits("Enter number of digits:", None);
        let period = ask_totp_period("Enter period:", None);
        let algorithm = ask_totp_algorithm("Enter algorithm:", None);

        Totp::new(
            None,
            &format_totp_url(&label, &secret, &issuer, period, &algorithm, digits),
            &label,
            &issuer,
            &secret,
            &algorithm,
            period,
            digits,
            None,
        )
        .with_website(website.as_deref())
    } else {
        Totp::new(
            None,
            &format_totp_url(&label, &secret, &issuer, 30, "SHA1", 6),
            &label,
            &issuer,
            &secret,
            "SHA1",
            30,
            6,
            None,
        )
        .with_website(website.as_deref())
    }
}

/// The algorithm of a one-time-password entry, with `SHA1` or the
/// entry's current algorithm as the default; the rule is
/// `Totp::entered_algorithm`, which also gives the answer the case an
/// otpauth URL names it in.
fn ask_totp_algorithm(question: &str, current: Option<&str>) -> String {
    ask_checked(
        question,
        Some(current.unwrap_or("SHA1").to_string()),
        Totp::ALGORITHM_FORMAT,
        Totp::entered_algorithm,
    )
}

/// The question both location prompts of 'vault add' and 'init' ask: where
/// the new vault goes, or where the existing one is.
const LOCATION_QUESTION: &str = "Location:";

/// The help line under the location prompt of a new vault named `vault_name`.
fn new_location_help(vault_name: &str) -> String {
    format!(
        "A file path, or a folder to put {vault_name}.kdbx in. A synced folder (iCloud Drive, \
         Dropbox) makes the vault available on your phone."
    )
}

/// Ask for a path until `resolve` accepts the answer.
///
/// `resolve` is one of the `path_input` functions: it parses the answer
/// (quotes, backslash escapes, `~`, relative paths) and checks it for this
/// prompt. As inquire's validator it shows its message under the prompt
/// and keeps what was typed for editing; as the formatter it shows the
/// resolved path as the answer.
///
/// The default answer goes through the validator like a typed one: a file
/// already at the proposed location is reported under the prompt. The
/// answer is resolved once more after the prompt returns, which is what
/// yields the value; should that ever fail, the message is printed and the
/// prompt asked again — an unchecked answer is never used.
fn ask_path_until_valid<T: 'static>(
    question: &str,
    default_answer: Option<&str>,
    help_message: Option<&str>,
    resolve: impl Fn(&str) -> Result<T, String> + Clone + 'static,
    show: fn(&T) -> String,
) -> T {
    let validator = {
        let resolve = resolve.clone();
        move |answer: &str| path_validation(resolve(answer))
    };
    let formatter = |answer: &str| match resolve(answer) {
        Ok(value) => show(&value),
        Err(_) => answer.to_string(),
    };
    loop {
        let mut prompt = Text::new(question)
            .with_validator(validator.clone())
            .with_formatter(&formatter);
        if let Some(default) = default_answer {
            prompt = prompt.with_default(default);
        }
        if let Some(message) = help_message {
            prompt = prompt.with_help_message(message);
        }
        match resolve(&prompt.prompt().or_cancel()) {
            Ok(value) => return value,
            Err(message) => eprintln!("{}", message),
        }
    }
}

/// A `path_input` result as inquire's validation: the error is the line
/// shown under the prompt.
fn path_validation<T>(resolved: Result<T, String>) -> Result<Validation, inquire::CustomUserError> {
    Ok(match resolved {
        Ok(_) => Validation::Valid,
        Err(message) => Validation::Invalid(message.into()),
    })
}

/// Ask where the new vault `vault_name` is created. The answer is a file
/// that does not exist yet in a folder that does; a folder answer means
/// `<folder>/<vault_name>.kdbx`.
pub fn ask_vault_path(current_path: &str, vault_name: &str) -> String {
    let context = PathContext::current();
    let vault_name = vault_name.to_string();
    let help = new_location_help(&vault_name);
    ask_path_until_valid(
        LOCATION_QUESTION,
        Some(current_path),
        Some(&help),
        move |answer| path_input::new_vault_location(answer, &vault_name, &context),
        String::clone,
    )
}

/// Ask for the file of a vault that already exists.
pub fn ask_existing_path() -> String {
    let context = PathContext::current();
    ask_path_until_valid(
        LOCATION_QUESTION,
        None,
        Some("The .kdbx file to add."),
        move |answer| path_input::existing_vault_location(answer, &context),
        String::clone,
    )
}

/// Ask for the keyfile. An empty or whitespace-only answer means no
/// keyfile; any other answer must name an existing file.
pub fn ask_keyfile_path(current_path: Option<&str>) -> Option<String> {
    let context = PathContext::current();
    ask_path_until_valid(
        "Keyfile (optional):",
        current_path,
        Some(
            "Leave empty for no keyfile. A keyfile is a second secret stored as a file; create one with KeePassXC.",
        ),
        move |answer| path_input::keyfile_location(answer, &context),
        |keyfile| keyfile.clone().unwrap_or_default(),
    )
}

pub fn newline() {
    println!();
}

/// Ask whether the master password goes into the keychain now.
/// `unlock_command` is the command that does it later, for this vault:
/// with `--vault` when the vault is not the active one.
pub fn ask_store_master_password(unlock_command: &str) -> bool {
    Confirm::new("Store the master password in the keychain?")
        .with_help_message(&store_later_help(unlock_command))
        .with_default(true)
        .prompt()
        .or_cancel()
}

fn store_later_help(unlock_command: &str) -> String {
    format!("You can do this later with '{unlock_command}'.")
}

pub fn ask_vault_name() -> String {
    ask_with_initial(
        "Name:",
        Some("default"),
        Some("A short name like 'personal' or 'work'. You pick the vault with --vault <name>."),
    )
}

/// The second factor chosen for a vault at setup (passlane#85): the
/// phone-held key — the lead choice when creating a vault, since a
/// phone is the factor nearly everyone has — a hardware key, or none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondFactor {
    Phone,
    HardwareKey,
    None,
}

/// The option label of a factor, the same in both second-factor questions.
impl std::fmt::Display for SecondFactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SecondFactor::Phone => "Phone",
            SecondFactor::HardwareKey => "Hardware key",
            SecondFactor::None => "None",
        })
    }
}

/// The second-factor choices offered when creating a vault, phone
/// first (a `Select` defaults to its first option, so the phone is the
/// default answer), the hardware key as the alternative, and no second
/// factor still available.
///
/// The options are the factors themselves, shown through their `Display`
/// labels: the answer is the option at the chosen position, so no label
/// text is matched and a reworded label cannot break the mapping.
const NEW_VAULT_FACTORS: [SecondFactor; 3] = [
    SecondFactor::Phone,
    SecondFactor::HardwareKey,
    SecondFactor::None,
];

/// The choices for the second-factor question an existing vault is
/// added with: a fact about the vault, not a preference — which
/// factor it already requires, from wherever it was protected. `None`
/// leads (the common vault).
const EXISTING_VAULT_FACTORS: [SecondFactor; 3] = [
    SecondFactor::None,
    SecondFactor::Phone,
    SecondFactor::HardwareKey,
];

/// Ask which second factor a new vault gets. The phone is offered
/// first — the default — and adding it runs inline: the phone is
/// paired when none is, then creates the key during setup.
pub fn ask_second_factor() -> SecondFactor {
    Select::new("Second factor:", NEW_VAULT_FACTORS.to_vec())
        .with_help_message(
            "Phone: your phone approves every open and save. Hardware key: a YubiKey you touch \
             on every open and save.",
        )
        .prompt()
        .or_cancel()
}

/// Ask which second factor a vault being *added* — not created —
/// already requires. Answering `Phone` records the factor, so unlocks
/// ask the phone for approvals instead of failing with a misleading
/// wrong-password error.
pub fn ask_existing_vault_second_factor() -> SecondFactor {
    Select::new(
        "Second factor this vault opens with:",
        EXISTING_VAULT_FACTORS.to_vec(),
    )
    .with_help_message("What the vault was protected with when it was created.")
    .prompt()
    .or_cancel()
}

pub fn ask_make_vault_active(name: &str) -> bool {
    Confirm::new(&format!("Make '{}' the active vault?", name))
        .with_default(true)
        .prompt()
        .or_cancel()
}

pub fn ask_remove_vault(name: &str) -> bool {
    Confirm::new(&format!(
        "Remove vault '{}' from passlane? The vault file itself is not deleted.",
        name
    ))
    .with_default(false)
    .prompt()
    .or_cancel()
}

pub fn ask_open_existing_vault() -> bool {
    Select::new(
        "Create a new vault or add an existing one?",
        vec!["New", "Existing"],
    )
    .prompt()
    .or_cancel()
        == "Existing"
}

pub fn ask_with_options(question: &str, options: Vec<&str>) -> String {
    Select::new(question, options)
        .prompt()
        .or_cancel()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn a_row_number_within_the_table_is_the_answer() {
        assert_eq!(parse_index("0", 2), Ok(0));
        assert_eq!(parse_index("2", 2), Ok(2));
        assert_eq!(parse_index_or_all("1", 2), Ok(RowAnswer::Row(1)));
    }

    #[test]
    fn q_quits_and_anything_else_is_an_invalid_index() {
        assert_eq!(parse_index("q", 2), Err("Quitting".to_string()));
        assert_eq!(parse_index_or_all("q", 2), Err("Quitting".to_string()));
        for answer in ["3", "-1", "", "x", "all", "A", " 1", "99999999999"] {
            assert_eq!(
                parse_index(answer, 2),
                Err("Invalid index".to_string()),
                "{answer:?}"
            );
            assert_eq!(
                parse_index_or_all(answer, 2),
                Err("Invalid index".to_string()),
                "{answer:?}"
            );
        }
    }

    /// 'a' means "all" only where the prompt offers it (passlane#151):
    /// to 'show' and 'edit' it is any other text.
    #[test]
    fn a_is_all_only_for_the_prompt_that_offers_it() {
        assert_eq!(parse_index_or_all("a", 2), Ok(RowAnswer::All));
        assert_eq!(parse_index("a", 2), Err("Invalid index".to_string()));
    }

    #[test]
    fn a_path_error_is_the_line_shown_under_the_prompt() {
        use inquire::validator::ErrorMessage;

        assert!(matches!(
            path_validation(Ok::<_, String>("/vaults/a.kdbx")),
            Ok(Validation::Valid)
        ));
        match path_validation(Err::<String, _>("There is no file at '/x'.".to_string())) {
            Ok(Validation::Invalid(ErrorMessage::Custom(message))) => {
                assert_eq!(message, "There is no file at '/x'.")
            }
            other => panic!("expected an invalid answer, got {other:?}"),
        }
    }

    /// The prompts of `add -p` and `edit -p` keep an answer the core rule
    /// refuses, with the rule's own sentence under the prompt.
    #[test]
    fn a_refused_expiry_part_is_the_line_shown_under_the_prompt() {
        use inquire::validator::ErrorMessage;

        let shown = |parsed| match checked_validation(parsed) {
            Validation::Valid => None,
            Validation::Invalid(ErrorMessage::Custom(message)) => Some(message),
            other => panic!("unexpected validation {other:?}"),
        };
        assert_eq!(shown(Expiry::entered_month("4")), None);
        assert_eq!(shown(Expiry::entered_year("2030")), None);
        for month in ["0", "13", "", "x"] {
            assert_eq!(
                shown(Expiry::entered_month(month)).as_deref(),
                Some("The month is a number from 1 to 12."),
                "{month:?}"
            );
        }
        for year in ["30", "20301", "", "x"] {
            assert_eq!(
                shown(Expiry::entered_year(year)).as_deref(),
                Some("The year has four digits, such as 2030."),
                "{year:?}"
            );
        }
    }

    /// The lines `add -o` and `edit -o` show under a refused digit count
    /// or period name the value and what is allowed; an answer the rule
    /// takes shows nothing.
    #[test]
    fn a_refused_totp_period_or_digit_count_is_shown_with_the_value_and_the_range() {
        fn shown<T>(
            parsed: Result<T, passlane_core::vault::entities::TotpEntryError>,
        ) -> Option<String> {
            match checked_validation(parsed) {
                Validation::Valid => None,
                Validation::Invalid(inquire::validator::ErrorMessage::Custom(message)) => {
                    Some(message)
                }
                other => panic!("unexpected validation {other:?}"),
            }
        }
        for answer in ["1", "6", "10", " 8 "] {
            assert_eq!(shown(Totp::entered_digits(answer)), None, "{answer:?}");
        }
        for answer in ["1", "30", "60"] {
            assert_eq!(shown(Totp::entered_period(answer)), None, "{answer:?}");
        }
        assert_eq!(
            shown(Totp::entered_digits("11")).as_deref(),
            Some("A code cannot have 11 digits: it has 1 to 10. The usual number is 6.")
        );
        assert_eq!(
            shown(Totp::entered_digits("0")).as_deref(),
            Some("A code cannot have 0 digits: it has 1 to 10. The usual number is 6.")
        );
        assert_eq!(
            shown(Totp::entered_period("0")).as_deref(),
            Some(
                "A period of 0 seconds gives no code: the period is 1 second or more. \
                 The usual period is 30."
            )
        );
        assert_eq!(shown(Totp::entered_algorithm("sha256")), None);
        assert_eq!(
            shown(Totp::entered_algorithm("MD5")).as_deref(),
            Some(
                "'MD5' is not one of the algorithms SHA1, SHA256 and SHA512. \
                 The usual one is SHA1."
            )
        );
        assert_eq!(
            shown(Totp::entered_period("soon")).as_deref(),
            Some(
                "'soon' is not a period: it is a whole number of seconds, 1 or more. \
                 The usual period is 30."
            )
        );
    }

    #[test]
    fn totp_url_preserves_algorithm() {
        use keepass_ng::db::TOTP;
        use std::str::FromStr;

        let url = format_totp_url("GitHub:user", "JBSWY3DPEHPK3PXP", "GitHub", 30, "SHA256", 8);
        let totp = TOTP::from_str(&url).expect("generated otpauth URL must parse");
        assert_eq!(totp.algorithm.to_string(), "SHA256");
        assert_eq!(totp.issuer.as_deref(), Some("GitHub"));
        assert_eq!(totp.period, 30);
        assert_eq!(totp.digits, 8);
    }

    /// What is typed or imported is what a vault gives back, however often
    /// the entry is saved from what was read.
    #[test]
    fn totp_label_and_issuer_survive_the_vault() {
        use passlane_core::vault::keepass_vault::KeepassVault;
        use passlane_core::vault::summary::EntryKind;
        use passlane_core::vault::vault_trait::TotpVault;

        const SECRET: &str = "JBSWY3DPEHPK3PXP";
        let entry = |id: Option<&uuid::Uuid>, label: &str, issuer: &str| {
            let url = format_totp_url(label, SECRET, issuer, 30, "SHA1", 6);
            Totp::new(id, &url, label, issuer, SECRET, "SHA1", 30, 6, None)
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("labels.kdbx");
        let mut vault =
            KeepassVault::new(path.to_str().unwrap(), "labels-password", None, None).unwrap();
        for (label, issuer) in [
            ("Example Mail", "Example Inc"),
            ("Example Mail:alice smith", "Example: Mail"),
            ("100%", "50% off"),
            ("100%25", "a%20b"),
            ("Käyttäjä:Åsa", "Yhtiö Ä"),
        ] {
            vault.save_totp(&entry(None, label, issuer)).unwrap();
            for _ in 0..2 {
                let read = vault.find_totp(None).remove(0);
                assert_eq!(read.label(), label);
                assert_eq!(read.issuer(), issuer);
                assert_eq!(vault.summaries(EntryKind::Totp, None)[0].title, label);
                assert_eq!(vault.find_totp(Some(label)).len(), 1, "{label}");
                // An edit that keeps every answer.
                let kept = entry(Some(read.id()), read.label(), read.issuer());
                assert_eq!(kept.url(), read.url());
                vault.update_totp(kept).unwrap();
            }
            let id = *vault.find_totp(None)[0].id();
            vault.delete_totp(&id).unwrap();
        }
    }

    #[test]
    fn totp_url_percent_encodes_components() {
        use keepass_ng::db::TOTP;
        use std::str::FromStr;

        let url = format_totp_url(
            "My Service:user@example.com",
            "GEZDGNBVGY======",
            "Foo & Bar Inc",
            60,
            "SHA512",
            6,
        );
        // '&', '=' and spaces must not corrupt the query string.
        let totp = TOTP::from_str(&url).expect("generated otpauth URL must parse");
        assert_eq!(totp.issuer.as_deref(), Some("Foo & Bar Inc"));
        assert_eq!(totp.algorithm.to_string(), "SHA512");
        assert_eq!(totp.period, 60);
        assert!(url.starts_with("otpauth://totp/My%20Service:user@example.com?"));
        // Base32 padding must stay literal so vault-side secret
        // normalization sees real '=' characters, not %3D.
        assert!(url.contains("secret=GEZDGNBVGY======"));
    }

    #[test]
    fn test_ask_master_password_prompts_once() {
        let count = Cell::new(0u32);
        let result = ask_master_password_with(None, |_q| {
            count.set(count.get() + 1);
            "secret".to_string()
        });
        assert_eq!(count.get(), 1);
        assert_eq!(result, "secret");
    }

    #[test]
    fn test_ask_new_master_password_prompts_twice_on_match() {
        let count = Cell::new(0u32);
        let result = ask_new_master_password_with(CHANGED_PASSWORD_QUESTIONS, |_q| {
            count.set(count.get() + 1);
            "matching".to_string()
        });
        assert_eq!(count.get(), 2);
        assert_eq!(result, "matching");
    }

    #[test]
    fn creation_leads_with_the_phone_as_the_second_factor() {
        // A Select's first option is its default, so the phone being
        // first is the phone being the offered answer (passlane#85).
        assert_eq!(
            NEW_VAULT_FACTORS,
            [
                SecondFactor::Phone,
                SecondFactor::HardwareKey,
                SecondFactor::None
            ]
        );
    }

    #[test]
    fn adding_an_existing_vault_defaults_to_no_factor() {
        assert_eq!(
            EXISTING_VAULT_FACTORS,
            [
                SecondFactor::None,
                SecondFactor::Phone,
                SecondFactor::HardwareKey
            ]
        );
    }

    #[test]
    fn both_factor_questions_show_the_same_three_labels() {
        let labels = |factors: &[SecondFactor]| {
            let mut labels: Vec<String> = factors.iter().map(|f| f.to_string()).collect();
            labels.sort();
            labels
        };
        assert_eq!(
            labels(&NEW_VAULT_FACTORS),
            ["Hardware key", "None", "Phone"]
        );
        assert_eq!(labels(&NEW_VAULT_FACTORS), labels(&EXISTING_VAULT_FACTORS));
    }

    #[test]
    fn a_new_vault_asks_for_its_master_password_and_a_repeat() {
        let asked = std::cell::RefCell::new(Vec::new());
        let password = ask_new_master_password_with(VAULT_SETUP_PASSWORD_QUESTIONS, |q| {
            asked.borrow_mut().push(q.to_string());
            "pw".to_string()
        });
        assert_eq!(password, "pw");
        assert_eq!(
            *asked.borrow(),
            ["Master password:", "Repeat master password:"]
        );
    }

    #[test]
    fn changing_a_password_still_asks_for_a_new_one() {
        // 'passwd' is not part of the vault setup flow: its questions stay.
        let asked = std::cell::RefCell::new(Vec::new());
        ask_new_master_password_with(CHANGED_PASSWORD_QUESTIONS, |q| {
            asked.borrow_mut().push(q.to_string());
            "pw".to_string()
        });
        assert_eq!(
            *asked.borrow(),
            [
                "Please enter new master password",
                "Retype new master password"
            ]
        );
    }

    #[test]
    fn the_keychain_help_names_the_command_it_was_given() {
        assert_eq!(
            store_later_help("passlane --vault work unlock"),
            "You can do this later with 'passlane --vault work unlock'."
        );
    }

    #[test]
    fn the_location_help_names_the_file_a_folder_answer_gives() {
        let help = new_location_help("work");
        assert!(help.contains("a folder to put work.kdbx in"), "{help}");
        assert!(!help.contains("  "), "no run of spaces: {help}");
    }

    #[test]
    fn test_ask_new_master_password_retries_on_mismatch() {
        let count = Cell::new(0u32);
        let result = ask_new_master_password_with(CHANGED_PASSWORD_QUESTIONS, |_q| {
            let n = count.get();
            count.set(n + 1);
            match n {
                0 => "first".to_string(),
                1 => "second".to_string(),
                _ => "correct".to_string(),
            }
        });
        assert_eq!(count.get(), 4);
        assert_eq!(result, "correct");
    }
}

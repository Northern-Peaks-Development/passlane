//! Reading one long pasted line at the terminal without echoing it
//! (passlane#100).
//!
//! The approval ceremonies paste opaque blobs of several hundred
//! characters — an approval response, a pairing response, an enrollment
//! blob. A line editor that redraws its prompt per keystroke cannot keep
//! up with input that wraps over several terminal rows: `inquire::Text`
//! left one partial copy of the paste behind per character. Nobody edits
//! such a blob by hand, and nobody reads it, so it is read here the way a
//! password is: the terminal's echo is off, nothing of the paste is ever
//! written to the screen — at any width, whatever its length — and one
//! line confirms what arrived. That also keeps the blob out of the
//! terminal's scrollback.
//!
//! The terminal is taken out of canonical mode for the read: the kernel's
//! canonical line buffer is bounded (1024 bytes on macOS), and a longer
//! paste would be cut short there.
//!
//! A paste may hold line breaks (passlane#109): a recovery secret copied
//! from a sheet that lays it out on two lines, a wrapped blob. Read line
//! by line, the first line would be taken as the whole answer and the
//! rest would spill into whatever reads the terminal next — the
//! master-password prompt, or the shell. Two things keep a paste whole:
//!
//! 1. The terminal is asked for *bracketed paste* for the length of the
//!    read, so a paste arrives between `ESC [ 200 ~` and `ESC [ 201 ~`.
//!    Between the markers a line break is where the text was wrapped,
//!    never Enter: it is dropped, and the paste ends the line only when
//!    it ends with a line break itself (a copied trailing newline submits
//!    as it always did); otherwise Enter does.
//! 2. A terminal that does not send the markers gives no such boundary.
//!    There, a prompt that knows what an unfinished answer looks like
//!    (see [`read_pasted_secret`]) keeps reading past a line break while
//!    the answer is unfinished and more input is already waiting — a
//!    paste delivers its lines at once, a person does not.

// The line reader below is driven by the Unix terminal code only. On
// other platforms the prompts read a plain line, and nothing but this
// file's tests uses the reader, so a build without tests would call it
// dead there.
#![cfg_attr(not(unix), allow(dead_code))]

use zeroize::Zeroizing;

/// What one input byte did to the line being read.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    Continue,
    /// A line break outside a bracketed paste: Enter — or, on a
    /// terminal that does not mark its pastes, a break inside one. The
    /// only ending the reader may take back (see [`read_line_from`]).
    LineBreak,
    /// The line is over for certain: a marked paste that ended with a
    /// line break, or Ctrl+D.
    Done,
    Cancelled,
}

/// Where the reader is inside a terminal escape sequence. Sequences are
/// dropped whole: arrow keys, and the bracketed-paste markers
/// (`ESC [ 200 ~` … `ESC [ 201 ~`) of a terminal that has the mode on.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Escape {
    None,
    /// Just saw ESC.
    Started,
    /// Inside `ESC [ …`, until its final byte.
    Csi,
    /// After `ESC O`: one more byte follows.
    Ss3,
}

/// The line as it accumulates, byte by byte — the whole input handling,
/// separate from the terminal so it is testable without one.
struct PastedLine {
    bytes: Zeroizing<Vec<u8>>,
    escape: Escape,
    /// The parameter bytes of the CSI sequence being read: enough to
    /// tell the bracketed-paste markers from every other sequence.
    csi: CsiParams,
    /// Between the bracketed-paste markers (passlane#109): a line break
    /// in here is part of the paste, not Enter.
    in_paste: bool,
    /// The paste's last character so far was a line break — the copied
    /// trailing newline that submits the line when the paste ends.
    paste_ends_with_break: bool,
    /// A bracketed-paste marker arrived: this terminal marks its
    /// pastes, so a line break outside the marks is Enter and nothing
    /// else.
    pastes_are_marked: bool,
}

/// The parameter bytes of a CSI sequence, as far as they matter here:
/// `200` and `201` are three bytes, and anything longer is neither.
#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
struct CsiParams {
    bytes: [u8; 3],
    len: usize,
}

impl CsiParams {
    fn push(&mut self, byte: u8) {
        if self.len < self.bytes.len() {
            self.bytes[self.len] = byte;
        }
        // Counted past the buffer, so a longer sequence never compares
        // equal to a marker it merely starts with.
        self.len += 1;
    }

    fn is(&self, params: &[u8; 3]) -> bool {
        self.len == params.len() && &self.bytes == params
    }
}

impl PastedLine {
    fn new() -> Self {
        Self {
            bytes: Zeroizing::new(Vec::new()),
            escape: Escape::None,
            csi: CsiParams::default(),
            in_paste: false,
            paste_ends_with_break: false,
            pastes_are_marked: false,
        }
    }

    /// The final byte of a CSI sequence: the bracketed-paste markers
    /// open and close a paste, every other sequence is dropped.
    fn end_csi(&mut self, last: u8) -> Step {
        let params = std::mem::take(&mut self.csi);
        if last != b'~' {
            return Step::Continue;
        }
        if params.is(b"200") {
            self.pastes_are_marked = true;
            self.in_paste = true;
            self.paste_ends_with_break = false;
        } else if params.is(b"201") && self.in_paste {
            self.in_paste = false;
            // A paste that ends with a line break submits the line, as
            // a copied trailing newline always did.
            if std::mem::take(&mut self.paste_ends_with_break) {
                return Step::Done;
            }
        }
        Step::Continue
    }

    /// What has been read so far, for a look at whether it is finished.
    /// Not valid UTF-8 (yet) reads as empty: nothing to judge.
    fn so_far(&self) -> &str {
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }

    fn feed(&mut self, byte: u8) -> Step {
        // Enter and Ctrl+C always mean what they say: neither is ever
        // part of an escape sequence, so one that follows a lone Escape
        // keypress or a cut-off sequence ends that sequence instead of
        // being swallowed by it — the prompt must never be left waiting
        // on a line the person has ended, or refuse to cancel.
        if matches!(byte, b'\n' | b'\r' | 0x03) {
            self.escape = Escape::None;
        }
        match self.escape {
            Escape::Started => {
                self.escape = match byte {
                    b'[' => {
                        self.csi = CsiParams::default();
                        Escape::Csi
                    }
                    b'O' => Escape::Ss3,
                    _ => Escape::None,
                };
                return Step::Continue;
            }
            Escape::Csi => {
                if (0x40..=0x7e).contains(&byte) {
                    self.escape = Escape::None;
                    return self.end_csi(byte);
                }
                self.csi.push(byte);
                return Step::Continue;
            }
            Escape::Ss3 => {
                self.escape = Escape::None;
                return Step::Continue;
            }
            Escape::None => {}
        }
        match byte {
            // Inside a bracketed paste a line break is where the pasted
            // text was wrapped, not Enter (passlane#109): dropped, and
            // remembered in case it is the paste's last character.
            b'\n' | b'\r' if self.in_paste => {
                self.paste_ends_with_break = true;
                Step::Continue
            }
            // This terminal marks its pastes, and this break is outside
            // the marks: it is Enter.
            b'\n' | b'\r' if self.pastes_are_marked => Step::Done,
            b'\n' | b'\r' => Step::LineBreak,
            // Ctrl+C: echo and signals are off, so it arrives as a byte.
            0x03 => Step::Cancelled,
            // Ctrl+D: end of input — a cancel on an empty line.
            0x04 if self.bytes.is_empty() => Step::Cancelled,
            0x04 => Step::Done,
            0x1b => {
                self.escape = Escape::Started;
                Step::Continue
            }
            // Backspace: one whole character, not one byte of it.
            0x7f | 0x08 => {
                while let Some(removed) = self.bytes.pop() {
                    if removed & 0xc0 != 0x80 {
                        break;
                    }
                }
                Step::Continue
            }
            // Ctrl+U: start over.
            0x15 => {
                self.clear();
                Step::Continue
            }
            // Any other control character is not part of a blob.
            byte if byte < 0x20 => Step::Continue,
            byte => {
                // Blanks after a paste's last line break leave it the
                // last thing of substance.
                if byte != b' ' {
                    self.paste_ends_with_break = false;
                }
                self.bytes.push(byte);
                Step::Continue
            }
        }
    }

    /// Drop what was read so far, scrubbing it: a paste is secret
    /// material until recognized otherwise.
    fn clear(&mut self) {
        use zeroize::Zeroize;
        // `Vec::zeroize` scrubs and empties; the explicit clear states
        // the part the next paste depends on.
        self.bytes.zeroize();
        self.bytes.clear();
    }

    /// The line read: trimmed, `None` when nothing but whitespace came.
    fn finish(self) -> Option<String> {
        let text = Zeroizing::new(String::from_utf8_lossy(&self.bytes).into_owned());
        let trimmed = text.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    }
}

/// Where the bytes come from: a reader that can also say whether more
/// input is already there, which is what tells the next line of a paste
/// from a line somebody has yet to type.
trait Input: std::io::Read {
    /// Whether more input is waiting to be read, or arrives within the
    /// moment a paste takes to be delivered.
    fn more_is_waiting(&mut self) -> bool;

    /// The next byte, if one is waiting at this very instant — no
    /// grace: the second byte of a line break arrives with the first.
    fn next_if_waiting(&mut self) -> Option<u8>;

    /// Throw away, unread, the input that is waiting at this instant.
    fn discard_waiting(&mut self);
}

/// A byte slice, for the tests: what is left of it is what is waiting.
#[cfg(test)]
impl Input for &[u8] {
    fn more_is_waiting(&mut self) -> bool {
        !self.is_empty()
    }

    fn next_if_waiting(&mut self) -> Option<u8> {
        let (first, rest) = self.split_first()?;
        *self = rest;
        Some(*first)
    }

    fn discard_waiting(&mut self) {
        *self = &[];
    }
}

/// Never unfinished: a line ends at its first line break outside a
/// bracketed paste.
fn never_unfinished(_: &str) -> bool {
    false
}

/// Read one line from `input`, a byte at a time so nothing past the
/// line's end is consumed (what follows belongs to the next prompt).
/// `None` when it was cancelled — Ctrl+C, end of input, a read error —
/// or empty.
///
/// `unfinished` is the prompt's knowledge of its own answer, for pastes
/// that arrive without bracketed-paste markers (passlane#109): when the
/// line ends on an answer that `unfinished` says is only a beginning,
/// and more input is already waiting, the line break was inside a paste
/// — it is dropped and the read goes on. An answer that is finished, or
/// that nothing follows, ends the line as ever.
///
/// A paste whose line breaks are two bytes each (CR LF; the terminal
/// hands both over as line feeds) ends with such a pair too, and the
/// answer is finished at its first byte. The second would be an empty
/// answer to the next prompt, so it is taken with the first — but a
/// terminal cannot be peeked at, and a byte once read cannot be put
/// back, so that byte is read only on evidence: the read went through a
/// two-byte break earlier in this same paste, and a byte is waiting at
/// that very instant. Nothing else is ever read past the end of the
/// answer: behind a one-line answer, or a paste with one-byte breaks,
/// what is waiting stays for the next prompt — a password sent ahead by
/// a script included.
///
/// Only a line break on a terminal that has sent no paste marker is
/// second-guessed this way. Where pastes are marked the boundary is
/// known: a marked paste that submits, an Enter after one, Ctrl+D and
/// the end of input all end the line whatever is waiting, so input
/// queued for the next prompt is never drawn in behind them.
fn read_line_from(input: &mut impl Input, unfinished: &dyn Fn(&str) -> bool) -> Option<String> {
    let mut line = PastedLine::new();
    let mut byte = [0u8; 1];
    // The step before this one was a line break that was read through,
    // and — once that has been followed by another at once — the paste
    // is known to break its lines with two bytes.
    let mut after_break = false;
    let mut two_byte_breaks = false;
    loop {
        match input.read(&mut byte) {
            // End of input ends the line like Ctrl+D does.
            Ok(0) => return line.finish(),
            Ok(_) => match line.feed(byte[0]) {
                Step::Continue => after_break = false,
                Step::Done => return line.finish(),
                Step::LineBreak => {
                    // The line break was not kept, so going on needs
                    // nothing undone.
                    if unfinished(line.so_far()) && input.more_is_waiting() {
                        two_byte_breaks |= after_break;
                        after_break = true;
                    } else {
                        // The other half of this last line break, on
                        // the evidence above. Whatever the byte is, it
                        // is not kept.
                        if two_byte_breaks && !after_break {
                            let _ = input.next_if_waiting();
                        }
                        return line.finish();
                    }
                }
                Step::Cancelled => {
                    // Ctrl+C discards what is waiting, as the terminal
                    // itself does for an interrupt: with signals off
                    // for the read, that is left to the reader. What
                    // waits behind a Ctrl+C is the rest of a paste —
                    // secret material — and it must not be there, to
                    // be echoed or run, when the shell gets the
                    // terminal back. Ctrl+D on an empty line is an
                    // end of input, not an interrupt: nothing is lost.
                    if byte[0] == 0x03 {
                        input.discard_waiting();
                    }
                    return None;
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
}

/// The confirmation shown in place of the paste: the count lets a
/// truncated paste be noticed. It does not name what was pasted — the
/// caller has not looked yet, and a prompt for a response is also where
/// request links and sheet secrets land (passlane#88, #92).
fn confirmation(line: &str) -> String {
    format!("Received {} characters.", line.chars().count())
}

/// The prompt line: says that the input stays invisible, so a paste that
/// shows nothing is not taken for one that did not land.
fn prompt_line(prompt: &str) -> String {
    format!("> {prompt} [input is not shown]: ")
}

#[cfg(unix)]
mod terminal {
    use std::io::Read;
    use std::os::fd::AsRawFd;

    /// Stdin with echo, canonical line assembly and signal keys off;
    /// the previous settings are restored when this is dropped.
    pub(super) struct SilentStdin {
        fd: i32,
        saved: libc::termios,
    }

    /// Asks the terminal to mark pastes (`ESC [ 200 ~` … `ESC [ 201 ~`),
    /// and to stop again. A terminal that does not know the mode ignores
    /// both.
    const BRACKETED_PASTE_ON: &[u8] = b"\x1b[?2004h";
    const BRACKETED_PASTE_OFF: &[u8] = b"\x1b[?2004l";

    /// How long a line break waits for the rest of a paste. A terminal
    /// delivers a paste in one go, so its next line is there within
    /// milliseconds; nobody types a line that fast, and nobody notices
    /// the wait.
    const PASTE_GRACE_MS: i32 = 50;

    impl SilentStdin {
        /// `None` when stdin is not a terminal (or cannot be switched).
        pub(super) fn enter() -> Option<Self> {
            let fd = std::io::stdin().as_raw_fd();
            // SAFETY: `termios` is plain data that tcgetattr fills in;
            // fd is the process's own stdin.
            let mut saved: libc::termios = unsafe { std::mem::zeroed() };
            if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
                return None;
            }
            let mut silent = saved;
            // ECHO off: nothing of the paste reaches the screen. ICANON
            // off: no kernel line buffer to overflow. ISIG off: Ctrl+C
            // is read as a byte and cancels the prompt, instead of
            // killing the process with the terminal left silent.
            silent.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ICANON | libc::ISIG);
            // Enter arrives as a line feed whatever the terminal sends
            // — and it does arrive: an inherited IGNCR (`stty igncr`)
            // would discard the carriage return before ICRNL sees it and
            // leave the prompt waiting forever, and INLCR would turn a
            // pasted line feed into a carriage return.
            silent.c_iflag &= !(libc::IGNCR | libc::INLCR);
            silent.c_iflag |= libc::ICRNL;
            silent.c_cc[libc::VMIN] = 1;
            silent.c_cc[libc::VTIME] = 0;
            // TCSANOW: input already typed ahead is kept, not flushed.
            // SAFETY: a valid termios for the same fd.
            if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &silent) } != 0 {
                return None;
            }
            let entered = Self { fd, saved };
            // Bracketed paste for the length of the read (passlane#109):
            // a shell turns the mode off before it runs a command, so
            // without this no paste is marked. Written to the terminal
            // that is read from, so a redirected stderr stays clean; if
            // stdin cannot be written to, pastes simply stay unmarked.
            entered.write(BRACKETED_PASTE_ON);
            Some(entered)
        }

        fn write(&self, bytes: &[u8]) {
            // SAFETY: the bytes are valid for their length; a failed or
            // short write only leaves the terminal's paste mode as it
            // was.
            unsafe {
                libc::write(self.fd, bytes.as_ptr().cast(), bytes.len());
            }
        }
    }

    impl Drop for SilentStdin {
        fn drop(&mut self) {
            // The shell that gets the terminal back turns bracketed
            // paste on again for its own prompt if it wants it.
            self.write(BRACKETED_PASTE_OFF);
            // SAFETY: restores the settings read from this fd.
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved);
            }
        }
    }

    impl super::Input for SilentStdin {
        fn more_is_waiting(&mut self) -> bool {
            let mut poll = libc::pollfd {
                fd: self.fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd. An error or a hang-up counts as
            // nothing waiting: the line ends.
            let ready = unsafe { libc::poll(&mut poll, 1, PASTE_GRACE_MS) };
            ready > 0 && poll.revents & libc::POLLIN != 0
        }

        fn discard_waiting(&mut self) {
            // SAFETY: the process's own stdin; a failure leaves the
            // input where it was.
            unsafe {
                libc::tcflush(self.fd, libc::TCIFLUSH);
            }
        }

        fn next_if_waiting(&mut self) -> Option<u8> {
            let mut poll = libc::pollfd {
                fd: self.fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd, and no waiting.
            let ready = unsafe { libc::poll(&mut poll, 1, 0) };
            if ready <= 0 || poll.revents & libc::POLLIN == 0 {
                return None;
            }
            let mut byte = [0u8; 1];
            matches!(self.read(&mut byte), Ok(1)).then_some(byte[0])
        }
    }

    impl Read for SilentStdin {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            // Straight from the descriptor: std's stdin is buffered and
            // would swallow input meant for the prompt after this one.
            // SAFETY: the buffer is valid for `buffer.len()` bytes.
            let read = unsafe { libc::read(self.fd, buffer.as_mut_ptr().cast(), buffer.len()) };
            if read < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(read as usize)
            }
        }
    }
}

/// Ask for one long pasted line — an approval response, a pairing
/// response, an enrollment blob — without echoing it, and confirm it
/// with "Received N characters." on stderr. Returns the line
/// trimmed; `None` when stdin is not a terminal, the prompt was
/// cancelled (Ctrl+C, Ctrl+D) or the line was empty.
///
/// A paste with line breaks inside is read whole when the terminal marks
/// its pastes (the breaks are dropped); see [`read_pasted_line_while`]
/// for a prompt that can also tell without the marks.
pub fn read_pasted_line(prompt: &str) -> Option<String> {
    read_pasted_line_while(prompt, &never_unfinished)
}

/// [`read_pasted_line`] for a prompt that knows what an unfinished
/// answer looks like (passlane#109): where the terminal does not mark
/// its pastes, a line break after an answer `unfinished` calls a mere
/// beginning, with more input already waiting, is taken for a break
/// inside the paste and the read goes on.
#[cfg(unix)]
pub fn read_pasted_line_while(prompt: &str, unfinished: &dyn Fn(&str) -> bool) -> Option<String> {
    let line = read_hidden(prompt, unfinished);
    if let Some(line) = &line {
        eprintln!("{}", confirmation(line));
    }
    line
}

/// Ask for a secret that is pasted or typed — a recovery secret — without
/// echoing it, and without confirming it: what to say about a secret is
/// the caller's to decide, once it has looked. All of a paste belongs to
/// this prompt, line breaks included (passlane#109): see
/// [`read_pasted_line_while`] for `unfinished`. `None` when stdin is not
/// a terminal, the prompt was cancelled or the line was empty.
#[cfg(unix)]
pub fn read_pasted_secret(
    prompt: &str,
    unfinished: &dyn Fn(&str) -> bool,
) -> Option<Zeroizing<String>> {
    read_hidden(prompt, unfinished).map(Zeroizing::new)
}

/// The hidden read itself: the prompt, the line, and the end of the
/// prompt's line.
#[cfg(unix)]
fn read_hidden(prompt: &str, unfinished: &dyn Fn(&str) -> bool) -> Option<String> {
    use std::io::Write;

    let mut stdin = terminal::SilentStdin::enter()?;
    let mut stderr = std::io::stderr();
    let _ = write!(stderr, "{}", prompt_line(prompt));
    let _ = stderr.flush();
    let line = read_line_from(&mut stdin, unfinished);
    drop(stdin);
    // The Enter that ended the line was not echoed: end the prompt's
    // line here, so whatever is printed next starts on its own.
    eprintln!();
    line
}

/// Without termios the line editor is all there is.
#[cfg(not(unix))]
pub fn read_pasted_line_while(prompt: &str, _unfinished: &dyn Fn(&str) -> bool) -> Option<String> {
    match inquire::Text::new(prompt).prompt() {
        Ok(text) if !text.trim().is_empty() => Some(text.trim().to_string()),
        _ => None,
    }
}

/// Without termios the password editor is all there is, and it reads
/// one line: off Unix a secret has to be pasted as a single line.
#[cfg(not(unix))]
pub fn read_pasted_secret(
    prompt: &str,
    _unfinished: &dyn Fn(&str) -> bool,
) -> Option<Zeroizing<String>> {
    match inquire::Password::new(prompt)
        .without_confirmation()
        .prompt()
    {
        Ok(text) if !text.trim().is_empty() => Some(Zeroizing::new(text.trim().to_string())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(input: &[u8]) -> Option<String> {
        read_line_from(&mut &input[..], &never_unfinished)
    }

    /// A stand-in for a prompt that wants exactly eight characters.
    fn shorter_than_eight(so_far: &str) -> bool {
        so_far.len() < 8
    }

    #[test]
    fn a_long_paste_is_read_whole_up_to_the_line_end() {
        // Longer than the kernel's canonical line buffer (1024 on macOS)
        // and than any terminal is wide.
        let blob = "Ab9-_".repeat(600);
        let mut input = blob.clone().into_bytes();
        input.push(b'\n');
        assert_eq!(read(&input), Some(blob));
    }

    #[test]
    fn only_the_line_is_consumed() {
        // What follows the line's end belongs to the next prompt.
        let mut input: &[u8] = b"first\rsecond\n";
        assert_eq!(
            read_line_from(&mut input, &never_unfinished).as_deref(),
            Some("first")
        );
        assert_eq!(input, b"second\n");
    }

    #[test]
    fn surrounding_whitespace_is_trimmed_and_an_empty_line_cancels() {
        assert_eq!(read(b"  blob \n").as_deref(), Some("blob"));
        assert_eq!(read(b"\n"), None);
        assert_eq!(read(b"   \n"), None);
    }

    #[test]
    fn ctrl_c_cancels_even_after_input() {
        assert_eq!(read(b"half a blo\x03b\n"), None);
    }

    #[test]
    fn ctrl_d_and_end_of_input_end_the_line() {
        assert_eq!(read(b"\x04rest\n"), None);
        assert_eq!(read(b"blob\x04").as_deref(), Some("blob"));
        assert_eq!(read(b"blob").as_deref(), Some("blob"));
        assert_eq!(read(b""), None);
    }

    #[test]
    fn backspace_removes_one_character_and_ctrl_u_the_line() {
        assert_eq!(read(b"abcx\x7f\n").as_deref(), Some("abc"));
        assert_eq!(read("abé\x7f\x08\n".as_bytes()).as_deref(), Some("a"));
        assert_eq!(read(b"\x7f\x7fa\n").as_deref(), Some("a"));
        assert_eq!(read(b"wrong paste\x15right\n").as_deref(), Some("right"));
    }

    #[test]
    fn after_ctrl_u_the_line_starts_empty() {
        let mut line = PastedLine::new();
        for byte in *b"wrong paste" {
            line.feed(byte);
        }
        assert_eq!(line.feed(0x15), Step::Continue);
        assert!(line.bytes.is_empty(), "nothing of the old line is left");
        for byte in *b"right" {
            line.feed(byte);
        }
        assert_eq!(line.finish().as_deref(), Some("right"));
    }

    #[test]
    fn escape_sequences_and_control_characters_are_dropped() {
        // Bracketed-paste markers around the paste, an arrow key, an
        // application-mode arrow key, a stray tab and bell.
        assert_eq!(
            read(b"\x1b[200~blob\x1b[201~\x1b[A\x1bOB\t\x07-tail\n").as_deref(),
            Some("blob-tail")
        );
    }

    #[test]
    fn enter_and_ctrl_c_are_never_swallowed_by_an_escape_sequence() {
        // A lone Escape keypress, a cut-off CSI and a cut-off SS3, each
        // followed by Enter: the line ends there, with what was typed.
        for cut_off in [&b"\x1b"[..], b"\x1b[", b"\x1b[20", b"\x1bO"] {
            for enter in [b'\n', b'\r'] {
                let mut input = b"blob".to_vec();
                input.extend_from_slice(cut_off);
                input.push(enter);
                let mut rest: &[u8] = &input;
                assert_eq!(
                    read_line_from(&mut rest, &never_unfinished).as_deref(),
                    Some("blob")
                );
                assert!(rest.is_empty(), "the Enter ended the line");
            }
            // And Ctrl+C still cancels.
            let mut input = b"blob".to_vec();
            input.extend_from_slice(cut_off);
            input.extend_from_slice(b"\x03more\n");
            assert_eq!(read(&input), None);
        }
        // The sequence is over: what follows the next line is not eaten.
        let mut line = PastedLine::new();
        assert_eq!(line.feed(0x1b), Step::Continue);
        assert_eq!(line.feed(b'\r'), Step::LineBreak);
        assert_eq!(line.escape, Escape::None);
    }

    #[test]
    fn a_bracketed_paste_keeps_its_line_breaks_out_of_the_line() {
        // Two lines between the markers, then Enter: one answer, and
        // the Enter is the only thing that ends it (passlane#109).
        for line_break in [&b"\n"[..], b"\r", b"\r\n"] {
            let mut input = b"\x1b[200~first".to_vec();
            input.extend_from_slice(line_break);
            input.extend_from_slice(b"second\x1b[201~\rnext prompt\n");
            let mut rest: &[u8] = &input;
            assert_eq!(
                read_line_from(&mut rest, &never_unfinished).as_deref(),
                Some("firstsecond")
            );
            assert_eq!(rest, b"next prompt\n", "nothing of the paste is left over");
        }
    }

    #[test]
    fn a_bracketed_paste_that_ends_with_a_line_break_submits() {
        // The copied trailing newline submits, as it did before the
        // markers were asked for — one line or two.
        let mut rest: &[u8] = b"\x1b[200~blob\n\x1b[201~next\n";
        assert_eq!(
            read_line_from(&mut rest, &never_unfinished).as_deref(),
            Some("blob")
        );
        assert_eq!(rest, b"next\n");
        let mut rest: &[u8] = b"\x1b[200~first\r\nsecond\r\n \x1b[201~next\n";
        assert_eq!(
            read_line_from(&mut rest, &never_unfinished).as_deref(),
            Some("firstsecond")
        );
        assert_eq!(rest, b"next\n");
    }

    #[test]
    fn a_bracketed_paste_without_a_final_line_break_waits_for_enter() {
        let mut line = PastedLine::new();
        for byte in *b"\x1b[200~first\nsecond\x1b[201~" {
            assert_eq!(line.feed(byte), Step::Continue);
        }
        assert!(!line.in_paste);
        // More may be typed, and Enter ends it.
        assert_eq!(line.feed(b'!'), Step::Continue);
        assert_eq!(line.feed(b'\r'), Step::Done);
        assert_eq!(line.finish().as_deref(), Some("firstsecond!"));
    }

    #[test]
    fn a_marked_paste_never_draws_in_what_is_queued_behind_it() {
        // The terminal marks its pastes, so the boundary is known: an
        // unfinished answer ends where the paste or the Enter ends it,
        // and input queued for the next prompt stays there.
        // A marked paste that submits by its own trailing line break:
        let mut rest: &[u8] = b"\x1b[200~abcd\n\x1b[201~password\n";
        assert_eq!(
            read_line_from(&mut rest, &shorter_than_eight).as_deref(),
            Some("abcd")
        );
        assert_eq!(rest, b"password\n");
        // A marked paste, then Enter:
        let mut rest: &[u8] = b"\x1b[200~ab\ncd\x1b[201~\rpassword\n";
        assert_eq!(
            read_line_from(&mut rest, &shorter_than_eight).as_deref(),
            Some("abcd")
        );
        assert_eq!(rest, b"password\n");
        // Ctrl+D:
        let mut rest: &[u8] = b"abcd\x04password\n";
        assert_eq!(
            read_line_from(&mut rest, &shorter_than_eight).as_deref(),
            Some("abcd")
        );
        assert_eq!(rest, b"password\n");
    }

    #[test]
    fn ctrl_c_discards_what_is_waiting_behind_it() {
        // The rest of the paste does not stay queued for whatever reads
        // the terminal next — marked or not.
        let mut rest: &[u8] = b"half a sec\x03ret\nmore\n";
        assert_eq!(read_line_from(&mut rest, &never_unfinished), None);
        assert!(rest.is_empty(), "left waiting: {rest:?}");
        let mut rest: &[u8] = b"\x1b[200~half\na sec\x03ret\x1b[201~\n";
        assert_eq!(read_line_from(&mut rest, &never_unfinished), None);
        assert!(rest.is_empty(), "left waiting: {rest:?}");
        // Ctrl+D on an empty line ends the input without an interrupt:
        // what follows it is kept.
        let mut rest: &[u8] = b"\x04next\n";
        assert_eq!(read_line_from(&mut rest, &never_unfinished), None);
        assert_eq!(rest, b"next\n");
    }

    #[test]
    fn ctrl_c_cancels_inside_a_bracketed_paste() {
        assert_eq!(read(b"\x1b[200~first\nsec\x03ond\x1b[201~\n"), None);
    }

    #[test]
    fn only_the_paste_markers_open_and_close_a_paste() {
        // Other `~` sequences (Delete, a function key), a longer
        // parameter that starts like a marker, and an end marker with
        // no paste open: none of them changes how a line break reads.
        for sequence in [&b"\x1b[3~"[..], b"\x1b[20~", b"\x1b[2004~", b"\x1b[201~"] {
            let mut input = sequence.to_vec();
            input.extend_from_slice(b"first\nsecond\n");
            let mut rest: &[u8] = &input;
            assert_eq!(
                read_line_from(&mut rest, &never_unfinished).as_deref(),
                Some("first")
            );
            assert_eq!(rest, b"second\n");
        }
    }

    #[test]
    fn an_unfinished_answer_reads_on_into_the_lines_already_waiting() {
        // No markers (passlane#109): the first line is only a beginning
        // and the rest of the paste is already there, so the line break
        // was inside the paste.
        let mut rest: &[u8] = b"abcd\nefgh\nnext prompt\n";
        assert_eq!(
            read_line_from(&mut rest, &shorter_than_eight).as_deref(),
            Some("abcdefgh")
        );
        // The finished answer ends the line: what is typed next is not
        // its.
        assert_eq!(rest, b"next prompt\n");
        // Three lines, CR LF breaks, no trailing newline.
        assert_eq!(
            read_line_from(&mut &b"abc\r\ndef\r\ngh"[..], &shorter_than_eight).as_deref(),
            Some("abcdefgh")
        );
    }

    #[test]
    fn the_second_byte_of_a_cr_lf_break_does_not_reach_the_next_prompt() {
        // An unmarked paste of two lines with CR LF breaks: the answer
        // is finished at the last CR, and the LF that follows it is the
        // paste's, not an empty answer to the next prompt.
        let mut rest: &[u8] = b"abcd\r\nefgh\r\nnext prompt\n";
        assert_eq!(
            read_line_from(&mut rest, &shorter_than_eight).as_deref(),
            Some("abcdefgh")
        );
        assert_eq!(rest, b"next prompt\n");
        // Three lines, the answer finished at the last pair.
        let mut rest: &[u8] = b"abc\r\ndef\r\ngh\r\npassword\n";
        assert_eq!(
            read_line_from(&mut rest, &shorter_than_eight).as_deref(),
            Some("abcdefgh")
        );
        assert_eq!(rest, b"password\n");
    }

    #[test]
    fn what_is_queued_for_the_next_prompt_stays_there() {
        // A two-line secret with one-byte breaks, Enter, and the next
        // prompt's answer already queued behind it (a script sends it
        // all at once): the paste showed no two-byte break, so nothing
        // is read past the end of the answer.
        for line_break in [b'\r', b'\n'] {
            let mut input = b"abcd".to_vec();
            input.push(line_break);
            input.extend_from_slice(b"efgh");
            input.push(line_break);
            input.extend_from_slice(b"password\n");
            let mut rest: &[u8] = &input;
            assert_eq!(
                read_line_from(&mut rest, &shorter_than_eight).as_deref(),
                Some("abcdefgh")
            );
            assert_eq!(rest, b"password\n");
        }
        // Behind a line that simply ended — no line break was read
        // through — nothing is read either, a second line break
        // included: it may be an answer typed ahead.
        let mut rest: &[u8] = b"abcdefgh\r\nnext prompt\n";
        assert_eq!(
            read_line_from(&mut rest, &shorter_than_eight).as_deref(),
            Some("abcdefgh")
        );
        assert_eq!(rest, b"\nnext prompt\n");
    }

    #[test]
    fn an_unfinished_answer_that_nothing_follows_ends_at_its_line_break() {
        // Typed short and entered: the caller gets it, to say what is
        // wrong with it — the prompt does not hang waiting for more.
        assert_eq!(
            read_line_from(&mut &b"abcd\n"[..], &shorter_than_eight).as_deref(),
            Some("abcd")
        );
        // And an empty line still cancels.
        assert_eq!(read_line_from(&mut &b"\n"[..], &|_| true), None);
    }

    #[test]
    fn the_confirmation_counts_characters_and_never_shows_the_paste() {
        let line = "sécret-blob";
        let shown = confirmation(line);
        assert_eq!(shown, "Received 11 characters.");
        assert!(!shown.contains(line));
    }

    #[test]
    fn the_prompt_says_the_input_stays_invisible() {
        assert_eq!(
            prompt_line("Paste the response"),
            "> Paste the response [input is not shown]: "
        );
    }
}

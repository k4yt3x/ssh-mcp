//! The terminal behind a shell: the emulated screen, the answers a terminal gives when a program
//! asks about it, and, for Windows servers, the lines rebuilt from that screen.
//!
//! A Windows server does not send what programs print. Its console draws the output on a screen of
//! its own and sends the drawing: cursor moves instead of blank lines, and lines longer than the
//! screen is wide cut into pieces. [`Terminal`] can therefore also read the lines back off its
//! screen.

use std::{
    collections::{BTreeMap, VecDeque},
    num::NonZeroU16,
};

use vt100::capture::{BasicFormattedCaptureState, RowContents, basic_formatted_to_plain};

/// The longest OSC string, such as a window title, passed to the emulator. Its parser keeps an
/// unended one in memory without limit, so a longer one is cut off there.
const MAX_OSC_BYTES: usize = 4096;

/// The longest escape sequence whose rest is waited for.
const MAX_SEQUENCE_BYTES: usize = 64;

/// The most bytes of answers one batch of output gets, so output that asks without end cannot fill
/// the program's input.
const MAX_ANSWER_BYTES: usize = 512;

/// The most screen rows joined into one line. A program that never ends its line would otherwise be
/// copied whole for every batch of output.
const MAX_JOINED_ROWS: u64 = 256;

/// The answer to a request for the terminal's attributes: a VT220 with color.
const DEVICE_ATTRIBUTES: &[u8] = b"\x1b[?62;22c";

/// The emulated terminal of one shell.
pub(crate) struct Terminal {
    parser: vt100::Parser<Events>,
    osc: OscState,
    lines: Option<Lines>,
    /// An escape sequence that has not arrived whole, when lines are rebuilt.
    unfinished: Vec<u8>,
}

impl Terminal {
    /// A terminal of `rows` by `columns`. With `rebuild_lines`, [`Terminal::take_lines`] returns
    /// the lines drawn on it.
    pub(crate) fn new(rows: NonZeroU16, columns: NonZeroU16, rebuild_lines: bool) -> Self {
        let events = Events {
            answers: Vec::new(),
            scrolled: rebuild_lines.then(Vec::new),
        };
        Self {
            parser: vt100::Parser::new_with_callbacks(rows, columns, 0, events),
            osc: OscState::Outside,
            lines: rebuild_lines.then(Lines::default),
            unfinished: Vec::new(),
        }
    }

    /// The emulated screen.
    pub(crate) fn screen(&self) -> &vt100::Screen {
        self.parser.screen()
    }

    /// Draw what the server sent.
    pub(crate) fn process(&mut self, output: &[u8]) {
        let bytes = screen_bytes(&mut self.osc, output);
        let Some(lines) = &mut self.lines else {
            self.parser.process(&bytes);
            return;
        };
        // The cursor is looked at after every step it may have moved by, to notice a program that
        // goes back to rows above.
        let mut output = std::mem::take(&mut self.unfinished);
        output.extend(bytes);
        let mut rest = output.as_slice();
        while !rest.is_empty() {
            let Some(end) = step_length(rest) else {
                self.unfinished = rest.to_vec();
                break;
            };
            let (piece, after) = rest.split_at(end);
            let row_before = self.parser.screen().cursor_position().0;
            self.parser.process(piece);
            if let Some(scrolled) = &mut self.parser.callbacks_mut().scrolled {
                lines.scroll(scrolled);
            }
            lines.follow_cursor(self.parser.screen(), row_before);
            rest = after;
        }
    }

    /// What the terminal answers to the questions in the output since the last call.
    pub(crate) fn take_answers(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.parser.callbacks_mut().answers)
    }

    /// The lines drawn since the last call, and the unfinished one when it changed. Without
    /// `everything`, a last line that may go on in the next output is held back;
    /// [`Terminal::holds_line`] then says so.
    pub(crate) fn take_lines(&mut self, everything: bool) -> Vec<LineUpdate> {
        match &mut self.lines {
            Some(lines) => lines.take(self.parser.screen(), everything),
            None => Vec::new(),
        }
    }

    /// Whether [`Terminal::take_lines`] held a line back.
    pub(crate) fn holds_line(&self) -> bool {
        self.lines.as_ref().is_some_and(|lines| lines.holding)
    }
}

/// How much of `output` to draw before looking where the cursor is: one escape sequence, or text up
/// to the end of its line or the next sequence. `None` when it starts with a sequence that has not
/// arrived whole.
fn step_length(output: &[u8]) -> Option<usize> {
    let whole = match output {
        [0x1b] => None,
        [0x1b, b'[', parameters @ ..] => parameters
            .iter()
            .position(|byte| (0x40..=0x7e).contains(byte))
            .map(|index| index + 3),
        [0x1b, _, ..] => Some(2),
        _ => {
            let stop = output.iter().position(|byte| matches!(byte, b'\n' | 0x1b));
            Some(match stop {
                Some(index) if output.get(index) == Some(&b'\n') => index + 1,
                Some(index) => index,
                None => output.len(),
            })
        }
    };
    // Something this long is no sequence, and is not kept waiting for its end.
    whole.or_else(|| (output.len() > MAX_SEQUENCE_BYTES).then_some(output.len()))
}

/// What the emulator reports while it processes output.
struct Events {
    /// The answers to what programs asked the terminal, not sent yet.
    answers: Vec<u8>,
    /// The rows that left the top of the screen since the last look, when lines are rebuilt.
    scrolled: Option<Vec<Row>>,
}

impl Events {
    fn answer(&mut self, answer: &[u8]) {
        if self.answers.len() + answer.len() <= MAX_ANSWER_BYTES {
            self.answers.extend_from_slice(answer);
        }
    }
}

impl vt100::Callbacks for Events {
    fn unhandled_csi(
        &mut self,
        screen: &mut vt100::Screen,
        first: Option<u8>,
        second: Option<u8>,
        parameters: &[&[u16]],
        action: char,
    ) {
        let parameter = parameters
            .first()
            .and_then(|parameter| parameter.first().copied())
            .unwrap_or(0);
        match (first, second, action, parameter) {
            (None, None, 'c', 0) => self.answer(DEVICE_ATTRIBUTES),
            (None, None, 'n', 5) => self.answer(b"\x1b[0n"),
            (None, None, 'n', 6) => {
                let (row, column) = screen.cursor_position();
                let last_column = screen.size().1.get();
                let column = (column + 1).min(last_column);
                self.answer(format!("\x1b[{};{column}R", row + 1).as_bytes());
            }
            // A mode this terminal does not know.
            (Some(b'?'), Some(b'$'), 'p', mode) => {
                self.answer(format!("\x1b[?{mode};0$y").as_bytes());
            }
            _ => {}
        }
    }

    fn unhandled_osc(&mut self, _screen: &mut vt100::Screen, parameters: &[&[u8]]) {
        match parameters {
            [b"10", b"?"] => self.answer(b"\x1b]10;rgb:ffff/ffff/ffff\x1b\\"),
            [b"11", b"?"] => self.answer(b"\x1b]11;rgb:0000/0000/0000\x1b\\"),
            _ => {}
        }
    }

    fn on_scroll(&mut self, contents: RowContents<'_>, alternate_screen: bool) {
        let Some(scrolled) = &mut self.scrolled else {
            return;
        };
        if alternate_screen {
            return;
        }
        // Writing to a string does not fail.
        let mut state = BasicFormattedCaptureState::new();
        let mut text = String::new();
        let mut again = String::new();
        if contents
            .write_formatted_basic(&mut text, &mut state)
            .and_then(|()| contents.write_formatted_basic(&mut again, &mut state))
            .is_err()
        {
            tracing::debug!("a row that left the screen could not be read");
        }
        scrolled.push(Row {
            text: basic_formatted_to_plain(&text).collect(),
            // The emulator tells whether a row runs on only by what it writes before the next one:
            // a newline when it does not.
            wrapped: !again.starts_with('\n'),
        });
    }
}

/// One row of the screen.
struct Row {
    text: String,
    /// The line runs on in the row below.
    wrapped: bool,
}

/// A line read off the screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LineUpdate {
    /// Which line this is. A later update with the same number replaces the text of this one.
    pub(crate) line: u64,
    /// Empty lines between the line before and this one, counted once.
    pub(crate) blank_before: usize,
    pub(crate) text: String,
    /// The cursor has left the line, so it does not change any more.
    pub(crate) finished: bool,
}

/// Reads lines off the main screen as they are drawn. Rows are numbered from the first one the
/// terminal had, so a row keeps its number while the screen scrolls.
#[derive(Default)]
struct Lines {
    /// How many rows have left the top of the screen.
    scrolled_off: u64,
    /// Rows that left the screen and have not been taken; the last is row `scrolled_off - 1`.
    waiting: VecDeque<Row>,
    /// The first row not taken as part of a finished line.
    next: u64,
    /// The highest row the cursor has been on since the last take.
    highest: u64,
    /// The text of the rows on the screen that were taken, without the spaces at its end, to tell
    /// rows drawn again from new ones. A row erased since is left out.
    shown: BTreeMap<u64, String>,
    /// The number of the line that starts at `next`.
    line: u64,
    /// Empty lines passed since the last line with text. They are reported once text follows,
    /// since a console that clears its screen passes over all of it.
    blank: usize,
    /// The text last reported for the unfinished line.
    open: String,
    holding: bool,
}

impl Lines {
    fn scroll(&mut self, scrolled: &mut Vec<Row>) {
        for row in scrolled.drain(..) {
            self.shown.remove(&self.scrolled_off);
            self.scrolled_off += 1;
            self.waiting.push_back(row);
        }
        self.forget_taken();
    }

    /// Drop waiting rows that were taken as part of a finished line.
    fn forget_taken(&mut self) {
        while self.scrolled_off - (self.waiting.len() as u64) < self.next
            && self.waiting.pop_front().is_some()
        {}
    }

    /// Note where the cursor went. `row_before` is the row of the screen it was on.
    fn follow_cursor(&mut self, screen: &vt100::Screen, row_before: u16) {
        if screen.alternate_screen() {
            return;
        }
        let row = screen.cursor_position().0;
        let cursor = self.scrolled_off + u64::from(row);
        self.highest = self.highest.min(cursor);
        if cursor >= self.next {
            return;
        }
        // The cursor is above rows already taken. Those erased there are new when they are drawn
        // again, even with the same text. A jump up may follow clearing the whole screen.
        let before = self.scrolled_off + u64::from(row_before);
        let erased = if before >= self.next {
            cursor..self.next
        } else {
            before.min(cursor)..before.max(cursor) + 1
        };
        let width = screen.size().1.get();
        let first = usize::try_from(erased.start - self.scrolled_off).unwrap_or(usize::MAX);
        for (number, text) in erased.zip(screen.rows(0, width).skip(first)) {
            if text.trim().is_empty() && self.shown.get(&number).is_some_and(|old| !old.is_empty())
            {
                self.shown.remove(&number);
            }
        }
    }

    fn take(&mut self, screen: &vt100::Screen, everything: bool) -> Vec<LineUpdate> {
        self.holding = false;
        let mut updates = Vec::new();
        if screen.alternate_screen() {
            return updates;
        }
        let (cursor_row, cursor_column) = screen.cursor_position();
        let cursor = self.scrolled_off + u64::from(cursor_row);
        let width = screen.size().1.get();
        let visible: Vec<Row> = screen
            .rows(0, width)
            .zip(0..)
            .map(|(text, row)| Row {
                text,
                wrapped: screen.row_wrapped(row),
            })
            .collect();
        let waiting_from = self.scrolled_off - self.waiting.len() as u64;
        let waiting = std::mem::take(&mut self.waiting);
        let row = |number: u64| -> Option<&Row> {
            if number < self.scrolled_off {
                waiting.get(usize::try_from(number.checked_sub(waiting_from)?).ok()?)
            } else {
                visible.get(usize::try_from(number - self.scrolled_off).ok()?)
            }
        };

        let revisited = self.highest.max(self.scrolled_off);
        let redrawn = (revisited..self.next).find(|number| {
            self.shown.get(number).map(String::as_str)
                != row(*number).map(|row| row.text.trim_end())
        });
        if let Some(redrawn) = redrawn {
            self.next = redrawn.min(cursor);
            self.line += 1;
            self.blank = 0;
            self.open.clear();
        }
        self.highest = cursor;

        let mut text = String::new();
        let mut number = self.next;
        while number < cursor {
            let Some(current) = row(number) else {
                number += 1;
                self.next = number;
                continue;
            };
            text.push_str(&current.text);
            if current.wrapped && number + 1 - self.next < MAX_JOINED_ROWS {
                number += 1;
                continue;
            }
            // The console ends a row that is full to its last column, and only then says whether
            // the line runs on, by drawing that column again.
            let full = current.text.chars().count() >= usize::from(width);
            if !everything && full && number + 1 == cursor && cursor_column == 0 {
                self.holding = true;
                break;
            }
            let finished = text.trim_end();
            if finished.is_empty() && self.open.is_empty() {
                self.blank += 1;
            } else {
                updates.push(LineUpdate {
                    line: self.line,
                    blank_before: std::mem::take(&mut self.blank),
                    text: finished.to_owned(),
                    finished: true,
                });
            }
            for taken in self.next.max(self.scrolled_off)..=number {
                if let Some(row) = row(taken) {
                    self.shown.insert(taken, row.text.trim_end().to_owned());
                }
            }
            self.line += 1;
            self.open.clear();
            text.clear();
            number += 1;
            self.next = number;
        }
        if !self.holding && self.next <= cursor {
            let mut last =
                row(cursor).map_or_else(String::new, |row| row.text.trim_end().to_owned());
            // Spaces count up to the cursor, whether the console drew them or skipped over them.
            let missing = usize::from(cursor_column).saturating_sub(last.chars().count());
            last.extend(std::iter::repeat_n(' ', missing));
            text.push_str(&last);
            if text != self.open && !(text.trim().is_empty() && self.open.is_empty()) {
                updates.push(LineUpdate {
                    line: self.line,
                    blank_before: std::mem::take(&mut self.blank),
                    text: text.clone(),
                    finished: false,
                });
                self.open = text;
            }
        }
        // Rows of a line that is not finished may have left the screen already.
        self.waiting = waiting;
        self.forget_taken();
        updates
    }
}

/// Where the bytes passed to the emulator stand relative to an OSC string, which the emulator's
/// parser buffers until it ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OscState {
    Outside,
    /// After an escape character, which may start an OSC string.
    Escape,
    /// Inside an OSC string, with the bytes of it passed so far.
    Inside(usize),
    /// Inside an OSC string that was cut off; the rest of it is not passed.
    Skipping,
}

/// The bytes of `output` to pass to the emulator: all of them, except that an OSC string longer
/// than [`MAX_OSC_BYTES`] is ended there with CAN and the rest of it left out. The parser ends an
/// OSC string at BEL, CAN, SUB or any escape character, and so does this.
fn screen_bytes(state: &mut OscState, output: &[u8]) -> Vec<u8> {
    let mut passed = Vec::with_capacity(output.len());
    for &byte in output {
        let (next, pass) = match (*state, byte) {
            (OscState::Inside(_), 0x07 | 0x18 | 0x1a) => (OscState::Outside, Some(byte)),
            (OscState::Skipping, 0x07 | 0x18 | 0x1a) => (OscState::Outside, None),
            (_, 0x1b) => (OscState::Escape, Some(byte)),
            (OscState::Escape, b']') => (OscState::Inside(0), Some(byte)),
            // The parser carries out these control characters inside an escape sequence and
            // stays in it.
            (OscState::Escape, 0x00..=0x17 | 0x19 | 0x1c..=0x1f) => (OscState::Escape, Some(byte)),
            (OscState::Inside(length), _) if length >= MAX_OSC_BYTES => {
                (OscState::Skipping, Some(0x18))
            }
            (OscState::Inside(length), _) => (OscState::Inside(length + 1), Some(byte)),
            (OscState::Skipping, _) => (OscState::Skipping, None),
            (OscState::Outside | OscState::Escape, _) => (OscState::Outside, Some(byte)),
        };
        *state = next;
        passed.extend(pass);
    }
    passed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn size(value: u16) -> NonZeroU16 {
        NonZeroU16::new(value).unwrap()
    }

    /// The text `updates` leave, one string per line, as a reader that applies them sees it.
    fn lines_after(updates: Vec<LineUpdate>) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        let mut last = None;
        for update in updates {
            if last == Some(update.line) {
                lines.pop();
            }
            lines.extend(std::iter::repeat_n(String::new(), update.blank_before));
            lines.push(update.text);
            last = Some(update.line);
        }
        lines
    }

    /// What a Windows console sends when a shell opens: it clears its screen by passing over every
    /// row, then draws the banner and the prompt.
    fn console_start(rows: u16) -> Vec<u8> {
        let mut start = b"\x1b[?25l\x1b[2J\x1b[m\x1b[H".to_vec();
        for _ in 1..rows {
            start.extend(b"\r\n");
        }
        start.extend(b"\x1b[HMicrosoft Windows\r\n(c) Microsoft\x1b[4;1HC:\\>");
        start
    }

    #[test]
    fn lines_a_console_places_by_cursor_moves_keep_their_breaks() {
        let mut terminal = Terminal::new(size(10), size(40), true);
        terminal.process(&console_start(10));
        assert_eq!(lines_after(terminal.take_lines(true)), [
            "Microsoft Windows",
            "(c) Microsoft",
            "",
            "C:\\>"
        ]);
        terminal.process(b"dir\r\n Volume in C\r\n Serial 1\x1b[8;1H Directory of C:\\\x1b[10;1Ha.txt\r\nb.txt\r\n\nC:\\>");
        assert_eq!(lines_after(terminal.take_lines(true)), [
            "C:\\>dir",
            " Volume in C",
            " Serial 1",
            "",
            " Directory of C:\\",
            "",
            "a.txt",
            "b.txt",
            "",
            "C:\\>"
        ]);
    }

    #[test]
    fn a_console_screen_arriving_in_pieces_gives_the_same_lines() {
        let start = console_start(10);
        for split in 1..start.len() {
            let mut terminal = Terminal::new(size(10), size(40), true);
            let (first, second) = start.split_at(split);
            terminal.process(first);
            let mut updates = terminal.take_lines(false);
            terminal.process(second);
            updates.extend(terminal.take_lines(true));
            assert_eq!(
                lines_after(updates),
                ["Microsoft Windows", "(c) Microsoft", "", "C:\\>"],
                "split at {split}"
            );
        }
    }

    #[test]
    fn a_line_wider_than_the_screen_is_one_line() {
        // At the bottom of its screen the console ends the full row, goes back to its last column
        // and draws that again to say the line runs on.
        let wide = b"\x1b[5;1H0123456789\r\n\x1b[4;10H9abcdefghij\r\n\x1b[4;10Hjklm\r\nnext\r\n";
        for split in 1..wide.len() {
            let mut terminal = Terminal::new(size(5), size(10), true);
            let (first, second) = wide.split_at(split);
            terminal.process(first);
            let mut updates = terminal.take_lines(false);
            terminal.process(second);
            updates.extend(terminal.take_lines(true));
            let lines = lines_after(updates);
            assert_eq!(
                lines.get(lines.len() - 2..).unwrap(),
                ["0123456789abcdefghijklm", "next"],
                "split at {split}"
            );
        }
    }

    #[test]
    fn a_full_row_that_ends_its_line_is_held_until_asked_for() {
        let mut terminal = Terminal::new(size(5), size(10), true);
        terminal.process(b"0123456789\r\n");
        assert!(terminal.take_lines(false).is_empty());
        assert!(terminal.holds_line());
        assert_eq!(lines_after(terminal.take_lines(true)), ["0123456789"]);
        assert!(!terminal.holds_line());
    }

    #[test]
    fn output_that_scrolls_is_neither_lost_nor_repeated() {
        let mut terminal = Terminal::new(size(5), size(20), true);
        let mut updates = Vec::new();
        for number in 0..500 {
            terminal.process(format!("line {number}\r\n").as_bytes());
            if number % 7 == 0 {
                updates.extend(terminal.take_lines(false));
            }
        }
        updates.extend(terminal.take_lines(true));
        let expected: Vec<String> = (0..500).map(|number| format!("line {number}")).collect();
        assert_eq!(lines_after(updates), expected);
    }

    #[test]
    fn a_cleared_screen_starts_new_lines_even_with_the_same_text() {
        let mut terminal = Terminal::new(size(5), size(20), true);
        terminal.process(b"C:\\>cls\r\nsame\r\nC:\\>");
        terminal.take_lines(true);
        for clear in [
            b"\x1b[2J\x1b[H".as_slice(),
            b"\x1b[H\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\x1b[1;1H",
        ] {
            let mut output = clear.to_vec();
            output.extend(b"C:\\>cls\r\nsame\r\nC:\\>");
            terminal.process(&output);
            assert_eq!(lines_after(terminal.take_lines(true)), [
                "C:\\>cls", "same", "C:\\>"
            ]);
        }
    }

    #[test]
    fn a_screen_drawn_again_unchanged_gives_no_lines() {
        let mut terminal = Terminal::new(size(5), size(20), true);
        terminal.process(b"one  \r\ntwo\r\nC:\\>");
        terminal.take_lines(true);
        terminal.process(b"\x1b[38;5;10m\x1b[Hone\x1b[K\r\ntwo\x1b[K\r\nC:\\>\x1b[K");
        assert!(terminal.take_lines(true).is_empty());
    }

    #[test]
    fn a_line_edited_in_place_keeps_its_number() {
        let mut terminal = Terminal::new(size(5), size(40), true);
        terminal.process(b"PS C:\\> ");
        let first = terminal.take_lines(false);
        terminal.process(b"\x1b[93mGe\x1b[m\x1b[1;9HGet-Item \x1b[37mx\x1b[m");
        let second = terminal.take_lines(false);
        assert_eq!(
            first.last().unwrap().line,
            second.last().unwrap().line,
            "{second:?}"
        );
        assert_eq!(second.last().unwrap().text, "PS C:\\> Get-Item x");
    }

    #[test]
    fn a_line_without_an_end_is_broken_rather_than_kept_growing() {
        let mut terminal = Terminal::new(size(5), size(10), true);
        let mut updates = Vec::new();
        for _ in 0..10 {
            terminal.process(&[b'x'; 5000]);
            updates.extend(terminal.take_lines(false));
        }
        let lines = lines_after(updates);
        assert_eq!(lines.iter().map(String::len).sum::<usize>(), 50_000);
        assert!(lines.iter().all(|line| line.len() <= 2570));
    }

    #[test]
    fn a_program_that_asks_about_the_terminal_is_answered() {
        let mut terminal = Terminal::new(size(24), size(80), false);
        terminal.process(b"ab\x1b[c\x1b[5n\x1b[6n\x1b]11;?\x07\x1b[?2026$p");
        assert_eq!(
            String::from_utf8(terminal.take_answers()).unwrap(),
            "\x1b[?62;22c\x1b[0n\x1b[1;3R\x1b]11;rgb:0000/0000/0000\x1b\\\x1b[?2026;0$y"
        );
        assert!(terminal.take_answers().is_empty(), "answered once");
        terminal.process(&b"\x1b[6n".repeat(100_000));
        assert!(terminal.take_answers().len() <= MAX_ANSWER_BYTES);
    }

    #[test]
    fn an_endless_window_title_is_cut_off_before_the_emulator() {
        let mut osc = OscState::Outside;
        let mut input = b"\x1b]0;".to_vec();
        input.extend(vec![b'x'; 100_000]);
        let passed = screen_bytes(&mut osc, &input);
        assert_eq!(passed.len(), 2 + MAX_OSC_BYTES + 1, "the title is cut off");
        assert_eq!(passed.last(), Some(&0x18));
        assert_eq!(osc, OscState::Skipping);
        // The rest of the title is left out up to its end, and output after it passes.
        let passed = screen_bytes(&mut osc, b"xxxx\x07after");
        assert_eq!(passed, b"after");
        let mut terminal = Terminal::new(size(40), size(40), false);
        terminal.process(&input);
        terminal.process(b"\x07visible");
        let contents = terminal.screen().contents();
        assert!(contents.contains("visible"), "{contents}");
        assert!(!contents.contains("xxx"), "{contents}");
    }

    #[test]
    fn a_short_title_and_other_sequences_pass_unchanged() {
        let mut osc = OscState::Outside;
        let input = b"\x1b]0;title\x07\x1b[31mred\x1b]2;t\x1b\\plain".to_vec();
        assert_eq!(screen_bytes(&mut osc, &input), input);
        assert_eq!(osc, OscState::Outside);
    }
}

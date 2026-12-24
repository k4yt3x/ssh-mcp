//! Reads the console of a Windows shell: turns the lines drawn on it into the output and markers a
//! managed POSIX shell prints, so only how a command is typed differs between the two.
//!
//! The console repeats what is typed and shows the managed prompt as text; neither is output.

use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

use crate::{
    managed::{CMD_CONTINUATION, Marker, Piece, Prompt, find_prompt, partial_prompt},
    terminal::LineUpdate,
};

/// How long a prompt has to stand before something is typed at it. cmd.exe also prints its prompt
/// before each command a `for` loop runs, with the command right after it.
const PROMPT_WAIT: Duration = Duration::from_millis(50);

/// How long to wait for another prompt when something was printed right after one. That is a `for`
/// loop at work, or a background program that printed where the prompt stood, after which no other
/// prompt comes.
const DISPLACED_PROMPT_WAIT: Duration = Duration::from_secs(2);

/// What makes the text after it replace the line it is on.
const REPLACE_LINE: &[u8] = b"\r\x1b[K";

/// How far the managed-mode setup has got.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Setup {
    NotTyped,
    Typed,
    Answered,
}

/// A prompt that has not been taken for the shell waiting for a command.
struct StandingPrompt {
    line: u64,
    since: Instant,
    /// Something was printed after it.
    displaced: bool,
}

impl StandingPrompt {
    /// How long until it can be.
    fn wait(&self) -> Duration {
        let wait = if self.displaced {
            DISPLACED_PROMPT_WAIT
        } else {
            PROMPT_WAIT
        };
        wait.saturating_sub(self.since.elapsed())
    }
}

/// The console of one shell.
pub(super) struct Console {
    nonce: String,
    setup: Setup,
    /// The number of the command that is running. The prompt after it repeats the number.
    run: Option<u32>,
    /// The last line a prompt was seen on.
    prompt_line: Option<u64>,
    standing_prompt: Option<StandingPrompt>,
    /// The last line on which cmd.exe asked for the rest of a command.
    continuation_line: Option<u64>,
    /// The echo of the line typed last, until it has been seen.
    echo: Option<Echo>,
    /// The unfinished line in the output, and what the output holds of it.
    open_line: Option<u64>,
    open_text: String,
    /// Empty lines seen that are not in the output yet. cmd.exe prints one before each prompt,
    /// which is part of no command's output.
    blank: usize,
}

impl Console {
    pub(super) fn new(nonce: String) -> Self {
        Self {
            nonce,
            setup: Setup::NotTyped,
            run: None,
            prompt_line: None,
            standing_prompt: None,
            continuation_line: None,
            echo: None,
            open_line: None,
            open_text: String::new(),
            blank: 0,
        }
    }

    /// The setup is being typed, so managed prompts count from here on.
    pub(super) fn start_setup(&mut self) {
        self.setup = Setup::Typed;
    }

    /// Command number `run` is being typed.
    pub(super) fn start_run(&mut self, run: u32) {
        self.run = Some(run);
    }

    /// `line` is being typed after `prompt`, so the console will repeat it.
    pub(super) fn expect_echo(&mut self, prompt: &str, line: &str) {
        self.echo = Some(Echo::of(&format!("{prompt}{line}")));
    }

    /// The unfinished line the console shows.
    pub(super) fn open_text(&self) -> &str {
        &self.open_text
    }

    /// Take in the lines drawn since the last call.
    pub(super) fn read(&mut self, lines: Vec<LineUpdate>) -> Vec<Piece> {
        let mut pieces = Vec::new();
        for line in lines {
            self.read_line(line, &mut pieces);
        }
        pieces
    }

    fn read_line(&mut self, update: LineUpdate, pieces: &mut Vec<Piece>) {
        let LineUpdate {
            line,
            blank_before,
            mut text,
            finished,
        } = update;
        self.blank += blank_before;
        let mut after_prompt = false;
        if self.setup != Setup::NotTyped {
            if let Some(prompt) = find_prompt(&text, &self.nonce) {
                if self.prompt_line != Some(line) {
                    self.prompt_line = Some(line);
                    // The output ended without a line break, or a script put something before its
                    // prompt, as a Python virtual environment does.
                    let before = text.get(..prompt.start).unwrap_or_default();
                    if !before.trim().is_empty() {
                        self.write(line, before, true, pieces);
                    }
                    self.abandon_line(pieces);
                    self.blank = 0;
                    self.see_prompt(line, &prompt, pieces);
                }
                text.drain(..prompt.end);
                after_prompt = true;
            } else if !finished && let Some(start) = partial_prompt(&text, &self.nonce) {
                text.truncate(start);
            }
        }
        if after_prompt
            && !text.trim().is_empty()
            && let Some(prompt) = &mut self.standing_prompt
            && prompt.line == line
        {
            prompt.displaced = true;
        }

        if !finished && self.run.is_some() && text == CMD_CONTINUATION {
            if self.continuation_line != Some(line) {
                self.continuation_line = Some(line);
                // Takes back what had arrived of it.
                self.write(line, "", false, pieces);
                pieces.push(Piece::Marker(Marker::Continuation));
            }
            return;
        }
        let continued = self.continuation_line == Some(line);
        if self.is_echo(&mut text, finished, after_prompt || continued) {
            return;
        }
        // cmd.exe repeats each command a `for` loop runs after a prompt, and its request for the
        // rest of a command stays on the screen when the command is canceled.
        if self.run.is_some()
            && (after_prompt || (continued && text == CMD_CONTINUATION.trim_end()))
        {
            return;
        }
        self.write(line, &text, finished, pieces);
    }

    /// Take the echo of what was typed off the start of `text`, and return whether nothing else is
    /// left. `expected` is whether the line is one that input is typed on.
    fn is_echo(&mut self, text: &mut String, finished: bool, expected: bool) -> bool {
        let Some(echo) = &mut self.echo else {
            return false;
        };
        let Some(seen) = echo.at_start_of(text) else {
            // An echo that has begun goes on until it is whole, unless the screen was cleared.
            if echo.begun {
                self.echo = None;
            }
            return false;
        };
        // Output printed over the prompt leaves the echo on a line of its own, which is known for
        // the echo once it is whole and held back until then.
        let whole = seen.matched == echo.expected.len();
        if finished && !(expected || echo.begun || whole) {
            return false;
        }
        text.drain(..seen.end);
        if finished {
            echo.expected.drain(..seen.matched);
            echo.begun = true;
            if whole {
                self.echo = None;
            }
        }
        text.trim().is_empty()
    }

    fn see_prompt(&mut self, line: u64, prompt: &Prompt, pieces: &mut Vec<Piece>) {
        if self.setup == Setup::Typed {
            self.setup = Setup::Answered;
            pieces.push(Piece::Marker(Marker::Prompt));
        } else if self.run.is_some() && prompt.run == self.run {
            self.run = None;
            self.standing_prompt = None;
            self.echo = None;
            pieces.push(Piece::Marker(Marker::Done(prompt.code)));
            pieces.push(Piece::Marker(Marker::Prompt));
        } else {
            self.standing_prompt = Some(StandingPrompt {
                line,
                since: Instant::now(),
                displaced: false,
            });
        }
    }

    /// How soon a prompt can be taken for the shell waiting, if nothing else is printed.
    pub(super) fn prompt_wait(&self) -> Option<Duration> {
        self.standing_prompt.as_ref().map(StandingPrompt::wait)
    }

    /// Whether the prompt has stood long enough to be the shell waiting for a command. Says so
    /// once.
    pub(super) fn take_prompt(&mut self) -> bool {
        self.standing_prompt
            .take_if(|prompt| prompt.wait().is_zero())
            .is_some()
    }

    /// Let the prompt have stood as long as any has to.
    #[cfg(test)]
    pub(super) fn age_prompt(&mut self) {
        if let Some(prompt) = &mut self.standing_prompt {
            prompt.since -= DISPLACED_PROMPT_WAIT;
        }
    }

    /// Put `text`, what `line` shows now, into the output: the part not in it yet, or the whole
    /// line again when it changed.
    fn write(&mut self, line: u64, text: &str, finished: bool, pieces: &mut Vec<Piece>) {
        let mut output = Vec::new();
        if self.open_line != Some(line) {
            self.abandon_line(pieces);
            self.open_line = Some(line);
        }
        if !text.is_empty() || finished {
            output.resize(std::mem::take(&mut self.blank), b'\n');
        }
        match text.strip_prefix(self.open_text.as_str()) {
            Some(added) => output.extend_from_slice(added.as_bytes()),
            None => {
                output.extend_from_slice(REPLACE_LINE);
                output.extend_from_slice(text.as_bytes());
            }
        }
        if finished {
            output.push(b'\n');
            self.open_text.clear();
            self.open_line = None;
        } else {
            text.clone_into(&mut self.open_text);
        }
        if !output.is_empty() {
            pieces.push(Piece::Output(output));
        }
    }

    /// End the unfinished line in the output, because the program went on somewhere else.
    fn abandon_line(&mut self, pieces: &mut Vec<Piece>) {
        if !self.open_text.is_empty() {
            pieces.push(Piece::Output(b"\n".to_vec()));
        }
        self.open_text.clear();
        self.open_line = None;
    }
}

/// A terminal's echo of typed text. It is compared without spaces and line breaks, which a terminal
/// adds where a line wraps.
pub(super) struct Echo {
    expected: VecDeque<char>,
    /// Part of it has been seen on a line that ended, and the rest follows.
    begun: bool,
}

/// How much of an echo was found.
struct Seen {
    /// Where in the text it ends.
    end: usize,
    /// How many of its characters that was.
    matched: usize,
}

impl Echo {
    pub(super) fn of(typed: &str) -> Self {
        Self {
            expected: typed
                .chars()
                .filter(|character| !character.is_whitespace())
                .collect(),
            begun: false,
        }
    }

    /// The echo at the start of `text`, or the part of it that has arrived, or `None` when `text`
    /// starts with something else.
    fn at_start_of(&self, text: &str) -> Option<Seen> {
        let mut seen = Seen { end: 0, matched: 0 };
        for (index, character) in text.char_indices() {
            if character.is_whitespace() {
                continue;
            }
            match self.expected.get(seen.matched) {
                Some(expected) if *expected == character => {
                    seen.matched += 1;
                    seen.end = index + character.len_utf8();
                }
                Some(_) => return None,
                None => return Some(seen),
            }
        }
        Some(seen)
    }

    /// Where the echo is in `text`. One that has only begun to arrive counts at the end of the
    /// first line, where the text was typed.
    pub(super) fn find(&self, text: &str) -> Option<std::ops::Range<usize>> {
        let first = self.expected.front()?;
        text.match_indices(*first).find_map(|(start, _)| {
            let seen = self.at_start_of(text.get(start..)?)?;
            let typed_here = !text.get(..start)?.trim_start().contains('\n');
            (seen.matched == self.expected.len() || typed_here).then_some(start..start + seen.end)
        })
    }
}

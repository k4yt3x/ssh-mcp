//! What a shell has printed and what it is doing: output is buffered so no result repeats output an
//! earlier one returned, and none is skipped without saying so.

use std::{
    collections::VecDeque,
    num::NonZeroU16,
    time::{Duration, Instant},
};

use super::{SETTLE, console::Console, first_line};
use crate::{
    managed::{
        CMD_CONTINUATION, Marker, Piece, WindowsShell, posix_setup_line, split_markers,
        wrap_posix_command,
    },
    output::{
        RAISE_LIMIT, STATUS_TAIL_BYTES, ToolError, clean_terminal_text, floor_char_boundary,
        format_duration, format_size, keep_end, keep_ends,
    },
    terminal::Terminal,
};

/// The most output a shell keeps. Older output is dropped, and a result that would have shown it
/// says how much.
const BUFFER_BYTES: usize = 16 * 1024 * 1024;

/// How long a last line that may go on is held back before it is taken as whole.
const HELD_LINE_WAIT: Duration = Duration::from_millis(50);

/// The characters of a possible question a result quotes.
const QUESTION_CHARS: usize = 120;

/// Whether the server manages the shell's prompts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mode {
    Managed,
    Raw,
}

/// What `view` a shell result shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum View {
    /// The rendered screen when a full-screen program is running, the output stream otherwise.
    Auto,
    Stream,
    Screen,
}

/// Where in the output a result starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadFrom {
    /// Where the last result ended.
    Unread,
    /// As close to the end as fits.
    Latest,
    /// At the start of the last `shell_run` command's output.
    Command,
}

/// What a result has to show, and how.
pub(super) struct ReportRequest {
    pub(super) view: View,
    pub(super) from: ReadFrom,
    pub(super) max_output_bytes: usize,
    /// Where the output ended when the input was typed that the result answers.
    pub(super) input: Option<u64>,
    /// Said before everything else, such as why the wait ended.
    pub(super) notes: Vec<String>,
}

/// How a `shell_run` command is being typed and how its end shows.
#[derive(Debug)]
enum Typing {
    /// A POSIX shell got the whole wrapped command.
    Whole {
        /// Lines of input it spans; a complete command makes the shell print one continuation
        /// prompt fewer than this.
        lines: u64,
        continuation_base: u64,
    },
    /// A Windows shell gets it line by line.
    ByLine {
        /// The lines not typed yet. The exit code comes with the prompt after the last.
        remaining: VecDeque<String>,
        /// The shell asked for another line, and the command has none.
        wants_line: bool,
    },
}

/// A `shell_run` command the shell has not finished.
struct PendingRun {
    command: String,
    started: Instant,
    typing: Typing,
    interrupted_as_incomplete: bool,
    /// `shell_send` typed into the shell while the command ran, so continuation prompts may be
    /// answers to that input rather than a sign the command is incomplete.
    typed_into: bool,
}

impl PendingRun {
    /// Whether the shell is still reading lines of the command (an unclosed quote, bracket or
    /// here-document) after all of them were sent, so it would wait for input forever.
    fn is_incomplete(&self, continuation_count: u64) -> bool {
        !self.interrupted_as_incomplete
            && !self.typed_into
            && match &self.typing {
                Typing::Whole {
                    lines,
                    continuation_base,
                } => continuation_count.saturating_sub(*continuation_base) >= *lines,
                Typing::ByLine { wants_line, .. } => *wants_line,
            }
    }

    /// How the command ended: with its exit code when the shell reported one, interrupted when the
    /// prompt came back without it.
    fn outcome(self, code: Option<i32>) -> RunOutcome {
        if self.interrupted_as_incomplete {
            return RunOutcome::Incomplete {
                command: self.command,
            };
        }
        let elapsed = self.started.elapsed();
        match code {
            Some(code) => RunOutcome::Exited {
                command: self.command,
                code,
                elapsed,
            },
            None => RunOutcome::Interrupted {
                command: self.command,
                elapsed,
            },
        }
    }
}

/// How a `shell_run` command ended, reported once.
#[derive(Debug, PartialEq, Eq)]
enum RunOutcome {
    Exited {
        command: String,
        code: i32,
        elapsed: Duration,
    },
    Interrupted {
        command: String,
        elapsed: Duration,
    },
    Incomplete {
        command: String,
    },
}

impl RunOutcome {
    fn describe(&self) -> String {
        match self {
            Self::Exited {
                command,
                code,
                elapsed,
            } => format!(
                "`{}` exited with code {code} after {}",
                first_line(command),
                format_duration(*elapsed)
            ),
            Self::Interrupted { command, elapsed } => format!(
                "`{}` ended without an exit code after {}: it was interrupted, or the shell could not parse it",
                first_line(command),
                format_duration(*elapsed)
            ),
            Self::Incomplete { command } => format!(
                "`{}` was incomplete (an unclosed quote, bracket or here-document), so it was canceled",
                first_line(command)
            ),
        }
    }
}

/// Why a shell has ended.
#[derive(Clone, Debug)]
pub(super) enum Closed {
    /// The program exited or the server closed its channel, as described.
    Exited(String),
    /// The whole connection ended, so nobody knows how the program did.
    ConnectionLost,
}

impl Closed {
    /// How the shell ended, for a refusal.
    pub(super) fn describe(&self, number: u32) -> String {
        match self {
            Self::Exited(description) => format!("Shell {number} has exited ({description})."),
            Self::ConnectionLost => format!(
                "Shell {number} is gone: the connection to the server ended. Connect again."
            ),
        }
    }
}

/// What one shell has printed and what it is doing, behind the shell's lock.
pub(super) struct ShellState {
    /// Marks the prompts that are this server's, so output cannot fake one.
    pub(super) nonce: String,
    pub(super) mode: Mode,
    /// The managed-mode setup line has been sent, so a prompt marker means the shell answered it.
    setup_sent: bool,
    /// The shell answered the setup after `shell_open` returned; the next result says so once.
    pub(super) managed_late: bool,
    pub(super) buffer: OutputBuffer,
    pub(super) terminal: Terminal,
    /// Present for a Windows server, whose output is what its console draws.
    console: Option<Console>,
    /// The Windows shell being managed.
    windows_shell: Option<WindowsShell>,
    /// What has to be typed next: the next line of a command, or an answer to a program that asked
    /// about the terminal.
    typing: Vec<u8>,
    /// How many times something taken from `typing` is still being sent.
    pub(super) sending: usize,
    /// An answer was typed since the last command started, so part of one may be waiting in the
    /// input line.
    answered: bool,
    marker_carry: Vec<u8>,
    continuation_count: u64,
    /// The buffer offset right after the most recent prompt.
    pub(super) prompt_offset: u64,
    at_prompt: bool,
    /// A done or wake marker came, and the prompt the shell prints after it has not. That prompt
    /// ends no command, so it must not end one started in between.
    prompt_owed: bool,
    /// `shell_send` typed text at the prompt without ending the line, which a `shell_run` command
    /// would be appended to.
    typed_pending: bool,
    run: Option<PendingRun>,
    /// How many `shell_run` commands there have been. A Windows shell's prompt repeats it.
    run_number: u32,
    /// Where the output of the last one starts.
    command_start: Option<u64>,
    /// Outcomes no result has reported yet, oldest first.
    finished: VecDeque<RunOutcome>,
    pub(super) closed: Option<Closed>,
    /// A result has said the shell ended, and nothing of it is left to read.
    pub(super) closed_reported: bool,
    pub(super) last_output: Instant,
}

impl ShellState {
    pub(super) fn new(
        rows: NonZeroU16,
        columns: NonZeroU16,
        nonce: String,
        windows_server: bool,
    ) -> Self {
        Self {
            mode: Mode::Raw,
            setup_sent: false,
            managed_late: false,
            buffer: OutputBuffer::new(),
            terminal: Terminal::new(rows, columns, windows_server),
            console: windows_server.then(|| Console::new(nonce.clone())),
            windows_shell: None,
            typing: Vec::new(),
            sending: 0,
            answered: false,
            marker_carry: Vec::new(),
            continuation_count: 0,
            prompt_offset: 0,
            at_prompt: false,
            prompt_owed: false,
            typed_pending: false,
            run: None,
            run_number: 0,
            command_start: None,
            finished: VecDeque::new(),
            closed: None,
            closed_reported: false,
            last_output: Instant::now(),
            nonce,
        }
    }

    /// Whether the shell is managed and waits for a command.
    fn at_managed_prompt(&self) -> bool {
        self.mode == Mode::Managed && self.at_prompt
    }

    /// Take in bytes the shell printed.
    pub(super) fn ingest(&mut self, bytes: &[u8]) {
        self.terminal.process(bytes);
        let pieces = match &mut self.console {
            Some(console) => console.read(self.terminal.take_lines(false)),
            None => split_markers(&mut self.marker_carry, bytes, &self.nonce),
        };
        self.take_pieces(pieces);
        let answers = self.terminal.take_answers();
        // At the prompt no program waits for an answer, and it would end up in the next command.
        if !answers.is_empty() && !self.at_managed_prompt() {
            self.typing.extend(answers);
            self.answered = true;
        }
    }

    fn take_pieces(&mut self, pieces: Vec<Piece>) {
        for piece in pieces {
            match piece {
                Piece::Output(output) => {
                    self.buffer.append(&output);
                    self.last_output = Instant::now();
                }
                Piece::Marker(marker) => self.take_marker(&marker),
            }
        }
    }

    fn take_marker(&mut self, marker: &Marker) {
        match marker {
            Marker::Continuation => match &mut self.run {
                Some(PendingRun {
                    typing:
                        Typing::ByLine {
                            remaining,
                            wants_line,
                        },
                    ..
                }) => {
                    // The last line asks for the exit code, which the command must be complete
                    // for.
                    if remaining.len() > 1 {
                        self.type_next_line(CMD_CONTINUATION);
                    } else {
                        *wants_line = true;
                    }
                }
                _ => self.continuation_count += 1,
            },
            Marker::Done(code) => {
                // The prompt follows at once, and input sent before it is drawn waits in the
                // terminal, so the shell counts as at its prompt from here.
                self.at_prompt = true;
                self.prompt_owed = true;
                self.finish_run(*code);
            }
            Marker::Wake => self.prompt_owed = true,
            Marker::Prompt => {
                self.prompt_offset = self.buffer.end();
                if self.mode == Mode::Raw && self.setup_sent {
                    self.mode = Mode::Managed;
                    self.managed_late = true;
                }
                if std::mem::take(&mut self.prompt_owed) {
                    return;
                }
                if let Some(PendingRun {
                    typing: Typing::ByLine { .. },
                    ..
                }) = &self.run
                {
                    self.type_next_line("");
                    return;
                }
                self.at_prompt = true;
                self.typed_pending = false;
                self.finish_run(None);
            }
        }
    }

    fn finish_run(&mut self, code: Option<i32>) {
        if let Some(run) = self.run.take() {
            self.finished.push_back(run.outcome(code));
        }
    }

    /// Type the next line of the command that is running, if it has one. `prompt` is what the shell
    /// shows before it.
    fn type_next_line(&mut self, prompt: &str) {
        if let Some(PendingRun {
            typing: Typing::ByLine { remaining, .. },
            ..
        }) = &mut self.run
            && let Some(line) = remaining.pop_front()
        {
            self.type_line(prompt, &line);
        }
    }

    /// Type `line` into a Windows shell after `prompt`.
    fn type_line(&mut self, prompt: &str, line: &str) {
        self.typing.extend(line.bytes());
        self.typing.push(b'\r');
        if let Some(console) = &mut self.console {
            console.expect_echo(prompt, line);
        }
    }

    /// What has to be typed into the shell now.
    pub(super) fn take_typing(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.typing)
    }

    /// How soon [`ShellState::look_again`] has something to do if nothing else is printed.
    pub(super) fn look_again_in(&self) -> Option<Duration> {
        let held = self.terminal.holds_line().then_some(HELD_LINE_WAIT);
        let prompt = self.console.as_ref().and_then(Console::prompt_wait);
        held.into_iter().chain(prompt).min()
    }

    /// Act on what was waiting to see what is printed next: with `quiet`, nothing was.
    pub(super) fn look_again(&mut self, quiet: bool) {
        let Some(console) = &mut self.console else {
            return;
        };
        let mut pieces = Vec::new();
        if quiet && self.terminal.holds_line() {
            pieces = console.read(self.terminal.take_lines(true));
        }
        if console.take_prompt() {
            pieces.push(Piece::Marker(Marker::Prompt));
        }
        self.take_pieces(pieces);
    }

    /// The shell of a Windows server whose prompt the output ends with, if it does.
    pub(super) fn windows_shell_at_prompt(&self) -> Option<WindowsShell> {
        WindowsShell::from_prompt(self.console.as_ref()?.open_text())
    }

    /// Whether the program on a Windows server has stopped in the middle of a line, as one that
    /// shows a prompt of its own does.
    pub(super) fn is_mid_line(&self) -> bool {
        self.console
            .as_ref()
            .is_some_and(|console| !console.open_text().trim().is_empty())
    }

    /// Prepare the managed-mode setup and return what to type for it.
    pub(super) fn start_setup(&mut self, windows_shell: Option<WindowsShell>) -> Vec<u8> {
        self.setup_sent = true;
        self.windows_shell = windows_shell;
        if let Some(console) = &mut self.console {
            console.start_setup();
        }
        match windows_shell {
            Some(shell) => format!("{}\r", shell.setup_line(&self.nonce)),
            None => posix_setup_line(&self.nonce),
        }
        .into_bytes()
    }

    /// Record that `shell_run` is about to run `command` and return what to type for it, refusing
    /// when the shell is not at a clean prompt.
    pub(super) fn start_run(&mut self, number: u32, command: &str) -> Result<Vec<u8>, ToolError> {
        if self.mode == Mode::Raw {
            return Err(ToolError::new(format!(
                "Shell {number} is in raw mode, so it cannot report when a command ends; use shell_send and shell_read."
            )));
        }
        if let Some(closed) = &self.closed {
            return Err(ToolError::new(closed.describe(number)));
        }
        if let Some(run) = &self.run {
            return Err(ToolError::new(format!(
                "Shell {number} is still running `{}`. Use shell_read to wait for it, or shell_send to end it: keys [\"ctrl+c\"] stops a command, and a shell or REPL running in it takes its own exit command, such as `exit`.",
                first_line(&run.command)
            )));
        }
        if !self.at_prompt {
            return Err(ToolError::new(format!(
                "Shell {number} is not at its prompt: a program is running in it. Use shell_read to watch it or shell_send to interact."
            )));
        }
        if self.typed_pending {
            let clear = if self.console.is_some() {
                "escape"
            } else {
                "ctrl+u"
            };
            return Err(ToolError::new(format!(
                "Shell {number} has a partly typed line, which the command would be appended to. Finish it with shell_send keys [\"enter\"], or clear it with keys [\"{clear}\"]."
            )));
        }
        self.run_number += 1;
        let typing = match self.windows_shell {
            Some(shell) => {
                let mut remaining = shell.command_lines(command, &self.nonce, self.run_number);
                if let Some(first) = remaining.pop_front() {
                    self.type_line("", &first);
                }
                if let Some(console) = &mut self.console {
                    console.start_run(self.run_number);
                }
                Typing::ByLine {
                    remaining,
                    wants_line: false,
                }
            }
            None => {
                // ctrl+u clears what a program left of an answer about the terminal.
                if std::mem::take(&mut self.answered) {
                    self.typing.push(0x15);
                }
                let wrapped = wrap_posix_command(command, &self.nonce);
                self.typing.extend(wrapped.bytes());
                Typing::Whole {
                    lines: wrapped.matches('\n').count() as u64,
                    continuation_base: self.continuation_count,
                }
            }
        };
        self.at_prompt = false;
        self.command_start = Some(self.buffer.end());
        self.run = Some(PendingRun {
            command: command.to_owned(),
            started: Instant::now(),
            typing,
            interrupted_as_incomplete: false,
            typed_into: false,
        });
        Ok(self.take_typing())
    }

    /// Whether waiting would not change what [`ShellState::start_run`] does: the shell is at its
    /// prompt with nothing on its way to it, or something other than a missing prompt is in the
    /// way.
    pub(super) fn is_ready_or_refusing(&self) -> bool {
        (self.at_prompt && self.sending == 0)
            || self.mode == Mode::Raw
            || self.closed.is_some()
            || self.run.is_some()
    }

    /// Whether a `shell_run` command is running.
    pub(super) fn is_running(&self) -> bool {
        self.run.is_some()
    }

    /// Whether a `shell_run` command ended that no result has reported.
    pub(super) fn has_unreported_end(&self) -> bool {
        !self.finished.is_empty()
    }

    /// Forget the running command because it could not be typed. The shell is not taken to be at
    /// its prompt, since part of the command may have been.
    pub(super) fn abandon_run(&mut self) {
        self.run = None;
    }

    /// Whether the running command is incomplete, and nothing has been done about it yet.
    pub(super) fn is_run_incomplete(&self) -> bool {
        self.run
            .as_ref()
            .is_some_and(|run| run.is_incomplete(self.continuation_count))
    }

    /// Mark the running command as canceled for being incomplete. Returns whether it was.
    pub(super) fn cancel_incomplete_run(&mut self) -> bool {
        if self.closed.is_some() || !self.is_run_incomplete() {
            return false;
        }
        if let Some(run) = &mut self.run {
            run.interrupted_as_incomplete = true;
        }
        true
    }

    /// Note that `shell_send` types `bytes`, and return where the output ends before the answer.
    pub(super) fn note_typed(&mut self, bytes: &[u8]) -> u64 {
        if self.at_managed_prompt() {
            let clears_line = if self.console.is_some() { 0x1b } else { 0x15 };
            for byte in bytes {
                match *byte {
                    b'\r' | b'\n' => {
                        self.at_prompt = false;
                        self.typed_pending = false;
                        break;
                    }
                    // ctrl+c abandons the line for a new prompt.
                    0x03 => self.typed_pending = false,
                    byte if byte == clears_line => self.typed_pending = false,
                    _ => self.typed_pending = true,
                }
            }
        }
        if let Some(run) = &mut self.run {
            run.typed_into = true;
            // ctrl+c ends the whole command, so its other lines are not typed. The last one asks
            // for the exit code.
            if let Typing::ByLine { remaining, .. } = &mut run.typing
                && bytes.contains(&0x03)
            {
                remaining.drain(..remaining.len().saturating_sub(1));
            }
        }
        self.buffer.end()
    }

    /// What the shell is doing, for the connection status.
    pub(super) fn describe_activity(&self) -> String {
        if self.closed.is_some() {
            "exited".to_owned()
        } else if let Some(run) = &self.run {
            format!(
                "running `{}` for {}",
                first_line(&run.command),
                format_duration(run.started.elapsed())
            )
        } else if self.mode == Mode::Raw {
            "no prompt detection".to_owned()
        } else if self.at_prompt {
            "at the prompt".to_owned()
        } else {
            "busy".to_owned()
        }
    }

    /// The result every shell tool returns: the state of shell `number`, then output.
    pub(super) fn report(
        &mut self,
        number: u32,
        request: ReportRequest,
    ) -> Result<String, ToolError> {
        if request.from == ReadFrom::Command && self.command_start.is_none() {
            return Err(ToolError::new(format!(
                "Shell {number} has run no shell_run command, so from \"command\" has nothing to return."
            )));
        }
        let use_screen = match request.view {
            View::Screen => true,
            View::Stream => false,
            View::Auto => self.terminal.screen().alternate_screen(),
        };
        let (body, waiting) = if use_screen {
            (self.screen_body(request.max_output_bytes), 0)
        } else {
            self.stream_body(&request)
        };

        let mut lines = request.notes;
        if std::mem::take(&mut self.managed_late) {
            lines.push(
                "the shell answered the managed-mode setup late, so it is now in managed mode: shell_run reports exit codes"
                    .to_owned(),
            );
        }
        lines.extend(self.finished.drain(..).map(|outcome| outcome.describe()));
        match &self.closed {
            Some(Closed::ConnectionLost) => {
                if let Some(run) = &self.run {
                    lines.push(format!(
                        "`{}` was running when the connection to the server ended, so whether it finished is unknown",
                        first_line(&run.command)
                    ));
                }
                lines.push(
                    "the connection to the server has ended, and this shell with it; connect again"
                        .to_owned(),
                );
                self.closed_reported = true;
            }
            Some(Closed::Exited(description)) => {
                let exited = format!("the shell has exited ({description})");
                lines.push(if waiting > 0 {
                    format!("{exited}; read the rest of its output with shell_read")
                } else {
                    self.closed_reported = true;
                    format!("{exited}; shell {number} is gone")
                });
            }
            None => lines.push(if let Some(run) = &self.run {
                format!(
                    "`{}` is still running after {}; it keeps running, so use shell_read to wait for it or shell_send to interact",
                    first_line(&run.command),
                    format_duration(run.started.elapsed())
                )
            } else if self.at_managed_prompt() {
                "at the prompt".to_owned()
            } else if self.mode == Mode::Raw {
                "raw mode: there is no prompt detection".to_owned()
            } else {
                "a program is running".to_owned()
            }),
        }
        // A full-screen program's last line is screen content, not a question.
        if self.closed.is_none()
            && !self.terminal.screen().alternate_screen()
            && !self.at_managed_prompt()
            && self.last_output.elapsed() >= SETTLE
            && let Some(line) = waiting_prompt(&self.buffer)
        {
            lines.push(format!("possibly waiting for input: {line:?}"));
        }
        Ok(format!("[shell {number}: {}]{body}", lines.join("; ")))
    }

    fn screen_body(&mut self, max_output_bytes: usize) -> String {
        let dropped = self.buffer.dropped_unread();
        self.buffer.mark_reported();
        let screen = self.terminal.screen();
        let (row, column) = screen.cursor_position();
        let (_, width) = screen.size();
        // A Windows console draws the rows of a full-screen program without a break between them,
        // which does not make them one line.
        let drawn_whole = self.console.is_some() && screen.alternate_screen();
        let wraps: Vec<bool> = (0..row)
            .map(|earlier| !drawn_whole && screen.row_wrapped(earlier))
            .collect();
        // The cursor's place in the text, where a line wrapped across rows is one line.
        let cursor_line = 1 + wraps.iter().filter(|wraps| !**wraps).count();
        let continued_rows = wraps.iter().rev().take_while(|wraps| **wraps).count();
        let cursor_column = continued_rows * usize::from(width.get()) + usize::from(column) + 1;
        let rows = screen.rows(0, width.get()).zip(0..).map(|(row, index)| {
            let wraps = !drawn_whole && screen.row_wrapped(index);
            (row, wraps)
        });
        let (contents, note) = screen_text(rows, max_output_bytes);
        let mut body = String::new();
        if dropped > 0 {
            body.push_str(&format!(
                "\n[{} of output was dropped]",
                format_size(dropped)
            ));
        }
        body.push_str(&format!(
            "\n--- screen (cursor at line {cursor_line}, column {cursor_column}; it replaces the output since the last result) ---\n{contents}"
        ));
        if let Some(note) = note {
            body.push('\n');
            body.push_str(&note);
        }
        body
    }

    /// The output a result shows, and how much more waits for the next read. While something runs,
    /// the oldest unread output comes first and what does not fit waits, so it can be followed
    /// without gaps. Once the shell is back at its prompt, all of it is shown, with the middle left
    /// out when it does not fit. Output left unread from before the last command, or before the
    /// input the result answers, is shown apart from it, as far as there is room.
    fn stream_body(&mut self, request: &ReportRequest) -> (String, u64) {
        let limit = request.max_output_bytes;
        if let (ReadFrom::Command, Some(start)) = (request.from, self.command_start) {
            self.buffer.reported = start;
        }
        let mut text = String::new();
        let dropped = self.buffer.dropped_unread();
        if dropped > 0 {
            text.push_str(&format!(
                "\n[{} of earlier output was dropped before it was read]",
                format_size(dropped)
            ));
        }
        let unread = self.buffer.unread();
        if request.from == ReadFrom::Latest {
            let whole = self.buffer.take_rest();
            let (latest, skipped) = keep_end(&whole, limit);
            if skipped > 0 {
                text.push_str(&format!(
                    "\n[{} of unread output skipped]",
                    format_size(skipped as u64)
                ));
            }
            push_output(&mut text, latest);
            return (text, 0);
        }

        let (what, start) = match request.input {
            Some(offset) => ("this input", offset),
            None => ("the last command", self.command_start.unwrap_or(0)),
        };
        let mut start = start.max(unread);
        // The rest of the line the input was typed on belongs to it: it is the prompt.
        if request.input.is_some() && !self.buffer.between(unread, start).contains(&b'\n') {
            start = unread;
        }
        let before = self.buffer.text(unread, start);
        self.buffer.reported = start;
        let (shown, waiting) = if self.at_managed_prompt() {
            let recall = match self.command_start {
                Some(command) if command <= start => {
                    "shell_read with from \"command\" and a larger max_output_bytes returns it"
                }
                _ => RAISE_LIMIT,
            };
            (keep_ends(&self.buffer.take_rest(), limit, recall), 0)
        } else {
            self.buffer.take_text(limit)
        };
        if !before.trim().is_empty() {
            let (kept, omitted) = keep_end(&before, limit.saturating_sub(shown.len()));
            text.push_str(&format!("\n--- unread output from before {what} ---"));
            if omitted > 0 {
                text.push_str(&format!("\n[{} left out]", format_size(omitted as u64)));
            }
            push_output(&mut text, kept);
            text.push_str("\n--- output since ---");
        }
        push_output(&mut text, &shown);
        if waiting > 0 {
            text.push_str(&format!(
                "\n[{} more output is waiting; shell_read returns the next part, or with from \"latest\" skips to the end]",
                format_size(waiting)
            ));
        }
        (text, waiting)
    }

    /// What `shell_close` reports of commands and output nobody has read.
    pub(super) fn final_report(&mut self, number: u32, max_output_bytes: usize) -> String {
        let mut status: Vec<String> = self
            .finished
            .drain(..)
            .map(|outcome| outcome.describe())
            .collect();
        if let Some(run) = &self.run {
            let ending = if self.closed.is_some() {
                "did not finish before the shell exited"
            } else {
                "was still running and was hung up"
            };
            status.push(format!("`{}` {ending}", first_line(&run.command)));
        }
        status.push("closed".to_owned());
        let mut text = format!("[shell {number}: {}]", status.join("; "));
        let dropped = self.buffer.dropped_unread();
        if dropped > 0 {
            text.push_str(&format!(
                "\n[{} of earlier output was dropped before it was read]",
                format_size(dropped)
            ));
        }
        let unread = self.buffer.take_rest();
        if !unread.trim().is_empty() {
            text.push_str("\n--- output not read before closing ---");
            push_output(
                &mut text,
                &keep_ends(&unread, max_output_bytes, "it went with the shell"),
            );
        }
        text
    }
}

/// Add `output` below what `text` has, without the line breaks it ends with.
fn push_output(text: &mut String, output: &str) {
    let output = output.trim_end_matches('\n');
    if !output.trim().is_empty() {
        text.push('\n');
        text.push_str(output);
    }
}

/// The lines of a rendered screen as text: the rows a long line wrapped across are joined, the
/// spaces that pad each line and the empty lines below the last one with text are left out, and
/// no more lines are kept than fit in `max_bytes`, a first line longer than that being cut. Takes
/// each row with whether it wraps onto the next, and returns the text and a note on what was left
/// out.
fn screen_text(
    rows: impl Iterator<Item = (String, bool)>,
    max_bytes: usize,
) -> (String, Option<String>) {
    let mut lines = Vec::new();
    let mut line = String::new();
    for (row, wraps) in rows {
        line.push_str(&row);
        if !wraps {
            lines.push(std::mem::take(&mut line).trim_end().to_owned());
        }
    }
    if !line.is_empty() {
        lines.push(line.trim_end().to_owned());
    }
    let used = lines
        .iter()
        .rposition(|line| !line.is_empty())
        .map_or(0, |last| last + 1);
    let mut text = String::new();
    let mut shown = 0;
    let mut first_cut = false;
    for line in lines.iter().take(used) {
        let separator = usize::from(shown > 0);
        if text.len() + separator + line.len() > max_bytes {
            if shown == 0 {
                text.push_str(
                    line.get(..floor_char_boundary(line, max_bytes))
                        .unwrap_or_default(),
                );
                shown = 1;
                first_cut = true;
            }
            break;
        }
        if separator > 0 {
            text.push('\n');
        }
        text.push_str(line);
        shown += 1;
    }
    let left_out = match used - shown {
        0 => None,
        1 => Some("1 more line is left out".to_owned()),
        lines => Some(format!("{lines} more lines are left out")),
    };
    let note = match (first_cut, left_out) {
        (false, None) => None,
        (true, None) => Some("[the line is cut to stay within max_output_bytes]".to_owned()),
        (false, Some(left_out)) => Some(format!("[{left_out} to stay within max_output_bytes]")),
        (true, Some(left_out)) => Some(format!(
            "[the first line is cut, and {left_out}, to stay within max_output_bytes]"
        )),
    };
    (text, note)
}

/// The output kept, addressed by absolute byte offsets since the shell opened.
pub(super) struct OutputBuffer {
    data: VecDeque<u8>,
    start: u64,
    /// Everything before this has been returned.
    pub(super) reported: u64,
}

impl OutputBuffer {
    pub(super) fn new() -> Self {
        Self {
            data: VecDeque::new(),
            start: 0,
            reported: 0,
        }
    }

    pub(super) fn end(&self) -> u64 {
        self.start + self.data.len() as u64
    }

    /// Where the output starts that has not been returned and is still held.
    pub(super) fn unread(&self) -> u64 {
        self.reported.max(self.start)
    }

    /// How many bytes were dropped before they could be returned.
    fn dropped_unread(&self) -> u64 {
        self.start.saturating_sub(self.reported)
    }

    pub(super) fn append(&mut self, bytes: &[u8]) {
        self.data.extend(bytes);
        let excess = self.data.len().saturating_sub(BUFFER_BYTES);
        if excess > 0 {
            self.data.drain(..excess);
            self.start += excess as u64;
        }
    }

    /// Bytes from `from` up to `to` that are still held.
    fn between(&self, from: u64, to: u64) -> Vec<u8> {
        let index = |offset: u64| {
            usize::try_from(offset.saturating_sub(self.start))
                .unwrap_or(usize::MAX)
                .min(self.data.len())
        };
        let (first, last) = (index(from), index(to));
        if first >= last {
            return Vec::new();
        }
        self.data.range(first..last).copied().collect()
    }

    /// Output from `from` up to `to` as text.
    pub(super) fn text(&self, from: u64, to: u64) -> String {
        clean_terminal_text(&self.between(from, to))
    }

    /// The last `bytes` bytes held.
    pub(super) fn tail(&self, bytes: usize) -> Vec<u8> {
        self.between(self.end().saturating_sub(bytes as u64), self.end())
    }

    /// Take up to `limit` bytes that have not been returned, cut after a newline when the limit
    /// cuts the output. Returns them as text, and how many are left.
    fn take_text(&mut self, limit: usize) -> (String, u64) {
        self.reported = self.unread();
        let mut bytes = self.between(self.reported, self.end());
        if bytes.len() > limit {
            let first_character = bytes
                .first()
                .map_or(1, |first| utf8_sequence_length(*first))
                .min(bytes.len());
            bytes.truncate(limit);
            match bytes.iter().rposition(|byte| *byte == b'\n') {
                Some(newline) => bytes.truncate(newline + 1),
                None => bytes.truncate(complete_utf8_prefix(&bytes)),
            }
            if bytes.is_empty() {
                // A limit smaller than the first character still returns it, so reads advance.
                bytes = self.between(self.reported, self.reported + first_character as u64);
            }
        }
        self.reported += bytes.len() as u64;
        (clean_terminal_text(&bytes), self.end() - self.reported)
    }

    /// Take everything that has not been returned, as text.
    fn take_rest(&mut self) -> String {
        let text = self.text(self.unread(), self.end());
        self.mark_reported();
        text
    }

    fn mark_reported(&mut self) {
        self.reported = self.end();
    }
}

/// The length of `bytes` without a UTF-8 character cut off at its end, so a limited read never
/// splits one character across two results.
fn complete_utf8_prefix(bytes: &[u8]) -> usize {
    let tail_start = bytes.len().saturating_sub(3);
    for index in (tail_start..bytes.len()).rev() {
        let byte = bytes.get(index).copied().unwrap_or_default();
        if byte & 0xc0 == 0x80 {
            continue;
        }
        let length = utf8_sequence_length(byte);
        return if index + length > bytes.len() {
            index
        } else {
            bytes.len()
        };
    }
    bytes.len()
}

/// The length of the UTF-8 sequence `first` starts, or 1 for a byte that starts none.
fn utf8_sequence_length(first: u8) -> usize {
    match first {
        0xf0..=0xf7 => 4,
        0xe0..=0xef => 3,
        0xc0..=0xdf => 2,
        _ => 1,
    }
}

/// The unfinished last line of output when it looks like a question: output that stopped without
/// a newline, such as `Password:` or `[Y/n]`.
fn waiting_prompt(buffer: &OutputBuffer) -> Option<String> {
    let tail = buffer.tail(STATUS_TAIL_BYTES);
    if tail.ends_with(b"\n") {
        return None;
    }
    let text = clean_terminal_text(&tail);
    let line = text.rsplit('\n').next()?.trim_end();
    if line.is_empty() {
        return None;
    }
    let skip = line.chars().count().saturating_sub(QUESTION_CHARS);
    Some(line.chars().skip(skip).collect())
}

#[cfg(test)]
mod tests;

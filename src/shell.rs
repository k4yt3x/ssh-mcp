//! Persistent shells: a pseudo-terminal on its own channel, driven by the shell tools.
//!
//! In managed mode the server sets the shell's prompts so it can tell when the shell is at one, and
//! runs each `shell_run` command so the shell reports its exit code. That lets a result say whether
//! the shell is at its prompt, which command finished and how, and whether a command was left
//! incomplete. Raw mode leaves the terminal untouched.

mod console;
mod state;
mod until;

use std::{
    collections::BTreeMap,
    num::NonZeroU16,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use russh::{ChannelMsg, ChannelReadHalf, ChannelWriteHalf, client::Msg};
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;

pub(crate) use self::state::{ReadFrom, View};
use self::{
    state::{Closed, Mode, ReportRequest, ShellState},
    until::UntilSearch,
};
use crate::{
    client::{
        CLOSE_TIMEOUT, ChannelPurpose, REQUEST_TIMEOUT, SshHandle, best_effort, bounded,
        open_session_channel,
    },
    managed::wake_line,
    output::{
        PROGRESS_INTERVAL, Progress, STATUS_TAIL_BYTES, ToolError, ceil_char_boundary,
        format_duration, format_size, last_output_line, lock, random_hex, signal_label,
    },
};

/// How long output has to stop before `shell_send` and `shell_read` consider it settled.
const SETTLE: Duration = Duration::from_millis(800);

/// How long the login output has to stop before `shell_open` sends the managed-mode setup.
const LOGIN_SETTLE: Duration = Duration::from_millis(400);

/// The most columns or rows a terminal may have; the rendered screen is allocated whole.
pub(crate) const MAX_TERMINAL_SIDE: u16 = 1000;

/// How long `shell_open` waits for the login output to settle and for the shell to answer the
/// managed-mode setup.
const OPEN_WAIT: Duration = Duration::from_secs(5);

/// How long `shell_open` waits for the prompt of a Windows shell, and then for the shell to answer
/// the setup. PowerShell takes seconds to start, and prints its banner long before its prompt.
const WINDOWS_OPEN_WAIT: Duration = Duration::from_secs(20);

/// How long canceling an incomplete command waits for the prompt after each of its steps.
const INTERRUPT_SETTLE: Duration = Duration::from_millis(500);

/// How long canceling an incomplete command waits for a Windows shell, which has a line to answer
/// after its prompt is back.
const WINDOWS_INTERRUPT_SETTLE: Duration = Duration::from_secs(5);

/// How long `shell_run` waits for a shell to come back to its prompt before it refuses.
const PROMPT_GRACE: Duration = Duration::from_millis(500);

/// How long the shell has to take input. A program that stops reading its terminal stops the
/// channel from taking more, and russh itself would wait forever.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// How many writes the server itself has to make may wait for the shell to take them.
const TYPING_QUEUE: usize = 64;

/// The most characters of a command a result quotes.
const COMMAND_LABEL_CHARS: usize = 60;

/// The shells of one connection.
#[derive(Default)]
pub(crate) struct ShellTable {
    last_number: u32,
    shells: BTreeMap<u32, Arc<Shell>>,
}

impl ShellTable {
    /// The shell numbered `number`.
    fn get(&self, number: u32) -> Result<Arc<Shell>, ToolError> {
        self.shells
            .get(&number)
            .cloned()
            .ok_or_else(|| no_such_shell(number))
    }

    /// One line per shell, for the connection status.
    pub(crate) fn describe(&self) -> Vec<String> {
        self.shells
            .values()
            .map(|shell| {
                let state = shell.lock();
                let mode = match state.mode {
                    Mode::Managed => "managed",
                    Mode::Raw => "raw",
                };
                format!(
                    "shell {} ({}, {mode}): {}",
                    shell.number,
                    shell.program,
                    state.describe_activity()
                )
            })
            .collect()
    }
}

fn no_such_shell(number: u32) -> ToolError {
    ToolError::new(format!(
        "This connection has no shell {number}. Use connection_status to see its shells."
    ))
}

/// One persistent shell.
pub(crate) struct Shell {
    number: u32,
    program: String,
    /// The server runs Windows, so the output is read off the terminal's screen.
    windows_server: bool,
    writer: ChannelWriteHalf<Msg>,
    /// Ends the task that reads the shell's output. russh does not end a channel's output when the
    /// channel is closed on this side.
    stop: CancellationToken,
    state: Mutex<ShellState>,
    changed: Notify,
}

impl Shell {
    fn lock(&self) -> MutexGuard<'_, ShellState> {
        lock(&self.state)
    }

    fn mark_closed(&self, closed: Closed) {
        let mut state = self.lock();
        state.look_again(true);
        if state.closed.is_none() {
            state.closed = Some(closed);
        }
    }

    /// Send `bytes` to the shell, giving up after [`WRITE_TIMEOUT`] or when `cancel` fires.
    async fn write(
        &self,
        bytes: &[u8],
        cancel: Option<&CancellationToken>,
    ) -> Result<(), ToolError> {
        let canceled = async {
            match cancel {
                Some(cancel) => cancel.cancelled().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            written = tokio::time::timeout(WRITE_TIMEOUT, self.writer.data(bytes)) => match written {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) => Err(ToolError::new(format!(
                    "Input could not be sent to the shell: {error}"
                ))),
                Err(_) => Err(ToolError::new(format!(
                    "The shell did not take the input within {}: the program in it is not reading its terminal. Part of the input may have been typed.",
                    format_duration(WRITE_TIMEOUT)
                ))),
            },
            () = canceled => Err(ToolError::new(
                "The call was canceled while the input was being sent; part of it may have been typed.",
            )),
        }
    }

    /// Wait until `check` says so, `deadline` passes, or `cancel` fires, reporting the last line of
    /// output as progress. `check` returns `None` when done, or the time to look again even if
    /// nothing changes.
    async fn wait<F>(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        progress: &mut Progress,
        mut check: F,
    ) -> WaitEnd
    where
        F: FnMut(&ShellState) -> Option<Option<Instant>>,
    {
        loop {
            // A canceled call must not go on to consume output or outcomes.
            if cancel.is_cancelled() {
                return WaitEnd::Canceled;
            }
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let (recheck_at, status_line) = {
                let state = self.lock();
                match check(&state) {
                    None => return WaitEnd::Done,
                    Some(at) => (at, last_output_line(&state.buffer.tail(STATUS_TAIL_BYTES))),
                }
            };
            if let Some(line) = status_line {
                progress.report(&line).await;
            }
            let mut wake = deadline.min(Instant::now() + PROGRESS_INTERVAL);
            if let Some(at) = recheck_at {
                wake = wake.min(at);
            }
            tokio::select! {
                biased;
                () = cancel.cancelled() => return WaitEnd::Canceled,
                () = &mut notified => {}
                () = tokio::time::sleep_until(tokio::time::Instant::from_std(wake)) => {
                    if Instant::now() >= deadline {
                        return WaitEnd::TimedOut;
                    }
                }
            }
        }
    }

    /// Wait up to `limit` for the pending `shell_run` command to end. Returns whether it did.
    async fn wait_for_run_end(&self, limit: Duration) -> bool {
        // The steps that cancel an incomplete command finish even when the call is canceled, so
        // the shell is not left halfway.
        let never = CancellationToken::new();
        let end = self
            .wait(
                Instant::now() + limit,
                &never,
                &mut Progress::none(),
                |state| {
                    if !state.is_running() || state.closed.is_some() {
                        None
                    } else {
                        Some(None)
                    }
                },
            )
            .await;
        matches!(end, WaitEnd::Done)
    }

    /// Cancel the pending `shell_run` command when the shell is still reading lines of it after
    /// all were sent: ctrl+c, then, when no prompt follows within [`INTERRUPT_SETTLE`], a line
    /// that prints a wake marker. zsh without its line editor takes ctrl+c at a continuation
    /// prompt silently and acts on it when the next line arrives, discarding that line; a shell
    /// that acted on ctrl+c already runs the line, and its wake marker keeps the prompt after it
    /// from ending a later command. Returns whether the command was incomplete.
    async fn cancel_if_incomplete(&self) -> Result<bool, ToolError> {
        if !self.lock().cancel_incomplete_run() {
            return Ok(false);
        }
        self.write(b"\x03", None).await?;
        if self.windows_server {
            self.wait_for_run_end(WINDOWS_INTERRUPT_SETTLE).await;
            return Ok(true);
        }
        if self.wait_for_run_end(INTERRUPT_SETTLE).await {
            return Ok(true);
        }
        let wake_line = wake_line(&self.lock().nonce);
        self.write(wake_line.as_bytes(), None).await?;
        self.wait_for_run_end(INTERRUPT_SETTLE).await;
        Ok(true)
    }

    /// Close the channel, which hangs up what runs in the shell.
    async fn close(&self) {
        best_effort(CLOSE_TIMEOUT, "closing the shell", self.writer.close()).await;
        self.stop.cancel();
    }

    fn report(&self, request: ReportRequest) -> Result<String, ToolError> {
        self.lock().report(self.number, request)
    }
}

enum WaitEnd {
    Done,
    TimedOut,
    Canceled,
}

/// Why a `shell_send` or `shell_read` wait that was not canceled ended, for the result. That the
/// command finished or the shell exited is not said here: the shell's state says it.
fn wait_notes(
    end: &WaitEnd,
    wait: Duration,
    settled: bool,
    until: Option<&UntilSearch>,
) -> Vec<String> {
    let mut notes: Vec<String> = until.map(UntilSearch::describe).into_iter().collect();
    if settled {
        notes.push("output settled".to_owned());
    }
    if matches!(end, WaitEnd::TimedOut) && !wait.is_zero() {
        notes.push(format!(
            "wait_seconds ran out after {}",
            format_duration(wait)
        ));
    }
    notes
}

/// What `shell_open` needs.
pub(crate) struct OpenRequest {
    /// The program to run instead of the login shell.
    pub(crate) command: Option<String>,
    /// Leave the terminal as the program sets it up.
    pub(crate) raw: bool,
    /// Terminal width.
    pub(crate) columns: u16,
    /// Terminal height.
    pub(crate) rows: u16,
    /// The most output the result returns.
    pub(crate) max_output_bytes: usize,
    /// The server runs Windows.
    pub(crate) windows_server: bool,
}

/// Open a shell on `handle` and add it to `table`.
pub(crate) async fn open(
    handle: &SshHandle,
    table: &Mutex<ShellTable>,
    request: OpenRequest,
    cancel: &CancellationToken,
) -> Result<String, ToolError> {
    let size = |argument: &str, value: u16| {
        NonZeroU16::new(value)
            .filter(|value| value.get() <= MAX_TERMINAL_SIDE)
            .ok_or_else(|| {
                ToolError::new(format!("{argument} must be from 1 to {MAX_TERMINAL_SIDE}"))
            })
    };
    let columns = size("columns", request.columns)?;
    let rows = size("rows", request.rows)?;
    let nonce = random_hex(8)?;
    let (channel, channel_use) =
        open_session_channel(handle, ChannelPurpose::Shell, cancel).await?;
    bounded(
        REQUEST_TIMEOUT,
        "request a terminal",
        channel.request_pty(
            false,
            "xterm-256color",
            u32::from(request.columns),
            u32::from(request.rows),
            0,
            0,
            &[],
        ),
    )
    .await?;
    let program = match &request.command {
        Some(command) => {
            bounded(
                REQUEST_TIMEOUT,
                "start the program",
                channel.exec(false, command.as_bytes()),
            )
            .await?;
            first_line(command)
        }
        None => {
            bounded(
                REQUEST_TIMEOUT,
                "start the shell",
                channel.request_shell(false),
            )
            .await?;
            "login shell".to_owned()
        }
    };
    let (reader, writer) = channel.split();

    let shell = {
        let mut table = lock(table);
        table.last_number += 1;
        let number = table.last_number;
        let shell = Arc::new(Shell {
            number,
            program,
            windows_server: request.windows_server,
            writer,
            stop: CancellationToken::new(),
            state: Mutex::new(ShellState::new(
                rows,
                columns,
                nonce,
                request.windows_server,
            )),
            changed: Notify::new(),
        });
        table.shells.insert(number, Arc::clone(&shell));
        shell
    };
    tokio::spawn({
        let shell = Arc::clone(&shell);
        async move {
            let closed = pump(&shell, reader).await;
            // Before anyone is told that the shell is gone, so its channel does not count then.
            drop(channel_use);
            shell.mark_closed(closed);
            shell.changed.notify_waiters();
        }
    });

    let canceled = "Opening the shell was canceled, so it was closed.";
    let mut progress = Progress::none();
    let settled = wait_for_login(&shell, request.raw, cancel, &mut progress).await;
    if matches!(settled, WaitEnd::Canceled) {
        abandon(table, &shell).await;
        return Err(ToolError::new(canceled));
    }

    let ended_silently = {
        let state = shell.lock();
        state.closed.clone().filter(|_| state.buffer.end() == 0)
    };
    match ended_silently {
        Some(Closed::Exited(ended)) => {
            lock(table).shells.remove(&shell.number);
            return Err(ToolError::new(format!(
                "The shell ended as soon as it started ({ended}) without printing anything; the server may have refused the terminal."
            )));
        }
        Some(Closed::ConnectionLost) => {
            return Err(ToolError::new(
                "The shell was not opened, because the connection ended.",
            ));
        }
        None => {}
    }

    let login_output_end = shell.lock().buffer.end();
    let windows_shell = shell.lock().windows_shell_at_prompt();
    let mut notes = vec!["opened".to_owned()];
    if request.raw {
        notes = vec!["opened in raw mode".to_owned()];
    } else if request.windows_server && windows_shell.is_none() {
        // Without a prompt it knows, the server cannot tell what it would be typing into.
        if shell.lock().closed.is_none() {
            notes.push(
                "no cmd.exe or PowerShell prompt was recognized, so it is in raw mode: use shell_send and shell_read"
                    .to_owned(),
            );
        }
    } else if shell.lock().closed.is_none() {
        let setup = shell.lock().start_setup(windows_shell);
        if let Err(error) = shell.write(&setup, Some(cancel)).await {
            let exited = shell.lock().closed.clone();
            abandon(table, &shell).await;
            if cancel.is_cancelled() {
                return Err(ToolError::new(canceled));
            }
            return Err(ToolError::new(match exited {
                Some(Closed::Exited(exited)) => {
                    format!("The shell exited during the managed-mode setup ({exited}).")
                }
                Some(Closed::ConnectionLost) | None => format!(
                    "The managed-mode setup could not be typed into the shell ({}), so it was closed. Open it with raw: true to drive it with shell_send.",
                    error.message()
                ),
            }));
        }
        let setup_wait = if request.windows_server {
            WINDOWS_OPEN_WAIT
        } else {
            OPEN_WAIT
        };
        let answered = shell
            .wait(
                Instant::now() + setup_wait,
                cancel,
                &mut progress,
                |state| {
                    if state.mode == Mode::Managed || state.closed.is_some() {
                        None
                    } else {
                        Some(None)
                    }
                },
            )
            .await;
        if matches!(answered, WaitEnd::Canceled) {
            abandon(table, &shell).await;
            return Err(ToolError::new(canceled));
        }
        if let Some(text) = managed_result(&shell, login_output_end, request.max_output_bytes) {
            return Ok(text);
        }
        notes.push(format!(
            "the shell did not answer the managed-mode setup within {} (it may not be a POSIX shell, or it starts slowly), so it is in raw mode: use shell_send and shell_read. If it answers later, a result says it switched to managed mode",
            format_duration(setup_wait)
        ));
    }
    let text = shell.report(ReportRequest {
        view: View::Auto,
        from: ReadFrom::Unread,
        max_output_bytes: request.max_output_bytes,
        input: None,
        notes,
    })?;
    forget_if_reported(table, &shell);
    Ok(text)
}

/// Take in what the shell prints until its channel ends, and type what that asks for: the next
/// line of a command, or an answer to a program that asked about the terminal. Returns how it
/// ended.
async fn pump(shell: &Arc<Shell>, mut reader: ChannelReadHalf) -> Closed {
    // Typing waits for the shell to take it, and meanwhile its output must still be read: a
    // program may take no input until its output has gone.
    let (typing, mut to_type) = mpsc::channel::<Vec<u8>>(TYPING_QUEUE);
    let typist = tokio::spawn({
        let shell = Arc::clone(shell);
        async move {
            while let Some(bytes) = to_type.recv().await {
                if let Err(error) = shell.write(&bytes, None).await {
                    tracing::debug!("shell {}: {error}", shell.number);
                }
                shell.lock().sending -= 1;
                shell.changed.notify_waiters();
            }
        }
    });
    let mut exit = None;
    let closed = loop {
        let look_again_in = shell.lock().look_again_in();
        let message = async {
            match look_again_in {
                Some(wait) => tokio::time::timeout(wait, reader.wait()).await.ok(),
                None => Some(reader.wait().await),
            }
        };
        let message = tokio::select! {
            message = message => message,
            () = shell.stop.cancelled() => break Closed::Exited("closed".to_owned()),
        };
        let bytes = {
            let mut state = shell.lock();
            if let Some(Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. })) =
                &message
            {
                state.ingest(data);
            }
            state.look_again(message.is_none());
            let bytes = state.take_typing();
            state.sending += usize::from(!bytes.is_empty());
            bytes
        };
        if !bytes.is_empty()
            && let Err(error) = typing.try_send(bytes)
        {
            tracing::debug!("shell {}: {error}", shell.number);
            shell.lock().sending -= 1;
        }
        let Some(message) = message else {
            shell.changed.notify_waiters();
            continue;
        };
        match message {
            Some(ChannelMsg::ExitStatus { exit_status }) => {
                // OpenSSH for Windows reports 0 for every program that ran in a terminal.
                exit = Some(if shell.windows_server {
                    "a Windows server does not say with which code".to_owned()
                } else {
                    format!("exit status {exit_status}")
                });
            }
            Some(ChannelMsg::ExitSignal { signal_name, .. }) => {
                exit = Some(format!("killed by signal {}", signal_label(&signal_name)));
            }
            Some(ChannelMsg::Close) => {
                break Closed::Exited(exit.unwrap_or_else(|| "the channel closed".to_owned()));
            }
            // A server that ends the shell closes its channel. Without that, the connection ended.
            None => {
                break match exit {
                    Some(exit) => Closed::Exited(exit),
                    None => Closed::ConnectionLost,
                };
            }
            Some(_) => {}
        }
        shell.changed.notify_waiters();
    };
    typist.abort();
    closed
}

/// Wait for the shell to be ready for the managed-mode setup, or with `raw` for its first output.
async fn wait_for_login(
    shell: &Shell,
    raw: bool,
    cancel: &CancellationToken,
    progress: &mut Progress,
) -> WaitEnd {
    let limit = if shell.windows_server && !raw {
        WINDOWS_OPEN_WAIT
    } else {
        OPEN_WAIT
    };
    shell
        .wait(Instant::now() + limit, cancel, progress, |state| {
            if state.closed.is_some() {
                return None;
            }
            if state.windows_shell_at_prompt().is_some() {
                return None;
            }
            if state.buffer.end() == 0 {
                return Some(None);
            }
            let settled_at = state.last_output + LOGIN_SETTLE;
            if Instant::now() < settled_at {
                return Some(Some(settled_at));
            }
            // PowerShell goes quiet between its banner and its prompt. A program that shows a
            // prompt of its own has stopped in the middle of a line.
            if shell.windows_server && !raw && !state.is_mid_line() {
                return Some(None);
            }
            None
        })
        .await
}

/// The result of opening a shell that has answered the managed-mode setup, or `None` when it has
/// not. The output before `login_output_end` is the login output; after it comes the setup line's
/// echo, which is left out.
fn managed_result(shell: &Shell, login_output_end: u64, max_output_bytes: usize) -> Option<String> {
    let login_text = {
        let mut state = shell.lock();
        if state.mode != Mode::Managed {
            return None;
        }
        state.managed_late = false;
        state.buffer.reported = state.buffer.reported.max(state.prompt_offset);
        state.buffer.text(0, login_output_end)
    };
    let login_text = login_text.trim();
    let mut text = format!(
        "[shell {}: opened in managed mode; shell_run reports exit codes; at the prompt]",
        shell.number
    );
    if !login_text.is_empty() {
        // The end of a long login output is kept: it is what led to the prompt.
        let kept_from = ceil_char_boundary(
            login_text,
            login_text.len().saturating_sub(max_output_bytes),
        );
        text.push_str("\n--- login output ---\n");
        if kept_from > 0 {
            text.push_str(&format!(
                "[{} of earlier login output left out]\n",
                format_size(kept_from as u64)
            ));
        }
        text.push_str(login_text.get(kept_from..).unwrap_or(""));
    }
    Some(text)
}

/// Remove a shell whose opening failed from `table` and close it.
async fn abandon(table: &Mutex<ShellTable>, shell: &Shell) {
    lock(table).shells.remove(&shell.number);
    shell.close().await;
}

/// Forget a shell whose exit the result being returned has reported.
fn forget_if_reported(table: &Mutex<ShellTable>, shell: &Shell) {
    if shell.lock().closed_reported {
        lock(table).shells.remove(&shell.number);
    }
}

/// Look up shell `number` in `table`.
fn find(table: &Mutex<ShellTable>, number: u32) -> Result<Arc<Shell>, ToolError> {
    lock(table).get(number)
}

/// What `shell_run` needs.
pub(crate) struct RunRequest {
    /// The command line, which may span several lines.
    pub(crate) command: String,
    /// How long to wait for it to finish.
    pub(crate) wait: Duration,
    /// The most output the result returns.
    pub(crate) max_output_bytes: usize,
}

/// Run a command in a managed shell and wait for it up to `request.wait`. A canceled call leaves
/// the command running and its output and outcome unread.
pub(crate) async fn run(
    table: &Mutex<ShellTable>,
    number: u32,
    request: RunRequest,
    cancel: &CancellationToken,
    progress: &mut Progress,
) -> Result<String, ToolError> {
    let shell = find(table, number)?;
    if request.command.trim().is_empty() {
        return Err(ToolError::new("command is empty"));
    }
    // A prompt may be on its way, after a shell_send whose result came before it.
    let ready = shell
        .wait(
            Instant::now() + PROMPT_GRACE,
            cancel,
            &mut Progress::none(),
            |state| {
                if state.is_ready_or_refusing() {
                    None
                } else {
                    Some(None)
                }
            },
        )
        .await;
    if matches!(ready, WaitEnd::Canceled) {
        return Err(ToolError::new(
            "The call was canceled before the command was typed.",
        ));
    }
    let typed = shell.lock().start_run(number, &request.command)?;
    if let Err(error) = shell.write(&typed, None).await {
        shell.lock().abandon_run();
        return Err(error);
    }

    let deadline = Instant::now() + request.wait;
    loop {
        let end = shell
            .wait(deadline, cancel, progress, |state| {
                if !state.is_running() || state.closed.is_some() || state.is_run_incomplete() {
                    None
                } else {
                    Some(None)
                }
            })
            .await;
        if !matches!(end, WaitEnd::Done) || !shell.cancel_if_incomplete().await? {
            break;
        }
    }
    if cancel.is_cancelled() {
        return Err(ToolError::new(
            "The call was canceled. Nothing was interrupted: the command's output and outcome wait for shell_read.",
        ));
    }
    let text = shell.report(ReportRequest {
        view: View::Auto,
        from: ReadFrom::Unread,
        max_output_bytes: request.max_output_bytes,
        input: None,
        // How the wait ended is the shell's state: the command finished or is still running.
        notes: Vec::new(),
    })?;
    forget_if_reported(table, &shell);
    Ok(text)
}

/// What `shell_send` needs.
pub(crate) struct SendRequest {
    /// Text to type, each of its line breaks as enter.
    pub(crate) text: Option<String>,
    /// Keys pressed after the text.
    pub(crate) keys: Vec<String>,
    /// A regex to wait for in the output that follows.
    pub(crate) until: Option<String>,
    /// The most time to wait.
    pub(crate) wait: Duration,
    /// The most output the result returns.
    pub(crate) max_output_bytes: usize,
}

/// Type into a shell and wait for its answer.
pub(crate) async fn send(
    table: &Mutex<ShellTable>,
    number: u32,
    request: SendRequest,
    cancel: &CancellationToken,
    progress: &mut Progress,
) -> Result<String, ToolError> {
    let shell = find(table, number)?;
    let application_cursor = shell.lock().terminal.screen().application_cursor();
    // The enter key sends a carriage return. A POSIX terminal turns a newline into the end of a
    // line too, but a Windows console does not.
    let text = request.text.unwrap_or_default();
    let mut bytes = text.replace("\r\n", "\r").replace('\n', "\r").into_bytes();
    for key in &request.keys {
        bytes.extend(key_bytes(key, application_cursor).ok_or_else(|| {
            ToolError::new(format!(
                "Unknown key \"{key}\". Keys are enter, tab, escape, backspace, delete, insert, space, up, down, left, right, home, end, page_up, page_down, f1 to f12, and ctrl+ a letter."
            ))
        })?);
    }
    if bytes.is_empty() {
        return Err(ToolError::new("Pass text, keys, or both."));
    }
    let mut until = request
        .until
        .map(|pattern| UntilSearch::new(&pattern, text))
        .transpose()?;
    let start = {
        let mut state = shell.lock();
        if let Some(closed) = &state.closed {
            return Err(ToolError::new(closed.describe(number)));
        }
        state.note_typed(&bytes)
    };
    shell.write(&bytes, Some(cancel)).await?;
    let sent_at = Instant::now();
    if let Some(until) = &mut until {
        until.start_at(start);
    }
    let mut settled = false;
    let end = shell
        .wait(sent_at + request.wait, cancel, progress, |state| {
            if let Some(until) = until.as_mut()
                && until.matches(&state.buffer)
            {
                return None;
            }
            if state.closed.is_some() || (until.is_some() && state.has_unreported_end()) {
                return None;
            }
            if until.is_some() {
                return Some(None);
            }
            let settled_at = state.last_output.max(sent_at) + SETTLE;
            if Instant::now() >= settled_at {
                settled = !state.has_unreported_end();
                None
            } else {
                Some(Some(settled_at))
            }
        })
        .await;
    if matches!(end, WaitEnd::Canceled) || cancel.is_cancelled() {
        return Err(ToolError::new(
            "The call was canceled after the input was sent; the output waits for shell_read.",
        ));
    }
    let text = shell.report(ReportRequest {
        view: View::Auto,
        from: ReadFrom::Unread,
        max_output_bytes: request.max_output_bytes,
        input: Some(start),
        notes: wait_notes(&end, request.wait, settled, until.as_ref()),
    })?;
    forget_if_reported(table, &shell);
    Ok(text)
}

/// What `shell_read` needs.
pub(crate) struct ReadRequest {
    /// A regex to wait for in the output not yet returned.
    pub(crate) until: Option<String>,
    /// The most time to wait.
    pub(crate) wait: Duration,
    /// Where in the output the result starts.
    pub(crate) from: ReadFrom,
    /// Whether to show the output stream or the rendered screen.
    pub(crate) view: View,
    /// The most output the result returns.
    pub(crate) max_output_bytes: usize,
}

/// Report a shell's state and new output, waiting up to `request.wait` for something to happen.
/// A `shell_run` command found incomplete is canceled, as `shell_run` itself would have.
pub(crate) async fn read(
    table: &Mutex<ShellTable>,
    number: u32,
    request: ReadRequest,
    cancel: &CancellationToken,
    progress: &mut Progress,
) -> Result<String, ToolError> {
    let shell = find(table, number)?;
    let mut until = request
        .until
        .map(|pattern| UntilSearch::new(&pattern, String::new()))
        .transpose()?;
    let mut notes = Vec::new();
    if !request.wait.is_zero() || until.is_some() {
        let (start, end_before) = {
            let state = shell.lock();
            (state.buffer.unread(), state.buffer.end())
        };
        if let Some(until) = &mut until {
            until.start_at(start);
        }
        let mut settled = false;
        let end = shell
            .wait(Instant::now() + request.wait, cancel, progress, |state| {
                if let Some(until) = until.as_mut()
                    && until.matches(&state.buffer)
                {
                    return None;
                }
                if state.closed.is_some() || state.has_unreported_end() || state.is_run_incomplete()
                {
                    return None;
                }
                if until.is_some() || state.is_running() {
                    return Some(None);
                }
                if state.buffer.end() > end_before {
                    let settled_at = state.last_output + SETTLE;
                    if Instant::now() >= settled_at {
                        settled = true;
                        return None;
                    }
                    return Some(Some(settled_at));
                }
                Some(None)
            })
            .await;
        if matches!(end, WaitEnd::Canceled) {
            return Err(read_canceled());
        }
        notes = wait_notes(&end, request.wait, settled, until.as_ref());
    }
    if cancel.is_cancelled() {
        return Err(read_canceled());
    }
    shell.cancel_if_incomplete().await?;
    if cancel.is_cancelled() {
        return Err(read_canceled());
    }
    let text = shell.report(ReportRequest {
        view: request.view,
        from: request.from,
        max_output_bytes: request.max_output_bytes,
        input: None,
        notes,
    })?;
    forget_if_reported(table, &shell);
    Ok(text)
}

fn read_canceled() -> ToolError {
    ToolError::new("The call was canceled; the output waits for the next shell_read.")
}

/// Close a shell, reporting the outcomes and output nobody has read.
pub(crate) async fn close(
    table: &Mutex<ShellTable>,
    number: u32,
    max_output_bytes: usize,
) -> Result<String, ToolError> {
    let shell = lock(table)
        .shells
        .remove(&number)
        .ok_or_else(|| no_such_shell(number))?;
    let text = shell.lock().final_report(number, max_output_bytes);
    shell.close().await;
    Ok(text)
}

/// The first line of a command, shortened, as results name the command.
fn first_line(command: &str) -> String {
    let line = command.lines().next().unwrap_or("");
    let shortened: String = line.chars().take(COMMAND_LABEL_CHARS).collect();
    if shortened.len() < line.len() || command.lines().nth(1).is_some() {
        format!("{shortened}…")
    } else {
        shortened
    }
}

/// The bytes a terminal sends for a named key, or `None` for a name it does not know.
/// `application_cursor` is the mode full-screen programs switch the arrow keys into.
fn key_bytes(name: &str, application_cursor: bool) -> Option<Vec<u8>> {
    let name = name.trim().to_ascii_lowercase();
    if let Some(letter) = name.strip_prefix("ctrl+") {
        let mut characters = letter.chars();
        let character = characters.next()?;
        if characters.next().is_some() {
            return None;
        }
        return match character {
            'a'..='z' => Some(vec![character as u8 - b'a' + 1]),
            '[' => Some(vec![0x1b]),
            '\\' => Some(vec![0x1c]),
            ']' => Some(vec![0x1d]),
            _ => None,
        };
    }
    let arrow = |letter: u8| {
        if application_cursor {
            vec![0x1b, b'O', letter]
        } else {
            vec![0x1b, b'[', letter]
        }
    };
    let sequence: Vec<u8> = match name.as_str() {
        "enter" | "return" => b"\r".to_vec(),
        "tab" => b"\t".to_vec(),
        "escape" | "esc" => b"\x1b".to_vec(),
        "backspace" => b"\x7f".to_vec(),
        "space" => b" ".to_vec(),
        "up" => arrow(b'A'),
        "down" => arrow(b'B'),
        "right" => arrow(b'C'),
        "left" => arrow(b'D'),
        "home" => b"\x1b[H".to_vec(),
        "end" => b"\x1b[F".to_vec(),
        "insert" => b"\x1b[2~".to_vec(),
        "delete" => b"\x1b[3~".to_vec(),
        "page_up" => b"\x1b[5~".to_vec(),
        "page_down" => b"\x1b[6~".to_vec(),
        "f1" => b"\x1bOP".to_vec(),
        "f2" => b"\x1bOQ".to_vec(),
        "f3" => b"\x1bOR".to_vec(),
        "f4" => b"\x1bOS".to_vec(),
        "f5" => b"\x1b[15~".to_vec(),
        "f6" => b"\x1b[17~".to_vec(),
        "f7" => b"\x1b[18~".to_vec(),
        "f8" => b"\x1b[19~".to_vec(),
        "f9" => b"\x1b[20~".to_vec(),
        "f10" => b"\x1b[21~".to_vec(),
        "f11" => b"\x1b[23~".to_vec(),
        "f12" => b"\x1b[24~".to_vec(),
        _ => return None,
    };
    Some(sequence)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_map_to_terminal_sequences() {
        assert_eq!(key_bytes("ctrl+c", false), Some(vec![3]));
        assert_eq!(key_bytes("Enter", false), Some(b"\r".to_vec()));
        assert_eq!(key_bytes("up", false), Some(b"\x1b[A".to_vec()));
        assert_eq!(key_bytes("up", true), Some(b"\x1bOA".to_vec()));
        assert_eq!(key_bytes("f5", false), Some(b"\x1b[15~".to_vec()));
        assert_eq!(key_bytes("ctrl+cc", false), None);
        assert_eq!(key_bytes("hyper", false), None);
    }
}

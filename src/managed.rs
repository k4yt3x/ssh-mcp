//! Managed mode: what is typed into a shell so that it reports when it is at its prompt and how a
//! command ended, and how those reports are read back.
//!
//! A POSIX shell is given prompts made of invisible escape sequences, and each command is wrapped
//! so the shell prints its exit code after it. The shells of a Windows server cannot be read that
//! way: the console sends escape sequences ahead of output that came before them. Their prompt is
//! visible text instead, which the console keeps in order and results leave out.

use std::collections::VecDeque;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

/// The number the marks carry. As an OSC number nothing assigns it, so a terminal ignores the
/// sequences.
const MARKER_NUMBER: &str = "6973";

/// The start of every marker: an OSC string numbered [`MARKER_NUMBER`].
const MARKER_PREFIX: &[u8] = b"\x1b]6973;";

/// The longest marker body, so a stray prefix without its terminator is not buffered forever.
const MARKER_MAX_BYTES: usize = 128;

/// What cmd.exe shows when it needs another line to complete a command.
pub(crate) const CMD_CONTINUATION: &str = "More? ";

/// A shell of a Windows server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WindowsShell {
    Cmd,
    PowerShell,
}

impl WindowsShell {
    /// The shell whose usual prompt ends `line`: `C:\Users\agent>`, or `PS C:\Users\agent> `.
    pub(crate) fn from_prompt(line: &str) -> Option<Self> {
        let path = line.trim_end().strip_suffix('>')?;
        let (before, _) = path.rsplit_once(":\\")?;
        let mut before = before.chars();
        if !before.next_back()?.is_ascii_alphabetic() {
            return None;
        }
        let before = before.as_str();
        if before == "PS " || before.ends_with(" PS ") {
            Some(Self::PowerShell)
        } else {
            Some(Self::Cmd)
        }
    }

    /// The line that makes the shell managed. It replaces the prompt with one that carries the
    /// number of the command that ran last and its exit code, and keeps `git` from stopping in a
    /// pager. For PowerShell it also unloads the line editor, which draws a line several times
    /// while it is typed, and turns progress bars off, which are drawn over the output.
    ///
    /// Neither line contains the prompt as it is shown, so the echo of the line is not taken for
    /// it.
    pub(crate) fn setup_line(self, nonce: &str) -> String {
        match self {
            Self::Cmd => format!("set \"GIT_PAGER=cat\"&{}", cmd_prompt_line(nonce, 0, "0")),
            // `$?` is false after a failed command, and `$LASTEXITCODE` keeps the last program's
            // code until another program runs. That code is this command's when it changed, or when
            // the command failed without adding an error, as a program does.
            Self::PowerShell => format!(
                "Remove-Module PSReadLine -ErrorAction Ignore; $ProgressPreference='SilentlyContinue'; $env:GIT_PAGER='cat'; $global:SshMcpRun=0; $global:SshMcpOk=$true; $global:SshMcpCode=$null; $global:SshMcpError=$null; \
                 function global:prompt {{ $ok=$?; Set-StrictMode -Off; $code=$global:LASTEXITCODE; $latest=$global:Error[0]; \
                 if ($ok -and $global:SshMcpOk) {{$result=0}} elseif ($code -and ($code -ne $global:SshMcpCode -or [object]::ReferenceEquals($latest,$global:SshMcpError))) {{$result=$code}} else {{$result=1}}; \
                 $global:SshMcpOk=$true; $global:SshMcpCode=$code; $global:SshMcpError=$latest; '<'+\"{MARKER_NUMBER};{nonce};$($global:SshMcpRun);$result>\" }}"
            ),
        }
    }

    /// The lines that run `command` as command number `run`, each typed once the shell is ready for
    /// it. The prompt after the last carries that number and the command's exit code.
    pub(crate) fn command_lines(self, command: &str, nonce: &str, run: u32) -> VecDeque<String> {
        let command = command.replace("\r\n", "\n").replace('\r', "\n");
        match self {
            Self::Cmd => {
                let mut lines: VecDeque<String> = command
                    .lines()
                    // The console completes file names at a tab.
                    .map(|line| line.replace('\t', " "))
                    // Turning the echo off would hide the prompt that says the command is done.
                    // Commands are not echoed in results anyway.
                    .filter(|line| {
                        let line = line.trim().trim_start_matches('@').trim();
                        !line.is_empty() && !line.eq_ignore_ascii_case("echo off")
                    })
                    .collect();
                lines.push_back(cmd_prompt_line(nonce, run, "%ERRORLEVEL%"));
                lines
            }
            // Encoded, the command is one line whatever it contains. It is dot-sourced so that what
            // it sets stays set, which makes `$?` true afterwards, so its own is kept first.
            Self::PowerShell => VecDeque::from([format!(
                "$global:SshMcpRun={run}; . ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{}'))))",
                BASE64.encode(format!("{command}\n$global:SshMcpOk=$?"))
            )]),
        }
    }
}

/// The cmd.exe line that shows `run` and `code` in the prompt, and starts the next command with an
/// exit code of 0: many commands built into cmd.exe leave the code of the command before them when
/// they succeed.
fn cmd_prompt_line(nonce: &str, run: u32, code: &str) -> String {
    format!("prompt $L{MARKER_NUMBER};{nonce};{run};{code}$G&(call )")
}

/// A managed Windows shell's prompt within a line.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Prompt {
    pub(crate) start: usize,
    pub(crate) end: usize,
    /// The number of the command it reports on.
    pub(crate) run: Option<u32>,
    /// That command's exit code, unless the shell put something else there.
    pub(crate) code: Option<i32>,
}

/// The last managed prompt in `line` that carries `nonce`.
pub(crate) fn find_prompt(line: &str, nonce: &str) -> Option<Prompt> {
    let opening = format!("<{MARKER_NUMBER};{nonce};");
    let start = line.rfind(&opening)?;
    let body_start = start + opening.len();
    let length = line.get(body_start..)?.find('>')?;
    let (run, code) = line
        .get(body_start..body_start + length)?
        .split_once(';')
        .unwrap_or_default();
    Some(Prompt {
        start,
        end: body_start + length + 1,
        run: run.trim().parse().ok(),
        code: code.trim().parse().ok(),
    })
}

/// Where a managed prompt may have started that has not arrived whole, at the end of `line`.
pub(crate) fn partial_prompt(line: &str, nonce: &str) -> Option<usize> {
    let opening = format!("<{MARKER_NUMBER};{nonce};");
    let start = line.rfind('<')?;
    let tail = line.get(start..)?;
    (opening.starts_with(tail) || (tail.starts_with(&opening) && !tail.contains('>')))
        .then_some(start)
}

/// What a managed shell reports beside its output.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Marker {
    Prompt,
    Continuation,
    /// A command ended, with its exit code if the shell gave one.
    Done(Option<i32>),
    /// Printed by the line sent to wake a shell while an incomplete command is canceled; the
    /// prompt after it ends no command.
    Wake,
}

/// A piece of what a shell printed, in order.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Piece {
    Output(Vec<u8>),
    Marker(Marker),
}

/// Split `incoming` into output and markers carrying `nonce`. Bytes that may be the start of a
/// marker split across reads are held in `carry` until the next call; markers with another nonce
/// are removed without effect, so output cannot fake a prompt.
pub(crate) fn split_markers(carry: &mut Vec<u8>, incoming: &[u8], nonce: &str) -> Vec<Piece> {
    let mut data = std::mem::take(carry);
    data.extend_from_slice(incoming);
    let mut pieces = Vec::new();
    let mut output = Vec::new();
    let mut index = 0;
    while index < data.len() {
        let rest = data.get(index..).unwrap_or_default();
        if rest.first() == Some(&0x1b) {
            if rest.len() < MARKER_PREFIX.len() && MARKER_PREFIX.starts_with(rest) {
                carry.extend_from_slice(rest);
                break;
            }
            if rest.starts_with(MARKER_PREFIX) {
                let body_start = MARKER_PREFIX.len();
                match rest
                    .iter()
                    .skip(body_start)
                    .take(MARKER_MAX_BYTES)
                    .position(|byte| *byte == 0x07)
                {
                    Some(length) => {
                        let body = rest
                            .get(body_start..body_start + length)
                            .unwrap_or_default();
                        if let Some(marker) = parse_marker(body, nonce) {
                            if !output.is_empty() {
                                pieces.push(Piece::Output(std::mem::take(&mut output)));
                            }
                            pieces.push(Piece::Marker(marker));
                        }
                        index += body_start + length + 1;
                        continue;
                    }
                    None if rest.len() <= body_start + MARKER_MAX_BYTES => {
                        carry.extend_from_slice(rest);
                        break;
                    }
                    None => {}
                }
            }
        }
        output.push(data.get(index).copied().unwrap_or_default());
        index += 1;
    }
    if !output.is_empty() {
        pieces.push(Piece::Output(output));
    }
    pieces
}

fn parse_marker(body: &[u8], nonce: &str) -> Option<Marker> {
    let body = std::str::from_utf8(body).ok()?;
    let mut fields = body.split(';');
    let kind = fields.next()?;
    if fields.next()? != nonce {
        return None;
    }
    match kind {
        "P" => Some(Marker::Prompt),
        "C" => Some(Marker::Continuation),
        "D" => Some(Marker::Done(fields.next()?.trim().parse().ok())),
        "W" => Some(Marker::Wake),
        _ => None,
    }
}

/// The shell command that prints the marker of `kind`.
fn marker_command(kind: &str, nonce: &str) -> String {
    format!("printf '\\033]{MARKER_NUMBER};{kind};{nonce}\\007'")
}

/// The setup line sent to a shell that should be managed. It is valid in every POSIX shell
/// (shell-specific syntax goes through `eval`). It turns off echo and line editing so input is not
/// repeated in the output, history expansion so a `!` in a command is not taken as a history
/// reference, and the hooks bash and zsh run around each command and prompt (prompt themes and
/// history recorders such as atuin would see every command's wrapper and its nonce, and a theme
/// would overwrite the prompts). It sets the prompts to markers and the pagers to `cat`, so
/// commands like `git log` and `systemctl status` do not stop in `less`, and unsets `HISTFILE` so
/// the shell saves no history.
///
/// The `unset` comes last because a server that makes `HISTFILE` read-only makes it fail, and zsh,
/// dash and ash then drop the rest of the line. The line starts with a space for zsh set to write
/// each line to its history file as it is entered, which happens before the line runs: when zsh
/// also ignores lines that start with a space (oh-my-zsh sets both), it leaves this line out.
pub(crate) fn posix_setup_line(nonce: &str) -> String {
    format!(
        " stty -echo 2>/dev/null; \
         if [ -n \"$BASH_VERSION\" ]; then set +o emacs +o vi; set +H; trap - DEBUG; unset PROMPT_COMMAND PS0; fi; \
         if [ -n \"$ZSH_VERSION\" ]; then eval 'unsetopt zle prompt_cr prompt_sp bang_hist; precmd_functions=(); preexec_functions=(); zshaddhistory_functions=(); RPROMPT=\"\"; unfunction precmd preexec zshaddhistory 2>/dev/null'; fi; \
         PS1=\"$({prompt})\"; \
         PS2=\"$({continuation})\"; \
         export PAGER=cat GIT_PAGER=cat SYSTEMD_PAGER=cat; \
         unset HISTFILE 2>/dev/null\n",
        prompt = marker_command("P", nonce),
        continuation = marker_command("C", nonce),
    )
}

/// The line sent to wake a shell that may be waiting for a line before it acts on ctrl+c.
pub(crate) fn wake_line(nonce: &str) -> String {
    format!("{}\n", marker_command("W", nonce))
}

/// The longest command line `shell_run` types as it is. A terminal that reads whole lines, as a
/// managed shell's does with its line editor off, holds at most 4095 bytes of one line and drops
/// the rest, so a command with a longer line is sent in pieces the shell joins and evaluates.
const MAX_TYPED_LINE_BYTES: usize = 1024;

/// The characters of a long command in each piece, before quoting.
const COMMAND_PIECE_CHARS: usize = 256;

/// Wrap a `shell_run` command so a POSIX shell prints its exit code after it. The braces run it in
/// the shell itself, so `cd` and `export` persist.
pub(crate) fn wrap_posix_command(command: &str, nonce: &str) -> String {
    // The terminal turns a carriage return into a newline, so the shell sees one either way.
    let command = command.replace("\r\n", "\n").replace('\r', "\n");
    let command = command.trim_end_matches('\n');
    let done = format!("printf '\\033]{MARKER_NUMBER};D;{nonce};%d\\007' \"$?\"");
    if command
        .lines()
        .all(|line| line.len() <= MAX_TYPED_LINE_BYTES)
    {
        return format!("{{ {command}\n}}; {done}\n");
    }
    let mut wrapped = String::from("{ __ssh_mcp_command=''\n");
    let characters: Vec<char> = command.chars().collect();
    for piece in characters.chunks(COMMAND_PIECE_CHARS) {
        let piece: String = piece.iter().collect();
        wrapped.push_str(&format!(
            "__ssh_mcp_command=\"$__ssh_mcp_command\"'{}'\n",
            piece.replace('\'', "'\\''")
        ));
    }
    wrapped.push_str(&format!(
        "eval \"$__ssh_mcp_command\"\n}}; {done}; unset __ssh_mcp_command\n"
    ));
    wrapped
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: &str = "0123456789abcdef";

    fn marker(kind: &str, extra: &str) -> Vec<u8> {
        format!("\x1b]6973;{kind};{NONCE}{extra}\x07").into_bytes()
    }

    #[test]
    fn markers_are_split_from_output_in_order() {
        let mut carry = Vec::new();
        let mut input = b"hello\r\n".to_vec();
        input.extend(marker("D", ";3"));
        input.extend(marker("P", ""));
        input.extend(b"after");
        let pieces = split_markers(&mut carry, &input, NONCE);
        assert_eq!(pieces, vec![
            Piece::Output(b"hello\r\n".to_vec()),
            Piece::Marker(Marker::Done(Some(3))),
            Piece::Marker(Marker::Prompt),
            Piece::Output(b"after".to_vec()),
        ]);
        assert!(carry.is_empty());
    }

    #[test]
    fn a_marker_split_across_reads_is_reassembled() {
        let whole = marker("P", "");
        for split in 1..whole.len() {
            let mut carry = Vec::new();
            let (first, second) = whole.split_at(split);
            let mut pieces = split_markers(&mut carry, first, NONCE);
            pieces.extend(split_markers(&mut carry, second, NONCE));
            assert_eq!(
                pieces,
                vec![Piece::Marker(Marker::Prompt)],
                "split at {split}"
            );
        }
    }

    #[test]
    fn a_marker_with_another_nonce_has_no_effect() {
        let mut carry = Vec::new();
        let forged = b"\x1b]6973;P;ffffffffffffffff\x07text".to_vec();
        assert_eq!(split_markers(&mut carry, &forged, NONCE), vec![
            Piece::Output(b"text".to_vec())
        ]);
    }

    #[test]
    fn other_escape_sequences_pass_through() {
        let mut carry = Vec::new();
        let input = b"\x1b[31mred\x1b]0;title\x07".to_vec();
        assert_eq!(split_markers(&mut carry, &input, NONCE), vec![
            Piece::Output(input.clone())
        ]);
    }

    #[test]
    fn a_stray_marker_prefix_does_not_swallow_later_output() {
        let mut carry = Vec::new();
        let mut input = b"\x1b]6973;".to_vec();
        input.extend(vec![b'x'; 300]);
        input.extend(b"\x07tail");
        let output: Vec<u8> = split_markers(&mut carry, &input, NONCE)
            .into_iter()
            .flat_map(|piece| match piece {
                Piece::Output(bytes) => bytes,
                Piece::Marker(_) => Vec::new(),
            })
            .collect();
        assert_eq!(output, input);
    }

    #[test]
    fn the_marker_prefix_carries_the_marker_number() {
        assert_eq!(MARKER_PREFIX, format!("\x1b]{MARKER_NUMBER};").as_bytes());
        assert!(
            posix_setup_line(NONCE).contains(&format!("\\033]{MARKER_NUMBER};P;{NONCE}\\007")),
            "{}",
            posix_setup_line(NONCE)
        );
    }

    #[test]
    fn a_command_with_a_long_line_is_sent_in_short_lines() {
        let command = format!("printf '%s' '{}' | wc -c", "it's".repeat(2000));
        let wrapped = wrap_posix_command(&command, NONCE);
        assert!(wrapped.lines().all(|line| line.len() < 4095), "{wrapped}");
        assert!(wrapped.contains("eval \"$__ssh_mcp_command\""));
        assert!(wrapped.ends_with("unset __ssh_mcp_command\n"));
    }

    #[test]
    fn a_lone_carriage_return_is_a_line_break() {
        assert_eq!(
            wrap_posix_command("echo a\recho b", NONCE)
                .matches('\n')
                .count(),
            3
        );
    }

    #[test]
    fn a_wrapped_command_keeps_its_lines_and_ends_with_the_done_marker() {
        let wrapped = wrap_posix_command("cd /tmp\r\nls\n", NONCE);
        assert_eq!(
            wrapped,
            format!("{{ cd /tmp\nls\n}}; printf '\\033]6973;D;{NONCE};%d\\007' \"$?\"\n")
        );
        assert_eq!(wrapped.matches('\n').count(), 3);
    }

    #[test]
    fn windows_shells_are_known_by_their_prompts() {
        for (line, shell) in [
            ("C:\\Users\\dev>", Some(WindowsShell::Cmd)),
            ("dev@WINDEV C:\\Users\\dev>", Some(WindowsShell::Cmd)),
            ("PS C:\\Users\\dev> ", Some(WindowsShell::PowerShell)),
            ("(venv) PS D:\\> ", Some(WindowsShell::PowerShell)),
            (">>> ", None),
            ("0:000> ", None),
            ("Loading C:\\Users\\dev", None),
            ("", None),
        ] {
            assert_eq!(WindowsShell::from_prompt(line), shell, "{line:?}");
        }
    }

    #[test]
    fn a_windows_prompt_is_found_with_its_code_and_not_in_what_sets_it() {
        let line = format!("(venv) <6973;{NONCE};7;-1073741819>dir");
        let prompt = find_prompt(&line, NONCE).unwrap();
        assert_eq!(prompt.run, Some(7));
        assert_eq!(prompt.code, Some(-1_073_741_819));
        assert_eq!(line.get(..prompt.start), Some("(venv) "));
        assert_eq!(line.get(prompt.end..), Some("dir"));
        assert_eq!(find_prompt("<6973;ffffffffffffffff;0;0>", NONCE), None);
        for shell in [WindowsShell::Cmd, WindowsShell::PowerShell] {
            assert_eq!(find_prompt(&shell.setup_line(NONCE), NONCE), None);
            for line in shell.command_lines("dir", NONCE, 1) {
                assert_eq!(find_prompt(&line, NONCE), None, "{line}");
            }
        }
    }

    #[test]
    fn a_windows_prompt_that_has_not_arrived_whole_is_noticed() {
        let prompt = format!("<6973;{NONCE};3;12>");
        for end in 1..prompt.len() {
            let line = format!("text{}", prompt.get(..end).unwrap());
            assert_eq!(partial_prompt(&line, NONCE), Some(4), "{line}");
        }
        for line in ["text", "a < b", "<html", &prompt] {
            assert_eq!(partial_prompt(line, NONCE), None, "{line}");
        }
    }

    #[test]
    fn a_cmd_command_is_typed_line_by_line_and_then_asked_for_its_code() {
        let lines = WindowsShell::Cmd.command_lines("@echo off\r\ncd\tsrc\n\ndir\n", NONCE, 4);
        assert_eq!(lines, [
            "cd src".to_owned(),
            "dir".to_owned(),
            format!("prompt $L6973;{NONCE};4;%ERRORLEVEL%$G&(call )"),
        ]);
    }
}

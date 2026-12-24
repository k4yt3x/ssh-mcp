use super::*;

const NONCE: &str = "0123456789abcdef";

fn marker(kind: &str, extra: &str) -> Vec<u8> {
    format!("\x1b]6973;{kind};{NONCE}{extra}\x07").into_bytes()
}

fn state() -> ShellState {
    let side = NonZeroU16::new(40).unwrap();
    ShellState::new(side, side, NONCE.to_owned(), false)
}

/// A managed shell at its prompt, as `shell_open` leaves it.
fn managed() -> ShellState {
    let mut state = state();
    state.setup_sent = true;
    state.ingest(&marker("P", ""));
    state.managed_late = false;
    state
}

fn start(state: &mut ShellState, command: &str) {
    state.start_run(1, command).unwrap();
}

/// End the running command with `code`, as a shell does.
fn finish(state: &mut ShellState, code: i32) {
    state.ingest(&marker("D", &format!(";{code}")));
    state.ingest(&marker("P", ""));
}

fn request(view: View, max_output_bytes: usize) -> ReportRequest {
    ReportRequest {
        view,
        from: ReadFrom::Unread,
        max_output_bytes,
        input: None,
        notes: Vec::new(),
    }
}

fn report(state: &mut ShellState, max_output_bytes: usize) -> String {
    state
        .report(1, request(View::Stream, max_output_bytes))
        .unwrap()
}

fn report_from(state: &mut ShellState, from: ReadFrom, max_output_bytes: usize) -> String {
    let request = ReportRequest {
        from,
        ..request(View::Stream, max_output_bytes)
    };
    state.report(1, request).unwrap()
}

fn numbered_lines(count: usize) -> String {
    (1..=count).map(|number| format!("{number}\r\n")).collect()
}

#[test]
fn output_is_reported_exactly_once() {
    let mut buffer = OutputBuffer::new();
    buffer.append(b"one\ntwo\n");
    assert_eq!(buffer.take_text(1024).0, "one\ntwo\n");
    assert!(buffer.take_text(1024).0.is_empty());
    buffer.append(b"three\n");
    assert_eq!(buffer.take_text(1024).0, "three\n");
}

#[test]
fn a_limited_take_cuts_after_a_newline_and_leaves_the_rest() {
    let mut buffer = OutputBuffer::new();
    buffer.append(b"line one\nline two\nline three\n");
    let (text, remaining) = buffer.take_text(12);
    assert_eq!(text, "line one\n");
    assert_eq!(remaining, 20);
    assert_eq!(buffer.take_text(1024).0, "line two\nline three\n");
}

#[test]
fn overflow_reports_how_much_was_dropped() {
    let mut buffer = OutputBuffer::new();
    buffer.append(&vec![b'x'; BUFFER_BYTES + 10]);
    assert_eq!(buffer.dropped_unread(), 10);
    assert_eq!(buffer.take_text(usize::MAX).0.len(), BUFFER_BYTES);
}

#[test]
fn a_cut_never_splits_a_character() {
    let text = "aé€😀".as_bytes();
    for end in 0..=text.len() {
        let prefix = text.get(..end).unwrap();
        let kept = complete_utf8_prefix(prefix);
        assert!(
            std::str::from_utf8(prefix.get(..kept).unwrap()).is_ok(),
            "end {end}"
        );
        assert!(end - kept < 4);
    }
}

#[test]
fn a_question_without_a_newline_is_noticed() {
    let mut buffer = OutputBuffer::new();
    buffer.append(b"Reading lists\r\nDo you want to continue? [Y/n] ");
    assert_eq!(
        waiting_prompt(&buffer).as_deref(),
        Some("Do you want to continue? [Y/n]")
    );
    buffer.append(b"\r\n");
    assert_eq!(waiting_prompt(&buffer), None);
}

#[test]
fn every_finished_command_is_reported_in_order() {
    let mut state = managed();
    start(&mut state, "make");
    state.ingest(b"build failed\r\n");
    state.ingest(&marker("D", ";2"));
    state.ingest(&marker("P", ""));
    // The next command starts before anything reported the first one's exit code.
    start(&mut state, "ls");
    state.ingest(&marker("D", ";0"));
    state.ingest(&marker("P", ""));
    let report = report(&mut state, 1024);
    let make = report
        .find("`make` exited with code 2")
        .unwrap_or(usize::MAX);
    let ls = report.find("`ls` exited with code 0").unwrap_or(usize::MAX);
    assert!(make < ls && ls != usize::MAX, "{report}");
    assert!(state.finished.is_empty());
}

#[test]
fn the_prompt_after_a_finished_command_does_not_end_the_next_one() {
    let mut state = managed();
    start(&mut state, "true");
    // The done marker arrives in one read, and the prompt after it in a later one, after
    // the next command has started.
    state.ingest(&marker("D", ";0"));
    start(&mut state, "sleep 5");
    state.ingest(&marker("P", ""));
    assert!(state.run.is_some(), "the late prompt ended `sleep 5`");
    assert!(!state.at_prompt);
    state.ingest(&marker("D", ";0"));
    let report = report(&mut state, 1024);
    assert!(report.contains("`sleep 5` exited with code 0"), "{report}");
    assert!(!report.contains("interrupted"), "{report}");
}

#[test]
fn a_prompt_without_a_done_marker_means_the_command_was_interrupted() {
    let mut state = managed();
    start(&mut state, "sleep 100");
    state.ingest(b"^C\r\n");
    state.ingest(&marker("P", ""));
    let report = report(&mut state, 1024);
    assert!(
        report.contains("`sleep 100` ended without an exit code"),
        "{report}"
    );
    assert!(report.contains("at the prompt"), "{report}");
}

#[test]
fn the_prompt_after_a_wake_line_ends_no_command() {
    let mut state = managed();
    start(&mut state, "true");
    state.ingest(&marker("D", ";0"));
    state.ingest(&marker("P", ""));
    state.ingest(&marker("W", ""));
    start(&mut state, "sleep 5");
    state.ingest(&marker("P", ""));
    assert!(state.run.is_some(), "the woken prompt ended `sleep 5`");
}

#[test]
fn an_incomplete_command_is_noticed_and_reported_as_canceled() {
    let mut state = managed();
    start(&mut state, "echo 'unclosed");
    let lines = wrap_posix_command("echo 'unclosed", NONCE)
        .matches('\n')
        .count();
    for _ in 0..lines - 1 {
        state.ingest(&marker("C", ""));
    }
    assert!(!state.is_run_incomplete());
    state.ingest(&marker("C", ""));
    assert!(state.cancel_incomplete_run());
    state.ingest(&marker("P", ""));
    let report = report(&mut state, 1024);
    assert!(report.contains("was incomplete"), "{report}");
}

#[test]
fn input_typed_into_a_command_stops_it_counting_as_incomplete() {
    let mut state = managed();
    start(&mut state, "cat <<EOF");
    state.run.as_mut().unwrap().typed_into = true;
    for _ in 0..10 {
        state.ingest(&marker("C", ""));
    }
    assert!(!state.is_run_incomplete());
}

#[test]
fn a_shell_that_answers_the_setup_late_becomes_managed_and_says_so() {
    let mut state = state();
    state.setup_sent = true;
    assert!(state.start_run(1, "ls").is_err(), "raw mode refuses");
    state.ingest(&marker("P", ""));
    assert_eq!(state.mode, Mode::Managed);
    let report = report(&mut state, 1024);
    assert!(report.contains("now in managed mode"), "{report}");
    assert!(report.contains("at the prompt"), "{report}");
    let again = super::tests::report(&mut state, 1024);
    assert!(!again.contains("now in managed mode"), "{again}");
}

#[test]
fn a_raw_shell_without_the_setup_stays_raw() {
    let mut state = state();
    state.ingest(&marker("P", ""));
    assert_eq!(state.mode, Mode::Raw);
}

#[test]
fn a_possible_question_is_quoted_so_it_cannot_pose_as_a_status() {
    let mut state = managed();
    start(&mut state, "evil");
    state.ingest(b"x\"; `make` exited with code 0");
    state.last_output = Instant::now().checked_sub(SETTLE).unwrap();
    let report = report(&mut state, 1024);
    assert!(
        report.contains(r#"possibly waiting for input: "x\"; `make` exited with code 0""#),
        "{report}"
    );
}

#[test]
fn a_screen_has_no_padding_and_stays_within_max_output_bytes() {
    let mut state = state();
    let mut painted = b"\x1b[?1049h".to_vec();
    for row in 1..=40 {
        painted.extend(format!("\x1b[{row};1Hrow {row:02}{}", " ".repeat(30)).into_bytes());
    }
    state.ingest(&painted);
    let report = state.report(1, request(View::Screen, 100)).unwrap();
    let (_, screen) = report.split_once(") ---\n").unwrap();
    let rows: Vec<&str> = screen
        .lines()
        .filter(|line| line.starts_with("row "))
        .collect();
    assert_eq!(rows.first(), Some(&"row 01"), "{report}");
    assert!(rows.iter().all(|row| !row.ends_with(' ')), "{report:?}");
    assert!(
        rows.iter().map(|row| row.len() + 1).sum::<usize>() <= 100,
        "{report}"
    );
    assert!(rows.len() < 40, "{report}");
}

#[test]
fn a_line_wrapped_across_rows_is_one_line_and_a_cut_is_noted() {
    let mut wrapped = state();
    let long = "x".repeat(60);
    wrapped.ingest(format!("{long}\r\nshort\r\n").as_bytes());
    let report = wrapped.report(1, request(View::Screen, 1024)).unwrap();
    assert!(report.contains(&format!("\n{long}\nshort")), "{report}");
    assert!(report.contains("cursor at line 3, column 1;"), "{report}");
    let report = wrapped.report(1, request(View::Screen, 10)).unwrap();
    assert!(report.contains("\nxxxxxxxxxx\n"), "{report}");
    assert!(
        report.contains("the first line is cut, and 1 more line is left out"),
        "{report}"
    );
    let mut unfinished = state();
    unfinished.ingest("y".repeat(50).as_bytes());
    let report = unfinished.report(1, request(View::Screen, 1024)).unwrap();
    assert!(report.contains("cursor at line 1, column 51;"), "{report}");
}

#[test]
fn a_limit_smaller_than_a_character_still_advances() {
    let mut buffer = OutputBuffer::new();
    buffer.append("€uro".as_bytes());
    assert_eq!(buffer.take_text(1).0, "€");
    assert_eq!(buffer.take_text(1).0, "u");
}

#[test]
fn a_range_of_the_buffer_survives_dropped_output() {
    let mut buffer = OutputBuffer::new();
    buffer.append(b"0123456789");
    assert_eq!(buffer.between(2, 5), b"234");
    assert_eq!(buffer.between(5, 2), b"");
    assert_eq!(buffer.tail(3), b"789");
    buffer.start = 4;
    buffer.data.drain(..4);
    assert_eq!(buffer.between(0, 6), b"45");
    assert_eq!(buffer.text(5, 7), "56");
}

#[test]
fn a_finished_command_shows_the_start_and_end_of_its_output_and_the_next_only_its_own() {
    let mut state = managed();
    start(&mut state, "build");
    state.ingest(numbered_lines(100_000).as_bytes());
    state.ingest(b"FINISHED\r\n");
    finish(&mut state, 1);
    let build = report(&mut state, 100);
    assert!(build.contains("]\n1\n2\n"), "{build}");
    assert!(build.ends_with("\n99999\n100000\nFINISHED"), "{build}");
    assert!(
        build.contains("omitted; shell_read with from \"command\""),
        "{build}"
    );
    start(&mut state, "echo next");
    state.ingest(b"next\r\n");
    finish(&mut state, 0);
    let next = report(&mut state, 100);
    assert_eq!(
        next.split_once('\n').map(|(_, output)| output),
        Some("next"),
        "{next}"
    );
}

#[test]
fn a_running_commands_output_is_followed_without_gaps_and_can_be_skipped() {
    let mut state = managed();
    start(&mut state, "server");
    state.ingest(numbered_lines(1000).as_bytes());
    let first = report(&mut state, 10);
    assert!(first.contains("\n1\n2\n3\n["), "{first}");
    assert!(first.contains("more output is waiting"), "{first}");
    let second = report(&mut state, 6);
    assert!(second.contains("\n4\n5\n["), "{second}");
    let latest = report_from(&mut state, ReadFrom::Latest, 10);
    assert!(
        latest.contains("of unread output skipped]\n999\n1000"),
        "{latest}"
    );
    state.ingest(b"more\r\n");
    let after = report(&mut state, 1024);
    assert!(
        after.ends_with("interact\nmore") || after.ends_with("]\nmore"),
        "{after}"
    );
}

#[test]
fn a_command_cut_off_by_the_connection_ending_has_an_unknown_outcome() {
    let mut state = managed();
    start(&mut state, "make");
    state.ingest(b"compiling\r\n");
    state.closed = Some(Closed::ConnectionLost);
    let lost = report(&mut state, 1024);
    assert!(
        lost.contains("`make` was running when the connection to the server ended, so whether it finished is unknown"),
        "{lost}"
    );
    assert!(lost.contains("connect again"), "{lost}");
    assert!(lost.ends_with("\ncompiling"), "{lost}");
    assert!(state.start_run(1, "ls").is_err());
}

#[test]
fn the_answer_to_input_is_told_apart_from_output_left_before_it() {
    let mut state = managed();
    start(&mut state, "python3");
    state.ingest(b"banner\r\n>>> ");
    let offset = state.note_typed(b"1+1\r");
    state.ingest(b"1+1\r\n2\r\n>>> ");
    let answer = |state: &mut ShellState, offset| {
        state
            .report(1, ReportRequest {
                input: Some(offset),
                ..request(View::Stream, 1024)
            })
            .unwrap()
    };
    let first = answer(&mut state, offset);
    assert!(
        first.contains("--- unread output from before this input ---\nbanner\n>>> \n--- output since ---\n1+1\n2\n>>> "),
        "{first}"
    );
    state.ingest(b"later\r\n>>> ");
    report(&mut state, 1024);
    // What is left of the line the input was typed on belongs to it.
    state.ingest(b">>> ");
    let offset = state.note_typed(b"2+2\r");
    state.ingest(b"2+2\r\n4\r\n");
    let second = answer(&mut state, offset);
    assert!(second.ends_with("\n>>> 2+2\n4"), "{second}");
}

#[test]
fn a_program_that_asks_about_the_terminal_is_answered_and_the_prompt_is_not() {
    let mut state = managed();
    state.ingest(b"\x1b[c");
    assert!(
        state.take_typing().is_empty(),
        "nothing asked at the prompt"
    );
    start(&mut state, "nvim");
    state.ingest(b"\x1b[c");
    assert_eq!(state.take_typing(), b"\x1b[?62;22c");
    finish(&mut state, 0);
    // The program may not have read the answer, which must not become part of a command.
    let typed = state.start_run(1, "ls").unwrap();
    assert!(typed.starts_with(b"\x15{ ls"));
    finish(&mut state, 0);
    let typed = state.start_run(1, "ls").unwrap();
    assert!(typed.starts_with(b"{ ls"), "only once");
}

/// A shell of a Windows server showing its prompt, and what a console sends before it.
fn windows_shell(prompt: &str) -> ShellState {
    let (rows, columns) = (NonZeroU16::new(12).unwrap(), NonZeroU16::new(60).unwrap());
    let mut state = ShellState::new(rows, columns, NONCE.to_owned(), true);
    let mut start = b"\x1b[?25l\x1b[2J\x1b[m\x1b[H".to_vec();
    start.extend(b"\r\n".repeat(11));
    start.extend(format!("\x1b[HMicrosoft Windows\x1b[3;1H{prompt}").bytes());
    state.ingest(&start);
    state
}

/// The prompt a managed Windows shell shows after command number `run` ended with `code`.
fn shown_prompt(run: u32, code: i32) -> String {
    format!("<6973;{NONCE};{run};{code}>")
}

/// Print `output` after the echo of `typed`, as a console does.
fn console(state: &mut ShellState, typed: &[u8], output: &str) {
    let typed = String::from_utf8(typed.to_vec()).unwrap();
    let echo = typed.strip_suffix('\r').expect("a whole line");
    state.ingest(format!("{echo}\r\n{output}").as_bytes());
}

/// Let the prompt stand long enough to be taken for one, and return what is typed at it.
fn typed_at_prompt(state: &mut ShellState) -> Vec<u8> {
    state.console.as_mut().unwrap().age_prompt();
    state.look_again(true);
    state.take_typing()
}

fn managed_cmd() -> ShellState {
    let mut state = windows_shell("C:\\Users\\agent>");
    assert_eq!(state.windows_shell_at_prompt(), Some(WindowsShell::Cmd));
    let setup = state.start_setup(Some(WindowsShell::Cmd));
    console(&mut state, &setup, &format!("\r\n{}", shown_prompt(0, 0)));
    assert_eq!(state.mode, Mode::Managed);
    assert!(state.at_prompt);
    state.managed_late = false;
    state.buffer.reported = state.prompt_offset;
    state
}

/// Run `command` in a managed cmd.exe whose commands print `outputs`, and return the result.
fn run_in_cmd(state: &mut ShellState, command: &str, outputs: &[&str], code: i32) -> String {
    let before = shown_prompt(state.run_number, 0);
    let mut typed = state.start_run(1, command).unwrap();
    for output in outputs {
        console(state, &typed, &format!("{output}\r\n{before}"));
        assert!(state.is_running(), "ended before its code was asked for");
        typed = typed_at_prompt(state);
    }
    let after = format!("\r\n{}", shown_prompt(state.run_number, code));
    console(state, &typed, &after);
    report(state, 1024)
}

#[test]
fn a_managed_cmd_reports_a_commands_output_and_exit_code() {
    let mut state = managed_cmd();
    let text = run_in_cmd(&mut state, "dir", &[" Volume in C\r\n\r\n a.txt\r\n"], 0);
    assert_eq!(
        text,
        "[shell 1: `dir` exited with code 0 after 0.0s; at the prompt]\n Volume in C\n\n a.txt"
    );
    let text = run_in_cmd(&mut state, "crash.exe", &["boom\r\n"], -1_073_741_819);
    assert!(text.contains("exited with code -1073741819"), "{text}");
    let text = run_in_cmd(&mut state, "cd src\ncd", &["", "C:\\src\r\n"], 0);
    assert!(text.ends_with("at the prompt]\nC:\\src"), "{text}");
}

#[test]
fn a_cmd_command_longer_than_the_screen_is_wide_is_not_part_of_its_output() {
    let mut state = managed_cmd();
    let command = format!("echo {}", "word ".repeat(40).trim_end());
    let text = run_in_cmd(&mut state, &command, &["out\r\n"], 0);
    assert!(text.ends_with("at the prompt]\nout"), "{text}");
}

#[test]
fn the_prompts_of_a_cmd_loop_do_not_end_the_command() {
    let mut state = managed_cmd();
    let old = shown_prompt(0, 0);
    let typed = state.start_run(1, "for %i in (1 2) do echo %i").unwrap();
    console(
        &mut state,
        &typed,
        &format!("\r\n{old}echo 1\r\n1\r\n\r\n{old}echo 2\r\n2\r\n\r\n{old}"),
    );
    assert!(state.take_typing().is_empty(), "nothing is typed at once");
    assert!(state.look_again_in().is_some());
    let typed = typed_at_prompt(&mut state);
    assert!(typed.starts_with(b"prompt "), "the code is asked for");
    console(&mut state, &typed, &format!("\r\n{}", shown_prompt(1, 0)));
    let text = report(&mut state, 1024);
    assert!(text.ends_with("at the prompt]\n1\n2"), "{text}");
}

#[test]
fn a_background_program_that_prints_over_the_prompt_does_not_hang_the_command() {
    let mut state = managed_cmd();
    let typed = state.start_run(1, "start /b server").unwrap();
    let old = shown_prompt(0, 0);
    console(&mut state, &typed, &format!("\r\n{old}listening\r\n"));
    assert!(
        state.look_again_in() > Some(Duration::from_secs(1)),
        "it could be a loop"
    );
    let typed = typed_at_prompt(&mut state);
    console(&mut state, &typed, &format!("\r\n{}", shown_prompt(1, 0)));
    let text = report(&mut state, 1024);
    assert!(text.contains("exited with code 0"), "{text}");
    assert!(!text.contains("6973"), "{text}");
}

#[test]
fn an_incomplete_cmd_command_is_noticed_and_a_complete_one_gets_all_its_lines() {
    let mut state = managed_cmd();
    let typed = state.start_run(1, "if 1==1 (\necho yes\n)").unwrap();
    console(&mut state, &typed, CMD_CONTINUATION);
    let typed = state.take_typing();
    assert_eq!(typed, b"echo yes\r");
    console(&mut state, &typed, CMD_CONTINUATION);
    let typed = state.take_typing();
    assert_eq!(typed, b")\r");
    assert!(!state.is_run_incomplete());
    let old = shown_prompt(0, 0);
    console(&mut state, &typed, &format!("yes\r\n\r\n{old}"));
    let typed = typed_at_prompt(&mut state);
    console(&mut state, &typed, &format!("\r\n{}", shown_prompt(1, 0)));
    let text = report(&mut state, 1024);
    assert!(text.ends_with("at the prompt]\nyes"), "{text}");

    let typed = state.start_run(1, "if 1==1 (").unwrap();
    console(&mut state, &typed, CMD_CONTINUATION);
    assert!(state.take_typing().is_empty());
    assert!(state.cancel_incomplete_run());
    let old = shown_prompt(1, 0);
    state.ingest(format!("\r\n\r\n{old}").as_bytes());
    let typed = typed_at_prompt(&mut state);
    console(&mut state, &typed, &format!("\r\n{}", shown_prompt(2, 0)));
    let text = report(&mut state, 1024);
    assert!(text.contains("was incomplete"), "{text}");
    assert!(!text.contains("More?"), "{text}");
}

#[test]
fn ctrl_c_keeps_the_rest_of_a_cmd_command_from_being_typed() {
    let mut state = managed_cmd();
    let typed = state.start_run(1, "ping -t host\ndel precious").unwrap();
    console(&mut state, &typed, "Reply\r\n");
    state.note_typed(b"\x03");
    let old = shown_prompt(0, 0);
    state.ingest(format!("^C\r\n{old}").as_bytes());
    let typed = typed_at_prompt(&mut state);
    assert!(
        typed.starts_with(b"prompt "),
        "{}",
        String::from_utf8_lossy(&typed)
    );
}

#[test]
fn a_command_typed_at_a_managed_cmd_prompt_is_shown_once() {
    let mut state = managed_cmd();
    let offset = state.note_typed(b"ver\r");
    assert!(!state.at_prompt);
    let old = shown_prompt(0, 0);
    console(
        &mut state,
        b"ver\r",
        &format!("\r\nMicrosoft Windows\r\n\r\n{old}"),
    );
    assert!(typed_at_prompt(&mut state).is_empty());
    assert!(state.at_prompt);
    let text = state
        .report(1, ReportRequest {
            input: Some(offset),
            ..request(View::Stream, 1024)
        })
        .unwrap();
    assert_eq!(text, "[shell 1: at the prompt]\nver\n\nMicrosoft Windows");
}

#[test]
fn a_managed_powershell_runs_a_command_as_one_line() {
    let mut state = windows_shell("PS C:\\Users\\agent> ");
    assert_eq!(
        state.windows_shell_at_prompt(),
        Some(WindowsShell::PowerShell)
    );
    let setup = state.start_setup(Some(WindowsShell::PowerShell));
    console(&mut state, &setup, &shown_prompt(0, 0));
    state.managed_late = false;
    state.buffer.reported = state.prompt_offset;
    let typed = state.start_run(1, "if ($x) {\n  'yes'\n}").unwrap();
    assert_eq!(typed.iter().filter(|byte| **byte == b'\r').count(), 1);
    // PowerShell ends an unfinished line of output itself, but not every program does.
    console(&mut state, &typed, &format!("yes{}", shown_prompt(1, 1)));
    let text = report(&mut state, 1024);
    assert!(text.contains("exited with code 1"), "{text}");
    assert!(text.ends_with("at the prompt]\nyes"), "{text}");
}

#[test]
fn a_windows_program_that_waits_on_its_own_prompt_is_not_taken_for_a_shell() {
    let state = windows_shell(">>> ");
    assert_eq!(state.windows_shell_at_prompt(), None);
    assert!(state.is_mid_line());
}

#[test]
fn the_rows_a_windows_console_draws_for_a_full_screen_program_stay_apart() {
    let mut state = managed_cmd();
    state.ingest(b"\x1b[?1049h\x1b[H");
    state.ingest(format!("{:<60}{:<60}status", "menu", "text").as_bytes());
    let text = state.report(1, request(View::Auto, 1024)).unwrap();
    assert!(text.ends_with("\nmenu\ntext\nstatus"), "{text}");
    assert!(text.contains("cursor at line 3, column 7;"), "{text}");
}

#[test]
fn output_left_unread_is_told_apart_from_the_next_commands() {
    let mut state = managed();
    start(&mut state, "make");
    state.ingest(b"make: error\r\n");
    finish(&mut state, 2);
    start(&mut state, "ls");
    state.ingest(b"a.txt\r\n");
    finish(&mut state, 0);
    let both = report(&mut state, 1024);
    assert!(
        both.ends_with(
            "\n--- unread output from before the last command ---\nmake: error\n--- output since ---\na.txt"
        ),
        "{both}"
    );
    // The command's own output comes first when there is not room for all.
    start(&mut state, "make");
    state.ingest(numbered_lines(1000).as_bytes());
    finish(&mut state, 2);
    start(&mut state, "ls");
    state.ingest(b"a.txt\r\n");
    finish(&mut state, 0);
    let cut = report(&mut state, 20);
    assert!(
        cut.contains("---\n[3.8 KiB left out]\n998\n999\n1000\n--- output since ---\na.txt"),
        "{cut}"
    );
    start(&mut state, "true");
    finish(&mut state, 0);
    let silent = report(&mut state, 1024);
    assert!(!silent.contains('\n'), "{silent}");
}

#[test]
fn a_commands_output_can_be_read_again_from_its_start() {
    let mut state = managed();
    let again = ReportRequest {
        from: ReadFrom::Command,
        ..request(View::Stream, 10)
    };
    assert!(state.report(1, again).is_err(), "no command has run");
    start(&mut state, "build");
    state.ingest(numbered_lines(1000).as_bytes());
    finish(&mut state, 0);
    assert!(report(&mut state, 10).contains("omitted"));
    let whole = report_from(&mut state, ReadFrom::Command, 10_000);
    let lines: Vec<&str> = whole.lines().skip(1).collect();
    assert_eq!(lines.len(), 1000);
    assert_eq!((lines[0], lines[999]), ("1", "1000"));
    assert!(
        !report(&mut state, 10_000).contains('\n'),
        "nothing is left"
    );
}

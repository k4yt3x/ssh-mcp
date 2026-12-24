//! The `until` argument: waiting for a pattern in a shell's output.

use regex::Regex;

use super::{console::Echo, state::OutputBuffer};
use crate::output::ToolError;

/// How much output before the newly arrived output a search covers again, so a match that spans
/// two arrivals is still found.
pub(super) const OVERLAP_BYTES: u64 = 4096;

/// How far into the output after typed text its echo is looked for.
const ECHO_SEARCH_BYTES: u64 = 32 * 1024;

/// The characters of the matching text a result quotes.
const MATCH_CHARS: usize = 200;

/// A pattern searched for in the output from an offset on. Each search covers only what arrived
/// since the last one, plus [`OVERLAP_BYTES`] before it, so a long wait on streaming output does
/// not search the same output over and over.
pub(super) struct UntilSearch {
    pattern: Regex,
    start: u64,
    searched_to: Option<u64>,
    /// Text typed at `start`. Where it first appears after that does not count, since that is the
    /// terminal repeating it.
    typed: String,
    found: Option<String>,
}

impl UntilSearch {
    /// A search for `pattern`, which starts where [`UntilSearch::start_at`] says.
    pub(super) fn new(pattern: &str, typed: String) -> Result<Self, ToolError> {
        Ok(Self {
            pattern: Regex::new(pattern)
                .map_err(|error| ToolError::new(format!("until is not a valid regex: {error}")))?,
            start: 0,
            searched_to: None,
            typed,
            found: None,
        })
    }

    pub(super) fn start_at(&mut self, offset: u64) {
        self.start = offset;
    }

    /// Whether the pattern is in the output.
    pub(super) fn matches(&mut self, buffer: &OutputBuffer) -> bool {
        let end = buffer.end();
        if self.found.is_some() || self.searched_to == Some(end) {
            return self.found.is_some();
        }
        let near_input = !self.typed.is_empty()
            && end - self.start <= ECHO_SEARCH_BYTES + 2 * self.typed.len() as u64;
        let from = match self.searched_to {
            Some(searched_to) if !near_input => {
                searched_to.saturating_sub(OVERLAP_BYTES).max(self.start)
            }
            _ => self.start,
        };
        self.searched_to = Some(end);
        let mut text = buffer.text(from, end);
        if near_input {
            text = without_echo(text, &self.typed);
        }
        self.found = self
            .pattern
            .find(&text)
            .map(|found| quote_match(&text, found.range()));
        self.found.is_some()
    }

    /// How the search went, for the result.
    pub(super) fn describe(&self) -> String {
        match &self.found {
            Some(found) => format!("until matched {found:?}"),
            None => "until did not match".to_owned(),
        }
    }
}

/// `text` with the echo of each line of `typed` replaced by spaces, so everything else keeps its
/// place.
fn without_echo(text: String, typed: &str) -> String {
    let mut searched = String::with_capacity(text.len());
    let mut rest = text.as_str();
    for line in typed.lines() {
        let Some(echo) = Echo::of(line).find(rest) else {
            continue;
        };
        let (before, from_echo) = rest.split_at(echo.start);
        searched.push_str(before);
        searched.extend(std::iter::repeat_n(' ', echo.len()));
        rest = from_echo.get(echo.len()..).unwrap_or_default();
    }
    searched.push_str(rest);
    searched
}

/// The lines of `text` that `range` is on, shortened, so a result shows what matched even when the
/// output there does not fit.
fn quote_match(text: &str, range: std::ops::Range<usize>) -> String {
    let line_start = text
        .get(..range.start)
        .and_then(|before| before.rfind('\n'))
        .map_or(0, |newline| newline + 1);
    let line_end = text
        .get(range.end..)
        .and_then(|after| after.find('\n'))
        .map_or(text.len(), |newline| range.end + newline);
    let lines = text.get(line_start..line_end).unwrap_or_default().trim();
    if lines.chars().count() <= MATCH_CHARS {
        return lines.to_owned();
    }
    let matched = text.get(range.start..line_end).unwrap_or_default();
    let shortened: String = matched.chars().take(MATCH_CHARS).collect();
    if shortened.len() < matched.len() {
        format!("{shortened}…")
    } else {
        shortened
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn until(pattern: &str, typed: &str) -> UntilSearch {
        UntilSearch::new(pattern, typed.to_owned()).unwrap()
    }

    fn buffer(output: &str) -> OutputBuffer {
        let mut buffer = OutputBuffer::new();
        buffer.append(output.as_bytes());
        buffer
    }

    #[test]
    fn a_match_split_across_arrivals_is_found_without_searching_old_output_again() {
        let mut search = until("needle", "");
        let mut output = buffer("hay nee");
        assert!(!search.matches(&output));
        output.append(b"dle");
        assert!(search.matches(&output));
        // Output older than the overlap is not searched again.
        let mut output = buffer("needle");
        output.append(&vec![b'.'; 2 * usize::try_from(OVERLAP_BYTES).unwrap()]);
        let mut late = until("needle", "");
        late.searched_to = Some(output.end());
        output.append(b"x");
        assert!(!late.matches(&output));
        assert!(until("needle", "").matches(&output));
    }

    #[test]
    fn the_echo_of_what_was_typed_is_no_match() {
        let mut output = OutputBuffer::new();
        let mut search = until("LASTEXIT=", "\"LASTEXIT=$LASTEXITCODE\"\n");
        // The echo arrives in pieces, wrapped by the terminal.
        for piece in ["PS C:\\> \"LAST", "EXIT=", "$LASTEXIT\r\nCODE\"\r\n"] {
            output.append(piece.as_bytes());
            assert!(!search.matches(&output), "{piece}");
        }
        output.append(b"LASTEXIT=0\r\n");
        assert!(search.matches(&output));
        assert_eq!(search.describe(), "until matched \"LASTEXIT=0\"");
    }

    #[test]
    fn output_before_beside_and_after_an_echo_is_searched() {
        let output = buffer(">>> a\r\n1\r\n>>> b\r\n2\r\n");
        for (pattern, matches) in [("^>>>", true), ("1", true), ("2", true), ("[ab]", false)] {
            let found = until(pattern, "a\nb\n").matches(&output);
            assert_eq!(found, matches, "{pattern}");
        }
        assert!(until("(?m)^2$", "a\nb\n").matches(&output));
        // Text that only looks like the start of the echo is output.
        let mut output = buffer("compiling\r\nthe build is complete");
        assert!(until("complete$", "echo done\n").matches(&output));
        // Long after the input, everything is searched.
        output.append(&[b'.'; 100_000]);
        output.append(b"echo done");
        assert!(until("echo done", "echo done\n").matches(&output));
    }

    #[test]
    fn what_matched_is_quoted_with_its_line_and_kept_short() {
        let text = "first\nstatus: READY after 3s\nlast";
        let start = text.find("READY").unwrap();
        assert_eq!(
            quote_match(text, start..start + 5),
            "status: READY after 3s"
        );
        let long = format!("{}NEEDLE{}", "x".repeat(1000), "y".repeat(1000));
        let quoted = quote_match(&long, 1000..1006);
        assert!(quoted.starts_with("NEEDLEy") && quoted.ends_with('…'));
        assert_eq!(quoted.chars().count(), MATCH_CHARS + 1);
    }
}

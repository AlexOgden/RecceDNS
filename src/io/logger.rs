use colored::{ColoredString, Colorize};
use std::{
    borrow::Cow,
    fmt::Display,
    io::{IsTerminal, Write},
    sync::LazyLock,
};

static STDOUT_IS_TTY: LazyLock<bool> = LazyLock::new(|| std::io::stdout().is_terminal());
static STDERR_IS_TTY: LazyLock<bool> = LazyLock::new(|| std::io::stderr().is_terminal());

const fn is_unsafe_terminal_char(c: char) -> bool {
    matches!(
        c,
        '\x00'..='\x08'
            | '\x0B'..='\x1F'
            | '\x7F'..='\u{009F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

#[must_use]
pub fn sanitize_terminal(input: &str) -> Cow<'_, str> {
    if !input.chars().any(is_unsafe_terminal_char) {
        return Cow::Borrowed(input);
    }

    let mut sanitized = String::with_capacity(input.len());
    for c in input.chars() {
        if !is_unsafe_terminal_char(c) {
            sanitized.push(c);
        }
    }
    Cow::Owned(sanitized)
}

#[derive(PartialEq, Eq)]
pub enum Status {
    Info,
    Question,
    Success,
    Warning,
    Error,
}

impl Status {
    fn symbol(&self) -> ColoredString {
        match self {
            Self::Info => "~".cyan(),
            Self::Question => "?".cyan(),
            Self::Success => "+".green(),
            Self::Warning => "!".yellow(),
            Self::Error => "!".red(),
        }
    }
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.symbol())
    }
}

pub fn status(status: &Status, message: &(impl Display + ?Sized), newline: bool) {
    let is_tty = match status {
        Status::Error => *STDERR_IS_TTY,
        _ => *STDOUT_IS_TTY,
    };
    let clear_prefix = if is_tty { "\r\x1b[2K" } else { "" };
    let newline_prefix = if newline { "\n" } else { "" };

    match status {
        Status::Error => eprintln!("{newline_prefix}{clear_prefix}[{status}] {message}"),
        Status::Question => print!("{newline_prefix}{clear_prefix}[{status}] {message}"),
        _ => println!("{newline_prefix}{clear_prefix}[{status}] {message}"),
    }
}

/// Clears the current line in the terminal
pub fn clear_line() {
    if !*STDOUT_IS_TTY {
        return;
    }

    if cfg!(target_os = "windows") {
        // On Windows clear only the current line
        print!("\r\x1b[2K");
    } else {
        // On Linux Clear the previous line
        print!("\x1b[F\x1b[K");
    }
    if let Err(error) = std::io::stdout().flush() {
        status(
            &Status::Error,
            &format!("Failed to flush stdout: {error}"),
            false,
        );
    }
}

#[macro_export]
macro_rules! log_info {
    ($message:expr) => {
        $crate::io::logger::status(&$crate::io::logger::Status::Info, &($message), false);
    };
    ($message:expr, $newline:expr) => {
        $crate::io::logger::status(&$crate::io::logger::Status::Info, &($message), $newline);
    };
}

#[macro_export]
macro_rules! log_question {
    ($message:expr) => {
        $crate::io::logger::status(&$crate::io::logger::Status::Question, &($message), false);
    };
    ($message:expr, $newline:expr) => {
        $crate::io::logger::status(&$crate::io::logger::Status::Question, &($message), $newline);
    };
}

#[macro_export]
macro_rules! log_success {
    ($message:expr) => {
        $crate::io::logger::status(&$crate::io::logger::Status::Success, &($message), false);
    };
    ($message:expr, $newline:expr) => {
        $crate::io::logger::status(&$crate::io::logger::Status::Success, &($message), $newline);
    };
}

#[macro_export]
macro_rules! log_warn {
    ($message:expr) => {
        $crate::io::logger::status(&$crate::io::logger::Status::Warning, &($message), false);
    };
    ($message:expr, $newline:expr) => {
        $crate::io::logger::status(&$crate::io::logger::Status::Warning, &($message), $newline);
    };
}

#[macro_export]
macro_rules! log_error {
    ($message:expr) => {
        $crate::io::logger::status(&$crate::io::logger::Status::Error, &($message), false);
    };
    ($message:expr, $newline:expr) => {
        $crate::io::logger::status(&$crate::io::logger::Status::Error, &($message), $newline);
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_terminal_borrows_clean_text() {
        let input = "sub.example.com\tOK\n";
        let out = sanitize_terminal(input);
        assert!(matches!(out, Cow::Borrowed(_)));
        assert_eq!(out, input);
    }

    #[test]
    fn test_sanitize_terminal_strips_ansi_control_and_bidi() {
        let dirty = "sub\x1b[31m.evil\r\x00\x07\u{009B}2J\u{202E}.com\n\t";
        let clean = sanitize_terminal(dirty);
        assert!(matches!(clean, Cow::Owned(_)));
        assert_eq!(clean, "sub[31m.evil2J.com\n\t");
    }
}

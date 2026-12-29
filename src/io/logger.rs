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
            | '\x0A'..='\x1F'
            | '\x7F'..='\u{009F}'
            | '\u{2028}'..='\u{202E}'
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Info,
    Question,
    Success,
    Warning,
    Error,
}

impl Status {
    fn symbol(self) -> ColoredString {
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

pub fn status(status: Status, message: &(impl Display + ?Sized), newline: bool) {
    status_args(status, format_args!("{message}"), newline);
}

pub fn status_args(status: Status, message: std::fmt::Arguments<'_>, newline: bool) {
    let is_tty = match status {
        Status::Error => *STDERR_IS_TTY,
        _ => *STDOUT_IS_TTY,
    };
    let clear_prefix = if is_tty { "\r\x1b[2K" } else { "" };
    let newline_prefix = if newline { "\n" } else { "" };

    match status {
        Status::Error => {
            let stderr = std::io::stderr();
            let mut out = stderr.lock();
            let _ = writeln!(out, "{newline_prefix}{clear_prefix}[{status}] {message}");
        }
        Status::Question => {
            let stdout = std::io::stdout();
            let mut out = stdout.lock();
            if write!(out, "{newline_prefix}{clear_prefix}[{status}] {message}").is_ok()
                && let Err(err) = out.flush()
                && err.kind() != std::io::ErrorKind::BrokenPipe
            {
                status_args(
                    Status::Error,
                    format_args!("Failed to flush stdout: {err}"),
                    false,
                );
            }
        }
        _ => {
            let stdout = std::io::stdout();
            let mut out = stdout.lock();
            let _ = writeln!(out, "{newline_prefix}{clear_prefix}[{status}] {message}");
        }
    }
}

/// Clears the current line in the terminal
pub fn clear_line() {
    if !*STDOUT_IS_TTY {
        return;
    }

    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    if let Err(error) = out.write_all(b"\r\x1b[2K").and_then(|()| out.flush())
        && error.kind() != std::io::ErrorKind::BrokenPipe
    {
        drop(out);
        status_args(
            Status::Error,
            format_args!("Failed to flush stdout: {error}"),
            false,
        );
    }
}

#[macro_export]
macro_rules! log_info {
    ($message:expr) => {
        $crate::io::logger::status($crate::io::logger::Status::Info, &($message), false)
    };
    ($message:expr, $newline:expr) => {
        $crate::io::logger::status($crate::io::logger::Status::Info, &($message), $newline)
    };
}

#[macro_export]
macro_rules! log_question {
    ($message:expr) => {
        $crate::io::logger::status($crate::io::logger::Status::Question, &($message), false)
    };
    ($message:expr, $newline:expr) => {
        $crate::io::logger::status($crate::io::logger::Status::Question, &($message), $newline)
    };
}

#[macro_export]
macro_rules! log_success {
    ($message:expr) => {
        $crate::io::logger::status($crate::io::logger::Status::Success, &($message), false)
    };
    ($message:expr, $newline:expr) => {
        $crate::io::logger::status($crate::io::logger::Status::Success, &($message), $newline)
    };
}

#[macro_export]
macro_rules! log_warn {
    ($message:expr) => {
        $crate::io::logger::status($crate::io::logger::Status::Warning, &($message), false)
    };
    ($message:expr, $newline:expr) => {
        $crate::io::logger::status($crate::io::logger::Status::Warning, &($message), $newline)
    };
}

#[macro_export]
macro_rules! log_error {
    ($message:expr) => {
        $crate::io::logger::status($crate::io::logger::Status::Error, &($message), false)
    };
    ($message:expr, $newline:expr) => {
        $crate::io::logger::status($crate::io::logger::Status::Error, &($message), $newline)
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_terminal_borrows_clean_text() {
        let input = "sub.example.com\tOK";
        let out = sanitize_terminal(input);
        assert!(matches!(out, Cow::Borrowed(_)));
        assert_eq!(out, input);
    }

    #[test]
    fn test_sanitize_terminal_strips_ansi_control_and_bidi() {
        let dirty =
            "sub\x1b[31m.evil\r\n[+] forged\u{2028}\u{2029}\x00\x07\u{009B}2J\u{202E}.com\t";
        let clean = sanitize_terminal(dirty);
        assert!(matches!(clean, Cow::Owned(_)));
        assert_eq!(clean, "sub[31m.evil[+] forged2J.com\t");
    }

    #[test]
    fn test_log_macros_usable_in_expression_position() {
        let closures: [fn(); 5] = [
            || log_info!("info"),
            || log_warn!("warn"),
            || log_success!("ok"),
            || log_error!("err"),
            || log_question!("q"),
        ];
        assert_eq!(closures.len(), 5);
    }
}

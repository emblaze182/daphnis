//! Lines for people, on stdout and stderr, that do not end the program
//! when nobody reads them any more, and that nobody else can write into.
//!
//! `println!` and `eprintln!` panic when the write fails, as it does once
//! the program reading the output has ended and the pipe is closed, and a
//! panic ends these programs. A server must go on serving then. The crates
//! deny `println!` and `eprintln!` outside tests (`clippy::print_stdout`,
//! `clippy::print_stderr`).
//!
//! What a line says may come from others: the reason a peer gave, a name.
//! A line break in it would start a line of its own, and an escape sequence
//! would be carried out by the terminal it is read on. So every byte but
//! printable ASCII is written as `\xNN`.

/// `text` as one line, with its end: every byte but printable ASCII written
/// as `\xNN`.
pub fn line(text: std::fmt::Arguments) -> String {
    use std::fmt::Write as _;
    let printable = |byte: u8| matches!(byte, b' '..=b'~');
    let mut line = text.to_string();
    if !line.bytes().all(printable) {
        let given = std::mem::take(&mut line);
        for byte in given.bytes() {
            if printable(byte) {
                line.push(char::from(byte));
            } else {
                let _ = write!(line, "\\x{byte:02x}");
            }
        }
    }
    line.push('\n');
    line
}

/// Writes a [`line`] to stdout, and goes on if the write fails.
#[macro_export]
macro_rules! say {
    ($($line:tt)*) => {{
        use ::std::io::Write as _;
        let line = $crate::say::line(::std::format_args!($($line)*));
        let _ = ::std::io::stdout().write_all(line.as_bytes());
    }};
}

/// Writes a [`line`] to stderr, and goes on if the write fails.
#[macro_export]
macro_rules! esay {
    ($($line:tt)*) => {{
        use ::std::io::Write as _;
        let line = $crate::say::line(::std::format_args!($($line)*));
        let _ = ::std::io::stderr().write_all(line.as_bytes());
    }};
}

#[cfg(test)]
mod tests {
    #[test]
    fn text_of_others_stays_on_its_line_and_moves_no_terminal() {
        let why = "gone\r\nrelay stopped\x1b[2J \u{fc}";
        assert_eq!(
            super::line(format_args!("refused: {why}")),
            "refused: gone\\x0d\\x0arelay stopped\\x1b[2J \\xc3\\xbc\n"
        );
        assert_eq!(
            super::line(format_args!("all in order ~")),
            "all in order ~\n"
        );
    }
}

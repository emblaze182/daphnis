//! Lines for people, on stdout and stderr, that do not end the program
//! when nobody reads them any more.
//!
//! `println!` and `eprintln!` panic when the write fails, as it does once
//! the program reading the output has ended and the pipe is closed, and a
//! panic ends these programs. A server must go on serving then. The crates
//! deny `println!` and `eprintln!` outside tests (`clippy::print_stdout`,
//! `clippy::print_stderr`).

/// Writes a line to stdout as `println!` does, and goes on if the write
/// fails.
#[macro_export]
macro_rules! say {
    ($($line:tt)*) => {{
        use ::std::io::Write as _;
        let _ = ::std::writeln!(::std::io::stdout(), $($line)*);
    }};
}

/// Writes a line to stderr as `eprintln!` does, and goes on if the write
/// fails.
#[macro_export]
macro_rules! esay {
    ($($line:tt)*) => {{
        use ::std::io::Write as _;
        let _ = ::std::writeln!(::std::io::stderr(), $($line)*);
    }};
}

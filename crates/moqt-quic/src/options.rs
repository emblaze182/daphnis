//! A program's options, from its command line and from a configuration
//! file given with `-f FILE`.
//!
//! The file is TOML. Each key is a long option without its `--`, text in
//! quotes, numbers bare, and an option given more than once a list:
//!
//! ```toml
//! # c1, a core relay
//! network = "relay-net"
//! listen  = "[::]:17443"
//! cores   = 4
//! cache   = ["fw/**"]
//! ```
//!
//! The file's options come first, then those of the command line, so an
//! option on the command line wins over the file's, and options given
//! more than once add up. The file is read once, at start. An error names
//! the file and the line, or the option on the command line.

use std::fmt::Display;

/// Where an option came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    CommandLine,
    File { path: String, line: usize },
}

/// One option, as `--name`, and its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Argument {
    pub option: String,
    pub value: String,
    pub origin: Origin,
}

/// The options of `command_line`, the program's arguments after its name:
/// those of the `-f` file first, in the file's order, then the others.
pub fn arguments(command_line: impl IntoIterator<Item = String>) -> Result<Vec<Argument>, String> {
    let mut taken = Vec::new();
    let mut given = Vec::new();
    let mut file_given = false;
    let mut words = command_line.into_iter();
    while let Some(option) = words.next() {
        let value = words
            .next()
            .ok_or_else(|| format!("{option} needs a value"))?;
        if option == "-f" {
            if file_given {
                return Err("-f is given once".into());
            }
            file_given = true;
            taken = read(&value)?;
        } else {
            given.push(Argument {
                option,
                value,
                origin: Origin::CommandLine,
            });
        }
    }
    taken.extend(given);
    Ok(taken)
}

/// Hands each option and its value to `take`, in order. An error names
/// where the option came from: the file and its line, or the option.
pub fn take_each<E: Display>(
    arguments: Vec<Argument>,
    mut take: impl FnMut(&str, &String) -> Result<(), E>,
) -> Result<(), String> {
    for argument in arguments {
        take(&argument.option, &argument.value).map_err(|error| match &argument.origin {
            Origin::CommandLine => format!("{}: {error}", argument.option),
            Origin::File { path, line } => format!("{path}, line {line}: {error}"),
        })?;
    }
    Ok(())
}

/// The options of the file at `path`, in the file's order.
fn read(path: &str) -> Result<Vec<Argument>, String> {
    let text = std::fs::read_to_string(path).map_err(|error| format!("{path}: {error}"))?;
    let table: std::collections::BTreeMap<String, toml::Spanned<toml::Value>> =
        toml::from_str(&text).map_err(|error| format!("{path}: {error}"))?;
    let mut entries: Vec<_> = table.into_iter().collect();
    entries.sort_by_key(|(_, value)| value.span().start);
    let mut arguments = Vec::new();
    for (key, value) in entries {
        let line = text[..value.span().start].matches('\n').count() + 1;
        let refused = |what: &str| format!("{path}, line {line}: {key}: {what}");
        let values = match value.into_inner() {
            toml::Value::Array(items) => items,
            single => vec![single],
        };
        for item in values {
            let value = match item {
                toml::Value::String(text) => text,
                toml::Value::Integer(number) => number.to_string(),
                toml::Value::Float(number) => number.to_string(),
                toml::Value::Table(_) => {
                    return Err(refused(
                        "sections are not used: write each option at the top, as key = value",
                    ))
                }
                _ => return Err(refused("give text in quotes, a number, or a list of them")),
            };
            arguments.push(Argument {
                option: format!("--{key}"),
                value,
                origin: Origin::File {
                    path: path.to_string(),
                    line,
                },
            });
        }
    }
    Ok(arguments)
}

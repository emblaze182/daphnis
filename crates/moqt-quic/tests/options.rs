//! A program's options from its command line and from a configuration file
//! given with `-f FILE`: TOML, each key a long option without `--`, text
//! quoted, numbers bare, an option given more than once a list. The file's
//! options come first, so the command line wins; an error names the file
//! and the line.

use moqt_quic::options::{arguments, take_each};

/// Writes `text` to a file of its own and returns its path.
fn file(name: &str, text: &str) -> String {
    let path = std::env::temp_dir().join(format!("options-{}-{name}", std::process::id()));
    std::fs::write(&path, text).unwrap();
    path.to_string_lossy().into_owned()
}

fn line(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| word.to_string()).collect()
}

/// The options as `--option value` pairs, in the order they are taken.
fn pairs(command_line: &[&str]) -> Result<Vec<(String, String)>, String> {
    let mut taken = Vec::new();
    take_each(arguments(line(command_line))?, |option, value| {
        taken.push((option.to_string(), value.clone()));
        Ok::<(), String>(())
    })?;
    Ok(taken)
}

fn pair(option: &str, value: &str) -> (String, String) {
    (option.to_string(), value.to_string())
}

#[test]
fn a_files_options_come_first_and_the_command_line_wins() {
    let path = file(
        "first.toml",
        "# c1, a core relay\n\
         network = \"relay-net\"\n\
         cores   = 4\n\
         \n\
         cache = [\"fw/**\", \"cfg/**\"]\n\
         steady-for = 2.5\n",
    );
    let taken = pairs(&["--cores", "2", "-f", &path, "--name", "c1"]).unwrap();
    assert_eq!(
        taken,
        vec![
            pair("--network", "relay-net"),
            pair("--cores", "4"),
            pair("--cache", "fw/**"),
            pair("--cache", "cfg/**"),
            pair("--steady-for", "2.5"),
            pair("--cores", "2"),
            pair("--name", "c1"),
        ]
    );
    let _ = std::fs::remove_file(path);
}

#[test]
fn without_a_file_the_command_line_is_taken_as_it_is() {
    let taken = pairs(&["--listen", "[::]:17443", "--cores", "2"]).unwrap();
    assert_eq!(
        taken,
        vec![pair("--listen", "[::]:17443"), pair("--cores", "2")]
    );
}

#[test]
fn a_wrong_option_in_the_file_is_refused_with_its_line() {
    let path = file(
        "wrong.toml",
        "network = \"relay-net\"\n\ncores = \"many\"\n",
    );
    let refused = take_each(
        arguments(line(&["-f", &path])).unwrap(),
        |option, value| match option {
            "--cores" => value.parse::<u32>().map(drop).map_err(|e| e.to_string()),
            _ => Ok(()),
        },
    )
    .unwrap_err();
    assert!(refused.contains(&format!("{path}, line 3")), "{refused}");
    assert!(refused.contains("invalid digit"), "{refused}");
    let _ = std::fs::remove_file(path);
}

#[test]
fn a_wrong_option_on_the_command_line_is_refused_with_its_name() {
    let refused = take_each(
        arguments(line(&["--cores", "many"])).unwrap(),
        |_, value| value.parse::<u32>().map(drop).map_err(|e| e.to_string()),
    )
    .unwrap_err();
    assert!(refused.starts_with("--cores"), "{refused}");
}

#[test]
fn sections_and_values_that_are_no_option_are_refused_with_their_line() {
    for (name, text, at) in [
        (
            "section.toml",
            "network = \"relay-net\"\n[limits]\ndevice-requests = 64\n",
            2,
        ),
        ("bool.toml", "network = \"relay-net\"\nstats = true\n", 2),
        ("nested.toml", "cache = [[\"fw/**\"]]\n", 1),
    ] {
        let path = file(name, text);
        let refused = arguments(line(&["-f", &path])).unwrap_err();
        assert!(refused.contains(&format!("{path}, line {at}")), "{refused}");
        let _ = std::fs::remove_file(path);
    }
}

#[test]
fn a_file_that_is_not_toml_is_refused_with_its_line() {
    let path = file("broken.toml", "network = \"relay-net\"\ncores 4\n");
    let refused = arguments(line(&["-f", &path])).unwrap_err();
    assert!(refused.contains(&path), "{refused}");
    assert!(refused.contains("line 2"), "{refused}");
    let _ = std::fs::remove_file(path);
}

#[test]
fn a_missing_value_a_missing_file_and_a_second_file_are_refused() {
    let refused = arguments(line(&["--cores"])).unwrap_err();
    assert!(refused.contains("--cores needs a value"), "{refused}");
    let missing = std::env::temp_dir().join("options-no-such-file.toml");
    let missing = missing.to_string_lossy().into_owned();
    let refused = arguments(line(&["-f", &missing])).unwrap_err();
    assert!(refused.contains(&missing), "{refused}");
    let path = file("twice.toml", "network = \"relay-net\"\n");
    let refused = arguments(line(&["-f", &path, "-f", &path])).unwrap_err();
    assert!(refused.contains("-f"), "{refused}");
    let _ = std::fs::remove_file(path);
}

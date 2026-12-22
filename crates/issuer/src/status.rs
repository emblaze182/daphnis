//! `issuer status`: every certificate the issuer gave, each by the
//! last line of its log (`enrolled.log`), and what needs a look. A
//! certificate with less than a quarter of its life left has missed its
//! renewal (devices renew from two thirds of the way, relays from one
//! third); an ended one was neither renewed nor retired; an
//! alert (`alerts.log`: a name renewing from two places, a code used
//! again) counts for a day. A blocked name (`blocked.txt`) is not
//! renewed and lapses by itself, which is no problem. Servers in the
//! inventory with no certificate yet are listed apart. Reads files only.

use std::fmt::Write as _;
use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::Path;

/// How the report is made.
pub struct Settings {
    /// The name a serial gets, as the issuer gives it (`--birth-name`), so
    /// a serial in `blocked.txt` is matched to its name.
    pub birth_name: String,
    /// Less of a certificate's life left than this, in percent, and no
    /// renewal: a problem.
    pub left_percent: i64,
    /// How long an alert counts, in seconds.
    pub alerts_for: i64,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            birth_name: "{serial}".to_string(),
            left_percent: 25,
            alerts_for: 24 * 3600,
        }
    }
}

/// Where a certificate stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Fine,
    /// Little life left, and no renewal: a problem.
    NotRenewed,
    /// Ended, and not blocked: a problem.
    Ended,
    /// Blocked and still valid: it lapses by itself.
    Blocked,
    /// Blocked and ended.
    Retired,
}

impl State {
    pub fn is_problem(self) -> bool {
        matches!(self, State::NotRenewed | State::Ended)
    }

    fn word(self) -> &'static str {
        match self {
            State::Fine => "fine",
            State::NotRenewed => "not renewed",
            State::Ended => "ended",
            State::Blocked => "blocked",
            State::Retired => "retired",
        }
    }
}

/// A name's last certificate.
#[derive(Debug, Clone)]
pub struct Certificate {
    pub name: String,
    /// How it was given: `birth`, `renewal` (devices), `first` (from the
    /// PKI tool), `code enrollment`, `server renewal`, `provisioner`,
    /// `provisioner renewal`.
    pub kind: String,
    /// Where the request came from, or through which relay.
    pub place: String,
    /// When it was given and when it ends, Unix seconds.
    pub given: i64,
    pub ends: i64,
    pub state: State,
}

/// What `issuer status` shows.
#[derive(Debug, Default)]
pub struct Report {
    /// By name.
    pub certificates: Vec<Certificate>,
    /// Alerts that still count, as written, their time first.
    pub alerts: Vec<String>,
    /// Inventory servers with no certificate yet.
    pub not_enrolled: Vec<String>,
    /// Log lines that could not be read.
    pub unreadable: usize,
}

impl Report {
    /// What needs a look; the program exits with 2 if any.
    pub fn problems(&self) -> usize {
        self.certificates
            .iter()
            .filter(|certificate| certificate.state.is_problem())
            .count()
            + self.alerts.len()
            + self.unreadable.min(1)
    }

    /// The report as text: a summary, then the problems, or with `all`
    /// every certificate. Times in UTC.
    pub fn render(&self, now: i64, all: bool) -> String {
        let mut text = String::new();
        let count = |n: usize, what: &str| format!("{n} {what}{}", if n == 1 { "" } else { "s" });
        let _ = writeln!(
            text,
            "{}, {}",
            count(self.certificates.len(), "certificate"),
            count(self.problems(), "problem")
        );
        for certificate in &self.certificates {
            if !all && !certificate.state.is_problem() {
                continue;
            }
            let left = certificate.ends - now;
            let when = if left >= 0 {
                format!("ends {} ({} left)", utc(certificate.ends), span(left))
            } else {
                format!("ended {} ({} ago)", utc(certificate.ends), span(-left))
            };
            let _ = writeln!(
                text,
                "{:<11}  {}  {when}; last: {} {}, from {}",
                certificate.state.word(),
                certificate.name,
                certificate.kind,
                utc(certificate.given),
                certificate.place
            );
        }
        for alert in &self.alerts {
            let _ = writeln!(text, "alert        {alert}");
        }
        if self.unreadable > 0 {
            let _ = writeln!(
                text,
                "unreadable   {} in enrolled.log",
                count(self.unreadable, "line")
            );
        }
        for name in &self.not_enrolled {
            let _ = writeln!(text, "not enrolled {name}");
        }
        text
    }
}

/// The report for the issuer's directory `dir`, at `now` (Unix seconds).
pub fn report(dir: &Path, now: i64, settings: &Settings) -> Result<Report, String> {
    let mut report = Report::default();
    let log = read_optional(&dir.join("enrolled.log"))?;
    let mut last: std::collections::BTreeMap<String, Certificate> = Default::default();
    for line in log.lines().filter(|line| !line.trim().is_empty()) {
        match parse(line) {
            Some(certificate) => {
                last.insert(certificate.name.clone(), certificate);
            }
            None => report.unreadable += 1,
        }
    }
    let blocked: Vec<String> = read_optional(&dir.join("blocked.txt"))?
        .lines()
        .map(|line| line.split('#').next().unwrap_or("").trim().to_string())
        .filter(|line| !line.is_empty())
        .collect();
    for mut certificate in last.into_values() {
        let is_blocked = blocked
            .iter()
            .any(|line| names(&certificate.name, settings).any(|name| name == line));
        let life = (certificate.ends - certificate.given).max(1);
        let left = certificate.ends - now;
        certificate.state = match (is_blocked, left) {
            (true, left) if left < 0 => State::Retired,
            (true, _) => State::Blocked,
            (false, left) if left < 0 => State::Ended,
            (false, left) if left * 100 < life * settings.left_percent => State::NotRenewed,
            _ => State::Fine,
        };
        report.certificates.push(certificate);
    }
    for line in read_optional(&dir.join("alerts.log"))?.lines() {
        let at = line
            .split_whitespace()
            .next()
            .and_then(|at| at.parse::<i64>().ok());
        if let Some(at) = at {
            if now - at < settings.alerts_for {
                let text = line[line.find(' ').unwrap_or(0)..].trim();
                report.alerts.push(format!("{} {text}", utc(at)));
            }
        }
    }
    let inventory = read_optional(&dir.join("inventory.txt"))?;
    for entry in crate::read_inventory(&inventory)? {
        let name = device_auth::server_name(entry.role, &entry.name);
        if !report.certificates.iter().any(|known| known.name == name) {
            report.not_enrolled.push(name);
        }
    }
    Ok(report)
}

/// Notes a certificate given in the issuer's log (`enrolled.log`).
pub fn log_given(dir: &Path, kind: &str, name: &str, place: &str, ends: i64) {
    let line = format!(
        "{} {kind} {name} from {place}, valid until {ends}\n",
        time::OffsetDateTime::now_utc().unix_timestamp()
    );
    let _ = append(&dir.join("enrolled.log"), &line);
}

/// Raises an alert: on the console, and in `alerts.log` for `status`.
pub fn alert(dir: &Path, text: &str) {
    moqt_quic::esay!("ALERT: {text}");
    let line = format!(
        "{} {text}\n",
        time::OffsetDateTime::now_utc().unix_timestamp()
    );
    let _ = append(&dir.join("alerts.log"), &line);
}

/// Adds `line` at the end of a file, as a line of its own also where the
/// last one has no end: written so by hand, or cut off by a full disk.
fn append(path: &Path, line: &str) -> std::io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)?;
    let mut last = [b'\n'];
    // There is no last byte to go to in an empty file.
    if file.seek(SeekFrom::End(-1)).is_ok() {
        file.read_exact(&mut last)?;
    }
    let before = if last == [b'\n'] { "" } else { "\n" };
    file.write_all(format!("{before}{line}").as_bytes())
}

/// A file's text; none for one that is not there, and an error for one
/// that cannot be read, which names the file without its folder: a server
/// that asks for its renewal is sent it.
pub(crate) fn read_optional(path: &Path) -> Result<String, String> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) => {
            let name = path.file_name().unwrap_or(path.as_os_str());
            Err(format!("{}: {error}", name.to_string_lossy()))
        }
    }
}

/// `<given> <kind> <name> from <place>, valid until <ends>`; the kind may
/// be several words, a name is one.
fn parse(line: &str) -> Option<Certificate> {
    let (head, ends) = line.rsplit_once(", valid until ")?;
    let (head, place) = head.split_once(" from ")?;
    let (given, rest) = head.split_once(' ')?;
    let (kind, name) = rest.rsplit_once(' ')?;
    Some(Certificate {
        name: name.to_string(),
        kind: kind.to_string(),
        place: place.to_string(),
        given: given.parse().ok()?,
        ends: ends.trim().parse().ok()?,
        state: State::Fine,
    })
}

/// The names `blocked.txt` may give for a certificate's name: the name
/// itself, the serial it was made from, and a server's own name.
fn names<'a>(name: &'a str, settings: &'a Settings) -> impl Iterator<Item = &'a str> {
    let serial = settings
        .birth_name
        .split_once("{serial}")
        .and_then(|(before, after)| name.strip_prefix(before)?.strip_suffix(after));
    let server = match device_auth::identity_of_name(name) {
        Some(device_auth::Identity::Server { .. }) => name.split('.').next(),
        _ => None,
    };
    std::iter::once(name).chain(serial).chain(server)
}

/// A time as `2026-11-26 14:05 UTC`.
fn utc(at: i64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(at) {
        Ok(at) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02} UTC",
            at.year(),
            u8::from(at.month()),
            at.day(),
            at.hour(),
            at.minute()
        ),
        Err(_) => at.to_string(),
    }
}

/// A span as `3 d 4 h`, or `25 min`.
fn span(seconds: i64) -> String {
    let (days, hours, minutes) = (seconds / 86400, seconds % 86400 / 3600, seconds % 3600 / 60);
    if days > 0 {
        format!("{days} d {hours} h")
    } else if hours > 0 {
        format!("{hours} h {minutes} min")
    } else {
        format!("{minutes} min")
    }
}

/// Puts a name on the never-renewed list (`blocked.txt`), with the reason
/// and the date as a comment: a device's name or serial, or a server's
/// name or its full name. Its certificate is renewed no more and lapses
/// by itself. Returns false if it was there already.
pub fn block(dir: &Path, name: &str, reason: &str) -> Result<bool, String> {
    let fine = !name.is_empty()
        && name.len() <= 256
        && !name.contains('#')
        && !name.chars().any(char::is_whitespace);
    if !fine {
        return Err(format!("{name:?} is no name"));
    }
    let path = dir.join("blocked.txt");
    let listed = read_optional(&path)?
        .lines()
        .any(|line| line.split('#').next().unwrap_or("").trim() == name);
    if listed {
        return Ok(false);
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let reason = reason.replace(['\n', '\r'], " ");
    let line = format!("{name}  # {} {reason}\n", utc(now));
    fs::create_dir_all(dir).map_err(|error| error.to_string())?;
    append(&path, &line).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(true)
}

/// What a block means for the certificates the log has under `name`: the
/// lines `issuer block` prints.
pub fn blocked_means(report: &Report, name: &str, settings: &Settings, now: i64) -> String {
    let hit: Vec<&Certificate> = report
        .certificates
        .iter()
        .filter(|certificate| names(&certificate.name, settings).any(|known| known == name))
        .collect();
    if hit.is_empty() {
        return format!("no certificate given to {name} is known here; none will be given\n");
    }
    let mut text = String::new();
    for certificate in hit {
        let left = certificate.ends - now;
        let _ = if left > 0 {
            writeln!(
                text,
                "{} will not be renewed; its certificate ends {} ({} left)",
                certificate.name,
                utc(certificate.ends),
                span(left)
            )
        } else {
            writeln!(
                text,
                "{} will not be renewed; its certificate ended {}",
                certificate.name,
                utc(certificate.ends)
            )
        };
    }
    text
}

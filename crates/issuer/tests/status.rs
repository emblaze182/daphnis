//! `issuer status`: every certificate the issuer gave, from its
//! log, and what needs a look: one near its end without a renewal, one
//! ended, an alert such as one name renewing from two places.

use issuer::status::{report, Settings, State};
use issuer::{Authority, Enrollment, Rules};
use std::path::{Path, PathBuf};
use std::process::Command;

const DAY: i64 = 86400;
/// Now, for the tests: 2026-11-26 00:00 UTC.
const NOW: i64 = 1_795_651_200;

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir(test: &str) -> Dir {
    let dir = std::env::temp_dir().join(format!("issuer-status-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    Dir(dir)
}

/// A line of the issuer's log, as it writes them.
fn given(at: i64, kind: &str, name: &str, place: &str, until: i64) -> String {
    format!("{at} {kind} {name} from {place}, valid until {until}\n")
}

fn write(dir: &Path, file: &str, text: &str) {
    std::fs::write(dir.join(file), text).unwrap();
}

fn settings() -> Settings {
    Settings {
        birth_name: "xx/acme/{serial}".to_string(),
        ..Settings::default()
    }
}

fn state_of(report: &issuer::status::Report, name: &str) -> State {
    report
        .certificates
        .iter()
        .find(|certificate| certificate.name == name)
        .unwrap_or_else(|| panic!("{name} not listed"))
        .state
}

#[test]
fn a_certificate_near_its_end_without_a_renewal_is_a_problem_and_a_renewed_one_is_not() {
    let dir = dir("ends");
    let log = [
        // Renewed: the last line counts.
        given(
            NOW - 29 * DAY,
            "birth",
            "xx/acme/a1",
            "10.0.0.1:5000",
            NOW + DAY,
        ),
        given(NOW - 9 * DAY, "renewal", "xx/acme/a1", "c1", NOW + 21 * DAY),
        // Not renewed, a fifth of its life left.
        given(
            NOW - 24 * DAY,
            "birth",
            "xx/acme/b2",
            "10.0.0.2:5000",
            NOW + 6 * DAY,
        ),
        // Ended.
        given(NOW - 31 * DAY, "renewal", "xx/acme/c3", "c2", NOW - DAY),
        // Ended, but blocked: retired on purpose.
        given(NOW - 31 * DAY, "renewal", "xx/acme/d4", "c2", NOW - DAY),
        // Blocked by its serial, still valid: it lapses by itself.
        given(NOW - DAY, "renewal", "xx/acme/e5", "c1", NOW + 29 * DAY),
        // A core relay, 7 days, renewed after a third: still fine at 60%.
        given(
            NOW - 3 * DAY,
            "relay renewal",
            "c1.core-relay.relay-net",
            "c1",
            NOW + 4 * DAY,
        ),
        // A local relay with a quarter of its life left, not renewed.
        given(
            NOW - 23 * DAY,
            "relay",
            "l1.relay.relay-net",
            "the PKI tool",
            NOW + 7 * DAY,
        ),
    ]
    .concat();
    write(&dir.0, "enrolled.log", &log);
    write(&dir.0, "blocked.txt", "xx/acme/d4  # stolen\ne5\n");
    let report = report(&dir.0, NOW, &settings()).unwrap();
    assert_eq!(state_of(&report, "xx/acme/a1"), State::Fine);
    assert_eq!(state_of(&report, "xx/acme/b2"), State::NotRenewed);
    assert_eq!(state_of(&report, "xx/acme/c3"), State::Ended);
    assert_eq!(state_of(&report, "xx/acme/d4"), State::Retired);
    assert_eq!(state_of(&report, "xx/acme/e5"), State::Blocked);
    assert_eq!(state_of(&report, "c1.core-relay.relay-net"), State::Fine);
    assert_eq!(state_of(&report, "l1.relay.relay-net"), State::NotRenewed);
    assert_eq!(report.certificates.len(), 7);
    assert_eq!(report.problems(), 3);
    let text = report.render(NOW, false);
    assert!(text.contains("xx/acme/b2"), "{text}");
    assert!(text.contains("2026-12-02"), "the end, in UTC: {text}");
    assert!(
        !text.contains("xx/acme/a1"),
        "only problems by default: {text}"
    );
    assert!(report.render(NOW, true).contains("xx/acme/a1"));
}

#[test]
fn an_alert_is_a_problem_for_a_day() {
    let dir = dir("alerts");
    write(
        &dir.0,
        "alerts.log",
        &format!(
            "{} xx/acme/a1 enrolling from c1 and c2 within 10 min: a clone?\n\
             {} xx/acme/b2 enrolling from c1 and c3 within 10 min: a clone?\n",
            NOW - 2 * DAY,
            NOW - 3600
        ),
    );
    let report = report(&dir.0, NOW, &settings()).unwrap();
    assert_eq!(report.alerts.len(), 1, "{:?}", report.alerts);
    assert!(report.alerts[0].contains("xx/acme/b2"));
    assert_eq!(report.problems(), 1);
    assert!(report.render(NOW, false).contains("a clone?"));
}

#[test]
fn a_server_in_the_inventory_without_a_certificate_is_listed_not_counted() {
    let dir = dir("inventory");
    write(
        &dir.0,
        "inventory.txt",
        "relay l1 host l1.example.net serves */acme/**\nrelay l2 host l2.example.net\n",
    );
    write(
        &dir.0,
        "enrolled.log",
        &given(
            NOW - DAY,
            "code enrollment",
            "l1.relay.relay-net",
            "10.0.0.9:4000",
            NOW + 29 * DAY,
        ),
    );
    let report = report(&dir.0, NOW, &settings()).unwrap();
    assert_eq!(report.not_enrolled, vec!["l2.relay.relay-net".to_string()]);
    assert_eq!(report.problems(), 0);
}

#[test]
fn what_the_issuer_gives_and_alerts_is_in_the_report() {
    let dir = dir("issuer");
    let enrollment = Enrollment::new(
        Authority::new("test issuer", 20).unwrap(),
        Authority::new("test factory CA", 30)
            .unwrap()
            .der()
            .to_vec(),
        Rules::default(),
        dir.0.clone(),
    );
    enrollment
        .issue_server(device_auth::ServerRole::Relay, "l7", &[], &[], &[])
        .unwrap();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let report = report(&dir.0, now, &Settings::default()).unwrap();
    assert_eq!(state_of(&report, "l7.relay.relay-net"), State::Fine);
    // An alert is written down, not only shown on the console.
    issuer::status::alert(&dir.0, "a test alert");
    let report = issuer::status::report(&dir.0, now, &Settings::default()).unwrap();
    assert_eq!(report.alerts.len(), 1);
}

#[test]
fn the_program_exits_with_2_when_something_needs_a_look() {
    let dir = dir("program");
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let run = |dir: &Path| {
        Command::new(env!("CARGO_BIN_EXE_issuer"))
            .args(["status", "--network", device_auth::DEFAULT_NETWORK])
            .arg("--dir")
            .arg(dir)
            .output()
            .unwrap()
    };
    write(
        &dir.0,
        "enrolled.log",
        &given(now - DAY, "renewal", "a1", "c1", now + 29 * DAY),
    );
    let fine = run(&dir.0);
    assert_eq!(fine.status.code(), Some(0), "{fine:?}");
    assert!(String::from_utf8_lossy(&fine.stdout).contains("1 certificate"));
    write(
        &dir.0,
        "enrolled.log",
        &given(now - 31 * DAY, "renewal", "a1", "c1", now - DAY),
    );
    let ended = run(&dir.0);
    assert_eq!(ended.status.code(), Some(2), "{ended:?}");
    assert!(String::from_utf8_lossy(&ended.stdout).contains("a1"));
}

#[test]
fn a_line_without_an_end_keeps_what_comes_after_it() {
    // A list written by hand without a last line end, and a log line cut
    // off by a full disk: the next name and the next certificate count.
    let dir = dir("no-line-end");
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    write(&dir.0, "blocked.txt", "a1");
    let log = given(now, "birth", "xx/acme/a1", "192.0.2.1", now + 30 * DAY)
        + &given(now, "birth", "xx/acme/a2", "192.0.2.2", now + 30 * DAY)
        + "17956";
    write(&dir.0, "enrolled.log", &log);
    assert_eq!(issuer::status::block(&dir.0, "a2", "lost"), Ok(true));
    issuer::status::log_given(&dir.0, "birth", "xx/acme/a3", "192.0.2.3", now + 30 * DAY);
    let report = report(&dir.0, now, &settings()).unwrap();
    assert_eq!(state_of(&report, "xx/acme/a1"), State::Blocked);
    assert_eq!(state_of(&report, "xx/acme/a2"), State::Blocked);
    assert_eq!(state_of(&report, "xx/acme/a3"), State::Fine);
}

#[test]
fn a_blocked_name_is_written_down_once_and_renewed_no_more() {
    let dir = dir("block");
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    write(
        &dir.0,
        "enrolled.log",
        &given(now - DAY, "renewal", "xx/acme/a1", "c1", now + 29 * DAY),
    );
    let block = |name: &str| {
        Command::new(env!("CARGO_BIN_EXE_issuer"))
            .args(["block", "--network", device_auth::DEFAULT_NETWORK])
            .arg("--dir")
            .arg(&dir.0)
            .args(["--reason", "stolen", name])
            .output()
            .unwrap()
    };
    let first = block("xx/acme/a1");
    assert!(first.status.success(), "{first:?}");
    let said = String::from_utf8_lossy(&first.stdout);
    assert!(said.contains("not be renewed"), "{said}");
    assert!(said.contains("ends"), "when it lapses: {said}");
    let again = block("xx/acme/a1");
    assert!(again.status.success());
    assert!(String::from_utf8_lossy(&again.stdout).contains("already"));
    let list = std::fs::read_to_string(dir.0.join("blocked.txt")).unwrap();
    assert_eq!(
        list.lines()
            .filter(|line| line.starts_with("xx/acme/a1"))
            .count(),
        1
    );
    assert!(list.contains("stolen"), "{list}");
    let report = report(&dir.0, now, &settings()).unwrap();
    assert_eq!(state_of(&report, "xx/acme/a1"), State::Blocked);
    // And the issuer renews it no more.
    let enrollment = Enrollment::new(
        Authority::new("test issuer", 20).unwrap(),
        Authority::new("test factory CA", 30)
            .unwrap()
            .der()
            .to_vec(),
        Rules {
            birth_name: "xx/acme/{serial}".to_string(),
            ..Rules::default()
        },
        dir.0.clone(),
    );
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "xx/acme/a1");
    let request = params.serialize_request(&key).unwrap().der().to_vec();
    let refused = enrollment.renew("xx/acme/a1", &request, "c1").unwrap_err();
    assert!(refused.contains("blocked"), "{refused}");
    // Nothing that is no name.
    assert!(!block("two words").status.success());
    assert!(!block("a#b").status.success());
}

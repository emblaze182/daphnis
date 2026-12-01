//! Who may talk to whom, on the name tree.
//!
//! A rules file has one rule per line: who, what, where.
//!
//! ```text
//! # who                 what        where
//! **                    subscribe   {parent}/**      # siblings hear each other
//! xx/acme/*/monitor     subscribe   {up:2}/**        # a monitor hears its customer
//! xx/acme/site7/*       subscribe   xx/acme/site9/**
//! ```
//!
//! - **who** is a pattern on the device's name: `*` is one level, `**` at
//!   the end any number of levels, so `**` alone is every device.
//! - **what** is `publish` (PUBLISH, PUBLISH_NAMESPACE) or `subscribe`
//!   (SUBSCRIBE, SUBSCRIBE_NAMESPACE, SUBSCRIBE_TRACKS, FETCH).
//! - **where** is a pattern on the namespace asked for. It may start with
//!   `{self}` (the device's name), `{parent}` (one level up) or `{up:N}`
//!   (N levels up). A prefix request (SUBSCRIBE_NAMESPACE,
//!   SUBSCRIBE_TRACKS) asks for everything below it, so it is allowed only
//!   by a pattern ending in `**`.
//!
//! Every device may always publish and subscribe in its own name
//! (`{self}/**`); the file adds to that. Whatever no rule allows is
//! refused. `#` starts a comment.
//!
//! A device's rules are resolved once, when it connects or the rules
//! change, into its own short list of patterns ([`Grants`]); a request then
//! checks only that list.

use moqt::{Message, Namespace};

/// One level of a pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Field {
    Exact(Vec<u8>),
    /// `*`: any one level.
    Any,
}

/// A pattern on a namespace: fields, then optionally `**`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    fields: Vec<Field>,
    /// Ends with `**`: any number of further levels, none included.
    rest: bool,
}

impl Pattern {
    /// A pattern in its text form, levels split by `/`: `*/acme/**`.
    pub fn of(text: &str) -> Result<Pattern, String> {
        Pattern::parse(&text.split('/').collect::<Vec<_>>())
    }

    fn parse(fields: &[&str]) -> Result<Pattern, String> {
        let mut parsed = Vec::new();
        let mut rest = false;
        for (at, field) in fields.iter().enumerate() {
            match *field {
                "**" if at + 1 == fields.len() => rest = true,
                "**" => return Err("`**` only at the end".into()),
                "*" => parsed.push(Field::Any),
                "" => return Err("empty level".into()),
                field if field.contains('{') || field.contains('}') => {
                    return Err(format!("`{field}` only at the start of where"))
                }
                field => parsed.push(Field::Exact(field.as_bytes().to_vec())),
            }
        }
        Ok(Pattern {
            fields: parsed,
            rest,
        })
    }

    /// Whether a name with its levels split by `/`, such as a device's,
    /// matches, compared in place. A name with an empty level matches
    /// nothing.
    fn matches_name(&self, name: &[u8]) -> bool {
        let mut levels = name.split(|&byte| byte == b'/');
        for field in &self.fields {
            let Some(level) = levels.next() else {
                return false;
            };
            let fits = match field {
                Field::Any => !level.is_empty(),
                Field::Exact(exact) => exact == level,
            };
            if !fits {
                return false;
            }
        }
        if self.rest {
            levels.all(|level| !level.is_empty())
        } else {
            levels.next().is_none()
        }
    }

    /// Whether the namespace matches.
    pub(crate) fn matches(&self, namespace: &Namespace) -> bool {
        let fields = namespace.fields();
        let length_fits = if self.rest {
            fields.len() >= self.fields.len()
        } else {
            fields.len() == self.fields.len()
        };
        length_fits
            && self
                .fields
                .iter()
                .zip(fields)
                .all(|(field, value)| match field {
                    Field::Any => true,
                    Field::Exact(exact) => exact == value,
                })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Publish,
    Subscribe,
}

/// Where a `where` pattern starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Base {
    Absolute,
    /// The device's name, this many levels up: 0 is `{self}`.
    Up(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    who: Pattern,
    action: Action,
    base: Base,
    place: Pattern,
}

/// The rules of a file, with the built-in default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules {
    rules: Vec<Rule>,
}

impl Default for Rules {
    fn default() -> Rules {
        Rules::parse("").expect("the defaults parse")
    }
}

/// The default every device has: its own name, both ways.
const DEFAULTS: &str = "** publish {self}/**\n** subscribe {self}/**\n";

impl Rules {
    /// Reads rules from their text form; the defaults are added.
    pub fn parse(text: &str) -> Result<Rules, String> {
        let mut rules = Vec::new();
        for (number, line) in DEFAULTS.lines().chain(text.lines()).enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let number = number.saturating_sub(DEFAULTS.lines().count()) + 1;
            let words: Vec<&str> = line.split_whitespace().collect();
            let [who, action, place] = words[..] else {
                return Err(format!("line {number}: expected WHO WHAT WHERE"));
            };
            let at = |error: String| format!("line {number}: {error}");
            let who = Pattern::parse(&who.split('/').collect::<Vec<_>>()).map_err(at)?;
            let action = match action {
                "publish" => Action::Publish,
                "subscribe" => Action::Subscribe,
                other => return Err(at(format!("`{other}` is neither publish nor subscribe"))),
            };
            let mut levels: Vec<&str> = place.split('/').collect();
            let base = match levels.first().copied() {
                Some("{self}") => Base::Up(0),
                Some("{parent}") => Base::Up(1),
                Some(first) if first.starts_with("{up:") && first.ends_with('}') => {
                    let count = first["{up:".len()..first.len() - 1]
                        .parse()
                        .map_err(|_| at(format!("`{first}` needs a number")))?;
                    Base::Up(count)
                }
                _ => Base::Absolute,
            };
            if base != Base::Absolute {
                levels.remove(0);
            }
            let place = Pattern::parse(&levels).map_err(at)?;
            rules.push(Rule {
                who,
                action,
                base,
                place,
            });
        }
        Ok(Rules { rules })
    }

    /// Reads rules from a file.
    pub fn read(path: &std::path::Path) -> Result<Rules, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        Rules::parse(&text)
    }

    /// Rules, the defaults included.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// What one device may do: the rules whose `who` matches it, with
    /// `{self}`, `{parent}` and `{up:N}` filled in from its name.
    pub fn grants(&self, device: &Namespace) -> Grants {
        let mut grants = Grants::default();
        for rule in self.rules.iter().filter(|rule| rule.who.matches(device)) {
            let mut place = match rule.base {
                Base::Absolute => Pattern {
                    fields: Vec::new(),
                    rest: false,
                },
                // Too far up: the rule does not apply to this device.
                Base::Up(levels) if levels >= device.fields().len() && levels > 0 => continue,
                Base::Up(levels) => Pattern {
                    fields: device.fields()[..device.fields().len() - levels]
                        .iter()
                        .map(|field| Field::Exact(field.clone()))
                        .collect(),
                    rest: false,
                },
            };
            place.fields.extend(rule.place.fields.iter().cloned());
            place.rest = rule.place.rest;
            let list = match rule.action {
                Action::Publish => &mut grants.publish,
                Action::Subscribe => &mut grants.subscribe,
            };
            if !list.contains(&place) {
                list.push(place);
            }
        }
        grants
    }
}

/// What a request asks for, for the check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Want {
    Publish(Namespace),
    Subscribe(Namespace),
    /// Everything under a prefix: SUBSCRIBE_NAMESPACE, SUBSCRIBE_TRACKS.
    SubscribeUnder(Namespace),
}

impl Want {
    /// What a request message asks for; `None` for other messages.
    pub fn of(message: &Message) -> Option<Want> {
        Some(match message {
            Message::Subscribe { namespace, .. } => Want::Subscribe(namespace.clone()),
            Message::Publish { namespace, .. } | Message::PublishNamespace { namespace, .. } => {
                Want::Publish(namespace.clone())
            }
            Message::SubscribeNamespace { prefix, .. }
            | Message::SubscribeTracks { prefix, .. } => Want::SubscribeUnder(prefix.clone()),
            // A fetch reads a track, as a subscription does. A joining
            // fetch names no track here and is refused anyway.
            Message::Fetch {
                kind: moqt::FetchKind::Standalone { namespace, .. },
                ..
            } => Want::Subscribe(namespace.clone()),
            _ => return None,
        })
    }
}

/// What one device or relay below may do, resolved from the rules or
/// from what the relay may serve.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Grants {
    publish: Vec<Pattern>,
    subscribe: Vec<Pattern>,
    /// What must allow it too: the file that narrows a relay's
    /// certificate.
    also: Option<Box<Grants>>,
}

impl Grants {
    pub fn allows(&self, want: &Want) -> bool {
        self.own_allows(want) && self.also.as_ref().is_none_or(|also| also.allows(want))
    }

    fn own_allows(&self, want: &Want) -> bool {
        match want {
            Want::Publish(namespace) => self.publish.iter().any(|place| place.matches(namespace)),
            Want::Subscribe(namespace) => {
                self.subscribe.iter().any(|place| place.matches(namespace))
            }
            Want::SubscribeUnder(prefix) => self
                .subscribe
                .iter()
                .any(|place| place.rest && place.matches(prefix)),
        }
    }

    /// Patterns this device has, both ways.
    pub fn len(&self) -> usize {
        self.publish.len() + self.subscribe.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// What a relay below may serve: names on the tree, for its
/// requests and the device lines of its location feed, names it may only
/// listen to, and the relays it may carry below itself. From its
/// certificate, or from the file that narrows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Serving {
    serves: Vec<Pattern>,
    hears: Vec<Pattern>,
    relays: Vec<Pattern>,
}

impl Serving {
    /// From a certificate's lists. A pattern that cannot be read grants
    /// nothing.
    pub fn of(scope: &device_auth::Scope) -> Serving {
        let read = |patterns: &[String]| -> Vec<Pattern> {
            patterns
                .iter()
                .filter_map(|text| Pattern::of(text).ok())
                .collect()
        };
        Serving {
            serves: read(&scope.serves),
            hears: read(&scope.hears),
            relays: read(&scope.relays),
        }
    }

    /// Whether it may serve the device of this name.
    pub fn serves(&self, device: &[u8]) -> bool {
        self.serves.iter().any(|place| place.matches_name(device))
    }

    /// Whether it may carry the relay of this name below itself. A
    /// relay's name is one level.
    pub fn carries(&self, relay: &[u8]) -> bool {
        !relay.contains(&b'/') && self.relays.iter().any(|place| place.matches_name(relay))
    }

    /// Whether `other` takes nothing away from this: each of its patterns
    /// is one of this.
    pub fn within(&self, other: &Serving) -> bool {
        self.serves.iter().all(|place| other.serves.contains(place))
            && self.hears.iter().all(|place| other.hears.contains(place))
            && self.relays.iter().all(|place| other.relays.contains(place))
    }

    /// What it may serve, and the renewals of the relays it may carry
    /// below, on `.relay/relay/<name>`, which it passes on
    /// up. What it only hears, it may subscribe to and fetch, prefix
    /// requests included, and neither publish nor announce.
    fn grants(&self) -> Grants {
        let renewals = self.relays.iter().map(|relay| {
            let mut fields = vec![
                Field::Exact(moqt_location::renewal::RELAY_NAMESPACE.as_bytes().to_vec()),
                Field::Exact(device_auth::ServerRole::Relay.label().as_bytes().to_vec()),
            ];
            fields.extend(relay.fields.iter().cloned());
            Pattern {
                fields,
                rest: relay.rest,
            }
        });
        let places: Vec<Pattern> = self.serves.iter().cloned().chain(renewals).collect();
        Grants {
            subscribe: places.iter().chain(&self.hears).cloned().collect(),
            publish: places,
            also: None,
        }
    }
}

/// What a relay below may serve now: its certificate, narrowed by the
/// file if the file names it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Limited {
    pub certificate: Serving,
    pub file: Option<Serving>,
}

impl Limited {
    pub fn serves(&self, device: &[u8]) -> bool {
        self.certificate.serves(device) && self.file.as_ref().is_none_or(|file| file.serves(device))
    }

    pub fn carries(&self, relay: &[u8]) -> bool {
        self.certificate.carries(relay) && self.file.as_ref().is_none_or(|file| file.carries(relay))
    }

    /// What its requests may ask for.
    pub fn grants(&self) -> Grants {
        let mut grants = self.certificate.grants();
        grants.also = self.file.as_ref().map(|file| Box::new(file.grants()));
        grants
    }
}

/// The file that narrows what relays below may serve, at the relay
/// above: one line per pattern, `NAME serves PATTERN`, `NAME hears
/// PATTERN` or `NAME relays PATTERN`. A relay the file names may
/// serve only what both its certificate and the file allow; one it does
/// not name, what its certificate allows. `#` starts a comment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelayScopes {
    relays: std::collections::HashMap<String, Serving>,
}

impl RelayScopes {
    pub fn parse(text: &str) -> Result<RelayScopes, String> {
        let mut relays: std::collections::HashMap<String, Serving> = Default::default();
        for (number, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let at = |error: String| format!("line {}: {error}", number + 1);
            let words: Vec<&str> = line.split_whitespace().collect();
            let [relay, what, pattern] = words[..] else {
                return Err(at("expected NAME serves|hears|relays PATTERN".into()));
            };
            let pattern = Pattern::of(pattern).map_err(at)?;
            let serving = relays.entry(relay.to_string()).or_default();
            match what {
                "serves" => serving.serves.push(pattern),
                "hears" => serving.hears.push(pattern),
                "relays" => serving.relays.push(pattern),
                other => return Err(at(format!("`{other}` is neither serves, hears nor relays"))),
            }
        }
        Ok(RelayScopes { relays })
    }

    pub fn read(path: &std::path::Path) -> Result<RelayScopes, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        RelayScopes::parse(&text)
    }

    /// Relays the file names.
    pub fn len(&self) -> usize {
        self.relays.len()
    }

    pub fn is_empty(&self) -> bool {
        self.relays.is_empty()
    }

    /// What a relay may serve under this file, with its certificate's.
    pub fn limit(&self, relay: &str, certificate: Serving) -> Limited {
        Limited {
            certificate,
            file: self.relays.get(relay).cloned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ns(text: &str) -> Namespace {
        Namespace::new(text.split('/'))
    }

    fn grants(rules: &str, device: &str) -> Grants {
        Rules::parse(rules).unwrap().grants(&ns(device))
    }

    #[test]
    fn by_default_a_device_has_its_own_name_and_nothing_else() {
        let own = grants("", "xx/acme/site7/4711");
        assert!(own.allows(&Want::Publish(ns("xx/acme/site7/4711"))));
        assert!(own.allows(&Want::Publish(ns("xx/acme/site7/4711/out"))));
        assert!(own.allows(&Want::Subscribe(ns("xx/acme/site7/4711/in"))));
        assert!(own.allows(&Want::SubscribeUnder(ns("xx/acme/site7/4711"))));
        assert!(!own.allows(&Want::Subscribe(ns("xx/acme/site7/4712"))));
        assert!(!own.allows(&Want::Publish(ns("xx/acme/site7"))));
        assert!(!own.allows(&Want::SubscribeUnder(ns("xx/acme/site7"))));
    }

    #[test]
    fn siblings_hear_each_other_under_the_parent_rule() {
        let rules = "** subscribe {parent}/**";
        let device = grants(rules, "xx/acme/site7/4711");
        assert!(device.allows(&Want::Subscribe(ns("xx/acme/site7/4712/to/4711"))));
        assert!(device.allows(&Want::SubscribeUnder(ns("xx/acme/site7"))));
        assert!(!device.allows(&Want::Subscribe(ns("xx/acme/site9/5001"))));
        assert!(!device.allows(&Want::SubscribeUnder(ns("xx/acme"))));
        // Hearing is not writing.
        assert!(!device.allows(&Want::Publish(ns("xx/acme/site7/4712"))));
    }

    #[test]
    fn who_and_absolute_places_select_and_open() {
        let rules = "\
            # a monitor hears its whole customer\n\
            xx/acme/*/monitor subscribe {up:2}/**\n\
            xx/acme/site7/* subscribe xx/acme/site9/**   # site7 hears site9\n\
            xx/acme/site7/* subscribe xx/acme/*/status\n";
        let monitor = grants(rules, "xx/acme/site7/monitor");
        assert!(monitor.allows(&Want::SubscribeUnder(ns("xx/acme"))));
        assert!(monitor.allows(&Want::Subscribe(ns("xx/acme/site9/5001/out"))));
        assert!(!monitor.allows(&Want::Subscribe(ns("xx/other/x"))));
        let device = grants(rules, "xx/acme/site7/4711");
        assert!(!device.allows(&Want::SubscribeUnder(ns("xx/acme"))));
        assert!(device.allows(&Want::Subscribe(ns("xx/acme/site9/5001"))));
        assert!(device.allows(&Want::Subscribe(ns("xx/acme/site3/status"))));
        // An exact place allows no prefix request, and no deeper name.
        assert!(!device.allows(&Want::SubscribeUnder(ns("xx/acme/site3/status"))));
        assert!(!device.allows(&Want::Subscribe(ns("xx/acme/site3/status/x"))));
        let elsewhere = grants(rules, "xx/acme/site9/5001");
        assert!(!elsewhere.allows(&Want::Subscribe(ns("xx/acme/site9/5002"))));
    }

    #[test]
    fn a_place_above_the_root_does_not_apply() {
        let device = grants("** subscribe {up:5}/**", "xx/acme/4711");
        assert_eq!(device.len(), 2, "only the defaults");
    }

    #[test]
    fn broken_lines_are_reported_with_their_number() {
        for (text, needle) in [
            ("** subscribe", "line 1: expected WHO WHAT WHERE"),
            ("\n** read {self}/**", "line 2: `read`"),
            ("**/x subscribe {self}", "line 1: `**` only at the end"),
            (
                "** subscribe a/{self}",
                "line 1: `{self}` only at the start",
            ),
            ("** subscribe {up:x}/**", "line 1: `{up:x}` needs a number"),
            ("** subscribe a//b", "line 1: empty level"),
        ] {
            let error = Rules::parse(text).unwrap_err();
            assert!(error.starts_with(needle), "{text:?}: {error}");
        }
    }

    #[test]
    fn requests_map_to_what_they_ask() {
        use moqt::Parameters;
        let subscribe = Message::Subscribe {
            request_id: 0,
            namespace: ns("a/b"),
            name: b"in".to_vec(),
            parameters: Parameters::default(),
        };
        assert_eq!(Want::of(&subscribe), Some(Want::Subscribe(ns("a/b"))));
        let tracks = Message::SubscribeTracks {
            request_id: 0,
            prefix: ns("a"),
            parameters: Parameters::default(),
        };
        assert_eq!(Want::of(&tracks), Some(Want::SubscribeUnder(ns("a"))));
        // A fetch reads a track: allowed where a subscription to it is.
        let fetch = |kind| Message::Fetch {
            request_id: 0,
            kind,
            parameters: Parameters::default(),
        };
        let standalone = fetch(moqt::FetchKind::Standalone {
            namespace: ns("fw/model-a"),
            name: b"2.4.1".to_vec(),
            start: moqt::Location::default(),
            end: moqt::Location::default(),
        });
        assert_eq!(
            Want::of(&standalone),
            Some(Want::Subscribe(ns("fw/model-a")))
        );
        let joining = fetch(moqt::FetchKind::RelativeJoining {
            joining_request_id: 0,
            start: 1,
        });
        assert_eq!(Want::of(&joining), None);
        let device = grants("", "xx/acme/d1");
        assert!(!device.allows(&Want::of(&standalone).unwrap()));
        let device = grants("xx/acme/* subscribe fw/**", "xx/acme/d1");
        assert!(device.allows(&Want::of(&standalone).unwrap()));
    }

    fn scope(serves: &[&str], relays: &[&str]) -> Serving {
        hearing(serves, &[], relays)
    }

    fn hearing(serves: &[&str], hears: &[&str], relays: &[&str]) -> Serving {
        let owned = |patterns: &[&str]| patterns.iter().map(|text| text.to_string()).collect();
        Serving::of(&device_auth::Scope {
            serves: owned(serves),
            hears: owned(hears),
            relays: owned(relays),
        })
    }

    /// A list only for listening: subscribing and fetching, prefix
    /// requests included, and nothing else.
    #[test]
    fn a_relay_only_hears_what_its_certificate_says_it_hears() {
        let local = hearing(&["*/acme/**"], &["fw/**"], &[]);
        let limited = Limited {
            certificate: local.clone(),
            file: None,
        };
        let grants = limited.grants();
        assert!(grants.allows(&Want::Subscribe(ns("fw/model-a"))));
        assert!(grants.allows(&Want::SubscribeUnder(ns("fw"))));
        assert!(!grants.allows(&Want::Publish(ns("fw/model-a"))));
        // No device of its feed is there.
        assert!(!limited.serves(b"fw/model-a"));
        // What it serves is as before, both ways.
        assert!(grants.allows(&Want::Publish(ns("xx/acme/1"))));
        assert!(grants.allows(&Want::Subscribe(ns("xx/acme/1"))));
        assert!(!grants.allows(&Want::Subscribe(ns("xx/globex/1"))));
        // Without the list, as before: nothing heard beyond what it serves.
        let plain = Limited {
            certificate: scope(&["*/acme/**"], &[]),
            file: None,
        };
        assert!(!plain.grants().allows(&Want::Subscribe(ns("fw/model-a"))));

        // The file narrows it like the other lists: a relay it names hears
        // only what both allow, and it cannot widen.
        let file = RelayScopes::parse(
            "l3 serves */acme/**\n\
             l3 hears fw/model-a/**\n\
             l3 hears keys/**\n\
             l4 serves */acme/**\n\
             l5 hears */acme/**\n\
             l5 hears fw/**\n",
        )
        .unwrap();
        let narrowed = file.limit("l3", local.clone()).grants();
        assert!(narrowed.allows(&Want::Subscribe(ns("fw/model-a/1"))));
        assert!(!narrowed.allows(&Want::Subscribe(ns("fw/model-b/1"))));
        assert!(!narrowed.allows(&Want::Subscribe(ns("keys/1"))));
        assert!(!narrowed.allows(&Want::Publish(ns("fw/model-a/1"))));
        // Named without the line: it hears nothing more.
        let none = file.limit("l4", local.clone()).grants();
        assert!(!none.allows(&Want::Subscribe(ns("fw/model-a"))));
        assert!(none.allows(&Want::Publish(ns("xx/acme/1"))));
        // The file may turn what a relay serves into what it only hears.
        let listener = file.limit("l5", local.clone());
        assert!(listener.grants().allows(&Want::Subscribe(ns("xx/acme/1"))));
        assert!(!listener.grants().allows(&Want::Publish(ns("xx/acme/1"))));
        assert!(!listener.serves(b"xx/acme/1"));
        // Taking the list away is narrowing.
        assert!(!local.within(&scope(&["*/acme/**"], &[])));
        assert!(scope(&["*/acme/**"], &[]).within(&local));
    }

    #[test]
    fn a_relay_serves_what_its_certificate_names() {
        let acme = scope(&["*/acme/**"], &["l3a"]);
        assert!(acme.serves(b"xx/acme/site7/4711"));
        assert!(acme.serves(b"yy/acme/4711"));
        assert!(!acme.serves(b"xx/globex/4711"));
        // `**` takes no further level too, as in the rules: still acme.
        assert!(acme.serves(b"xx/acme"));
        assert!(!acme.serves(b"xx"));
        // A name with an empty level is no name.
        assert!(!acme.serves(b"xx/acme//4711"));
        assert!(!acme.serves(b"/acme/4711"));
        assert!(!acme.serves(b"xx/acme/4711/"));
        assert!(!acme.carries(b"l3a/x"));
        assert!(acme.carries(b"l3a"));
        assert!(!acme.carries(b"l9"));
        // Requests the same way, prefix requests only under `**`.
        let grants = Limited {
            certificate: acme.clone(),
            file: None,
        }
        .grants();
        assert!(grants.allows(&Want::Publish(ns("xx/acme/site7/4711"))));
        assert!(grants.allows(&Want::SubscribeUnder(ns("xx/acme"))));
        assert!(!grants.allows(&Want::Subscribe(ns("xx/globex/1/in"))));
        // Nothing in the certificate: nothing at all.
        let none = scope(&[], &[]);
        assert!(!none.serves(b"xx/acme/4711") && !none.carries(b"l3a"));
        // `**` alone: everything, as for an aggregation relay.
        assert!(scope(&["**"], &["**"]).serves(b"zz/initech/9"));
    }

    #[test]
    fn a_relay_below_passes_on_the_renewals_of_the_relays_it_carries() {
        // A concentrator carrying l1: its `.relay/relay/l1` both ways,
        // and no other relay's.
        let grants = Limited {
            certificate: scope(&["*/acme/**"], &["l1"]),
            file: None,
        }
        .grants();
        assert!(grants.allows(&Want::Publish(ns(".relay/relay/l1"))));
        assert!(grants.allows(&Want::Subscribe(ns(".relay/relay/l1"))));
        assert!(!grants.allows(&Want::Publish(ns(".relay/relay/l2"))));
        assert!(!grants.allows(&Want::Publish(ns(".relay/relay/c1"))));
        assert!(!grants.allows(&Want::Publish(ns(".relay/relay/l1/x"))));
        // Only relays': not a server of another role that shares the name.
        assert!(!grants.allows(&Want::Publish(ns(".relay/core-relay/l1"))));
        assert!(!grants.allows(&Want::Publish(ns(".relay/call-server/l1"))));
        assert!(!grants.allows(&Want::SubscribeUnder(ns(".relay"))));
        // A relay that carries none passes on none.
        let local = Limited {
            certificate: scope(&["*/acme/**"], &[]),
            file: None,
        }
        .grants();
        assert!(!local.allows(&Want::Publish(ns(".relay/relay/l1"))));
        // One carrying any relay (`*`): any relay's, one level.
        let any = Limited {
            certificate: scope(&[], &["*"]),
            file: None,
        }
        .grants();
        assert!(any.allows(&Want::Publish(ns(".relay/relay/l7"))));
        assert!(!any.allows(&Want::Publish(ns(".relay/relay/l7/x"))));
    }

    #[test]
    fn the_file_only_narrows() {
        let file = RelayScopes::parse(
            "# acme's gateway, one site for now\n\
             l3 serves xx/acme/site7/**\n\
             l3 serves xx/globex/**   # not in its certificate\n",
        )
        .unwrap();
        let limited = file.limit("l3", scope(&["*/acme/**"], &[]));
        assert!(limited.serves(b"xx/acme/site7/4711"));
        assert!(
            !limited.serves(b"xx/acme/site9/4711"),
            "narrowed by the file"
        );
        assert!(!limited.serves(b"xx/globex/1"), "the file cannot widen");
        assert!(!limited.grants().allows(&Want::Publish(ns("xx/globex/1"))));
        assert!(!limited
            .grants()
            .allows(&Want::Publish(ns("xx/acme/site9/1"))));
        assert!(limited
            .grants()
            .allows(&Want::Publish(ns("xx/acme/site7/1"))));
        // A relay the file does not name: its certificate alone.
        let other = file.limit("l4", scope(&["*/acme/**"], &[]));
        assert!(other.serves(b"xx/acme/site9/4711"));
        // Narrowing is seen as such.
        let before = scope(&["xx/acme/**", "xx/globex/**"], &[]);
        assert!(scope(&["xx/acme/**"], &[]).within(&before));
        assert!(!before.within(&scope(&["xx/acme/**"], &[])));
    }

    #[test]
    fn broken_scope_lines_are_reported() {
        for (text, needle) in [
            ("l3 serves", "line 1: expected"),
            ("\nl3 owns xx/**", "line 2: `owns`"),
            ("l3 serves **/x", "line 1: `**` only at the end"),
        ] {
            let error = RelayScopes::parse(text).unwrap_err();
            assert!(error.starts_with(needle), "{text:?}: {error}");
        }
    }

    /// Measurement, not run by default: what checking one line of a relay
    /// below's feed costs, for `LINES` device names (1,000,000
    /// unless set) against a list of two patterns, narrowed by a file.
    /// `cargo test --release -p moqt-relay --lib measure_lines -- --ignored
    /// --nocapture`
    #[test]
    #[ignore]
    fn measure_lines() {
        let lines: usize = std::env::var("LINES")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(1_000_000);
        let names: Vec<Vec<u8>> = (0..lines)
            .map(|line| format!("xx/acme/site{}/d{line}", line % 100).into_bytes())
            .collect();
        let certificate = scope(&["*/acme/**", "*/globex/**"], &["l9*"]);
        let alone = Limited {
            certificate: certificate.clone(),
            file: None,
        };
        let narrowed = RelayScopes::parse("l3 serves xx/acme/**")
            .unwrap()
            .limit("l3", certificate);
        for round in 0..3 {
            for (what, limited) in [("certificate", &alone), ("narrowed", &narrowed)] {
                let started = std::time::Instant::now();
                let served = names
                    .iter()
                    .filter(|name| limited.serves(std::hint::black_box(name)))
                    .count();
                let per = started.elapsed().as_secs_f64() * 1e9 / lines as f64;
                assert_eq!(served, lines);
                println!("RESULT round={round} {what} lines={lines} ns_per_line={per:.0}");
            }
        }
    }
    /// Measurement, not run by default: what checking one request of a
    /// relay below costs with a list only for listening, against
    /// the same names all in `serves` as before it, for `REQUESTS`
    /// requests (1,000,000 unless set). `cargo test --release -p
    /// moqt-relay --lib measure_requests -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn measure_requests() {
        let requests: usize = std::env::var("REQUESTS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(1_000_000);
        let grants = |certificate: Serving| {
            Limited {
                certificate,
                file: None,
            }
            .grants()
        };
        let before = grants(scope(&["*/acme/**", "fw/**"], &[]));
        let after = grants(hearing(&["*/acme/**"], &["fw/**"], &[]));
        let wants = [
            ("device", Want::Subscribe(ns("xx/acme/site7/4711"))),
            ("firmware", Want::Subscribe(ns("fw/model-a"))),
        ];
        for round in 0..3 {
            for (list, grants) in [("serves", &before), ("hears", &after)] {
                for (what, want) in &wants {
                    let started = std::time::Instant::now();
                    let allowed = (0..requests)
                        .filter(|_| std::hint::black_box(grants).allows(std::hint::black_box(want)))
                        .count();
                    let per = started.elapsed().as_secs_f64() * 1e9 / requests as f64;
                    assert_eq!(allowed, requests);
                    println!("RESULT round={round} list={list} {what} ns_per_request={per:.0}");
                }
            }
        }
    }
}

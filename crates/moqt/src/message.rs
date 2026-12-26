//! Control messages (9) and the structures inside them (8).

use crate::codec::{put_prefixed, Error, Reader};
use crate::{request_error, session_error as code, varint};

const MAX_NAMESPACE_FIELDS: usize = 32;
const MAX_FULL_NAME: usize = 4096;
const MAX_REASON: usize = 1024;
const MAX_KEY_VALUE_BYTES: usize = 0xFFFF;
const MAX_GOAWAY_URI: usize = 8192;
/// The longest control message either side takes, as neither names a
/// longer one in SETUP (9.1.8).
const MAX_MESSAGE: usize = 0xFFFF;

/// The track-name filter of SUBSCRIBE_TRACKS, our own parameter.
const TRACK_NAME: u64 = 0x3F30;

/// REACH, our own message type, outside the draft's.
const REACH: u64 = 0x3F10;

/// SETUP option of a session that understands REACH and wants it from the
/// relay above. Our own type.
pub const REACH_OPTION: u64 = 0x3F08;

/// Track property: the certified name of whoever publishes the track, set by
/// the first relay that takes it, where the track is not in the publisher's
/// own namespace. Our own type.
pub const PUBLISHER_PROPERTY: u64 = 0x3F31;

/// Error detail beside NOT_SUPPORTED: somebody else publishes the track. Our
/// own type.
pub const TAKEN_DETAIL: u64 = 0x3F32;

/// A track namespace: 0 to 32 fields of at least one byte each (8.7).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Namespace(pub Vec<Vec<u8>>);

impl Namespace {
    pub fn new<I, F>(fields: I) -> Self
    where
        I: IntoIterator<Item = F>,
        F: AsRef<[u8]>,
    {
        Namespace(fields.into_iter().map(|f| f.as_ref().to_vec()).collect())
    }

    pub fn fields(&self) -> &[Vec<u8>] {
        &self.0
    }

    /// Bytes counted against the 4,096-byte limit.
    pub fn byte_len(&self) -> usize {
        self.0.iter().map(Vec::len).sum()
    }

    /// True when every field of `self` equals the field at the same place in
    /// `other`, field by field, not byte by byte (2.4.2).
    pub fn is_prefix_of(&self, other: &Namespace) -> bool {
        self.0.len() <= other.0.len() && self.0.iter().zip(&other.0).all(|(a, b)| a == b)
    }

    /// The fields of `self` after `prefix`, as NAMESPACE carries them (9.15).
    pub fn suffix_after(&self, prefix: &Namespace) -> Option<Namespace> {
        prefix
            .is_prefix_of(self)
            .then(|| Namespace(self.0[prefix.0.len()..].to_vec()))
    }

    /// `prefix` followed by `suffix`.
    pub fn join(prefix: &Namespace, suffix: &Namespace) -> Namespace {
        Namespace(prefix.0.iter().chain(&suffix.0).cloned().collect())
    }

    pub fn read(reader: &mut Reader) -> Result<Self, Error> {
        let count = reader.length()?;
        if count > MAX_NAMESPACE_FIELDS {
            return Err(Error::Protocol(
                code::INVALID_TRACK_NAMESPACE,
                "more than 32 namespace fields",
            ));
        }
        let mut fields = Vec::with_capacity(count);
        let mut total = 0;
        for _ in 0..count {
            let field = reader.prefixed()?;
            if field.is_empty() {
                return Err(Error::Protocol(
                    code::INVALID_TRACK_NAMESPACE,
                    "empty namespace field",
                ));
            }
            total += field.len();
            if total > MAX_FULL_NAME {
                return Err(Error::Protocol(
                    code::FIELD_LENGTH_EXCEEDED,
                    "namespace over 4096 bytes",
                ));
            }
            fields.push(field.to_vec());
        }
        Ok(Namespace(fields))
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        varint::put(out, self.0.len() as u64);
        for field in &self.0 {
            put_prefixed(out, field);
        }
    }

    fn check(&self) -> Result<(), Error> {
        if self.0.len() > MAX_NAMESPACE_FIELDS {
            return Err(Error::Protocol(
                code::INVALID_TRACK_NAMESPACE,
                "more than 32 namespace fields",
            ));
        }
        if self.0.iter().any(Vec::is_empty) {
            return Err(Error::Protocol(
                code::INVALID_TRACK_NAMESPACE,
                "empty namespace field",
            ));
        }
        Ok(())
    }
}

impl std::fmt::Display for Namespace {
    /// The rendering the draft recommends (8.8): fields joined by `-`, bytes
    /// other than letters, digits and `_` as `.` and two hex digits.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (index, field) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str("-")?;
            }
            for &byte in field {
                if byte.is_ascii_alphanumeric() || byte == b'_' {
                    write!(f, "{}", byte as char)?;
                } else {
                    write!(f, ".{byte:02x}")?;
                }
            }
        }
        Ok(())
    }
}

/// A place in a track (8.2). Ordered by group, then object.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Location {
    pub group: u64,
    pub object: u64,
}

impl Location {
    fn read(reader: &mut Reader) -> Result<Self, Error> {
        Ok(Location {
            group: reader.vi64()?,
            object: reader.vi64()?,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        varint::put(out, self.group);
        varint::put(out, self.object);
    }
}

/// A key-value pair (8.3): an even type carries a vi64, an odd type bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyValue {
    Int(u64, u64),
    Bytes(u64, Vec<u8>),
}

/// A SETUP option is a key-value pair (9.1).
pub type SetupOption = KeyValue;

impl KeyValue {
    pub fn kind(&self) -> u64 {
        match self {
            KeyValue::Int(kind, _) | KeyValue::Bytes(kind, _) => *kind,
        }
    }

    /// Reads pairs until `input` ends.
    pub fn read_all(input: &[u8]) -> Result<Vec<KeyValue>, Error> {
        let mut pairs = Vec::new();
        walk_pairs(input, |kind, value, bytes| {
            pairs.push(match bytes {
                Some(bytes) => KeyValue::Bytes(kind, bytes.to_vec()),
                None => KeyValue::Int(kind, value),
            })
        })?;
        Ok(pairs)
    }

    /// Checks that `input` is a valid sequence of pairs, without keeping
    /// them: for object properties a relay passes on unread.
    pub fn check_all(input: &[u8]) -> Result<(), Error> {
        walk_pairs(input, |_, _, _| {})
    }

    /// Writes pairs in ascending type order, as the delta encoding needs.
    pub fn write_all(pairs: &[KeyValue], out: &mut Vec<u8>) -> Result<(), Error> {
        let mut sorted: Vec<&KeyValue> = pairs.iter().collect();
        sorted.sort_by_key(|pair| pair.kind());
        let mut previous = 0;
        for pair in sorted {
            varint::put(out, pair.kind() - previous);
            previous = pair.kind();
            match pair {
                KeyValue::Int(kind, value) => {
                    if !kind.is_multiple_of(2) {
                        return Err(Error::Protocol(
                            code::MALFORMED_KEY_VALUE,
                            "integer value on an odd type",
                        ));
                    }
                    varint::put(out, *value);
                }
                KeyValue::Bytes(kind, value) => {
                    if kind.is_multiple_of(2) {
                        return Err(Error::Protocol(
                            code::MALFORMED_KEY_VALUE,
                            "byte value on an even type",
                        ));
                    }
                    if value.len() > MAX_KEY_VALUE_BYTES {
                        return Err(Error::Protocol(
                            code::FIELD_LENGTH_EXCEEDED,
                            "key-value value over 65535 bytes",
                        ));
                    }
                    put_prefixed(out, value);
                }
            }
        }
        Ok(())
    }
}

/// Calls `visit` with each pair's type and its integer or its bytes.
fn walk_pairs(input: &[u8], mut visit: impl FnMut(u64, u64, Option<&[u8]>)) -> Result<(), Error> {
    let cut_short = |error: Error| error.bounded(code::MALFORMED_KEY_VALUE);
    let mut reader = Reader::new(input);
    let mut kind = 0u64;
    while !reader.is_empty() {
        let delta = reader.vi64().map_err(cut_short)?;
        kind = kind.checked_add(delta).ok_or(Error::Protocol(
            code::DELTA_ENCODING_OVERFLOW,
            "key-value type overflows",
        ))?;
        if kind.is_multiple_of(2) {
            visit(kind, reader.vi64().map_err(cut_short)?, None);
        } else {
            let length = reader.length().map_err(cut_short)?;
            if length > MAX_KEY_VALUE_BYTES {
                return Err(Error::Protocol(
                    code::FIELD_LENGTH_EXCEEDED,
                    "key-value value over 65535 bytes",
                ));
            }
            visit(kind, 0, Some(reader.bytes(length).map_err(cut_short)?));
        }
    }
    Ok(())
}

/// SETUP option types (9.1).
pub mod setup_option {
    pub const PATH: u64 = 0x01;
    pub const AUTHORIZATION_TOKEN: u64 = 0x03;
    pub const MAX_AUTH_TOKEN_CACHE_SIZE: u64 = 0x04;
    pub const AUTHORITY: u64 = 0x05;
    pub const MOQT_IMPLEMENTATION: u64 = 0x07;
}

/// Which locations of a track are asked for (3.3.1, 9.19.9). Ends are
/// inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filter {
    /// All of them, as without a filter.
    None,
    /// From so many groups before the next one; 0 is the next one itself.
    Groups(u64),
    From(Location),
    /// To the last object of a group.
    ToGroup(Location, u64),
    To(Location, Location),
    /// From the next object on.
    NextObject,
}

impl Filter {
    fn read(reader: &mut Reader) -> Result<Self, Error> {
        let end_group = |start: Location, reader: &mut Reader| {
            let overflow =
                Error::Protocol(code::DELTA_ENCODING_OVERFLOW, "filter end group overflows");
            start.group.checked_add(reader.vi64()?).ok_or(overflow)
        };
        Ok(match reader.vi64()? {
            0x0 => Filter::None,
            0x1 => Filter::Groups(reader.vi64()?),
            0x2 => Filter::From(Location::read(reader)?),
            0x3 => {
                let start = Location::read(reader)?;
                Filter::ToGroup(start, end_group(start, reader)?)
            }
            0x4 => {
                let start = Location::read(reader)?;
                let end = Location {
                    group: end_group(start, reader)?,
                    object: reader.vi64()?,
                };
                Filter::To(start, end)
            }
            0x5 => Filter::NextObject,
            _ => {
                return Err(Error::Protocol(
                    code::INVALID_PARAMETER,
                    "unknown filter type",
                ))
            }
        })
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let delta = |start: &Location, end: u64| {
            end.checked_sub(start.group).ok_or(Error::Protocol(
                code::INVALID_PARAMETER,
                "filter ends before it starts",
            ))
        };
        match self {
            Filter::None => varint::put(out, 0x0),
            Filter::Groups(back) => {
                varint::put(out, 0x1);
                varint::put(out, *back);
            }
            Filter::From(start) => {
                varint::put(out, 0x2);
                start.write(out);
            }
            Filter::ToGroup(start, end) => {
                varint::put(out, 0x3);
                start.write(out);
                varint::put(out, delta(start, *end)?);
            }
            Filter::To(start, end) => {
                varint::put(out, 0x4);
                start.write(out);
                varint::put(out, delta(start, end.group)?);
                varint::put(out, end.object);
            }
            Filter::NextObject => varint::put(out, 0x5),
        }
        Ok(())
    }
}

/// The parameters each message may carry (9.3 to 9.18). Any other closes
/// the session.
mod allowed {
    pub const SUBSCRIBE: &[u64] = &[
        0x02, 0x03, 0x04, 0x06, 0x11, 0x20, 0x21, 0x22, 0x23, 0x25, 0x26, 0x27, 0x28, 0x32, 0x35,
    ];
    pub const SUBSCRIBE_OK: &[u64] = &[0x08, 0x09];
    /// Those of every request it may answer; [`crate::session`] knows which
    /// one it was.
    pub const REQUEST_OK: &[u64] = &[0x08, 0x09];
    /// Those of every request it may follow.
    pub const REQUEST_UPDATE: &[u64] = &[
        0x02, 0x03, 0x06, 0x11, 0x20, 0x21, 0x23, 0x25, 0x26, 0x27, 0x28, 0x29, 0x32, 0x34,
    ];
    pub const PUBLISH: &[u64] = &[
        0x02, 0x03, 0x06, 0x08, 0x09, 0x11, 0x20, 0x21, 0x22, 0x23, 0x36,
    ];
    pub const PUBLISH_STATE_NOTIFY: &[u64] = &[0x09, 0x11, 0x21];
    pub const FETCH: &[u64] = &[0x03, 0x0A, 0x20, 0x21, 0x22, 0x25, 0x26, 0x27, 0x28, 0x35];
    /// PUBLISH_NAMESPACE and SUBSCRIBE_NAMESPACE.
    pub const ANNOUNCEMENT: &[u64] = &[0x03];
    pub const NAMESPACE: &[u64] = &[];
    pub const SUBSCRIBE_TRACKS: &[u64] = &[
        0x02,
        0x03,
        0x06,
        0x11,
        0x20,
        0x21,
        0x22,
        0x23,
        0x25,
        0x26,
        0x27,
        0x28,
        0x29,
        0x35,
        super::TRACK_NAME,
    ];
    /// Inside FILL_PARAMETERS (9.19.15).
    pub const FILL: &[u64] = &[0x0A, 0x20, 0x21, 0x22, 0x25, 0x26, 0x27, 0x28];
}

/// Message parameters (9.19). Every type in this draft is known, and an
/// unknown one closes the session, so each has a field.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Parameters {
    /// 0x02, milliseconds.
    pub object_delivery_timeout: Option<u64>,
    /// 0x03, the Token structure as sent (8.9), not interpreted here.
    pub authorization_tokens: Vec<Vec<u8>>,
    /// 0x04, milliseconds.
    pub rendezvous_timeout: Option<u64>,
    /// 0x06, milliseconds.
    pub subgroup_delivery_timeout: Option<u64>,
    /// 0x08, milliseconds.
    pub expires: Option<u64>,
    /// 0x09.
    pub largest_object: Option<Location>,
    /// 0x0A, milliseconds.
    pub fill_timeout: Option<u64>,
    /// 0x11. Not paused when absent.
    pub paused: Option<bool>,
    /// 0x20. Lower is more urgent; 128 when absent.
    pub subscriber_priority: Option<u8>,
    /// 0x21.
    pub location_filter: Option<Filter>,
    /// 0x22: 1 ascending, 2 descending.
    pub group_order: Option<u8>,
    /// 0x23: objects from before the subscription are asked for too, with
    /// these parameters (3.4).
    pub fill: Option<Box<Parameters>>,
    /// 0x25 to 0x29: there are range filters (3.3.2). They are not kept, as
    /// we allow none (9.1.6) and refuse the request; nor can they be
    /// written.
    pub range_filters: bool,
    /// 0x32.
    pub new_group_request: Option<u64>,
    /// 0x34.
    pub namespace_prefix: Option<Namespace>,
    /// 0x35. The track's properties are wanted when absent.
    pub include_properties: Option<bool>,
    /// 0x36: the Request ID of the SUBSCRIBE_TRACKS a PUBLISH answers.
    pub subscribe_tracks_id: Option<u64>,
    /// Our own, 0x3F30, not in the draft: with SUBSCRIBE_TRACKS,
    /// only the tracks of this name under the prefix.
    pub track_name: Option<Vec<u8>>,
}

impl Parameters {
    fn read(reader: &mut Reader, allowed: &[u64]) -> Result<Self, Error> {
        fn once<T>(slot: &mut Option<T>, value: T) -> Result<(), Error> {
            match slot.replace(value) {
                None => Ok(()),
                Some(_) => Err(Error::Protocol(
                    code::INVALID_PARAMETER,
                    "repeated parameter",
                )),
            }
        }
        fn flag(reader: &mut Reader) -> Result<bool, Error> {
            match reader.u8()? {
                0 => Ok(false),
                1 => Ok(true),
                _ => Err(Error::Protocol(
                    code::INVALID_PARAMETER,
                    "parameter not 0 or 1",
                )),
            }
        }
        let count = reader.vi64()?;
        let mut parameters = Parameters::default();
        let mut kind = 0u64;
        for _ in 0..count {
            kind = kind.checked_add(reader.vi64()?).ok_or(Error::Protocol(
                code::DELTA_ENCODING_OVERFLOW,
                "parameter type overflows",
            ))?;
            if !allowed.contains(&kind) {
                return Err(Error::Protocol(
                    code::INVALID_PARAMETER,
                    "parameter unknown or not allowed in this message",
                ));
            }
            match kind {
                0x02 => once(&mut parameters.object_delivery_timeout, reader.vi64()?)?,
                0x03 => parameters
                    .authorization_tokens
                    .push(reader.prefixed()?.to_vec()),
                0x04 => once(&mut parameters.rendezvous_timeout, reader.vi64()?)?,
                0x06 => once(&mut parameters.subgroup_delivery_timeout, reader.vi64()?)?,
                0x08 => once(&mut parameters.expires, reader.vi64()?)?,
                0x09 => once(&mut parameters.largest_object, Location::read(reader)?)?,
                0x0A => once(&mut parameters.fill_timeout, reader.vi64()?)?,
                0x11 => once(&mut parameters.paused, flag(reader)?)?,
                0x20 => once(&mut parameters.subscriber_priority, reader.u8()?)?,
                0x21 => once(&mut parameters.location_filter, Filter::read(reader)?)?,
                0x22 => {
                    let order = reader.u8()?;
                    if order != 1 && order != 2 {
                        return Err(Error::Protocol(
                            code::INVALID_PARAMETER,
                            "GROUP_ORDER not 1 or 2",
                        ));
                    }
                    once(&mut parameters.group_order, order)?
                }
                0x23 => {
                    let fill = Parameters::read(reader, allowed::FILL)?;
                    once(&mut parameters.fill, Box::new(fill))?
                }
                0x25..=0x29 => {
                    reader.prefixed()?;
                    parameters.range_filters = true;
                }
                0x32 => once(&mut parameters.new_group_request, reader.vi64()?)?,
                0x34 => once(&mut parameters.namespace_prefix, Namespace::read(reader)?)?,
                0x35 => once(&mut parameters.include_properties, flag(reader)?)?,
                0x36 => once(&mut parameters.subscribe_tracks_id, reader.vi64()?)?,
                TRACK_NAME => {
                    let name = reader.prefixed()?;
                    if name.len() > MAX_FULL_NAME {
                        return Err(Error::Protocol(
                            code::FIELD_LENGTH_EXCEEDED,
                            "track name over 4096 bytes",
                        ));
                    }
                    once(&mut parameters.track_name, name.to_vec())?
                }
                _ => unreachable!("every allowed type is read above"),
            }
        }
        Ok(parameters)
    }

    /// Appends them. One the message may not carry is our own mistake, and
    /// nothing is sent.
    fn write(&self, allowed: &[u64], out: &mut Vec<u8>) -> Result<(), Error> {
        let mut body = Vec::new();
        let mut count = 0u64;
        let mut previous = 0u64;
        let mut start = |body: &mut Vec<u8>, kind: u64| {
            if !allowed.contains(&kind) {
                return Err(Error::Protocol(
                    code::INVALID_PARAMETER,
                    "parameter not allowed in this message",
                ));
            }
            varint::put(body, kind - previous);
            previous = kind;
            count += 1;
            Ok(())
        };
        if let Some(value) = self.object_delivery_timeout {
            start(&mut body, 0x02)?;
            varint::put(&mut body, value);
        }
        for token in &self.authorization_tokens {
            start(&mut body, 0x03)?;
            put_prefixed(&mut body, token);
        }
        if let Some(value) = self.rendezvous_timeout {
            start(&mut body, 0x04)?;
            varint::put(&mut body, value);
        }
        if let Some(value) = self.subgroup_delivery_timeout {
            start(&mut body, 0x06)?;
            varint::put(&mut body, value);
        }
        if let Some(value) = self.expires {
            start(&mut body, 0x08)?;
            varint::put(&mut body, value);
        }
        if let Some(value) = self.largest_object {
            start(&mut body, 0x09)?;
            value.write(&mut body);
        }
        if let Some(value) = self.fill_timeout {
            start(&mut body, 0x0A)?;
            varint::put(&mut body, value);
        }
        if let Some(value) = self.paused {
            start(&mut body, 0x11)?;
            body.push(u8::from(value));
        }
        if let Some(value) = self.subscriber_priority {
            start(&mut body, 0x20)?;
            body.push(value);
        }
        if let Some(value) = self.location_filter {
            start(&mut body, 0x21)?;
            value.write(&mut body)?;
        }
        if let Some(value) = self.group_order {
            start(&mut body, 0x22)?;
            body.push(value);
        }
        if let Some(value) = &self.fill {
            start(&mut body, 0x23)?;
            value.write(allowed::FILL, &mut body)?;
        }
        if self.range_filters {
            return Err(Error::Protocol(
                code::INVALID_PARAMETER,
                "range filters cannot be written",
            ));
        }
        if let Some(value) = self.new_group_request {
            start(&mut body, 0x32)?;
            varint::put(&mut body, value);
        }
        if let Some(value) = &self.namespace_prefix {
            start(&mut body, 0x34)?;
            value.write(&mut body);
        }
        if let Some(value) = self.include_properties {
            start(&mut body, 0x35)?;
            body.push(u8::from(value));
        }
        if let Some(value) = self.subscribe_tracks_id {
            start(&mut body, 0x36)?;
            varint::put(&mut body, value);
        }
        if let Some(value) = &self.track_name {
            start(&mut body, TRACK_NAME)?;
            put_prefixed(&mut body, value);
        }
        varint::put(out, count);
        out.extend_from_slice(&body);
        Ok(())
    }
}

/// The REDIRECT Error Detail (9.4.2.1).
pub const REDIRECT_DETAIL: u64 = 0x01;
/// The UNSUPPORTED_PROPERTY Error Detail (9.4.2.2): a property type.
pub const UNSUPPORTED_PROPERTY_DETAIL: u64 = 0x02;

/// REQUEST_ERROR (9.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestError {
    pub code: u64,
    /// Milliseconds before a retry, plus one; 0 means do not retry.
    pub retry_interval: u64,
    pub reason: String,
    /// Error Details (9.4.2), unknown ones included, to be ignored by
    /// whoever does not know them.
    pub details: Vec<KeyValue>,
}

/// Where a request refused with REDIRECT may succeed (9.4.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    /// Empty: the relay asked already.
    pub uri: Vec<u8>,
    pub namespace: Namespace,
    /// Empty for a request about namespaces.
    pub name: Vec<u8>,
}

impl RequestError {
    /// Where to ask instead, when the code is REDIRECT; with any other code
    /// the detail is ignored, as the draft says.
    pub fn redirect(&self) -> Result<Option<Redirect>, Error> {
        if self.code != request_error::REDIRECT {
            return Ok(None);
        }
        let detail = self.details.iter().find_map(|detail| match detail {
            KeyValue::Bytes(REDIRECT_DETAIL, bytes) => Some(bytes),
            _ => None,
        });
        let Some(detail) = detail else {
            return Err(Error::Protocol(
                code::MALFORMED_MESSAGE,
                "REDIRECT without where to",
            ));
        };
        let mut reader = Reader::new(detail);
        let mut read = || {
            Ok(Redirect {
                uri: reader.prefixed()?.to_vec(),
                namespace: Namespace::read(&mut reader)?,
                name: reader.prefixed()?.to_vec(),
            })
        };
        let redirect = read().map_err(|error: Error| error.bounded(code::MALFORMED_KEY_VALUE))?;
        match reader.is_empty() {
            true => Ok(Some(redirect)),
            false => Err(Error::Protocol(
                code::MALFORMED_KEY_VALUE,
                "bytes after the redirect",
            )),
        }
    }
}

/// The control messages this crate reads and writes (9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// 0x2F00 (9.1).
    Setup { options: Vec<SetupOption> },
    /// 0x10 (9.2).
    Goaway { uri: Vec<u8>, timeout: u64 },
    /// Our own, 0x3F10, not in the draft: the relay above tells
    /// a session below whether it reaches the core, and if not, for how
    /// long it has been cut off, so that relays below count from the
    /// break and not from when they heard. Sent only to sessions that
    /// asked for it in SETUP ([`REACH_OPTION`]), on the control stream,
    /// whenever that changes.
    Reach { core: bool, cut_off_ms: u64 },
    /// 0x7 (9.3), the answer to every request but SUBSCRIBE.
    RequestOk {
        parameters: Parameters,
        properties: Vec<KeyValue>,
    },
    /// 0x5 (9.4).
    RequestError(RequestError),
    /// 0x2 (9.5).
    RequestUpdate {
        request_id: u64,
        parameters: Parameters,
    },
    /// 0x3 (9.6).
    Subscribe {
        request_id: u64,
        namespace: Namespace,
        name: Vec<u8>,
        parameters: Parameters,
    },
    /// 0x4 (9.7).
    SubscribeOk {
        track_alias: u64,
        parameters: Parameters,
        properties: Vec<KeyValue>,
    },
    /// 0x1D (9.8).
    Publish {
        request_id: u64,
        namespace: Namespace,
        name: Vec<u8>,
        track_alias: u64,
        parameters: Parameters,
        properties: Vec<KeyValue>,
    },
    /// 0xB (9.9).
    PublishDone {
        status: u64,
        stream_count: u64,
        reason: String,
    },
    /// 0x22 (9.10).
    PublishStateNotify { parameters: Parameters },
    /// 0x16 (9.11). Which objects, says its location filter.
    Fetch {
        request_id: u64,
        namespace: Namespace,
        name: Vec<u8>,
        parameters: Parameters,
    },
    /// 0x6 (9.13).
    PublishNamespace {
        request_id: u64,
        namespace: Namespace,
        parameters: Parameters,
    },
    /// 0x50 (9.14).
    SubscribeNamespace {
        request_id: u64,
        prefix: Namespace,
        parameters: Parameters,
    },
    /// 0x8 (9.15). The draft has no parameter for it yet.
    Namespace { suffix: Namespace },
    /// 0xE (9.16).
    NamespaceDone { suffix: Namespace },
    /// 0x51 (9.17).
    SubscribeTracks {
        request_id: u64,
        prefix: Namespace,
        parameters: Parameters,
    },
    /// 0xF (9.18).
    PublishSkipped { suffix: Namespace, name: Vec<u8> },
}

impl Message {
    pub fn kind(&self) -> u64 {
        match self {
            Message::Setup { .. } => 0x2F00,
            Message::Goaway { .. } => 0x10,
            Message::Reach { .. } => REACH,
            Message::RequestOk { .. } => 0x7,
            Message::RequestError(_) => 0x5,
            Message::RequestUpdate { .. } => 0x2,
            Message::Subscribe { .. } => 0x3,
            Message::SubscribeOk { .. } => 0x4,
            Message::Publish { .. } => 0x1D,
            Message::PublishDone { .. } => 0xB,
            Message::PublishStateNotify { .. } => 0x22,
            Message::Fetch { .. } => 0x16,
            Message::PublishNamespace { .. } => 0x6,
            Message::SubscribeNamespace { .. } => 0x50,
            Message::Namespace { .. } => 0x8,
            Message::NamespaceDone { .. } => 0xE,
            Message::SubscribeTracks { .. } => 0x51,
            Message::PublishSkipped { .. } => 0xF,
        }
    }

    /// The Request ID and the parameters of a message that opens a request
    /// stream (6.3); `None` for any other.
    pub fn request(&self) -> Option<(u64, &Parameters)> {
        match self {
            Message::Subscribe {
                request_id,
                parameters,
                ..
            }
            | Message::Publish {
                request_id,
                parameters,
                ..
            }
            | Message::Fetch {
                request_id,
                parameters,
                ..
            }
            | Message::PublishNamespace {
                request_id,
                parameters,
                ..
            }
            | Message::SubscribeNamespace {
                request_id,
                parameters,
                ..
            }
            | Message::SubscribeTracks {
                request_id,
                parameters,
                ..
            } => Some((*request_id, parameters)),
            _ => None,
        }
    }

    /// Appends the framed message: type, length, payload.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        varint::put(out, self.kind());
        let start = out.len();
        self.encode_payload(out)?;
        let length = out.len() - start;
        if length > MAX_MESSAGE {
            return Err(Error::Protocol(
                code::FIELD_LENGTH_EXCEEDED,
                "control message over 65535 bytes",
            ));
        }
        // The length is known only now, and belongs before the payload.
        varint::put(out, length as u64);
        out[start..].rotate_right(varint::len(length as u64));
        Ok(())
    }

    fn encode_payload(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Message::Setup { options } => KeyValue::write_all(options, out)?,
            Message::Goaway { uri, timeout } => {
                if uri.len() > MAX_GOAWAY_URI {
                    return Err(Error::Protocol(
                        code::FIELD_LENGTH_EXCEEDED,
                        "GOAWAY URI over 8192 bytes",
                    ));
                }
                put_prefixed(out, uri);
                varint::put(out, *timeout);
            }
            Message::Reach { core, cut_off_ms } => {
                out.push(u8::from(*core));
                varint::put(out, *cut_off_ms);
            }
            Message::RequestOk {
                parameters,
                properties,
            } => {
                parameters.write(allowed::REQUEST_OK, out)?;
                KeyValue::write_all(properties, out)?;
            }
            Message::RequestError(error) => {
                error.redirect()?;
                varint::put(out, error.code);
                varint::put(out, error.retry_interval);
                put_reason(out, &error.reason)?;
                KeyValue::write_all(&error.details, out)?;
            }
            Message::RequestUpdate {
                request_id,
                parameters,
            } => {
                varint::put(out, *request_id);
                parameters.write(allowed::REQUEST_UPDATE, out)?;
            }
            Message::Subscribe {
                request_id,
                namespace,
                name,
                parameters,
            } => {
                check_full_name(namespace, name)?;
                varint::put(out, *request_id);
                namespace.write(out);
                put_prefixed(out, name);
                parameters.write(allowed::SUBSCRIBE, out)?;
            }
            Message::SubscribeOk {
                track_alias,
                parameters,
                properties,
            } => {
                varint::put(out, *track_alias);
                parameters.write(allowed::SUBSCRIBE_OK, out)?;
                KeyValue::write_all(properties, out)?;
            }
            Message::Publish {
                request_id,
                namespace,
                name,
                track_alias,
                parameters,
                properties,
            } => {
                check_full_name(namespace, name)?;
                varint::put(out, *request_id);
                namespace.write(out);
                put_prefixed(out, name);
                varint::put(out, *track_alias);
                parameters.write(allowed::PUBLISH, out)?;
                KeyValue::write_all(properties, out)?;
            }
            Message::PublishDone {
                status,
                stream_count,
                reason,
            } => {
                varint::put(out, *status);
                varint::put(out, *stream_count);
                put_reason(out, reason)?;
            }
            Message::PublishStateNotify { parameters } => {
                parameters.write(allowed::PUBLISH_STATE_NOTIFY, out)?
            }
            Message::Fetch {
                request_id,
                namespace,
                name,
                parameters,
            } => {
                check_full_name(namespace, name)?;
                varint::put(out, *request_id);
                namespace.write(out);
                put_prefixed(out, name);
                parameters.write(allowed::FETCH, out)?;
            }
            Message::PublishNamespace {
                request_id,
                namespace: prefix,
                parameters,
            }
            | Message::SubscribeNamespace {
                request_id,
                prefix,
                parameters,
            } => {
                prefix.check()?;
                varint::put(out, *request_id);
                prefix.write(out);
                parameters.write(allowed::ANNOUNCEMENT, out)?;
            }
            Message::Namespace { suffix } => {
                suffix.check()?;
                suffix.write(out);
                Parameters::default().write(allowed::NAMESPACE, out)?;
            }
            Message::NamespaceDone { suffix } => {
                suffix.check()?;
                suffix.write(out);
            }
            Message::SubscribeTracks {
                request_id,
                prefix,
                parameters,
            } => {
                prefix.check()?;
                varint::put(out, *request_id);
                prefix.write(out);
                parameters.write(allowed::SUBSCRIBE_TRACKS, out)?;
            }
            Message::PublishSkipped { suffix, name } => {
                check_full_name(suffix, name)?;
                suffix.write(out);
                put_prefixed(out, name);
            }
        }
        Ok(())
    }

    /// Reads one framed message from the start of `input`: the message and
    /// the bytes it used. `Error::Incomplete` means wait for more bytes.
    pub fn decode(input: &[u8]) -> Result<(Message, usize), Error> {
        let mut reader = Reader::new(input);
        let (kind, payload) = Message::frame(&mut reader)?;
        let message = Message::decode_payload(kind, payload)
            .map_err(|error| error.bounded(code::MALFORMED_MESSAGE))?;
        Ok((message, reader.position()))
    }

    /// The type and the payload of the next message. One that says it is
    /// longer than any may be is refused before its bytes are waited for.
    pub(crate) fn frame<'a>(reader: &mut Reader<'a>) -> Result<(u64, &'a [u8]), Error> {
        let kind = reader.vi64()?;
        let length = reader.length()?;
        if length > MAX_MESSAGE {
            return Err(Error::Protocol(
                code::FIELD_LENGTH_EXCEEDED,
                "control message over 65535 bytes",
            ));
        }
        Ok((kind, reader.bytes(length)?))
    }

    fn decode_payload(kind: u64, payload: &[u8]) -> Result<Message, Error> {
        let mut reader = Reader::new(payload);
        let reader = &mut reader;
        let message = match kind {
            0x2F00 => Message::Setup {
                options: KeyValue::read_all(reader.rest())?,
            },
            0x10 => {
                let uri = reader.prefixed()?;
                if uri.len() > MAX_GOAWAY_URI {
                    return Err(Error::Protocol(
                        code::FIELD_LENGTH_EXCEEDED,
                        "GOAWAY URI over 8192 bytes",
                    ));
                }
                Message::Goaway {
                    uri: uri.to_vec(),
                    timeout: reader.vi64()?,
                }
            }
            REACH => Message::Reach {
                core: match reader.u8()? {
                    0 => false,
                    1 => true,
                    _ => {
                        return Err(Error::Protocol(
                            code::INVALID_FIELD,
                            "REACH core is neither 0 nor 1",
                        ))
                    }
                },
                cut_off_ms: reader.vi64()?,
            },
            0x7 => Message::RequestOk {
                parameters: Parameters::read(reader, allowed::REQUEST_OK)?,
                properties: KeyValue::read_all(reader.rest())?,
            },
            0x5 => {
                let error = RequestError {
                    code: reader.vi64()?,
                    retry_interval: reader.vi64()?,
                    reason: read_reason(reader)?,
                    details: KeyValue::read_all(reader.rest())?,
                };
                error.redirect()?;
                Message::RequestError(error)
            }
            0x2 => Message::RequestUpdate {
                request_id: reader.vi64()?,
                parameters: Parameters::read(reader, allowed::REQUEST_UPDATE)?,
            },
            0x3 => {
                let request_id = reader.vi64()?;
                let (namespace, name) = read_full_name(reader)?;
                Message::Subscribe {
                    request_id,
                    namespace,
                    name,
                    parameters: Parameters::read(reader, allowed::SUBSCRIBE)?,
                }
            }
            0x4 => Message::SubscribeOk {
                track_alias: reader.vi64()?,
                parameters: Parameters::read(reader, allowed::SUBSCRIBE_OK)?,
                properties: KeyValue::read_all(reader.rest())?,
            },
            0x1D => {
                let request_id = reader.vi64()?;
                let (namespace, name) = read_full_name(reader)?;
                Message::Publish {
                    request_id,
                    namespace,
                    name,
                    track_alias: reader.vi64()?,
                    parameters: Parameters::read(reader, allowed::PUBLISH)?,
                    properties: KeyValue::read_all(reader.rest())?,
                }
            }
            0xB => Message::PublishDone {
                status: reader.vi64()?,
                stream_count: reader.vi64()?,
                reason: read_reason(reader)?,
            },
            0x22 => Message::PublishStateNotify {
                parameters: Parameters::read(reader, allowed::PUBLISH_STATE_NOTIFY)?,
            },
            0x16 => {
                let request_id = reader.vi64()?;
                let (namespace, name) = read_full_name(reader)?;
                Message::Fetch {
                    request_id,
                    namespace,
                    name,
                    parameters: Parameters::read(reader, allowed::FETCH)?,
                }
            }
            0x6 => Message::PublishNamespace {
                request_id: reader.vi64()?,
                namespace: Namespace::read(reader)?,
                parameters: Parameters::read(reader, allowed::ANNOUNCEMENT)?,
            },
            0x50 => Message::SubscribeNamespace {
                request_id: reader.vi64()?,
                prefix: Namespace::read(reader)?,
                parameters: Parameters::read(reader, allowed::ANNOUNCEMENT)?,
            },
            0x8 => {
                let suffix = Namespace::read(reader)?;
                Parameters::read(reader, allowed::NAMESPACE)?;
                Message::Namespace { suffix }
            }
            0xE => Message::NamespaceDone {
                suffix: Namespace::read(reader)?,
            },
            0x51 => Message::SubscribeTracks {
                request_id: reader.vi64()?,
                prefix: Namespace::read(reader)?,
                parameters: Parameters::read(reader, allowed::SUBSCRIBE_TRACKS)?,
            },
            0xF => {
                let (suffix, name) = read_full_name(reader)?;
                Message::PublishSkipped { suffix, name }
            }
            TRACK_STATUS => return Err(Error::NotImplemented(kind)),
            _ => {
                return Err(Error::Protocol(
                    code::UNEXPECTED_MESSAGE,
                    "unknown message type",
                ))
            }
        };
        if !reader.is_empty() {
            return Err(Error::Protocol(
                code::MALFORMED_MESSAGE,
                "length does not match the message",
            ));
        }
        Ok(message)
    }
}

/// A request the draft defines but this crate does not decode (9.12).
const TRACK_STATUS: u64 = 0xD;

fn read_full_name(reader: &mut Reader) -> Result<(Namespace, Vec<u8>), Error> {
    let namespace = Namespace::read(reader)?;
    let name = reader.prefixed()?;
    check_full_name(&namespace, name)?;
    Ok((namespace, name.to_vec()))
}

/// The rules for names (2.4.1, 8.7).
fn check_full_name(namespace: &Namespace, name: &[u8]) -> Result<(), Error> {
    namespace.check()?;
    if name.is_empty() {
        return Err(Error::Protocol(
            code::PROTOCOL_VIOLATION,
            "empty track name",
        ));
    }
    if namespace.byte_len() + name.len() > MAX_FULL_NAME {
        return Err(Error::Protocol(
            code::FIELD_LENGTH_EXCEEDED,
            "full track name over 4096 bytes",
        ));
    }
    Ok(())
}

fn put_reason(out: &mut Vec<u8>, reason: &str) -> Result<(), Error> {
    if reason.len() > MAX_REASON {
        return Err(Error::Protocol(
            code::FIELD_LENGTH_EXCEEDED,
            "reason phrase over 1024 bytes",
        ));
    }
    put_prefixed(out, reason.as_bytes());
    Ok(())
}

fn read_reason(reader: &mut Reader) -> Result<String, Error> {
    let bytes = reader.prefixed()?;
    if bytes.len() > MAX_REASON {
        return Err(Error::Protocol(
            code::FIELD_LENGTH_EXCEEDED,
            "reason phrase over 1024 bytes",
        ));
    }
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

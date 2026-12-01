//! Control messages (10) and the structures inside them.

use crate::codec::{put_prefixed, Error, Reader};
use crate::varint;

const MAX_NAMESPACE_FIELDS: usize = 32;
const MAX_FULL_NAME: usize = 4096;
const MAX_REASON: usize = 1024;
const MAX_KEY_VALUE_BYTES: usize = 0xFFFF;
const MAX_GOAWAY_URI: usize = 8192;

/// The track-name filter of SUBSCRIBE_TRACKS, our own parameter.
const TRACK_NAME: u64 = 0x3F30;

/// REACH, our own message type, outside the draft's.
const REACH: u64 = 0x3F10;

/// SETUP option of a session that understands REACH and wants it from the
/// relay above. Our own type.
pub const REACH_OPTION: u64 = 0x3F08;

/// A message type the draft defines but this crate does not decode.
const NOT_IMPLEMENTED: &[u64] = &[
    0x02, // REQUEST_UPDATE
    0x0D, // TRACK_STATUS
    0x1E, // PUBLISH_OK, a type this draft no longer sends
];

/// A track namespace: 0 to 32 fields of at least one byte each (2.4.1).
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
    /// `other`, field by field, not byte by byte (9.5).
    pub fn is_prefix_of(&self, other: &Namespace) -> bool {
        self.0.len() <= other.0.len() && self.0.iter().zip(&other.0).all(|(a, b)| a == b)
    }

    /// The fields of `self` after `prefix`, as NAMESPACE carries them (10.16).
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
            return Err(Error::Protocol("more than 32 namespace fields"));
        }
        let mut fields = Vec::with_capacity(count);
        let mut total = 0;
        for _ in 0..count {
            let field = reader.prefixed()?;
            if field.is_empty() {
                return Err(Error::Protocol("empty namespace field"));
            }
            total += field.len();
            if total > MAX_FULL_NAME {
                return Err(Error::Protocol("namespace over 4096 bytes"));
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
            return Err(Error::Protocol("more than 32 namespace fields"));
        }
        if self.0.iter().any(Vec::is_empty) {
            return Err(Error::Protocol("empty namespace field"));
        }
        Ok(())
    }
}

impl std::fmt::Display for Namespace {
    /// The rendering the draft recommends (1.5): fields joined by `-`, bytes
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

/// A place in a track (1.4.2). Ordered by group, then object.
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

/// A key-value pair (1.4.3): an even type carries a vi64, an odd type bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyValue {
    Int(u64, u64),
    Bytes(u64, Vec<u8>),
}

/// A SETUP option is a key-value pair (10.3).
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
                        return Err(Error::KeyValue("integer value on an odd type"));
                    }
                    varint::put(out, *value);
                }
                KeyValue::Bytes(kind, value) => {
                    if kind.is_multiple_of(2) {
                        return Err(Error::KeyValue("byte value on an even type"));
                    }
                    if value.len() > MAX_KEY_VALUE_BYTES {
                        return Err(Error::Protocol("key-value value over 65535 bytes"));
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
    let mut reader = Reader::new(input);
    let mut kind = 0u64;
    while !reader.is_empty() {
        let delta = reader.vi64().map_err(Error::bounded)?;
        kind = kind
            .checked_add(delta)
            .ok_or(Error::Protocol("key-value type overflows"))?;
        if kind.is_multiple_of(2) {
            let value = reader
                .vi64()
                .map_err(|_| Error::KeyValue("integer value cut short"))?;
            visit(kind, value, None);
        } else {
            let length = reader.length().map_err(Error::bounded)?;
            if length > MAX_KEY_VALUE_BYTES {
                return Err(Error::Protocol("key-value value over 65535 bytes"));
            }
            let value = reader
                .bytes(length)
                .map_err(|_| Error::KeyValue("byte value cut short"))?;
            visit(kind, 0, Some(value));
        }
    }
    Ok(())
}

/// SETUP option types (10.3.1).
pub mod setup_option {
    pub const PATH: u64 = 0x01;
    pub const AUTHORIZATION_TOKEN: u64 = 0x03;
    pub const MAX_AUTH_TOKEN_CACHE_SIZE: u64 = 0x04;
    pub const AUTHORITY: u64 = 0x05;
    pub const MOQT_IMPLEMENTATION: u64 = 0x07;
}

/// A subscription filter (5.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filter {
    NextGroupStart,
    LargestObject,
    AbsoluteStart(Location),
    AbsoluteRange(Location, u64),
}

impl Filter {
    fn read(input: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(input);
        let filter = match reader.vi64().map_err(Error::bounded)? {
            0x1 => Filter::NextGroupStart,
            0x2 => Filter::LargestObject,
            0x3 => Filter::AbsoluteStart(Location::read(&mut reader).map_err(Error::bounded)?),
            0x4 => {
                let start = Location::read(&mut reader).map_err(Error::bounded)?;
                let end = reader.vi64().map_err(Error::bounded)?;
                if start.group.checked_add(end).is_none() {
                    return Err(Error::Protocol("filter end group overflows"));
                }
                Filter::AbsoluteRange(start, end)
            }
            _ => return Err(Error::Protocol("unknown filter type")),
        };
        if !reader.is_empty() {
            return Err(Error::Protocol("bytes after filter"));
        }
        Ok(filter)
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Filter::NextGroupStart => varint::put(out, 0x1),
            Filter::LargestObject => varint::put(out, 0x2),
            Filter::AbsoluteStart(start) => {
                varint::put(out, 0x3);
                start.write(out);
            }
            Filter::AbsoluteRange(start, end) => {
                varint::put(out, 0x4);
                start.write(out);
                varint::put(out, *end);
            }
        }
    }
}

/// Message parameters (10.2). Every type in this draft is known, and an
/// unknown one closes the session, so each has a field. Which message may
/// carry which parameter is not checked here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Parameters {
    /// 0x02, milliseconds.
    pub object_delivery_timeout: Option<u64>,
    /// 0x03, the Token structure as sent (10.2.2), not interpreted here.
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
    /// 0x10.
    pub forward: Option<bool>,
    /// 0x20. Lower is more urgent; 128 when absent.
    pub subscriber_priority: Option<u8>,
    /// 0x21.
    pub subscription_filter: Option<Filter>,
    /// 0x22: 1 ascending, 2 descending.
    pub group_order: Option<u8>,
    /// 0x32.
    pub new_group_request: Option<u64>,
    /// 0x34.
    pub namespace_prefix: Option<Namespace>,
    /// Our own, 0x3F30, not in the draft: with SUBSCRIBE_TRACKS,
    /// only the tracks of this name under the prefix.
    pub track_name: Option<Vec<u8>>,
}

impl Parameters {
    pub fn read(reader: &mut Reader) -> Result<Self, Error> {
        let count = reader.vi64()?;
        let mut parameters = Parameters::default();
        let mut kind = 0u64;
        for _ in 0..count {
            let delta = reader.vi64()?;
            kind = kind
                .checked_add(delta)
                .ok_or(Error::Protocol("parameter type overflows"))?;
            fn once<T>(slot: &mut Option<T>, value: T) -> Result<(), Error> {
                if slot.replace(value).is_some() {
                    return Err(Error::Protocol("repeated parameter"));
                }
                Ok(())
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
                0x10 => {
                    let forward = match reader.u8()? {
                        0 => false,
                        1 => true,
                        _ => return Err(Error::Protocol("FORWARD not 0 or 1")),
                    };
                    once(&mut parameters.forward, forward)?
                }
                0x20 => once(&mut parameters.subscriber_priority, reader.u8()?)?,
                0x21 => once(
                    &mut parameters.subscription_filter,
                    Filter::read(reader.prefixed()?)?,
                )?,
                0x22 => {
                    let order = reader.u8()?;
                    if order != 1 && order != 2 {
                        return Err(Error::Protocol("GROUP_ORDER not 1 or 2"));
                    }
                    once(&mut parameters.group_order, order)?
                }
                0x32 => once(&mut parameters.new_group_request, reader.vi64()?)?,
                0x34 => once(&mut parameters.namespace_prefix, Namespace::read(reader)?)?,
                TRACK_NAME => {
                    let name = reader.prefixed()?;
                    if name.len() > MAX_FULL_NAME {
                        return Err(Error::Protocol("track name over 4096 bytes"));
                    }
                    once(&mut parameters.track_name, name.to_vec())?
                }
                _ => return Err(Error::Protocol("unknown message parameter")),
            }
        }
        Ok(parameters)
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        let mut body = Vec::new();
        let mut count = 0u64;
        let mut previous = 0u64;
        let mut start = |body: &mut Vec<u8>, kind: u64| {
            varint::put(body, kind - previous);
            previous = kind;
            count += 1;
        };
        if let Some(value) = self.object_delivery_timeout {
            start(&mut body, 0x02);
            varint::put(&mut body, value);
        }
        for token in &self.authorization_tokens {
            start(&mut body, 0x03);
            put_prefixed(&mut body, token);
        }
        if let Some(value) = self.rendezvous_timeout {
            start(&mut body, 0x04);
            varint::put(&mut body, value);
        }
        if let Some(value) = self.subgroup_delivery_timeout {
            start(&mut body, 0x06);
            varint::put(&mut body, value);
        }
        if let Some(value) = self.expires {
            start(&mut body, 0x08);
            varint::put(&mut body, value);
        }
        if let Some(value) = self.largest_object {
            start(&mut body, 0x09);
            value.write(&mut body);
        }
        if let Some(value) = self.fill_timeout {
            start(&mut body, 0x0A);
            varint::put(&mut body, value);
        }
        if let Some(value) = self.forward {
            start(&mut body, 0x10);
            body.push(u8::from(value));
        }
        if let Some(value) = self.subscriber_priority {
            start(&mut body, 0x20);
            body.push(value);
        }
        if let Some(value) = self.subscription_filter {
            start(&mut body, 0x21);
            let mut filter = Vec::new();
            value.write(&mut filter);
            put_prefixed(&mut body, &filter);
        }
        if let Some(value) = self.group_order {
            start(&mut body, 0x22);
            body.push(value);
        }
        if let Some(value) = self.new_group_request {
            start(&mut body, 0x32);
            varint::put(&mut body, value);
        }
        if let Some(value) = &self.namespace_prefix {
            start(&mut body, 0x34);
            value.write(&mut body);
        }
        if let Some(value) = &self.track_name {
            start(&mut body, TRACK_NAME);
            put_prefixed(&mut body, value);
        }
        varint::put(out, count);
        out.extend_from_slice(&body);
    }
}

/// REQUEST_ERROR (10.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestError {
    pub code: u64,
    /// Milliseconds before a retry, plus one; 0 means do not retry.
    pub retry_interval: u64,
    pub reason: String,
    /// The Redirect structure (10.6.1) as sent, when the code is REDIRECT.
    /// Not interpreted here.
    pub redirect: Vec<u8>,
}

/// The control messages this crate reads and writes (10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// 0x2F00 (10.3).
    Setup { options: Vec<SetupOption> },
    /// 0x10 (10.4).
    Goaway {
        uri: Vec<u8>,
        timeout: u64,
        request_id: Option<u64>,
    },
    /// Our own, 0x3F10, not in the draft: the relay above tells
    /// a session below whether it reaches the core, and if not, for how
    /// long it has been cut off, so that relays below count from the
    /// break and not from when they heard. Sent only to sessions that
    /// asked for it in SETUP ([`REACH_OPTION`]), on the control stream,
    /// whenever that changes.
    Reach { core: bool, cut_off_ms: u64 },
    /// 0x3 (10.7).
    Subscribe {
        request_id: u64,
        namespace: Namespace,
        name: Vec<u8>,
        parameters: Parameters,
    },
    /// 0x4 (10.8).
    SubscribeOk {
        track_alias: u64,
        parameters: Parameters,
        properties: Vec<KeyValue>,
    },
    /// 0x7 (10.5).
    RequestOk {
        parameters: Parameters,
        properties: Vec<KeyValue>,
    },
    /// 0x5 (10.6).
    RequestError(RequestError),
    /// 0x6 (10.15).
    PublishNamespace {
        request_id: u64,
        namespace: Namespace,
        parameters: Parameters,
    },
    /// 0x8 (10.16).
    Namespace { suffix: Namespace },
    /// 0xE (10.17).
    NamespaceDone { suffix: Namespace },
    /// 0x50 (10.18).
    SubscribeNamespace {
        request_id: u64,
        prefix: Namespace,
        parameters: Parameters,
    },
    /// 0xB (10.11).
    PublishDone {
        status: u64,
        stream_count: u64,
        reason: String,
    },
    /// 0x1D (10.10). Its success response, PUBLISH_OK, is a REQUEST_OK.
    Publish {
        request_id: u64,
        namespace: Namespace,
        name: Vec<u8>,
        track_alias: u64,
        parameters: Parameters,
        properties: Vec<KeyValue>,
    },
    /// 0x51 (10.19).
    SubscribeTracks {
        request_id: u64,
        prefix: Namespace,
        parameters: Parameters,
    },
    /// 0xF (10.20).
    PublishBlocked { suffix: Namespace, name: Vec<u8> },
    /// 0x16 (10.12).
    Fetch {
        request_id: u64,
        kind: FetchKind,
        parameters: Parameters,
    },
    /// 0x18 (10.13).
    FetchOk {
        end_of_track: bool,
        /// The last object plus one, or object 0 for the whole group.
        end: Location,
        parameters: Parameters,
        properties: Vec<KeyValue>,
    },
}

/// What a FETCH asks for (10.12.1, 10.12.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchKind {
    /// 0x1: a range of a track, by itself.
    Standalone {
        namespace: Namespace,
        name: Vec<u8>,
        start: Location,
        /// The last object plus one; object 0 means the whole group.
        end: Location,
    },
    /// 0x2: the `start` groups before a subscription's Joining Location.
    RelativeJoining { joining_request_id: u64, start: u64 },
    /// 0x3: from group `start` up to a subscription's Joining Location.
    AbsoluteJoining { joining_request_id: u64, start: u64 },
}

impl FetchKind {
    fn code(&self) -> u64 {
        match self {
            FetchKind::Standalone { .. } => 0x1,
            FetchKind::RelativeJoining { .. } => 0x2,
            FetchKind::AbsoluteJoining { .. } => 0x3,
        }
    }
}

impl Message {
    pub fn kind(&self) -> u64 {
        match self {
            Message::Setup { .. } => 0x2F00,
            Message::Goaway { .. } => 0x10,
            Message::Reach { .. } => REACH,
            Message::Subscribe { .. } => 0x3,
            Message::SubscribeOk { .. } => 0x4,
            Message::RequestOk { .. } => 0x7,
            Message::RequestError(_) => 0x5,
            Message::PublishNamespace { .. } => 0x6,
            Message::Namespace { .. } => 0x8,
            Message::NamespaceDone { .. } => 0xE,
            Message::SubscribeNamespace { .. } => 0x50,
            Message::PublishDone { .. } => 0xB,
            Message::Publish { .. } => 0x1D,
            Message::SubscribeTracks { .. } => 0x51,
            Message::PublishBlocked { .. } => 0xF,
            Message::Fetch { .. } => 0x16,
            Message::FetchOk { .. } => 0x18,
        }
    }

    /// True for the messages that open a request stream (3.3).
    pub fn is_request(&self) -> bool {
        matches!(
            self,
            Message::Subscribe { .. }
                | Message::PublishNamespace { .. }
                | Message::SubscribeNamespace { .. }
                | Message::Publish { .. }
                | Message::SubscribeTracks { .. }
                | Message::Fetch { .. }
        )
    }

    /// The Request ID, for a message that carries one (10.1).
    pub fn request_id(&self) -> Option<u64> {
        match self {
            Message::Subscribe { request_id, .. }
            | Message::PublishNamespace { request_id, .. }
            | Message::SubscribeNamespace { request_id, .. }
            | Message::Publish { request_id, .. }
            | Message::SubscribeTracks { request_id, .. }
            | Message::Fetch { request_id, .. } => Some(*request_id),
            _ => None,
        }
    }

    /// Appends the framed message: type, 16-bit length, payload.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        varint::put(out, self.kind());
        let length_at = out.len();
        out.extend_from_slice(&[0, 0]);
        let start = out.len();
        self.encode_payload(out)?;
        let length = u16::try_from(out.len() - start)
            .map_err(|_| Error::Protocol("control message over 65535 bytes"))?;
        out[length_at..start].copy_from_slice(&length.to_be_bytes());
        Ok(())
    }

    fn encode_payload(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Message::Setup { options } => KeyValue::write_all(options, out)?,
            Message::Goaway {
                uri,
                timeout,
                request_id,
            } => {
                if uri.len() > MAX_GOAWAY_URI {
                    return Err(Error::Protocol("GOAWAY URI over 8192 bytes"));
                }
                put_prefixed(out, uri);
                varint::put(out, *timeout);
                if let Some(id) = request_id {
                    varint::put(out, *id);
                }
            }
            Message::Reach { core, cut_off_ms } => {
                out.push(u8::from(*core));
                varint::put(out, *cut_off_ms);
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
                parameters.write(out);
            }
            Message::SubscribeOk {
                track_alias,
                parameters,
                properties,
            } => {
                varint::put(out, *track_alias);
                parameters.write(out);
                KeyValue::write_all(properties, out)?;
            }
            Message::RequestOk {
                parameters,
                properties,
            } => {
                parameters.write(out);
                KeyValue::write_all(properties, out)?;
            }
            Message::RequestError(error) => {
                varint::put(out, error.code);
                varint::put(out, error.retry_interval);
                put_reason(out, &error.reason)?;
                out.extend_from_slice(&error.redirect);
            }
            Message::PublishNamespace {
                request_id,
                namespace,
                parameters,
            } => {
                namespace.check()?;
                varint::put(out, *request_id);
                namespace.write(out);
                parameters.write(out);
            }
            Message::Namespace { suffix } | Message::NamespaceDone { suffix } => {
                suffix.check()?;
                suffix.write(out);
            }
            Message::SubscribeNamespace {
                request_id,
                prefix,
                parameters,
            }
            | Message::SubscribeTracks {
                request_id,
                prefix,
                parameters,
            } => {
                prefix.check()?;
                varint::put(out, *request_id);
                prefix.write(out);
                parameters.write(out);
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
                parameters.write(out);
                KeyValue::write_all(properties, out)?;
            }
            Message::PublishBlocked { suffix, name } => {
                check_full_name(suffix, name)?;
                suffix.write(out);
                put_prefixed(out, name);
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
            Message::Fetch {
                request_id,
                kind,
                parameters,
            } => {
                varint::put(out, *request_id);
                varint::put(out, kind.code());
                match kind {
                    FetchKind::Standalone {
                        namespace,
                        name,
                        start,
                        end,
                    } => {
                        check_full_name(namespace, name)?;
                        check_range(*start, *end)?;
                        namespace.write(out);
                        put_prefixed(out, name);
                        start.write(out);
                        end.write(out);
                    }
                    FetchKind::RelativeJoining {
                        joining_request_id,
                        start,
                    }
                    | FetchKind::AbsoluteJoining {
                        joining_request_id,
                        start,
                    } => {
                        varint::put(out, *joining_request_id);
                        varint::put(out, *start);
                    }
                }
                parameters.write(out);
            }
            Message::FetchOk {
                end_of_track,
                end,
                parameters,
                properties,
            } => {
                out.push(u8::from(*end_of_track));
                end.write(out);
                parameters.write(out);
                KeyValue::write_all(properties, out)?;
            }
        }
        Ok(())
    }

    /// Reads one framed message from the start of `input`: the message and
    /// the bytes it used. `Error::Incomplete` means wait for more bytes.
    pub fn decode(input: &[u8]) -> Result<(Message, usize), Error> {
        let mut reader = Reader::new(input);
        let kind = reader.vi64()?;
        let length = usize::from(reader.u16()?);
        let payload = reader.bytes(length)?;
        let used = reader.position();
        let message = Message::decode_payload(kind, payload).map_err(Error::bounded)?;
        Ok((message, used))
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
                    return Err(Error::Protocol("GOAWAY URI over 8192 bytes"));
                }
                let timeout = reader.vi64()?;
                let request_id = if reader.is_empty() {
                    None
                } else {
                    Some(reader.vi64()?)
                };
                Message::Goaway {
                    uri: uri.to_vec(),
                    timeout,
                    request_id,
                }
            }
            REACH => Message::Reach {
                core: match reader.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(Error::Protocol("REACH core is neither 0 nor 1")),
                },
                cut_off_ms: reader.vi64()?,
            },
            0x3 => {
                let request_id = reader.vi64()?;
                let namespace = Namespace::read(reader)?;
                let name = reader.prefixed()?.to_vec();
                check_full_name(&namespace, &name)?;
                Message::Subscribe {
                    request_id,
                    namespace,
                    name,
                    parameters: Parameters::read(reader)?,
                }
            }
            0x4 => Message::SubscribeOk {
                track_alias: reader.vi64()?,
                parameters: Parameters::read(reader)?,
                properties: KeyValue::read_all(reader.rest())?,
            },
            0x7 => Message::RequestOk {
                parameters: Parameters::read(reader)?,
                properties: KeyValue::read_all(reader.rest())?,
            },
            0x5 => Message::RequestError(RequestError {
                code: reader.vi64()?,
                retry_interval: reader.vi64()?,
                reason: read_reason(reader)?,
                redirect: reader.rest().to_vec(),
            }),
            0x6 => Message::PublishNamespace {
                request_id: reader.vi64()?,
                namespace: Namespace::read(reader)?,
                parameters: Parameters::read(reader)?,
            },
            0x8 => Message::Namespace {
                suffix: Namespace::read(reader)?,
            },
            0xE => Message::NamespaceDone {
                suffix: Namespace::read(reader)?,
            },
            0x50 => Message::SubscribeNamespace {
                request_id: reader.vi64()?,
                prefix: Namespace::read(reader)?,
                parameters: Parameters::read(reader)?,
            },
            0xB => Message::PublishDone {
                status: reader.vi64()?,
                stream_count: reader.vi64()?,
                reason: read_reason(reader)?,
            },
            0x1D => {
                let request_id = reader.vi64()?;
                let namespace = Namespace::read(reader)?;
                let name = reader.prefixed()?.to_vec();
                check_full_name(&namespace, &name)?;
                Message::Publish {
                    request_id,
                    namespace,
                    name,
                    track_alias: reader.vi64()?,
                    parameters: Parameters::read(reader)?,
                    properties: KeyValue::read_all(reader.rest())?,
                }
            }
            0x51 => Message::SubscribeTracks {
                request_id: reader.vi64()?,
                prefix: Namespace::read(reader)?,
                parameters: Parameters::read(reader)?,
            },
            0xF => {
                let suffix = Namespace::read(reader)?;
                let name = reader.prefixed()?.to_vec();
                check_full_name(&suffix, &name)?;
                Message::PublishBlocked { suffix, name }
            }
            0x16 => {
                let request_id = reader.vi64()?;
                let kind = match reader.vi64()? {
                    0x1 => {
                        let namespace = Namespace::read(reader)?;
                        let name = reader.prefixed()?.to_vec();
                        check_full_name(&namespace, &name)?;
                        let start = Location::read(reader)?;
                        let end = Location::read(reader)?;
                        check_range(start, end)?;
                        FetchKind::Standalone {
                            namespace,
                            name,
                            start,
                            end,
                        }
                    }
                    0x2 => FetchKind::RelativeJoining {
                        joining_request_id: reader.vi64()?,
                        start: reader.vi64()?,
                    },
                    0x3 => FetchKind::AbsoluteJoining {
                        joining_request_id: reader.vi64()?,
                        start: reader.vi64()?,
                    },
                    _ => return Err(Error::Protocol("unknown fetch type")),
                };
                Message::Fetch {
                    request_id,
                    kind,
                    parameters: Parameters::read(reader)?,
                }
            }
            0x18 => Message::FetchOk {
                end_of_track: match reader.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(Error::Protocol("End Of Track is neither 0 nor 1")),
                },
                end: Location::read(reader)?,
                parameters: Parameters::read(reader)?,
                properties: KeyValue::read_all(reader.rest())?,
            },
            kind if NOT_IMPLEMENTED.contains(&kind) => return Err(Error::NotImplemented(kind)),
            kind => return Err(Error::UnknownMessage(kind)),
        };
        if !reader.is_empty() {
            return Err(Error::Protocol("length does not match the message"));
        }
        Ok(message)
    }
}

fn check_full_name(namespace: &Namespace, name: &[u8]) -> Result<(), Error> {
    namespace.check()?;
    if namespace.byte_len() + name.len() > MAX_FULL_NAME {
        return Err(Error::Protocol("full track name over 4096 bytes"));
    }
    Ok(())
}

/// A standalone fetch ends at or after its start (10.12.3). The end is
/// the last object plus one, or object 0 for the whole group, so the last
/// object asked for is in group `end.group` either way.
fn check_range(start: Location, end: Location) -> Result<(), Error> {
    let whole_group = end.object == 0;
    let ok = if whole_group {
        end.group >= start.group
    } else {
        Location {
            group: end.group,
            object: end.object - 1,
        } >= start
    };
    if ok {
        Ok(())
    } else {
        Err(Error::Protocol("fetch ends before it starts"))
    }
}

fn put_reason(out: &mut Vec<u8>, reason: &str) -> Result<(), Error> {
    if reason.len() > MAX_REASON {
        return Err(Error::Protocol("reason phrase over 1024 bytes"));
    }
    put_prefixed(out, reason.as_bytes());
    Ok(())
}

fn read_reason(reader: &mut Reader) -> Result<String, Error> {
    let bytes = reader.prefixed()?;
    if bytes.len() > MAX_REASON {
        return Err(Error::Protocol("reason phrase over 1024 bytes"));
    }
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

//! Objects on datagrams (11.2), subgroup streams (11.3) and FETCH streams
//! (11.4).
//!
//! Reading borrows the payload from the received bytes, so a relay can pass
//! it on without copying.

use crate::codec::{put_prefixed, Error, Reader};
use crate::message::KeyValue;
use crate::{session_error as code, varint};

const STATUS_NORMAL: u64 = 0x0;
const STATUS_END_OF_GROUP: u64 = 0x3;
const STATUS_END_OF_TRACK: u64 = 0x4;

/// An object's payload, or its status when it has none (11.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectContent<'a> {
    Payload(&'a [u8]),
    /// 0x0 normal and empty, 0x3 end of group, 0x4 end of track.
    Status(u64),
}

impl ObjectContent<'_> {
    fn check_status(status: u64, has_properties: bool) -> Result<(), Error> {
        match status {
            STATUS_NORMAL => Ok(()),
            STATUS_END_OF_GROUP | STATUS_END_OF_TRACK if !has_properties => Ok(()),
            STATUS_END_OF_GROUP | STATUS_END_OF_TRACK => Err(Error::Protocol(
                code::INVALID_OBJECT_STATUS,
                "properties on an object that is not normal",
            )),
            _ => Err(Error::Protocol(
                code::INVALID_OBJECT_STATUS,
                "unknown object status",
            )),
        }
    }
}

mod datagram_bit {
    pub const PROPERTIES: u64 = 0x01;
    pub const END_OF_GROUP: u64 = 0x02;
    pub const ZERO_OBJECT_ID: u64 = 0x04;
    pub const DEFAULT_PRIORITY: u64 = 0x08;
    pub const STATUS: u64 = 0x20;
}

/// OBJECT_DATAGRAM (11.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectDatagram<'a> {
    pub track_alias: u64,
    pub group: u64,
    pub object: u64,
    /// `None` takes the priority of the subscription.
    pub priority: Option<u8>,
    /// Object properties as key-value pairs, unread; never empty when set.
    pub properties: Option<&'a [u8]>,
    pub end_of_group: bool,
    pub content: ObjectContent<'a>,
}

impl<'a> ObjectDatagram<'a> {
    /// Reads a whole datagram.
    pub fn decode(datagram: &'a [u8]) -> Result<Self, Error> {
        Self::decode_inner(datagram).map_err(|error| error.bounded(code::MALFORMED_OBJECT))
    }

    fn decode_inner(datagram: &'a [u8]) -> Result<Self, Error> {
        use datagram_bit::*;
        let mut reader = Reader::new(datagram);
        let kind = reader.vi64()?;
        let shape_ok = kind <= 0x0F || (0x20..=0x2F).contains(&kind);
        if !shape_ok || (kind & STATUS != 0 && kind & END_OF_GROUP != 0) {
            return Err(Error::Protocol(
                code::INVALID_STREAM_HEADER,
                "invalid datagram type",
            ));
        }
        let track_alias = reader.vi64()?;
        let group = reader.vi64()?;
        let object = if kind & ZERO_OBJECT_ID != 0 {
            0
        } else {
            reader.vi64()?
        };
        let priority = if kind & DEFAULT_PRIORITY != 0 {
            None
        } else {
            Some(reader.u8()?)
        };
        let properties = if kind & PROPERTIES != 0 {
            let properties = reader.prefixed()?;
            if properties.is_empty() {
                return Err(Error::Protocol(
                    code::MALFORMED_OBJECT,
                    "properties bit with no properties",
                ));
            }
            KeyValue::check_all(properties)?;
            Some(properties)
        } else {
            None
        };
        let content = if kind & STATUS != 0 {
            let status = reader.vi64()?;
            ObjectContent::check_status(status, properties.is_some())?;
            if !reader.is_empty() {
                return Err(Error::Protocol(
                    code::MALFORMED_OBJECT,
                    "bytes after object status",
                ));
            }
            ObjectContent::Status(status)
        } else {
            ObjectContent::Payload(reader.rest())
        };
        Ok(ObjectDatagram {
            track_alias,
            group,
            object,
            priority,
            properties,
            end_of_group: kind & END_OF_GROUP != 0,
            content,
        })
    }

    /// Appends the whole datagram.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        use datagram_bit::*;
        let mut kind = 0;
        let content = match self.content {
            // An empty normal object is sent as a status (11.1.1); one
            // that ends its group cannot be, as a status datagram cannot
            // end a group (11.2): it goes with END_OF_GROUP and no
            // payload.
            ObjectContent::Payload([]) if !self.end_of_group => {
                ObjectContent::Status(STATUS_NORMAL)
            }
            other => other,
        };
        if let Some(properties) = self.properties {
            if properties.is_empty() {
                return Err(Error::Protocol(
                    code::MALFORMED_OBJECT,
                    "properties set but empty",
                ));
            }
            kind |= PROPERTIES;
        }
        if self.object == 0 {
            kind |= ZERO_OBJECT_ID;
        }
        if self.priority.is_none() {
            kind |= DEFAULT_PRIORITY;
        }
        if let ObjectContent::Status(status) = content {
            ObjectContent::check_status(status, self.properties.is_some())?;
            if self.end_of_group {
                return Err(Error::Protocol(
                    code::INVALID_STREAM_HEADER,
                    "a status datagram cannot end the group",
                ));
            }
            kind |= STATUS;
        } else if self.end_of_group {
            kind |= END_OF_GROUP;
        }
        varint::put(out, kind);
        varint::put(out, self.track_alias);
        varint::put(out, self.group);
        if self.object != 0 {
            varint::put(out, self.object);
        }
        if let Some(priority) = self.priority {
            out.push(priority);
        }
        if let Some(properties) = self.properties {
            put_prefixed(out, properties);
        }
        match content {
            ObjectContent::Status(status) => varint::put(out, status),
            ObjectContent::Payload(payload) => out.extend_from_slice(payload),
        }
        Ok(())
    }
}

mod subgroup_bit {
    pub const PROPERTIES: u64 = 0x01;
    pub const ID_MODE: u64 = 0x06;
    pub const END_OF_GROUP: u64 = 0x08;
    pub const ALWAYS: u64 = 0x10;
    pub const DEFAULT_PRIORITY: u64 = 0x20;
    pub const FIRST_OBJECT: u64 = 0x40;
}

/// How a subgroup header gives the Subgroup ID (11.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubgroupId {
    Zero,
    /// The ID of the first object on the stream.
    FirstObject,
    Explicit(u64),
}

/// SUBGROUP_HEADER, the start of a subgroup stream (11.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubgroupHeader {
    pub track_alias: u64,
    pub group: u64,
    pub subgroup: SubgroupId,
    /// `None` takes the priority of the subscription.
    pub priority: Option<u8>,
    /// Every object on the stream carries a properties field.
    pub has_properties: bool,
    /// The stream holds the last object of the group.
    pub end_of_group: bool,
    /// The first object on the stream is the first of the subgroup.
    pub first_object: bool,
}

impl SubgroupHeader {
    /// True for a stream type that starts a subgroup stream (6.4.1).
    pub fn is_type(kind: u64) -> bool {
        kind <= 0x7F && kind & subgroup_bit::ALWAYS != 0 && kind & 0x80 == 0
    }

    /// Reads the header, stream type included. `Error::Incomplete` means
    /// wait for more bytes.
    pub fn decode(input: &[u8]) -> Result<(Self, usize), Error> {
        use subgroup_bit::*;
        let mut reader = Reader::new(input);
        let kind = reader.vi64()?;
        if !Self::is_type(kind) || (kind & ID_MODE) >> 1 == 0b11 {
            return Err(Error::Protocol(
                code::INVALID_STREAM_HEADER,
                "invalid subgroup header type",
            ));
        }
        let track_alias = reader.vi64()?;
        let group = reader.vi64()?;
        let subgroup = match (kind & ID_MODE) >> 1 {
            0b00 => SubgroupId::Zero,
            0b01 => SubgroupId::FirstObject,
            _ => SubgroupId::Explicit(reader.vi64()?),
        };
        let priority = if kind & DEFAULT_PRIORITY != 0 {
            None
        } else {
            Some(reader.u8()?)
        };
        let header = SubgroupHeader {
            track_alias,
            group,
            subgroup,
            priority,
            has_properties: kind & PROPERTIES != 0,
            end_of_group: kind & END_OF_GROUP != 0,
            first_object: kind & FIRST_OBJECT != 0,
        };
        Ok((header, reader.position()))
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        use subgroup_bit::*;
        let mut kind = ALWAYS;
        if self.has_properties {
            kind |= PROPERTIES;
        }
        kind |= match self.subgroup {
            SubgroupId::Zero => 0b00,
            SubgroupId::FirstObject => 0b01 << 1,
            SubgroupId::Explicit(_) => 0b10 << 1,
        };
        if self.end_of_group {
            kind |= END_OF_GROUP;
        }
        if self.priority.is_none() {
            kind |= DEFAULT_PRIORITY;
        }
        if self.first_object {
            kind |= FIRST_OBJECT;
        }
        varint::put(out, kind);
        varint::put(out, self.track_alias);
        varint::put(out, self.group);
        if let SubgroupId::Explicit(id) = self.subgroup {
            varint::put(out, id);
        }
        if let Some(priority) = self.priority {
            out.push(priority);
        }
    }
}

/// One object on a subgroup stream (11.3), with its absolute Object ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubgroupObject<'a> {
    pub object: u64,
    /// Object properties as key-value pairs, unread; `None` when empty.
    pub properties: Option<&'a [u8]>,
    pub content: ObjectContent<'a>,
}

/// Reads and writes the objects of one subgroup stream, keeping the previous
/// Object ID that each delta counts from.
#[derive(Debug, Clone)]
pub struct SubgroupReader {
    pub header: SubgroupHeader,
    previous: Option<u64>,
}

impl SubgroupReader {
    pub fn new(header: SubgroupHeader) -> Self {
        SubgroupReader {
            header,
            previous: None,
        }
    }

    /// The Subgroup ID, once known (`FirstObject` needs the first object).
    pub fn subgroup_id(&self, first_object: Option<u64>) -> Option<u64> {
        match self.header.subgroup {
            SubgroupId::Zero => Some(0),
            SubgroupId::Explicit(id) => Some(id),
            SubgroupId::FirstObject => first_object,
        }
    }

    /// Reads the next object from the start of `input`: the object and the
    /// bytes it used. `Error::Incomplete` means wait for more bytes.
    pub fn next<'a>(&mut self, input: &'a [u8]) -> Result<(SubgroupObject<'a>, usize), Error> {
        let mut reader = Reader::new(input);
        let delta = reader.vi64()?;
        let object = match self.previous {
            None => delta,
            Some(previous) => previous
                .checked_add(delta)
                .and_then(|id| id.checked_add(1))
                .ok_or(ID_OVERFLOWS)?,
        };
        let properties = if self.header.has_properties {
            let properties = reader.prefixed()?;
            if properties.is_empty() {
                None
            } else {
                KeyValue::check_all(properties)?;
                Some(properties)
            }
        } else {
            None
        };
        let length = reader.length()?;
        let content = if length == 0 {
            let status = reader.vi64()?;
            ObjectContent::check_status(status, properties.is_some())?;
            ObjectContent::Status(status)
        } else {
            ObjectContent::Payload(reader.bytes(length)?)
        };
        self.previous = Some(object);
        Ok((
            SubgroupObject {
                object,
                properties,
                content,
            },
            reader.position(),
        ))
    }

    /// Appends the next object. Object IDs must rise along the stream.
    pub fn write(&mut self, object: &SubgroupObject, out: &mut Vec<u8>) -> Result<(), Error> {
        let delta = match self.previous {
            None => object.object,
            Some(previous) if object.object > previous => object.object - previous - 1,
            Some(_) => {
                return Err(Error::Protocol(
                    code::MALFORMED_OBJECT,
                    "object IDs must rise on a stream",
                ))
            }
        };
        if object.properties.is_some() && !self.header.has_properties {
            return Err(Error::Protocol(
                code::MALFORMED_OBJECT,
                "properties on a stream without them",
            ));
        }
        varint::put(out, delta);
        if self.header.has_properties {
            put_prefixed(out, object.properties.unwrap_or(&[]));
        }
        match object.content {
            ObjectContent::Payload(payload) if !payload.is_empty() => {
                put_prefixed(out, payload);
            }
            ObjectContent::Payload(_) => {
                varint::put(out, 0);
                varint::put(out, STATUS_NORMAL);
            }
            ObjectContent::Status(status) => {
                ObjectContent::check_status(status, object.properties.is_some())?;
                varint::put(out, 0);
                varint::put(out, status);
            }
        }
        self.previous = Some(object.object);
        Ok(())
    }
}

/// An ID its delta puts below zero or over the highest there is.
const ID_OVERFLOWS: Error = Error::Protocol(
    code::DELTA_ENCODING_OVERFLOW,
    "group, subgroup or object ID out of range",
);

/// FETCH_HEADER, the start of a FETCH data stream (11.4.1): its objects
/// answer the FETCH with this Request ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetchHeader {
    pub request_id: u64,
}

impl FetchHeader {
    /// Reads the header, stream type included. `Error::Incomplete` means
    /// wait for more bytes.
    pub fn decode(input: &[u8]) -> Result<(Self, usize), Error> {
        let mut reader = Reader::new(input);
        if reader.vi64()? != crate::session::FETCH_STREAM {
            return Err(Error::Protocol(
                code::INVALID_STREAM_HEADER,
                "not a fetch stream",
            ));
        }
        let request_id = reader.vi64()?;
        Ok((FetchHeader { request_id }, reader.position()))
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        varint::put(out, crate::session::FETCH_STREAM);
        varint::put(out, self.request_id);
    }
}

mod fetch_bit {
    pub const SUBGROUP_MODE: u64 = 0x03;
    pub const OBJECT_DELTA: u64 = 0x04;
    pub const GROUP_DELTA: u64 = 0x08;
    pub const PRIORITY: u64 = 0x10;
    pub const PROPERTIES: u64 = 0x20;
    pub const DATAGRAM: u64 = 0x40;
    /// From here on the flags are one of the values below.
    pub const INDICATOR: u64 = 0x80;
    pub const END_OF_GROUP: u64 = 0x80;
    pub const END_OF_TRACK: u64 = 0x81;
    pub const END_OF_NON_EXISTENT_RANGE: u64 = 0x8C;
    pub const END_OF_UNKNOWN_RANGE: u64 = 0x10C;
    pub const END_OF_TIMED_OUT_RANGE: u64 = 0x20C;
    pub const END_OF_GONE_RANGE: u64 = 0x40C;
}

/// One object on a FETCH data stream (11.4.1), with absolute IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetchObject<'a> {
    pub group: u64,
    /// `None` for an object sent as a datagram.
    pub subgroup: Option<u64>,
    pub object: u64,
    pub priority: u8,
    /// Object properties as key-value pairs, unread; `None` when empty.
    pub properties: Option<&'a [u8]>,
    pub payload: &'a [u8],
}

/// Why objects in a range are not on a FETCH data stream (11.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Missing {
    NonExistent,
    Unknown,
    TimedOut,
    Gone,
}

/// What a FETCH data stream carries (11.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchItem<'a> {
    Object(FetchObject<'a>),
    /// Every object after the item before and up to this location is not
    /// sent, and why.
    EndOfRange {
        group: u64,
        object: u64,
        missing: Missing,
    },
    /// The object before was the last of its group.
    EndOfGroup,
    /// The object before was the last of its track.
    EndOfTrack,
}

/// Reads and writes the items of one FETCH data stream, keeping what the
/// next item counts from (11.4.1.1, 11.4.2).
#[derive(Debug, Clone)]
pub struct FetchStream {
    descending: bool,
    /// Group and Object ID of the item before.
    prior: Option<(u64, u64)>,
    /// Subgroup and priority of the last object, not end of range.
    last_object: Option<(Option<u64>, u8)>,
}

impl FetchStream {
    /// `descending` as the FETCH's GROUP_ORDER asked (9.19.8).
    pub fn new(descending: bool) -> Self {
        FetchStream {
            descending,
            prior: None,
            last_object: None,
        }
    }

    /// The group `steps` further in the stream's order.
    fn further(&self, group: u64, steps: u64) -> Result<u64, Error> {
        match self.descending {
            true => group.checked_sub(steps),
            false => group.checked_add(steps),
        }
        .ok_or(ID_OVERFLOWS)
    }

    /// How many groups `group` is further than `prior` in the stream's
    /// order.
    fn steps(&self, prior: u64, group: u64) -> Result<u64, Error> {
        match self.descending {
            true => prior.checked_sub(group),
            false => group.checked_sub(prior),
        }
        .ok_or(Error::Protocol(
            code::MALFORMED_OBJECT,
            "groups out of the stream's order",
        ))
    }

    /// Reads the next item from the start of `input`: the item and the
    /// bytes it used. `Error::Incomplete` means wait for more bytes.
    pub fn next<'a>(&mut self, input: &'a [u8]) -> Result<(FetchItem<'a>, usize), Error> {
        use fetch_bit::*;
        const NO_PRIOR: Error = Error::Protocol(
            code::MALFORMED_OBJECT,
            "refers to an object before the first",
        );
        let mut reader = Reader::new(input);
        let flags = reader.vi64()?;
        if flags >= INDICATOR {
            let missing = match flags {
                END_OF_GROUP | END_OF_TRACK => {
                    let (group, _) = self.prior.ok_or(NO_PRIOR)?;
                    self.prior = Some((group, u64::MAX));
                    let item = match flags {
                        END_OF_GROUP => FetchItem::EndOfGroup,
                        _ => FetchItem::EndOfTrack,
                    };
                    return Ok((item, reader.position()));
                }
                END_OF_NON_EXISTENT_RANGE => Missing::NonExistent,
                END_OF_UNKNOWN_RANGE => Missing::Unknown,
                END_OF_TIMED_OUT_RANGE => Missing::TimedOut,
                END_OF_GONE_RANGE => Missing::Gone,
                _ => {
                    return Err(Error::Protocol(
                        code::MALFORMED_OBJECT,
                        "invalid fetch serialization flags",
                    ))
                }
            };
            let (group_delta, object_delta) = (reader.vi64()?, reader.vi64()?);
            let (group, object) = match self.prior {
                None => (group_delta, object_delta),
                Some((group, object)) if group_delta == 0 => (
                    group,
                    object
                        .checked_add(object_delta)
                        .and_then(|id| id.checked_add(1))
                        .ok_or(ID_OVERFLOWS)?,
                ),
                Some((group, _)) => (self.further(group, group_delta)?, object_delta),
            };
            self.prior = Some((group, object));
            let item = FetchItem::EndOfRange {
                group,
                object,
                missing,
            };
            return Ok((item, reader.position()));
        }
        if self.prior.is_none()
            && flags & (GROUP_DELTA | OBJECT_DELTA) != GROUP_DELTA | OBJECT_DELTA
        {
            return Err(NO_PRIOR);
        }
        let group = match (flags & GROUP_DELTA != 0, self.prior) {
            (false, prior) => prior.ok_or(NO_PRIOR)?.0,
            (true, None) => reader.vi64()?,
            (true, Some((prior, _))) => {
                let steps = reader.vi64()?.checked_add(1).ok_or(ID_OVERFLOWS)?;
                self.further(prior, steps)?
            }
        };
        let prior_subgroup = || {
            self.last_object
                .and_then(|(subgroup, _)| subgroup)
                .ok_or(NO_PRIOR)
        };
        let subgroup = if flags & DATAGRAM != 0 {
            None
        } else {
            Some(match flags & SUBGROUP_MODE {
                0x00 => 0,
                0x01 => prior_subgroup()?,
                0x02 => prior_subgroup()?.checked_add(1).ok_or(ID_OVERFLOWS)?,
                _ => reader.vi64()?,
            })
        };
        let delta = match flags & OBJECT_DELTA != 0 {
            true => Some(reader.vi64()?),
            false => None,
        };
        let object = match (flags & GROUP_DELTA != 0, delta) {
            // In a new group the delta is the ID itself.
            (true, Some(id)) => id,
            (false, Some(delta)) => {
                let (_, prior) = self.prior.ok_or(NO_PRIOR)?;
                prior
                    .checked_add(delta)
                    .and_then(|id| id.checked_add(2))
                    .ok_or(ID_OVERFLOWS)?
            }
            (_, None) => {
                let (_, prior) = self.prior.ok_or(NO_PRIOR)?;
                prior.checked_add(1).ok_or(ID_OVERFLOWS)?
            }
        };
        let priority = if flags & PRIORITY != 0 {
            reader.u8()?
        } else {
            self.last_object.ok_or(NO_PRIOR)?.1
        };
        let properties = if flags & PROPERTIES != 0 {
            let properties = reader.prefixed()?;
            KeyValue::check_all(properties)?;
            (!properties.is_empty()).then_some(properties)
        } else {
            None
        };
        let length = reader.length()?;
        let payload = reader.bytes(length)?;
        self.prior = Some((group, object));
        self.last_object = Some((subgroup, priority));
        let object = FetchObject {
            group,
            subgroup,
            object,
            priority,
            properties,
            payload,
        };
        Ok((FetchItem::Object(object), reader.position()))
    }

    /// Appends the next item, as short as the rules allow. Items must come
    /// in the stream's group order, and objects in a group in ID order.
    pub fn write(&mut self, item: &FetchItem, out: &mut Vec<u8>) -> Result<(), Error> {
        use fetch_bit::*;
        const NOT_AFTER: Error =
            Error::Protocol(code::MALFORMED_OBJECT, "objects out of order in a group");
        let found = match item {
            FetchItem::Object(found) => found,
            FetchItem::EndOfRange {
                group,
                object,
                missing,
            } => {
                let (group_delta, object_delta) = match self.prior {
                    None => (*group, *object),
                    Some((prior, last)) => match self.steps(prior, *group)? {
                        0 => (
                            0,
                            object
                                .checked_sub(last)
                                .and_then(|apart| apart.checked_sub(1))
                                .ok_or(NOT_AFTER)?,
                        ),
                        steps => (steps, *object),
                    },
                };
                varint::put(
                    out,
                    match missing {
                        Missing::NonExistent => END_OF_NON_EXISTENT_RANGE,
                        Missing::Unknown => END_OF_UNKNOWN_RANGE,
                        Missing::TimedOut => END_OF_TIMED_OUT_RANGE,
                        Missing::Gone => END_OF_GONE_RANGE,
                    },
                );
                varint::put(out, group_delta);
                varint::put(out, object_delta);
                self.prior = Some((*group, *object));
                return Ok(());
            }
            FetchItem::EndOfGroup | FetchItem::EndOfTrack => {
                let (group, _) = self.prior.ok_or(NOT_AFTER)?;
                varint::put(
                    out,
                    match item {
                        FetchItem::EndOfGroup => END_OF_GROUP,
                        _ => END_OF_TRACK,
                    },
                );
                self.prior = Some((group, u64::MAX));
                return Ok(());
            }
        };
        let mut flags = 0;
        let mut fields = Vec::with_capacity(16);
        // `None`: the ID after the prior one, which is not written.
        let object_delta = match self.prior {
            None => {
                flags |= GROUP_DELTA;
                varint::put(&mut fields, found.group);
                Some(found.object)
            }
            Some((prior, last)) => match self.steps(prior, found.group)? {
                0 => match found.object.checked_sub(last) {
                    None | Some(0) => return Err(NOT_AFTER),
                    Some(1) => None,
                    Some(apart) => Some(apart - 2),
                },
                steps => {
                    flags |= GROUP_DELTA;
                    varint::put(&mut fields, steps - 1);
                    Some(found.object)
                }
            },
        };
        let last_subgroup = self.last_object.and_then(|(subgroup, _)| subgroup);
        match found.subgroup {
            None => flags |= DATAGRAM,
            Some(0) => {}
            Some(id) if last_subgroup == Some(id) => flags |= 0x01,
            Some(id) if last_subgroup.and_then(|last| last.checked_add(1)) == Some(id) => {
                flags |= 0x02
            }
            Some(id) => {
                flags |= 0x03;
                varint::put(&mut fields, id);
            }
        }
        if let Some(delta) = object_delta {
            flags |= OBJECT_DELTA;
            varint::put(&mut fields, delta);
        }
        if self.last_object.map(|(_, priority)| priority) != Some(found.priority) {
            flags |= PRIORITY;
            fields.push(found.priority);
        }
        if let Some(properties) = found.properties.filter(|found| !found.is_empty()) {
            flags |= PROPERTIES;
            put_prefixed(&mut fields, properties);
        }
        varint::put(out, flags);
        out.extend_from_slice(&fields);
        put_prefixed(out, found.payload);
        self.prior = Some((found.group, found.object));
        self.last_object = Some((found.subgroup, found.priority));
        Ok(())
    }
}

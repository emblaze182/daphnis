//! Objects on datagrams (11.3) and subgroup streams (11.4.2).
//!
//! Reading borrows the payload from the received bytes, so a relay can pass
//! it on without copying.

use crate::codec::{put_prefixed, Error, Reader};
use crate::message::KeyValue;
use crate::varint;

const STATUS_NORMAL: u64 = 0x0;
const STATUS_END_OF_GROUP: u64 = 0x3;
const STATUS_END_OF_TRACK: u64 = 0x4;

/// An object's payload, or its status when it has none (11.2.1.1).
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
                "properties on an object that is not normal",
            )),
            _ => Err(Error::Protocol("unknown object status")),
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

/// OBJECT_DATAGRAM (11.3.1).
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
        Self::decode_inner(datagram).map_err(Error::bounded)
    }

    fn decode_inner(datagram: &'a [u8]) -> Result<Self, Error> {
        use datagram_bit::*;
        let mut reader = Reader::new(datagram);
        let kind = reader.vi64()?;
        let shape_ok = kind <= 0x0F || (0x20..=0x2F).contains(&kind);
        if !shape_ok || (kind & STATUS != 0 && kind & END_OF_GROUP != 0) {
            return Err(Error::Protocol("invalid datagram type"));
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
                return Err(Error::Protocol("properties bit with no properties"));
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
                return Err(Error::Protocol("bytes after object status"));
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
            // An empty normal object is sent as a status (11.2.1.1); one
            // that ends its group cannot be, as a status datagram cannot
            // end a group (11.3.1): it goes with END_OF_GROUP and no
            // payload.
            ObjectContent::Payload([]) if !self.end_of_group => {
                ObjectContent::Status(STATUS_NORMAL)
            }
            other => other,
        };
        if let Some(properties) = self.properties {
            if properties.is_empty() {
                return Err(Error::Protocol("properties set but empty"));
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
                return Err(Error::Protocol("a status datagram cannot end the group"));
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

/// How a subgroup header gives the Subgroup ID (11.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubgroupId {
    Zero,
    /// The ID of the first object on the stream.
    FirstObject,
    Explicit(u64),
}

/// SUBGROUP_HEADER, the start of a subgroup stream (11.4.2).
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
    /// True for a stream type that starts a subgroup stream (3.4).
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
            return Err(Error::Protocol("invalid subgroup header type"));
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

/// One object on a subgroup stream (11.4.2), with its absolute Object ID.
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
                .ok_or(Error::Protocol("object ID overflows"))?,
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
            Some(_) => return Err(Error::Protocol("object IDs must rise on a stream")),
        };
        if object.properties.is_some() && !self.header.has_properties {
            return Err(Error::Protocol("properties on a stream without them"));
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

/// FETCH_HEADER, the start of a FETCH data stream (11.4.4): its objects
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
            return Err(Error::Protocol("not a fetch stream"));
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
    pub const END_OF_NON_EXISTENT_RANGE: u64 = 0x8C;
    pub const END_OF_UNKNOWN_RANGE: u64 = 0x10C;
}

/// One object on a FETCH data stream (11.4.4), with absolute IDs.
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

/// What a FETCH data stream carries: objects, and ranges up to a location
/// whose objects do not exist or are unknown (11.4.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchItem<'a> {
    Object(FetchObject<'a>),
    EndOfRange {
        group: u64,
        object: u64,
        /// Unknown, rather than known not to exist.
        unknown: bool,
    },
}

/// Reads and writes the items of one FETCH data stream, keeping what the
/// next item counts from (11.4.4.1).
#[derive(Debug, Clone)]
pub struct FetchStream {
    descending: bool,
    /// Group and Object ID of the item before.
    prior: Option<(u64, u64)>,
    /// Subgroup and priority of the last object, not end of range.
    last_object: Option<(Option<u64>, u8)>,
}

impl FetchStream {
    /// `descending` as the FETCH's GROUP_ORDER asked (10.2.8).
    pub fn new(descending: bool) -> Self {
        FetchStream {
            descending,
            prior: None,
            last_object: None,
        }
    }

    /// Reads the next item from the start of `input`: the item and the
    /// bytes it used. `Error::Incomplete` means wait for more bytes.
    pub fn next<'a>(&mut self, input: &'a [u8]) -> Result<(FetchItem<'a>, usize), Error> {
        use fetch_bit::*;
        let mut reader = Reader::new(input);
        let flags = reader.vi64()?;
        let end_of_range = match flags {
            END_OF_NON_EXISTENT_RANGE => Some(false),
            END_OF_UNKNOWN_RANGE => Some(true),
            0..=0x7F => None,
            _ => return Err(Error::Protocol("invalid fetch serialization flags")),
        };
        let first = self.prior.is_none();
        if first && flags & (GROUP_DELTA | OBJECT_DELTA) != GROUP_DELTA | OBJECT_DELTA {
            return Err(Error::Protocol("first fetch object refers to a prior one"));
        }
        let (prior_group, prior_object) = self.prior.unwrap_or((0, 0));
        let group = if flags & GROUP_DELTA != 0 {
            let delta = reader.vi64()?;
            if first {
                delta
            } else if self.descending {
                prior_group
                    .checked_sub(delta)
                    .and_then(|group| group.checked_sub(1))
                    .ok_or(Error::Protocol("group ID below zero"))?
            } else {
                prior_group
                    .checked_add(delta)
                    .and_then(|group| group.checked_add(1))
                    .ok_or(Error::Protocol("group ID overflows"))?
            }
        } else {
            prior_group
        };
        if let Some(unknown) = end_of_range {
            let object = reader.vi64()?;
            self.prior = Some((group, object));
            let item = FetchItem::EndOfRange {
                group,
                object,
                unknown,
            };
            return Ok((item, reader.position()));
        }
        let prior_subgroup = || {
            self.last_object
                .and_then(|(subgroup, _)| subgroup)
                .ok_or(Error::Protocol("no prior subgroup to refer to"))
        };
        let subgroup = if flags & DATAGRAM != 0 {
            None
        } else {
            Some(match flags & SUBGROUP_MODE {
                0x00 => 0,
                0x01 => prior_subgroup()?,
                0x02 => prior_subgroup()?
                    .checked_add(1)
                    .ok_or(Error::Protocol("subgroup ID overflows"))?,
                _ => reader.vi64()?,
            })
        };
        let object = if flags & OBJECT_DELTA != 0 {
            let delta = reader.vi64()?;
            if flags & GROUP_DELTA != 0 {
                delta
            } else {
                prior_object
                    .checked_add(delta)
                    .ok_or(Error::Protocol("object ID overflows"))?
            }
        } else {
            prior_object
                .checked_add(1)
                .ok_or(Error::Protocol("object ID overflows"))?
        };
        let priority = if flags & PRIORITY != 0 {
            reader.u8()?
        } else {
            self.last_object
                .map(|(_, priority)| priority)
                .ok_or(Error::Protocol("no prior priority to refer to"))?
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
        let (group, object) = match item {
            FetchItem::Object(found) => (found.group, found.object),
            FetchItem::EndOfRange { group, object, .. } => (*group, *object),
        };
        // The Group ID Delta, if the group changes or this is the first.
        let group_delta = match self.prior {
            None => Some(group),
            Some((prior, _)) if prior == group => None,
            Some((prior, _)) if !self.descending && group > prior => Some(group - prior - 1),
            Some((prior, _)) if self.descending && group < prior => Some(prior - group - 1),
            Some(_) => return Err(Error::Protocol("groups out of the stream's order")),
        };
        let mut flags = 0;
        let mut fields = Vec::with_capacity(16);
        if let FetchItem::EndOfRange { unknown, .. } = item {
            // Both deltas are always present; the group must change.
            let Some(group_delta) = group_delta else {
                return Err(Error::Protocol("an end of range must change the group"));
            };
            flags = if *unknown {
                END_OF_UNKNOWN_RANGE
            } else {
                END_OF_NON_EXISTENT_RANGE
            };
            varint::put(out, flags);
            varint::put(out, group_delta);
            varint::put(out, object);
            self.prior = Some((group, object));
            return Ok(());
        }
        let FetchItem::Object(found) = item else {
            unreachable!("handled above");
        };
        if let Some(delta) = group_delta {
            flags |= GROUP_DELTA;
            varint::put(&mut fields, delta);
        }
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
        let prior_object = self.prior.map(|(_, object)| object);
        if group_delta.is_some() {
            flags |= OBJECT_DELTA;
            varint::put(&mut fields, object);
        } else {
            let prior = prior_object.unwrap_or(0);
            if object < prior {
                return Err(Error::Protocol("objects out of order in a group"));
            }
            // Without the delta the next ID is the prior one plus one,
            // which the highest ID does not have.
            if prior.checked_add(1) != Some(object) {
                flags |= OBJECT_DELTA;
                varint::put(&mut fields, object - prior);
            }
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
        self.prior = Some((group, object));
        self.last_object = Some((found.subgroup, found.priority));
        Ok(())
    }
}

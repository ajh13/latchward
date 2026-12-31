//! D19 exact ranges. No destination selector or credential is carried
//! in the request. The receiver supplies its own source and cursor pins.
use super::{Event, Fault};
use latchward_core::{Digest, canonical, hash};
use serde::{Deserialize, Serialize};

pub const MAX_ROWS: usize = 128;
pub const MAX_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Stream {
    pub owner: Digest,
    pub source: Digest,
    pub stream: Digest,
    pub generation: u32,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Tip {
    pub sequence: u32,
    pub head: Digest,
    pub floor: u32,
    pub epoch: u32,
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    pub tip: Tip,
    pub number: u32,
    pub checkpoint: Digest,
}
impl Cursor {
    pub fn genesis(stream: Stream) -> Result<Self, Fault> {
        if stream.generation == 0 {
            return Err(Fault::Scope);
        }
        let head = hash(&("audit-genesis-v1", stream)).map_err(|_| Fault::Encoding)?;
        Ok(Self {
            number: 0,
            checkpoint: head,
            tip: Tip {
                sequence: 0,
                head,
                floor: 1,
                epoch: 0,
            },
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    sequence: u32,
    previous: Digest,
    pub(super) event: Event,
    digest: Digest,
}
impl Row {
    pub fn link(stream: Stream, prior: Tip, event: Event) -> Result<Self, Fault> {
        event.encode()?;
        if stream.generation == 0 || event.floor < prior.floor || event.epoch < prior.epoch {
            return Err(Fault::Chain);
        }
        let sequence = prior.sequence.checked_add(1).ok_or(Fault::Chain)?;
        let previous = prior.head;
        let digest = hash(&("audit-link-v1", stream, sequence, previous, &event))
            .map_err(|_| Fault::Encoding)?;
        Ok(Self {
            sequence,
            previous,
            event,
            digest,
        })
    }
    pub fn tip(&self) -> Tip {
        Tip {
            sequence: self.sequence,
            head: self.digest,
            floor: self.event.floor,
            epoch: self.event.epoch,
        }
    }

    fn verify(&self, stream: Stream, prior: Tip) -> Result<Tip, Fault> {
        let expected = Self::link(stream, prior, self.event.clone())?;
        if self.sequence != expected.sequence
            || self.previous != expected.previous
            || self.digest != expected.digest
        {
            return Err(Fault::Chain);
        }
        Ok(expected.tip())
    }
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub protocol: u32,
    pub stream: Stream,
    pub before: Cursor,
    pub challenge: Digest,
    pub first: Option<u32>,
    pub through: Tip,
    pub body: Digest,
}

pub(super) fn body(rows: &[Row]) -> Result<Digest, Fault> {
    hash(&("audit-range-v1", rows)).map_err(|_| Fault::Encoding)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    pub(super) manifest: Manifest,
    pub(super) rows: Vec<Row>,
}
impl Batch {
    pub fn new(
        stream: Stream,
        before: Cursor,
        challenge: Digest,
        rows: Vec<Row>,
    ) -> Result<Self, Fault> {
        if rows.len() > MAX_ROWS {
            return Err(Fault::Size);
        }
        if stream.generation == 0
            || before.number == u32::MAX
            || (before.number == 0 && before != Cursor::genesis(stream)?)
        {
            return Err(Fault::Chain);
        }
        let mut through = before.tip;
        for row in &rows {
            through = row.verify(stream, through)?
        }
        let manifest = Manifest {
            protocol: 1,
            stream,
            before,
            challenge,
            first: rows.first().map(|r| r.sequence),
            through,
            body: body(&rows)?,
        };
        let batch = Self { manifest, rows };
        batch.encode()?;
        Ok(batch)
    }
    pub fn manifest(&self) -> Manifest {
        self.manifest
    }
    pub fn encode(&self) -> Result<Vec<u8>, Fault> {
        let bytes = canonical(self).map_err(|_| Fault::Encoding)?;
        if bytes.len() > MAX_BYTES {
            return Err(Fault::Size);
        }
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8], pinned: Stream, prior: Cursor) -> Result<Self, Fault> {
        if bytes.len() > MAX_BYTES {
            return Err(Fault::Size);
        }
        let received: Self = serde_json::from_slice(bytes).map_err(|_| Fault::Schema)?;
        if received.manifest.stream != pinned {
            return Err(Fault::Scope);
        }
        let checked = Self::new(pinned, prior, received.manifest.challenge, received.rows)?;
        if checked.manifest != received.manifest {
            return Err(Fault::Chain);
        }
        if checked.encode()? != bytes {
            return Err(Fault::Encoding);
        }
        Ok(checked)
    }
}

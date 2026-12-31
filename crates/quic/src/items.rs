//! What a packet has taken along, to know what has to leave again when it is lost.
use crate::sending::Part;
use crate::streams::StreamId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Item {
    Part(StreamId, Part),
    Reset(StreamId),
    Stop(StreamId),
    StreamWindow(StreamId),
    Window,
    /// How many streams there may be, both ways or one way.
    Count(bool),
    Crypto(Part),
    /// HANDSHAKE_DONE
    Done,
    /// The number of an id that we have given out.
    NewId(u64),
    /// The number of an id of the client that we no longer use.
    Retired(u64),
    /// A try whether datagrams of this size get through.
    Size(u16),
}

/// Most packets have one, and that one needs no memory of its own.
#[derive(Clone, Debug, Default)]
pub struct Items {
    first: Option<Item>,
    more: Vec<Item>,
}

impl Items {
    pub fn push(&mut self, item: Item) {
        if self.first.is_none() {
            self.first = Some(item);
        } else {
            self.more.push(item);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.first.is_none()
    }

    pub fn iter(&self) -> impl Iterator<Item = Item> + '_ {
        self.first.into_iter().chain(self.more.iter().copied())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_packet_under_way_is_small() {
        assert!(size_of::<Items>() <= 56);
    }
}

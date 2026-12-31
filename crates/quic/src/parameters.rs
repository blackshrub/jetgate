//! Transport parameters, RFC 9000 section 18: what each side tells the other in the handshake.
use crate::Error;
use crate::frame::MOST_STREAMS;
use crate::packet::ConnectionId;
use crate::varint;

const ORIGINAL_DESTINATION: u64 = 0x00;
const MAX_IDLE_TIMEOUT: u64 = 0x01;
const STATELESS_RESET_TOKEN: u64 = 0x02;
const MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
const MAX_DATA: u64 = 0x04;
const MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
const MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
const MAX_STREAM_DATA_UNI: u64 = 0x07;
const MAX_STREAMS_BIDI: u64 = 0x08;
const MAX_STREAMS_UNI: u64 = 0x09;
const MAX_ACK_DELAY: u64 = 0x0b;
const DISABLE_ACTIVE_MIGRATION: u64 = 0x0c;
const PREFERRED_ADDRESS: u64 = 0x0d;
const ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
const INITIAL_SOURCE: u64 = 0x0f;
const RETRY_SOURCE: u64 = 0x10;

/// What the other side of the sender may send before it hears more. "Local" streams are those that the sender itself opens.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Limits {
    pub data: u64,
    pub stream_data_bidi_local: u64,
    pub stream_data_bidi_remote: u64,
    pub stream_data_uni: u64,
    pub streams_bidi: u64,
    pub streams_uni: u64,
}

/// The parameters of a client, with the default for each one that it left out.
#[derive(Clone, Debug, PartialEq)]
pub struct Client {
    /// Has to be the source id in the head of its first packet, RFC 9000 section 7.3.
    pub initial_source: ConnectionId,
    /// In milliseconds. 0: the client sets no limit.
    pub max_idle_timeout: u64,
    /// At least 1200.
    pub max_udp_payload_size: u64,
    pub limits: Limits,
    /// At most 20: the delay in an ACK of the client is to be multiplied with 2 to the power of this.
    pub ack_delay_exponent: u32,
    /// In milliseconds, less than 16384.
    pub max_ack_delay: u64,
    pub disable_active_migration: bool,
    /// At least 2.
    pub active_connection_id_limit: u64,
}

impl Client {
    pub fn read(mut bytes: &[u8]) -> Result<Self, Error> {
        let mut client = Client {
            initial_source: ConnectionId::default(),
            max_idle_timeout: 0,
            max_udp_payload_size: 65527,
            limits: Limits::default(),
            ack_delay_exponent: 3,
            max_ack_delay: 25,
            disable_active_migration: false,
            active_connection_id_limit: 2,
        };
        let mut seen = 0u32;
        while !bytes.is_empty() {
            client.read_next(&mut bytes, &mut seen).ok_or(Error::TransportParameter)?;
        }
        if seen & 1 << INITIAL_SOURCE == 0 { Err(Error::TransportParameter) } else { Ok(client) }
    }

    fn read_next(&mut self, bytes: &mut &[u8], seen: &mut u32) -> Option<()> {
        let id = varint::read(bytes)?;
        let mut value = varint::read_bytes(bytes)?;
        // Twice the same unknown one goes unnoticed: to remember them all is not worth it.
        if id > RETRY_SOURCE {
            return Some(());
        }
        let bit = 1 << id;
        if *seen & bit != 0 {
            return None;
        }
        *seen |= bit;
        match id {
            ORIGINAL_DESTINATION | STATELESS_RESET_TOKEN | PREFERRED_ADDRESS | RETRY_SOURCE => return None,
            INITIAL_SOURCE => {
                self.initial_source = ConnectionId::new(value)?;
                return Some(());
            }
            DISABLE_ACTIVE_MIGRATION => {
                self.disable_active_migration = true;
                return value.is_empty().then_some(());
            }
            _ => {}
        }
        let number = varint::read(&mut value).filter(|_| value.is_empty())?;
        let (place, allowed) = match id {
            MAX_IDLE_TIMEOUT => (&mut self.max_idle_timeout, 0..=varint::MAX),
            MAX_UDP_PAYLOAD_SIZE => (&mut self.max_udp_payload_size, 1200..=varint::MAX),
            MAX_DATA => (&mut self.limits.data, 0..=varint::MAX),
            MAX_STREAM_DATA_BIDI_LOCAL => (&mut self.limits.stream_data_bidi_local, 0..=varint::MAX),
            MAX_STREAM_DATA_BIDI_REMOTE => (&mut self.limits.stream_data_bidi_remote, 0..=varint::MAX),
            MAX_STREAM_DATA_UNI => (&mut self.limits.stream_data_uni, 0..=varint::MAX),
            MAX_STREAMS_BIDI => (&mut self.limits.streams_bidi, 0..=MOST_STREAMS),
            MAX_STREAMS_UNI => (&mut self.limits.streams_uni, 0..=MOST_STREAMS),
            MAX_ACK_DELAY => (&mut self.max_ack_delay, 0..=(1 << 14) - 1),
            ACTIVE_CONNECTION_ID_LIMIT => (&mut self.active_connection_id_limit, 2..=varint::MAX),
            _ => {
                self.ack_delay_exponent = u32::try_from(number).ok().filter(|exponent| *exponent <= 20)?;
                return Some(());
            }
        };
        *place = Some(number).filter(|number| allowed.contains(number))?;
        Some(())
    }
}

/// Ours. The delay of our acknowledgements is the default, so it is not sent.
#[derive(Clone, Debug)]
pub struct Server<'a> {
    /// The destination id in the very first packet of the client, before a Retry if there was one.
    pub original_destination: ConnectionId,
    pub initial_source: ConnectionId,
    /// The source id of our Retry, if there was one.
    pub retry_source: Option<ConnectionId>,
    pub reset_token: [u8; 16],
    /// In milliseconds.
    pub max_idle_timeout: u64,
    pub max_udp_payload_size: u64,
    pub limits: Limits,
    pub active_connection_id_limit: u64,
    /// An id of the form 31 * N + 27 and any value, so that clients keep skipping what they do not know, section 18.1.
    pub reserved: (u64, &'a [u8]),
}

impl Server<'_> {
    pub fn write(&self, out: &mut Vec<u8>) {
        debug_assert!(self.reserved.0 % 31 == 27);
        let limits = &self.limits;
        write_bytes(ORIGINAL_DESTINATION, &self.original_destination, out);
        write_bytes(INITIAL_SOURCE, &self.initial_source, out);
        if let Some(id) = &self.retry_source {
            write_bytes(RETRY_SOURCE, id, out);
        }
        write_bytes(STATELESS_RESET_TOKEN, &self.reset_token, out);
        for (id, number) in [
            (MAX_IDLE_TIMEOUT, self.max_idle_timeout),
            (MAX_UDP_PAYLOAD_SIZE, self.max_udp_payload_size),
            (MAX_DATA, limits.data),
            (MAX_STREAM_DATA_BIDI_LOCAL, limits.stream_data_bidi_local),
            (MAX_STREAM_DATA_BIDI_REMOTE, limits.stream_data_bidi_remote),
            (MAX_STREAM_DATA_UNI, limits.stream_data_uni),
            (MAX_STREAMS_BIDI, limits.streams_bidi),
            (MAX_STREAMS_UNI, limits.streams_uni),
            (ACTIVE_CONNECTION_ID_LIMIT, self.active_connection_id_limit),
        ] {
            write_number(id, number, out);
        }
        write_bytes(self.reserved.0, self.reserved.1, out);
    }
}

fn write_bytes(id: u64, value: &[u8], out: &mut Vec<u8>) {
    varint::write(id, out);
    varint::write_bytes(value, out);
}

fn write_number(id: u64, value: u64, out: &mut Vec<u8>) {
    varint::write(id, out);
    varint::write(varint::size(value) as u64, out);
    varint::write(value, out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::varint::random::Random;

    /// The one that has to be there.
    fn source() -> Vec<u8> {
        vec![0x0f, 2, 0xab, 0xcd]
    }

    fn with(id: u64, value: &[u8]) -> Result<Client, Error> {
        let mut out = source();
        write_bytes(id, value, &mut out);
        Client::read(&out)
    }

    fn with_number(id: u64, value: u64) -> Result<Client, Error> {
        let mut out = Vec::new();
        varint::write(value, &mut out);
        with(id, &out)
    }

    #[test]
    fn defaults() {
        let client = Client::read(&source()).unwrap();
        assert_eq!(client.initial_source[..], [0xab, 0xcd]);
        assert_eq!((client.max_idle_timeout, client.max_udp_payload_size, client.limits), (0, 65527, Limits::default()));
        assert_eq!((client.ack_delay_exponent, client.max_ack_delay, client.active_connection_id_limit), (3, 25, 2));
        assert!(!client.disable_active_migration && with(0x0c, b"").unwrap().disable_active_migration);
        // Without a source id, and with an empty one.
        assert_eq!(Client::read(b""), Err(Error::TransportParameter));
        assert!(Client::read(&[0x0f, 0]).unwrap().initial_source.is_empty());
    }

    #[test]
    fn limits_of_the_values() {
        for (id, good, bad) in [
            (0x03, 1200, 1199),
            (0x08, 1 << 60, (1 << 60) + 1),
            (0x09, 1 << 60, (1 << 60) + 1),
            (0x0a, 20, 21),
            (0x0a, 0, 1 << 32),
            (0x0b, (1 << 14) - 1, 1 << 14),
            (0x0e, 2, 1),
        ] {
            assert!(with_number(id, good).is_ok(), "{id:#x}");
            assert_eq!(with_number(id, bad), Err(Error::TransportParameter), "{id:#x}");
        }
    }

    #[test]
    fn what_a_client_may_not_send() {
        let refused = Err(Error::TransportParameter);
        for (id, size) in [(0x00, 8), (0x02, 16), (0x0d, 61), (0x10, 8), (0x0c, 1), (0x04, 0)] {
            assert_eq!(with(id, &vec![0; size]), refused, "{id:#x}");
        }
        assert_eq!(with(0x0f, &[0xab, 0xcd]), refused);
        assert_eq!(Client::read(&[&[0x0f, 21][..], &[0; 21]].concat()), refused);
        // More bytes than the number needs, fewer than it needs, and more than there are.
        assert_eq!((with(0x04, &[1, 1]), with(0x04, &[0x40])), (refused.clone(), refused.clone()));
        assert_eq!(Client::read(&[0x0f, 0, 0x04, 2, 0x40]), refused);
        assert_eq!(Client::read(&[0x0f, 0, 0x04]), refused);
        let mut twice = source();
        (0..2).for_each(|_| write_number(MAX_DATA, 5, &mut twice));
        assert_eq!(Client::read(&twice), refused);
        // Unknown ones are skipped, whatever they hold.
        assert_eq!(with(27, &[0xff; 30]), Client::read(&source()));
        assert_eq!(with(varint::MAX, b""), Client::read(&source()));
    }

    #[test]
    fn any_order_and_any_choice() {
        let mut random = Random(9);
        for _ in 0..10_000 {
            let mut expected = Client::read(&source()).unwrap();
            let mut parts = vec![source()];
            for id in [1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 14, 27 + 31 * random.below(1000)] {
                if random.chance() {
                    continue;
                }
                let mut number = random.number();
                match id {
                    1 => expected.max_idle_timeout = number,
                    3 => {
                        number = number.max(1200);
                        expected.max_udp_payload_size = number;
                    }
                    4 => expected.limits.data = number,
                    5 => expected.limits.stream_data_bidi_local = number,
                    6 => expected.limits.stream_data_bidi_remote = number,
                    7 => expected.limits.stream_data_uni = number,
                    8 | 9 => {
                        number >>= 2;
                        *if id == 8 { &mut expected.limits.streams_bidi } else { &mut expected.limits.streams_uni } = number;
                    }
                    10 => {
                        number %= 21;
                        expected.ack_delay_exponent = number as u32;
                    }
                    11 => {
                        number %= 1 << 14;
                        expected.max_ack_delay = number;
                    }
                    14 => {
                        number = number.max(2);
                        expected.active_connection_id_limit = number;
                    }
                    _ => {}
                }
                let mut part = Vec::new();
                write_number(id, number, &mut part);
                parts.insert(random.below(parts.len() as u64 + 1) as usize, part);
            }
            let mut bytes = parts.concat();
            assert_eq!(Client::read(&bytes), Ok(expected));
            let at = random.below(bytes.len() as u64) as usize;
            bytes[at] = random.next() as u8;
            if let Ok(client) = Client::read(&bytes) {
                assert!(client.max_udp_payload_size >= 1200 && client.ack_delay_exponent <= 20 && client.max_ack_delay < 1 << 14);
                assert!(client.limits.streams_bidi <= MOST_STREAMS && client.active_connection_id_limit >= 2);
            }
        }
    }

    #[test]
    fn ours() {
        let id = |byte| ConnectionId::new(&[byte; 8]).unwrap();
        let limits = Limits {
            data: 1,
            stream_data_bidi_local: 2,
            stream_data_bidi_remote: 70,
            stream_data_uni: 4,
            streams_bidi: 100,
            streams_uni: 3,
        };
        let mut server = Server {
            original_destination: id(1),
            initial_source: id(2),
            retry_source: None,
            reset_token: [4; 16],
            max_idle_timeout: 30_000,
            max_udp_payload_size: 1472,
            limits,
            active_connection_id_limit: 4,
            reserved: (58, b"xyz"),
        };
        let mut out = Vec::new();
        server.write(&mut out);
        let numbers: &[u8] =
            &[1, 4, 0x80, 0, 0x75, 0x30, 3, 2, 0x45, 0xc0, 4, 1, 1, 5, 1, 2, 6, 2, 0x40, 70, 7, 1, 4, 8, 2, 0x40, 100, 9, 1, 3, 14, 1, 4];
        let start = [&[0, 8][..], &[1; 8], &[15, 8], &[2; 8]].concat();
        let end = [&[2, 16][..], &[4; 16], numbers, &[58, 3], b"xyz"].concat();
        assert_eq!(out, [&start[..], &end].concat());

        server.retry_source = Some(id(3));
        out.clear();
        server.write(&mut out);
        assert_eq!(out, [&start[..], &[16, 8], &[3; 8], &end].concat());
    }
}

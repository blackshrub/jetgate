//! Files are made here from a list of networks, and every answer is compared with a plain walk over the list.

mod made;

use countries::{Fact, Places};
use made::{Data::*, *};
use std::borrow::Cow;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

/// The first 3 are in files with countries, the first 10 in files with cities, the last 2 in files with networks.
const FACTS: [Fact; 12] = [
    Fact::Country,
    Fact::CountryName,
    Fact::Continent,
    Fact::Region,
    Fact::RegionName,
    Fact::City,
    Fact::Postcode,
    Fact::TimeZone,
    Fact::Latitude,
    Fact::Longitude,
    Fact::NetworkNumber,
    Fact::NetworkOwner,
];

/// Numbers by chance, the same ones in every run.
struct Dice(u64);

impl Dice {
    fn roll(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mixed = (self.0 ^ self.0 >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let mixed = (mixed ^ mixed >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ mixed >> 31
    }

    fn below(&mut self, end: usize) -> usize {
        (self.roll() % end as u64) as usize
    }

    /// One to eight numbers.
    fn some_below(&mut self, end: usize) -> Vec<usize> {
        (0..=self.below(8)).map(|_| self.below(end)).collect()
    }

    fn wide(&mut self) -> u128 {
        u128::from(self.roll()) << 64 | u128::from(self.roll())
    }
}

fn address(four: bool, bits: u128) -> IpAddr {
    if four { Ipv4Addr::from_bits((bits >> 96) as u32).into() } else { Ipv6Addr::from_bits(bits).into() }
}

/// Networks by chance. About every fourth one lies within another one.
fn networks(dice: &mut Dice, count: usize) -> Vec<Network> {
    let mut list: Vec<Network> = Vec::new();
    while list.len() < count {
        let four = dice.below(2) == 0;
        let width = if four { 32 } else { 128 };
        let (base, start) = match list.get(dice.below(count)) {
            Some(outer) if outer.four == four && outer.length < width => (outer.bits, outer.length),
            _ if four => (dice.wide(), 8),
            _ => (dice.wide() >> 3 | 1 << 125, 8),
        };
        let length = start + 1 + dice.below((width - start) as usize) as u32;
        let bits = (base & mask(start) | dice.wide() & !mask(start)) & mask(length);
        let network = Network { four, bits, length };
        if !list.contains(&network) {
            list.push(network);
        }
    }
    list
}

/// The first and the last address of every network, those beside it, one within, and others by chance.
fn addresses(dice: &mut Dice, list: &[Network]) -> Vec<(bool, u128)> {
    let mut asked = Vec::new();
    for &Network { four, bits, length } in list {
        let step = if four { 1 << 96 } else { 1 };
        let last = bits | !mask(length);
        asked.extend([bits, last, bits.wrapping_sub(step), last.wrapping_add(step)].map(|bits| (four, bits)));
        asked.extend([bits | dice.wide() & !mask(length), dice.wide(), dice.wide() >> 3 | 1 << 125].map(|bits| (four, bits)));
    }
    asked
}

/// The plain walk: the number of the longest network with this address.
fn longest(list: &[Network], four: bool, bits: u128) -> Option<usize> {
    let has = |network: &Network| network.four == four && (network.bits ^ bits) & mask(network.length) == 0;
    (0..list.len()).filter(|&number| has(&list[number])).max_by_key(|&number| list[number].length)
}

/// What is known about the network with this number. Some networks lack some facts.
fn wanted(number: usize, fact: Fact) -> Option<String> {
    let country = number % 40;
    Some(match fact {
        Fact::Country => format!("C{country}"),
        Fact::CountryName => format!("The country with the number {country}"),
        Fact::Continent => ["EU", "AS", "AF"][country % 3].into(),
        Fact::Region if !number.is_multiple_of(3) => format!("R{number}"),
        Fact::RegionName if !number.is_multiple_of(3) => format!("{number:0300}"),
        Fact::City if !number.is_multiple_of(4) => format!("Köln {}", number / 2),
        Fact::Postcode if !number.is_multiple_of(5) => format!("{number:05}"),
        Fact::TimeZone => "Europe/Berlin".into(),
        Fact::Latitude => (number as f64 / 7.0 - 40.0).to_string(),
        Fact::Longitude => (number as f64 / -3.0).to_string(),
        Fact::NetworkNumber => (number * 7_000_000).to_string(),
        Fact::NetworkOwner => format!("Network {number}"),
        _ => return None,
    })
}

/// The same as data, with values of every type and every form of a length between the facts.
fn told(number: usize) -> Data {
    let text = |fact| wanted(number, fact).map(Text);
    let double = |fact| wanted(number, fact).map(|text| Double(text.parse().unwrap()));
    let names = |fact| Some(map([("de", Some(Text("Name".into()))), ("en", text(fact))]));
    let regions = match text(Fact::Region) {
        Some(code) => {
            vec![map([("names", names(Fact::RegionName)), ("iso_code", Some(code))]), map([("iso_code", Some(Text("smaller".into())))])]
        }
        None => vec![],
    };
    let others = vec![Flag(true), List(vec![]), Signed(-7), Float(0.5), Whole(10, u128::MAX / 3), Whole(9, 1 << 40)];
    map([
        ("others", Some(List(others))),
        ("bytes", Some(Bytes(if number == 300 { 70_000 } else { number % 40 }))),
        ("continent", Some(map([("code", text(Fact::Continent))]))),
        ("country", Some(map([("names", names(Fact::CountryName)), ("iso_code", text(Fact::Country))]))),
        ("subdivisions", Some(List(regions))),
        ("city", Some(map([("names", names(Fact::City))]))),
        ("postal", Some(map([("code", text(Fact::Postcode))]))),
        (
            "location",
            Some(map([
                ("accuracy_radius", Some(Whole(5, 100))),
                ("latitude", double(Fact::Latitude)),
                ("longitude", double(Fact::Longitude)),
                ("time_zone", text(Fact::TimeZone)),
            ])),
        ),
        ("autonomous_system_number", wanted(number, Fact::NetworkNumber).map(|text| Whole(6, text.parse().unwrap()))),
        ("autonomous_system_organization", text(Fact::NetworkOwner)),
    ])
}

fn entries(list: &[Network]) -> Vec<(Network, Data)> {
    list.iter().enumerate().map(|(number, network)| (*network, told(number))).collect()
}

fn open(made: Made) -> Places {
    Places::read(made.bytes).unwrap_or_else(|wrong| panic!("{wrong}"))
}

fn text(places: &Places, address: IpAddr, fact: Fact) -> Option<String> {
    places.find(address)?.text(fact).map(Cow::into_owned)
}

/// Whether the file says about this address what is known about the network with this number.
fn compare(places: &Places, address: IpAddr, number: Option<usize>) {
    assert_eq!(places.find(address).is_some(), number.is_some(), "{address}");
    for fact in FACTS {
        assert_eq!(text(places, address, fact), number.and_then(|number| wanted(number, fact)), "{address}, {fact:?}");
    }
}

#[test]
fn the_longest_network_wins_in_every_form_of_a_file() {
    let mut dice = Dice(1);
    let list = networks(&mut dice, 600);
    let asked = addresses(&mut dice, &list);
    let entries = entries(&list);
    for (record, filler) in [(24, 0), (28, 18_000_000), (32, 18_000_000)] {
        for six in [true, false] {
            let places = open(make("Test", six, record, filler, &entries));
            let mut found = 0;
            for &(four, bits) in &asked {
                let number = longest(&list, four, bits).filter(|_| six || four);
                found += usize::from(number.is_some());
                compare(&places, address(four, bits), number);
                if let IpAddr::V4(address) = address(four, bits) {
                    compare(&places, address.to_ipv6_mapped().into(), number);
                }
            }
            assert!((asked.len() / 5..asked.len() * 4 / 5).contains(&found), "{found} of {}", asked.len());
        }
    }
}

#[test]
fn ipv4_addresses_in_a_file_that_ends_before_them() {
    let one = "192.0.2.1".parse().unwrap();
    let file = |bits, length| open(make("Test", true, 24, 0, &entries(&[Network { four: false, bits, length }])));
    compare(&file(0, 8), one, Some(0));
    compare(&file(0, 96), one, Some(0));
    compare(&file(1 << 125, 3), one, None);
}

/// A file with networks such as 1.0.0.0/8, 2.0.0.0/8 and so on.
fn own(values: Vec<Data>) -> Made {
    let network = |first: u128| Network { four: true, bits: first << 120, length: 8 };
    let entries: Vec<_> = (1..).map(network).zip(values).collect();
    make("Test", false, 24, 0, &entries)
}

#[test]
fn numbers_become_texts() {
    let places = open(own(vec![Map(vec![
        ("location", Map(vec![("latitude", Float(-1.5)), ("longitude", Signed(-7)), ("time_zone", Whole(10, u128::MAX))])),
        ("postal", Map(vec![("code", Whole(9, 10_115))])),
        ("city", Map(vec![("names", Map(vec![("en", Flag(true))]))])),
        ("autonomous_system_number", Whole(5, 0)),
    ])]));
    let said = |fact| text(&places, "1.2.3.4".parse().unwrap(), fact);
    assert_eq!(said(Fact::Latitude).as_deref(), Some("-1.5"));
    assert_eq!(said(Fact::Longitude).as_deref(), Some("-7"));
    assert_eq!(said(Fact::TimeZone), Some(u128::MAX.to_string()));
    assert_eq!(said(Fact::Postcode).as_deref(), Some("10115"));
    assert_eq!(said(Fact::City), None);
    assert_eq!(said(Fact::NetworkNumber).as_deref(), Some("0"));
}

#[test]
fn a_question_has_an_end() {
    let country = |code| Map(vec![("country", Map(vec![("iso_code", code)]))]);
    let behind = |count| {
        let list = List((0..count).map(|_| Flag(false)).collect());
        Map(vec![("list", list), ("country", Map(vec![("iso_code", Text("DE".into()))]))])
    };
    let made = own(vec![
        Text("DE".into()),
        Pointer(0),
        country(Pointer(0)),
        // A pointer to a pointer.
        country(Pointer(3)),
        // A country that leads back to its own beginning.
        Map(vec![("country", Pointer(0))]),
        behind(1_000),
        behind(5_000),
    ]);
    assert_eq!(made.places[..2], [0, 3]);
    let places = open(made);
    let said = |first| text(&places, Ipv4Addr::new(first, 0, 0, 1).into(), Fact::Country);
    assert_eq!([3, 4, 5, 6, 7].map(said), [Some("DE".into()), None, None, Some("DE".into()), None]);
}

#[test]
fn the_kind_says_what_a_file_has() {
    for (kind, known) in [
        ("GeoLite2-Country", &FACTS[..3]),
        ("DBIP-City-Lite", &FACTS[..10]),
        ("DBIP-ASN-Lite (compat=GeoLite2-ASN)", &FACTS[10..]),
        ("Own", &FACTS[..]),
    ] {
        let places = open(make(kind, true, 28, 0, &[]));
        assert_eq!((places.kind(), places.made()), (kind, 1_766_000_000));
        assert_eq!(FACTS.into_iter().filter(|fact| places.has(*fact)).collect::<Vec<_>>(), known, "{kind}");
    }
}

#[test]
fn it_says_what_is_wrong_with_a_file() {
    let made = make("Test", true, 24, 0, &entries(&networks(&mut Dice(3), 20)));
    let size = made.bytes.len();
    // The number stands two bytes behind its name.
    let changed = |name: &str, behind: usize, to: u8| {
        let mut bytes = made.bytes.clone();
        let at = bytes.windows(name.len()).rposition(|part| part == name.as_bytes()).unwrap();
        bytes[at + name.len() - 1 + behind] = to;
        bytes
    };
    let other = "it is not a file in the format \".mmdb\", or its end is missing";
    let lost = "it is damaged (a part of it is missing): download it again";
    for (bytes, said) in [
        (vec![], other),
        (b"192.0.2.0/24 DE\n".to_vec(), other),
        (made.bytes[..size - 300].to_vec(), other),
        (b"\x1f\x8b\x08\x00 and so on".to_vec(), "it is still packed: unpack it with \"gunzip\" first"),
        ([&made.bytes[..500], &made.bytes[600..]].concat(), lost),
        (changed("node_count", 2, 255), lost),
        (changed("binary_format_major_version", 2, 3), "it is written in version 3 of the format, and only version 2 can be read"),
        (changed("record_size", 2, 26), "it is damaged (\"record_size\" is 26): download it again"),
        (changed("ip_version", 2, 5), "it is damaged (\"ip_version\" is 5): download it again"),
        (changed("build_epoch", 0, b'x'), "it is damaged (\"build_epoch\" is missing): download it again"),
        (changed("database_type", 0, b'x'), "it is damaged (\"database_type\" is missing): download it again"),
    ] {
        assert_eq!(Places::read(bytes).err().as_deref(), Some(said));
    }
}

/// Asks again when it was slow, because another program may have held this one up.
fn within_milliseconds(question: impl Fn()) {
    let is_slow = |_| {
        let start = Instant::now();
        question();
        start.elapsed() > Duration::from_millis(5)
    };
    assert!(!(0..5).all(is_slow));
}

#[test]
fn damaged_files_do_no_harm() {
    let mut dice = Dice(2);
    let list = networks(&mut dice, 40);
    let files = [24, 28, 32].map(|record| make("Test", true, record, 0, &entries(&list)));
    let asked: Vec<IpAddr> = list.iter().step_by(4).map(|network| address(network.four, network.bits)).collect();
    let (rounds, mut opened) = (11_000, 0);
    for round in 0..rounds {
        let Made { bytes, node, data, heads, .. } = &files[round % 3];
        let mut bytes = bytes.clone();
        let size = bytes.len();
        // Which bytes get another value by chance.
        let changed: Vec<usize> = match round % 11 {
            // Cut off, or a part is lost.
            0 => {
                bytes.truncate(dice.below(size));
                vec![]
            }
            1 => {
                let from = dice.below(size);
                bytes.drain(from..from + dice.below(size - from));
                vec![]
            }
            // Nodes in the place of others, so that some lead in a circle.
            2 => {
                let nodes = (data.start - 16) / node;
                for _ in 0..20 {
                    let (from, to) = (dice.below(nodes) * node, dice.below(nodes) * node);
                    bytes.copy_within(from..from + node, to);
                }
                vec![]
            }
            3 => dice.some_below(size),
            4 => dice.some_below(data.start - 16),
            // Types, lengths and pointers, or the byte behind them.
            5 => dice.some_below(heads.len()).into_iter().map(|head| data.start + heads[head]).collect(),
            6 => dice.some_below(heads.len()).into_iter().map(|head| data.start + heads[head] + 1).collect(),
            // What the file says about itself.
            7 => dice.some_below(size - data.end).into_iter().map(|at| data.end + at).collect(),
            8 => (data.end + 14..size).collect(),
            9 => data.clone().collect(),
            _ => (0..size).collect(),
        };
        for at in changed {
            bytes[at] = dice.roll() as u8;
        }
        within_milliseconds(|| {
            let Ok(places) = Places::read(bytes.clone()) else { return };
            for place in asked.iter().filter_map(|address| places.find(*address)) {
                for fact in FACTS {
                    black_box(place.text(fact));
                }
            }
        });
        opened += usize::from(Places::read(bytes).is_ok());
    }
    assert!((rounds / 3..rounds * 3 / 4).contains(&opened), "{opened} of {rounds} could be opened");
}

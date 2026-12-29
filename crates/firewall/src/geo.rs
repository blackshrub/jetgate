//! Local address lookups for GeoIP City and GeoIP2. No resolver or network access.
use countries::{Fact, Places};
use std::net::IpAddr;

type Fields = Vec<(&'static str, String)>;

pub(crate) enum Geo {
    Modern(Places),
    City { bytes: Vec<u8>, nodes: usize, six: bool, metro: bool },
}

impl Geo {
    pub(crate) fn new(mut bytes: Vec<u8>) -> Result<Self, String> {
        // A legacy City file ends with a marker, the database type and the tree size.
        let at = bytes.len().saturating_sub(7);
        let [255, 255, 255, kind @ (2 | 6 | 30 | 31), count @ ..] = &bytes[at..] else {
            return Places::read(bytes).map(Self::Modern);
        };
        let bad = "the GeoIP City tree is damaged. Replace the database and reload the rules";
        let nodes = number(count).ok_or(bad)?;
        let six = matches!(kind, 30 | 31);
        let metro = matches!(kind, 2 | 30);
        bytes.truncate(at);
        let tree = bytes.get(..nodes * 6).filter(|t| !t.is_empty()).ok_or(bad)?;
        for edge in tree.chunks_exact(3) {
            let pointer = number(edge).ok_or(bad)?;
            if pointer > nodes && nodes * 5 + pointer + 10 > bytes.len() {
                return Err(bad.into());
            }
        }
        Ok(Self::City { bytes, nodes, six, metro })
    }

    pub(crate) fn lookup(&self, ip: IpAddr) -> Fields {
        match self {
            Self::Modern(db) => db.find(ip).map(modern).unwrap_or_default(),
            Self::City { bytes, nodes, six, metro } => city(bytes, *nodes, *six, *metro, ip).unwrap_or_default(),
        }
    }
}

fn modern(place: countries::Place<'_>) -> Fields {
    use Fact::*;
    let mut out = Vec::new();
    for (field, fact) in [
        ("COUNTRY_CODE", Country),
        ("COUNTRY_NAME", CountryName),
        ("COUNTRY_CONTINENT", Continent),
        ("REGION", RegionName),
        ("CITY", City),
        ("POSTAL_CODE", Postcode),
        ("LATITUDE", Latitude),
        ("LONGITUDE", Longitude),
    ] {
        let Some(value) = place.text(fact).filter(|v| !v.is_empty() && v.len() <= 1024) else { continue };
        let text = match fact {
            Latitude | Longitude => {
                let Some(n) = value.parse::<f64>().ok().filter(|v| v.is_finite()) else { continue };
                format!("{n:.6}")
            }
            Continent => match value.as_ref() {
                "AF" => "Africa",
                "AN" => "Antarctica",
                "AS" => "Asia",
                "EU" => "Europe",
                "NA" => "North America",
                "OC" => "Oceania",
                "SA" => "South America",
                code => code,
            }
            .to_owned(),
            _ => value.into_owned(),
        };
        out.push((field, text));
    }
    out
}

/// Legacy pointers and coordinates are unsigned 24-bit integers in little-endian order.
fn number(bytes: &[u8]) -> Option<usize> {
    let [a, b, c] = *bytes.first_chunk::<3>()?;
    Some(u32::from_le_bytes([a, b, c, 0]) as usize)
}

fn field(record: &mut &[u8]) -> Option<String> {
    let n = record.iter().take(256).position(|b| *b == 0)?;
    let value = record[..n].iter().copied().map(char::from).collect();
    *record = &record[n + 1..];
    Some(value)
}

fn city(bytes: &[u8], nodes: usize, six: bool, metro: bool, ip: IpAddr) -> Option<Fields> {
    let (bits, width) = match (six, ip.to_canonical()) {
        (false, IpAddr::V4(a)) => (u128::from(a.to_bits()), 32),
        (true, IpAddr::V6(a)) => (a.to_bits(), 128),
        _ => return None,
    };
    let mut node = 0;
    for i in (0..width).rev() {
        let side = ((bits >> i) & 1) as usize;
        node = number(bytes.get(node * 6 + side * 3..)?)?;
        if node >= nodes {
            break;
        }
    }
    // The first data byte is reserved for a miss. The other offsets include the number of nodes.
    let offset = node.checked_sub(nodes + 1)?;
    let mut record = bytes.get(nodes * 6 + 1 + offset..)?;
    let (&id, data) = record.split_first()?;
    record = data;
    let mut country = COUNTRIES[usize::from(id)].splitn(4, ' ');
    let code = country.next()?;
    let mut out = vec![
        ("COUNTRY_CODE", code.to_owned()),
        ("COUNTRY_CODE3", country.next()?.to_owned()),
        ("COUNTRY_CONTINENT", country.next()?.to_owned()),
        ("COUNTRY_NAME", country.next()?.to_owned()),
    ];
    for key in ["REGION", "CITY", "POSTAL_CODE"] {
        let mut value = field(&mut record)?;
        if key == "REGION"
            && let Some(name) = region(code, &value)
        {
            value = name.to_owned();
        }
        if !value.is_empty() {
            out.push((key, value));
        }
    }
    for (key, limit) in [("LATITUDE", 90.0), ("LONGITUDE", 180.0)] {
        // GeoIP City returns these two numbers at single precision.
        let n = (number(record)? as f64 / 10000.0 - 180.0) as f32;
        if n.abs() > limit {
            return None;
        }
        if n != 0.0 {
            out.push((key, format!("{n:.6}")));
        }
        record = record.get(3..)?;
    }
    if metro && code == "US" {
        let n = number(record)?;
        for (key, v) in [("DMA_CODE", n / 1000), ("AREA_CODE", n % 1000)] {
            if v != 0 {
                out.push((key, v.to_string()));
            }
        }
    }
    Some(out)
}

/// Two-letter state and province codes. Keep the original region value when its name is unknown.
fn region(country: &str, code: &str) -> Option<&'static str> {
    Some(match (country, code) {
        ("CA", "AB") => "Alberta",
        ("CA", "BC") => "British Columbia",
        ("CA", "MB") => "Manitoba",
        ("CA", "NB") => "New Brunswick",
        ("CA", "NL") => "Newfoundland and Labrador",
        ("CA", "NS") => "Nova Scotia",
        ("CA", "NT") => "Northwest Territories",
        ("CA", "NU") => "Nunavut",
        ("CA", "ON") => "Ontario",
        ("CA", "PE") => "Prince Edward Island",
        ("CA", "QC") => "Quebec",
        ("CA", "SK") => "Saskatchewan",
        ("CA", "YT") => "Yukon",
        ("US", "AK") => "Alaska",
        ("US", "AL") => "Alabama",
        ("US", "AR") => "Arkansas",
        ("US", "AS") => "American Samoa",
        ("US", "AZ") => "Arizona",
        ("US", "CA") => "California",
        ("US", "CO") => "Colorado",
        ("US", "CT") => "Connecticut",
        ("US", "DC") => "District of Columbia",
        ("US", "DE") => "Delaware",
        ("US", "FL") => "Florida",
        ("US", "GA") => "Georgia",
        ("US", "GU") => "Guam",
        ("US", "HI") => "Hawaii",
        ("US", "IA") => "Iowa",
        ("US", "ID") => "Idaho",
        ("US", "IL") => "Illinois",
        ("US", "IN") => "Indiana",
        ("US", "KS") => "Kansas",
        ("US", "KY") => "Kentucky",
        ("US", "LA") => "Louisiana",
        ("US", "MA") => "Massachusetts",
        ("US", "MD") => "Maryland",
        ("US", "ME") => "Maine",
        ("US", "MI") => "Michigan",
        ("US", "MN") => "Minnesota",
        ("US", "MO") => "Missouri",
        ("US", "MP") => "Northern Mariana Islands",
        ("US", "MS") => "Mississippi",
        ("US", "MT") => "Montana",
        ("US", "NC") => "North Carolina",
        ("US", "ND") => "North Dakota",
        ("US", "NE") => "Nebraska",
        ("US", "NH") => "New Hampshire",
        ("US", "NJ") => "New Jersey",
        ("US", "NM") => "New Mexico",
        ("US", "NV") => "Nevada",
        ("US", "NY") => "New York",
        ("US", "OH") => "Ohio",
        ("US", "OK") => "Oklahoma",
        ("US", "OR") => "Oregon",
        ("US", "PA") => "Pennsylvania",
        ("US", "PR") => "Puerto Rico",
        ("US", "RI") => "Rhode Island",
        ("US", "SC") => "South Carolina",
        ("US", "SD") => "South Dakota",
        ("US", "TN") => "Tennessee",
        ("US", "TX") => "Texas",
        ("US", "UM") => "United States Minor Outlying Islands",
        ("US", "UT") => "Utah",
        ("US", "VA") => "Virginia",
        ("US", "VI") => "Virgin Islands, U.S.",
        ("US", "VT") => "Vermont",
        ("US", "WA") => "Washington",
        ("US", "WI") => "Wisconsin",
        ("US", "WV") => "West Virginia",
        ("US", "WY") => "Wyoming",
        _ => return None,
    })
}

/// ISO 3166-1 codes and names in GeoIP City country-number order, including its special network codes.
const COUNTRIES: [&str; 256] = [
    "-- -- -- N/A",
    "AP AP AS Asia/Pacific Region",
    "EU EU EU Europe",
    "AD AND EU Andorra",
    "AE ARE AS United Arab Emirates",
    "AF AFG AS Afghanistan",
    "AG ATG NA Antigua and Barbuda",
    "AI AIA NA Anguilla",
    "AL ALB EU Albania",
    "AM ARM AS Armenia",
    "CW CUW NA Curaçao",
    "AO AGO AF Angola",
    "AQ ATA AN Antarctica",
    "AR ARG SA Argentina",
    "AS ASM OC American Samoa",
    "AT AUT EU Austria",
    "AU AUS OC Australia",
    "AW ABW NA Aruba",
    "AZ AZE AS Azerbaijan",
    "BA BIH EU Bosnia and Herzegovina",
    "BB BRB NA Barbados",
    "BD BGD AS Bangladesh",
    "BE BEL EU Belgium",
    "BF BFA AF Burkina Faso",
    "BG BGR EU Bulgaria",
    "BH BHR AS Bahrain",
    "BI BDI AF Burundi",
    "BJ BEN AF Benin",
    "BM BMU NA Bermuda",
    "BN BRN AS Brunei Darussalam",
    "BO BOL SA Bolivia, Plurinational State of",
    "BR BRA SA Brazil",
    "BS BHS NA Bahamas",
    "BT BTN AS Bhutan",
    "BV BVT AN Bouvet Island",
    "BW BWA AF Botswana",
    "BY BLR EU Belarus",
    "BZ BLZ NA Belize",
    "CA CAN NA Canada",
    "CC CCK AS Cocos (Keeling) Islands",
    "CD COD AF Congo, The Democratic Republic of the",
    "CF CAF AF Central African Republic",
    "CG COG AF Congo",
    "CH CHE EU Switzerland",
    "CI CIV AF Côte d'Ivoire",
    "CK COK OC Cook Islands",
    "CL CHL SA Chile",
    "CM CMR AF Cameroon",
    "CN CHN AS China",
    "CO COL SA Colombia",
    "CR CRI NA Costa Rica",
    "CU CUB NA Cuba",
    "CV CPV AF Cabo Verde",
    "CX CXR AS Christmas Island",
    "CY CYP AS Cyprus",
    "CZ CZE EU Czechia",
    "DE DEU EU Germany",
    "DJ DJI AF Djibouti",
    "DK DNK EU Denmark",
    "DM DMA NA Dominica",
    "DO DOM NA Dominican Republic",
    "DZ DZA AF Algeria",
    "EC ECU SA Ecuador",
    "EE EST EU Estonia",
    "EG EGY AF Egypt",
    "EH ESH AF Western Sahara",
    "ER ERI AF Eritrea",
    "ES ESP EU Spain",
    "ET ETH AF Ethiopia",
    "FI FIN EU Finland",
    "FJ FJI OC Fiji",
    "FK FLK SA Falkland Islands (Malvinas)",
    "FM FSM OC Micronesia, Federated States of",
    "FO FRO EU Faroe Islands",
    "FR FRA EU France",
    "SX SXM NA Sint Maarten (Dutch part)",
    "GA GAB AF Gabon",
    "GB GBR EU United Kingdom",
    "GD GRD NA Grenada",
    "GE GEO AS Georgia",
    "GF GUF SA French Guiana",
    "GH GHA AF Ghana",
    "GI GIB EU Gibraltar",
    "GL GRL NA Greenland",
    "GM GMB AF Gambia",
    "GN GIN AF Guinea",
    "GP GLP NA Guadeloupe",
    "GQ GNQ AF Equatorial Guinea",
    "GR GRC EU Greece",
    "GS SGS AN South Georgia and the South Sandwich Islands",
    "GT GTM NA Guatemala",
    "GU GUM OC Guam",
    "GW GNB AF Guinea-Bissau",
    "GY GUY SA Guyana",
    "HK HKG AS Hong Kong",
    "HM HMD AN Heard Island and McDonald Islands",
    "HN HND NA Honduras",
    "HR HRV EU Croatia",
    "HT HTI NA Haiti",
    "HU HUN EU Hungary",
    "ID IDN AS Indonesia",
    "IE IRL EU Ireland",
    "IL ISR AS Israel",
    "IN IND AS India",
    "IO IOT AS British Indian Ocean Territory",
    "IQ IRQ AS Iraq",
    "IR IRN AS Iran, Islamic Republic of",
    "IS ISL EU Iceland",
    "IT ITA EU Italy",
    "JM JAM NA Jamaica",
    "JO JOR AS Jordan",
    "JP JPN AS Japan",
    "KE KEN AF Kenya",
    "KG KGZ AS Kyrgyzstan",
    "KH KHM AS Cambodia",
    "KI KIR OC Kiribati",
    "KM COM AF Comoros",
    "KN KNA NA Saint Kitts and Nevis",
    "KP PRK AS Korea, Democratic People's Republic of",
    "KR KOR AS Korea, Republic of",
    "KW KWT AS Kuwait",
    "KY CYM NA Cayman Islands",
    "KZ KAZ AS Kazakhstan",
    "LA LAO AS Lao People's Democratic Republic",
    "LB LBN AS Lebanon",
    "LC LCA NA Saint Lucia",
    "LI LIE EU Liechtenstein",
    "LK LKA AS Sri Lanka",
    "LR LBR AF Liberia",
    "LS LSO AF Lesotho",
    "LT LTU EU Lithuania",
    "LU LUX EU Luxembourg",
    "LV LVA EU Latvia",
    "LY LBY AF Libya",
    "MA MAR AF Morocco",
    "MC MCO EU Monaco",
    "MD MDA EU Moldova, Republic of",
    "MG MDG AF Madagascar",
    "MH MHL OC Marshall Islands",
    "MK MKD EU North Macedonia",
    "ML MLI AF Mali",
    "MM MMR AS Myanmar",
    "MN MNG AS Mongolia",
    "MO MAC AS Macao",
    "MP MNP OC Northern Mariana Islands",
    "MQ MTQ NA Martinique",
    "MR MRT AF Mauritania",
    "MS MSR NA Montserrat",
    "MT MLT EU Malta",
    "MU MUS AF Mauritius",
    "MV MDV AS Maldives",
    "MW MWI AF Malawi",
    "MX MEX NA Mexico",
    "MY MYS AS Malaysia",
    "MZ MOZ AF Mozambique",
    "NA NAM AF Namibia",
    "NC NCL OC New Caledonia",
    "NE NER AF Niger",
    "NF NFK OC Norfolk Island",
    "NG NGA AF Nigeria",
    "NI NIC NA Nicaragua",
    "NL NLD EU Netherlands",
    "NO NOR EU Norway",
    "NP NPL AS Nepal",
    "NR NRU OC Nauru",
    "NU NIU OC Niue",
    "NZ NZL OC New Zealand",
    "OM OMN AS Oman",
    "PA PAN NA Panama",
    "PE PER SA Peru",
    "PF PYF OC French Polynesia",
    "PG PNG OC Papua New Guinea",
    "PH PHL AS Philippines",
    "PK PAK AS Pakistan",
    "PL POL EU Poland",
    "PM SPM NA Saint Pierre and Miquelon",
    "PN PCN OC Pitcairn",
    "PR PRI NA Puerto Rico",
    "PS PSE AS Palestine, State of",
    "PT PRT EU Portugal",
    "PW PLW OC Palau",
    "PY PRY SA Paraguay",
    "QA QAT AS Qatar",
    "RE REU AF Réunion",
    "RO ROU EU Romania",
    "RU RUS EU Russian Federation",
    "RW RWA AF Rwanda",
    "SA SAU AS Saudi Arabia",
    "SB SLB OC Solomon Islands",
    "SC SYC AF Seychelles",
    "SD SDN AF Sudan",
    "SE SWE EU Sweden",
    "SG SGP AS Singapore",
    "SH SHN AF Saint Helena, Ascension and Tristan da Cunha",
    "SI SVN EU Slovenia",
    "SJ SJM EU Svalbard and Jan Mayen",
    "SK SVK EU Slovakia",
    "SL SLE AF Sierra Leone",
    "SM SMR EU San Marino",
    "SN SEN AF Senegal",
    "SO SOM AF Somalia",
    "SR SUR SA Suriname",
    "ST STP AF Sao Tome and Principe",
    "SV SLV NA El Salvador",
    "SY SYR AS Syrian Arab Republic",
    "SZ SWZ AF Eswatini",
    "TC TCA NA Turks and Caicos Islands",
    "TD TCD AF Chad",
    "TF ATF AN French Southern Territories",
    "TG TGO AF Togo",
    "TH THA AS Thailand",
    "TJ TJK AS Tajikistan",
    "TK TKL OC Tokelau",
    "TM TKM AS Turkmenistan",
    "TN TUN AF Tunisia",
    "TO TON OC Tonga",
    "TL TLS AS Timor-Leste",
    "TR TUR EU Türkiye",
    "TT TTO NA Trinidad and Tobago",
    "TV TUV OC Tuvalu",
    "TW TWN AS Taiwan, Province of China",
    "TZ TZA AF Tanzania, United Republic of",
    "UA UKR EU Ukraine",
    "UG UGA AF Uganda",
    "UM UMI OC United States Minor Outlying Islands",
    "US USA NA United States",
    "UY URY SA Uruguay",
    "UZ UZB AS Uzbekistan",
    "VA VAT EU Holy See (Vatican City State)",
    "VC VCT NA Saint Vincent and the Grenadines",
    "VE VEN SA Venezuela, Bolivarian Republic of",
    "VG VGB NA Virgin Islands, British",
    "VI VIR NA Virgin Islands, U.S.",
    "VN VNM AS Viet Nam",
    "VU VUT OC Vanuatu",
    "WF WLF OC Wallis and Futuna",
    "WS WSM OC Samoa",
    "YE YEM AS Yemen",
    "YT MYT AF Mayotte",
    "RS SRB EU Serbia",
    "ZA ZAF AF South Africa",
    "ZM ZMB AF Zambia",
    "ME MNE EU Montenegro",
    "ZW ZWE AF Zimbabwe",
    "A1 A1 -- Anonymous Proxy",
    "A2 A2 -- Satellite Provider",
    "O1 O1 -- Other",
    "AX ALA EU Åland Islands",
    "GG GGY EU Guernsey",
    "IM IMN EU Isle of Man",
    "JE JEY EU Jersey",
    "BL BLM NA Saint Barthélemy",
    "MF MAF NA Saint Martin (French part)",
    "BQ BES NA Bonaire, Sint Eustatius and Saba",
    "SS SSD AF South Sudan",
    "O1 O1 -- Other",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn city_records_need_a_valid_pointer_and_complete_coordinates() {
        let bytes = b"\x02\0\0\x01\0\0\0\x3a--\0Town\0\0\x80\x77\x1b\x80\x77\x1b\xff\xff\xff\x02\x01\0\0";
        let db = Geo::new(bytes.to_vec()).unwrap();
        let hit = db.lookup("1.1.1.1".parse().unwrap());
        assert!(hit.contains(&("REGION", "--".into())));
        assert!(hit.contains(&("CITY", "Town".into())));
        assert!(db.lookup("200.1.1.1".parse().unwrap()).is_empty());
        assert!(db.lookup("::1".parse().unwrap()).is_empty());
        let mut damaged = bytes.to_vec();
        damaged[0] = 255;
        assert!(Geo::new(damaged).is_err());
        let mut damaged = bytes.to_vec();
        damaged[8..17].fill(b'a');
        assert!(Geo::new(damaged).unwrap().lookup("1.1.1.1".parse().unwrap()).is_empty());
    }

    #[test]
    fn fields_checked_in_the_modsecurity_debug_log() {
        let Some(dir) = std::env::var_os("MODSECURITY_DIR") else { return };
        let cases = std::path::Path::new(&dir).join("test/test-cases");
        let tests: serde_json::Value = serde_json::from_slice(&std::fs::read(cases.join("regression/variable-GEO.json")).unwrap()).unwrap();
        for test in tests.as_array().unwrap() {
            let Some(log) = test["expected"]["debug_log"].as_str() else { continue };
            let expected = log.split('"').nth(1).unwrap();
            let key = log.split_once("GEO:").unwrap().1.split(['\\', ')']).next().unwrap();
            let file = test["rules"].as_array().unwrap().iter().find_map(|r| r.as_str()?.strip_prefix("SecGeoLookupDb ")).unwrap();
            let db = Geo::new(std::fs::read(cases.parent().unwrap().join(file)).unwrap()).unwrap();
            let ip = test["client"]["ip"].as_str().unwrap().parse().unwrap();
            let fields = db.lookup(ip);
            assert_eq!(fields.iter().find(|f| f.0 == key).map(|v| v.1.as_str()), Some(expected), "{ip} {key}");
        }
    }
}

//! HTTPS records (RFC 9460), parsed strictly: a malformed record makes the
//! whole set unusable, as section 2.2 requires, and is never repaired.

const MANDATORY: u16 = 0;
const ALPN: u16 = 1;
const NO_DEFAULT_ALPN: u16 = 2;
const PORT: u16 = 3;
const IPV4HINT: u16 = 4;
const ECH: u16 = 5;
const IPV6HINT: u16 = 6;
/// The keys this parser understands, for `mandatory`.
const KNOWN: [u16; 7] = [
    MANDATORY,
    ALPN,
    NO_DEFAULT_ALPN,
    PORT,
    IPV4HINT,
    ECH,
    IPV6HINT,
];

const MAX_NAME: usize = 255;
const MAX_LABEL: u8 = 63;

/// A usable `ServiceMode` record.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Service {
    /// Where to connect, the owner name for `.`.
    pub(super) target: String,
    /// An `ECHConfigList`, its length prefix included.
    pub(super) ech: Option<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Choice {
    Alias(String),
    Service(Service),
    None,
}

#[derive(Debug)]
struct Record {
    priority: u16,
    /// Empty for the root name, `.`.
    target: String,
    usable: bool,
    port: Option<u16>,
    ech: Option<Vec<u8>>,
}

/// The record to use for `owner` on `port`: an alias to follow, or the
/// best-priority usable service, preferring one with an ECH config. Aliases
/// win over services (RFC 9460, section 2.4.2), and an alias to `.` means
/// there is no service.
pub(super) fn select(rdata: &[Vec<u8>], owner: &str, port: u16) -> Choice {
    let Some(records) = rdata.iter().map(|r| parse(r)).collect::<Option<Vec<_>>>() else {
        return Choice::None;
    };
    if let Some(alias) = records.iter().find(|r| r.priority == 0) {
        return if alias.target.is_empty() {
            Choice::None
        } else {
            Choice::Alias(alias.target.clone())
        };
    }
    let best = |with_ech: bool| {
        records
            .iter()
            .filter(|r| r.usable && r.port.is_none_or(|p| p == port))
            .filter(|r| !with_ech || r.ech.is_some())
            .min_by_key(|r| r.priority)
    };
    best(true)
        .or_else(|| best(false))
        .map_or(Choice::None, |record| {
            Choice::Service(Service {
                target: if record.target.is_empty() {
                    owner.to_owned()
                } else {
                    record.target.clone()
                },
                ech: record.ech.clone(),
            })
        })
}

fn u16_at(buf: &[u8]) -> Option<(u16, &[u8])> {
    let (n, rest) = buf.split_first_chunk::<2>()?;
    Some((u16::from_be_bytes(*n), rest))
}

/// An uncompressed domain name (RFC 9460, section 2.2), lowercased, without
/// the final dot.
fn parse_name(mut buf: &[u8]) -> Option<(String, &[u8])> {
    let mut name = String::new();
    let mut wire_len = 1_usize;
    loop {
        let (&len, rest) = buf.split_first()?;
        if len == 0 {
            return Some((name, rest));
        }
        // Pointers and the obsolete label types.
        if len > MAX_LABEL {
            return None;
        }
        let (label, rest) = rest.split_at_checked(usize::from(len))?;
        wire_len = wire_len.saturating_add(label.len()).saturating_add(1);
        if wire_len > MAX_NAME || !label.iter().all(|&b| b.is_ascii_graphic() && b != b'.') {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.extend(label.iter().map(|&b| char::from(b.to_ascii_lowercase())));
        buf = rest;
    }
}

fn parse(rdata: &[u8]) -> Option<Record> {
    let (priority, rest) = u16_at(rdata)?;
    let (target, mut params) = parse_name(rest)?;
    let mut record = Record {
        priority,
        target,
        usable: true,
        port: None,
        ech: None,
    };
    if priority == 0 {
        return Some(record);
    }
    let (mut keys, mut mandatory, mut alpn) = (Vec::new(), Vec::new(), Vec::new());
    let mut no_default_alpn = false;
    while !params.is_empty() {
        let (key, rest) = u16_at(params)?;
        let (len, rest) = u16_at(rest)?;
        let (value, rest) = rest.split_at_checked(usize::from(len))?;
        if keys.last().is_some_and(|&last| key <= last) {
            return None;
        }
        keys.push(key);
        params = rest;
        match key {
            MANDATORY => mandatory = u16_list(value)?,
            ALPN => alpn = alpn_ids(value)?,
            NO_DEFAULT_ALPN if value.is_empty() => no_default_alpn = true,
            PORT => record.port = Some(u16::from_be_bytes(value.try_into().ok()?)),
            IPV4HINT if !value.is_empty() && value.len().is_multiple_of(4) => {}
            IPV6HINT if !value.is_empty() && value.len().is_multiple_of(16) => {}
            ECH if !value.is_empty() => record.ech = Some(value.to_vec()),
            NO_DEFAULT_ALPN | IPV4HINT | IPV6HINT | ECH => return None,
            _ => {}
        }
    }
    // Section 8: the list is in wire order and leaves `mandatory` out. A key
    // it lists but the record lacks makes the record unusable, as does one
    // this parser does not know.
    if !mandatory.is_sorted_by(|a, b| a < b) || mandatory.contains(&MANDATORY) {
        return None;
    }
    let speaks = |id: &[u8]| id == b"http/1.1" || (cfg!(feature = "http2") && id == b"h2");
    record.usable = mandatory
        .iter()
        .all(|k| KNOWN.contains(k) && keys.contains(k))
        && (!no_default_alpn || alpn.iter().any(|id| speaks(id)));
    Some(record)
}

fn u16_list(mut value: &[u8]) -> Option<Vec<u16>> {
    let mut out = Vec::new();
    while !value.is_empty() {
        let (n, rest) = u16_at(value)?;
        out.push(n);
        value = rest;
    }
    (!out.is_empty()).then_some(out)
}

fn alpn_ids(mut value: &[u8]) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    while let Some((&len, rest)) = value.split_first() {
        let (id, rest) = rest.split_at_checked(usize::from(len))?;
        if id.is_empty() {
            return None;
        }
        out.push(id);
        value = rest;
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.').filter(|l| !l.is_empty()) {
            out.push(u8::try_from(label.len()).unwrap());
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn record(priority: u16, target: &str, params: &[(u16, &[u8])]) -> Vec<u8> {
        let mut out = priority.to_be_bytes().to_vec();
        out.extend(name(target));
        for (key, value) in params {
            out.extend(key.to_be_bytes());
            out.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
            out.extend_from_slice(value);
        }
        out
    }

    #[test]
    fn picks_the_best_service_with_ech() {
        let ech: Vec<u8> = (0..rand::random_range(8..200))
            .map(|_| rand::random())
            .collect();
        let records = [
            record(1, ".", &[(ALPN, b"\x02h3")]),
            record(
                2,
                "Edge.Example.NET.",
                &[(ALPN, b"\x08http/1.1"), (ECH, &ech)],
            ),
            record(3, ".", &[(PORT, &8443_u16.to_be_bytes()), (ECH, b"x")]),
        ];
        assert_eq!(
            select(&records, "example.org", 443),
            Choice::Service(Service {
                target: "edge.example.net".into(),
                ech: Some(ech),
            })
        );
        let alias = [records[0].clone(), record(0, "cdn.example.", &[])];
        assert_eq!(
            select(&alias, "example.org", 443),
            Choice::Alias("cdn.example".into())
        );
        assert_eq!(
            select(&[record(0, ".", &[])], "example.org", 443),
            Choice::None
        );
    }

    #[test]
    fn skips_unusable_records_and_rejects_malformed_sets() {
        let good = record(2, ".", &[(ECH, b"good")]);
        let chosen = select(std::slice::from_ref(&good), "a.example", 443);
        assert!(matches!(chosen, Choice::Service(_)));
        let unusable = [
            // A mandatory key this parser does not know, or the record lacks.
            record(1, ".", &[(MANDATORY, &[0, 9]), (ECH, b"x"), (9, b"")]),
            record(1, ".", &[(MANDATORY, &[0, 1]), (ECH, b"x")]),
            // Only an ALPN this client cannot speak.
            record(
                1,
                ".",
                &[(ALPN, b"\x02h3"), (NO_DEFAULT_ALPN, b""), (ECH, b"x")],
            ),
        ];
        for rdata in unusable {
            assert_eq!(select(&[rdata, good.clone()], "a.example", 443), chosen);
        }
        let malformed = [
            // Keys out of order, in the record or in `mandatory`.
            record(1, ".", &[(ECH, b"x"), (ALPN, b"\x02h2")]),
            record(
                1,
                ".",
                &[(MANDATORY, &[0, 5, 0, 1]), (ALPN, b"\x02h2"), (ECH, b"x")],
            ),
            // A compression pointer as the target.
            [&[0, 1, 0xc0, 0x0c][..], &[0, 5, 0, 1, b'x']].concat(),
            // Truncated.
            record(1, ".", &[(ECH, b"x")])[..7].to_vec(),
        ];
        for rdata in malformed {
            let set = [good.clone(), rdata];
            assert_eq!(select(&set, "a.example", 443), Choice::None, "{set:x?}");
        }
    }
}

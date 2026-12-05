//! Server-side coarse IP geolocation from a local MaxMind DB (`.mmdb`) file.
//!
//! Resolves the socket peer IP (`ConnectInfo<SocketAddr>`) at passkey auth CWT
//! mint and renewal time into an [`ArkavoLocation`] (`{ country, region? }`).
//! Peer IPs are never read from `X-Forwarded-For`, and this module never logs
//! or persists a peer IP or the location it resolves.
//!
//! Configured via `GEOIP_MMDB_PATH`. Unset or empty disables geolocation (no
//! location in the facts bundle); a set path that cannot be opened or parsed, or an
//! ASN database, fails startup.

use authnz_rs::cwt::ArkavoLocation;
use maxminddb::Reader;
use serde::Deserialize;
use std::net::IpAddr;
use std::path::Path;

/// Environment variable naming the local `.mmdb` database (GeoLite2-City,
/// GeoLite2-Country, DB-IP City, etc.).
pub const ENV_GEOIP_MMDB_PATH: &str = "GEOIP_MMDB_PATH";

/// Minimal projection of a GeoIP2/GeoLite2 record: only the ISO country and
/// first-level subdivision codes, skipping city names, coordinates and locales.
#[derive(Deserialize)]
struct MmdbRecord<'a> {
    #[serde(borrow)]
    country: Option<MmdbCode<'a>>,
    #[serde(borrow, default)]
    subdivisions: Vec<MmdbCode<'a>>,
}

#[derive(Deserialize)]
struct MmdbCode<'a> {
    iso_code: Option<&'a str>,
}

/// Thread-safe local `.mmdb` reader.
pub struct GeoIp {
    reader: Reader<Vec<u8>>,
}

impl GeoIp {
    /// Load a `.mmdb` database from disk into memory.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        let reader = Reader::open_readfile(path).map_err(|e| {
            format!(
                "failed to open {ENV_GEOIP_MMDB_PATH} ({}): {e}",
                path.display()
            )
        })?;
        Ok(Self { reader })
    }

    /// Build a reader from in-memory `.mmdb` bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, String> {
        let reader = Reader::from_source(bytes)
            .map_err(|e| format!("failed to parse GeoIP database: {e}"))?;
        Ok(Self { reader })
    }

    /// Load from `GEOIP_MMDB_PATH` when set and non-empty; `Ok(None)` when
    /// unset or blank. Fails startup if the path is set but unreadable,
    /// invalid, or an ASN database. A path that is not UTF-8 is opened as is,
    /// never read as unset.
    pub fn from_env() -> Result<Option<Self>, String> {
        let Some(raw) = std::env::var_os(ENV_GEOIP_MMDB_PATH) else {
            return Ok(None);
        };
        let geo = match raw.to_str() {
            Some(text) if text.trim().is_empty() => return Ok(None),
            Some(text) => Self::open(text.trim())?,
            None => Self::open(Path::new(&raw))?,
        };
        geo.check_database_type()?;
        Ok(Some(geo))
    }

    /// A database must hold country records. An ASN database (GeoLite2's
    /// free sibling, the likeliest mix-up) loads fine and resolves nothing,
    /// so it fails startup; any other type without `country` or `city` in
    /// its name is allowed with a warning.
    fn check_database_type(&self) -> Result<(), String> {
        let kind = self.reader.metadata().database_type.to_ascii_lowercase();
        if kind.contains("asn") {
            return Err(format!(
                "{ENV_GEOIP_MMDB_PATH} names an ASN database ({}); it holds no countries",
                self.reader.metadata().database_type
            ));
        }
        if !kind.contains("country") && !kind.contains("city") {
            log::warn!(
                "{ENV_GEOIP_MMDB_PATH} database type {:?} is not a country or city \
                 database; no location is shared wherever it has no country",
                self.reader.metadata().database_type
            );
        }
        Ok(())
    }

    /// Resolve `ip` into coarse ISO country (and optional ISO 3166-2
    /// subdivision) codes. Returns `None` when the IP is unmapped, private,
    /// or lacks a valid ISO 3166-1 alpha-2 country code.
    pub fn lookup(&self, ip: IpAddr) -> Option<ArkavoLocation> {
        let canonical = ip.to_canonical();
        let result = self.reader.lookup(canonical).ok()?;
        let record: MmdbRecord<'_> = result.decode().ok()??;
        let country = normalize_country(record.country?.iso_code?)?;
        let region = record
            .subdivisions
            .first()
            .and_then(|s| s.iso_code)
            .and_then(|sub| normalize_subdivision(&country, sub));
        Some(ArkavoLocation { country, region })
    }
}

/// ISO 3166-1 alpha-2: exactly two ASCII letters, uppercased.
fn normalize_country(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() == 2 && trimmed.bytes().all(|b| b.is_ascii_alphabetic()) {
        Some(trimmed.to_ascii_uppercase())
    } else {
        None
    }
}

/// ISO 3166-2 subdivision formatted as `<COUNTRY>-<SUB>` (e.g. `US-TX`).
fn normalize_subdivision(country: &str, raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 6
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    Some(format!("{country}-{}", trimmed.to_ascii_uppercase()))
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// Build a minimal valid MaxMind DB v2 binary database in memory mapping
    /// exact IPv4 addresses to `(country_iso, optional_subdivision_iso)`.
    ///
    /// Keeps tests self-contained without committing binary `.mmdb` fixtures.
    pub fn build_test_mmdb(entries: &[([u8; 4], &str, Option<&str>)]) -> Vec<u8> {
        let keyed: Vec<(u128, &str, Option<&str>)> = entries
            .iter()
            .map(|(o, c, r)| (u32::from_be_bytes(*o) as u128, *c, *r))
            .collect();
        build_mmdb(&keyed, 4, "GeoLite2-City")
    }

    /// An `ip_version` 6 database, as production GeoLite2 ships: IPv4
    /// entries live at `::a.b.c.d` (the reader walks 96 zero bits to them).
    pub fn build_test_mmdb_v6(entries: &[(std::net::IpAddr, &str, Option<&str>)]) -> Vec<u8> {
        let keyed: Vec<(u128, &str, Option<&str>)> = entries
            .iter()
            .map(|(ip, c, r)| {
                let key = match ip {
                    std::net::IpAddr::V4(v4) => u32::from(*v4) as u128,
                    std::net::IpAddr::V6(v6) => u128::from(*v6),
                };
                (key, *c, *r)
            })
            .collect();
        build_mmdb(&keyed, 6, "GeoLite2-City")
    }

    /// A database of `database_type` with one IPv4 entry.
    pub fn build_test_mmdb_typed(database_type: &str) -> Vec<u8> {
        build_mmdb(&[(u32::from_be_bytes([203, 0, 113, 10]) as u128, "US", None)], 4, database_type)
    }

    fn build_mmdb(
        entries: &[(u128, &str, Option<&str>)],
        ip_version: u16,
        database_type: &str,
    ) -> Vec<u8> {
        let width: u32 = if ip_version == 6 { 128 } else { 32 };
        // Data section: one map per entry, storing offsets into the data section.
        let mut data = Vec::new();
        let mut offsets = Vec::with_capacity(entries.len());
        for (_, country, sub) in entries {
            offsets.push(data.len());
            encode_record(&mut data, country, *sub);
        }

        // Binary search tree (record_size = 24 bits => 6 bytes/node).
        // Each node has [left, right] 24-bit pointers; node_count means "not found";
        // values > node_count are data pointers: `node_count + 16 + data_offset`.
        // Build trie over 32-bit IPv4 addresses (ip_version = 4).
        let mut nodes: Vec<[u32; 2]> = vec![[0, 0]]; // sentinel replaced with node_count
        const EMPTY: u32 = u32::MAX;
        nodes[0] = [EMPTY, EMPTY];

        let mut leaf_links: Vec<(usize, usize, usize)> = Vec::new(); // (node_idx, bit, data_offset)
        for (i, (bits, _, _)) in entries.iter().enumerate() {
            let bits = *bits;
            let mut cur = 0usize;
            for shift in (1..width).rev() {
                let bit = ((bits >> shift) & 1) as usize;
                let next = nodes[cur][bit];
                if next == EMPTY {
                    let new_idx = nodes.len() as u32;
                    nodes.push([EMPTY, EMPTY]);
                    nodes[cur][bit] = new_idx;
                    cur = new_idx as usize;
                } else {
                    cur = next as usize;
                }
            }
            let last_bit = (bits & 1) as usize;
            leaf_links.push((cur, last_bit, offsets[i]));
        }

        let node_count = nodes.len() as u32;
        for (node_idx, bit, data_offset) in leaf_links {
            nodes[node_idx][bit] = node_count + 16 + data_offset as u32;
        }
        for node in &mut nodes {
            for slot in node.iter_mut() {
                if *slot == EMPTY {
                    *slot = node_count;
                }
            }
        }

        let mut out = Vec::new();
        for [left, right] in &nodes {
            out.extend_from_slice(&left.to_be_bytes()[1..4]);
            out.extend_from_slice(&right.to_be_bytes()[1..4]);
        }
        // 16-byte zero separator between search tree and data section.
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&data);
        // Metadata marker + minimal metadata map.
        out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        encode_metadata(&mut out, node_count, ip_version, database_type);
        out
    }

    fn encode_utf8(buf: &mut Vec<u8>, s: &str) {
        let bytes = s.as_bytes();
        assert!(bytes.len() < 29, "test helper supports short strings");
        // Type 2 (UTF-8 string) in upper 3 bits, length in lower 5 bits.
        buf.push((2u8 << 5) | (bytes.len() as u8));
        buf.extend_from_slice(bytes);
    }

    fn encode_uint16(buf: &mut Vec<u8>, v: u16) {
        // Type 5 (uint16), 2 bytes big-endian.
        buf.push((5u8 << 5) | 2);
        buf.extend_from_slice(&v.to_be_bytes());
    }

    fn encode_uint32(buf: &mut Vec<u8>, v: u32) {
        // Type 6 (uint32), 4 bytes big-endian.
        buf.push((6u8 << 5) | 4);
        buf.extend_from_slice(&v.to_be_bytes());
    }

    fn encode_map_header(buf: &mut Vec<u8>, len: u8) {
        assert!(len < 29);
        // Type 7 (map) in upper 3 bits, pair count in lower 5 bits.
        buf.push((7u8 << 5) | len);
    }

    fn encode_array_header(buf: &mut Vec<u8>, len: u8) {
        assert!(len < 29);
        // Extended type 11 = type 0 in upper 3 bits, len in lower 5 bits, then byte (11 - 7 = 4).
        buf.push(len);
        buf.push(4);
    }

    fn encode_record(buf: &mut Vec<u8>, country: &str, sub: Option<&str>) {
        let pairs = if sub.is_some() { 2 } else { 1 };
        encode_map_header(buf, pairs);
        encode_utf8(buf, "country");
        encode_map_header(buf, 1);
        encode_utf8(buf, "iso_code");
        encode_utf8(buf, country);
        if let Some(sub) = sub {
            encode_utf8(buf, "subdivisions");
            encode_array_header(buf, 1);
            encode_map_header(buf, 1);
            encode_utf8(buf, "iso_code");
            encode_utf8(buf, sub);
        }
    }

    fn encode_uint64(buf: &mut Vec<u8>, v: u64) {
        // Extended type 9 (uint64): type 0 in upper 3 bits, size 8 in lower 5 bits, then (9 - 7 = 2).
        buf.push(8);
        buf.push(2);
        buf.extend_from_slice(&v.to_be_bytes());
    }

    fn encode_metadata(buf: &mut Vec<u8>, node_count: u32, ip_version: u16, database_type: &str) {
        encode_map_header(buf, 9);
        encode_utf8(buf, "node_count");
        encode_uint32(buf, node_count);
        encode_utf8(buf, "record_size");
        encode_uint16(buf, 24);
        encode_utf8(buf, "ip_version");
        encode_uint16(buf, ip_version);
        encode_utf8(buf, "database_type");
        encode_utf8(buf, database_type);
        encode_utf8(buf, "binary_format_major_version");
        encode_uint16(buf, 2);
        encode_utf8(buf, "binary_format_minor_version");
        encode_uint16(buf, 0);
        encode_utf8(buf, "build_epoch");
        encode_uint64(buf, 1_790_000_000);
        encode_utf8(buf, "languages");
        encode_array_header(buf, 0);
        encode_utf8(buf, "description");
        encode_map_header(buf, 0);
    }

    pub fn test_geo_ip() -> GeoIp {
        let bytes = build_test_mmdb(&[
            ([203, 0, 113, 10], "US", Some("TX")),
            ([198, 51, 100, 20], "gb", None),
            ([192, 0, 2, 30], "de", Some("by")),
        ]);
        GeoIp::from_bytes(bytes).expect("test mmdb")
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn resolves_country_and_subdivision_and_canonical_v6_mapped() {
        let geo = test_geo_ip();
        assert_eq!(
            geo.lookup(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
            Some(ArkavoLocation {
                country: "US".into(),
                region: Some("US-TX".into()),
            })
        );
        // IPv4-mapped IPv6 address must resolve identically.
        let mapped = Ipv4Addr::new(203, 0, 113, 10).to_ipv6_mapped();
        assert_eq!(
            geo.lookup(IpAddr::V6(mapped)),
            Some(ArkavoLocation {
                country: "US".into(),
                region: Some("US-TX".into()),
            })
        );
        // Country-only entry omits region and uppercases country code.
        assert_eq!(
            geo.lookup(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20))),
            Some(ArkavoLocation {
                country: "GB".into(),
                region: None,
            })
        );
        // Lowercase database codes normalize to uppercase ISO 3166-1 / 3166-2.
        assert_eq!(
            geo.lookup(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 30))),
            Some(ArkavoLocation {
                country: "DE".into(),
                region: Some("DE-BY".into()),
            })
        );
    }

    #[test]
    fn unmapped_or_private_ip_returns_none() {
        let geo = test_geo_ip();
        assert_eq!(geo.lookup(IpAddr::V4(Ipv4Addr::LOCALHOST)), None);
        assert_eq!(geo.lookup(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))), None);
        assert_eq!(geo.lookup(IpAddr::V6(Ipv6Addr::LOCALHOST)), None);
    }

    /// Production GeoLite2 is an IPv6 tree: native IPv6 peers, IPv4 peers
    /// and IPv4-mapped peers must all resolve in it.
    #[test]
    fn resolves_ipv4_ipv6_and_mapped_peers_in_an_ipv6_tree() {
        let v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let geo = GeoIp::from_bytes(build_test_mmdb_v6(&[
            (IpAddr::V6(v6), "nl", Some("nh")),
            (IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), "US", Some("TX")),
        ]))
        .unwrap();
        assert_eq!(
            geo.lookup(IpAddr::V6(v6)),
            Some(ArkavoLocation {
                country: "NL".into(),
                region: Some("NL-NH".into()),
            })
        );
        let us_tx = Some(ArkavoLocation {
            country: "US".into(),
            region: Some("US-TX".into()),
        });
        let v4 = Ipv4Addr::new(203, 0, 113, 10);
        assert_eq!(geo.lookup(IpAddr::V4(v4)), us_tx);
        assert_eq!(geo.lookup(IpAddr::V6(v4.to_ipv6_mapped())), us_tx);
        assert_eq!(geo.lookup(IpAddr::V6("2001:db8::2".parse().unwrap())), None);
    }

    #[test]
    fn an_asn_database_is_refused_and_other_types_load() {
        let asn = GeoIp::from_bytes(build_test_mmdb_typed("GeoLite2-ASN")).unwrap();
        assert!(asn.check_database_type().is_err());
        for kind in ["GeoLite2-Country", "GeoIP2-City", "DBIP-City-Lite", "Some-Other-Type"] {
            let geo = GeoIp::from_bytes(build_test_mmdb_typed(kind)).unwrap();
            assert!(geo.check_database_type().is_ok(), "{kind}");
        }
    }

    #[test]
    fn open_fails_loudly_on_missing_or_corrupt_file() {
        assert!(GeoIp::open("/nonexistent/path/to/GeoLite2-City.mmdb").is_err());
        assert!(GeoIp::from_bytes(b"not a maxmind db".to_vec()).is_err());
    }
}

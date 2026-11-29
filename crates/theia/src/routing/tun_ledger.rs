//! Candidate TUN virtual target ledger. Pure bounded allocation and replay
//! validation, independent of OS, DNS transport and policy. This is NOT a
//! production persistence/ownership implementation. A trusted machine owner
//! must durably commit the exact append-only successor before DNS publication.
use super::domain_name;

pub mod dns;
pub mod store;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

/// Fixed bounded mapping capacity for each address family.
pub const LAB_CAPACITY_PER_FAMILY: usize = 4096;
const MAX_SNAPSHOT: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Exhausted,
    Stale,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    version: u8,
    lineage: [u8; 32],
    v4: Vec<String>,
    v6: Vec<String>,
}

/// Reserved mapping pools; the owner checks for overlapping routes and
/// addresses before installing capture. Never dial an unassigned alias.
fn address(family: Family, index: usize) -> IpAddr {
    debug_assert!(index < LAB_CAPACITY_PER_FAMILY);
    match family {
        Family::V4 => IpAddr::V4(Ipv4Addr::from(
            u32::from(Ipv4Addr::new(198, 18, 0, 0)) + index as u32 + 1,
        )),
        Family::V6 => IpAddr::V6(Ipv6Addr::from(
            u128::from(Ipv6Addr::new(0xfd54, 0x6865, 0x6961, 0, 0, 0, 0, 0)) + index as u128 + 1,
        )),
    }
}

fn index(ip: IpAddr) -> Option<(Family, usize)> {
    let (family, offset) = match ip {
        IpAddr::V4(ip) => (
            Family::V4,
            u32::from(ip).checked_sub(u32::from(Ipv4Addr::new(198, 18, 0, 0)))? as u128,
        ),
        IpAddr::V6(ip) => (
            Family::V6,
            u128::from(ip).checked_sub(u128::from(Ipv6Addr::new(
                0xfd54, 0x6865, 0x6961, 0, 0, 0, 0, 0,
            )))?,
        ),
    };
    if offset == 0 || offset > LAB_CAPACITY_PER_FAMILY as u128 {
        None
    } else {
        Some((family, offset as usize - 1))
    }
}

/// The same address/slot invariant is used by allocation and captured
/// diagnostic DNS validation. A valid slot is not proof of allocation.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) fn alias_family(ip: IpAddr) -> Option<Family> {
    index(ip).map(|(family, _)| family)
}

/// Entire candidate prefixes are reserved; unused slots and network
/// addresses must never fall through to a real literal-IP dial.
fn reserved(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => u32::from(ip) >> 17 == u32::from(Ipv4Addr::new(198, 18, 0, 0)) >> 17,
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return reserved(IpAddr::V4(mapped));
            }
            u128::from(ip) >> 64
                == u128::from(Ipv6Addr::new(0xfd54, 0x6865, 0x6961, 0, 0, 0, 0, 0)) >> 64
        }
    }
}

fn canonical(name: &str) -> bool {
    name.contains('.') && domain_name(name).is_ok_and(|normalized| normalized == name)
}

#[derive(Clone)]
pub struct Ledger {
    snapshot: Snapshot,
    v4: BTreeMap<String, usize>,
    v6: BTreeMap<String, usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target<'a> {
    /// Immutable name association, NOT proof of a current DNS answer.
    Mapped(&'a str),
    /// An address inside the reserved candidate pool without an assignment.
    Unassigned,
    /// Real address without any domain evidence.
    Literal(IpAddr),
}

impl Ledger {
    /// Explicit new device lineage, never a recovery fallback.
    pub fn new(lineage: [u8; 32]) -> Result<Self, Error> {
        Self::validate(Snapshot {
            version: 1,
            lineage,
            v4: Vec::new(),
            v6: Vec::new(),
        })
    }

    fn validate(snapshot: Snapshot) -> Result<Self, Error> {
        if snapshot.version != 1 || snapshot.lineage == [0; 32] {
            return Err(Error::Invalid);
        }
        fn checked(names: &[String]) -> Result<BTreeMap<String, usize>, Error> {
            if names.len() > LAB_CAPACITY_PER_FAMILY {
                return Err(Error::Exhausted);
            }
            let mut map = BTreeMap::new();
            for (i, name) in names.iter().enumerate() {
                if !canonical(name) || map.insert(name.clone(), i).is_some() {
                    return Err(Error::Invalid);
                }
            }
            Ok(map)
        }
        let v4 = checked(&snapshot.v4)?;
        let v6 = checked(&snapshot.v6)?;
        Ok(Self { snapshot, v4, v6 })
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let bytes = toml::to_string(&self.snapshot)
            .map_err(|_| Error::Invalid)?
            .into_bytes();
        if bytes.len() > MAX_SNAPSHOT {
            return Err(Error::Exhausted);
        }
        Ok(bytes)
    }

    pub fn digest(&self) -> Result<[u8; 32], Error> {
        Ok(Sha256::digest(self.encode()?).into())
    }

    /// The expected digest and lineage MUST come from a separate trusted
    /// durable floor, not the snapshot file itself. No reset on corruption.
    pub fn restore(bytes: &[u8], lineage: [u8; 32], expected: [u8; 32]) -> Result<Self, Error> {
        if bytes.len() > MAX_SNAPSHOT {
            return Err(Error::Exhausted);
        }
        let actual: [u8; 32] = Sha256::digest(bytes).into();
        if actual != expected {
            return Err(Error::Stale);
        }
        let source = std::str::from_utf8(bytes).map_err(|_| Error::Invalid)?;
        let value: Snapshot = toml::from_str(source).map_err(|_| Error::Invalid)?;
        let ledger = Self::validate(value)?;
        if ledger.snapshot.lineage != lineage || ledger.encode()?.as_slice() != bytes {
            return Err(Error::Stale);
        }
        Ok(ledger)
    }

    pub fn target(&self, ip: IpAddr) -> Target<'_> {
        match index(ip) {
            Some((family, i)) => {
                let names = match family {
                    Family::V4 => &self.snapshot.v4,
                    Family::V6 => &self.snapshot.v6,
                };
                names
                    .get(i)
                    .map_or(Target::Unassigned, |name| Target::Mapped(name))
            }
            None if reserved(ip) => Target::Unassigned,
            None => Target::Literal(ip),
        }
    }

    pub fn lookup(&self, family: Family, name: &str) -> Option<IpAddr> {
        let map = match family {
            Family::V4 => &self.v4,
            Family::V6 => &self.v6,
        };
        map.get(name).map(|i| address(family, *i))
    }

    /// Stage an append-only successor. The caller must not expose the new
    /// address until the successor and its floor are durably published.
    pub fn propose(&self, family: Family, name: &str) -> Result<(Self, IpAddr), Error> {
        if !canonical(name) {
            return Err(Error::Invalid);
        }
        if let Some(ip) = self.lookup(family, name) {
            return Ok((self.clone(), ip));
        }
        let mut next = self.clone();
        let (names, map) = match family {
            Family::V4 => (&mut next.snapshot.v4, &mut next.v4),
            Family::V6 => (&mut next.snapshot.v6, &mut next.v6),
        };
        let i = names.len();
        if i >= LAB_CAPACITY_PER_FAMILY {
            return Err(Error::Exhausted);
        }
        names.push(name.to_owned());
        map.insert(name.to_owned(), i);
        Ok((next, address(family, i)))
    }

    /// Reject replacement, deletion, reordered allocation, lineage change
    /// and concurrent proposals from an older floor.
    pub fn accepts_successor(&self, expected: [u8; 32], next: &Self) -> Result<(), Error> {
        if self.digest()? != expected
            || self.snapshot.lineage != next.snapshot.lineage
            || !next.snapshot.v4.starts_with(&self.snapshot.v4)
            || !next.snapshot.v6.starts_with(&self.snapshot.v6)
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separate_names_and_families_survive_restart() {
        let empty = Ledger::new([1; 32]).unwrap();
        let (a, ip_a) = empty.propose(Family::V4, "a.example").unwrap();
        let (b, ip_b) = a.propose(Family::V4, "b.example").unwrap();
        let (c, ip6) = b.propose(Family::V6, "a.example").unwrap();
        assert_ne!(ip_a, ip_b);
        assert_eq!(empty.target(ip_a), Target::Unassigned);
        assert_eq!(
            empty.target("198.18.0.0".parse().unwrap()),
            Target::Unassigned
        );
        assert_eq!(
            empty.target("198.19.255.254".parse().unwrap()),
            Target::Unassigned
        );
        assert_eq!(
            empty.target("::ffff:198.18.0.1".parse().unwrap()),
            Target::Unassigned
        );
        assert_eq!(
            empty.target("fd54:6865:6961::ffff".parse().unwrap()),
            Target::Unassigned
        );
        assert_eq!(c.target(ip_a), Target::Mapped("a.example"));
        assert_eq!(c.target(ip_b), Target::Mapped("b.example"));
        assert_eq!(c.target(ip6), Target::Mapped("a.example"));
        let digest = c.digest().unwrap();
        let restored = Ledger::restore(&c.encode().unwrap(), [1; 32], digest).unwrap();
        assert_eq!(restored.propose(Family::V4, "a.example").unwrap().1, ip_a);
        let ip: IpAddr = "1.1.1.1".parse().unwrap();
        assert_eq!(restored.target(ip), Target::Literal(ip));
    }

    #[test]
    fn concurrent_successor_rollback_and_corruption_are_refused() {
        let empty = Ledger::new([2; 32]).unwrap();
        let (a, _) = empty.propose(Family::V4, "a.example").unwrap();
        let (b, _) = empty.propose(Family::V4, "b.example").unwrap();
        assert!(empty.accepts_successor(empty.digest().unwrap(), &a).is_ok());
        assert_eq!(
            a.accepts_successor(empty.digest().unwrap(), &b),
            Err(Error::Stale)
        );
        assert_eq!(
            a.accepts_successor(a.digest().unwrap(), &b),
            Err(Error::Stale)
        );
        assert_eq!(
            a.accepts_successor(a.digest().unwrap(), &empty),
            Err(Error::Stale)
        );
        assert!(Ledger::restore(&a.encode().unwrap(), [3; 32], a.digest().unwrap()).is_err());
        let mut corrupted = a.encode().unwrap();
        corrupted.push(b' ');
        assert!(Ledger::restore(&corrupted, [2; 32], a.digest().unwrap()).is_err());
        assert!(Ledger::restore(&empty.encode().unwrap(), [2; 32], a.digest().unwrap()).is_err());
    }

    #[test]
    fn bounded_and_canonical_without_eviction() {
        let names = (0..LAB_CAPACITY_PER_FAMILY)
            .map(|i| format!("n{i}.example"))
            .collect();
        let full = Ledger::validate(Snapshot {
            version: 1,
            lineage: [4; 32],
            v4: names,
            v6: Vec::new(),
        })
        .unwrap();
        assert!(matches!(
            full.propose(Family::V4, "new.example"),
            Err(Error::Exhausted)
        ));
        assert!(full.propose(Family::V4, "n0.example").is_ok());
        assert!(full.propose(Family::V6, "new.example").is_ok());
        assert!(matches!(
            full.propose(Family::V6, "UPPER.example"),
            Err(Error::Invalid)
        ));
        let duplicate = Snapshot {
            version: 1,
            lineage: [4; 32],
            v4: vec!["a.example".into(), "a.example".into()],
            v6: Vec::new(),
        };
        assert!(matches!(Ledger::validate(duplicate), Err(Error::Invalid)));
    }
}

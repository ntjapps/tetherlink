//! Ethernet MAC address type shared by the DHCP server and the client lists.

use std::{fmt, str::FromStr};

use anyhow::{bail, Error, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(Mac)
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

impl FromStr for Mac {
    type Err = Error;

    /// Accepts `aa:bb:cc:dd:ee:ff` or `AA-BB-CC-DD-EE-FF` (one separator style
    /// per address, case-insensitive).
    fn from_str(s: &str) -> Result<Self> {
        let s = s.trim();
        let sep = if s.contains(':') { ':' } else { '-' };
        let parts: Vec<&str> = s.split(sep).collect();
        if parts.len() != 6 {
            bail!("invalid MAC address {s:?}");
        }
        let mut out = [0u8; 6];
        for (slot, part) in out.iter_mut().zip(parts) {
            if part.len() != 2 || !part.bytes().all(|c| c.is_ascii_hexdigit()) {
                bail!("invalid MAC address {s:?}");
            }
            *slot = u8::from_str_radix(part, 16)?;
        }
        Ok(Mac(out))
    }
}

impl Serialize for Mac {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Mac {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_colon_and_dash_case_insensitive() {
        let want = Mac([0xaa, 0xbb, 0xcc, 0x01, 0x02, 0x0f]);
        assert_eq!("aa:bb:cc:01:02:0f".parse::<Mac>().unwrap(), want);
        assert_eq!("AA-BB-CC-01-02-0F".parse::<Mac>().unwrap(), want);
        assert_eq!(" Aa:bB:cC:01:02:0F ".parse::<Mac>().unwrap(), want);
    }

    #[test]
    fn rejects_malformed() {
        for bad in [
            "",
            "aa:bb:cc:01:02",
            "aa:bb:cc:01:02:0f:00",
            "aa:bb:cc:01:02:zz",
            "aabbcc010203",
            "a:b:c:d:e:f",
            "aa:bb-cc:01:02:0f",
        ] {
            assert!(bad.parse::<Mac>().is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn displays_lowercase_colon() {
        let mac = Mac([0xAA, 0xBB, 0xCC, 0, 1, 2]);
        assert_eq!(mac.to_string(), "aa:bb:cc:00:01:02");
    }

    #[test]
    fn serde_round_trip() {
        let mac = Mac([1, 2, 3, 4, 5, 6]);
        let json = serde_json::to_string(&mac).unwrap();
        assert_eq!(json, "\"01:02:03:04:05:06\"");
        assert_eq!(serde_json::from_str::<Mac>(&json).unwrap(), mac);
    }

    #[test]
    fn from_slice_requires_six_bytes() {
        assert!(Mac::from_slice(&[1, 2, 3]).is_none());
        let bytes = [1, 2, 3, 4, 5, 6];
        assert_eq!(Mac::from_slice(&bytes), Some(Mac(bytes)));
    }
}

//! What never leaves the MCP server: network names, the passphrase, device and
//! host names, MAC addresses, public addresses, DNS names and user folders.
//! Private addresses stay, because they are needed to follow a device.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4};

const HIDDEN: &str = "[hidden]";

/// Quoted words of tetherlink's own messages that say something about a setting.
const SAFE_QUOTED: [&str; 7] = [
    "local",
    "forward",
    "windows",
    "tetherlink",
    "mobile-hotspot",
    "wifi-direct",
    "auto",
];

/// `key=value` fields of log lines whose value is a name. The value ends at the
/// next field.
const FIELDS: [&str; 6] = [
    "ssid=",
    "hostname=",
    "connection=",
    "adapter=",
    "description=",
    "name=",
];

/// Phrases after which the rest of the line lists network names.
const REST_OF_LINE: [&str; 3] = [
    "shared by Mobile Hotspot: ",
    "(found: ",
    "network interface (",
];

/// Phrases that are followed by the name of the shared connection.
const BEFORE_UPSTREAM: [&str; 5] = [
    "upstream: ",
    "upstream changed: ",
    " -> ",
    "leaves through: ",
    "connected again: ",
];

/// `exact` are values from the config file (passphrase, SSID, connection).
pub fn redact(text: &str, exact: &[String]) -> String {
    let mut out = hide_exact(text, exact);
    out = hide_quoted(&out);
    for phrase in REST_OF_LINE {
        if let Some(at) = out.find(phrase) {
            out.truncate(at + phrase.len());
            out.push_str(HIDDEN);
        }
    }
    for field in FIELDS {
        out = hide_field(&out, field);
    }
    for phrase in BEFORE_UPSTREAM {
        out = hide_upstream(&out, phrase);
    }
    out = hide_macs(&out);
    out = hide_addresses(&out);
    hide_user_folders(&out)
}

/// Every occurrence of every value, ignoring ASCII case; overlaps are merged.
fn hide_exact(text: &str, exact: &[String]) -> String {
    let lower = text.to_ascii_lowercase();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for value in exact.iter().filter(|v| v.len() >= 3) {
        // As it is, and as a `{:?}` field of a log line writes it.
        let debug = format!("{value:?}");
        for form in [value.as_str(), &debug[1..debug.len() - 1]] {
            let form = form.to_ascii_lowercase();
            let mut from = 0;
            while let Some(found) = lower[from..].find(&form) {
                let start = from + found;
                spans.push((start, start + form.len()));
                // the next character, so that overlapping matches are found too
                from = start + lower[start..].chars().next().map_or(1, char::len_utf8);
            }
        }
    }
    spans.sort_unstable();
    let mut out = String::with_capacity(text.len());
    let mut done = 0;
    let mut open: Option<(usize, usize)> = None;
    for (start, end) in spans.into_iter().chain([(usize::MAX, usize::MAX)]) {
        match open {
            Some((s, e)) if start <= e => open = Some((s, e.max(end))),
            Some((s, e)) => {
                out.push_str(&text[done..s]);
                out.push_str(HIDDEN);
                done = e;
                open = Some((start, end));
            }
            None => open = Some((start, end)),
        }
    }
    out.push_str(&text[done..]);
    out
}

/// Text in double quotes can be any name; a quote without its end takes the rest.
fn hide_quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find('"') {
        out.push_str(&rest[..=open]);
        let inside = &rest[open + 1..];
        let mut escaped = false;
        let close = inside.char_indices().find_map(|(i, c)| {
            let is_end = c == '"' && !escaped;
            escaped = c == '\\' && !escaped;
            is_end.then_some(i)
        });
        let Some(close) = close else {
            out.push_str(HIDDEN);
            return out;
        };
        let word = &inside[..close];
        out.push_str(if SAFE_QUOTED.contains(&word) {
            word
        } else {
            HIDDEN
        });
        out.push('"');
        rest = &inside[close + 1..];
    }
    out.push_str(rest);
    out
}

/// Where the next ` key=` field starts, or the length.
fn next_field(text: &str) -> usize {
    text.match_indices(' ')
        .find(|(at, _)| {
            let word = &text[at + 1..];
            let key = word
                .find(|c: char| !(c.is_ascii_lowercase() || c == '_'))
                .unwrap_or(word.len());
            key > 0 && word[key..].starts_with('=')
        })
        .map_or(text.len(), |(at, _)| at)
}

fn hide_field(text: &str, field: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut done = 0;
    for (at, _) in text.match_indices(field) {
        let boundary = text[..at]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        let start = at + field.len();
        if at < done || !boundary || text[start..].starts_with('"') {
            continue;
        }
        let value = &text[start..];
        out.push_str(&text[done..start]);
        out.push_str(HIDDEN);
        done = start + next_field(value);
    }
    out.push_str(&text[done..]);
    out
}

/// `upstream: Home Wi-Fi, 192.168.1.50, if 7` and its relatives: the name ends
/// where the address, `route unknown` or `not connected` begins.
fn hide_upstream(text: &str, phrase: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut done = 0;
    for (at, _) in text.match_indices(phrase) {
        let start = at + phrase.len();
        if at < done {
            continue;
        }
        let rest = &text[start..];
        let address = rest.find(", if ").and_then(|i| rest[..i].rfind(", "));
        let end = [
            rest.find(", route unknown"),
            rest.find(", not connected ("),
            address,
        ]
        .into_iter()
        .flatten()
        .min();
        let Some(end) = end else { continue };
        if &rest[..end] == "automatic" {
            continue;
        }
        out.push_str(&text[done..start]);
        out.push_str(HIDDEN);
        done = start + end;
    }
    out.push_str(&text[done..]);
    out
}

fn hide_macs(text: &str) -> String {
    let bytes = text.as_bytes();
    let is_mac = |at: usize| {
        let Some(mac) = bytes.get(at..at + 17) else {
            return false;
        };
        let separator = mac[2];
        (separator == b':' || separator == b'-')
            && mac.iter().enumerate().all(|(i, &b)| {
                if i % 3 == 2 {
                    b == separator
                } else {
                    b.is_ascii_hexdigit()
                }
            })
            && (at == 0 || !bytes[at - 1].is_ascii_alphanumeric())
            && bytes
                .get(at + 17)
                .is_none_or(|b| !b.is_ascii_alphanumeric())
    };
    let mut out = String::with_capacity(text.len());
    let (mut done, mut at) = (0, 0);
    while at < bytes.len() {
        if is_mac(at) {
            out.push_str(&text[done..at]);
            out.push_str("[mac]");
            at += 17;
            done = at;
        } else {
            at += 1;
        }
    }
    out.push_str(&text[done..]);
    out
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    let shared = a == 100 && (64..128).contains(&b);
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.octets()[0] == 255
        || shared)
}

fn public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return public_v4(v4);
    }
    let first = ip.segments()[0];
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || first & 0xffc0 == 0xfe80
        || first & 0xfe00 == 0xfc00)
}

fn hide_address(word: &str) -> Option<String> {
    let core = word.trim_end_matches(['.', ':']);
    // `::` at the end belongs to an IPv6 address, the other ends to the text.
    let core = if word.ends_with("::") { word } else { core };
    let tail = &word[core.len()..];
    if let Ok(ip) = core.parse::<IpAddr>() {
        let public = match ip {
            IpAddr::V4(ip) => public_v4(ip),
            IpAddr::V6(ip) => public_v6(ip),
        };
        return public.then(|| format!("[address]{tail}"));
    }
    let socket = core.parse::<SocketAddrV4>().ok()?;
    public_v4(*socket.ip()).then(|| format!("[address]:{}{tail}", socket.port()))
}

fn hide_addresses(text: &str) -> String {
    let in_address = |c: char| c.is_ascii_hexdigit() || c == ':' || c == '.';
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(in_address) {
        let length = rest[start..]
            .find(|c| !in_address(c))
            .unwrap_or(rest.len() - start);
        let end = start + length;
        let word = &rest[start..end];
        // A part of a longer word (`tetherlink::relay`) is no address.
        let glued = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
        let alone = !glued(rest[..start].chars().next_back()) && !glued(rest[end..].chars().next());
        out.push_str(&rest[..start]);
        match hide_address(word).filter(|_| alone) {
            Some(hidden) => out.push_str(&hidden),
            None => out.push_str(word),
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

/// The name in `C:\Users\name\...`, `/Users/name/...` and `/home/name/...`.
fn hide_user_folders(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut done = 0;
    let mut starts: Vec<usize> = ["\\users\\", "/users/", "/home/"]
        .iter()
        .flat_map(|mark| lower.match_indices(mark).map(move |(i, _)| i + mark.len()))
        .collect();
    starts.sort_unstable();
    for start in starts {
        if start < done {
            continue;
        }
        // `{:?}` doubles the backslashes: the name begins after all of them.
        let start = text.len() - text[start..].trim_start_matches(['\\', '/']).len();
        let name = &text[start..];
        let length = name.find(['\\', '/', '"']).unwrap_or(name.len());
        out.push_str(&text[done..start]);
        out.push_str("[user]");
        done = start + length;
    }
    out.push_str(&text[done..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exact() -> Vec<String> {
        ["invented-passphrase", "Test Net", "Lab Uplink"]
            .map(str::to_owned)
            .to_vec()
    }

    #[test]
    fn exact_values_are_hidden_in_any_case_and_where_they_overlap() {
        assert_eq!(
            redact("a TEST NET b invented-passphrase c", &exact()),
            "a [hidden] b [hidden] c"
        );
        let values = vec!["abcdef".to_owned(), "defghi".to_owned()];
        assert_eq!(redact("x abcdefghi y", &values), "x [hidden] y");
    }

    #[test]
    fn names_in_log_lines_are_hidden_without_a_config() {
        for (line, leak) in [
            (r#"hotspot is up ssid="Secret Cafe""#, "Secret"),
            ("hotspot is up ssid=Secret Cafe", "Cafe"),
            (
                "Mobile Hotspot shares this connection connection=Home Net 5",
                "Home",
            ),
            (
                r#"client lease mac=02:11:22:33:44:55 ip=192.168.137.10 hostname="annas-phone""#,
                "annas",
            ),
            (
                "another adapter=My VPN description=Acme Tunnel addresses=192.168.137.3/24",
                "Acme",
            ),
            (
                r#"Mobile Hotspot cannot share "Office LAN" itself"#,
                "Office",
            ),
            (r#"shared connection "Unterminated name"#, "name\""),
            ("upstream: Home Wi-Fi, 192.168.1.50, if 7", "Home"),
            ("upstream: Home Wi-Fi, route unknown", "Home"),
            (
                "upstream changed: Old Net, 10.0.0.2, if 1 -> New Net, not connected (down)",
                "Net,",
            ),
            (
                "can be shared by Mobile Hotspot: Home (off), Work (off)",
                "Work",
            ),
            (
                r#"hotspot.share_from "x" is not a network connection of this PC (found: Home, Work)"#,
                "Work",
            ),
            (
                "already assigned to another network interface (Home, Acme card): sharing",
                "Acme",
            ),
            (
                "DNS query id=0x1234 qd=1 name=private.example.com type=A",
                "private.example",
            ),
            (r"reading C:\Users\Anna Example\tetherlink.toml", "Anna"),
            (r"reading C:\\Users\\Anna Example\\tetherlink.toml", "Anna"),
            (
                "hotspot adapter found if_index=7 name=Anna Kitchen Adapter 7 description=Acme Card",
                "Kitchen",
            ),
        ] {
            let shown = redact(line, &[]);
            assert!(!shown.contains(leak), "{line:?} became {shown:?}");
        }
    }

    #[test]
    fn a_field_after_a_name_and_the_rest_of_an_escaped_path_stay() {
        assert_eq!(
            redact("DNS query name=private.example.com type=A", &[]),
            "DNS query name=[hidden] type=A"
        );
        assert_eq!(
            redact(r"C:\\Users\\Anna\\x and /home//anna/y", &[]),
            r"C:\\Users\\[user]\\x and /home//[user]/y"
        );
    }

    #[test]
    fn public_addresses_and_macs_go_and_private_addresses_stay() {
        assert_eq!(
            redact(
                "from 192.168.137.10 to 93.184.216.34:443 via 2001:db8::5 and fe80::1.",
                &[]
            ),
            "from 192.168.137.10 to [address]:443 via [address] and fe80::1."
        );
        assert_eq!(
            redact("mac=AA-BB-CC-DD-EE-FF, 02:11:22:33:44:55", &[]),
            "mac=[mac], [mac]"
        );
        for kept in [
            "2026-12-31T10:00:00.123456Z  INFO tetherlink::relay: relay stats",
            "tetherlink v0.4.13 starting, if 7, 12:30:45, 10.0.0.1 172.16.0.9",
            r#"capture mode "local": no system setting is changed"#,
            "upstream: automatic, 192.168.1.50, if 7",
            "egress guard: dropped_ics_copy=5 (forward=5 network=0) egress_passed=1",
        ] {
            assert_eq!(redact(kept, &exact()), kept);
        }
    }
}

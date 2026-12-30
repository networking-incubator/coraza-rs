// Copyright Coraza Kubernetes Operator contributors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// This port is based on the original Coraza, created by Juan Pablo Tosso and
// the OWASP Coraza contributors.
//
// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//! The parts of Go's `net/url` that accept or reject a request target.
//!
//! The engine uses them for `URI_PARSE_ERROR`, and the FTW example to answer as Go's server does. This file depends on
//! nothing else in the crate, so the example includes it with `#[path]` instead of keeping a copy.

/// What the bytes to decode are, which decides what Go refuses in them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EscapeMode {
    /// A URL path or userinfo.
    Path,
    /// A host name.
    Host,
    /// An IPv6 zone identifier.
    Zone,
}

/// Split the scheme from a target, lowercased, following Go's `getScheme`.
pub(super) fn split_scheme(target: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    for (index, &byte) in target.iter().enumerate() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' => {},
            b'0'..=b'9' | b'+' | b'-' | b'.' => {
                if index == 0 {
                    return Some((Vec::new(), target));
                }
            },
            b':' => {
                if index == 0 {
                    return None;
                }
                return Some((
                    target.get(..index).unwrap_or_default().to_ascii_lowercase(),
                    target.get(index.saturating_add(1)..)?,
                ));
            },
            _ => return Some((Vec::new(), target)),
        }
    }
    Some((Vec::new(), target))
}

/// The decoded host of the authority that starts `part`, what follows `scheme://`, or `None` when Go rejects it.
pub(super) fn authority_host(scheme: &[u8], part: &[u8]) -> Option<Vec<u8>> {
    let authority = part.split(|&byte| byte == b'/').next().unwrap_or_default();
    let Some(at) = authority.iter().rposition(|&byte| byte == b'@') else {
        return parse_host(scheme, authority);
    };
    let userinfo = authority.get(..at).unwrap_or_default();
    if !valid_userinfo(userinfo) {
        return None;
    }
    // Go decodes the name and the password apart, which rejects the same: no escape spans the `:` between them.
    unescape(userinfo, EscapeMode::Path)?;
    parse_host(scheme, authority.get(at.saturating_add(1)..).unwrap_or_default())
}

/// Validate and decode a host, rejecting the malformed ports and IP literals Go rejects.
fn parse_host(scheme: &[u8], host: &[u8]) -> Option<Vec<u8>> {
    if let Some(open) = host.iter().rposition(|&byte| byte == b'[') {
        if open > 0 {
            return None;
        }
        let close = host.iter().rposition(|&byte| byte == b']')?;
        let colon_port = host.get(close.saturating_add(1)..).unwrap_or_default();
        if !valid_optional_port(colon_port) {
            return None;
        }
        let colon_port = unescape(colon_port, EscapeMode::Host)?;
        let literal = host.get(1..close)?;
        let literal = match literal.windows(3).position(|window| window == b"%25") {
            Some(zone) => {
                let mut hostname = unescape(literal.get(..zone)?, EscapeMode::Host)?;
                hostname.extend_from_slice(&unescape(literal.get(zone..)?, EscapeMode::Zone)?);
                hostname
            },
            None => unescape(literal, EscapeMode::Host)?,
        };
        if !valid_ip_literal(&literal) {
            return None;
        }
        let mut host = Vec::new();
        host.push(b'[');
        host.extend_from_slice(&literal);
        host.push(b']');
        host.extend_from_slice(&colon_port);
        return Some(host);
    }
    if let Some(first) = host.iter().position(|&byte| byte == b':') {
        // Go 1.26, which Go Coraza 3.9.0 requires, takes one colon in an `http` or `https` host; in another scheme's
        // the last one starts the port.
        let colon = if matches!(scheme, b"http" | b"https") {
            first
        } else {
            host.iter().rposition(|&byte| byte == b':').unwrap_or(first)
        };
        if !valid_optional_port(host.get(colon..).unwrap_or_default()) {
            return None;
        }
    }
    unescape(host, EscapeMode::Host)
}

/// Whether `text` contains only the characters Go accepts before an `@` in a URL.
fn valid_userinfo(text: &[u8]) -> bool {
    text.iter().all(|&byte| {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'.'
                    | b'_'
                    | b':'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b'%'
                    | b'@'
            )
    })
}

/// Whether a bracketed host is an IPv6 literal, optionally with a non-empty zone.
///
/// Go's `netip.ParseAddr` requires a non-empty zone but does not require it to be UTF-8
/// (`net/netip/netip.go:214-220`). Only the address part is parsed.
pub(super) fn valid_ip_literal(hostname: &[u8]) -> bool {
    let (address, zone) = match hostname.iter().position(|&byte| byte == b'%') {
        Some(percent) => (
            hostname.get(..percent).unwrap_or_default(),
            Some(hostname.get(percent.saturating_add(1)..).unwrap_or_default()),
        ),
        None => (hostname, None),
    };
    if zone.is_some_and(<[u8]>::is_empty) {
        return false;
    }
    let Ok(address) = std::str::from_utf8(address) else {
        return false;
    };
    address.parse::<std::net::Ipv6Addr>().is_ok()
}

/// Whether `port` is empty or a colon followed by digits.
pub(super) fn valid_optional_port(port: &[u8]) -> bool {
    match port {
        [] => true,
        [b':', digits @ ..] => digits.iter().all(u8::is_ascii_digit),
        _ => false,
    }
}

/// Whether Go refuses `byte` unencoded in a host name or zone, as its `shouldEscape` does.
fn should_escape(byte: u8) -> bool {
    !(byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'_'
                | b'.'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'['
                | b']'
                | b'<'
                | b'>'
                | b'"'
        ))
}

/// Percent-decode `bytes`, enforcing the mode-specific restrictions Go applies.
pub(super) fn unescape(bytes: &[u8], mode: EscapeMode) -> Option<Vec<u8>> {
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut offset = 0;
    while let Some(&byte) = bytes.get(offset) {
        match byte {
            b'%' => {
                let high = *bytes.get(offset.saturating_add(1))?;
                let low = *bytes.get(offset.saturating_add(2))?;
                if !high.is_ascii_hexdigit() || !low.is_ascii_hexdigit() {
                    return None;
                }
                let value = (unhex(high) << 4) | unhex(low);
                let escaped = bytes.get(offset..offset.saturating_add(3));
                if mode == EscapeMode::Host && unhex(high) < 8 && escaped != Some(&b"%25"[..]) {
                    return None;
                }
                if mode == EscapeMode::Zone && escaped != Some(&b"%25"[..]) && value != b' ' && should_escape(value) {
                    return None;
                }
                decoded.push(value);
                offset = offset.saturating_add(3);
            },
            byte => {
                if matches!(mode, EscapeMode::Host | EscapeMode::Zone) && byte < 0x80 && should_escape(byte) {
                    return None;
                }
                decoded.push(byte);
                offset = offset.saturating_add(1);
            },
        }
    }
    Some(decoded)
}

/// The value of one hex digit.
const fn unhex(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => 0,
    }
}

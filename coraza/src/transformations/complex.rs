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

//! Byte-oriented entity decoding and path normalization transformations.

use super::TransformationResult;

/// Decodes HTML5 character references as Go Coraza does.
///
/// Unknown references and bytes that are not UTF-8 are preserved.
pub fn html_entity_decode(input: &[u8]) -> TransformationResult {
    let decoded = super::html_entities::unescape(input);
    let changed = decoded != input;
    (decoded, changed, None)
}

/// Normalizes slash-separated paths using Go's `path.Clean` behavior.
///
/// A trailing slash is kept, and a path that ends in `/.` or `/..` gets one: it names a directory too
/// (RFC 3986, section 5.2.4).
pub(crate) fn normalise_path(input: &[u8]) -> TransformationResult {
    normalise_path_with(input, true)
}

/// `t:normalizePath` as Go Coraza gives it: a relative path gets no slash for a last `/.` or `/..`.
pub(crate) fn normalise_path_as_go(input: &[u8]) -> TransformationResult {
    normalise_path_with(input, input.first() == Some(&b'/'))
}

/// Whether [`normalise_path_as_go`] can give another output than [`normalise_path`].
pub(crate) fn path_can_differ(input: &[u8]) -> bool {
    input.first() != Some(&b'/') && ends_in_dot_segment(input)
}

/// Whether the last element of `path` is `.` or `..`.
fn ends_in_dot_segment(path: &[u8]) -> bool {
    path.ends_with(b"/.") || path.ends_with(b"/..")
}

/// [`normalise_path`], where `dot_directory` says whether a last `/.` or `/..` gets a slash.
fn normalise_path_with(input: &[u8], dot_directory: bool) -> TransformationResult {
    if input.is_empty() {
        return (Vec::new(), false, None);
    }

    let clean = clean_path(input);
    if clean == b"." {
        return (Vec::new(), true, None);
    }

    let directory = input.ends_with(b"/") || dot_directory && ends_in_dot_segment(input);
    let result = if directory && !clean.ends_with(b"/") {
        [clean.as_slice(), b"/"].concat()
    } else {
        clean
    };
    let changed = result != input;
    (result, changed, None)
}

/// Cleans a slash-separated byte path while preserving arbitrary bytes.
fn clean_path(path: &[u8]) -> Vec<u8> {
    let rooted = path.first() == Some(&b'/');
    let mut clean = Vec::with_capacity(path.len());
    let mut floor = 0;
    if rooted {
        clean.push(b'/');
        floor = 1;
    }

    for element in path.split(|&byte| byte == b'/') {
        match element {
            b"" | b"." => {},
            b".." if clean.len() > floor => {
                let parent = clean
                    .get(floor..)
                    .unwrap_or_default()
                    .iter()
                    .rposition(|&byte| byte == b'/')
                    .map_or(floor, |slash| floor + slash);
                clean.truncate(parent);
            },
            b".." if rooted => {},
            _ => {
                if clean.len() > usize::from(rooted) {
                    clean.push(b'/');
                }
                clean.extend_from_slice(element);
                if element == b".." {
                    floor = clean.len();
                }
            },
        }
    }

    if clean.is_empty() {
        clean.push(b'.');
    }
    clean
}

/// Normalizes a Windows path as Windows does when it opens one: without the trailing dots and spaces of each
/// element, or the NTFS stream suffixes that name the same file or directory.
///
/// The drive is set aside first, so `C:..\x` keeps its `..` and `C:\x\.` is rooted. A drive that only cleaning
/// brings to the front, as in `.\C:boot.ini`, is kept too, so that a rule still sees the name after it.
pub(crate) fn normalise_path_win(input: &[u8]) -> TransformationResult {
    let converted = slashed(input);
    let (mut drive, rest) = split_drive(&converted);
    let mut clean = normalise_path(rest).0;
    // `C:./x` is read as `C:/x`, so that a rule for `/x` still matches. A `..` stays visible, as in `C:./../x`.
    if !drive.is_empty() && rest.starts_with(b"./") && !clean.starts_with(b"../") {
        clean = normalise_path(rest.get(1..).unwrap_or_default()).0;
    }
    let mut rest = clean.as_slice();
    if drive.is_empty() {
        (drive, rest) = split_drive(&clean);
    }

    let mut path = strip_trailing_dots_and_spaces(rest);
    if path.contains(&b':') {
        // Removing a stream can expose dots and spaces again, as in `file.txt. :s`.
        path = strip_trailing_dots_and_spaces(&strip_streams(&path, false));
    }
    if !drive.is_empty() {
        path = [drive, &path].concat();
    }
    let changed = path != input;
    (path, changed, None)
}

/// `t:normalizePathWin` as Go Coraza gives it. It sets a drive aside only before a name or dots, as in `C:..\x`, and
/// removes a stream without dropping elements or adding slashes.
pub(crate) fn normalise_path_win_as_go(input: &[u8]) -> TransformationResult {
    let converted = slashed(input);
    let (drive, rest) = split_relative_drive(&converted);
    let clean = [drive, &normalise_path_as_go(rest).0].concat();
    let (drive, rest) = split_relative_drive(&clean);
    let trimmed = [drive, &strip_trailing_dots_and_spaces(rest)].concat();
    let (drive, rest) = split_drive(&trimmed);
    let streamless = [drive, &strip_streams(rest, true)].concat();
    let (drive, rest) = split_relative_drive(&streamless);
    let path = [drive, &strip_trailing_dots_and_spaces(rest)].concat();
    let changed = path != input;
    (path, changed, None)
}

/// Whether [`normalise_path_win_as_go`] can give another output than [`normalise_path_win`]: for a leading drive, a
/// directory index stream, or a relative path that ends in `/.` or `/..`.
pub(crate) fn win_path_can_differ(input: &[u8]) -> bool {
    let slash = |byte: u8| byte == b'/' || byte == b'\\';
    matches!(input, [letter, b':', ..] if letter.is_ascii_alphabetic())
        || input.contains(&b':') && input.windows(2).any(|pair| pair == b":$")
        || !input.first().is_some_and(|&byte| slash(byte))
            && matches!(input, [.., separator, b'.'] | [.., separator, b'.', b'.'] if slash(*separator))
}

/// `path` with its backslashes as slashes.
fn slashed(path: &[u8]) -> Vec<u8> {
    path.iter()
        .map(|&byte| if byte == b'\\' { b'/' } else { byte })
        .collect()
}

/// Splits a leading drive off only before a name or dots, as Go Coraza does.
fn split_relative_drive(path: &[u8]) -> (&[u8], &[u8]) {
    match split_drive(path) {
        (drive @ [_, _], rest @ [next, ..]) if *next != b'/' => (drive, rest),
        _ => (&[], path),
    }
}

/// Splits a leading drive such as `C:` off, or gives an empty one.
fn split_drive(path: &[u8]) -> (&[u8], &[u8]) {
    match path.split_at_checked(2) {
        Some((drive @ [letter, b':'], rest)) if letter.is_ascii_alphabetic() => (drive, rest),
        _ => (&[], path),
    }
}

/// Cuts the last path element at its first colon, which starts an NTFS stream name, and removes a directory index
/// stream from each element. Another colon before the last one stays, since a data stream has no children.
///
/// `a/.::$INDEX_ALLOCATION/b` becomes `a/b`, but a first element keeps its slash. A `..` stays: cleaning `passwd/..:s`
/// would hide the name before it. `as_go` leaves the element that is left of a stream and adds no slash, as Go Coraza
/// does.
fn strip_streams(path: &[u8], as_go: bool) -> Vec<u8> {
    let (path, trailing_slash) = match path.strip_suffix(b"/") {
        Some(path) => (path, &b"/"[..]),
        None => (path, &b""[..]),
    };
    let mut stripped = Vec::with_capacity(path.len() + 1);
    let mut elements = path.split(|&byte| byte == b'/').peekable();
    while let Some(element) = elements.next() {
        let name = strip_directory_stream(element);
        let index = !as_go && name.len() < element.len();
        if index && matches!(name, b"" | b".") && !stripped.is_empty() {
            continue;
        }
        if elements.peek().is_some() {
            stripped.extend_from_slice(name);
            stripped.push(b'/');
        } else {
            stripped.extend(name.iter().take_while(|&&byte| byte != b':'));
            // Only a directory has an index stream.
            stripped.extend_from_slice(if index { b"/" } else { trailing_slash });
        }
    }
    stripped
}

/// Removes the index stream suffix that NTFS resolves to the directory itself.
fn strip_directory_stream(element: &[u8]) -> &[u8] {
    for suffix in [&b"::$INDEX_ALLOCATION"[..], b":$I30:$INDEX_ALLOCATION"] {
        if let Some((name, end)) = element.split_at_checked(element.len().saturating_sub(suffix.len()))
            && end.eq_ignore_ascii_case(suffix)
        {
            return name;
        }
    }
    element
}

/// Removes trailing dots and spaces from Windows path elements.
///
/// An element with nothing else is dropped, but the slash next to a first or last one stays.
fn strip_trailing_dots_and_spaces(path: &[u8]) -> Vec<u8> {
    let mut stripped = Vec::with_capacity(path.len());
    let mut first = true;
    let mut elements = path.split(|&byte| byte == b'/').peekable();
    while let Some(element) = elements.next() {
        let name = if element.iter().all(|&byte| byte == b'.') {
            element
        } else {
            let end = element
                .iter()
                .rposition(|&byte| byte != b'.' && byte != b' ')
                .map_or(0, |last| last + 1);
            element.get(..end).unwrap_or_default()
        };
        if name.is_empty() && !element.is_empty() && !first && elements.peek().is_some() {
            continue;
        }
        if !first {
            stripped.push(b'/');
        }
        stripped.extend_from_slice(name);
        first = false;
    }
    stripped
}

#[cfg(test)]
mod tests {
    use super::{
        html_entity_decode, normalise_path, normalise_path_as_go, normalise_path_win, normalise_path_win_as_go,
        path_can_differ, win_path_can_differ,
    };

    // Go Coraza 3.9.0's outputs, for inputs where ours differs: the predicate must say so.
    #[test]
    fn the_go_readings_give_go_coraza_outputs() {
        for (input, output) in [
            (b"admin/.".as_slice(), b"admin".as_slice()),
            (b"a/b/..", b"a"),
            (b".git/.", b".git"),
        ] {
            assert_ne!(normalise_path(input).0, output, "input: {input:?}");
            assert_eq!(
                normalise_path_as_go(input),
                (output.to_vec(), true, None),
                "input: {input:?}"
            );
            assert!(path_can_differ(input), "input: {input:?}");
        }
        for (input, output) in [
            (br"admin\.".as_slice(), b"admin".as_slice()),
            (br"C:\..\..\windows/win.ini", b"../windows/win.ini"),
            (br"C:\..\x", b"x"),
            (br"c:.\foo.", b"c:foo"),
            (br"C:\u\.ssh\.", b"C:/u/.ssh"),
            (b"C:./.history", b"C:.history"),
            (b"C:./..", b"C:.."),
            (b"/.git::$INDEX_ALLOCATION", b"/.git"),
            (b"/etc/::$INDEX_ALLOCATION/passwd", b"/etc//passwd"),
            (b"/admin/:::$INDEX_ALLOCATION", b"/admin/"),
            (b"a/:::$INDEX_ALLOCATION", b"a/"),
        ] {
            assert_ne!(normalise_path_win(input).0, output, "input: {input:?}");
            assert_eq!(
                normalise_path_win_as_go(input),
                (output.to_vec(), true, None),
                "input: {input:?}"
            );
            assert!(win_path_can_differ(input), "input: {input:?}");
        }
    }

    #[test]
    fn html_entity_decode_reports_every_change() {
        for (input, output, changed) in [
            (b"&lt;".as_slice(), b"<".as_slice(), true),
            // `&nGt;` decodes to one byte more than it takes, so this output is as long as the input.
            (
                b"&lt;script>&nGt;&nGt;&nGt;",
                "<script>\u{226b}\u{20d2}\u{226b}\u{20d2}\u{226b}\u{20d2}".as_bytes(),
                true,
            ),
            (b"plain &unknown", b"plain &unknown", false),
        ] {
            assert_eq!(
                html_entity_decode(input),
                (output.to_vec(), changed, None),
                "input: {input:?}"
            );
        }
    }

    #[test]
    fn normalise_path_cleans_and_keeps_directory_slashes() {
        for (input, output) in [
            (b"".as_slice(), b"".as_slice()),
            (b"/foo/bar/baz", b"/foo/bar/baz"),
            (b"/foo/bar\0/baz", b"/foo/bar\0/baz"),
            (b"x", b"x"),
            (b".", b""),
            (b"./", b""),
            (b"./..", b"../"),
            (b"./../", b"../"),
            (b"..", b".."),
            (b"../", b"../"),
            (b"../.", b"../"),
            (b".././", b"../"),
            (b"../..", b"../../"),
            (b"../../", b"../../"),
            (b"/dir/foo//bar", b"/dir/foo/bar"),
            (b"/foo//bar/", b"/foo/bar/"),
            (b"dir/../foo", b"foo"),
            (b"dir/../../foo", b"../foo"),
            (b"dir/./.././../../foo/bar", b"../../foo/bar"),
            (b"dir/./.././../../foo/bar/.", b"../../foo/bar/"),
            (b"dir/./.././../../foo/bar/./", b"../../foo/bar/"),
            (b"dir/./.././../../foo/bar/..", b"../../foo/"),
            (b"dir/./.././../../foo/bar/../", b"../../foo/"),
            (b"dir/./.././../../foo/bar/", b"../../foo/bar/"),
            (b"dir//.//..//.//..//..//foo//bar", b"../../foo/bar"),
            (b"dir//.//..//.//..//..//foo//bar//", b"../../foo/bar/"),
            (b"dir/subdir/subsubdir/subsubsubdir/../../..", b"dir/"),
            (b"dir/./subdir/./subsubdir/./subsubsubdir/../../..", b"dir/"),
            (b"dir/./subdir/../subsubdir/../subsubsubdir/..", b"dir/"),
            (b"/dir/./subdir/../subsubdir/../subsubsubdir/../", b"/dir/"),
            (b"../../foo", b"../../foo"),
            (b"/./.././../../../../../../../\0/../etc/./passwd", b"/etc/passwd"),
            (b"/a/../\xff//b", b"/\xff/b"),
            (b"a\\..\\b", b"a\\..\\b"),
            (b"/admin/.", b"/admin/"),
            (b"/.git/x/..", b"/.git/"),
            (b"/a/..", b"/"),
            (b"/admin/...", b"/admin/..."),
            (b"/admin", b"/admin"),
        ] {
            let (result, changed, error) = normalise_path(input);
            assert_eq!(result, output, "input: {input:?}");
            assert_eq!(changed, result != input, "input: {input:?}");
            assert_eq!(error, None);
        }
    }

    #[test]
    fn normalise_path_win_matches_windows_opening_rules() {
        for (input, output) in [
            (b"".as_slice(), b"".as_slice()),
            (br"\foo\bar\baz", b"/foo/bar/baz"),
            (br"C:\inetpub\wwwroot\index.html", b"C:/inetpub/wwwroot/index.html"),
            (br"..\..\etc\passwd", b"../../etc/passwd"),
            (br"foo\..\bar", b"bar"),
            (b".", b""),
            (b".\\", b""),
            (b".\\..", b"../"),
            (b".\\..\\", b"../"),
            (b"..", b".."),
            (b"..\\", b"../"),
            (b"..\\.", b"../"),
            (b"..\\.\\", b"../"),
            (b"..\\..", b"../../"),
            (b"..\\..\\", b"../../"),
            (br"\dir\foo\\bar", b"/dir/foo/bar"),
            (br"dir\foo\\bar\", b"dir/foo/bar/"),
            (br"dir\..\foo", b"foo"),
            (br"dir\..\..\foo", b"../foo"),
            (br"dir\.\..\.\..\..\foo\bar", b"../../foo/bar"),
            (br"dir\.\..\.\..\..\foo\bar\.", b"../../foo/bar/"),
            (br"dir\.\..\.\..\..\foo\bar\.\", b"../../foo/bar/"),
            (br"dir\.\..\.\..\..\foo\bar\..", b"../../foo/"),
            (br"dir\.\..\.\..\..\foo\bar\..\", b"../../foo/"),
            (br"dir\.\..\.\..\..\foo\bar\", b"../../foo/bar/"),
            (br"dir\\.\\..\\.\\..\\..\\foo\\bar", b"../../foo/bar"),
            (br"dir\\.\\..\\.\\..\\..\\foo\\bar\\", b"../../foo/bar/"),
            (br"dir\subdir\subsubdir\subsubsubdir\..\..\..", b"dir/"),
            (br"dir\.\subdir\.\subsubdir\.\subsubsubdir\..\..\..", b"dir/"),
            (br"dir\.\subdir\..\subsubdir\..\subsubsubdir\..", b"dir/"),
            (br"\dir\.\subdir\..\subsubdir\..\subsubsubdir\..\", b"/dir/"),
            (br"C:\inetpub\wwwroot\web.config.", b"C:/inetpub/wwwroot/web.config"),
            (
                br"C:\inetpub\wwwroot\web.config::$DATA",
                b"C:/inetpub/wwwroot/web.config",
            ),
            (
                br"C:\inetpub\wwwroot\web.config:hidden",
                b"C:/inetpub/wwwroot/web.config",
            ),
            (br"C:\path\web.config:$DATA\", b"C:/path/web.config/"),
            (br"C:\ \file.txt", b"C:/file.txt"),
            (b"\\a\\..\\\xff", b"/\xff"),
            (br"\admin\.", b"/admin/"),
            // A blank first or last element leaves its slash.
            (br"  \tmp\x", b"/tmp/x"),
            (b"/app/WEB-INF/ ", b"/app/WEB-INF/"),
            (b" / ", b"/"),
            (b" ", b""),
            (b"a/ /b", b"a/b"),
            // The drive is not part of the first element.
            (br"C:..\..\secret.txt", b"C:../../secret.txt"),
            (br"c:.\foo.", b"c:/foo"),
            (br"C:\..\x", b"C:/x"),
            (br"C:\u\.ssh\.", b"C:/u/.ssh/"),
            (br"x\.git\.", b"x/.git/"),
            (br"C:x\.git\.", b"C:x/.git/"),
            (br".\C:\.git\.", b"C:/.git/"),
            (b"C:..", b"C:.."),
            (b"C:.//.history", b"C:/.history"),
            (b"C:./..", b"C:../"),
            (b"C:./../../x", b"C:../../x"),
            (b"C:./..data/x", b"C:/..data/x"),
            (br"1:..\x", b"1:/x"),
            // Index streams name the directory; other colons in a parent stay.
            (b"/.git::$INDEX_ALLOCATION/HEAD", b"/.git/HEAD"),
            (br"ab:s1\b:$i30:$index_allocation\c:s2", b"ab:s1/b/c"),
            (b"/C:/boot.ini", b"/C:/boot.ini"),
            (b"dir::$INDEX_ALLOCATION./x", b"dir/x"),
            (b"a/file.txt::$DATA/ ", b"a/file.txt/"),
            (b"file.txt. :s", b"file.txt"),
            // A directory keeps its slash, and an element that names no other one is dropped.
            (b"/.git::$INDEX_ALLOCATION", b"/.git/"),
            (br"C:\u\.ssh:$I30:$INDEX_ALLOCATION\", b"C:/u/.ssh/"),
            (b"/etc/.::$INDEX_ALLOCATION/passwd", b"/etc/passwd"),
            (b"C:/windows/win.ini/..:x", b"C:/windows/win.ini/.."),
            (b"x//.git/.::$DATA", b"x/.git/."),
            (b".::$INDEX_ALLOCATION/proc/1", b"./proc/1"),
            (b"/etc/::$INDEX_ALLOCATION/passwd", b"/etc/passwd"),
            (b"/admin/.::$INDEX_ALLOCATION", b"/admin/"),
            (b"/admin/::$INDEX_ALLOCATION", b"/admin/"),
            // A rule can match the two slashes; Go's reading gives one.
            (b"/admin/:::$INDEX_ALLOCATION", b"/admin//"),
            (b"a/:::$INDEX_ALLOCATION", b"a//"),
            (b"/admin/.:$I30:$INDEX_ALLOCATION/", b"/admin/"),
            (b".::$INDEX_ALLOCATION", b"./"),
            // A drive that cleaning brings to the front.
            (br".\C:boot.ini", b"C:boot.ini"),
            (b"x/../C:boot.ini", b"C:boot.ini"),
        ] {
            let (result, changed, error) = normalise_path_win(input);
            assert_eq!(result, output, "input: {input:?}");
            assert_eq!(changed, result != input, "input: {input:?}");
            assert_eq!(error, None);
        }
    }
}

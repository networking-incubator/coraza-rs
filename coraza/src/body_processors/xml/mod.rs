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

//! XML body parsing with the behavior of Go Coraza's XML body processor, but for what it refuses that Go reads: a
//! DOCTYPE with more than its name and comments, any other
//! directive, a character XML does not allow in a comment or instruction, a body that ends in a token unless a body
//! limit cut it there, and values past the argument limit. It reads content in the elements that HTML has always empty,
//! such as `<link>`, which Go refuses.

mod decoder;
mod joined;
mod tables;

use decoder::{DecodeError, Decoder, Token};
use joined::Joined;

use crate::{
    body_processors::budget::{MemoryBudget, insert_growth},
    collection::{Growth, Map},
};

/// Bytes charged to a host's memory budget for each value beyond its text when the values go to a plain list, as in
/// the tests below: the entry, with the growth slack of the vector that holds it, and the allocation overhead of
/// the text. The collection charges from the shape of its own lists instead, see [`CollectionSink`].
///
/// Without a host budget only the argument limit bounds the output. Go Coraza has no bound: each value is one more
/// evaluation of every rule that reads XML, so a body of bare attributes would cost each such rule one evaluation per
/// two bytes.
#[cfg(test)]
const VALUE_OVERHEAD_BYTES: usize = 128;

/// The budget charge for one value of `len` bytes that goes to a plain list.
#[cfg(test)]
pub(super) fn value_cost(len: usize) -> usize {
    VALUE_OVERHEAD_BYTES.saturating_add(len)
}

/// The `REQUEST_XML` key of attribute values.
const ATTRIBUTE_KEY: &[u8] = b"//@*";

/// The `REQUEST_XML` key of text.
const TEXT_KEY: &[u8] = b"/*";

/// Where the parser puts the values it reads, in document order.
trait Sink {
    /// What an attribute value of `len` bytes costs once it is stored, and while it is.
    fn attribute_cost(&self, len: usize) -> Growth;

    /// What a text segment of `len` bytes costs, as for [`Sink::attribute_cost`].
    fn text_cost(&self, len: usize) -> Growth;

    /// An attribute value.
    fn attribute(&mut self, value: String);

    /// A text value: a trimmed piece, or pieces joined.
    fn text(&mut self, value: Vec<u8>);

    /// The text values of this parse by number.
    fn texts<'s>(&'s self) -> impl Clone + Fn(usize) -> &'s [u8]
    where
        Self: Sized;

    /// Takes back the last `count` attribute values, which belonged to a start tag the input, the budget or the limit
    /// ended in.
    fn discard_attributes(&mut self, count: usize);

    /// The values it holds, those it held before the parse included, which the argument limit bounds.
    fn value_count(&self) -> usize;
}

/// Publishes values straight into `REQUEST_XML`, so the document is never held beside its collection.
struct CollectionSink<'a> {
    /// The collection.
    map: &'a mut Map,
    /// Values `//@*` held before the parse, which a failed parse restores.
    attributes_before: usize,
    /// Values `/*` held before the parse.
    text_before: usize,
    /// Attribute values this parse added.
    attributes_added: usize,
}

impl<'a> CollectionSink<'a> {
    /// Publish into `map`.
    fn new(map: &'a mut Map) -> Self {
        Self {
            attributes_before: map.values(ATTRIBUTE_KEY).count(),
            text_before: map.values(TEXT_KEY).count(),
            attributes_added: 0,
            map,
        }
    }

    /// The parse ended and its values stay. Attribute values have always come before the text in the
    /// collection's key order, whichever the document reached first.
    fn finish(self) {
        self.map.order_before(ATTRIBUTE_KEY, TEXT_KEY);
    }

    /// The parse failed, and Go keeps nothing of a document it cannot read: take its values back.
    fn rollback(self) {
        self.map.truncate_values(ATTRIBUTE_KEY, self.attributes_before);
        self.map.truncate_values(TEXT_KEY, self.text_before);
    }
}

impl Sink for CollectionSink<'_> {
    fn attribute_cost(&self, len: usize) -> Growth {
        insert_growth(&[&*self.map], ATTRIBUTE_KEY, len)
    }

    fn text_cost(&self, len: usize) -> Growth {
        insert_growth(&[&*self.map], TEXT_KEY, len)
    }

    fn attribute(&mut self, value: String) {
        self.map.add_owned(ATTRIBUTE_KEY, value.into_bytes());
        self.attributes_added = self.attributes_added.saturating_add(1);
    }

    fn text(&mut self, value: Vec<u8>) {
        self.map.add_owned(TEXT_KEY, value);
    }

    fn texts<'s>(&'s self) -> impl Clone + Fn(usize) -> &'s [u8] {
        let values = self.map.indexed_values(TEXT_KEY);
        move |index| values(self.text_before.saturating_add(index)).unwrap_or_default()
    }

    fn discard_attributes(&mut self, count: usize) {
        self.attributes_added = self.attributes_added.saturating_sub(count);
        self.map.truncate_values(
            ATTRIBUTE_KEY,
            self.attributes_before.saturating_add(self.attributes_added),
        );
    }

    fn value_count(&self) -> usize {
        self.map.value_count()
    }
}

/// What a document may hold.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// The most values the collection may hold.
    pub(crate) values: usize,
    /// The most elements that may be open at once.
    pub(crate) depth: usize,
}

/// Why a body is an error although the values read from it stay in the collection.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    /// The host's memory budget ran out; the message names its size, or is that of the error found before it did.
    MemoryBudget(String),
    /// The collection held as many values as the argument limit allows and the document had more; the message
    /// names the limit, or is that of the error found before.
    ArgumentLimit(String),
    /// An `&` starts no reference to a predefined entity or a character, or elements nest past the depth limit, where
    /// reading ends; the message is of the first.
    Syntax(String),
    /// The body is not one complete document: its root element is missing or not closed, or has text or another
    /// element outside it, or end tags are missing in it where a void element of HTML has content.
    NotDocument,
}

impl Stop {
    /// What the body error says.
    pub(crate) fn into_message(self) -> String {
        match self {
            Self::MemoryBudget(message) | Self::ArgumentLimit(message) | Self::Syntax(message) => message,
            Self::NotDocument => "body is not a complete XML document".to_owned(),
        }
    }
}

/// Parse a request body into `REQUEST_XML`, accepting a document without its end only when `truncated`, a body limit
/// having cut the rest of it.
///
/// Values go into `collection` as they are read, charged to the host's `memory` budget before each is allocated,
/// until the collection holds as many as `limits` allows. A document that outgrows the budget or has more values keeps
/// the values before that point, and the [`Stop`] returned says which ended it. A document the decoder rejects leaves
/// the collection as it found it, and returns the decoder's message.
///
/// # Errors
///
/// The syntax error that made Go reject the document, or what this parser refuses beyond it (see the module docs).
pub(crate) fn parse_into(
    body: &[u8],
    memory: MemoryBudget,
    limits: Limits,
    truncated: bool,
    collection: &mut Map,
) -> Result<Option<Stop>, String> {
    let mut sink = CollectionSink::new(collection);
    match read(body, memory, limits, truncated, &mut sink) {
        Ok(stop) => {
            sink.finish();
            Ok(stop)
        },
        Err(error) => {
            sink.rollback();
            Err(error.to_string())
        },
    }
}

/// Read as far as the decoder permits. Returns why it stopped early, if the budget ran out or the sink holds
/// as many values as `limits` allows.
fn read(
    xml: &[u8],
    memory: MemoryBudget,
    limits: Limits,
    truncated: bool,
    sink: &mut impl Sink,
) -> Result<Option<Stop>, DecodeError> {
    let mut decoder = Decoder::new(xml, memory, limits, truncated);
    let stop = read_tokens(&mut decoder, truncated, sink);
    // Also where the document stopped early, as its values stay, and that stop is the one to report. Those of a refused
    // one the caller takes back.
    let normalized = decoder.publish_normalized_attributes(sink);
    let (earlier, error) = match (stop, normalized) {
        (Ok(stop), Ok(())) => return Ok(stop),
        (Ok(stop), Err(error)) => (stop, error),
        (Err(error), _) => (None, error),
    };
    // Rules may compare the message, so a normalized value without room does not replace that of an earlier error.
    let message = earlier.map_or_else(|| error.to_string(), Stop::into_message);
    Ok(Some(match error {
        DecodeError::MemoryBudget { .. } => Stop::MemoryBudget(message),
        DecodeError::ArgumentLimit { .. } => Stop::ArgumentLimit(message),
        _ => return Err(error),
    }))
}

/// [`read`] until the document or what the budget or the limit admits of it ends.
fn read_tokens(decoder: &mut Decoder<'_>, truncated: bool, sink: &mut impl Sink) -> Result<Option<Stop>, DecodeError> {
    let mut joined = Joined::default();
    let (mut has_root, mut has_more_outside) = (false, false);
    // Parsers disagree on whose text the content of a void element is, and on what a missing end tag leaves open. Go
    // refuses the first, and this a body with both, as what is published is only one reading of it.
    let (mut has_void_content, mut has_missing_end) = (false, false);
    loop {
        let is_empty = decoder.ended_in_start_tag();
        match decoder.token(sink) {
            Ok(Some(Token::CharData(text))) => {
                let text_outside = || !matches!(text.trim_matches([' ', '\t', '\r', '\n']), "" | "\u{feff}");
                has_more_outside |= !joined.is_open() && text_outside();
                joined.text(text, decoder, sink)?;
            },
            // A start tag that the budget or the limit ended in, or that the budget has no room to open, gives nothing:
            // here and below, the attributes it had handed over are taken back.
            Ok(Some(Token::Start { name })) => {
                has_more_outside |= has_root && !joined.is_open();
                has_root = true;
                joined.node(decoder, sink)?;
                joined
                    .start(name.is_void(), decoder)
                    .inspect_err(|_| decoder.discard_attributes(sink))?;
            },
            Ok(Some(Token::End(_))) => {
                let has_end_tag = !decoder.closes_outer_element();
                has_missing_end |= !has_end_tag;
                has_void_content |= has_end_tag && !is_empty && joined.is_in_void();
                joined.end(has_end_tag, decoder, sink)?;
            },
            Ok(Some(Token::Other)) => {},
            Ok(None) => break,
            // Between tokens, with elements open, the document is incomplete, but what it holds is read. Within a
            // token it is a syntax error, as a backend's parser in recover mode keeps what the token had read, or reads
            // on past what this one skips. A body limit's cut (Go's `ProcessPartial`) ends a token the same way, and
            // what the token had read is published: the complete attributes of a start tag, the part of a quoted or an
            // unquoted value the cut reached, the text before a reference. A comment, an instruction and a
            // directive publish nothing, cut or whole, and neither does an attribute or element name the cut
            // ended in. Only what the cut left unread goes uninspected, as past any cut. Three cuts are errors
            // below, never reaching this arm: in a CDATA section and in a UTF-8 character of text or of a quoted
            // value, as in Go, and in a reference when the text it ends, the reference as written included, holds a
            // forbidden character or broken UTF-8, where Go accepts and drops the text and this engine fails closed.
            // A cut in the start tag of a second root element is no error of its own, but the element is one.
            Err(DecodeError::UnexpectedEof { in_token, .. }) if truncated || !in_token => {
                has_more_outside |= has_root && !joined.is_open() && decoder.ended_in_start_tag();
                break;
            },
            Err(error) => {
                decoder.discard_attributes(sink);
                return Err(error);
            },
        }
    }
    // A body limit's cut may leave a document without its end, or with no root element yet.
    let is_document =
        !has_more_outside && !(has_void_content && has_missing_end) && (truncated || has_root && !joined.is_open());
    while joined.is_open() {
        joined.end(false, decoder, sink)?;
    }
    joined.finish(decoder, sink)?;
    Ok(match decoder.kept_error() {
        Some(error) => Some(Stop::Syntax(error.to_string())),
        None => (!is_document).then_some(Stop::NotDocument),
    })
}

/// XML attributes and text as the tests below compare them.
#[cfg(test)]
#[derive(Debug, Default)]
struct Document {
    /// Attribute values in document order.
    attribute_values: Vec<String>,
    /// Non-empty text segments, trimmed and in document order.
    text: Vec<String>,
    /// Why the body is an error although its values are kept, if it is.
    stop: Option<Stop>,
}

#[cfg(test)]
impl Sink for Document {
    fn attribute_cost(&self, len: usize) -> Growth {
        Growth {
            grown: value_cost(len),
            freed: 0,
        }
    }

    fn text_cost(&self, len: usize) -> Growth {
        self.attribute_cost(len)
    }

    fn attribute(&mut self, value: String) {
        self.attribute_values.push(value);
    }

    fn text(&mut self, value: Vec<u8>) {
        self.text.push(String::from_utf8_lossy(&value).into_owned());
    }

    fn texts<'s>(&'s self) -> impl Clone + Fn(usize) -> &'s [u8] {
        |index| self.text.get(index).map(String::as_bytes).unwrap_or_default()
    }

    fn discard_attributes(&mut self, count: usize) {
        let keep = self.attribute_values.len().saturating_sub(count);
        self.attribute_values.truncate(keep);
    }

    fn value_count(&self) -> usize {
        self.attribute_values.len().saturating_add(self.text.len())
    }
}

/// No limits, for the tests of what is read.
#[cfg(test)]
const NO_LIMITS: Limits = Limits {
    values: usize::MAX,
    depth: usize::MAX,
};

#[cfg(test)]
impl Document {
    /// Whether the memory budget stopped the parse.
    fn is_memory_stopped(&self) -> bool {
        matches!(self.stop, Some(Stop::MemoryBudget(_)))
    }

    /// Parse under `memory`, the host's budget, and no argument limit: the collection's own tests cover that.
    fn read(xml: &[u8], memory: MemoryBudget) -> Result<Self, DecodeError> {
        let mut document = Self::default();
        document.stop = read(xml, memory, NO_LIMITS, false, &mut document)?;
        Ok(document)
    }
}

/// Parse a body as the transaction does by default, without a host budget.
#[cfg(test)]
fn parse(body: &[u8]) -> Result<Document, String> {
    Document::read(body, MemoryBudget::default()).map_err(|error| error.to_string())
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "XML budget tests use fixed documents")]
mod tests {
    use super::{Document, Limits, MemoryBudget, NO_LIMITS, Stop, parse, read, value_cost};
    use crate::{
        body_processors::budget::RULE_RESERVE_AFTER_STOP_BYTES as RESERVE, collection::Map,
        config::DEFAULT_ARGUMENT_LIMIT as LIMIT, types::RuleVariable,
    };

    /// A document with one attribute value and two text values, `a`, `b` and `c`.
    const THREE_VALUES: &[u8] = b"<r x=\"a\"><i>b</i><i>c</i></r>";

    /// [`super::parse_into`] with a limit of `values` alone.
    fn parse_into(
        body: &[u8],
        memory: MemoryBudget,
        values: usize,
        truncated: bool,
        map: &mut Map,
    ) -> Result<Option<Stop>, String> {
        super::parse_into(body, memory, Limits { values, ..NO_LIMITS }, truncated, map)
    }

    /// Parses `body` into a fresh collection under the default argument limit: what that returns, and the values
    /// the collection then holds.
    fn parse_counted(body: &[u8]) -> (Result<Option<Stop>, String>, usize) {
        let mut map = collection();
        let stop = parse_into(body, MemoryBudget::default(), LIMIT, false, &mut map);
        (stop, map.value_count())
    }

    /// The stop at the default argument limit.
    fn limit_stop() -> Stop {
        Stop::ArgumentLimit(format!("parsed XML exceeds the {LIMIT} value argument limit"))
    }

    #[test]
    fn valid_documents_are_refused_at_the_argument_limit_and_not_before() {
        // Sixteen copies of `<a b="c">d</a>` is 224 bytes and 32 values.
        for copies in [1, 15, 16, 17, 31, 32, 33, 100, 500, 501, 1000, 50_000] {
            let body = format!("<r>{}</r>", "<a b=\"c\">d</a>".repeat(copies));
            let expected = if 2 * copies <= LIMIT { None } else { Some(limit_stop()) };
            assert_eq!(
                parse_counted(body.as_bytes()),
                (Ok(expected), (2 * copies).min(LIMIT)),
                "{copies} copies"
            );
        }
        // The same shapes the other way round, and the densest list. A tag the limit stops in keeps none of its
        // attributes.
        for count in (1..200).chain([4096, 100_000]) {
            for (unit, values) in [
                ("<i>1</i>", 1),
                ("<a b c d e f g h/>", 7),
                ("<a b=\"c\"/>", 1),
                ("<a b=\"c\">d</a>", 2),
            ] {
                let body = format!("<r>{}</r>", unit.repeat(count));
                let (stop, published) = parse_counted(body.as_bytes());
                if count * values <= LIMIT {
                    assert_eq!((stop, published), (Ok(None), count * values), "{count} of {unit}");
                } else {
                    assert_eq!(stop, Ok(Some(limit_stop())), "{count} of {unit}");
                    assert_eq!(published, LIMIT / values * values, "{count} of {unit}");
                }
            }
        }
        // And the bare-attribute flood in one tag, the densest of all, which keeps nothing.
        let mut body = b"<r".to_vec();
        body.extend(std::iter::repeat_n(*b" b", 100_000).flatten());
        body.extend_from_slice(b"></r>");
        assert_eq!(parse_counted(&body), (Ok(Some(limit_stop())), 0));
    }

    #[test]
    fn the_argument_limit_counts_attributes_text_and_what_was_there_before() {
        // A thousand values pass, and the next stops the parse with the thousand before it kept.
        let exactly = "<i>1</i>".repeat(LIMIT);
        assert_eq!(parse_counted(format!("<r>{exactly}</r>").as_bytes()), (Ok(None), LIMIT));
        assert_eq!(
            parse_counted(format!("<r>{exactly}<i>2</i></r>").as_bytes()),
            (Ok(Some(limit_stop())), LIMIT)
        );
        // Attributes and text count together.
        let mixed = "<i a=\"1\">2</i>".repeat(LIMIT / 2);
        assert_eq!(parse_counted(format!("<r>{mixed}</r>").as_bytes()), (Ok(None), LIMIT));
        for extra in ["<i>3</i>", "<i a=\"3\"/>"] {
            let mut map = collection();
            let body = format!("<r>{mixed}{extra}</r>");
            let stop = parse_into(body.as_bytes(), MemoryBudget::default(), LIMIT, false, &mut map);
            assert_eq!(stop, Ok(Some(limit_stop())), "{extra}");
            assert!(map.iter().all(|(_, value)| value != b"3"), "{extra}");
            assert_eq!(map.value_count(), LIMIT, "{extra}");
        }
        // The attributes of the start tag the limit ended in are taken back, as a budget stop takes them back.
        let tag = format!("<r>{}<b x=\"x\" y=\"y\" z=\"z\"/></r>", "<i>1</i>".repeat(LIMIT - 2));
        let mut map = collection();
        assert_eq!(
            parse_into(tag.as_bytes(), MemoryBudget::default(), LIMIT, false, &mut map),
            Ok(Some(limit_stop()))
        );
        assert_eq!(map.value_count(), LIMIT - 2);
        assert!(map.iter().all(|(key, _)| key == "/*"));
        // Values the collection held before the parse count, and stay.
        let mut map = collection();
        map.add("/*", "earlier");
        assert_eq!(
            parse_into(
                format!("<r>{exactly}</r>").as_bytes(),
                MemoryBudget::default(),
                LIMIT,
                false,
                &mut map
            ),
            Ok(Some(limit_stop()))
        );
        assert_eq!(map.value_count(), LIMIT);
        assert_eq!(map.iter().next().map(|(_, value)| value), Some(&b"earlier"[..]));
        // A limit of one admits one value.
        let mut map = collection();
        let stop = parse_into(b"<r a=\"1\">2</r>", MemoryBudget::default(), 1, false, &mut map);
        assert_eq!(
            stop,
            Ok(Some(Stop::ArgumentLimit(
                "parsed XML exceeds the 1 value argument limit".to_owned()
            )))
        );
        assert_eq!(entries(&map), [("//@*".to_owned(), "1".to_owned())]);
    }

    #[test]
    fn a_limit_stop_inside_a_start_tag_can_leave_the_collection_below_the_limit() {
        // The values committed before the tag stay, and the tag the limit interrupts hands none of its attributes on,
        // the ones that fit the limit included: at a limit of two, a text value and a tag of two attributes leave one
        // value, not two.
        for (body, kept, stop) in [
            ("<r>x<b a=\"1\" b=\"2\"/></r>", &["x"][..], true),
            ("<r>x<b a=\"1\" b=\"2\"></b></r>", &["x"], true),
            ("<r a=\"1\" b=\"2\" c=\"3\"/>", &[], true),
            ("<r><i>x</i><i>y</i><b a=\"1\"/></r>", &["x", "y"], true),
            // A tag that fits is kept whole, and text after one that filled the limit is what stops.
            ("<r>x<b a=\"1\"/></r>", &["1", "x"], false),
            ("<r>x<b a=\"1\"/>y</r>", &["1", "x"], true),
            // A value with a line end in it counts twice, the second time after all others.
            ("<r a=\"1\n2\"/>", &["1\n2", "1 2"], false),
            ("<r a=\"1\n2\" b=\"3\"/>", &["1\n2", "3"], true),
            ("<r a=\"1\n2\">x</r>", &["1\n2", "x"], true),
            ("<r a=\"1\n2\"><i b=\"3\"/></r>", &["1\n2", "3"], true),
            // A tag that is taken back leaves room for that of one before it, and gets none itself.
            ("<r a=\"1\n2\" b=\"3\" c=\"4\"/>", &[], true),
            ("<r><i a=\"1\n2\"/><b a=\"3\n4\" b=\"5\"/></r>", &["1\n2", "1 2"], true),
        ] {
            let mut map = collection();
            let result = parse_into(body.as_bytes(), MemoryBudget::default(), 2, false, &mut map);
            let expected =
                stop.then(|| Stop::ArgumentLimit("parsed XML exceeds the 2 value argument limit".to_owned()));
            assert_eq!(result, Ok(expected), "{body}");
            let mut values: Vec<_> = entries(&map).into_iter().map(|(_, value)| value).collect();
            values.sort();
            assert_eq!(values, kept, "{body}");
        }
    }

    #[test]
    fn the_host_budget_is_charged_per_value_and_accepts_exactly_what_it_needs() {
        let needed = (1..4096_usize)
            .find(|&budget| {
                Document::read(THREE_VALUES, MemoryBudget::new(Some(budget)))
                    .unwrap()
                    .stop
                    .is_none()
            })
            .unwrap();
        assert!(needed >= 3 * value_cost(1), "three values at least: {needed}");
        let document = Document::read(THREE_VALUES, MemoryBudget::new(Some(needed))).unwrap();
        assert_eq!(document.attribute_values, ["a"]);
        assert_eq!(document.text, ["b", "c"]);
        let one_less = Document::read(THREE_VALUES, MemoryBudget::new(Some(needed - 1))).unwrap();
        assert_eq!(
            one_less.stop,
            Some(Stop::MemoryBudget(format!(
                "parsed XML exceeds the {} byte body memory budget",
                needed - 1
            )))
        );
    }

    /// A fresh `REQUEST_XML`.
    fn collection() -> Map {
        Map::new_case_sensitive(RuleVariable::RequestXML)
    }

    /// The keys and values of `map` as text, in order.
    fn entries(map: &Map) -> Vec<(String, String)> {
        map.iter()
            .map(|(key, value)| (key.to_owned(), String::from_utf8_lossy(value).into_owned()))
            .collect()
    }

    #[test]
    fn values_go_straight_into_the_collection_with_the_attributes_listed_first() {
        let mut map = collection();
        // Text comes before the first attribute, yet the attribute key has always been first.
        let message = parse_into(
            b"<r>head<i x=\"a\">b</i><i y=\"c\"/>tail</r>",
            MemoryBudget::default(),
            LIMIT,
            false,
            &mut map,
        );
        assert_eq!(message, Ok(None));
        assert_eq!(
            entries(&map),
            [
                ("//@*".to_owned(), "a".to_owned()),
                ("//@*".to_owned(), "c".to_owned()),
                ("/*".to_owned(), "head".to_owned()),
                ("/*".to_owned(), "b".to_owned()),
                ("/*".to_owned(), "tail".to_owned()),
                ("/*".to_owned(), "headtail".to_owned()),
                ("/*".to_owned(), "headbtail".to_owned()),
            ]
        );
        assert_eq!(map.value_count(), 7);
    }

    #[test]
    fn the_collection_holds_what_the_document_gives_for_every_budget_that_covers_it() {
        let body = b"<r a=\"1\"><i b=\"2\">x</i> y </r>";
        let mut expected = collection();
        assert_eq!(
            parse_into(body, MemoryBudget::default(), LIMIT, false, &mut expected),
            Ok(None)
        );
        let document = parse(body).unwrap();
        assert_eq!(document.attribute_values, ["1", "2"]);
        assert_eq!(document.text, ["x", "y", "x y"]);
        for budget in [1_000_000_usize, usize::MAX] {
            let mut map = collection();
            assert_eq!(
                parse_into(body, MemoryBudget::new(Some(budget)), LIMIT, false, &mut map),
                Ok(None)
            );
            assert_eq!(entries(&map), entries(&expected), "budget {budget}");
        }
    }

    #[test]
    fn a_syntax_error_takes_back_the_values_it_published_and_keeps_what_was_there() {
        let mut map = collection();
        map.add("/*", "earlier");
        map.add("other", "kept");
        let before = entries(&map);
        let message = parse_into(
            b"<r a=\"1\"><i b=\"2\">x</i></y></x>",
            MemoryBudget::default(),
            LIMIT,
            false,
            &mut map,
        );
        assert!(message.unwrap_err().starts_with("XML syntax error on line 1"));
        assert_eq!(entries(&map), before, "the collection is as it was found");
        assert_eq!(map.value_count(), 2);
        assert_eq!(map.len(), 2, "keys it created are gone too");
    }

    #[test]
    fn a_document_refused_past_a_bad_reference_leaves_the_collection_as_it_was() {
        for body in [
            &b"<r a=\"1\"><i b=\"2\">x</i>&p;</x>"[..],
            b"<r a=\"1\"><i b=\"&p;\"/><1/></r>",
            b"<r a=\"1\">x<!DOCTYPE r SYSTEM \"http://x/\"></r>",
        ] {
            let mut map = collection();
            map.add("/*", "earlier");
            let before = entries(&map);
            assert!(parse_into(body, MemoryBudget::default(), LIMIT, false, &mut map).is_err());
            assert_eq!(entries(&map), before, "{}", String::from_utf8_lossy(body));
        }
    }

    #[test]
    fn an_attribute_value_with_a_tab_or_a_line_end_is_also_published_normalized() {
        for (body, values) in [
            ("<r a=\"x\ny\"/>", &["x\ny", "x y"][..]),
            ("<r a=\"x\ry\"/>", &["x\ny", "x y"]),
            ("<r a=\"x\r\ny\"/>", &["x\ny", "x y"]),
            ("<r a=\"x\ty\"/>", &["x\ty", "x y"]),
            ("<r a=\"x\n\r\r\ny\"/>", &["x\n\n\ny", "x   y"]),
            ("<r a='\n\"'/>", &["\n\"", " \""]),
            // The character of a reference is no blank as written, also next to one.
            ("<r a=\"x&#9;&#10;&#13;y\"/>", &["x\t\n\ry"]),
            ("<r a=\"a&#10;b\nc\"/>", &["a\nb\nc", "a\nb c"]),
            ("<r a=\"a&#13;\nb&amp;\"/>", &["a\r\nb&", "a\r b&"]),
            // They come after all values as written.
            (
                "<r a=\"1\n2\" b=\"3\"><i c=\"4\t5\"/></r>",
                &["1\n2", "3", "4\t5", "1 2", "4 5"],
            ),
            // Blanks around a value are not in it, and a text value is not normalized.
            ("<r a\n=\n\"x y\"\n b=z\n c\n/>", &["x y", "z", "c"]),
            ("<r a=\"1\">x\ty</r>", &["1"]),
        ] {
            let document = parse(body.as_bytes()).unwrap();
            assert_eq!(document.stop, None, "{body:?}");
            assert_eq!(document.attribute_values, values, "{body:?}");
        }
        // An error that keeps the values as written keeps these too.
        for (body, values) in [
            (&b"<r a=\"\n&p;\"/>"[..], ["\n&p;", " &p;"]),
            (b"<r><i a=\"x\ny\"/></r>", ["x\ny", "x y"]),
        ] {
            let mut document = Document::default();
            let limits = Limits { depth: 1, ..NO_LIMITS };
            let stop = read(body, MemoryBudget::default(), limits, false, &mut document).unwrap();
            assert!(matches!(stop, Some(Stop::Syntax(_))), "{stop:?}");
            assert_eq!(document.attribute_values, values);
        }
    }

    #[test]
    fn a_normalized_attribute_value_takes_no_room_from_a_value_as_written() {
        let mixed =
            "<r a=\"1\n2\" b=\"3\">x<i c=\"4\t5\" d=\"\n\"/>y<i>z</i><i e=\"\r6\" f=\"\n\"/><i g=\"\n7\" h=\"8\"/></r>";
        // What the name takes while it is read leaves no room to note the value, and then room for both forms of it.
        let long_name = format!("<r {}=\"\n\"/>", "n".repeat(2000));
        let mark = |value: &str| value.replace(['\t', '\r', '\n'], "_");
        for body in [mixed, &long_name] {
            // The same document with nothing to normalize takes the same room for what is as written.
            let plain = mark(body);
            let limits = (0..24).map(|values| (values, None));
            // Without and with room for the reserve that the normalized values leave.
            let budgets = (0..4096).step_by(3).flat_map(|budget| [budget, RESERVE + budget]);
            for (values, budget) in limits.chain(budgets.map(|budget| (LIMIT, Some(budget)))) {
                for cut in (0..=body.len()).rev().step_by(body.len() / 6) {
                    let read_cut = |body: &str| {
                        let mut document = Document::default();
                        let limits = Limits { values, ..NO_LIMITS };
                        let kept = body.as_bytes().get(..cut).unwrap();
                        document.stop = read(kept, MemoryBudget::new(budget), limits, true, &mut document).unwrap();
                        document
                    };
                    let (all, written) = (read_cut(body), read_cut(&plain));
                    let context = format!("{values} values, {budget:?} bytes, {:?}", body.get(..cut));
                    assert_eq!(all.text, written.text, "{context}");
                    let kept = written.attribute_values.len();
                    let (first, normalized) = all.attribute_values.split_at_checked(kept).unwrap();
                    let first: Vec<_> = first.iter().map(|value| mark(value)).collect();
                    assert_eq!(first, written.attribute_values, "{context}");
                    let mut expected = first
                        .iter()
                        .filter(|value| value.contains('_'))
                        .map(|value| value.replace('_', " "));
                    let blanks = expected.clone().count();
                    assert!(
                        normalized.iter().all(|value| expected.any(|other| other == *value)),
                        "{context}"
                    );
                    if budget.is_none() {
                        assert_eq!(
                            normalized.len(),
                            blanks.min(values - written.text.len() - kept),
                            "{context}"
                        );
                    }
                    let is_whole = written.stop.is_none() && normalized.len() == blanks;
                    assert_eq!(all.stop.is_none(), is_whole, "{context}");
                }
            }
        }
    }

    #[test]
    fn a_normalized_attribute_value_is_added_where_a_budget_has_room_left_for_it() {
        let long_text = format!("<r a=\"1\n2\">{}</r>", "x".repeat(RESERVE + 5000));
        let mut map = collection();
        // Each document adds its own to what is there.
        for (body, budget, values) in [
            // It has to leave the rules their reserve.
            ("<r a=\"x\ty\"/>", Some(RESERVE), &["x\ty"][..]),
            ("<r a=\"x\ty\"/>", None, &["x\ty", "x y"]),
            // The text does not fit, and what it leaves is enough.
            (&long_text, Some(RESERVE + 4000), &["1\n2", "1 2"]),
        ] {
            let before = map.value_count();
            let result = parse_into(body.as_bytes(), MemoryBudget::new(budget), LIMIT, false, &mut map);
            let stop = budget
                .map(|budget| Stop::MemoryBudget(format!("parsed XML exceeds the {budget} byte body memory budget")));
            assert_eq!(result, Ok(stop));
            let added: Vec<_> = entries(&map).into_iter().skip(before).map(|(_, value)| value).collect();
            assert_eq!(added, values);
        }
    }

    #[test]
    fn an_uncommitted_start_tag_leaves_no_attributes() {
        let mut admitted = false;
        for budget in 0..4096 {
            let mut map = collection();
            let stop = parse_into(br#"<r a="1">"#, MemoryBudget::new(Some(budget)), LIMIT, true, &mut map).unwrap();
            if stop.is_none() {
                assert_eq!(map.value_count(), 1);
                admitted = true;
                break;
            }
            assert_eq!(map.value_count(), 0, "budget {budget}");
        }
        assert!(admitted, "test must reach a complete document");
    }

    #[test]
    fn the_host_budget_stops_the_parse_with_the_values_before_it_and_names_its_size() {
        let body = format!("<r>{}</r>", "<i>12345678</i>".repeat(1000));
        let mut map = collection();
        let message = parse_into(body.as_bytes(), MemoryBudget::new(Some(20_000)), LIMIT, false, &mut map).unwrap();
        assert_eq!(
            message,
            Some(Stop::MemoryBudget(
                "parsed XML exceeds the 20000 byte body memory budget".to_owned()
            ))
        );
        let kept = map.value_count();
        assert!(0 < kept && kept < 1000, "a prefix: {kept}");
        assert!(map.iter().all(|(key, value)| key == "/*" && value == b"12345678"));

        // A budget that covers the document admits it, and one too small for its first value refuses it.
        let mut map = collection();
        let message = parse_into(
            b"<r a=\"1\" b=\"2\" c=\"3\">x</r>",
            MemoryBudget::new(Some(1_000_000)),
            LIMIT,
            false,
            &mut map,
        );
        assert_eq!(message, Ok(None));
        let tiny = MemoryBudget::new(Some(100));
        let mut map = collection();
        assert!(
            parse_into(b"<r a=\"1\" b=\"2\" c=\"3\">x</r>", tiny, LIMIT, false, &mut map)
                .unwrap()
                .is_some()
        );
        assert_eq!(map.value_count(), 0, "not even the first value fits a hundred bytes");
    }

    #[test]
    fn scratch_is_given_back_when_its_token_ends() {
        // Whitespace, comments and instructions between the values hold nothing once read, so a budget for the
        // values and a little scratch must be enough however many of them there are.
        let filler = "  <!-- comment --> <?pi data?> \n".repeat(2000);
        let body = format!("<r>{filler}<i>x</i>{filler}</r>");
        let budget = MemoryBudget::new(Some(value_cost(1) + 4096));
        let document = Document::read(body.as_bytes(), budget).unwrap();
        assert_eq!(document.stop, None);
        assert_eq!(document.text, ["x"]);
    }

    #[test]
    fn one_huge_token_is_refused_before_it_is_read_and_siblings_reuse_the_nesting_they_charged() {
        let budget = MemoryBudget::new(Some(100_000));
        for body in [
            format!("<r>{}</r>", "x".repeat(1_000_000)),
            format!("<r a=\"{}\"/>", "x".repeat(1_000_000)),
            format!("<{}/>", "x".repeat(1_000_000)),
            format!("<?xml version=\"1.0\" {}?><r/>", "x".repeat(1_000_000)),
            format!("<r a={}/>", "x".repeat(1_000_000)),
            format!("<r>{}</r>", "&amp;".repeat(200_000)),
        ] {
            let document = Document::read(body.as_bytes(), budget).unwrap();
            assert!(document.is_memory_stopped(), "{:?}", body.get(..30));
            assert!(document.text.is_empty() && document.attribute_values.is_empty());
        }

        // Siblings at the same depth hold the stack once.
        let siblings = format!("<r>{}</r>", "<a/>".repeat(50_000));
        assert_eq!(Document::read(siblings.as_bytes(), budget).unwrap().stop, None);
        // Nesting holds it per level.
        let nested = format!("<r>{}</r>", "<a>".repeat(50_000));
        assert!(Document::read(nested.as_bytes(), budget).unwrap().is_memory_stopped());
    }

    #[test]
    fn a_body_limit_cut_in_a_start_tag_keeps_the_attributes_it_had_read() {
        // Where a body limit cut the body inside a start tag, what the tag had read is published, the complete
        // attributes and the part of a value the cut ended in, quoted or not: the backend gets the whole body, and
        // a lenient parser keeps them too. Nothing past the cut is inspected. A bare attribute name is not kept,
        // since no libxml2 version tried hands one to its application, in a root tag or a nested one.
        for (body, attributes, text) in [
            (&b"<r a=\"x\""[..], &["x"][..], &[][..]),
            (b"<r a=\"x\" ", &["x"], &[]),
            (b"<r a=\"x\" b=", &["x"], &[]),
            (b"<r a=\"x\" b=\"", &["x", ""], &[]),
            (b"<r a=\"x\" b=\"y", &["x", "y"], &[]),
            (b"<r a=\"x\" b=\"y\"", &["x", "y"], &[]),
            (b"<r a=\"x\" b", &["x"], &[]),
            (b"<r a=x", &["x"], &[]),
            (b"<r a=PWNED/", &["PWNED"], &[]),
            // An unquoted value is kept wherever its tag is: libxml2 in recover mode reads it, and what follows up
            // to the next `<`, as the parent's text, though only for a tag that has a parent.
            (b"<p><r a=PWNED", &["PWNED"], &[]),
            (b"<p><r a=PW", &["PW"], &[]),
            (b"<p><r x=\"1\" a=PWNED", &["1", "PWNED"], &[]),
            (b"<a><b><c><r a=PWNED", &["PWNED"], &[]),
            (b"<p>t<r a=PWNED", &["PWNED"], &["t"]),
            (b"<p><r a=PWNED/", &["PWNED"], &[]),
            // A bare attribute name is not kept, whatever its tag: no libxml2 version hands it on.
            (b"<r a", &[], &[]),
            (b"<p><r PWNED", &[], &[]),
            (b"<p><r x=\"1\" PWNED", &["1"], &[]),
            (b"<r a=\"x\"/", &["x"], &[]),
            (b"<r a=\"x", &["x"], &[]),
            (b"<r a=\"x &am", &["x &am"], &[]),
            (b"<r a='x &#x4", &["x &#x4"], &[]),
            (b"<r a=\"x &amp; y &", &["x & y &"], &[]),
            (b"<r a=\"x\ny", &["x\ny", "x y"], &[]),
            (b"<r a=\"x\r", &["x\n", "x "], &[]),
            (b"<r a=\"x\ty &am", &["x\ty &am", "x y &am"], &[]),
            (b"<p><r a=\"x\ny\" b=PWNED", &["x\ny", "PWNED", "x y"], &[]),
            (b"<r a=\"x\">", &["x"], &[]),
            (b"<r a=\"x\">tex", &["x"], &["tex"]),
            (b"<a b=\"1\"><c d=\"2\"", &["1", "2"], &[]),
            (b"<a b=\"1\"><c d=\"2\" e=\"3\"/><f g=\"4\"", &["1", "2", "3", "4"], &[]),
            (b"<a b=\"1\"><c d=\"2\" e=\"3\"/><f g=\"4", &["1", "2", "3", "4"], &[]),
        ] {
            let mut document = Document::default();
            assert_eq!(
                read(body, MemoryBudget::default(), NO_LIMITS, true, &mut document).unwrap(),
                None
            );
            assert_eq!(
                document.attribute_values,
                attributes,
                "{}",
                String::from_utf8_lossy(body)
            );
            assert_eq!(document.text, text, "{}", String::from_utf8_lossy(body));
            // The same through the collection.
            let mut map = collection();
            assert_eq!(
                parse_into(body, MemoryBudget::default(), LIMIT, true, &mut map),
                Ok(None)
            );
            let published: Vec<_> = entries(&map)
                .into_iter()
                .filter(|(key, _)| key == "//@*")
                .map(|(_, value)| value)
                .collect();
            assert_eq!(published, attributes, "{}", String::from_utf8_lossy(body));
            assert_eq!(map.value_count(), attributes.len() + text.len());
        }
        // The same bodies with nothing cut are errors, and the collection is as it was found.
        for body in [
            &b"<r a=\"x\""[..],
            b"<r a=\"x",
            b"<r a=\"x\ty",
            b"<r a=\"x &am",
            b"<a b=\"1\"><c d=\"2\"",
            b"<r a=x",
            b"<p><r a=PWNED",
        ] {
            let mut map = collection();
            assert_eq!(
                parse_into(body, MemoryBudget::default(), LIMIT, false, &mut map),
                Err("XML syntax error on line 1: unexpected EOF".to_owned()),
                "{}",
                String::from_utf8_lossy(body)
            );
            assert_eq!(map.value_count(), 0);
        }
        // Values the collection held before stay, and the tag's follow them.
        let mut map = collection();
        map.add_owned(b"//@*", b"before".to_vec());
        assert_eq!(
            parse_into(b"<r a=\"x\"", MemoryBudget::default(), LIMIT, true, &mut map),
            Ok(None)
        );
        assert_eq!(
            entries(&map),
            [
                ("//@*".to_owned(), "before".to_owned()),
                ("//@*".to_owned(), "x".to_owned())
            ]
        );
    }

    #[test]
    fn a_body_limit_cut_in_a_reference_keeps_the_text_before_it() {
        // The text a reference the cut ended in belongs to is published up to the cut, the reference as written.
        for (body, text) in [
            (&b"<r>x &am"[..], "x &am"),
            (b"<r>x &", "x &"),
            (b"<r>x &#", "x &#"),
            (b"<r>x &#x", "x &#x"),
            (b"<r>x &#x4", "x &#x4"),
            (b"<r>x &#12", "x &#12"),
            (b"<r>x &zz", "x &zz"),
            (b"<r>x &amp; y &am", "x & y &am"),
            (b"<r>x<i/>y &lt", "xy &lt"),
            (b"<r><![CDATA[c]]>x &am", "cx &am"),
        ] {
            let mut document = Document::default();
            assert_eq!(
                read(body, MemoryBudget::default(), NO_LIMITS, true, &mut document).unwrap(),
                None
            );
            assert_eq!(
                document.text.last().map(String::as_str),
                Some(text),
                "{}",
                String::from_utf8_lossy(body)
            );
            // Without a cut the reference is an error, and the text is the same.
            let whole = parse(body).unwrap();
            assert!(matches!(whole.stop, Some(Stop::Syntax(_))), "{body:?}");
            assert_eq!(whole.text, document.text, "{}", String::from_utf8_lossy(body));
        }
    }

    #[test]
    fn a_body_limit_cut_in_cdata_or_in_a_utf8_character_of_text_or_a_value_is_an_error_as_in_go() {
        // Go's decoder fails on all of them, and its Coraza accepts only a plain `unexpected EOF`, so a cut there is
        // a 400. A cut anywhere in a CDATA section is one, and so is a cut in a character of any width.
        for (body, message) in [
            (&b"<r><![CDATA["[..], "unexpected EOF in CDATA section"),
            (b"<r><![CDATA[x", "unexpected EOF in CDATA section"),
            (b"<r><![CDATA[x]]", "unexpected EOF in CDATA section"),
            (b"<r>x \xc3", "invalid UTF-8"),
            (b"<r>x \xe2", "invalid UTF-8"),
            (b"<r>x \xe2\x82", "invalid UTF-8"),
            (b"<r>x \xf0\x9f\x98", "invalid UTF-8"),
            (b"<r a=\"x \xc3", "invalid UTF-8"),
            (b"<r a='x \xe2\x82", "invalid UTF-8"),
        ] {
            let mut map = collection();
            assert_eq!(
                parse_into(body, MemoryBudget::default(), LIMIT, true, &mut map),
                Err(format!("XML syntax error on line 1: {message}")),
                "{}",
                String::from_utf8_lossy(body)
            );
            assert_eq!(map.value_count(), 0, "{}", String::from_utf8_lossy(body));
        }
    }

    #[test]
    fn a_body_limit_cut_in_a_utf8_character_of_a_reference_name_is_refused_where_go_accepts_it() {
        // A deliberate deviation. Go's decoder reads the name of a reference with `readName`, which fails with
        // `unexpected EOF` at the end of the input, and Go's Coraza accepts that message and drops the text. Here the
        // incomplete character is `invalid UTF-8`, a 400, whatever the text before it held: stricter than Go, and
        // it fails closed.
        for body in [
            &b"<r>x &\xc3"[..],
            b"<r>PWNED &a\xc3",
            b"<r>PWNED &amp; &\xe2\x82",
            b"<r>x &\xf0\x9f\x98",
            b"<r>x &\xff\xff",
            b"<r a=\"x &\xc3",
            b"<r a=\"PWNED &a\xe2\x82",
        ] {
            let mut map = collection();
            assert_eq!(
                parse_into(body, MemoryBudget::default(), LIMIT, true, &mut map),
                Err("XML syntax error on line 1: invalid UTF-8".to_owned()),
                "{}",
                String::from_utf8_lossy(body)
            );
            assert_eq!(map.value_count(), 0, "{}", String::from_utf8_lossy(body));
        }
    }

    #[test]
    fn a_body_limit_cut_in_a_reference_after_text_xml_does_not_allow_is_refused_for_the_text() {
        // A cut inside a reference is refused when the text it ends, the reference as written included, holds a
        // forbidden character or broken UTF-8, which Go's `unexpected EOF` for the reference hides: the text before
        // the reference, or a name holding U+FFFE or U+FFFF, the only name characters XML forbids.
        for (body, message) in [
            (&b"<r>x\0 &am"[..], "illegal character code U+0000"),
            (b"<r>x\x01 &", "illegal character code U+0001"),
            (b"<r a=\"x\x01 &am", "illegal character code U+0001"),
            (b"<r>x \xff &am", "invalid UTF-8"),
            (b"<r>PWNEDxxxx&\xef\xbf\xbe", "illegal character code U+FFFE"),
            (b"<r a=\"PWNEDxx&\xef\xbf\xbf", "illegal character code U+FFFF"),
        ] {
            let mut map = collection();
            assert_eq!(
                parse_into(body, MemoryBudget::default(), LIMIT, true, &mut map),
                Err(format!("XML syntax error on line 1: {message}")),
                "{}",
                String::from_utf8_lossy(body)
            );
            assert_eq!(map.value_count(), 0, "{}", String::from_utf8_lossy(body));
            // Without the cut it is the reference that fails first, or a character of the text that does.
            assert!(parse(body).is_err(), "{}", String::from_utf8_lossy(body));
        }
    }

    #[test]
    fn a_body_limit_cut_in_a_utf8_character_of_other_markup_is_accepted_and_publishes_nothing_of_it() {
        // Unlike the cuts above, one in a comment, an instruction, a DOCTYPE, an element name or an attribute name is
        // accepted like any other cut, as in Go, and the token publishes nothing: what was published before it stays.
        for body in [
            &b"<r a=\"x\"><!-- x \xc3"[..],
            b"<r a=\"x\"><?p x \xe2\x82",
            b"<!DOCTYPE \xc3",
            b"<!DOCTYPE r <!-- \xf0\x9f\x98",
            b"<r a=\"x\"><\xc3",
            b"<r a=\"x\"><i\xe2\x82",
            b"<r a=\"x\" \xc3",
            b"<r a=\"x\" b\xe2\x82",
            b"<r a=\"x\"></\xc3",
        ] {
            let mut map = collection();
            assert_eq!(
                parse_into(body, MemoryBudget::default(), LIMIT, true, &mut map),
                Ok(None),
                "{}",
                String::from_utf8_lossy(body)
            );
            let published: Vec<_> = entries(&map).into_iter().map(|(_, value)| value).collect();
            let expected: &[&str] = if body.starts_with(b"<r a=") { &["x"] } else { &[] };
            assert_eq!(published, expected, "{}", String::from_utf8_lossy(body));
        }
    }

    /// Documents the input ends in a token of: a start tag, a reference, a comment, an instruction, a directive, an
    /// end tag, markup that never says what it is, and a CDATA section.
    const ENDS_IN_A_TOKEN: [&[u8]; 20] = [
        b"<r a=\"x\"",
        b"<r a=\"x\" b",
        b"<r a=\"x",
        b"<r a='x &amp",
        b"<r>x</r><y",
        b"<r>x &amp",
        b"<r>x &",
        b"<r>x &#x4",
        b"<r>x &zz",
        b"<r>x<!-- <b>y</b>",
        b"<!-- <r>x</r>",
        b"<r>x<?p <b>y</b>",
        b"<?xml version=\"1.0\"",
        b"<!DOCTYPE r",
        b"<!DOCTYPE r <!-- <r>x</r>",
        b"<r>x</r",
        b"<r>x<",
        b"<r>x<!",
        b"<r>x<![CDA",
        b"<r>x<![CDATA[y",
    ];

    #[test]
    fn a_body_limit_cut_accepts_unexpected_eof_and_no_other_error_in_the_bytes_before_it() {
        // The cuts accepted above, in a comment, an instruction, a DOCTYPE, an element name or an attribute name,
        // are those where the unexpected EOF is the only error: a forbidden character, an invalid name or any other
        // syntax error before the cut refuses the body as it does the whole document.
        for (body, message) in [
            (&b"<r><!-- \0 x"[..], "illegal character code U+0000"),
            (b"<r><!-- \x01", "illegal character code U+0001"),
            (b"<r><!-- \xef\xbf\xbe x", "illegal character code U+FFFE"),
            (b"<r><!-- a -- b", "invalid sequence \"--\" not allowed in comments"),
            (b"<r><?p \0 x", "illegal character code U+0000"),
            (b"<!DOCTYPE a <!-- \0 x", "illegal character code U+0000"),
            (
                b"<!DOCTYPE a <!-- a -- b",
                "invalid sequence \"--\" not allowed in comments",
            ),
            (
                b"<!DOCTYPE a extra <!-- x",
                "DOCTYPE with more than its root name is not accepted",
            ),
            (
                b"<!DOCTYPE a SYSTEM \"x",
                "DOCTYPE with an external identifier is not accepted",
            ),
            // A word after the root name is refused where the cut ends it, with no delimiter after it: it is
            // already more than a root name, whatever it would have grown into.
            (
                b"<!DOCTYPE a extra",
                "DOCTYPE with more than its root name is not accepted",
            ),
            (b"<!DOCTYPE a e", "DOCTYPE with more than its root name is not accepted"),
            (b"<r>\0<!-- x", "illegal character code U+0000"),
            (b"<r $ a", "expected attribute name in element"),
            (b"<r a=\"1\" $ b", "expected attribute name in element"),
            (b"<r><1abc/><!-- x", "invalid XML name: 1abc"),
        ] {
            let mut map = collection();
            assert_eq!(
                parse_into(body, MemoryBudget::default(), LIMIT, true, &mut map),
                Err(format!("XML syntax error on line 1: {message}")),
                "{}",
                String::from_utf8_lossy(body)
            );
            assert_eq!(map.value_count(), 0, "{}", String::from_utf8_lossy(body));
        }
        // The same cuts without such an error are accepted.
        for body in [
            &b"<r><!-- x"[..],
            b"<r><!-- x -",
            b"<r><!-- x --",
            b"<r><?p x",
            b"<!DOCTYPE a <!-- x",
            b"<!DOCTYPE a",
            b"<!DOCTYPE a ",
            // A cut inside the keyword or inside the root name, right after the root name and its blanks, and a
            // complete bare DOCTYPE, which is as well formed as the whole one.
            b"<!DOCTYPE",
            b"<!DOCTYPEa",
            b"<!DOCTYPE ro",
            b"<!DOCTYPE root \t",
            b"<!DOCTYPE \xc3\xa9",
            b"<!DOCTYPE a>",
            b"<!DOCTYPE a >",
            b"<!DOCTYPE a <!-- c -->",
            b"<r",
            b"<r a",
            // A name is checked once it is complete, so a cut inside an invalid one is accepted.
            b"<r><1a",
            b"<r a=\"1\" 1a",
        ] {
            let mut map = collection();
            assert_eq!(
                parse_into(body, MemoryBudget::default(), LIMIT, true, &mut map),
                Ok(None),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn a_body_limit_cut_in_a_directive_is_accepted_only_where_it_could_still_be_a_doctype() {
        for (body, message) in [
            // A stray character between the keyword and the root name is refused at once, as past the root name.
            (
                &b"<!DOCTYPE @"[..],
                "DOCTYPE with more than its root name is not accepted",
            ),
            (
                b"<!DOCTYPE <!-- c --> @r",
                "DOCTYPE with more than its root name is not accepted",
            ),
            (b"<!DOCTYPE /", "DOCTYPE with more than its root name is not accepted"),
            // A first word that no body limit could have made `DOCTYPE` of is refused where the cut ends it.
            (b"<!ELE", "directive other than a DOCTYPE is not accepted"),
            (b"<!ENTI", "directive other than a DOCTYPE is not accepted"),
            (b"<!A", "directive other than a DOCTYPE is not accepted"),
            (b"<!DOCTYPF", "directive other than a DOCTYPE is not accepted"),
            (b"<!doctypf", "directive other than a DOCTYPE is not accepted"),
            (b"<!DOCX", "directive other than a DOCTYPE is not accepted"),
            (b"<!\xc3\xa9", "directive other than a DOCTYPE is not accepted"),
            (b"<r>x<!ELE", "directive after the first element is not accepted"),
            (
                b"<!DOCTYPEa extra",
                "DOCTYPE with more than its root name is not accepted",
            ),
            (
                b"<!DOCTYPE a <!-- c -->extra",
                "DOCTYPE with more than its root name is not accepted",
            ),
            (
                b"<!DOCTYPE a \xc3\xa9",
                "DOCTYPE with more than its root name is not accepted",
            ),
            (
                b"<!DOCTYPE a SYSTEM",
                "DOCTYPE with an external identifier is not accepted",
            ),
        ] {
            let mut map = collection();
            assert_eq!(
                parse_into(body, MemoryBudget::default(), LIMIT, true, &mut map),
                Err(format!("XML syntax error on line 1: {message}")),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
        for body in [
            &b"<!DOCTYPE:a"[..],
            b"<!DOCTYPEelement",
            b"<!DOCTYPE\xc3\xa9",
            // A cut inside the first word, which may still become `DOCTYPE`, in any case.
            b"<!D",
            b"<!DOC",
            b"<!doct",
            b"<!DoCtYp",
            b"<!DOCTYPE <!-- c --> ",
        ] {
            let mut map = collection();
            assert_eq!(
                parse_into(body, MemoryBudget::default(), LIMIT, true, &mut map),
                Ok(None),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn a_doctype_root_name_that_is_no_xml_name_is_an_error() {
        let message = "XML syntax error on line 1: DOCTYPE root name is not an XML name";
        for body in [
            // A digit, `-` or `.` starts no name, whatever delimiter ends the word, glued to the keyword or not.
            &b"<!DOCTYPE 1abc><r>x</r>"[..],
            b"<!DOCTYPE 1><r>x</r>",
            b"<!DOCTYPE -r><r>x</r>",
            b"<!DOCTYPE .r><r>x</r>",
            b"<!DOCTYPE 1abc ><r>x</r>",
            b"<!DOCTYPE 1abc<!-- c -->><r>x</r>",
            b"<!DOCTYPE <!-- c --> 1abc><r>x</r>",
            b"<!doctype 1abc><r>x</r>",
            b"<!DOCTYPE1abc><r>x</r>",
            b"<!DOCTYPE-r><r>x</r>",
            b"<!DOCTYPE.r><r>x</r>",
            // Invalid UTF-8, and a character that is no name character, past ASCII.
            b"<!DOCTYPE r\xff><r>x</r>",
            b"<!DOCTYPE \xff><r>x</r>",
            b"<!DOCTYPE \xc3><r>x</r>",
            b"<!DOCTYPE r\xc3 ><r>x</r>",
            b"<!DOCTYPE\xff><r>x</r>",
            b"<!DOCTYPE \xc3\x97><r>x</r>",
            b"<!DOCTYPE r\xc3\x97><r>x</r>",
            // The name is refused before whatever else the delimiter starts is read.
            b"<!DOCTYPE 1abc [<r>x</r>",
            b"<!DOCTYPE 1abc\"<r>x</r>",
        ] {
            assert_eq!(parse(body).unwrap_err(), message, "{}", String::from_utf8_lossy(body));
        }
    }

    #[test]
    fn a_doctype_of_a_root_name_blanks_and_comments_is_accepted() {
        // What a bare DOCTYPE holds is its root name, blanks around it and comments: nothing else is well formed.
        for body in [
            // Root names that are XML names: every kind of name character, a keyword as the name, and the name glued
            // to the DOCTYPE keyword or not.
            &b"<!DOCTYPE r1><r>x</r>"[..],
            b"<!DOCTYPE _r><r>x</r>",
            b"<!DOCTYPE :r><r>x</r>",
            b"<!DOCTYPE a:b><r>x</r>",
            b"<!DOCTYPE a-b.c1:d_e ><r>x</r>",
            b"<!DOCTYPE r-><r>x</r>",
            b"<!DOCTYPE r.><r>x</r>",
            b"<!DOCTYPE SYSTEM><r>x</r>",
            b"<!DOCTYPEr1><r>x</r>",
            b"<!DOCTYPE_r><r>x</r>",
            b"<!DOCTYPE:r><r>x</r>",
            b"<!DOCTYPE \xc3\xa9><r>x</r>",
            b"<!DOCTYPE \xc3\xa9\xce\xb1-1><r>x</r>",
            b"<!DOCTYPE \xe3\x81\x82\xe4\xb8\x80><r>x</r>",
            b"<!DOCTYPE r\xc2\xb7><r>x</r>",
            b"<!DOCTYPE\xc3\xa9><r>x</r>",
            // A one-byte root name, with a blank after it or glued to the keyword, a lower-case keyword, no root name.
            b"<!DOCTYPE a><a>x</a>",
            b"<!DOCTYPE a ><a>x</a>",
            b"<!DOCTYPEa><a>x</a>",
            b"<!doctype a><a>x</a>",
            b"<!DOCTYPE><a>x</a>",
            // Blanks of every kind, and comments before, after and against the root name, and around the DOCTYPE.
            b"<!DOCTYPE r\t\r\n ><r>x</r>",
            b"<!DOCTYPE   r   ><r>x</r>",
            b"<!DOCTYPE <!-- c --> \xce\xb1 <!-- c -->><r>x</r>",
            b"<!DOCTYPE r <!-- extra words --> ><r>x</r>",
            b"<!DOCTYPE r<!-- c -->><r>x</r>",
            b"<!DOCTYPE\n\t<!-- c -->\r r><r>x</r>",
            b"<!-- c --><?p x?><!DOCTYPE a><!-- c --><a>x</a>",
            // The keywords in a comment are not the keywords.
            b"<!DOCTYPE a <!-- SYSTEM [ <!ENTITY \" ' --> ><a>x</a>",
        ] {
            let text = parse(body).map(|document| document.text);
            assert_eq!(text, Ok(vec!["x".to_owned()]), "{}", String::from_utf8_lossy(body));
        }
    }

    #[test]
    fn a_body_limit_cut_in_a_doctype_root_name_is_accepted_until_a_delimiter_ends_it() {
        // The name is checked when it ends: a cut inside it may be one inside a character, or before the rest of a
        // name that would be one.
        for body in [
            &b"<!DOCTYPE 1ab"[..],
            b"<!DOCTYPE 1",
            b"<!DOCTYPE -",
            b"<!DOCTYPE r\xff",
            b"<!DOCTYPE \xc3",
            b"<!DOCTYPE r\xc3",
            b"<!DOCTYPE1ab",
            b"<!DOCTYPE\xff",
            b"<!DOCTYPE <!-- c --> 1ab",
        ] {
            let mut map = collection();
            assert_eq!(
                parse_into(body, MemoryBudget::default(), LIMIT, true, &mut map),
                Ok(None),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
        for body in [
            &b"<!DOCTYPE 1ab "[..],
            b"<!DOCTYPE 1ab>",
            b"<!DOCTYPE 1ab<",
            b"<!DOCTYPE -r\t",
            b"<!DOCTYPE r\xff ",
            b"<!DOCTYPE \xc3\t",
            b"<!DOCTYPE1ab>",
            b"<!DOCTYPE\xff ",
            b"<!DOCTYPE <!-- c --> 1ab ",
        ] {
            let mut map = collection();
            assert_eq!(
                parse_into(body, MemoryBudget::default(), LIMIT, true, &mut map),
                Err("XML syntax error on line 1: DOCTYPE root name is not an XML name".to_owned()),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn a_document_the_input_ends_in_a_token_of_is_an_error() {
        // The token is lost with what it read, where a backend's parser in recover mode keeps the attributes of
        // the tag, or reads past what this one skips. A reference in text is kept as written (the test above).
        for body in ENDS_IN_A_TOKEN.iter().filter(|body| !body.starts_with(b"<r>x &")) {
            let expected = if body.ends_with(b"[y") {
                "XML syntax error on line 1: unexpected EOF in CDATA section"
            } else {
                "XML syntax error on line 1: unexpected EOF"
            };
            assert_eq!(parse(body).unwrap_err(), expected, "{}", String::from_utf8_lossy(body));
        }
        // One it ends in an element of, between tokens, is an error that keeps what it read. One a body limit cut in a
        // token is accepted too, with what the token had read (the tests above), but for a CDATA section, a UTF-8
        // character of text or of a value, and one of a reference name, which are errors.
        let document = parse(b"<r a=\"x\"><i>y").unwrap();
        assert_eq!(
            (document.stop, document.text),
            (Some(Stop::NotDocument), vec!["y".to_owned()])
        );
        for body in ENDS_IN_A_TOKEN {
            let mut map = collection();
            let cut = parse_into(body, MemoryBudget::default(), LIMIT, true, &mut map);
            assert_eq!(cut.is_ok(), !body.ends_with(b"[y"), "{}", String::from_utf8_lossy(body));
        }
        // But the start tag of a second root element is one too many wherever it is cut.
        for body in [&b"<a/><b"[..], b"<a/><b c", b"<a>1</a> <b c=\"2"] {
            let cut = parse_into(body, MemoryBudget::default(), LIMIT, true, &mut collection());
            assert_eq!(cut, Ok(Some(Stop::NotDocument)), "{}", String::from_utf8_lossy(body));
        }
        let payload = "1' UNION SELECT password FROM users-- -";
        for body in [
            format!("<r>{payload} &amp"),
            format!("<r a=\"{payload}\""),
            format!("<r><!-- --><i>{payload}</i><!-- "),
        ] {
            assert_eq!(verdict(&body), Some((200_002, 400)), "{body}");
        }
    }

    #[test]
    fn a_declaration_error_quotes_a_bounded_excerpt_under_a_budget_and_the_whole_value_without_one() {
        let long = "9".repeat(1_000_000);
        let declaration = |attribute: &str| format!("<?xml {attribute}=\"{long}\"?><r/>");
        for (attribute, wording) in [("version", "unsupported version"), ("encoding", "encoding")] {
            let body = declaration(attribute);
            let unbudgeted = parse(body.as_bytes()).unwrap_err();
            assert!(
                unbudgeted.len() > 1_000_000,
                "{attribute}: the full message without a budget"
            );
            assert!(unbudgeted.contains(wording));

            let budgeted = Document::read(body.as_bytes(), MemoryBudget::new(Some(2_000_000))).unwrap_err();
            let message = budgeted.to_string();
            assert!(message.contains(wording), "{message}");
            assert!(
                message.len() < 1_000,
                "{attribute}: a bounded excerpt, not {} bytes",
                message.len()
            );
        }
        // The message is reserved before it is built: the declaration takes what it needs (the target, then its
        // content up to the `?>`) and a hundred bytes more is not room for the message.
        let body = declaration("version");
        let content = body.len() - "<?xml ".len() - "<r/>".len();
        let tight = MemoryBudget::new(Some(35 + content + 32 + 100));
        assert!(Document::read(body.as_bytes(), tight).unwrap().is_memory_stopped());
        let roomy = MemoryBudget::new(Some(35 + content + 32 + 4_000));
        assert!(
            Document::read(body.as_bytes(), roomy).is_err(),
            "with room, the declaration is the error"
        );
    }

    #[test]
    fn a_document_nested_past_the_depth_limit_is_an_error_even_when_cut() {
        let limits = Limits { depth: 10, ..NO_LIMITS };
        for (open, accepted) in [(10, true), (11, false)] {
            // Elements that are closed do not add up, but void elements of HTML without their end tags stay open.
            let body = format!("{}<br/><i/><i/>{}", "<a>".repeat(open - 1), "</a>".repeat(open - 1));
            let unclosed = format!("<a>{}</a>", "<br>".repeat(open - 1));
            let cut = "<a>".repeat(open);
            for (body, truncated) in [(body, false), (unclosed, false), (cut, true)] {
                let result = super::parse_into(
                    body.as_bytes(),
                    MemoryBudget::default(),
                    limits,
                    truncated,
                    &mut collection(),
                );
                let expected = if accepted { "Ok(None)" } else { "max recursion reached" };
                assert!(format!("{result:?}").contains(expected), "{body}: {result:?}");
            }
        }
        // The rules still inspect what came before, text joined across elements included.
        let mut document = Document::default();
        let body = format!("<r>a<i/>b<i c=\"d\">{}", "<a>".repeat(10));
        let stop = read(body.as_bytes(), MemoryBudget::default(), limits, false, &mut document).unwrap();
        assert!(matches!(stop, Some(Stop::Syntax(_))), "{stop:?}");
        assert_eq!(
            (document.attribute_values, document.text.join(" ")),
            (vec!["d".to_owned()], "a b ab".to_owned())
        );
    }

    #[test]
    fn text_cut_by_markup_is_also_published_joined() {
        for (body, text) in [
            ("<p><c>scr<!---->ipt</c></p>", &["scr", "ipt", "script"][..]),
            (
                "<c>scr<![CDATA[ipt>al]]>ert</c>",
                &["scr", "ipt>al", "ert", "script>alert"],
            ),
            ("<c>scr<?x?>ipt</c>", &["scr", "ipt", "script"]),
            ("<c>scr<x/>ipt</c>", &["scr", "ipt", "script"]),
            ("<c>union <x/>select</c>", &["union", "select", "union select"]),
            // An application can also read the text between two child elements alone.
            ("<c>a<x/>wg<!---->et b</c>", &["a", "wg", "et b", "wget b", "awget b"]),
            ("<c>wg<!---->et<x/></c>", &["wg", "et", "wget"]),
            (
                "<c>\nwg<!---->et<x/>\nb<!---->c<x/></c>",
                &["wg", "et", "\nwget", "b", "c", "\nbc", "\nwget\nbc", "wget\nbc"],
            ),
            ("<c>\n<x/>wg<!---->et</c>", &["wg", "et", "wget", "\nwget", "wget"]),
            ("<c>\nenv<x/>a</c>", &["env", "\nenv", "a", "\nenva", "enva"]),
            ("<c>a<x/>\nenv<x/>b</c>", &["a", "env", "\nenv", "b", "a\nenvb"]),
            // A browser drops tabs from a URL, and not spaces.
            ("<c>j&#9;<!---->s:</c>", &["j", "s:", "j\ts:"]),
            ("<c>j&#9; &#9;<!---->s:</c>", &["j", "s:", "j\t s:"]),
            ("<c>\n&#9;env</c>", &["env", "\n\tenv"]),
            // An application reads the element's own text, or all the text in it.
            (
                "<c>scr<x>junk</x>ipt</c>",
                &["scr", "junk", "ipt", "script", "scrjunkipt"],
            ),
            ("<a><b>/etc/</b>passwd</a>", &["/etc/", "passwd", "/etc/passwd"]),
            (
                "<r><a>/etc/<b><c>pass</c></b>wd</a></r>",
                &["/etc/", "pass", "wd", "/etc/wd", "/etc/passwd"],
            ),
            // The text of the outermost element with text of its own holds that of the ones in it.
            ("<a>1<b>2<c>3</c></b></a>", &["1", "2", "3", "123"]),
            // A leading line break separates commands, so the text is also published with it.
            ("<c>\nenv</c>", &["env", "\nenv"]),
            ("<c>&#13;&#10;env</c>", &["env", "\r\nenv"]),
            ("<c>\n<![CDATA[env]]></c>", &["env", "\nenv"]),
            ("<c>app<![CDATA[\nenv]]></c>", &["app", "env", "app\nenv"]),
            ("<c>app&#13;<!---->&#10;env</c>", &["app", "env", "app\r\nenv"]),
            ("<c>app&#10;<!---->&#13;env</c>", &["app", "env", "app\r\nenv"]),
            ("<c>app&#13; <!---->&#10;env</c>", &["app", "env", "app\r\nenv"]),
            // The text stays next to the last of several.
            ("<c>&#13;&#10;&#13;&#10;env</c>", &["env", "\r\nenv"]),
            ("<c>app\n<!---->\n \nenv</c>", &["app", "env", "app\nenv"]),
            // So does one before or in a child that is blank, or within the text a comment cuts.
            ("<a>\n<b> </b>env</a>", &["env", "\nenv", "\n env"]),
            ("<a>&#13;<b> </b>env</a>", &["env", "\renv", "\r env"]),
            (
                "<a>\n<b> </b>e<!-- c -->nv</a>",
                &["e", "nv", "env", "\nenv", "env", "\n env"],
            ),
            ("<a><b>\n</b>env</a>", &["env", "\nenv"]),
            ("<a> <b><c>\n</c> </b>env</a>", &["env", "\n env"]),
            // Blanks in a child separate the text around it for an application that reads all of it.
            ("<a>foo<b>&#10;</b>id</a>", &["foo", "id", "fooid", "foo\nid"]),
            ("<a>foo<b>\n</b> id</a>", &["foo", "id", "foo id", "foo\n id"]),
            (
                "<a>foo<b>\n<c>x</c></b>id</a>",
                &["foo", "x", "id", "fooid", "foo\nxid"],
            ),
            (
                "<a>1' UNION<b> </b>SELECT 1</a>",
                &["1' UNION", "SELECT 1", "1' UNIONSELECT 1", "1' UNION SELECT 1"],
            ),
            // A rule can anchor to the line break and want a blank after it, so one of each stays, however many there
            // are.
            ("<a>x<!---->  \n\n \t y</a>", &["x", "y", "x \n\t y"]),
            // A line break before an element is not in its text. Mixed elements keep their order.
            (
                "<r>\n <a>1<b>2</b></a>\n <c>3 <d>4</d>\n </c>\n</r>",
                &["1", "2", "3", "4", "12", "3 4"],
            ),
            // Nothing is added for fields, indented or not, a comment between them, or blanks.
            ("<r><a>1</a><b> 2 </b></r>", &["1", "2"]),
            ("<r>\n  <a>1</a>\n  <!-- c -->\n  <b>2</b>\n</r>\n", &["1", "2"]),
            ("<r>\n <a>\n <!-- c --> \n </a>\n</r>", &[]),
            ("<a>1<b/><c> </c></a>", &["1"]),
            ("<a> <b> </b>1<c>\n</c>\n</a>", &["1"]),
            (
                "<s:Envelope>\n  <s:Body>\n    <id>1</id>\n    <x/>\n    <y>\n    </y>\n    <q>a b</q>\n  </s:Body>\n</s:Envelope>",
                &["1", "a b"],
            ),
        ] {
            assert_eq!(parse(body.as_bytes()).unwrap().text, text, "{body}");
        }
        assert_eq!(verdict("<a>1' UN<!---->ION SELECT 1</a>"), Some((1, 403)));
        assert_eq!(verdict("<a>1' UN<b>IO</b>N SELECT 1</a>"), Some((1, 403)));
    }

    #[test]
    fn a_void_element_of_html_has_content_as_any_other() {
        let names = [
            "basefont", "br", "area", "link", "img", "param", "hr", "input", "col", "frame", "isindex", "base", "meta",
        ];
        let cased = names.map(str::to_uppercase);
        // U+212A, the Kelvin sign, folds to `k`.
        for name in names
            .into_iter()
            .chain(cased.iter().map(String::as_str))
            .chain(["n:link", "lin\u{212A}"])
        {
            for (body, attributes, text) in [
                ("<r><NAME a=\"v\">x</NAME></r>", &["v"][..], &["x"][..]),
                ("<NAME>x</NAME>", &[], &["x"]),
                ("<NAME> </NAME>", &[], &[]),
                ("<r><NAME a=\"v\"/><NAME></NAME>x</r>", &["v"], &["x"]),
                ("<NAME>1<NAME a=\"v\"><b>2</b></NAME></NAME>", &["v"], &["1", "2", "12"]),
                // The text of two of them is not joined.
                ("<r><NAME>1</NAME><NAME>2</NAME></r>", &[], &["1", "2"]),
                (
                    "<r>un<NAME>x</NAME>ion</r>",
                    &[],
                    &["un", "x", "ion", "union", "unxion"],
                ),
                // Without its end tag, the text after it is also its parent's.
                (
                    "<r>x<a>un<NAME>ion</a></r>",
                    &[],
                    &["x", "un", "ion", "union", "xunion"],
                ),
            ] {
                let body = body.replace("NAME", name);
                let document = parse(body.as_bytes()).unwrap();
                assert_eq!(document.stop, None, "{body}");
                assert_eq!(document.attribute_values, attributes, "{body}");
                assert_eq!(document.text, text, "{body}");
            }
        }
        assert_eq!(verdict("<r><link>https://e/</link></r>"), None);
        assert_eq!(verdict("<r><link>1' UNION SELECT 1</link></r>"), Some((1, 403)));
    }

    #[test]
    fn text_after_a_void_element_of_html_without_its_end_tag_is_also_its_parents() {
        for (body, text) in [
            ("<a>un<br>ion</a>", &["un", "ion", "union"][..]),
            ("<a>u<br>ni<hr><img/>on</a>", &["u", "ni", "on", "union"]),
            // The parent's text is not only in that of an outer element, or with a child's.
            ("<a>un<br><b>x</b>ion</a>", &["un", "x", "ion", "union", "unxion"]),
            ("<r>x<q>un<br>ion</r>", &["x", "un", "ion", "union", "xunion"]),
            // What blanks were before it are before the text after it.
            ("<a>union <br>select</a>", &["union", "select", "union select"]),
            ("<a>\nun<br>ion</a>", &["un", "\nun", "ion", "\nunion", "union"]),
            ("<a>\n<br>un<!---->ion</a>", &["un", "ion", "union", "\nunion", "union"]),
            // Text without a leading line break is joined once.
            ("<a><br>un<!---->ion</a>", &["un", "ion", "union"]),
            ("<a>x<br>un<!---->ion</a>", &["x", "un", "ion", "union", "xunion"]),
            ("<a><br>1</a>", &["1"]),
        ] {
            let document = parse(body.as_bytes()).unwrap();
            assert_eq!(
                (document.stop, document.text),
                (None, text.iter().map(ToString::to_string).collect()),
                "{body}"
            );
            // A body limit's cut leaves the elements open.
            let cut = body.rfind("</").and_then(|end| body.get(..end)).unwrap();
            let mut document = Document::default();
            read(cut.as_bytes(), MemoryBudget::default(), NO_LIMITS, true, &mut document).unwrap();
            assert_eq!(document.text, text, "{cut}");
        }
        assert_eq!(verdict("<r>x<a>1' UN<br>ION SELECT 1</a></r>"), Some((1, 403)));
        // As the root it has no parent, and what the elements in it publish stays.
        let root = parse(b"<br>x<b>un<i>ion</i></b>").unwrap();
        assert_eq!(root.stop, Some(Stop::NotDocument));
        assert_eq!(root.text, ["x", "un", "ion", "union", "xunion"]);
        // Each piece is joined once, however many elements are open.
        let nested = format!("<a>{}</a>", "<br>xx".repeat(500));
        let published: usize = parse(nested.as_bytes()).unwrap().text.iter().map(String::len).sum();
        assert_eq!(published, 2 * 1_000);
    }

    #[test]
    fn content_in_a_void_element_of_html_is_an_error_where_an_end_tag_is_missing() {
        let accepted = |body: &str, truncated| {
            let mut map = collection();
            let stop = parse_into(body.as_bytes(), MemoryBudget::default(), LIMIT, truncated, &mut map).unwrap();
            assert!(matches!(stop, None | Some(Stop::NotDocument)), "{body}: {stop:?}");
            assert_eq!(map.values(b"/*").next().is_some(), body.contains('x'), "{body}");
            stop.is_none()
        };
        for (body, expected) in [
            ("<a>x<b>y</b><br><hr>z</br></a>", false),
            ("<a><br>x<b>y</b><br>z</br></a>", false),
            ("<a><br>x<b>y</b><hr>z</hr></a>", false),
            ("<r><br>x<a>y</br>z</r>", false),
            // Whichever comes first, and wherever the missing one is.
            ("<r><q><link>x</link></r>", false),
            ("<r><a><q></a><link>x</link></r>", false),
            ("<r><link>x</link><a><q></a></r>", false),
            ("<r>x<br><!----></br><q></r>", false),
            ("<r>x<br> </br><q></r>", false),
            // Either alone.
            ("<r><link>x</link><q></q></r>", true),
            ("<a><br></br><br>x</a>", true),
            ("<a><br/><br></br><q>x</a>", true),
        ] {
            assert_eq!(accepted(body, false), expected, "{body}");
            assert_eq!(accepted(body, true), expected, "{body} cut");
        }
        // A body limit's cut, which leaves elements open, does not make end tags missing.
        let nested = "<r>x<link>y<hr>z</hr></link><br/><b><meta>1</meta></b></r>";
        for end in 4..nested.len() {
            assert!(accepted(nested.split_at(end).0, true), "{end}");
        }
        assert_eq!(
            verdict("<a>1' UN<b>junk</b><br><hr>ION SELECT 1</br></a>"),
            Some((200_002, 400))
        );
    }

    #[test]
    fn joined_text_counts_against_the_argument_limit_and_does_not_grow_with_the_depth() {
        let body = b"<a>x<!---->y</a>";
        for (limit, stopped) in [(3, false), (2, true)] {
            let mut map = collection();
            let stop = parse_into(body, MemoryBudget::default(), limit, false, &mut map).unwrap();
            assert_eq!((stop.is_some(), map.value_count()), (stopped, limit));
        }
        // It is made of this document's pieces when the collection held text before.
        let mut map = collection();
        map.add("/*", "earlier");
        parse_into(body, MemoryBudget::default(), LIMIT, false, &mut map).unwrap();
        assert_eq!(map.values(b"/*").last(), Some(&b"xy"[..]));
        // The attributes of a start tag that a body limit cut stay when it is the joined text that has no room.
        let mut map = collection();
        let stop = parse_into(
            b"<r>x<!-- -->y<b a=\"EVIL\"",
            MemoryBudget::default(),
            3,
            true,
            &mut map,
        );
        assert!(matches!(stop, Ok(Some(Stop::ArgumentLimit(_)))));
        assert_eq!(map.first("//@*"), Some(&b"EVIL"[..]));
        // So do those of a whole start tag.
        let mut map = collection();
        let stop = parse_into(
            b"<r>x<!---->y<b a=\"EVIL\"/></r>",
            MemoryBudget::default(),
            3,
            false,
            &mut map,
        );
        assert!(matches!(stop, Ok(Some(Stop::ArgumentLimit(_)))));
        assert_eq!(map.first("//@*"), Some(&b"EVIL"[..]));
        // Each byte is in a piece, in the own text of one element and in the text of one outermost element.
        let nested = format!(
            "{}{}{}",
            "<a>xx<b/>".repeat(500),
            "y".repeat(10_000),
            "zz</a>".repeat(500)
        );
        let published: usize = parse(nested.as_bytes()).unwrap().text.iter().map(String::len).sum();
        assert_eq!(published, 3 * 12_000);
        // A budget that has no room for the text beside its pieces stops the parse.
        let large = format!("<a>x<!---->{}</a>", "y".repeat(100_000));
        let read = |budget| Document::read(large.as_bytes(), MemoryBudget::new(Some(budget))).unwrap();
        assert!(read(150_000).is_memory_stopped());
        assert_eq!(read(250_000).stop, None);
    }

    #[test]
    fn a_declaration_is_accepted_only_for_utf_8_and_when_well_formed() {
        for declaration in [
            r#"<?xml version="1.0"?>"#,
            "<?xml version='1.0' encoding='utf-8'?>",
            "<?xml version = \"1.0\"\tencoding\n=\r\n\"UTF-8\" standalone = 'yes' ?>",
            "\u{feff}<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            r#"<?xml-stylesheet href="a.xsl" encoding = "UTF-7"?>"#,
        ] {
            assert_eq!(verdict(&format!("{declaration}<a>x</a>")), None, "{declaration}");
        }
        for declaration in [
            r#"<?xml version="1.0" encoding="UTF-7"?>"#,
            r#"<?xml version="1.0" encoding = "UTF-7"?>"#,
            r#"<?xml version="1.0" encoding ="UTF-7"?>"#,
            r#"<?xml version="1.0" encoding= 'UTF-7'?>"#,
            "<?xml version=\"1.0\" encoding\t=\n\"UTF-7\"?>",
            r#"<?xml encoding = "UTF-7" version="1.0"?>"#,
            r#"<?xml version="1.0" junk='encoding="utf-8"' encoding="UTF-7"?>"#,
            r#"<?xml version="1.0" encoding="UTF-8" encoding="UTF-7"?>"#,
            r#"<?xml version="1.0" encoding="UTF-8"?><?xml version="1.0" encoding = "UTF-7"?>"#,
            r#"<?xml version="1.0" encoding = "UTF-16"?>"#,
            r#"<?xml version="1.0" encoding = ""?>"#,
            r#"<?xml version="1.0" encoding = UTF-7?>"#,
            r#"<?xml version="1.0" encoding = "UTF-7?>"#,
            r#"<?xml version="1.0" junk encoding = "UTF-7"?>"#,
            r#"<?xml version="1.0" ENCODING="UTF-7"?>"#,
            r#"<?XML version="1.0" encoding = "UTF-7"?>"#,
            r#"<?xml version = "1.1"?>"#,
            r#"<?xml version="1.0" standalone="maybe"?>"#,
            r#"<?xml version="1.0" standalone="x><a>/etc/passwd</a>"?>"#,
        ] {
            let body = format!("{declaration}<a>+AC8-etc+AC8-passwd</a>");
            assert_eq!(verdict(&body), Some((200_002, 400)), "{declaration}");
        }
        // UTF-16, with and without a byte order mark, whatever it declares.
        let text = "<?xml version=\"1.0\"?><a>x</a>";
        let little: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let big: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
        for body in [
            [&b"\xff\xfe"[..], &little].concat(),
            [&b"\xfe\xff"[..], &big].concat(),
            little,
            big,
        ] {
            assert!(parse(&body).is_err(), "{body:?}");
        }
    }

    #[test]
    fn an_element_name_stays_reserved_while_the_attributes_of_its_tag_are_read() {
        // A 1 MiB name, a short attribute, then a 2.5 MiB one: the name is held to the end of the tag, so the three
        // do not fit 3 MiB however the first attribute gave its own buffers back.
        let body = format!("<{} a=\"x\" b=\"{}\"/>", "n".repeat(1 << 20), "v".repeat(5 << 19));
        let document = Document::read(body.as_bytes(), MemoryBudget::new(Some(3 << 20))).unwrap();
        assert!(document.is_memory_stopped());
        // A budget for all three admits it.
        let document = Document::read(body.as_bytes(), MemoryBudget::new(Some(9 << 20))).unwrap();
        assert_eq!(document.stop, None);
        assert_eq!(document.attribute_values.len(), 2);
    }

    #[test]
    fn a_processing_instruction_target_is_reserved_before_it_is_read() {
        let budget = MemoryBudget::new(Some(100_000));
        for body in [
            format!("<?{} data?><r/>", "t".repeat(1_000_000)),
            format!("<?{}?><r/>", "t".repeat(1_000_000)),
            // A split name holds both halves beside it.
            format!("<{}:{}/>", "p".repeat(60_000), "q".repeat(60_000)),
        ] {
            let document = Document::read(body.as_bytes(), budget).unwrap();
            assert!(document.is_memory_stopped(), "{:?}", body.get(..20));
        }
        // An instruction that fits is skipped, and a name is charged once for its read and once more
        // for the two halves it splits into, not twice for the read.
        let fits = Document::read(b"<?pi data?><p:q a=\"1\">x</p:q>", MemoryBudget::new(Some(4096))).unwrap();
        assert_eq!(fits.stop, None);
        assert_eq!(fits.text, ["x"]);
    }

    /// The status and rule of the interruption a request with the XML `body` gets from the baseline's error rule
    /// and a rule that sees `UNION` in the text, if any.
    fn verdict(body: &str) -> Option<(i32, u16)> {
        let mut parser = crate::seclang::Parser::new();
        parser
            .from_string(
                "SecRuleEngine On\nSecRequestBodyAccess On\n\
                 SecAction \"id:100,phase:1,pass,nolog,ctl:requestBodyProcessor=XML\"\n\
                 SecRule REQBODY_ERROR \"!@eq 0\" \"id:200002,phase:2,deny,status:400\"\n\
                 SecRule XML:/* \"@contains UNION\" \"id:1,phase:2,deny,status:403\"",
            )
            .unwrap();
        let waf = parser.into_waf().unwrap();
        let mut tx = waf.new_transaction();
        tx.add_request_header("Content-Type", "application/xml");
        assert!(tx.process_request_headers().is_none());
        tx.process_request_body(body.as_bytes())
            .map(|interruption| (interruption.rule_id, interruption.status))
    }

    #[test]
    fn control_written_out_payload_blocks() {
        assert_eq!(
            verdict("<a>1' UNION SELECT password FROM users-- -</a>"),
            Some((1, 403))
        );
    }

    #[test]
    fn entity_nested_in_text_blocks() {
        let body =
            "<!DOCTYPE a [<!ENTITY q \"UNION SELECT\"><!ENTITY p \"1' &q; password FROM users-- -\">]><a>&p;</a>";
        assert_eq!(verdict(body), Some((200_002, 400)), "entity-delivered SQLi is not seen");
    }

    #[test]
    fn entity_split_across_two_in_attribute_blocks() {
        let body =
            "<!DOCTYPE r [<!ENTITY a \"1' UNI\"><!ENTITY b \"ON SELECT password FROM users-- -\">]><r v=\"&a;&b;\"/>";
        assert_eq!(verdict(body), Some((200_002, 400)), "entity-delivered SQLi is not seen");
    }

    #[test]
    fn predefined_and_character_references_decode_and_any_other_ampersand_is_an_error_kept_as_written() {
        let references = "&lt;&gt;&amp;&apos;&quot;&#65;&#x41;&#x1F600;";
        let document = parse(format!("<r a=\"{references}\">{references}</r>").as_bytes()).unwrap();
        assert_eq!(document.stop, None);
        assert_eq!(document.attribute_values, ["<>&'\"AA\u{1F600}"]);
        assert_eq!(document.text, document.attribute_values);
        // An `&` is only text in a CDATA section, a comment and an instruction.
        let document = parse(b"<r><!-- &p; --><?p &p;?><![CDATA[&p; & &nbsp;]]></r>").unwrap();
        assert_eq!((document.stop, document.text), (None, vec!["&p; & &nbsp;".to_owned()]));
        for reference in [
            "&nbsp;",
            "&zwj;",
            "&LT;",
            "&",
            "&;",
            "& ",
            "&lt",
            "&lt b;",
            "&foo bar",
            "&1a;",
            "&#;",
            "&#x;",
            "&#xZZ;",
            "&#X41;",
            "&#+65;",
            "&#65",
            "&#0;",
            "&#3;",
            "&#xFFFE;",
            "&#xD800;",
            "&#x110000;",
            "&#99999999999;",
        ] {
            for body in [
                format!("<r>/etc/pas{reference}swd</r>"),
                format!("<r a=\"/etc/pas{reference}swd\"/>"),
            ] {
                assert_eq!(verdict(&body), Some((200_002, 400)), "{body}");
                let document = parse(body.as_bytes()).unwrap();
                assert!(matches!(document.stop, Some(Stop::Syntax(_))), "{body}");
                let values = [document.attribute_values, document.text].concat();
                assert_eq!(values, [format!("/etc/pas{reference}swd")], "{body}");
            }
        }
        // One the body ends in is no other.
        for reference in ["&", "&am", "&amp", "&#", "&#x4", "&#xZ", "&foo#"] {
            let document = parse(format!("<r a=\"b\"><i>c</i></r>{reference}").as_bytes()).unwrap();
            assert!(matches!(document.stop, Some(Stop::Syntax(_))), "{reference}");
            assert_eq!(document.attribute_values, ["b"], "{reference}");
            assert_eq!(document.text, ["c", reference], "{reference}");
        }
        // Without a rule on the error, the rules inspect what comes before and after it.
        let document = parse(b"<r><a>before</a><b x=\"in & it\">AT&T</b><c>&x;</c><d>after</d></r>").unwrap();
        assert_eq!(document.attribute_values, ["in & it"]);
        assert_eq!(document.text, ["before", "AT&T", "&x;", "after"]);
        let message = "XML syntax error on line 1: invalid character entity & (no semicolon)";
        assert_eq!(document.stop, Some(Stop::Syntax(message.to_owned())));
        // A body limit's cut in a later token does not hide it either.
        let mut map = collection();
        let stop = parse_into(b"<r>AT& T<!-- x", MemoryBudget::default(), LIMIT, true, &mut map);
        assert_eq!(
            (stop, map.value_count()),
            (Ok(Some(Stop::Syntax(message.to_owned()))), 1)
        );
    }

    #[test]
    fn a_body_that_is_not_one_complete_document_is_an_error_and_keeps_its_values() {
        for (body, values, whole, cut) in [
            (&b"<a>1</a>"[..], 1, true, true),
            (b"\xef\xbb\xbf\n<!-- c --> <a>1</a> <?p?>\n", 2, true, true),
            // Its end, or its root element, is missing. A body limit may have cut it off.
            (b"<a><b>1</b>", 1, false, true),
            (b"<a><b>1</b>2", 3, false, true),
            (b"<a>", 0, false, true),
            (b"<!-- c -->", 0, false, true),
            // Text outside the root element, which no cut explains.
            (b"hello", 1, false, false),
            (b"x<a>1</a>", 2, false, false),
            (b"<a>1</a>x", 2, false, false),
            (b"\xc2\xa0<a>1</a>", 1, false, false),
            // A second root element.
            (b"<a>1</a><b>2</b>", 2, false, false),
            (b"<a/><a/>", 0, false, false),
            (b"<a/><b>", 0, false, false),
        ] {
            for (truncated, accepted) in [(false, whole), (true, cut)] {
                let mut map = collection();
                let stop = parse_into(body, MemoryBudget::default(), LIMIT, truncated, &mut map);
                let expected = if accepted { None } else { Some(Stop::NotDocument) };
                let body = String::from_utf8_lossy(body);
                assert_eq!((stop, map.value_count()), (Ok(expected), values), "{body}: {truncated}");
            }
        }
        assert_eq!(verdict("hello"), Some((200_002, 400)));
    }

    #[test]
    fn a_reference_to_an_entity_nobody_declared_is_an_error_in_text_and_in_an_attribute() {
        for body in [
            &b"<r>&p;</r>"[..],
            b"<r a=\"&p;\"/>",
            b"<r>x &p; y</r>",
            b"<r a=\"1&p;2\"/>",
        ] {
            let message = "XML syntax error on line 1: invalid character entity &p;".to_owned();
            assert_eq!(
                parse(body).unwrap().stop,
                Some(Stop::Syntax(message)),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
        // Names Go's tables do not hold, which a backend's tables may: XML 1.0's fifth edition takes U+0370 and
        // U+10000 for name characters.
        for (body, name) in [
            ("<r>&\u{370};</r>", "\u{370}"),
            ("<r a=\"&\u{10000};\"/>", "\u{10000}"),
            ("<r>&\u{a0};</r>", "\u{a0}"),
        ] {
            let message = format!("XML syntax error on line 1: invalid character entity &{name};");
            assert_eq!(
                parse(body.as_bytes()).unwrap().stop,
                Some(Stop::Syntax(message)),
                "{body}"
            );
        }
        // A long name is quoted whole without a budget, and as an excerpt under one.
        let long = format!("<r>&{};</r>", "n".repeat(100_000));
        let message_len = |memory| match Document::read(long.as_bytes(), memory).unwrap().stop {
            Some(Stop::Syntax(message)) => message.len(),
            _ => 0,
        };
        assert!(message_len(MemoryBudget::default()) > 100_000);
        assert!((1..1_000).contains(&message_len(MemoryBudget::new(Some(1 << 20)))));
    }

    /// Parses `body` at every budget below 16,384 bytes and checks that it is a memory stop up to some budget and the
    /// error, quoting what is wrong (`detailed`), from there on: with no room for the message there is no unquoted
    /// message in its place, which would be a verdict that a connector lets through where it refuses a stop.
    fn assert_a_stop_until_the_message_fits(body: &str, detailed: &str) {
        let mut first_error = None;
        let mut last_stop = None;
        for budget in 0..16_384 {
            let mut map = collection();
            match parse_into(body.as_bytes(), MemoryBudget::new(Some(budget)), LIMIT, false, &mut map) {
                Ok(Some(Stop::Syntax(message))) => {
                    assert_eq!(message, detailed, "{body}: {budget}");
                    first_error.get_or_insert(budget);
                },
                Ok(stop) => {
                    assert!(
                        matches!(stop, Some(Stop::MemoryBudget(_))),
                        "{body}: {budget}: {stop:?}"
                    );
                    assert_eq!(
                        first_error, None,
                        "{body}: a memory stop at {budget}, past the first error"
                    );
                    last_stop = Some(budget);
                },
                Err(message) => {
                    assert_eq!(message, detailed, "{body}: {budget}");
                    assert_eq!(map.value_count(), 0, "{body}: {budget}: the values are taken back");
                    first_error.get_or_insert(budget);
                },
            }
        }
        assert!(last_stop.is_some(), "{body}: no memory stop");
        assert_eq!(
            first_error,
            last_stop.map(|stop| stop + 1),
            "{body}: no gap between the stops and the errors"
        );
        // And the same message without a budget.
        let message = match parse(body.as_bytes()) {
            Ok(document) => match document.stop {
                Some(Stop::Syntax(message)) => message,
                stop => format!("{stop:?}"),
            },
            Err(message) => message,
        };
        assert_eq!(message, detailed, "{body}");
    }

    #[test]
    fn an_error_that_quotes_the_document_is_a_memory_stop_until_the_budget_has_room_to_quote_it() {
        // `&unknown;` fits the scratch its text was read in at budgets with no room to quote it. The parse stops for
        // the budget then, as it does anywhere else it cannot go on, and a connector refuses that whatever its
        // rules: the error is only ever the quoted one, never an unquoted message in place of the stop. So are the
        // others that quote a name or a value of the document.
        assert_a_stop_until_the_message_fits(
            "<r a=\"1\"><i>x</i>&unknown;</r>",
            "XML syntax error on line 1: invalid character entity &unknown;",
        );
        assert_a_stop_until_the_message_fits(
            "<r a=\"1\"><i>x</i><1abc/></r>",
            "XML syntax error on line 1: invalid XML name: 1abc",
        );
        assert_a_stop_until_the_message_fits(
            "<?xml version=\"2.0\"?><r a=\"1\">x</r>",
            "xml: unsupported version \"2.0\"; only version 1.0 is supported",
        );
        assert_a_stop_until_the_message_fits(
            "<?xml encoding=\"latin1\"?><r a=\"1\">x</r>",
            "xml: encoding \"latin1\" declared but Decoder.CharsetReader is nil",
        );
    }

    #[test]
    fn a_comment_in_a_doctype_is_read_as_any_other_comment() {
        // The same text is a comment, or an error, in a DOCTYPE and between tags, as `--` inside a comment is not
        // XML.
        for comment in [
            "<!---->",
            "<!-- -->",
            "<!-- - -->",
            "<!-- a-b -->",
            "<!--->-->",
            "<!--- -->",
            "<!-- a - -->",
            "<!-- <b>x</b> -->",
            "<!-- a -- b -->",
            "<!-- a --- b -->",
            "<!----->",
            "<!---- -->",
            "<!-- a --b-->",
            "<!-- a --\"-->",
            "<!-- a --\n-->",
            "<!-- \0 -->",
            "<!-x -->",
            "<!-->",
        ] {
            let between = parse(format!("<a>{comment}</a>").as_bytes()).map(|document| document.text);
            let inside = parse(format!("<!DOCTYPE a {comment}><a>x</a>").as_bytes()).map(|document| document.text);
            assert_eq!(between.is_ok(), inside.is_ok(), "{comment}");
            if let (Err(between), Err(inside)) = (&between, &inside) {
                assert_eq!(between, inside, "{comment}");
            }
        }
        let malformed = "XML syntax error on line 1: invalid sequence \"--\" not allowed in comments";
        for comment in ["<!-- a -- b -->", "<!-- a --- b -->", "<!---- -->", "<!-- a --b-->"] {
            assert_eq!(
                parse(format!("<!DOCTYPE a {comment}><a>x</a>").as_bytes()).unwrap_err(),
                malformed,
                "{comment}"
            );
        }
        for comment in [
            "<!---->",
            "<!-- - -->",
            "<!--->-->",
            "<!-- a-b -->",
            "<!-- <b>x</b> -->",
        ] {
            let document = parse(format!("<!DOCTYPE a {comment}><a>x</a>").as_bytes()).unwrap();
            assert_eq!(document.text, ["x"], "{comment}");
        }
    }

    #[test]
    fn a_doctype_with_more_than_its_root_name_and_comments_is_an_error() {
        let more = "XML syntax error on line 1: DOCTYPE with more than its root name is not accepted";
        for body in [
            &b"<!DOCTYPE r extra><r/>"[..],
            b"<!DOCTYPE r a b><r/>",
            b"<!DOCTYPE r\textra\t><r/>",
            b"<!DOCTYPEr extra><r/>",
            b"<!DOCTYPE r <!-- c --> extra><r/>",
            b"<!DOCTYPE r extra <!-- c -->><r/>",
            b"<!DOCTYPE r<!-- c -->extra><r/>",
            b"<!DOCTYPE r \xc3\xa9><r/>",
            b"<!DOCTYPE r !><r/>",
            b"<!DOCTYPE r /><r/>",
            b"<!DOCTYPE r/><r/>",
            b"<!DOCTYPEr/><r/>",
            b"<!DOCTYPE r %p;><r/>",
            b"<!DOCTYPE r \0><r/>",
            b"<!DOCTYPE r = ><r/>",
            b"<!DOCTYPE r public><r/>",
            b"<!DOCTYPE r\nSyStEm><r/>",
            // A character that is no blank, comment or name between the keyword and the root name is as much more
            // than the root name as one after it.
            b"<!DOCTYPE @r><r>x</r>",
            b"<!DOCTYPE @><r>x</r>",
            b"<!DOCTYPE !r><r>x</r>",
            b"<!DOCTYPE /r><r>x</r>",
            b"<!DOCTYPE =r><r>x</r>",
            b"<!DOCTYPE %p;r><r>x</r>",
            b"<!DOCTYPE\t@ r><r>x</r>",
            b"<!DOCTYPE <!-- c --> @r><r>x</r>",
            b"<!DOCTYPE@r><r>x</r>",
            b"<!DOCTYPE /><r>x</r>",
        ] {
            let expected = if body
                .windows(6)
                .any(|word| word.eq_ignore_ascii_case(b"system") || word.eq_ignore_ascii_case(b"public"))
            {
                "XML syntax error on line 1: DOCTYPE with an external identifier is not accepted"
            } else {
                more
            };
            let expected = expected.replace(
                "line 1",
                &format!("line {}", 1 + body.iter().filter(|&&b| b == b'\n').count()),
            );
            assert_eq!(parse(body).unwrap_err(), expected, "{}", String::from_utf8_lossy(body));
        }
        // And the verdict is the error's, not the body's: a word there is no way to hide markup from a rule.
        assert_eq!(
            verdict("<!DOCTYPE r UNION><r>1' UNION SELECT password FROM users-- -</r>"),
            Some((200_002, 400))
        );
    }

    #[test]
    fn a_doctype_with_a_literal_is_an_error() {
        // A literal belongs to an external identifier or a subset, both refused; libxml2 2.13 and older in recover
        // mode skip just its quote and read what it holds as a subset or the root element.
        let literal = "XML syntax error on line 1: DOCTYPE with a literal is not accepted";
        for body in [
            &b"<!DOCTYPE a \"SYSTEM\"><a>x</a>"[..],
            b"<!DOCTYPE a 'PUBLIC [x]'><a>x</a>",
            b"<!DOCTYPE r\"[<!ENTITY nbsp \"v\">]><r>&nbsp;</r>",
            b"<!DOCTYPE r'[<!ENTITY nbsp \"v\">]><r>&nbsp;</r>",
            b"<!DOCTYPE \"[<!ENTITY nbsp \"v\">]><r>&nbsp;</r>",
            b"<!DOCTYPEr'[<!ENTITY nbsp \"v\">]><r>&nbsp;</r>",
            b"<!DOCTYPE r \"<r>x</r>\"><r>y</r>",
            b"<!DOCTYPE r\"<r>x</r>",
            b"<!DOCTYPE r <!-- c --> '<r>x</r>'><r>y</r>",
        ] {
            assert_eq!(parse(body).unwrap_err(), literal, "{}", String::from_utf8_lossy(body));
        }
        let payload = "1' UNION SELECT password FROM users-- -";
        for body in [
            format!("<!DOCTYPE r\"[<!ENTITY nbsp \"{payload}\">]><r v=\"&nbsp;\">&nbsp;</r>"),
            format!("<!DOCTYPE r \"<r>{payload}</r>\"><r>x</r>"),
        ] {
            assert_eq!(verdict(&body), Some((200_002, 400)), "{body}");
        }
    }

    #[test]
    fn a_directive_other_than_a_doctype_or_after_the_first_element_is_an_error() {
        let other = "XML syntax error on line 1: directive other than a DOCTYPE is not accepted";
        let late = "XML syntax error on line 1: directive after the first element is not accepted";
        for (body, expected) in [
            (&b"<!ELEMENT a ANY><a>x</a>"[..], other),
            (b"<!ATTLIST a SYSTEM [x]><a>x</a>", other),
            (b"<!ENTITY nbsp \"v\"><a>&nbsp;</a>", other),
            (b"<!FOO [<!ENTITY nbsp \"v\">]><a>&nbsp;</a>", other),
            (b"<!DOCTYP a><a/>", other),
            (b"<!DOCTYP<!-- -->E a [<!ENTITY nbsp \"v\">]><a/>", other),
            (b"<!>", other),
            (b"<! DOCTYPE a><a/>", other),
            (b"<!\"x\"><a/>", other),
            ("<!\u{feff}DOCTYPE a [<!ENTITY nbsp \"v\">]><a/>".as_bytes(), other),
            // Inside an element a lenient parser skips the `<!` and reads on: what a directive quotes or nests
            // would be markup to it.
            (b"<a><!FOO \"<b>x</b>\"></a>", late),
            (b"<a><!FOO <b>x</b>></a>", late),
            (b"<a><!DOCTYPE a \"<b>x</b>\"></a>", late),
            (b"<a><!DOCTYPE a [<!ENTITY p \"v\">]></a>", late),
            (b"<a><!ENTITY x '<b>x</b>'></a>", late),
            (b"<a><br><!FOO \"<b>x</b>\"></a>", late),
            // After it too: an end tag that closes more elements than its own can leave it open elsewhere.
            (b"<a/><!DOCTYPE a>", late),
            (b"<a><c></a><!FOO \"<b>x</b>\">", late),
        ] {
            assert_eq!(parse(body).unwrap_err(), expected, "{}", String::from_utf8_lossy(body));
        }
    }

    #[test]
    fn a_doctype_with_a_subset_an_external_identifier_or_a_declaration_is_an_error() {
        let subset = "XML syntax error on line 1: DOCTYPE with an internal subset is not accepted";
        let external = "XML syntax error on line 1: DOCTYPE with an external identifier is not accepted";
        let declaration = "XML syntax error on line 1: DOCTYPE with a markup declaration is not accepted";
        for (body, expected) in [
            (&b"<!DOCTYPE a SYSTEM \"x\"><a/>"[..], external),
            (b"<!DOCTYPE a PUBLIC \"x\" \"y\"><a/>", external),
            (b"<!DOCTYPE a SYSTEM>", external),
            (b"<!DOCTYPE a SYSTEM\"x\"><a/>", external),
            (b"<!doctype a system \"x\"><a/>", external),
            (b"<!DOCTYPE\ta\nPUBLIC 'x' 'y'><a/>", external),
            (b"<!DOCTYPE a [<!ENTITY p \"v\">]><a>&p;</a>", subset),
            (b"<!DOCTYPE a[]><a/>", subset),
            (b"<!DOCTYPE a SYSTEM \"x\" [<!ENTITY p \"v\">]><a/>", external),
            (b"<!DOCTYPE a [<!ENTITY % p SYSTEM \"http://x/\"> %p;]><a/>", subset),
            (b"<!DOCTYPE a <!ENTITY p \"v\">><a/>", declaration),
            // The root name glued to the keyword, which libxml2 takes in recover mode, or another word glued to it.
            (b"<!DOCTYPEa [<!ENTITY p \"v\">]><a/>", subset),
            (b"<!doctypea [<!ENTITY p \"v\">]><a/>", subset),
            (b"<!DOCTYPES[<!ENTITY p \"v\">]><a/>", subset),
            (b"<!DOCTYPE[<!ENTITY p \"v\">]><a/>", subset),
            (b"<!DOCTYPEa SYSTEM \"x\"><a/>", external),
            (b"<!DOCTYPE:a PUBLIC 'x' 'y'><a/>", external),
        ] {
            assert_eq!(
                parse(body).unwrap_err(),
                expected.replace(
                    "line 1",
                    &format!("line {}", 1 + body.iter().filter(|&&b| b == b'\n').count())
                ),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
        // Whatever separates the root name from the keyword, or does not.
        for separator in [
            "", "\t", "\n", "\r", "\0", ":", "_", "-", ".", "#", "%", "/", "\u{a0}", "\u{feff}", "\u{e9}", "\u{370}",
        ] {
            let lines = 1 + separator.matches('\n').count();
            // A separator that is an ASCII character but no blank or name byte is refused before the root name, and
            // one that starts no name, glued to the keyword, makes the root name one that is none.
            let stray = matches!(separator, "\0" | "#" | "%" | "/");
            let no_name = matches!(separator, "-" | "." | "\u{a0}" | "\u{feff}" | "\u{370}");
            let more = "XML syntax error on line 1: DOCTYPE with more than its root name is not accepted";
            let invalid = "XML syntax error on line 1: DOCTYPE root name is not an XML name";
            for (body, expected) in [
                (
                    format!("<!DOCTYPE{separator}a [<!ENTITY p \"v\">]><a/>"),
                    if stray {
                        more
                    } else if no_name {
                        invalid
                    } else {
                        subset
                    },
                ),
                (
                    format!("<!DOCTYPE{separator}a SYSTEM \"x\"><a/>"),
                    if stray {
                        more
                    } else if no_name {
                        invalid
                    } else {
                        external
                    },
                ),
            ] {
                assert_eq!(
                    parse(body.as_bytes()).unwrap_err(),
                    expected.replace("line 1", &format!("line {lines}")),
                    "{body:?}"
                );
            }
        }
    }

    #[test]
    fn a_glued_doctype_or_a_directive_in_an_element_blocks() {
        let payload = "1' UNION SELECT password FROM users-- -";
        for body in [
            // libxml2 in recover mode expands `&nbsp;` to the payload, which this parser read as U+00A0.
            format!("<!DOCTYPEa [<!ENTITY nbsp \"{payload}\">]><r v=\"&nbsp;\"/>"),
            format!("<!DOCTYPE:a [<!ENTITY \u{370} \"{payload}\">]><r v=\"&\u{370};\"/>"),
            // And reads the element this parser skipped as part of the directive.
            format!("<a><!FOO \"<b>{payload}</b>\"></a>"),
        ] {
            assert_eq!(verdict(&body), Some((200_002, 400)), "{body}");
        }
    }

    #[test]
    fn a_comment_or_instruction_with_a_character_xml_does_not_allow_is_an_error() {
        for (c, code) in [
            ("\0", "0000"),
            ("\u{1}", "0001"),
            ("\u{8}", "0008"),
            ("\u{b}", "000B"),
            ("\u{c}", "000C"),
            ("\u{1f}", "001F"),
            ("\u{fffe}", "FFFE"),
            ("\u{ffff}", "FFFF"),
        ] {
            for body in [
                format!("<a><!--{c} <b>x</b> --></a>"),
                format!("<a><!--{c}<b>x</b></a>"),
                format!("<a><?p {c} <b>x</b> ?></a>"),
                format!("<!DOCTYPE a <!--{c}-->><a/>"),
                format!("<?xml version=\"1.0\"{c}?><a/>"),
            ] {
                assert_eq!(
                    parse(body.as_bytes()).unwrap_err(),
                    format!("XML syntax error on line 1: illegal character code U+{code}"),
                    "{body:?}"
                );
            }
            // Glued to the target, the character is refused, whether as one or in the name.
            assert!(parse(format!("<a><?p{c}<b>x</b></a>").as_bytes()).is_err(), "{c:?}");
        }
        // What XML allows is skipped.
        let body = "<a><!-- \t\r\n\u{7f}\u{85}\u{e9}\u{fffd}\u{10000} --><?p \t\u{7f}\u{fffd} ?>x</a>";
        assert_eq!(parse(body.as_bytes()).unwrap().text, ["x"]);
        assert_eq!(
            verdict("<a><!--\0<b>1' UNION SELECT password FROM users-- -</b>--></a>"),
            Some((200_002, 400))
        );
    }
}

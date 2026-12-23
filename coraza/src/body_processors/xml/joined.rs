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

//! The text of a document as an application reads it: in its pieces, and joined where markup cut it.
//!
//! A piece is what stands between two marks, without the blanks around it. An element whose own text is in two pieces
//! or more, cut by a comment, a CDATA section, an instruction or a child element, also gives that text joined, and so
//! does each part of it between two child elements that is in two pieces or more, as an application can read it alone.
//! One with text of its own that reads differently with its children's (mixed content) also gives all of it in document
//! order, but only the outermost such element does, as its text contains that of those within. So each byte of text is
//! in at most one value of each kind, or two of own text that starts with a line break, however deep the document
//! nests. An element that holds only elements, such as a SOAP envelope, gives nothing: its children are fields of their
//! own.
//!
//! The sink holds the pieces, so joined text is made from those: all this keeps is their numbers and what blanks were
//! between them, and nothing for blanks with no text after them.

use std::ops::Range;

use super::{
    Sink,
    decoder::{DecodeError, Decoder},
};
use crate::body_processors::budget::push_growth;

/// The blanks between two pieces, however many marks cut them, in the most that joined text keeps of them: which bytes
/// of [`Blanks::ALL`]. Rules tell a line break, `\r\n`, a tab, which a browser drops from a URL, and another blank next
/// to one apart, and not how many blanks there are. A carriage return and a line feed are both kept whatever their
/// order, as only the line feed ends a command, and of several line breaks the last, as what follows it is what starts
/// a line.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Blanks(u8);

impl Blanks {
    /// The tab and the space after the last line break.
    const AFTER: u8 = (Self::TAB | Self::SPACE) << Self::AFTER_SHIFT;
    /// From a blank before the line break to the same after it.
    const AFTER_SHIFT: u8 = 4;
    /// A line break, with a tab and a space for the blanks before the first, or for all there are, and for those after
    /// the last. A blank other than a tab is a space.
    const ALL: [u8; 6] = *b"\t \r\n\t ";
    /// A line break.
    const BREAK: u8 = Self::CR | Self::LF;
    /// The carriage return.
    const CR: u8 = 1 << 2;
    /// The line feed.
    const LF: u8 = 1 << 3;
    /// The space before the first line break.
    const SPACE: u8 = 1 << 1;
    /// The tab before the first line break.
    const TAB: u8 = 1;

    /// These followed by `blanks`.
    fn then(self, blanks: impl Iterator<Item = u8>) -> Self {
        Self(blanks.fold(self.0, |has, blank| {
            let bit = match blank {
                b'\r' => return (has | Self::CR) & !Self::AFTER,
                b'\n' => return (has | Self::LF) & !Self::AFTER,
                b'\t' => Self::TAB,
                _ => Self::SPACE,
            };
            has | if has & Self::BREAK == 0 {
                bit
            } else {
                bit << Self::AFTER_SHIFT
            }
        }))
    }

    /// Those a text starts with: none but a line break and what follows it, as others around a text separate it from
    /// nothing.
    fn leading(self) -> Self {
        if self.0 & Self::BREAK == 0 {
            return Self::default();
        }
        Self(self.0 & (Self::BREAK | Self::AFTER))
    }

    /// The bytes that joined text has for them.
    fn bytes(self) -> impl Iterator<Item = u8> {
        Self::ALL
            .into_iter()
            .enumerate()
            .filter_map(move |(bit, byte)| (self.0 >> bit & 1 == 1).then_some(byte))
    }
}

/// The blanks before a piece, and its number among the values published.
type Piece = (Blanks, usize);

/// An open element.
struct Element {
    /// Whether HTML has it always empty, as `<br>`, so that a lenient parser reads what follows it as its parent's.
    is_void: bool,
    /// Where the pieces in it start in [`Joined::pieces`].
    pieces: usize,
    /// Where those of its own text start in [`Joined::own`].
    own: usize,
    /// Where those of its own text since its last child element start there.
    node: usize,
    /// The blanks between that child element, or its start tag, and the first of these.
    lead: Blanks,
    /// Where those of its own text end there, if they were published joined before its first child element.
    whole: usize,
    /// The blanks before its start tag, since the piece or the start tag before it.
    before: Blanks,
    /// The blanks of its own since its last piece.
    blanks: Blanks,
}

/// The pieces read so far, and which of them belong to the elements open now.
#[derive(Default)]
pub(super) struct Joined {
    /// How many values it has published.
    published: usize,
    /// All pieces inside the root element. While an element is open, the blanks before its first piece are those since
    /// its start tag.
    pieces: Vec<Piece>,
    /// The blanks since the last piece or start tag.
    blanks: Blanks,
    /// The elements open, innermost last.
    open: Vec<Element>,
    /// The pieces of the open elements' own text, innermost last, with the blanks of that text alone.
    own: Vec<Piece>,
    /// The content of the outermost closed elements with mixed content: the blanks it starts with, and where it is in
    /// `pieces`.
    mixed: Vec<(Blanks, Range<usize>)>,
}

impl Joined {
    /// Publishes the text since the last child element before the next one opens, or the innermost element closes, if a
    /// mark cut it or a line break starts it.
    pub(super) fn node(&mut self, decoder: &mut Decoder<'_>, sink: &mut impl Sink) -> Result<(), DecodeError> {
        let Some(element) = self.open.last_mut() else {
            return Ok(());
        };
        let node = self.own.get(element.node..).unwrap_or_default();
        let start = element.lead.leading();
        if node.len() > 1 || !node.is_empty() && start != Blanks::default() {
            publish(start, node, decoder, sink)?;
            self.published = self.published.saturating_add(1);
            if element.node == element.own && start == leading(node) {
                element.whole = self.own.len();
            }
        }
        element.node = self.own.len();
        element.lead = Blanks::default();
        Ok(())
    }

    /// Opens an element.
    pub(super) fn start(&mut self, is_void: bool, decoder: &mut Decoder<'_>) -> Result<(), DecodeError> {
        let element = Element {
            is_void,
            pieces: self.pieces.len(),
            own: self.own.len(),
            node: self.own.len(),
            lead: Blanks::default(),
            whole: self.own.len(),
            before: std::mem::take(&mut self.blanks),
            blanks: Blanks::default(),
        };
        push(&mut self.open, element, decoder)
    }

    /// Whether an element is open.
    pub(super) fn is_open(&self) -> bool {
        !self.open.is_empty()
    }

    /// Whether the innermost open element is a void one of HTML.
    pub(super) fn is_in_void(&self) -> bool {
        self.open.last().is_some_and(|element| element.is_void)
    }

    /// Publishes a piece of the innermost open element's own text, or of what is outside the root, unless it is blank.
    pub(super) fn text(
        &mut self,
        mut text: String,
        decoder: &mut Decoder<'_>,
        sink: &mut impl Sink,
    ) -> Result<(), DecodeError> {
        let end = text.trim_end().len();
        let after = Blanks::default().then(text.bytes().skip(end));
        text.truncate(end);
        let element = self.open.last_mut();
        if text.is_empty() {
            self.blanks = self.blanks.then(after.bytes());
            if let Some(element) = element {
                element.blanks = element.blanks.then(after.bytes());
                if self.own.len() == element.node {
                    element.lead = element.lead.then(after.bytes());
                }
            }
            return Ok(());
        }
        let start = end.saturating_sub(text.trim_start().len());
        let before = Blanks::default().then(text.bytes().take(start));
        if start > 0 {
            text.drain(..start);
        }
        decoder.admit(sink.value_count())?;
        let cost = decoder.cost(text.len(), text.capacity(), |len| sink.text_cost(len));
        decoder.reserve(cost.grown)?;
        sink.text(text.into_bytes());
        decoder.release(cost.freed);
        if let Some(element) = element {
            if self.own.len() == element.node {
                element.lead = element.lead.then(before.bytes());
            }
            push(
                &mut self.pieces,
                (self.blanks.then(before.bytes()), self.published),
                decoder,
            )?;
            push(
                &mut self.own,
                (element.blanks.then(before.bytes()), self.published),
                decoder,
            )?;
            element.blanks = after;
            self.blanks = after;
        }
        self.published = self.published.saturating_add(1);
        Ok(())
    }

    /// Closes the innermost element, and publishes its own text joined if that adds to its pieces. The own text of a
    /// void element without its end tag is its parent's instead: nothing follows it there, as only the end of an outer
    /// element or of the input closes it.
    pub(super) fn end(
        &mut self,
        has_end_tag: bool,
        decoder: &mut Decoder<'_>,
        sink: &mut impl Sink,
    ) -> Result<(), DecodeError> {
        self.node(decoder, sink)?;
        let Some(element) = self.open.pop() else {
            return Ok(());
        };
        let is_left_open = element.is_void && !has_end_tag;
        if is_left_open && let Some(parent) = self.open.last_mut() {
            if let Some((blanks, _)) = self.own.get_mut(element.own) {
                let before = parent.blanks.then(blanks.bytes());
                if parent.own == element.own && before.leading() == blanks.leading() {
                    parent.whole = element.whole;
                }
                *blanks = before;
            }
            parent.node = self.own.len();
        } else {
            self.publish_own(&element, is_left_open, decoder, sink)?;
            self.own.truncate(element.own);
        }
        // To the elements around it, the blanks before it are before its first piece, or before what follows it.
        let blanks = match self.pieces.get_mut(element.pieces) {
            Some((blanks, _)) => blanks,
            None => &mut self.blanks,
        };
        *blanks = element.before.then(blanks.bytes());
        Ok(())
    }

    /// Publishes the own text of `element`, which closes, joined if that adds to its pieces, and notes mixed content.
    /// If it is a void root that `is_left_open`, that of the elements in it stays, as a lenient parser reads them after
    /// it.
    fn publish_own(
        &mut self,
        element: &Element,
        is_left_open: bool,
        decoder: &mut Decoder<'_>,
        sink: &mut impl Sink,
    ) -> Result<(), DecodeError> {
        let own = self.own.get(element.own..).unwrap_or_default();
        let all = self.pieces.get(element.pieces..).unwrap_or_default();
        let (own_start, all_start) = (leading(own), leading(all));
        if element.whole != self.own.len() && (own.len() > 1 || own_start != Blanks::default()) {
            publish(own_start, own, decoder, sink)?;
            self.published = self.published.saturating_add(1);
        }
        // Some rules match only at the start of a value, so what a line break starts is there without it as well.
        if own.len() > 1 && own_start != Blanks::default() {
            publish(Blanks::default(), own, decoder, sink)?;
            self.published = self.published.saturating_add(1);
        }
        // The comparison costs no more than the element has pieces of its own, as slices of other lengths differ.
        if !own.is_empty() && (own_start != all_start || own.get(1..) != all.get(1..)) {
            while !is_left_open && self.mixed.pop_if(|(_, inner)| inner.start >= element.pieces).is_some() {}
            push(&mut self.mixed, (all_start, element.pieces..self.pieces.len()), decoder)?;
        }
        Ok(())
    }

    /// Publishes all text of the outermost elements with mixed content, once every element is closed.
    pub(super) fn finish(self, decoder: &mut Decoder<'_>, sink: &mut impl Sink) -> Result<(), DecodeError> {
        for (start, pieces) in self.mixed {
            publish(start, self.pieces.get(pieces).unwrap_or_default(), decoder, sink)?;
        }
        Ok(())
    }
}

/// The blanks a text made of `pieces` starts with.
fn leading(pieces: &[Piece]) -> Blanks {
    pieces.first().map(|&(blanks, _)| blanks.leading()).unwrap_or_default()
}

/// Publishes `pieces` joined by the blanks between them, after those it starts with, admitted and charged first.
fn publish(
    start: Blanks,
    pieces: &[Piece],
    decoder: &mut Decoder<'_>,
    sink: &mut impl Sink,
) -> Result<(), DecodeError> {
    decoder.admit(sink.value_count())?;
    let texts = sink.texts();
    let parts = pieces.iter().enumerate().map(move |(index, &(blanks, piece))| {
        let blanks = if index == 0 { start } else { blanks };
        (blanks.bytes(), texts(piece))
    });
    let len = parts.clone().map(|(blanks, piece)| blanks.count() + piece.len()).sum();
    let cost = decoder.cost(len, len, |len| sink.text_cost(len));
    decoder.reserve(cost.grown)?;
    let mut text = Vec::with_capacity(len);
    parts.for_each(|(blanks, piece)| {
        text.extend(blanks);
        text.extend_from_slice(piece);
    });
    sink.text(text);
    decoder.release(cost.freed);
    Ok(())
}

/// Adds `entry` to `list`, whose growth is charged first.
fn push<T>(list: &mut Vec<T>, entry: T, decoder: &mut Decoder<'_>) -> Result<(), DecodeError> {
    let growth = push_growth(list.len(), list.capacity(), size_of::<T>());
    decoder.reserve(growth.grown)?;
    list.push(entry);
    decoder.release(growth.freed);
    Ok(())
}

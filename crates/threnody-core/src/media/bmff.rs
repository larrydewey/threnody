//! Metadata in ISO base media files: MP4, MOV, M4A, 3GP.
//!
//! Phones put the place a video was taken (`©xyz` in `udta`, an ISO 6709
//! string under `meta` keys such as `com.apple.quicktime.location.ISO6709`),
//! the make and model, and XMP into boxes beside the media, and the time
//! into the movie, track and media headers. Those boxes become `free`
//! boxes of the same size, and the times become zero, so nothing moves:
//! the chunk offsets in `stco`/`co64` still point at the same samples
//! whether `moov` comes before `mdat` or after it, and nothing is
//! re-encoded.
//!
//! Some cameras also record the place as it changes, as samples of a
//! timed metadata track beside the picture and sound: Apple's `mebx`
//! location, GoPro's GPMF, Google's `camm`, drones' subtitle tracks. The
//! samples of every track that isn't video or audio are zeroed where
//! they lie in `mdat`, found through that track's sample tables. A
//! fragmented file (`moof`) with such a track is refused, since its
//! samples are described elsewhere.
//!
//! Since nothing moves, what changes is a list of [`Edits`]: found by
//! reading the top-level boxes' headers and the few boxes that hold
//! metadata or describe the samples, never the media itself, so a video
//! of any length is stripped as it is read.
//!
//! The video may come from anyone, so finding the edits costs time in
//! proportion to the boxes read, and memory in proportion to the largest
//! box held ([`MAX_HELD`]) and the number of changes ([`MAX_CHANGES`]),
//! however the file is put together.

use std::io::{Read, Seek, SeekFrom};

use crate::{Error, Result};

const BAD: Error = Error::Malformed("video");

/// How deep boxes are followed. Everything removed is at most three
/// levels in (`moov` > `trak` > `mdia` > `mdhd`); a bound keeps a file of
/// nested boxes from exhausting the stack.
const MAX_DEPTH: usize = 4;

/// The largest top-level box read whole to find what to change: the
/// movie box, which holds every track's sample tables (a few megabytes
/// for an hour of video). The media itself is never read.
pub const MAX_HELD: u64 = 64 * 1024 * 1024;

/// The most changes one video may need: boxes blanked, times zeroed and
/// runs of timed-metadata samples cleared (a million, an hour's location
/// samples many times over). The edits are kept while the video is
/// sent; a file needing more is refused rather than held.
pub const MAX_CHANGES: usize = 1 << 20;

/// Top-level boxes smaller than this are taken to come in runs, and
/// their headers are read several at a time.
const SMALL_BOX: u64 = 256;
/// The most read at once for such a run.
const MAX_WINDOW: usize = 64 * 1024;

/// Track handlers whose samples are kept: picture and sound.
const KEPT_HANDLERS: [&[u8; 4]; 2] = [b"vide", b"soun"];

/// The `uuid` box Adobe tools write XMP into.
const XMP_UUID: [u8; 16] = [
    0xbe, 0x7a, 0xcf, 0xcb, 0x97, 0xa9, 0x42, 0xe8, 0x9c, 0x71, 0x99, 0x94, 0x91, 0xe3, 0xaf, 0xac,
];

/// Whether `d` starts with a box an ISO base media file can start with:
/// `ftyp`, or for old QuickTime movies, which have none, the movie or
/// its data or padding.
pub(super) fn is_bmff(d: &[u8]) -> bool {
    d.len() >= 8
        && [b"ftyp", b"moov", b"mdat", b"wide", b"free", b"skip"]
            .iter()
            .any(|t| &d[4..8] == *t)
}

/// What stripping a video changes, by where in the file: box types made
/// `free`, then ranges zeroed. Applied to any range of the original as
/// it is read, it gives that range of the stripped video, which is the
/// same length.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Edits {
    /// Where a box's type is, in order, that becomes `free`.
    frees: Vec<u64>,
    /// `start..end` ranges zeroed, in order, none overlapping or
    /// touching.
    zeros: Vec<(u64, u64)>,
}

impl Edits {
    /// Turns `buf`, the bytes of the original from `offset`, into those
    /// of the stripped video.
    pub fn apply(&self, offset: u64, buf: &mut [u8]) {
        let end = offset.saturating_add(buf.len() as u64);
        let first = self.frees.partition_point(|at| at + 4 <= offset);
        for at in &self.frees[first..] {
            if *at >= end {
                break;
            }
            let (from, to) = ((*at).max(offset), (at + 4).min(end));
            buf[(from - offset) as usize..(to - offset) as usize]
                .copy_from_slice(&b"free"[(from - at) as usize..(to - at) as usize]);
        }
        let first = self.zeros.partition_point(|&(_, e)| e <= offset);
        for &(start, stop) in &self.zeros[first..] {
            if start >= end {
                break;
            }
            let (from, to) = (start.max(offset), stop.min(end));
            buf[(from - offset) as usize..(to - offset) as usize].fill(0);
        }
    }

    /// Whether nothing changes.
    pub fn is_empty(&self) -> bool {
        self.frees.is_empty() && self.zeros.is_empty()
    }
}

/// Changes being found: types to make `free`, and `(start, length)`
/// ranges to zero, in any order, at most [`MAX_CHANGES`] of them.
#[derive(Default)]
struct Changes {
    frees: Vec<u64>,
    zeros: Vec<(u64, u64)>,
}

impl Changes {
    /// The box at `at` in the file, its contents `body..end`, made a
    /// `free` box of the same size with nothing in it, so that nothing
    /// after it moves.
    fn blank(&mut self, at: u64, body: u64, end: u64) -> Result<()> {
        self.frees.push(at + 4);
        self.zero(body, end - body)
    }

    fn zero(&mut self, start: u64, n: u64) -> Result<()> {
        if n == 0 {
            return Ok(());
        }
        if self.zeros.len() >= MAX_CHANGES {
            return Err(Error::Malformed("video: too many changes"));
        }
        // Runs of samples, one chunk after another, become one range.
        match self.zeros.last_mut() {
            Some((s, len)) if *s + *len == start => *len += n,
            _ => self.zeros.push((start, n)),
        }
        Ok(())
    }

    fn into_edits(self) -> Edits {
        let mut edits = Edits {
            frees: self.frees,
            zeros: Vec::new(),
        };
        let mut zeros = self.zeros;
        zeros.retain(|&(_, n)| n > 0);
        zeros.sort_unstable();
        for (start, n) in zeros {
            let end = start + n;
            match edits.zeros.last_mut() {
                Some((_, last)) if start <= *last => *last = (*last).max(end),
                _ => edits.zeros.push((start, end)),
            }
        }
        edits.frees.sort_unstable();
        edits
    }
}

/// `d` without its metadata, the same length. A file without a movie
/// box or with boxes that don't fit is an error.
pub(super) fn strip(mut d: Vec<u8>) -> Result<Vec<u8>> {
    let edits = plan(&mut std::io::Cursor::new(&d[..]), d.len() as u64)?;
    edits.apply(0, &mut d);
    Ok(d)
}

/// What stripping the video `r`, `len` bytes long, changes. Reads the
/// top-level boxes' headers, and whole only the movie box and any other
/// box with headers in it; never the media. A box to read that is larger
/// than [`MAX_HELD`] is an error, as is a video needing more than
/// [`MAX_CHANGES`] changes.
pub(super) fn plan<R: Read + Seek>(r: &mut R, len: u64) -> Result<Edits> {
    let mut heads = Heads::default();
    let mut changes = Changes::default();
    let mut fragmented = false;
    // Whether a movie box has a track whose samples would be cleared,
    // which a fragmented file can't have: its samples are elsewhere.
    let mut timed = false;
    let mut movie = false;
    let mut at = 0;
    while at < len {
        let (head, n) = heads.read(r, at, len)?;
        let (ty, size_len, size) = header(&head[..n], len - at)?;
        heads.passed(size);
        let (body, end) = (at + size_len, at + size);
        match &ty {
            b"moof" => fragmented = true,
            b"udta" | b"meta" => changes.blank(at, body, end)?,
            b"uuid" => {
                // As in a held box, the 16 bytes after the header,
                // wherever the box ends.
                let mut id = [0u8; 16];
                if body + 16 <= len {
                    read_at(r, body, &mut id)?;
                    if id == XMP_UUID {
                        changes.blank(at, body, end)?;
                    }
                }
            }
            b"moov" | b"trak" | b"mdia" | b"mvhd" | b"tkhd" | b"mdhd" => {
                if size > MAX_HELD {
                    return Err(Error::Malformed("video: movie box too large"));
                }
                let mut d = vec![0; usize::try_from(size).map_err(|_| BAD)?];
                read_at(r, at, &mut d)?;
                walk(&d, at, 0, d.len(), 0, &mut movie, &mut changes)?;
                if &ty == b"moov" {
                    timed |= timed_metadata(&d, len, &mut changes)?;
                }
            }
            _ => {}
        }
        at = end;
    }
    if !movie || (fragmented && timed) {
        return Err(BAD);
    }
    Ok(changes.into_edits())
}

/// Reads top-level box headers: one at a time where boxes are large, and
/// over a run of small ones a growing window at a time, so a file of
/// tiny boxes isn't read a few bytes per call.
struct Heads {
    buf: Vec<u8>,
    at: u64,
    want: usize,
}

impl Default for Heads {
    fn default() -> Self {
        Self {
            buf: Vec::new(),
            at: 0,
            want: 16,
        }
    }
}

impl Heads {
    /// The (up to) 16 bytes from `at`, and how many there are.
    fn read<R: Read + Seek>(&mut self, r: &mut R, at: u64, len: u64) -> Result<([u8; 16], usize)> {
        let n = usize::try_from((len - at).min(16)).map_err(|_| BAD)?;
        let held = self.at + self.buf.len() as u64;
        if at < self.at || at + n as u64 > held {
            let want = usize::try_from((len - at).min(self.want as u64)).map_err(|_| BAD)?;
            self.buf.resize(want, 0);
            read_at(r, at, &mut self.buf)?;
            self.at = at;
        }
        let from = (at - self.at) as usize;
        let mut head = [0u8; 16];
        head[..n].copy_from_slice(&self.buf[from..from + n]);
        Ok((head, n))
    }

    /// Notes a box of `size` bytes passed.
    fn passed(&mut self, size: u64) {
        self.want = if size < SMALL_BOX {
            (self.want * 2).min(MAX_WINDOW)
        } else {
            16
        };
    }
}

/// Fills `buf` from `at` in `r`; a file shorter than that is damaged.
fn read_at<R: Read + Seek>(r: &mut R, at: u64, buf: &mut [u8]) -> Result<()> {
    r.seek(SeekFrom::Start(at))?;
    r.read_exact(buf).map_err(|e| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => BAD,
        _ => Error::Io(e),
    })
}

/// The boxes directly in `from..to`, one at a time; after a box that
/// doesn't fit, none.
fn children(d: &[u8], from: usize, to: usize) -> impl Iterator<Item = Result<BoxAt>> + '_ {
    let mut at = from;
    std::iter::from_fn(move || {
        if at >= to {
            return None;
        }
        let b = box_at(d, at, to);
        at = b.as_ref().map_or(to, |b| b.end);
        Some(b)
    })
}

/// The largest width and height any image property (`ispe`) of a
/// HEIF or AVIF photo `d` declares, in its `meta` box: what a decoder
/// would allocate for its largest image, grid tiles and thumbnails
/// included. None if there is none, or the boxes on the way don't fit.
pub(super) fn image_extent(d: &[u8]) -> Option<(u32, u32)> {
    let meta = children(d, 0, d.len()).find_map(|b| b.ok().filter(|b| &b.ty == b"meta"))?;
    // `meta` is a full box: a version and flags come first.
    let iprp =
        children(d, meta.body + 4, meta.end).find_map(|b| b.ok().filter(|b| &b.ty == b"iprp"))?;
    let ipco =
        children(d, iprp.body, iprp.end).find_map(|b| b.ok().filter(|b| &b.ty == b"ipco"))?;
    let mut extent: Option<(u32, u32)> = None;
    for b in children(d, ipco.body, ipco.end) {
        let b = b.ok()?;
        if &b.ty != b"ispe" {
            continue;
        }
        let word = |o: usize| -> Option<u32> {
            Some(u32::from_be_bytes(
                d.get(b.body + o..b.body + o + 4)?.try_into().ok()?,
            ))
        };
        // Version and flags, then the width and height.
        let (w, h) = (word(4)?, word(8)?);
        let (mw, mh) = extent.unwrap_or((0, 0));
        extent = Some((mw.max(w), mh.max(h)));
    }
    extent
}

/// The first box of type `ty` directly in `b`. Like reading all of them,
/// a box that doesn't fit before it is an error.
fn child(d: &[u8], b: &BoxAt, ty: &[u8; 4]) -> Result<Option<BoxAt>> {
    let mut found = None;
    for c in children(d, b.body, b.end) {
        let c = c?;
        if found.is_none() && &c.ty == ty {
            found = Some(c);
        }
    }
    Ok(found)
}

/// Clears the samples of every track in the movie box `d` that isn't
/// video or audio, where they lie in the file, `len` bytes long. Whether
/// there was such a track.
fn timed_metadata(d: &[u8], len: u64, changes: &mut Changes) -> Result<bool> {
    let mut timed = false;
    for moov in children(d, 0, d.len()) {
        let moov = moov?;
        if &moov.ty != b"moov" {
            continue;
        }
        for trak in children(d, moov.body, moov.end) {
            let trak = trak?;
            if &trak.ty != b"trak" {
                continue;
            }
            let Some(mdia) = child(d, &trak, b"mdia")? else {
                continue;
            };
            let handler = match child(d, &mdia, b"hdlr")? {
                // Version and flags, then QuickTime's component type.
                Some(h) => d.get(h.body + 8..h.body + 12).ok_or(BAD)?,
                None => &[0; 4],
            };
            if KEPT_HANDLERS.iter().any(|k| &k[..] == handler) {
                continue;
            }
            timed = true;
            let stbl = child(d, &mdia, b"minf")?
                .map(|minf| child(d, &minf, b"stbl"))
                .transpose()?
                .flatten();
            // No sample table: no samples.
            if let Some(stbl) = stbl {
                samples(d, &stbl, len, changes)?;
            }
        }
    }
    Ok(timed)
}

/// The sizes of a track's samples, as its sample size box gives them:
/// one for all, or a table of them read where it lies.
enum Sizes {
    Fixed {
        size: u64,
        n: usize,
    },
    /// `field`-bit entries (4, 8, 16 or 32) from `at`.
    Table {
        at: usize,
        field: u8,
        n: usize,
    },
}

impl Sizes {
    fn len(&self) -> usize {
        match self {
            Sizes::Fixed { n, .. } | Sizes::Table { n, .. } => *n,
        }
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Samples `from..from + n` take this many bytes; their table entries
    /// lie within `d`, as checked when it was read.
    fn total(&self, d: &[u8], from: usize, n: usize) -> Result<u64> {
        let (at, field) = match self {
            Sizes::Fixed { size, .. } => return (n as u64).checked_mul(*size).ok_or(BAD),
            Sizes::Table { at, field, .. } => (*at, *field),
        };
        let mut sum = 0u64;
        for i in from..from + n {
            let size = match field {
                4 => {
                    let byte = d[at + i / 2];
                    u64::from(if i % 2 == 0 { byte >> 4 } else { byte & 15 })
                }
                8 => u64::from(d[at + i]),
                16 => u64::from(u16::from_be_bytes([d[at + 2 * i], d[at + 2 * i + 1]])),
                _ => u64::from(u32::from_be_bytes(
                    d[at + 4 * i..at + 4 * i + 4].try_into().map_err(|_| BAD)?,
                )),
            };
            sum = sum.checked_add(size).ok_or(BAD)?;
        }
        Ok(sum)
    }
}

/// Clears where the samples of the track whose sample table is `stbl`
/// lie in the file, `len` bytes long: every one must be inside it. Each
/// chunk's samples follow one another, so a chunk is one range.
///
/// Nothing is allocated for the samples themselves, and each sample size
/// and chunk is looked at once, so the cost follows the size of the
/// tables, not the counts they claim.
fn samples(whole: &[u8], stbl: &BoxAt, len: u64, changes: &mut Changes) -> Result<()> {
    let mut sizes: Option<Sizes> = None;
    // Where the chunk offsets start, how many, and whether 64-bit.
    let mut chunks: Option<(usize, usize, bool)> = None;
    let mut runs: Option<Vec<(u32, u32)>> = None;
    for b in children(whole, stbl.body, stbl.end) {
        let b = b?;
        // A table's entries end where its box does.
        let d = &whole[..b.end];
        let u32_at = |o: usize| -> Result<u32> {
            Ok(u32::from_be_bytes(
                d.get(o..o + 4).ok_or(BAD)?.try_into().map_err(|_| BAD)?,
            ))
        };
        // `n` entries of `width` bytes from `at` must fit in the box.
        let fits = |at: usize, n: usize, width: usize| -> Result<()> {
            let bytes = n.checked_mul(width).ok_or(BAD)?;
            (at.checked_add(bytes).ok_or(BAD)? <= b.end)
                .then_some(())
                .ok_or(BAD)
        };
        // Every table starts with version and flags, then a count.
        let count = |b: &BoxAt| -> Result<usize> {
            let n = usize::try_from(u32_at(b.body + 4)?).map_err(|_| BAD)?;
            // No table holds more entries than its box has bytes.
            if n > b.end - b.body {
                return Err(BAD);
            }
            Ok(n)
        };
        match &b.ty {
            b"stsz" => {
                let fixed = u64::from(u32_at(b.body + 4)?);
                let n = usize::try_from(u32_at(b.body + 8)?).map_err(|_| BAD)?;
                sizes = Some(if let Some(most) = len.checked_div(fixed) {
                    // One size for all: bounded by the file, as each
                    // sample must fit in it.
                    if n as u64 > most {
                        return Err(BAD);
                    }
                    Sizes::Fixed { size: fixed, n }
                } else {
                    if n > (b.end - b.body) / 4 {
                        return Err(BAD);
                    }
                    fits(b.body + 12, n, 4)?;
                    Sizes::Table {
                        at: b.body + 12,
                        field: 32,
                        n,
                    }
                });
            }
            b"stz2" => {
                // Version and flags, 3 reserved bytes and the field size,
                // then the count.
                let field = *d.get(b.body + 7).ok_or(BAD)?;
                let n = usize::try_from(u32_at(b.body + 8)?).map_err(|_| BAD)?;
                if n > 2 * (b.end - b.body) {
                    return Err(BAD);
                }
                let at = b.body + 12;
                if n > 0 {
                    match field {
                        4 => fits(at, n.div_ceil(2), 1)?,
                        8 => fits(at, n, 1)?,
                        16 => fits(at, n, 2)?,
                        _ => return Err(BAD),
                    }
                }
                sizes = Some(Sizes::Table { at, field, n });
            }
            b"stco" => {
                let n = count(&b)?;
                fits(b.body + 8, n, 4)?;
                chunks = Some((b.body + 8, n, false));
            }
            b"co64" => {
                let n = count(&b)?;
                fits(b.body + 8, n, 8)?;
                chunks = Some((b.body + 8, n, true));
            }
            b"stsc" => {
                let n = count(&b)?;
                fits(b.body + 8, n, 12)?;
                runs = Some(
                    (0..n)
                        .map(|i| {
                            let o = b.body + 8 + 12 * i;
                            Ok((u32_at(o)?, u32_at(o + 4)?))
                        })
                        .collect::<Result<_>>()?,
                );
            }
            _ => {}
        }
    }
    let Some(sizes) = sizes.filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    // Samples without a chunk to say where they are: rather not send it.
    let (Some((table, count, wide)), Some(runs)) = (chunks, runs) else {
        return Err(BAD);
    };
    // The run a chunk takes its sample count from is the last one in the
    // table that starts at or before it, as tables are meant to be in
    // order. Taken in order of where they start, the runs that may apply
    // only grow from one chunk to the next, so the last of those is
    // found in one pass.
    let mut order: Vec<u32> = (0..u32::try_from(runs.len()).map_err(|_| BAD)?).collect();
    order.sort_by_key(|&i| (runs[i as usize].0, i));
    let mut started = order.iter().peekable();
    let mut last: Option<u32> = None;
    let mut placed = 0;
    for i in 0..count {
        if placed == sizes.len() {
            break;
        }
        let number = u32::try_from(i + 1).map_err(|_| BAD)?;
        while let Some(&&r) = started.peek() {
            if runs[r as usize].0 > number {
                break;
            }
            last = last.max(Some(r));
            started.next();
        }
        let per = last.map_or(0, |r| runs[r as usize].1);
        let n = (per as usize).min(sizes.len() - placed);
        if n == 0 {
            continue;
        }
        let start = if wide {
            let o = table + 8 * i;
            u64::from_be_bytes(whole[o..o + 8].try_into().map_err(|_| BAD)?)
        } else {
            let o = table + 4 * i;
            u64::from(u32::from_be_bytes(
                whole[o..o + 4].try_into().map_err(|_| BAD)?,
            ))
        };
        let bytes = sizes.total(whole, placed, n)?;
        if start.checked_add(bytes).ok_or(BAD)? > len {
            return Err(BAD);
        }
        changes.zero(start, bytes)?;
        placed += n;
    }
    // Every sample must have been found.
    if placed < sizes.len() {
        return Err(BAD);
    }
    Ok(())
}

/// A box in a held part of the file: its type, where its contents start
/// and where it ends.
struct BoxAt {
    ty: [u8; 4],
    at: usize,
    body: usize,
    end: usize,
}

/// The type, header length and size of the box whose header starts
/// `h`, which must end within `room` bytes.
fn header(h: &[u8], room: u64) -> Result<([u8; 4], u64, u64)> {
    let word =
        |o: usize| -> Result<[u8; 4]> { h.get(o..o + 4).ok_or(BAD)?.try_into().map_err(|_| BAD) };
    let ty = word(4)?;
    let (head, size) = match u32::from_be_bytes(word(0)?) {
        // A 64-bit size follows the type.
        1 => {
            let large: [u8; 8] = h.get(8..16).ok_or(BAD)?.try_into().map_err(|_| BAD)?;
            (16, u64::from_be_bytes(large))
        }
        // To the end of what holds it.
        0 => (8, room),
        n => (8, u64::from(n)),
    };
    if size < head || size > room {
        return Err(BAD);
    }
    Ok((ty, head, size))
}

/// The box at `at`, which must end by `limit`.
fn box_at(d: &[u8], at: usize, limit: usize) -> Result<BoxAt> {
    let (ty, head, size) = header(d.get(at..limit).ok_or(BAD)?, (limit - at) as u64)?;
    // Both fit in `limit - at`.
    let (head, size) = (head as usize, size as usize);
    Ok(BoxAt {
        ty,
        at,
        body: at + head,
        end: at + size,
    })
}

/// Finds the metadata to clear among the boxes from `from` to `to` of
/// `d`, a box held whole that starts at `base` in the file.
fn walk(
    d: &[u8],
    base: u64,
    from: usize,
    to: usize,
    depth: usize,
    movie: &mut bool,
    changes: &mut Changes,
) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(BAD);
    }
    let mut at = from;
    while at < to {
        let b = box_at(d, at, to)?;
        let blank = |changes: &mut Changes| {
            let file = |o: usize| base + o as u64;
            changes.blank(file(b.at), file(b.body), file(b.end))
        };
        match &b.ty {
            b"udta" | b"meta" => blank(changes)?,
            b"uuid" if d.get(b.body..b.body + 16) == Some(&XMP_UUID[..]) => blank(changes)?,
            b"moov" | b"trak" | b"mdia" => {
                *movie |= depth == 0 && &b.ty == b"moov";
                walk(d, base, b.body, b.end, depth + 1, movie, changes)?;
            }
            b"mvhd" | b"tkhd" | b"mdhd" => {
                let times = times(d, &b)?;
                changes.zero(base + times.start as u64, times.len() as u64)?;
            }
            _ => {}
        }
        at = b.end;
    }
    Ok(())
}

/// Where the creation and modification times are at the start of a
/// movie, track or media header: 32-bit in version 0, 64-bit in version
/// 1.
fn times(d: &[u8], b: &BoxAt) -> Result<std::ops::Range<usize>> {
    let width = match d.get(b.body) {
        Some(0) => 4,
        Some(1) => 8,
        // Somewhere we don't know: rather not send it.
        _ => return Err(BAD),
    };
    let times = b.body + 4..b.body + 4 + 2 * width;
    if times.end > b.end {
        return Err(BAD);
    }
    Ok(times)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn bx(ty: &[u8], body: &[u8]) -> Vec<u8> {
        let mut b = u32::try_from(8 + body.len())
            .unwrap()
            .to_be_bytes()
            .to_vec();
        b.extend_from_slice(ty);
        b.extend_from_slice(body);
        b
    }

    /// A box with version and flags (zero) before `rest`.
    fn full(ty: &[u8], rest: &[u8]) -> Vec<u8> {
        bx(ty, &[&[0; 4][..], rest].concat())
    }

    fn words(v: impl IntoIterator<Item = u32>) -> Vec<u8> {
        v.into_iter().flat_map(u32::to_be_bytes).collect()
    }

    /// A movie box with one timed metadata track whose sample table is
    /// `stbl`, and its times set.
    fn moov(stbl: &[u8]) -> Vec<u8> {
        let mut hdlr = vec![0; 4];
        hdlr.extend(b"meta");
        hdlr.extend([0; 12]);
        let mut mdia = full(b"hdlr", &hdlr);
        mdia.extend(bx(b"minf", &bx(b"stbl", stbl)));
        let trak = bx(b"mdia", &mdia);
        let mut body = full(b"mvhd", &[0xC1; 96]);
        body.extend(bx(b"trak", &trak));
        bx(b"moov", &body)
    }

    /// Reads as a file of `len` bytes: `head`, then zeros. Counts reads.
    struct Virtual {
        head: Vec<u8>,
        len: u64,
        pos: u64,
        reads: usize,
    }

    impl Virtual {
        fn new(head: Vec<u8>, len: u64) -> Self {
            Self {
                head,
                len,
                pos: 0,
                reads: 0,
            }
        }
    }

    impl Read for Virtual {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.reads += 1;
            let n = buf.len().min((self.len - self.pos) as usize);
            for (i, b) in buf[..n].iter_mut().enumerate() {
                let at = self.pos as usize + i;
                *b = self.head.get(at).copied().unwrap_or(0);
            }
            self.pos += n as u64;
            Ok(n)
        }
    }

    impl Seek for Virtual {
        fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
            let SeekFrom::Start(at) = to else {
                unreachable!()
            };
            self.pos = at.min(self.len);
            Ok(self.pos)
        }
    }

    /// A sample table of `chunks` chunk offsets and as many runs, all but
    /// the first starting past the last chunk, took time in proportion to
    /// their product: one lookup through every run per chunk, and every
    /// chunk walked after the last sample was placed.
    #[test]
    fn sample_tables_cost_their_size() {
        let n = 200_000u32;
        let mut stbl = full(b"stsz", &words([1, 1]));
        stbl.extend(full(
            b"stsc",
            &words(
                [n].into_iter()
                    .chain([1, 1, 1])
                    .chain((1..n).flat_map(|_| [u32::MAX, 1, 1])),
            ),
        ));
        let chunks = |at: u32| full(b"stco", &words([n].into_iter().chain((0..n).map(|_| at))));
        let at = moov(&[stbl.clone(), chunks(0)].concat()).len() as u32 + 8;
        let mut file = moov(&[stbl, chunks(at)].concat());
        file.extend(bx(b"mdat", &[0; 8]));
        let started = Instant::now();
        let edits = plan(&mut std::io::Cursor::new(&file[..]), file.len() as u64).unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        // The one sample, and the movie header's times.
        assert_eq!(edits.zeros.len(), 2);
        assert!(edits.zeros.contains(&(u64::from(at), u64::from(at) + 1)));
    }

    /// A sample size box saying "billions of one-byte samples" in a few
    /// bytes is never expanded into a list of them: a whole chunk of
    /// them is one range.
    #[test]
    fn sample_counts_are_not_allocated() {
        let len: u64 = 1 << 33;
        let n = u32::MAX;
        let mut stbl = full(b"stsz", &words([1, n]));
        stbl.extend(full(b"stsc", &words([1, 1, n, 1])));
        let probe = moov(&[stbl.clone(), full(b"stco", &words([1, 0]))].concat());
        let start = probe.len() as u32 + 16;
        stbl.extend(full(b"stco", &words([1, start])));
        let mut head = moov(&stbl);
        // An mdat to the end of the file.
        head.extend(words([1]));
        head.extend(b"mdat");
        head.extend(
            len.checked_sub(head.len() as u64 - 8)
                .unwrap()
                .to_be_bytes(),
        );
        assert_eq!(head.len() as u32, start);
        let started = Instant::now();
        let edits = plan(&mut Virtual::new(head, len), len).unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(
            edits
                .zeros
                .iter()
                .any(|z| *z == (u64::from(start), u64::from(start) + u64::from(n)))
        );
    }

    /// Movie boxes, however many, leave only what changes in them, not
    /// copies of themselves.
    #[test]
    fn held_boxes_are_not_kept() {
        let padding = full(b"stsz", &[0; 8]);
        let one = moov(&[padding, vec![0; 1 << 20]].concat());
        let file: Vec<u8> = std::iter::repeat_n(one.clone(), 16).flatten().collect();
        // The track has no chunks to place its (no) samples in: fine.
        let edits = plan(&mut std::io::Cursor::new(&file[..]), file.len() as u64).unwrap();
        assert!(edits.frees.is_empty());
        assert_eq!(edits.zeros.len(), 16);
        let size = std::mem::size_of_val(&edits.zeros[..]);
        assert!(size < 1024);
    }

    /// A file of tiny boxes is read a window at a time, not a header per
    /// call.
    #[test]
    fn runs_of_tiny_boxes_are_read_together() {
        let mut file = moov(&full(b"stsz", &[0; 8]));
        let movie = file.len();
        for _ in 0..100_000 {
            file.extend(bx(b"free", b""));
        }
        let mut r = Virtual::new(file.clone(), file.len() as u64);
        plan(&mut r, file.len() as u64).unwrap();
        // The movie box, then about 800 KB of headers in 64 KiB windows.
        assert!(r.reads < 100, "{} reads", r.reads);
        // As stripped whole.
        let mut whole = file.clone();
        plan(&mut std::io::Cursor::new(&file[..]), file.len() as u64)
            .unwrap()
            .apply(0, &mut whole);
        assert!(whole[movie..].iter().eq(file[movie..].iter()));
    }

    /// A file needing more changes than are kept is refused.
    #[test]
    fn too_many_changes_are_refused() {
        let mut file = moov(&full(b"stsz", &[0; 8]));
        for _ in 0..=MAX_CHANGES {
            file.extend(bx(b"udta", b"x"));
        }
        assert!(matches!(
            plan(&mut std::io::Cursor::new(&file[..]), file.len() as u64),
            Err(Error::Malformed("video: too many changes"))
        ));
    }
}

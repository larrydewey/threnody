//! Strips identifying metadata from photos and videos before they are
//! sent.
//!
//! Photos carry EXIF (GPS position, camera serial numbers, time), XMP,
//! comments, thumbnails and, from some phones, data after the image such
//! as the video of a motion photo; videos carry the place and time they
//! were recorded and the phone's make and model. All of it is removed
//! without re-encoding, so the picture or film itself is unchanged. What
//! decoders need to show the image as intended is kept: colour profiles,
//! transparency, animation, and a JPEG's orientation (rewritten as a
//! minimal EXIF block with nothing else in it).
//!
//! JPEG, PNG, WebP, GIF and ISO base media files (MP4, MOV, M4A, 3GP) are
//! understood. Anything else is left alone and reported as
//! [`Stripped::Unsupported`], so callers can decide. The names photos,
//! videos and sound files were given on the device ([`neutral_name`]) can
//! say as much as their metadata, so callers replace those too.

mod bmff;

use std::io::{Read, Seek};

use crate::{Error, Result};

pub use bmff::{Edits, MAX_CHANGES, MAX_HELD};

/// What [`strip`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Stripped {
    /// A supported image or video, now without metadata (possibly
    /// unchanged).
    Image(Vec<u8>),
    /// Not a format [`Kind`] names: returned untouched.
    Unsupported(Vec<u8>),
}

/// Kinds recognised by their first bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Jpeg,
    Png,
    Webp,
    Gif,
    /// ISO base media: MP4, MOV, M4A, 3GP (not HEIF or AVIF photos, see
    /// [`needs_converting`]).
    Bmff,
}

pub fn kind(data: &[u8]) -> Option<Kind> {
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(Kind::Jpeg)
    } else if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(Kind::Png)
    } else if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        Some(Kind::Webp)
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        Some(Kind::Gif)
    } else if bmff::is_bmff(data) && !needs_converting(data) {
        Some(Kind::Bmff)
    } else {
        None
    }
}

/// Whether `data` is a photo in a format that carries metadata (location,
/// camera details) which [`strip`] can't remove: HEIC/HEIF and AVIF, and
/// TIFF, which camera raw files such as DNG are built on. Apps re-encode
/// such photos as JPEG before sending; the node won't send them as they
/// are while stripping is on. Recognised by their first bytes, whatever
/// the file is called.
pub fn needs_converting(data: &[u8]) -> bool {
    /// HEIF and AVIF brands (their EXIF is an item that may lie anywhere
    /// in the file), and Canon's raw photos (whose EXIF is in boxes of
    /// Canon's own); videos in the same container have others.
    const BRANDS: [&[u8; 4]; 13] = [
        b"heic", b"heix", b"heim", b"heis", b"hevc", b"hevx", b"hevm", b"hevs", b"mif1", b"msf1",
        b"avif", b"avis", b"crx ",
    ];
    let heif =
        data.len() >= 12 && &data[4..8] == b"ftyp" && BRANDS.iter().any(|b| &data[8..12] == *b);
    heif || data.starts_with(b"II*\0") || data.starts_with(b"MM\0*")
}

/// The width and height an image's header declares, read without
/// decoding anything: what a decoder would allocate for it. JPEG (its
/// first frame header), PNG (its header chunk), WebP (the canvas and every
/// frame), GIF (the screen and every frame), and, for photos apps convert
/// ([`needs_converting`]), HEIF and AVIF (their largest image) and TIFF
/// (its first image, which is what decoders show). Of several, the widest
/// and the tallest. None for anything else, for a header that is damaged
/// or cut short, and for a side of 0 (a JPEG whose height comes later, in
/// a DNL marker, among them).
///
/// A tiny file can declare a huge picture (a decompression bomb): check
/// this against a limit ([`fits`]) before any decoder sees the bytes.
pub fn dimensions(data: &[u8]) -> Option<(u32, u32)> {
    let (w, h) = if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        jpeg_dimensions(data)?
    } else if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        // IHDR must come first.
        if data.get(12..16)? != b"IHDR" {
            return None;
        }
        (be32(data, 16)?, be32(data, 20)?)
    } else if kind(data) == Some(Kind::Webp) {
        webp_dimensions(data)?
    } else if kind(data) == Some(Kind::Gif) {
        gif_dimensions(data)?
    } else if data.starts_with(b"II*\0") || data.starts_with(b"MM\0*") {
        tiff_dimensions(data)?
    } else if needs_converting(data) {
        bmff::image_extent(data)?
    } else {
        return None;
    };
    (w > 0 && h > 0).then_some((w, h))
}

/// Whether `data` is an image ([`dimensions`]) at most `max_side` pixels
/// on each side and `max_pixels` in all. Receivers check pictures from
/// others with this before decoding them, and drop what fails.
pub fn fits(data: &[u8], max_side: u32, max_pixels: u64) -> bool {
    dimensions(data).is_some_and(|(w, h)| {
        w <= max_side && h <= max_side && u64::from(w) * u64::from(h) <= max_pixels
    })
}

fn be32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

fn le16(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?))
}

fn le24(d: &[u8], at: usize) -> Option<u32> {
    let b = d.get(at..at + 3)?;
    Some(u32::from(b[0]) | u32::from(b[1]) << 8 | u32::from(b[2]) << 16)
}

/// The size in a JPEG's first frame header (SOFn), the segments before it
/// skipped by their lengths.
fn jpeg_dimensions(d: &[u8]) -> Option<(u32, u32)> {
    let mut i = 2;
    loop {
        // Markers may be padded with extra 0xFF bytes.
        while d.get(i) == Some(&0xFF) && d.get(i + 1) == Some(&0xFF) {
            i += 1;
        }
        if d.get(i) != Some(&0xFF) {
            return None;
        }
        let marker = *d.get(i + 1)?;
        match marker {
            0x01 | 0xD0..=0xD7 => {
                i += 2;
                continue;
            }
            // The end of the image, or a scan, before any frame header.
            0xD9 | 0xDA => return None,
            _ => {}
        }
        let len = usize::from(u16::from_be_bytes([*d.get(i + 2)?, *d.get(i + 3)?]));
        if len < 2 {
            return None;
        }
        if is_frame(marker) {
            // Length, precision, then the height and width.
            let h = u16::from_be_bytes([*d.get(i + 5)?, *d.get(i + 6)?]);
            let w = u16::from_be_bytes([*d.get(i + 7)?, *d.get(i + 8)?]);
            return Some((u32::from(w), u32::from(h)));
        }
        i += 2 + len;
    }
}

/// The largest of a WebP's canvas (VP8X) and its frames (VP8, VP8L, and
/// each ANMF frame's placement).
fn webp_dimensions(d: &[u8]) -> Option<(u32, u32)> {
    let mut extent: Option<(u32, u32)> = None;
    let mut grow = |w: u32, h: u32| {
        let (mw, mh) = extent.unwrap_or((0, 0));
        extent = Some((mw.max(w), mh.max(h)));
    };
    let mut i = 12;
    while i + 8 <= d.len() {
        let ty = &d[i..i + 4];
        let len = usize::try_from(u32::from_le_bytes(d[i + 4..i + 8].try_into().ok()?)).ok()?;
        let body = i + 8;
        match ty {
            b"VP8X" => grow(le24(d, body + 4)? + 1, le24(d, body + 7)? + 1),
            b"ANMF" => {
                // Offsets are stored halved; then the frame's size less one.
                let (x, y) = (le24(d, body)? * 2, le24(d, body + 3)? * 2);
                let (w, h) = (le24(d, body + 6)? + 1, le24(d, body + 9)? + 1);
                grow(x + w, y + h);
                // The frame's own bitstream comes after its 16-byte header.
                if let Some(frame) = d.get(body + 16..(body + len).min(d.len()))
                    && let Some((w, h)) = webp_bitstream(frame)
                {
                    grow(w, h);
                }
            }
            b"VP8 " | b"VP8L" => {
                let (w, h) = webp_bitstream(d.get(i..)?)?;
                grow(w, h);
            }
            _ => {}
        }
        i = body.checked_add(len)?.checked_add(len & 1)?;
    }
    extent
}

/// The size a VP8 or VP8L chunk at the start of `d` declares.
fn webp_bitstream(d: &[u8]) -> Option<(u32, u32)> {
    match d.get(..4)? {
        // A key frame: its 3-byte tag, the start code, then the
        // 14-bit width and height (with 2 bits of scaling each).
        b"VP8 " => {
            if d.get(11..14)? != [0x9D, 0x01, 0x2A] {
                return None;
            }
            Some((
                u32::from(le16(d, 14)? & 0x3FFF),
                u32::from(le16(d, 16)? & 0x3FFF),
            ))
        }
        // The signature, then the width and height less one, 14 bits each.
        b"VP8L" => {
            if *d.get(8)? != 0x2F {
                return None;
            }
            let bits = u32::from_le_bytes(d.get(9..13)?.try_into().ok()?);
            Some(((bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1))
        }
        _ => None,
    }
}

/// How many frames a GIF holds (as far as it can be read), for a player
/// to weigh what playing it costs; 0 for anything else.
pub fn gif_frames(data: &[u8]) -> usize {
    if kind(data) != Some(Kind::Gif) {
        return 0;
    }
    gif_walk(data).map_or(0, |(_, _, frames)| frames)
}

/// The largest of a GIF's logical screen and its frames' placements. A
/// file cut short counts what came before the cut.
fn gif_dimensions(d: &[u8]) -> Option<(u32, u32)> {
    gif_walk(d).map(|(w, h, _)| (w, h))
}

/// A GIF's extent ([`gif_dimensions`]) and its number of frames.
fn gif_walk(d: &[u8]) -> Option<(u32, u32, usize)> {
    let mut frames = 0;
    let mut w = u32::from(le16(d, 6)?);
    let mut h = u32::from(le16(d, 8)?);
    let mut i = 13 + colour_table(*d.get(10)?);
    while let Some(&block) = d.get(i) {
        match block {
            0x3B => break,
            0x2C => {
                let (Some(x), Some(y), Some(fw), Some(fh), Some(&flags)) = (
                    le16(d, i + 1),
                    le16(d, i + 3),
                    le16(d, i + 5),
                    le16(d, i + 7),
                    d.get(i + 9),
                ) else {
                    break;
                };
                w = w.max(u32::from(x) + u32::from(fw));
                h = h.max(u32::from(y) + u32::from(fh));
                frames += 1;
                match sub_blocks(d, i + 11 + colour_table(flags)) {
                    Ok(end) => i = end,
                    Err(_) => break,
                }
            }
            0x21 => match sub_blocks(d, i + 2) {
                Ok(end) => i = end,
                Err(_) => break,
            },
            _ => break,
        }
    }
    Some((w, h, frames))
}

/// The width and height tags (0x100, 0x101) of a TIFF's first image.
fn tiff_dimensions(t: &[u8]) -> Option<(u32, u32)> {
    let be = t.starts_with(b"MM");
    let u16_at = |o: usize| -> Option<u32> {
        let b: [u8; 2] = t.get(o..o + 2)?.try_into().ok()?;
        Some(u32::from(if be {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        }))
    };
    let u32_at = |o: usize| -> Option<u32> {
        let b: [u8; 4] = t.get(o..o + 4)?.try_into().ok()?;
        Some(if be {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    };
    let ifd = usize::try_from(u32_at(4)?).ok()?;
    let n = usize::try_from(u16_at(ifd)?).ok()?;
    let (mut w, mut h) = (None, None);
    for k in 0..n.min(512) {
        let e = ifd + 2 + 12 * k;
        let value = match u16_at(e + 2)? {
            3 => u16_at(e + 8)?,
            4 => u32_at(e + 8)?,
            _ => continue,
        };
        match u16_at(e)? {
            0x100 => w = Some(value),
            0x101 => h = Some(value),
            _ => {}
        }
    }
    Some((w?, h?))
}

/// Removes metadata from `data` if it is an image or video we
/// understand. A damaged file of a supported kind is an error rather
/// than being sent with its metadata.
///
/// [`as_sent`] relies on this being deterministic across versions;
/// changing the output makes old outgoing photos unservable from the
/// device that sent them.
pub fn strip(data: Vec<u8>) -> Result<Stripped> {
    Ok(match kind(&data) {
        Some(Kind::Jpeg) => Stripped::Image(strip_jpeg(&data)?),
        Some(Kind::Png) => Stripped::Image(strip_png(&data)?),
        Some(Kind::Webp) => Stripped::Image(strip_webp(&data)?),
        Some(Kind::Gif) => Stripped::Image(strip_gif(&data)?),
        Some(Kind::Bmff) => Stripped::Image(bmff::strip(data)?),
        None => Stripped::Unsupported(data),
    })
}

/// For a video too large to hold, the changes [`strip`] would make,
/// found by reading only its boxes' headers and its movie box, never its
/// media: applied to each range of the original as it is read, they give
/// that range of the stripped video. Only for [`Kind::Bmff`]; stripping
/// a video never changes its size. A movie box larger than [`MAX_HELD`]
/// is an error.
pub fn video_edits<R: Read + Seek>(r: &mut R, len: u64) -> Result<Edits> {
    bmff::plan(r, len)
}

/// The bytes that were sent of a file now `raw` on disk, recorded as
/// `size` bytes: the metadata-stripped form if that has the recorded size
/// (an image stripped as it was sent), else `raw` if it has, else None
/// (the file changed since). The stripped form is tried first, so a
/// sender's original never leaves with metadata the sent copy didn't
/// have. A video stripped keeps its size, so one sent with its metadata
/// (or before videos were stripped) is served without it.
pub fn as_sent(raw: Vec<u8>, size: u64) -> Option<Vec<u8>> {
    if kind(&raw).is_some()
        && let Ok(Stripped::Image(s)) = strip(raw.clone())
        && s.len() as u64 == size
    {
        return Some(s);
    }
    (raw.len() as u64 == size).then_some(raw)
}

/// Picture extensions.
const IMAGES: [&str; 11] = [
    "jpg", "jpeg", "png", "webp", "gif", "heic", "heif", "avif", "bmp", "tif", "tiff",
];
const VIDEOS: [&str; 11] = [
    "mp4", "m4v", "mov", "qt", "3gp", "3g2", "webm", "mkv", "avi", "mpg", "mpeg",
];
const SOUNDS: [&str; 11] = [
    "m4a", "aac", "mp3", "ogg", "oga", "opus", "wav", "flac", "amr", "3ga", "weba",
];

/// Whether a file called `name` is a picture, by its extension (the
/// apps show these inline).
pub fn looks_like_image(name: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(_, ext)| IMAGES.iter().any(|i| ext.eq_ignore_ascii_case(i)))
}

/// A name for a photo, video or sound file that says nothing but what it
/// is: `photo.jpg` for `PXL_20261117_143022123.JPG`, `video.mov` for
/// `IMG_1234.MOV`. Names phones and cameras give carry the time taken, a
/// counter, the maker and sometimes a place. The extension, lower-cased,
/// is kept so the file still opens; a name without one takes it from
/// the bytes. None for anything else (documents, which people name on
/// purpose) and for a name that is already neutral.
pub fn neutral_name(name: &str, data: &[u8]) -> Option<String> {
    let ext = match name.rsplit_once('.') {
        Some((_, ext)) => ext.to_ascii_lowercase(),
        None => match kind(data)? {
            Kind::Jpeg => "jpg".into(),
            Kind::Png => "png".into(),
            Kind::Webp => "webp".into(),
            Kind::Gif => "gif".into(),
            Kind::Bmff => "mp4".into(),
        },
    };
    let what = if IMAGES.contains(&ext.as_str()) {
        "photo"
    } else if VIDEOS.contains(&ext.as_str()) {
        "video"
    } else if SOUNDS.contains(&ext.as_str()) {
        "audio"
    } else {
        return None;
    };
    let neutral = format!("{what}.{ext}");
    (neutral != name).then_some(neutral)
}

/// Longest name, in bytes, [`safe_file_name`] gives a received file by
/// default: room for a numbered suffix (` (12)`, `12-`) within the 255
/// bytes file systems allow a name.
pub const MAX_SAVED_NAME: usize = 200;

/// A name to save a received file called `name` under: its last path
/// component, without control characters (NUL among them) or the
/// characters that reorder text (`photo\u{202e}gpj.exe` would show as
/// `photoexe.jpg`), without leading dots or spaces, and cut to at most
/// `max_bytes` on a character boundary, keeping an extension of up to 16
/// bytes. `file` if nothing is left. The sender chooses names, and one
/// over 255 bytes (90 Japanese characters are 270) can't be created, so
/// the file would be lost. Only for the name on disk: history keeps the
/// name as sent.
pub fn safe_file_name(name: &str, max_bytes: usize) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or("");
    let kept: String = last
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{200E}' | '\u{200F}' | '\u{061C}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
                )
        })
        .collect();
    let kept = kept.trim_start_matches(['.', ' ']).trim_end();
    if kept.is_empty() {
        return "file".into();
    }
    if kept.len() <= max_bytes {
        return kept.to_owned();
    }
    let cut = |s: &str, max: usize| -> String {
        let mut end = max.min(s.len());
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s[..end].to_owned()
    };
    match kept.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && ext.len() <= 16 && ext.len() + 1 < max_bytes => {
            let stem = cut(stem, max_bytes - ext.len() - 1);
            if stem.is_empty() {
                cut(kept, max_bytes)
            } else {
                format!("{stem}.{ext}")
            }
        }
        _ => cut(kept, max_bytes),
    }
}

const BAD: Error = Error::Malformed("image");

fn strip_jpeg(d: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(d.len());
    out.extend_from_slice(&[0xFF, 0xD8]);
    let mut orientation = None;
    let mut i = 2;
    loop {
        // Markers may be padded with extra 0xFF bytes.
        while d.get(i) == Some(&0xFF) && d.get(i + 1) == Some(&0xFF) {
            i += 1;
        }
        if d.get(i) != Some(&0xFF) {
            return Err(BAD);
        }
        let marker = *d.get(i + 1).ok_or(BAD)?;
        match marker {
            // Standalone markers have no length.
            0x01 | 0xD0..=0xD7 => {
                out.extend_from_slice(&d[i..i + 2]);
                i += 2;
                continue;
            }
            // End of image before any scan.
            0xD9 => {
                out.extend_from_slice(&[0xFF, 0xD9]);
                return Ok(out);
            }
            _ => {}
        }
        let len = usize::from(u16::from_be_bytes([
            *d.get(i + 2).ok_or(BAD)?,
            *d.get(i + 3).ok_or(BAD)?,
        ]));
        if len < 2 {
            return Err(BAD);
        }
        let seg = d.get(i..i + 2 + len).ok_or(BAD)?;
        let body = &seg[4..];
        let keep = match marker {
            // EXIF: keep only the orientation, written back below.
            0xE1 => {
                if body.starts_with(b"Exif\0\0") {
                    orientation = orientation.or_else(|| exif_orientation(&body[6..]));
                }
                false
            }
            // ICC colour profiles only (not MPF, which points at the
            // trailing images we drop).
            0xE2 => body.starts_with(b"ICC_PROFILE\0"),
            // JFIF, without its thumbnail (which can show the picture as
            // it was before it was cropped), written back here. JFXX
            // segments hold nothing but thumbnails.
            0xE0 => {
                if let Some(jfif) = jfif_segment(body) {
                    out.extend_from_slice(&jfif);
                }
                false
            }
            // Adobe's colour transform flag, which decoders need.
            0xEE => true,
            // Other application segments and comments: metadata.
            0xE3..=0xED | 0xEF | 0xFE => false,
            _ => true,
        };
        if keep {
            if marker == 0xDA || is_frame(marker) {
                // The first frame or scan: put the orientation before it.
                if let Some(o) = orientation.take().filter(|o| *o != 1) {
                    out.extend_from_slice(&exif_segment(o));
                }
            }
            out.extend_from_slice(seg);
        }
        i += 2 + len;
        if marker == 0xDA {
            // Entropy-coded data runs to the next marker that isn't a
            // stuffed byte or a restart marker.
            let start = i;
            loop {
                let ff = d.get(i..).ok_or(BAD)?.iter().position(|b| *b == 0xFF);
                i += ff.ok_or(BAD)?;
                match d.get(i + 1) {
                    Some(0x00 | 0xD0..=0xD7) => i += 2,
                    Some(0xFF) => i += 1,
                    Some(_) => break,
                    None => return Err(BAD),
                }
            }
            out.extend_from_slice(&d[start..i]);
            // Anything after the image's end (motion photo video, gain
            // map images) is dropped.
            if d.get(i + 1) == Some(&0xD9) {
                out.extend_from_slice(&[0xFF, 0xD9]);
                return Ok(out);
            }
        }
    }
}

/// A JFIF APP0 segment from the body of one, without the thumbnail
/// (whose size it then says is 0 by 0); None if `body` isn't JFIF.
fn jfif_segment(body: &[u8]) -> Option<Vec<u8>> {
    // "JFIF\0", version, units, densities; then the thumbnail's size.
    let head = body.get(..12).filter(|b| b.starts_with(b"JFIF\0"))?;
    let mut seg = vec![0xFF, 0xE0, 0, 16];
    seg.extend_from_slice(head);
    seg.extend_from_slice(&[0, 0]);
    Some(seg)
}

fn is_frame(marker: u8) -> bool {
    matches!(marker, 0xC0..=0xCF) && !matches!(marker, 0xC4 | 0xC8 | 0xCC)
}

/// The orientation tag (0x0112) from a TIFF block's first IFD.
fn exif_orientation(t: &[u8]) -> Option<u16> {
    let be = match t.get(..4)? {
        b"MM\0*" => true,
        b"II*\0" => false,
        _ => return None,
    };
    let u16_at = |o: usize| {
        let b: [u8; 2] = t.get(o..o + 2)?.try_into().ok()?;
        Some(if be {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        })
    };
    let u32_at = |o: usize| {
        let b: [u8; 4] = t.get(o..o + 4)?.try_into().ok()?;
        Some(if be {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    };
    let ifd = usize::try_from(u32_at(4)?).ok()?;
    let n = usize::from(u16_at(ifd)?);
    (0..n.min(512)).find_map(|k| {
        let e = ifd + 2 + 12 * k;
        (u16_at(e)? == 0x0112 && u16_at(e + 2)? == 3)
            .then(|| u16_at(e + 8))
            .flatten()
            .filter(|o| (1..=8).contains(o))
    })
}

/// An APP1 segment holding EXIF with nothing but `orientation`.
fn exif_segment(orientation: u16) -> Vec<u8> {
    let mut tiff = b"MM\0*\0\0\0\x08".to_vec();
    tiff.extend_from_slice(&1u16.to_be_bytes()); // one entry
    tiff.extend_from_slice(&0x0112u16.to_be_bytes());
    tiff.extend_from_slice(&3u16.to_be_bytes()); // SHORT
    tiff.extend_from_slice(&1u32.to_be_bytes());
    tiff.extend_from_slice(&orientation.to_be_bytes());
    tiff.extend_from_slice(&[0, 0]);
    tiff.extend_from_slice(&0u32.to_be_bytes()); // no next IFD
    let mut seg = vec![0xFF, 0xE1];
    let len = 2 + 6 + tiff.len();
    seg.extend_from_slice(&u16::try_from(len).unwrap_or(0).to_be_bytes());
    seg.extend_from_slice(b"Exif\0\0");
    seg.extend_from_slice(&tiff);
    seg
}

/// PNG chunks a decoder may need; everything else (text, EXIF, times,
/// unknown chunks) is dropped.
const PNG_KEEP: [&[u8; 4]; 15] = [
    b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"iCCP", b"sBIT",
    b"bKGD", b"pHYs", b"acTL", b"fcTL", b"fdAT",
];

fn strip_png(d: &[u8]) -> Result<Vec<u8>> {
    let mut out = d[..8].to_vec();
    let mut i = 8;
    loop {
        let len = u32::from_be_bytes(d.get(i..i + 4).ok_or(BAD)?.try_into().map_err(|_| BAD)?);
        let len = usize::try_from(len).map_err(|_| BAD)?;
        let end = len.checked_add(i + 12).ok_or(BAD)?;
        let chunk = d.get(i..end).ok_or(BAD)?;
        let ty = &chunk[4..8];
        if PNG_KEEP.iter().any(|k| *k == ty) {
            out.extend_from_slice(chunk);
        }
        i = end;
        if ty == b"IEND" {
            // Nothing after the end.
            return Ok(out);
        }
    }
}

/// WebP chunks a decoder may need; everything else (EXIF, XMP, unknown
/// chunks) is dropped.
const WEBP_KEEP: [&[u8; 4]; 7] = [
    b"VP8 ", b"VP8L", b"VP8X", b"ALPH", b"ANIM", b"ANMF", b"ICCP",
];

fn strip_webp(d: &[u8]) -> Result<Vec<u8>> {
    let mut out = b"RIFF\0\0\0\0WEBP".to_vec();
    let riff = u32::from_le_bytes(d[4..8].try_into().map_err(|_| BAD)?);
    let end = usize::try_from(riff)
        .map_err(|_| BAD)?
        .checked_add(8)
        .ok_or(BAD)?;
    let body = d.get(..end).ok_or(BAD)?;
    let mut i = 12;
    let mut vp8x = None;
    while i < body.len() {
        let len = u32::from_le_bytes(
            body.get(i + 4..i + 8)
                .ok_or(BAD)?
                .try_into()
                .map_err(|_| BAD)?,
        );
        let len = usize::try_from(len).map_err(|_| BAD)?;
        let end = len
            .checked_add(len & 1)
            .and_then(|p| p.checked_add(i + 8))
            .ok_or(BAD)?;
        let chunk = body.get(i..end).ok_or(BAD)?;
        let ty = &chunk[..4];
        if WEBP_KEEP.iter().any(|k| *k == ty) {
            if ty == b"VP8X" {
                vp8x = Some(out.len());
            }
            out.extend_from_slice(chunk);
        }
        i = end;
    }
    // Clear the extended header's EXIF (0x08) and XMP (0x04) flags.
    if let Some(at) = vp8x {
        *out.get_mut(at + 8).ok_or(BAD)? &= !0x0C;
    }
    let size = u32::try_from(out.len() - 8).map_err(|_| BAD)?;
    out[4..8].copy_from_slice(&size.to_le_bytes());
    Ok(out)
}

/// GIF application extensions a decoder may need: looping and a colour
/// profile. Others (XMP among them) are dropped.
const GIF_APPS: [&[u8; 11]; 3] = [b"NETSCAPE2.0", b"ANIMEXTS1.0", b"ICCRGBG1012"];

fn strip_gif(d: &[u8]) -> Result<Vec<u8>> {
    // The header and screen descriptor, then the global colour table.
    let flags = *d.get(10).ok_or(BAD)?;
    let mut i = 13 + colour_table(flags);
    let mut out = d.get(..i).ok_or(BAD)?.to_vec();
    loop {
        match *d.get(i).ok_or(BAD)? {
            // The trailer: nothing after it.
            0x3B => {
                out.push(0x3B);
                return Ok(out);
            }
            // An image: descriptor, local colour table, LZW code size,
            // then the data.
            0x2C => {
                let flags = *d.get(i + 9).ok_or(BAD)?;
                let end = sub_blocks(d, i + 11 + colour_table(flags))?;
                out.extend_from_slice(&d[i..end]);
                i = end;
            }
            0x21 => {
                let label = *d.get(i + 1).ok_or(BAD)?;
                let end = sub_blocks(d, i + 2)?;
                let keep = match label {
                    // Graphic control (frame timing, transparency) and
                    // plain text, which is drawn as part of the picture.
                    0xF9 | 0x01 => true,
                    0xFF => {
                        d.get(i + 2) == Some(&11)
                            && GIF_APPS
                                .iter()
                                .any(|a| d.get(i + 3..i + 14) == Some(&a[..]))
                    }
                    // Comments, and anything unknown.
                    _ => false,
                };
                if keep {
                    out.extend_from_slice(&d[i..end]);
                }
                i = end;
            }
            _ => return Err(BAD),
        }
    }
}

/// The size of the colour table a GIF descriptor's `flags` announce.
fn colour_table(flags: u8) -> usize {
    if flags & 0x80 == 0 {
        0
    } else {
        3 << ((flags & 7) + 1)
    }
}

/// Where the sub-blocks starting at `i` end, after their empty
/// terminator.
fn sub_blocks(d: &[u8], mut i: usize) -> Result<usize> {
    loop {
        let n = usize::from(*d.get(i).ok_or(BAD)?);
        i += 1 + n;
        if n == 0 {
            return Ok(i);
        }
    }
}

/// The start of a JPEG (JFIF, quantisation table, frame header, scan
/// header) declaring `w`×`h`: enough for [`dimensions`], for tests here
/// and elsewhere in the crate.
#[cfg(test)]
pub(crate) fn jpeg_declaring(w: u16, h: u16) -> Vec<u8> {
    let seg = |marker: u8, body: &[u8]| {
        let mut s = vec![0xFF, marker];
        s.extend_from_slice(&u16::try_from(body.len() + 2).unwrap().to_be_bytes());
        s.extend_from_slice(body);
        s
    };
    let mut j = vec![0xFF, 0xD8];
    j.extend(seg(0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0"));
    j.extend(seg(0xDB, &[0; 65]));
    let [h1, h0] = h.to_be_bytes();
    let [w1, w0] = w.to_be_bytes();
    j.extend(seg(0xC0, &[8, h1, h0, w1, w0, 1, 1, 0x11, 0]));
    j.extend(seg(0xDA, &[1, 1, 0, 0, 0x3F, 0]));
    j.extend([0x12, 0x34, 0xFF, 0xD9]);
    j
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seg(marker: u8, body: &[u8]) -> Vec<u8> {
        let mut s = vec![0xFF, marker];
        s.extend_from_slice(&u16::try_from(body.len() + 2).unwrap().to_be_bytes());
        s.extend_from_slice(body);
        s
    }

    fn exif(orientation: u16, little: bool) -> Vec<u8> {
        let w16 = |v: u16| {
            if little {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            }
        };
        let w32 = |v: u32| {
            if little {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            }
        };
        let mut t = b"Exif\0\0".to_vec();
        t.extend_from_slice(if little { b"II*\0" } else { b"MM\0*" });
        t.extend_from_slice(&w32(8));
        t.extend_from_slice(&w16(2));
        // A GPS IFD pointer, then the orientation.
        t.extend_from_slice(&w16(0x8825));
        t.extend_from_slice(&w16(4));
        t.extend_from_slice(&w32(1));
        t.extend_from_slice(&w32(0x1234));
        t.extend_from_slice(&w16(0x0112));
        t.extend_from_slice(&w16(3));
        t.extend_from_slice(&w32(1));
        t.extend_from_slice(&w16(orientation));
        t.extend_from_slice(&[0, 0]);
        t.extend_from_slice(&w32(0));
        t.extend_from_slice(b"GPS 51.5N 0.12W serial 1234");
        t
    }

    fn jpeg(app1: &[u8]) -> Vec<u8> {
        let mut j = vec![0xFF, 0xD8];
        j.extend(seg(0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0"));
        j.extend(seg(0xE1, app1));
        j.extend(seg(0xE1, b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta GPS/>"));
        j.extend(seg(0xE2, b"ICC_PROFILE\0\x01\x01colour"));
        j.extend(seg(0xE2, b"MPF\0pointers"));
        j.extend(seg(0xFE, b"a comment"));
        j.extend(seg(0xDB, &[0; 65]));
        j.extend(seg(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0]));
        j.extend(seg(0xDA, &[1, 1, 0, 0, 0x3F, 0]));
        j.extend([0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56]);
        j.extend([0xFF, 0xD9]);
        j.extend(b"ftypmp42 motion photo video");
        j
    }

    fn contains(h: &[u8], n: &[u8]) -> bool {
        h.windows(n.len()).any(|w| w == n)
    }

    #[test]
    fn jpeg_loses_metadata_but_keeps_pixels_colour_and_orientation() {
        for little in [false, true] {
            let Stripped::Image(out) = strip(jpeg(&exif(6, little))).unwrap() else {
                panic!("not an image")
            };
            for gone in [
                &b"GPS"[..],
                b"xmpmeta",
                b"a comment",
                b"MPF",
                b"motion photo",
            ] {
                assert!(
                    !contains(&out, gone),
                    "{:?} left",
                    String::from_utf8_lossy(gone)
                );
            }
            for kept in [
                &b"JFIF"[..],
                b"ICC_PROFILE",
                &[0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56],
            ] {
                assert!(contains(&out, kept));
            }
            assert!(out.ends_with(&[0xFF, 0xD9]));
            // Orientation 6 survives, in a minimal EXIF block before the frame.
            let at = out.windows(2).position(|w| w == [0xFF, 0xE1]).unwrap();
            let len = usize::from(u16::from_be_bytes([out[at + 2], out[at + 3]]));
            assert_eq!(exif_orientation(&out[at + 10..at + 2 + len]), Some(6));
            let frame = out.windows(2).position(|w| w == [0xFF, 0xC0]).unwrap();
            assert!(at < frame);
            // Stripping again changes nothing.
            assert_eq!(strip(out.clone()).unwrap(), Stripped::Image(out));
        }
        // Upright photos need no EXIF at all.
        let Stripped::Image(out) = strip(jpeg(&exif(1, false))).unwrap() else {
            panic!()
        };
        assert!(!contains(&out, b"Exif"));
    }

    #[test]
    fn png_keeps_only_rendering_chunks() {
        fn chunk(ty: &[u8], body: &[u8]) -> Vec<u8> {
            let mut c = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
            c.extend_from_slice(ty);
            c.extend_from_slice(body);
            c.extend_from_slice(&[0; 4]); // CRCs aren't checked here
            c
        }
        let mut p = b"\x89PNG\r\n\x1a\n".to_vec();
        p.extend(chunk(b"IHDR", &[0; 13]));
        p.extend(chunk(b"tEXt", b"Author\0me"));
        p.extend(chunk(b"eXIf", b"MM\0*GPS"));
        p.extend(chunk(b"iCCP", b"profile"));
        p.extend(chunk(b"IDAT", b"pixels"));
        p.extend(chunk(b"tIME", &[0; 7]));
        p.extend(chunk(b"IEND", b""));
        p.extend(b"trailing");
        let Stripped::Image(out) = strip(p).unwrap() else {
            panic!()
        };
        for gone in [&b"Author"[..], b"GPS", b"tIME", b"trailing"] {
            assert!(!contains(&out, gone));
        }
        for kept in [&b"IHDR"[..], b"iCCP", b"pixels", b"IEND"] {
            assert!(contains(&out, kept));
        }
    }

    #[test]
    fn webp_drops_exif_and_xmp_and_fixes_sizes() {
        fn chunk(ty: &[u8], body: &[u8]) -> Vec<u8> {
            let mut c = ty.to_vec();
            c.extend_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
            c.extend_from_slice(body);
            if body.len() % 2 == 1 {
                c.push(0);
            }
            c
        }
        let mut body = b"WEBP".to_vec();
        body.extend(chunk(b"VP8X", &[0x0C | 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        body.extend(chunk(b"VP8L", b"pixels!"));
        body.extend(chunk(b"EXIF", b"GPS here"));
        body.extend(chunk(b"XMP ", b"<xmp/>"));
        // Not one a decoder needs, whatever it holds.
        body.extend(chunk(b"MAKR", b"Pixel 9 serial 42"));
        let mut w = b"RIFF".to_vec();
        w.extend_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
        w.extend(body);
        let Stripped::Image(out) = strip(w).unwrap() else {
            panic!()
        };
        assert!(!contains(&out, b"GPS") && !contains(&out, b"xmp"));
        assert!(!contains(&out, b"MAKR") && !contains(&out, b"serial"));
        assert!(contains(&out, b"pixels!"));
        assert_eq!(out[20], 0x10, "EXIF and XMP flags cleared, alpha kept");
        let riff = u32::from_le_bytes(out[4..8].try_into().unwrap()) as usize;
        assert_eq!(riff + 8, out.len());
    }

    #[test]
    fn jpeg_loses_jfif_thumbnails() {
        let mut j = vec![0xFF, 0xD8];
        // JFIF with a 1x1 thumbnail, then a JFXX thumbnail.
        j.extend(seg(0xE0, b"JFIF\0\x01\x02\x01\0\x48\0\x48\x01\x01THM"));
        j.extend(seg(0xE0, b"JFXX\0\x10uncropped thumbnail"));
        j.extend(seg(0xDB, &[0; 65]));
        j.extend(seg(0xC0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0]));
        j.extend(seg(0xDA, &[1, 1, 0, 0, 0x3F, 0]));
        j.extend([0x12, 0x34, 0xFF, 0xD9]);
        let Stripped::Image(out) = strip(j).unwrap() else {
            panic!()
        };
        assert!(!contains(&out, b"THM") && !contains(&out, b"JFXX"));
        assert!(!contains(&out, b"thumbnail"));
        // JFIF stays, its densities as they were and no thumbnail.
        assert!(contains(
            &out,
            &seg(0xE0, b"JFIF\0\x01\x02\x01\0\x48\0\x48\0\0")
        ));
        assert_eq!(strip(out.clone()).unwrap(), Stripped::Image(out));
    }

    fn gif() -> Vec<u8> {
        let mut g = b"GIF89a\x01\0\x01\0\x80\0\0".to_vec();
        g.extend([0, 0, 0, 0xFF, 0xFF, 0xFF]); // two colours
        g.extend(b"\x21\xFF\x0bNETSCAPE2.0\x03\x01\0\0\0");
        g.extend(b"\x21\xFE\x09a comment\0");
        // XMP's "magic trailer" makes it valid sub-blocks; a short one.
        g.extend(b"\x21\xFF\x0bXMP DataXMP\x0f<x:xmpmeta GPS>\0");
        g.extend(b"\x21\xF9\x04\x01\x0a\0\x01\0");
        // An image with a local table of two colours.
        g.extend(b"\x2C\0\0\0\0\x01\0\x01\0\x80");
        g.extend([1, 2, 3, 4, 5, 6]);
        g.extend(b"\x02\x02\x44\x01\0");
        g.extend(b"\x3Bappended after the end");
        g
    }

    #[test]
    fn gif_loses_comments_and_xmp_but_keeps_frames_and_looping() {
        let Stripped::Image(out) = strip(gif()).unwrap() else {
            panic!()
        };
        for gone in [&b"a comment"[..], b"XMP", b"GPS", b"appended"] {
            assert!(!contains(&out, gone), "{:?}", String::from_utf8_lossy(gone));
        }
        for kept in [
            &b"NETSCAPE2.0\x03\x01\0\0\0"[..],
            b"\x21\xF9\x04\x01\x0a\0\x01\0",
            b"\x2C\0\0\0\0\x01\0\x01\0\x80\x01\x02\x03\x04\x05\x06\x02\x02\x44\x01\0",
        ] {
            assert!(contains(&out, kept));
        }
        assert!(out.starts_with(b"GIF89a") && out.ends_with(b"\0\x3B"));
        assert_eq!(strip(out.clone()).unwrap(), Stripped::Image(out));
    }

    /// An ISO base media box.
    fn bx(ty: &[u8], body: &[u8]) -> Vec<u8> {
        let mut b = u32::try_from(8 + body.len())
            .unwrap()
            .to_be_bytes()
            .to_vec();
        b.extend_from_slice(ty);
        b.extend_from_slice(body);
        b
    }

    /// How an `mdat` says how long it is.
    #[derive(Clone, Copy)]
    enum Size {
        Plain,
        Large,
        ToEnd,
    }

    const SAMPLE: &[u8] = b"SAMPLE!!";

    /// A phone video's boxes in miniature: location, make and times, and
    /// a chunk offset pointing at the one sample.
    fn movie(moov_first: bool, size: Size) -> Vec<u8> {
        let ftyp = bx(b"ftyp", b"qt  \0\0\0\0qt  isom");
        let mdat = match size {
            Size::Plain => bx(b"mdat", SAMPLE),
            Size::Large => {
                let mut m = 1u32.to_be_bytes().to_vec();
                m.extend_from_slice(b"mdat");
                m.extend_from_slice(&(16 + SAMPLE.len() as u64).to_be_bytes());
                m.extend_from_slice(SAMPLE);
                m
            }
            Size::ToEnd => {
                let mut m = vec![0, 0, 0, 0];
                m.extend_from_slice(b"mdat");
                m.extend_from_slice(SAMPLE);
                m
            }
        };
        let xmp = {
            let mut b = bmff_xmp_uuid().to_vec();
            b.extend_from_slice(b"<x:xmpmeta GPS/>");
            bx(b"uuid", &b)
        };
        let moov = |offset: u32| {
            let mut mvhd = vec![0, 0, 0, 0];
            mvhd.extend([0xC1; 4]);
            mvhd.extend([0xC2; 4]);
            mvhd.extend([0x55; 88]);
            let mut tkhd = vec![1, 0, 0, 3];
            tkhd.extend([0xC1; 8]);
            tkhd.extend([0xC2; 8]);
            tkhd.extend([0x55; 64]);
            let mut mdhd = vec![0, 0, 0, 0];
            mdhd.extend([0xC1; 4]);
            mdhd.extend([0xC2; 4]);
            mdhd.extend([0x55; 12]);
            let mut stco = vec![0, 0, 0, 0, 0, 0, 0, 1];
            stco.extend(offset.to_be_bytes());
            let stbl = bx(b"stbl", &bx(b"stco", &stco));
            let mut mdia = bx(b"mdhd", &mdhd);
            mdia.extend(bx(b"minf", &stbl));
            let mut trak = bx(b"tkhd", &tkhd);
            trak.extend(bx(b"meta", b"\0\0\0\0track GPS"));
            trak.extend(bx(b"mdia", &mdia));
            let mut meta = vec![0, 0, 0, 0];
            meta.extend(bx(b"keys", b"com.apple.quicktime.location.ISO6709"));
            meta.extend(bx(b"ilst", b"+51.5074-000.1278/ Pixel 9"));
            let mut body = bx(b"mvhd", &mvhd);
            body.extend(bx(b"udta", &bx(b"\xa9xyz", b"+51.5074-000.1278/")));
            body.extend(bx(b"meta", &meta));
            body.extend(bx(b"trak", &trak));
            bx(b"moov", &body)
        };
        let head = mdat.len() - SAMPLE.len();
        let mut m = ftyp.clone();
        if moov_first {
            let at = ftyp.len() + moov(0).len() + xmp.len() + head;
            m.extend(moov(u32::try_from(at).unwrap()));
            m.extend(xmp);
            m.extend(mdat);
        } else if matches!(size, Size::ToEnd) {
            unreachable!("mdat to the end comes last")
        } else {
            m.extend(xmp);
            m.extend(mdat);
            let at = ftyp.len() + bmff_xmp_len() + head;
            m.extend(moov(u32::try_from(at).unwrap()));
        }
        m
    }

    fn bmff_xmp_uuid() -> [u8; 16] {
        [
            0xbe, 0x7a, 0xcf, 0xcb, 0x97, 0xa9, 0x42, 0xe8, 0x9c, 0x71, 0x99, 0x94, 0x91, 0xe3,
            0xaf, 0xac,
        ]
    }

    fn bmff_xmp_len() -> usize {
        8 + 16 + b"<x:xmpmeta GPS/>".len()
    }

    /// The sample the `stco` box of `m` points at.
    fn sample_at_offset(m: &[u8]) -> &[u8] {
        let at = m.windows(4).position(|w| w == b"stco").unwrap() + 12;
        let off = u32::from_be_bytes(m[at..at + 4].try_into().unwrap()) as usize;
        &m[off..off + SAMPLE.len()]
    }

    #[test]
    fn video_loses_place_device_and_times_and_nothing_moves() {
        for (moov_first, size) in [
            (true, Size::Plain),
            (false, Size::Plain),
            (true, Size::Large),
            (false, Size::Large),
            (true, Size::ToEnd),
        ] {
            let m = movie(moov_first, size);
            assert_eq!(kind(&m), Some(Kind::Bmff));
            assert_eq!(sample_at_offset(&m), SAMPLE);
            let Stripped::Image(out) = strip(m.clone()).unwrap() else {
                panic!()
            };
            for gone in [
                &b"51.5074"[..],
                b"\xa9xyz",
                b"ISO6709",
                b"Pixel",
                b"GPS",
                b"udta",
                b"meta",
                &bmff_xmp_uuid(),
                &[0xC1; 4],
                &[0xC2; 4],
            ] {
                assert!(!contains(&out, gone), "{:?}", String::from_utf8_lossy(gone));
            }
            // Same size, same place for every box and sample.
            assert_eq!(out.len(), m.len());
            assert_eq!(sample_at_offset(&out), SAMPLE);
            for kept in [&b"ftypqt  "[..], b"mvhd", b"tkhd\x01\0\0\x03", b"stco"] {
                assert!(contains(&out, kept));
            }
            assert_eq!(strip(out.clone()).unwrap(), Stripped::Image(out));
        }
    }

    /// A track: handler `handler`, its samples' sizes, and the chunk
    /// offsets (one sample per chunk), in `co64` when `wide`.
    fn track(handler: &[u8; 4], sizes: &[u32], offsets: &[u64], wide: bool) -> Vec<u8> {
        let mut hdlr = vec![0; 8];
        hdlr.extend(handler);
        hdlr.extend([0; 12]);
        let mut stsz = vec![0; 8];
        stsz[8 - 4..].copy_from_slice(&0u32.to_be_bytes());
        stsz.extend((sizes.len() as u32).to_be_bytes());
        for z in sizes {
            stsz.extend(z.to_be_bytes());
        }
        let mut stsc = vec![0, 0, 0, 0, 0, 0, 0, 1];
        stsc.extend([0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1]);
        let mut co = vec![0, 0, 0, 0];
        co.extend((offsets.len() as u32).to_be_bytes());
        for o in offsets {
            if wide {
                co.extend(o.to_be_bytes());
            } else {
                co.extend((*o as u32).to_be_bytes());
            }
        }
        let mut stbl = bx(b"stsz", &stsz);
        stbl.extend(bx(b"stsc", &stsc));
        stbl.extend(bx(if wide { b"co64" } else { b"stco" }, &co));
        let mut mdia = bx(b"hdlr", &hdlr);
        mdia.extend(bx(b"minf", &bx(b"stbl", &stbl)));
        bx(b"trak", &bx(b"mdia", &mdia))
    }

    #[test]
    fn video_loses_timed_location_tracks() {
        const PICTURE: &[u8] = b"PICTURE!";
        const FIXES: [&[u8]; 2] = [b"GPS +51.5074", b"GPS -000.1278"];
        let ftyp = bx(b"ftyp", b"isom\0\0\0\0isom");
        let build = |offsets: [u64; 3], handler: &[u8; 4]| {
            let mut body = track(b"vide", &[PICTURE.len() as u32], &offsets[..1], false);
            body.extend(track(
                handler,
                &FIXES.map(|f| f.len() as u32),
                &offsets[1..],
                true,
            ));
            bx(b"moov", &body)
        };
        let mut samples = PICTURE.to_vec();
        for f in FIXES {
            samples.extend(f);
        }
        let mdat = bx(b"mdat", &samples);
        for handler in [b"meta", b"text", b"camm"] {
            let start = (ftyp.len() + build([0; 3], handler).len() + 8) as u64;
            let offsets = [
                start,
                start + PICTURE.len() as u64,
                start + (PICTURE.len() + FIXES[0].len()) as u64,
            ];
            let mut m = ftyp.clone();
            m.extend(build(offsets, handler));
            m.extend(&mdat);
            let Stripped::Image(out) = strip(m.clone()).unwrap() else {
                panic!()
            };
            assert_eq!(out.len(), m.len());
            assert!(contains(&out, PICTURE), "the picture stays");
            assert!(
                !contains(&out, b"GPS"),
                "{:?}",
                String::from_utf8_lossy(handler)
            );
            let at = offsets[1] as usize;
            assert_eq!(&out[at..at + FIXES[0].len() + FIXES[1].len()], &[0; 25][..]);
            assert_eq!(strip(out.clone()).unwrap(), Stripped::Image(out));
            // A sample said to lie past the end: refused, not sent.
            let mut bad = ftyp.clone();
            bad.extend(build([offsets[0], offsets[1], m.len() as u64], handler));
            bad.extend(&mdat);
            assert!(strip(bad).is_err());
            // Fragmented, with such a track: refused.
            let mut frag = m.clone();
            frag.extend(bx(b"moof", &[]));
            assert!(strip(frag).is_err());
        }
    }

    #[test]
    fn damaged_videos_fail() {
        let m = movie(true, Size::Plain);
        // Cut short anywhere, a box no longer fits (or the movie is gone).
        for cut in [9, 30, 60, m.len() / 2, m.len() - 1] {
            assert!(strip(m[..cut].to_vec()).is_err(), "cut at {cut}");
        }
        // No movie at all.
        assert!(strip(bx(b"ftyp", b"isom")).is_err());
        // A box smaller than its header.
        let mut tiny = bx(b"ftyp", b"isom");
        tiny.extend([0, 0, 0, 4]);
        tiny.extend(b"moov");
        assert!(strip(tiny).is_err());
        // A header of a version we don't know where the times are in.
        let mut odd = bx(b"ftyp", b"isom");
        odd.extend(bx(b"moov", &bx(b"mvhd", &[2; 40])));
        assert!(strip(odd).is_err());
        // Boxes nested deeper than any metadata is.
        let mut deep = bx(b"mdhd", &[0; 24]);
        for _ in 0..100 {
            deep = bx(b"trak", &deep);
        }
        let mut deep_movie = bx(b"ftyp", b"isom");
        deep_movie.extend(bx(b"moov", &deep));
        assert!(strip(deep_movie).is_err());
        // A table claiming more entries than its box holds, its last
        // ones read from whatever follows: refused.
        let mut over = bx(b"ftyp", b"isom");
        let mut t = track(b"meta", &[4], &[0], false);
        let at = t.windows(4).position(|w| w == b"stco").unwrap() + 8;
        t[at..at + 4].copy_from_slice(&3u32.to_be_bytes());
        let mut body = t;
        body.extend(bx(b"free", &[0; 16]));
        over.extend(bx(b"moov", &body));
        over.extend(bx(b"mdat", &[0; 64]));
        assert!(strip(over).is_err());
        // A 64-bit size past the end.
        let mut huge = bx(b"ftyp", b"isom");
        huge.extend(1u32.to_be_bytes());
        huge.extend(b"mdat");
        huge.extend(u64::MAX.to_be_bytes());
        assert!(strip(huge).is_err());
    }

    /// Each kind's header read without decoding, so a tiny file that
    /// declares a huge picture is caught before a decoder sees it.
    #[test]
    fn dimensions_come_from_headers() {
        assert_eq!(dimensions(&jpeg(&exif(6, true))), Some((1, 1)));
        assert_eq!(
            dimensions(&jpeg_declaring(30000, 20000)),
            Some((30000, 20000))
        );
        // Progressive frames count; a height left to a DNL marker doesn't.
        let mut progressive = jpeg_declaring(640, 480);
        let sof = progressive
            .windows(2)
            .position(|w| w == [0xFF, 0xC0])
            .unwrap();
        progressive[sof + 1] = 0xC2;
        assert_eq!(dimensions(&progressive), Some((640, 480)));
        assert_eq!(dimensions(&jpeg_declaring(640, 0)), None);
        // A scan before any frame, or a header cut short.
        assert_eq!(dimensions(&[0xFF, 0xD8, 0xFF, 0xDA, 0, 2]), None);
        let cut = jpeg_declaring(640, 480);
        assert_eq!(dimensions(&cut[..cut.len() - 20]), None);

        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
        png.extend(40000u32.to_be_bytes());
        png.extend(3u32.to_be_bytes());
        assert_eq!(dimensions(&png), Some((40000, 3)));
        let mut late = b"\x89PNG\r\n\x1a\n\0\0\0\x0dtEXt".to_vec();
        late.extend([0; 8]);
        assert_eq!(dimensions(&late), None);

        let riff = |chunks: &[u8]| {
            let mut w = b"RIFF".to_vec();
            w.extend(u32::try_from(chunks.len() + 4).unwrap().to_le_bytes());
            w.extend(b"WEBP");
            w.extend(chunks);
            w
        };
        let chunk = |ty: &[u8], body: &[u8]| {
            let mut c = ty.to_vec();
            c.extend(u32::try_from(body.len()).unwrap().to_le_bytes());
            c.extend(body);
            if body.len() % 2 == 1 {
                c.push(0);
            }
            c
        };
        // Lossy: tag, start code, 14-bit sides.
        let mut vp8 = vec![0x10, 0x02, 0x00, 0x9D, 0x01, 0x2A];
        vp8.extend(1000u16.to_le_bytes());
        vp8.extend(750u16.to_le_bytes());
        assert_eq!(dimensions(&riff(&chunk(b"VP8 ", &vp8))), Some((1000, 750)));
        // Lossless: signature, then the sides less one.
        let bits: u32 = (16383 - 1) | ((99 - 1) << 14);
        let mut vp8l = vec![0x2F];
        vp8l.extend(bits.to_le_bytes());
        assert_eq!(dimensions(&riff(&chunk(b"VP8L", &vp8l))), Some((16383, 99)));
        // Extended: the canvas, and frames placed beyond it.
        let mut vp8x = vec![0x10, 0, 0, 0];
        vp8x.extend(&(99u32).to_le_bytes()[..3]);
        vp8x.extend(&(49u32).to_le_bytes()[..3]);
        let mut anmf = Vec::new();
        anmf.extend(&(5000u32).to_le_bytes()[..3]); // x / 2
        anmf.extend(&(0u32).to_le_bytes()[..3]);
        anmf.extend(&(9u32).to_le_bytes()[..3]);
        anmf.extend(&(9u32).to_le_bytes()[..3]);
        anmf.extend([0; 4]);
        let animated = riff(&[chunk(b"VP8X", &vp8x), chunk(b"ANMF", &anmf)].concat());
        assert_eq!(dimensions(&animated), Some((10010, 50)));
        assert_eq!(dimensions(&riff(&chunk(b"ICCP", b"colour"))), None);

        // GIF: the screen, and every frame's placement.
        assert_eq!(dimensions(&gif()), Some((1, 1)));
        let mut big = b"GIF89a".to_vec();
        big.extend(10u16.to_le_bytes());
        big.extend(10u16.to_le_bytes());
        big.extend([0, 0, 0]);
        big.extend([0x2C, 0, 0, 0, 0]);
        big.extend(60000u16.to_le_bytes());
        big.extend(60000u16.to_le_bytes());
        big.extend([0, 2, 0]);
        assert_eq!(dimensions(&big), Some((60000, 60000)));
        assert_eq!(gif_frames(&gif()), 1);
        assert_eq!(gif_frames(&big), 1);
        let mut many = big[..13].to_vec();
        for _ in 0..5 {
            many.extend(b"\x2C\0\0\0\0\x01\0\x01\0\0\x02\x02\x44\x01\0");
        }
        assert_eq!(gif_frames(&many), 5);
        assert_eq!(gif_frames(&jpeg_declaring(1, 1)), 0);

        // TIFF's first image; HEIF's largest.
        let mut tiff = b"II*\0\x08\0\0\0\x02\0".to_vec();
        tiff.extend([0x00, 0x01, 4, 0, 1, 0, 0, 0]);
        tiff.extend(5000u32.to_le_bytes());
        tiff.extend([0x01, 0x01, 3, 0, 1, 0, 0, 0]);
        tiff.extend(4000u16.to_le_bytes());
        tiff.extend([0, 0]);
        assert_eq!(dimensions(&tiff), Some((5000, 4000)));
        let ispe = |w: u32, h: u32| {
            let mut b = vec![0; 4];
            b.extend(w.to_be_bytes());
            b.extend(h.to_be_bytes());
            bx(b"ispe", &b)
        };
        let ipco = bx(b"ipco", &[ispe(4032, 3024), ispe(512, 512)].concat());
        let meta = bx(
            b"meta",
            &[
                &[0, 0, 0, 0][..],
                &bx(b"hdlr", &[0; 24]),
                &bx(b"iprp", &ipco),
            ]
            .concat(),
        );
        let heic = [bx(b"ftyp", b"heic\0\0\0\0mif1heic"), meta].concat();
        assert_eq!(dimensions(&heic), Some((4032, 3024)));

        assert_eq!(dimensions(b"not a picture"), None);
        assert!(fits(&jpeg_declaring(4096, 4096), 4096, 1 << 24));
        assert!(!fits(&jpeg_declaring(4097, 1), 4096, 1 << 24));
        assert!(!fits(&jpeg_declaring(4096, 4096), 4096, (1 << 24) - 1));
        assert!(!fits(b"not a picture", u32::MAX, u64::MAX));
    }

    #[test]
    fn dimensions_never_panic_on_damaged_headers() {
        let mut rng = 0x2545_F491_4F6C_DD1Du64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        for seed in [jpeg(&exif(6, false)), jpeg_declaring(100, 100), gif()] {
            for _ in 0..2000 {
                let mut d = seed.clone();
                let n = usize::try_from(next() % 4).unwrap() + 1;
                for _ in 0..n {
                    let at = usize::try_from(next()).unwrap() % d.len();
                    d[at] = next() as u8;
                }
                let cut = usize::try_from(next()).unwrap() % (d.len() + 1);
                let _ = dimensions(&d);
                let _ = dimensions(&d[..cut]);
            }
        }
    }

    #[test]
    fn received_names_are_made_safe_to_save() {
        assert_eq!(safe_file_name("../../etc/passwd", 200), "passwd");
        assert_eq!(safe_file_name("C:\\x\\a.txt", 200), "a.txt");
        assert_eq!(safe_file_name("..", 200), "file");
        assert_eq!(safe_file_name("", 200), "file");
        assert_eq!(safe_file_name(".bashrc", 200), "bashrc");
        assert_eq!(safe_file_name("a\0b\nc.txt", 200), "abc.txt");
        assert_eq!(safe_file_name("photo\u{202e}gpj.exe", 200), "photogpj.exe");
        // 90 Japanese characters (270 bytes): cut on a character
        // boundary, the extension kept.
        let long = format!("{}.pdf", "資".repeat(90));
        let safe = safe_file_name(&long, MAX_SAVED_NAME);
        assert!(
            safe.len() <= MAX_SAVED_NAME && safe.ends_with("資.pdf"),
            "{safe}"
        );
        assert!(safe.len() + " (1000)".len() <= 255);
        // No extension, or one too long to be one.
        let plain = "x".repeat(300);
        assert_eq!(safe_file_name(&plain, 200).len(), 200);
        let odd = format!("a.{}", "y".repeat(300));
        assert_eq!(safe_file_name(&odd, 200).len(), 200);
        assert_eq!(safe_file_name("short.jpg", 200), "short.jpg");
    }

    #[test]
    fn neutral_names_for_photos_videos_and_sounds_only() {
        let jpeg = jpeg(&exif(1, false));
        for (name, neutral) in [
            ("PXL_20261117_143022123.jpg", Some("photo.jpg")),
            ("IMG_1234.HEIC", Some("photo.heic")),
            ("IMG_1234.MOV", Some("video.mov")),
            ("VID_20261117_143022.mp4", Some("video.mp4")),
            ("Recording 17 Nov at 14.30.m4a", Some("audio.m4a")),
            ("photo.jpg", None),
            ("Tax return 2026.pdf", None),
            ("notes", None),
            ("archive.tar.gz", None),
        ] {
            assert_eq!(neutral_name(name, b"%PDF").as_deref(), neutral, "{name}");
        }
        // No extension: the bytes say what it is.
        assert_eq!(neutral_name("image", &jpeg).as_deref(), Some("photo.jpg"));
        assert_eq!(
            neutral_name("clip", &movie(true, Size::Plain)).as_deref(),
            Some("video.mp4")
        );
    }

    #[test]
    fn never_panics_on_damaged_input() {
        let seeds = [
            jpeg(&exif(6, true)),
            b"\x89PNG\r\n\x1a\n\0\0\0\x01IHDRx".to_vec(),
            gif(),
            movie(true, Size::Plain),
            movie(false, Size::Large),
        ];
        let mut x: u32 = 1;
        let mut rand = || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as usize
        };
        for _ in 0..20_000 {
            let mut d = seeds[rand() % seeds.len()].clone();
            for _ in 0..1 + rand() % 4 {
                let i = rand() % d.len();
                d[i] = rand() as u8;
            }
            d.truncate(1 + rand() % d.len());
            let _ = strip(d);
        }
        let mut w = b"RIFF\x10\0\0\0WEBPVP8X\xff\xff\xff\xff".to_vec();
        w.resize(24, 0);
        let _ = strip(w);
    }

    #[test]
    fn other_files_pass_and_damaged_images_fail() {
        assert_eq!(
            strip(b"hello".to_vec()).unwrap(),
            Stripped::Unsupported(b"hello".to_vec())
        );
        let j = jpeg(&exif(6, false));
        for cut in [3, 10, 40, j.len() - 40] {
            assert!(strip(j[..cut].to_vec()).is_err(), "cut at {cut}");
        }
        assert!(strip(b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec()).is_err());
        assert!(strip(b"RIFF\xff\xff\xff\x7fWEBP".to_vec()).is_err());
    }

    #[test]
    fn photo_formats_with_metadata_we_cant_strip_are_recognised() {
        for photo in [
            &b"\0\0\0\x18ftypheic\0\0\0\0mif1heic"[..],
            b"\0\0\0\x1cftypmif1\0\0\0\0mif1heic",
            b"\0\0\0\x20ftypavif\0\0\0\0avifmif1",
            b"II*\0\x08\0\0\0",
            b"MM\0*\0\0\0\x08",
        ] {
            assert!(needs_converting(photo), "{photo:?}");
        }
        // Videos share the container, and the node strips these itself.
        for other in [
            &b"\0\0\0\x18ftypisom\0\0\0\0isommp42"[..],
            b"\0\0\0\x14ftypqt  \0\0\0\0qt  ",
            b"\xff\xd8\xff\xe0",
            b"hello",
            b"",
        ] {
            assert!(!needs_converting(other), "{other:?}");
        }
    }

    #[test]
    fn as_sent_prefers_stripped_then_raw() {
        let original = jpeg(&exif(6, false));
        let Stripped::Image(stripped) = strip(original.clone()).unwrap() else {
            panic!()
        };
        assert!(stripped.len() < original.len());
        // A photo sent stripped: its stripped size is recorded.
        assert_eq!(
            as_sent(original.clone(), stripped.len() as u64),
            Some(stripped.clone())
        );
        // A note keeps the raw size.
        assert_eq!(
            as_sent(original.clone(), original.len() as u64),
            Some(original.clone())
        );
        // Not an image: raw, if the size matches.
        let doc = b"%PDF-1.7 whatever".to_vec();
        assert_eq!(as_sent(doc.clone(), doc.len() as u64), Some(doc.clone()));
        // Changed since: neither size matches.
        assert_eq!(as_sent(original, 3), None);
        assert_eq!(as_sent(doc, 3), None);
    }

    #[test]
    fn image_names() {
        for yes in [
            "IMG.JPG", "a.heic", "x.gif", "s.tiff", "b.bmp", "c.webp", "d.Png",
        ] {
            assert!(looks_like_image(yes), "{yes}");
        }
        for no in ["doc.pdf", "jpg", "", "a.jpg.txt", "clip.mp4"] {
            assert!(!looks_like_image(no), "{no}");
        }
    }

    /// Reads like a file, counting what it reads.
    struct Counting<'a> {
        d: std::io::Cursor<&'a [u8]>,
        read: usize,
    }

    impl std::io::Read for Counting<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.d.read(buf)?;
            self.read += n;
            Ok(n)
        }
    }

    impl std::io::Seek for Counting<'_> {
        fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
            self.d.seek(to)
        }
    }

    #[test]
    fn large_videos_are_stripped_as_they_are_read() {
        // A long video's media, after the movie box.
        let ftyp = bx(b"ftyp", b"isom\0\0\0\0isom");
        let picture = vec![0x77; 3 << 20];
        let fixes = b"GPS +51.5074-000.1278";
        let mut moov_len = 0;
        let m = loop {
            let start = (ftyp.len() + moov_len + 8) as u64;
            let mut body = track(b"vide", &[picture.len() as u32], &[start], false);
            body.extend(track(
                b"meta",
                &[fixes.len() as u32],
                &[start + picture.len() as u64],
                true,
            ));
            body.extend(bx(b"udta", &bx(b"\xa9xyz", b"+51.5074-000.1278/")));
            let moov = bx(b"moov", &body);
            if moov.len() != moov_len {
                moov_len = moov.len();
                continue;
            }
            let mut media = picture.clone();
            media.extend(fixes);
            let mut m = ftyp.clone();
            m.extend(moov);
            m.extend(bx(b"mdat", &media));
            m.extend(bx(b"meta", b"\0\0\0\0more GPS"));
            break m;
        };
        let Stripped::Image(whole) = strip(m.clone()).unwrap() else {
            panic!()
        };
        assert!(!contains(&whole, b"GPS") && !contains(&whole, b"51.5074"));
        let mut r = Counting {
            d: std::io::Cursor::new(&m[..]),
            read: 0,
        };
        let edits = video_edits(&mut r, m.len() as u64).unwrap();
        // Headers and the movie box, never the media.
        assert!(r.read < 4096, "read {}", r.read);
        assert!(!edits.is_empty());
        // Any range, edited, is that range of the stripped video.
        for (at, n) in [
            (0, m.len()),
            (0, 1),
            (37, 300),
            (ftyp.len() + 10, 1 << 20),
            (m.len() - 40, 40),
            (m.len() - 60, 25),
        ] {
            let mut part = m[at..at + n].to_vec();
            edits.apply(at as u64, &mut part);
            assert_eq!(part, &whole[at..at + n], "{at}+{n}");
        }
        for (i, piece) in m.chunks(1000).enumerate() {
            let at = i * 1000;
            let mut p = piece.to_vec();
            edits.apply(at as u64, &mut p);
            assert_eq!(p, &whole[at..at + p.len()]);
        }
        // Stripped again, nothing changes.
        let mut again = std::io::Cursor::new(&whole[..]);
        let mut twice = whole.clone();
        video_edits(&mut again, whole.len() as u64)
            .unwrap()
            .apply(0, &mut twice);
        assert_eq!(twice, whole);
    }
}

#![no_main]
//! Metadata removal from photos and videos picked to send: JPEG, PNG,
//! WebP, GIF and ISO base media files, which may be anything a file
//! picker hands over.
use std::io::{Read, Seek, SeekFrom};

use libfuzzer_sys::fuzz_target;
use threnody_core::media::{self, Kind, Stripped};

/// The input followed by zeros, as a video far larger than it: what a
/// few bytes of sample table claim must not cost memory or time beyond
/// libFuzzer's limits.
struct Padded<'a> {
    data: &'a [u8],
    len: u64,
    pos: u64,
}

impl Read for Padded<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min((self.len - self.pos) as usize);
        for (i, b) in buf[..n].iter_mut().enumerate() {
            let at = self.pos + i as u64;
            *b = usize::try_from(at)
                .ok()
                .and_then(|a| self.data.get(a))
                .copied()
                .unwrap_or(0);
        }
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for Padded<'_> {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        if let SeekFrom::Start(at) = to {
            self.pos = at.min(self.len);
        }
        Ok(self.pos)
    }
}

fuzz_target!(|data: &[u8]| {
    let kind = media::kind(data);
    if let Ok(Stripped::Image(out)) = media::strip(data.to_vec()) {
        // Video boxes are blanked where they are, so nothing moves.
        if kind == Some(Kind::Bmff) {
            assert_eq!(out.len(), data.len());
            // Edits applied range by range, as a large video is read,
            // give the same bytes.
            let mut r = std::io::Cursor::new(data);
            let edits = media::video_edits(&mut r, data.len() as u64).unwrap();
            let step = 1 + data.first().copied().unwrap_or(0) as usize;
            for (i, part) in data.chunks(step).enumerate() {
                let mut p = part.to_vec();
                edits.apply((i * step) as u64, &mut p);
                assert_eq!(p, &out[i * step..i * step + p.len()]);
            }
        }
    }
    // As the start of a video of up to a terabyte.
    let len = data.len() as u64 + (u64::from(data.last().copied().unwrap_or(0)) << 32);
    let _ = media::video_edits(&mut Padded { data, len, pos: 0 }, len);
    let _ = media::as_sent(data.to_vec(), data.len() as u64);
    let _ = media::neutral_name("x", data);
});

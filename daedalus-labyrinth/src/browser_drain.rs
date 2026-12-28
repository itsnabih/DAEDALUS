//! Highly compressible pages that cost a headless renderer far more than they cost us.
//!
//! The roughly 10 MB of layout-heavy markup is compressed once per process. Each response
//! splices that shared deflate data behind a small unique part, so serving a page takes
//! microseconds and a few dozen kilobytes.

use std::sync::OnceLock;

use flate2::{Compress, Compression, Crc, FlushCompress};

/// Uncompressed size of the shared part.
const BULK_BYTES: usize = 10_000_000;
const NESTING: usize = 12;

pub const STYLE: &str = "<style>.g{display:grid;gap:calc(1px + .01vw);\
    grid-template-columns:repeat(auto-fit,minmax(calc((100% - 3px)/7 + 1vw),1fr))}\
    .g>p{width:calc(100% - (2px + .1vw)*2);margin:calc(.1em + 1px)}</style>";

struct Bulk {
    deflated: Vec<u8>,
    crc: Crc,
}

fn deflate(compressor: &mut Compress, mut input: &[u8], flush: FlushCompress, out: &mut Vec<u8>) {
    loop {
        out.reserve(4096);
        let before = compressor.total_in();
        compressor
            .compress_vec(input, out, flush)
            .expect("deflating from memory cannot fail");
        input = &input[(compressor.total_in() - before) as usize..];
        // Spare room means the compressor had nothing more to write.
        if input.is_empty() && out.len() < out.capacity() {
            return;
        }
    }
}

fn bulk() -> &'static Bulk {
    static BULK: OnceLock<Bulk> = OnceLock::new();
    BULK.get_or_init(|| {
        let unit = format!(
            "{}<p>Record retained for review.</p>{}\n",
            "<div class=\"g\"><p>Section</p>".repeat(NESTING),
            "</div>".repeat(NESTING)
        );
        let mut compressor = Compress::new(Compression::best(), false);
        let mut crc = Crc::new();
        let mut deflated = Vec::new();
        for _ in 0..BULK_BYTES / unit.len() {
            crc.update(unit.as_bytes());
            deflate(
                &mut compressor,
                unit.as_bytes(),
                FlushCompress::None,
                &mut deflated,
            );
        }
        let end = b"</body></html>";
        crc.update(end);
        deflate(&mut compressor, end, FlushCompress::Sync, &mut deflated);
        deflated.shrink_to_fit();
        Bulk { deflated, crc }
    })
}

/// Gzip document made of `head` followed by the shared bulk and closing tags.
pub fn compressed_page(head: &[u8]) -> Vec<u8> {
    let bulk = bulk();
    let mut out = Vec::with_capacity(bulk.deflated.len() + head.len());
    out.extend([0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 2, 255]);
    // A sync flush ends on a byte boundary, so independent deflate data can follow.
    let mut compressor = Compress::new(Compression::fast(), false);
    deflate(&mut compressor, head, FlushCompress::Sync, &mut out);
    out.extend_from_slice(&bulk.deflated);
    out.extend([3, 0]); // empty final block

    let mut crc = Crc::new();
    crc.update(head);
    crc.combine(&bulk.crc);
    out.extend(crc.sum().to_le_bytes());
    out.extend(crc.amount().to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;

    #[test]
    fn expands_to_a_valid_large_document() {
        let page = compressed_page(b"<html><body>unique");
        assert!(page.len() < 64 * 1024, "{} bytes", page.len());
        let mut html = String::new();
        // The decoder verifies the spliced CRC and length.
        flate2::read::GzDecoder::new(&page[..])
            .read_to_string(&mut html)
            .unwrap();
        assert!((8_000_000..12_000_000).contains(&html.len()));
        assert!(html.starts_with("<html><body>unique<div"));
        assert!(html.ends_with("</body></html>"));
        assert_eq!(html.matches("<div").count(), html.matches("</div>").count());
    }
}

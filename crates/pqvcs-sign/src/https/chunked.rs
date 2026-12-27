//! Bounded HTTP/1.1 chunked transfer-encoding reader for [`super`].

use std::io::{ErrorKind, Read};

use super::{MAX_CHUNK_LINE_BYTES, MAX_HEADER_BYTES};

struct PrefixReader<'a, R: Read> {
    initial: &'a [u8],
    pos: usize,
    reader: &'a mut R,
}

impl<'a, R: Read> PrefixReader<'a, R> {
    fn read_byte(&mut self) -> Result<Option<u8>, String> {
        if let Some(&b) = self.initial.get(self.pos) {
            self.pos = self.pos.saturating_add(1);
            return Ok(Some(b));
        }
        let mut single = [0u8; 1];
        loop {
            match self.reader.read(&mut single) {
                Ok(0) => return Ok(None),
                Ok(_) => return Ok(single.first().copied()),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(format!("HTTPS read failed: {e}")),
            }
        }
    }

    fn read_line_crlf(&mut self, max_len: usize) -> Result<Vec<u8>, String> {
        let mut line = Vec::new();
        loop {
            let Some(b) = self.read_byte()? else {
                return Err("malformed chunked HTTP body".to_owned());
            };
            line.push(b);
            if line.ends_with(b"\r\n") {
                line.truncate(line.len().saturating_sub(2));
                return Ok(line);
            }
            if line.len() > max_len {
                return Err("malformed chunked HTTP body".to_owned());
            }
        }
    }

    fn read_exact_into(&mut self, out: &mut Vec<u8>, mut count: usize) -> Result<(), String> {
        if count == 0 {
            return Ok(());
        }
        let avail = self.initial.len().saturating_sub(self.pos);
        if avail > 0 {
            let take = avail.min(count);
            let end = self.pos.saturating_add(take);
            out.extend_from_slice(self.initial.get(self.pos..end).unwrap_or_default());
            self.pos = end;
            count = count.saturating_sub(take);
        }
        let mut buf = [0u8; 8192];
        while count > 0 {
            let want = count.min(buf.len());
            let target = buf.get_mut(..want).unwrap_or_default();
            match self.reader.read(target) {
                Ok(0) => return Err("truncated HTTP chunk".to_owned()),
                Ok(n) => {
                    out.extend_from_slice(buf.get(..n).unwrap_or_default());
                    count = count.saturating_sub(n);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                    return Err("truncated HTTP chunk".to_owned());
                }
                Err(e) => return Err(format!("HTTPS read failed: {e}")),
            }
        }
        Ok(())
    }

    fn has_buffered_leftover(&self) -> bool {
        self.pos < self.initial.len()
    }
}

pub(super) fn read_chunked_body<R: Read>(
    reader: &mut R,
    initial: &[u8],
    max_body_bytes: usize,
) -> Result<(Vec<u8>, bool), String> {
    let mut pr = PrefixReader {
        initial,
        pos: 0,
        reader,
    };
    let mut out = Vec::new();
    loop {
        let size_bytes = pr.read_line_crlf(MAX_CHUNK_LINE_BYTES)?;
        let size_line =
            std::str::from_utf8(&size_bytes).map_err(|_| "invalid chunk size line".to_owned())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("invalid chunk size '{size_hex}'"))?;
        if chunk_len == 0 {
            let mut trailer_bytes = 0usize;
            loop {
                let trailer = pr.read_line_crlf(MAX_HEADER_BYTES)?;
                if trailer.is_empty() {
                    break;
                }
                trailer_bytes = trailer_bytes.saturating_add(trailer.len().saturating_add(2));
                if trailer_bytes > MAX_HEADER_BYTES {
                    return Err("HTTP chunked trailers exceeded 16 KiB".to_owned());
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_len) > max_body_bytes {
            return Err(format!(
                "chunked HTTPS response exceeded limit of {max_body_bytes} bytes"
            ));
        }
        pr.read_exact_into(&mut out, chunk_len)?;
        let b0 = pr
            .read_byte()?
            .ok_or_else(|| "truncated HTTP chunk trailer".to_owned())?;
        let b1 = pr
            .read_byte()?
            .ok_or_else(|| "truncated HTTP chunk trailer".to_owned())?;
        if b0 != b'\r' || b1 != b'\n' {
            return Err("missing CRLF after HTTP chunk".to_owned());
        }
    }
    Ok((out, pr.has_buffered_leftover()))
}

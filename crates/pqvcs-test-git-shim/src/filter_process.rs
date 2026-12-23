//! Test-only Git long-running filter process (protocol v2) used by
//! `prop_git_smudge` and `prop_git_clean`.
//!
//! Replaces single-shot `tr a-z A-Z` / `tr A-Z a-z` shell filters so Git keeps
//! one process per command instead of spawning `/bin/sh -c` and `tr` for every
//! filtered file. Maps ASCII `a-z` to `A-Z` on `clean` and `A-Z` to `a-z` on
//! `smudge`, preserving all other bytes (including NUL and empty files)
//! byte-for-byte.

use std::io::{self, BufReader, BufWriter, Read, Write};

const MAX_PKT_DATA: usize = 65516;

enum Packet {
    Eof,
    Flush,
    Data(Vec<u8>),
}

fn read_packet<R: Read>(reader: &mut R) -> io::Result<Packet> {
    let mut header = [0u8; 4];
    let mut read = 0;
    while read < header.len() {
        let n = reader.read(&mut header[read..])?;
        if n == 0 {
            if read == 0 {
                return Ok(Packet::Eof);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated pkt-line length prefix",
            ));
        }
        read += n;
    }

    let len_str = std::str::from_utf8(&header).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "non-UTF-8 pkt-line length prefix",
        )
    })?;
    let len = usize::from_str_radix(len_str, 16).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid pkt-line length: {len_str}"),
        )
    })?;

    if len == 0 {
        return Ok(Packet::Flush);
    }
    if len < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported pkt-line control packet: {len_str}"),
        ));
    }

    let mut payload = vec![0u8; len - 4];
    reader.read_exact(&mut payload)?;
    Ok(Packet::Data(payload))
}

fn write_packet<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    debug_assert!(payload.len() <= MAX_PKT_DATA);
    write!(writer, "{:04x}", payload.len() + 4)?;
    writer.write_all(payload)
}

fn write_flush<W: Write>(writer: &mut W) -> io::Result<()> {
    writer.write_all(b"0000")
}

fn read_header_lines<R: Read>(reader: &mut R) -> io::Result<Option<Vec<String>>> {
    let mut lines = Vec::new();
    loop {
        match read_packet(reader)? {
            Packet::Eof => {
                if lines.is_empty() {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF before header flush packet",
                ));
            }
            Packet::Flush => return Ok(Some(lines)),
            Packet::Data(bytes) => {
                let text = String::from_utf8(bytes).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 header packet")
                })?;
                lines.push(text.trim_end_matches('\n').to_owned());
            }
        }
    }
}

fn read_content<R: Read>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut content = Vec::new();
    loop {
        match read_packet(reader)? {
            Packet::Flush => return Ok(content),
            Packet::Data(bytes) => content.extend_from_slice(&bytes),
            Packet::Eof => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF before content flush packet",
                ));
            }
        }
    }
}

fn write_content<W: Write>(writer: &mut W, bytes: &[u8]) -> io::Result<()> {
    for chunk in bytes.chunks(MAX_PKT_DATA) {
        write_packet(writer, chunk)?;
    }
    write_flush(writer)
}

fn run() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = BufWriter::new(stdout.lock());

    let Some(handshake) = read_header_lines(&mut reader)? else {
        return Ok(());
    };
    if !handshake.iter().any(|line| line == "git-filter-client")
        || !handshake.iter().any(|line| line == "version=2")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected filter handshake: {handshake:?}"),
        ));
    }
    write_packet(&mut writer, b"git-filter-server\n")?;
    write_packet(&mut writer, b"version=2\n")?;
    write_flush(&mut writer)?;
    writer.flush()?;

    let Some(capabilities) = read_header_lines(&mut reader)? else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "EOF before capability negotiation",
        ));
    };
    if capabilities.iter().any(|line| line == "capability=clean") {
        write_packet(&mut writer, b"capability=clean\n")?;
    }
    if capabilities.iter().any(|line| line == "capability=smudge") {
        write_packet(&mut writer, b"capability=smudge\n")?;
    }
    write_flush(&mut writer)?;
    writer.flush()?;

    while let Some(headers) = read_header_lines(&mut reader)? {
        let command = headers
            .iter()
            .find_map(|line| line.strip_prefix("command="));
        let mut content = read_content(&mut reader)?;

        match command {
            Some("clean") => {
                for byte in &mut content {
                    *byte = byte.to_ascii_uppercase();
                }
            }
            Some("smudge") => {
                for byte in &mut content {
                    *byte = byte.to_ascii_lowercase();
                }
            }
            other => {
                write_packet(&mut writer, b"status=error\n")?;
                write_flush(&mut writer)?;
                writer.flush()?;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported filter command: {other:?}"),
                ));
            }
        }

        write_packet(&mut writer, b"status=success\n")?;
        write_flush(&mut writer)?;
        write_content(&mut writer, &content)?;
        // Empty trailing status list keeps `status=success`.
        write_flush(&mut writer)?;
        writer.flush()?;
    }

    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("filter_process shim error: {error}");
        std::process::exit(1);
    }
}

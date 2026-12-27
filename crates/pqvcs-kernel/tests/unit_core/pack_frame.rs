use std::io;

use pqvcs_kernel::store::pack::frame::read_at_least_with;
use pqvcs_kernel::store::pack::ENTRY_HEADER_LEN;

#[test]
fn read_at_least_with_retries_short_reads_and_interrupted() {
    let data = b"0123456789abcdef";
    let mut step = 0usize;
    let mut buf = [0u8; 32];
    let n = read_at_least_with(&mut buf, 0, ENTRY_HEADER_LEN, |dst, off| {
        step += 1;
        let off_usize = usize::try_from(off).unwrap();
        match step {
            1 => {
                dst[..3].copy_from_slice(&data[off_usize..off_usize + 3]);
                Ok(3)
            }
            2 => Err(io::Error::from(io::ErrorKind::Interrupted)),
            3 => {
                dst[..4].copy_from_slice(&data[off_usize..off_usize + 4]);
                Ok(4)
            }
            4 => {
                dst[..5].copy_from_slice(&data[off_usize..off_usize + 5]);
                Ok(5)
            }
            _ => Ok(0),
        }
    })
    .unwrap();
    assert_eq!(n, 12);
    assert_eq!(&buf[..12], &data[..12]);
}

#[test]
fn read_at_least_with_rejects_premature_eof() {
    let mut buf = [0u8; 32];
    let mut calls = 0usize;
    let err = read_at_least_with(&mut buf, 0, ENTRY_HEADER_LEN, |dst, _| {
        calls += 1;
        if calls == 1 {
            dst[..4].copy_from_slice(b"abcd");
            Ok(4)
        } else {
            Ok(0)
        }
    })
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
}

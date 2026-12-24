// the socket's messages (tacitd.md, Socket API): a 4-byte big-endian length, then that much canonical CBOR
use std::io::{self, Read, Write};

use ciborium::value::Value;
use tacit_core::cbor;
use zeroize::Zeroizing;

use crate::Res;

const MAX: usize = 1 << 20;

// None when the other side closed between messages. a message can carry a password either way, so both ends wipe it
pub fn read(s: &mut impl Read) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut len = [0u8; 4];
    match s.read_exact(&mut len) {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        r => r?,
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX {
        return Err(io::Error::other("message over 1 MiB"));
    }
    let mut body = Zeroizing::new(vec![0u8; len]);
    s.read_exact(&mut body)?;
    Ok(Some(body))
}

pub fn write(s: &mut impl Write, v: &Value) -> Res<()> {
    let body = Zeroizing::new(cbor::encode(v)?);
    s.write_all(&u32::try_from(body.len())?.to_be_bytes())?;
    s.write_all(&body)?;
    Ok(())
}

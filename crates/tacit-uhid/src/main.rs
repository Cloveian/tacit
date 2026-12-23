// tacit-uhid: runs as root, one per user, and holds /dev/uhid so that user doesn't have to (design.md, Passkeys for sites on Linux).
// it only ever makes the one FIDO device, and while that user's tacitd is connected. it never looks inside a report (tacitd.md, The uhid relay)
//
// tacit-uhid USER          the service: /run/tacit-uhid/USER.sock, owned by USER, only USER's processes get in
// tacit-uhid --socket PATH  by hand as yourself, when you can open /dev/uhid already
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

const UHID_DESTROY: u32 = 1;
const UHID_OUTPUT: u32 = 6;
const UHID_CREATE2: u32 = 11;
const UHID_INPUT2: u32 = 12;
// sizeof(struct uhid_event)
const EVENT: usize = 4380;
const BUS_USB: u16 = 0x03;
// the prototype's, not allocated (todo: a pid.codes product ID)
const VENDOR: u32 = 0x1209;
const PRODUCT: u32 = 0x7ac1;

// FIDO usage page 0xF1D0, 64-byte input and output reports, no report IDs: what systemd's fido_id looks for
const DESCRIPTOR: [u8; 34] = [
    0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08,
    0x95, 0x40, 0x81, 0x02, 0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91,
    0x02, 0xc0,
];

fn put(ev: &mut [u8], at: usize, bytes: &[u8]) {
    if let Some(dst) = ev.get_mut(at..at + bytes.len()) {
        dst.copy_from_slice(bytes);
    }
}

// struct uhid_create2_req after the type: name[128], phys[64], uniq[64], rd_size, bus, vendor, product, version, country, rd_data
fn create_event() -> Vec<u8> {
    let mut ev = vec![0u8; EVENT];
    put(&mut ev, 0, &UHID_CREATE2.to_le_bytes());
    put(&mut ev, 4, b"Tacit");
    put(&mut ev, 4 + 128 + 64, b"tacit");
    let at = 4 + 128 + 64 + 64;
    put(&mut ev, at, &(DESCRIPTOR.len() as u16).to_le_bytes());
    put(&mut ev, at + 2, &BUS_USB.to_le_bytes());
    put(&mut ev, at + 4, &VENDOR.to_le_bytes());
    put(&mut ev, at + 8, &PRODUCT.to_le_bytes());
    put(&mut ev, at + 12, &1u32.to_le_bytes());
    put(&mut ev, at + 20, &DESCRIPTOR);
    ev
}

fn input_event(report: &[u8; 64]) -> Vec<u8> {
    let mut ev = vec![0u8; EVENT];
    put(&mut ev, 0, &UHID_INPUT2.to_le_bytes());
    put(&mut ev, 4, &64u16.to_le_bytes());
    put(&mut ev, 6, report);
    ev
}

// struct uhid_output_req: data[4096], size, rtype. A report of 65 bytes has the report number 0 in front
fn output_report(ev: &[u8]) -> Option<[u8; 64]> {
    let kind = u32::from_le_bytes(ev.get(..4)?.try_into().ok()?);
    if kind != UHID_OUTPUT {
        return None;
    }
    let size = usize::from(u16::from_le_bytes(
        ev.get(4 + 4096..4 + 4098)?.try_into().ok()?,
    ));
    let data = ev.get(4..4 + size)?;
    let data = if size == 65 { data.get(1..)? } else { data };
    let mut out = [0u8; 64];
    out.iter_mut().zip(data).for_each(|(a, b)| *a = *b);
    Some(out)
}

fn peer_uid(s: &UnixStream) -> Option<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: cred and len are valid for the call and sized for SO_PEERCRED
    let r = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &raw mut len,
        )
    };
    (r == 0).then_some(cred.uid)
}

fn user_ids(name: &str) -> Res<(u32, u32)> {
    let c = CString::new(name)?;
    // SAFETY: getpwnam reads a NUL-terminated name and returns a pointer into static storage or null
    let pw = unsafe { libc::getpwnam(c.as_ptr()) };
    if pw.is_null() {
        return Err(format!("no user {name}").into());
    }
    // SAFETY: not null, checked above, and read before any other getpw call
    let (uid, gid) = unsafe { ((*pw).pw_uid, (*pw).pw_gid) };
    Ok((uid, gid))
}

// both ways until tacitd goes, then the device goes too
fn relay(conn: &mut UnixStream) -> Res<()> {
    let mut uhid = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/uhid")?;
    uhid.write_all(&create_event())?;
    let got = pump(&mut uhid, conn);
    let mut destroy = vec![0u8; EVENT];
    put(&mut destroy, 0, &UHID_DESTROY.to_le_bytes());
    let _ = uhid.write_all(&destroy);
    got
}

fn pump(uhid: &mut File, conn: &mut UnixStream) -> Res<()> {
    let mut ev = vec![0u8; EVENT];
    loop {
        let mut fds = [
            libc::pollfd {
                fd: uhid.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: conn.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: fds is a valid array of two pollfd for the length given
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e.into());
        }
        let [u, c] = fds;
        if u.revents & libc::POLLIN != 0 {
            let n = uhid.read(&mut ev)?;
            if let Some(r) = ev.get(..n).and_then(output_report) {
                conn.write_all(&r)?;
            }
        }
        if c.revents & (libc::POLLIN | libc::POLLHUP) != 0 {
            let mut r = [0u8; 64];
            if conn.read_exact(&mut r).is_err() {
                return Ok(());
            }
            uhid.write_all(&input_event(&r))?;
        }
    }
}

fn serve(path: &Path, owner: Option<(u32, u32)>) -> Res<()> {
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    if let Some((uid, gid)) = owner {
        std::os::unix::fs::chown(path, Some(uid), Some(gid))?;
    }
    // SAFETY: getuid has no preconditions
    let allowed = owner.map_or_else(|| unsafe { libc::getuid() }, |o| o.0);
    eprintln!("tacit-uhid: waiting for tacitd on {}", path.display());
    for conn in listener.incoming() {
        let mut conn = conn?;
        if peer_uid(&conn) != Some(allowed) {
            eprintln!("tacit-uhid: refused a connection from another user");
            continue;
        }
        eprintln!("tacit-uhid: tacitd connected, the key is there");
        if let Err(e) = relay(&mut conn) {
            eprintln!("tacit-uhid: {e}");
        }
        eprintln!("tacit-uhid: tacitd went, so did the key");
    }
    Ok(())
}

fn run(args: &[String]) -> Res<()> {
    match args {
        [flag, path] if flag == "--socket" => serve(Path::new(path), None),
        [user] if !user.starts_with('-') => {
            let ids = user_ids(user)?;
            let dir = PathBuf::from("/run/tacit-uhid");
            fs::create_dir_all(&dir)?;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
            serve(&dir.join(format!("{user}.sock")), Some(ids))
        }
        _ => Err("usage: tacit-uhid USER, or tacit-uhid --socket PATH".into()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&args) {
        eprintln!("tacit-uhid: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_lays_out_the_request_as_the_kernel_reads_it() {
        let ev = create_event();
        assert_eq!(ev.len(), EVENT);
        assert_eq!(&ev[..4], &11u32.to_le_bytes());
        assert_eq!(&ev[4..9], b"Tacit");
        // the same offsets as the prototype's struct.pack("<I128s64s64sHHIIII")
        assert_eq!(&ev[260..262], &34u16.to_le_bytes());
        assert_eq!(&ev[262..264], &3u16.to_le_bytes());
        assert_eq!(&ev[264..268], &0x1209u32.to_le_bytes());
        assert_eq!(&ev[268..272], &0x7ac1u32.to_le_bytes());
        assert_eq!(&ev[280..314], &DESCRIPTOR);
    }

    #[test]
    fn an_output_report_with_its_number_in_front_loses_it() {
        let mut ev = vec![0u8; EVENT];
        put(&mut ev, 0, &UHID_OUTPUT.to_le_bytes());
        ev[4] = 0;
        ev[5..69].fill(7);
        put(&mut ev, 4 + 4096, &65u16.to_le_bytes());
        assert_eq!(output_report(&ev), Some([7; 64]));
        put(&mut ev, 4 + 4096, &64u16.to_le_bytes());
        assert_eq!(output_report(&ev).map(|r| r[0]), Some(0));
        put(&mut ev, 0, &UHID_INPUT2.to_le_bytes());
        assert_eq!(output_report(&ev), None);
    }

    #[test]
    fn an_input_event_carries_the_report() {
        let ev = input_event(&[9; 64]);
        assert_eq!(&ev[..4], &12u32.to_le_bytes());
        assert_eq!(&ev[4..6], &64u16.to_le_bytes());
        assert_eq!(&ev[6..70], &[9; 64]);
    }
}

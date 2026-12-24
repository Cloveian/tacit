// CTAPHID over 64-byte reports (CTAP 2.1, 11.2): a message comes in as an init packet and continuations, a reply goes back the same way
use std::time::{Duration, Instant};

pub const BROADCAST: u32 = 0xffff_ffff;

pub const PING: u8 = 0x01;
pub const INIT: u8 = 0x06;
pub const WINK: u8 = 0x08;
pub const CBOR: u8 = 0x10;
pub const CANCEL: u8 = 0x11;
pub const KEEPALIVE: u8 = 0x3b;
pub const ERROR: u8 = 0x3f;

pub const ERR_INVALID_CMD: u8 = 0x01;
pub const ERR_INVALID_LEN: u8 = 0x03;
pub const ERR_INVALID_SEQ: u8 = 0x04;
pub const ERR_MSG_TIMEOUT: u8 = 0x05;
pub const ERR_CHANNEL_BUSY: u8 = 0x06;

// waiting for the user, in a KEEPALIVE
pub const STATUS_UPNEEDED: u8 = 2;
// working, or waiting its turn behind another request
pub const STATUS_PROCESSING: u8 = 1;

// WINK, CBOR, and NMSG for no U2F
pub const CAPABILITIES: u8 = 0x01 | 0x04 | 0x08;

pub type Report = [u8; 64];

// for a whole message after its init packet. CTAP leaves the number open, this is what CTAPHID implementations commonly allow
const MSG_TIMEOUT: Duration = Duration::from_millis(500);

const INIT_DATA: usize = 57;
const CONT_DATA: usize = 59;
// an init packet and 128 continations
const MAX_MSG: usize = INIT_DATA + 128 * CONT_DATA;

#[derive(Debug, PartialEq, Eq)]
pub struct Message {
    pub cid: u32,
    pub cmd: u8,
    pub data: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Got {
    Message(Message),
    // answer this channel with ERROR and the code
    Error(u32, u8),
    // the first part of a message, or a stray continuation
    Nothing,
}

struct Partial {
    cid: u32,
    cmd: u8,
    len: usize,
    data: Vec<u8>,
    seq: u8,
    started: Instant,
}

// one message at a time, as a key handles one transaction at a time
#[derive(Default)]
pub struct Assembler {
    partial: Option<Partial>,
}

impl Assembler {
    // a message whose rest never came: dropped, and its channel gets MSG_TIMEOUT so the others aren't BUSY for ever
    pub fn timed_out(&mut self) -> Option<u32> {
        let late = self
            .partial
            .as_ref()
            .is_some_and(|p| p.started.elapsed() >= MSG_TIMEOUT);
        if late {
            self.partial.take().map(|p| p.cid)
        } else {
            None
        }
    }

    pub fn take(&mut self, r: &Report) -> Got {
        let [c0, c1, c2, c3, b, rest @ ..] = r;
        let cid = u32::from_be_bytes([*c0, *c1, *c2, *c3]);
        if b & 0x80 != 0 {
            let [l0, l1, data @ ..] = rest;
            // INIT on the same channel starts over, anything else from another channel waits its turn
            if self.partial.as_ref().is_some_and(|p| p.cid != cid) && b & 0x7f != INIT {
                return Got::Error(cid, ERR_CHANNEL_BUSY);
            }
            if self.partial.as_ref().is_some_and(|p| p.cid == cid) {
                self.partial = None;
            }
            let len = usize::from(u16::from_be_bytes([*l0, *l1]));
            if len > MAX_MSG {
                self.partial = None;
                return Got::Error(cid, ERR_INVALID_LEN);
            }
            let p = Partial {
                cid,
                cmd: b & 0x7f,
                len,
                data: data.to_vec(),
                seq: 0,
                started: Instant::now(),
            };
            return self.finish(p);
        }
        let Some(mut p) = self.partial.take() else {
            return Got::Nothing;
        };
        if p.cid != cid {
            self.partial = Some(p);
            return Got::Error(cid, ERR_CHANNEL_BUSY);
        }
        if *b != p.seq {
            return Got::Error(cid, ERR_INVALID_SEQ);
        }
        p.seq = p.seq.wrapping_add(1);
        p.data.extend_from_slice(rest);
        self.finish(p)
    }

    fn finish(&mut self, mut p: Partial) -> Got {
        if p.data.len() < p.len {
            self.partial = Some(p);
            return Got::Nothing;
        }
        p.data.truncate(p.len);
        Got::Message(Message {
            cid: p.cid,
            cmd: p.cmd,
            data: p.data,
        })
    }
}

pub fn frames(cid: u32, cmd: u8, data: &[u8]) -> Vec<Report> {
    let mut out = Vec::new();
    let (first, mut rest) = data.split_at(data.len().min(INIT_DATA));
    let mut r = [0u8; 64];
    let len = u16::try_from(data.len()).unwrap_or(u16::MAX).to_be_bytes();
    let head = [&cid.to_be_bytes()[..], &[cmd | 0x80], &len, first].concat();
    r.iter_mut().zip(head).for_each(|(a, b)| *a = b);
    out.push(r);
    let mut seq = 0u8;
    while !rest.is_empty() {
        let (now, later) = rest.split_at(rest.len().min(CONT_DATA));
        let mut r = [0u8; 64];
        let head = [&cid.to_be_bytes()[..], &[seq], now].concat();
        r.iter_mut().zip(head).for_each(|(a, b)| *a = b);
        out.push(r);
        rest = later;
        seq = seq.wrapping_add(1);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(a: &mut Assembler, reports: &[Report]) -> Vec<Got> {
        reports.iter().map(|r| a.take(r)).collect()
    }

    #[test]
    fn a_long_message_cut_into_reports_comes_back_whole() {
        let data: Vec<u8> = (0..300u16).map(|i| i as u8).collect();
        let reports = frames(0x01020304, CBOR, &data);
        assert_eq!(reports.len(), 1 + (300 - 57usize).div_ceil(59));
        assert_eq!(reports[0][..7], [1, 2, 3, 4, 0x90, 0x01, 0x2c]);
        assert_eq!(reports[1][4], 0);
        let got = feed(&mut Assembler::default(), &reports);
        assert!(got[..got.len() - 1].iter().all(|g| *g == Got::Nothing));
        assert_eq!(
            got.last(),
            Some(&Got::Message(Message {
                cid: 0x01020304,
                cmd: CBOR,
                data
            }))
        );
    }

    #[test]
    fn an_empty_message_is_one_report() {
        let reports = frames(7, WINK, &[]);
        assert_eq!(reports.len(), 1);
        assert_eq!(
            Assembler::default().take(&reports[0]),
            Got::Message(Message {
                cid: 7,
                cmd: WINK,
                data: vec![]
            })
        );
    }

    #[test]
    fn another_channel_mid_message_is_busy_and_a_wrong_sequence_drops_it() {
        let reports = frames(1, CBOR, &[5; 100]);
        let mut a = Assembler::default();
        assert_eq!(a.take(&reports[0]), Got::Nothing);
        assert_eq!(
            a.take(&frames(2, PING, &[1])[0]),
            Got::Error(2, ERR_CHANNEL_BUSY)
        );
        // INIT from anywhere still gets through
        assert!(matches!(
            a.take(&frames(2, INIT, &[0; 8])[0]),
            Got::Message(_)
        ));
        assert_eq!(a.take(&reports[0]), Got::Nothing);
        let mut wrong = reports[1];
        wrong[4] = 3;
        assert_eq!(a.take(&wrong), Got::Error(1, ERR_INVALID_SEQ));
        assert_eq!(a.take(&reports[1]), Got::Nothing);
        // a new message on the channel drops the half one, even one that fits a report
        assert_eq!(a.take(&reports[0]), Got::Nothing);
        assert!(matches!(a.take(&frames(1, PING, &[1])[0]), Got::Message(_)));
        assert_eq!(a.take(&reports[1]), Got::Nothing);
    }

    #[test]
    fn a_length_over_what_128_continuations_carry_is_refused() {
        let mut r = frames(1, CBOR, &[])[0];
        r[5..7].copy_from_slice(&7610u16.to_be_bytes());
        assert_eq!(
            Assembler::default().take(&r),
            Got::Error(1, ERR_INVALID_LEN)
        );
    }

    // reports from a program that isn't a browser: cut-up real messages with bytes changed, and plain noise
    #[test]
    fn mutated_and_random_reports_never_panic_and_never_hold_more_than_a_message() {
        let mut next = crate::tests::xorshift(0x2545_f491_4f6c_dd1d);
        let mut a = Assembler::default();
        let seeds = [
            frames(1, CBOR, &[5; 300]),
            frames(BROADCAST, INIT, &[1; 8]),
            frames(2, PING, &[9; 7000]),
        ];
        for _ in 0..50_000 {
            let mut r: Report = match next() % 4 {
                0 => {
                    let mut r = [0u8; 64];
                    r.iter_mut().for_each(|b| *b = next() as u8);
                    r
                }
                _ => {
                    let seed = &seeds[(next() % 3) as usize];
                    seed[(next() as usize) % seed.len()]
                }
            };
            for _ in 0..(next() % 3) {
                r[(next() as usize) % 64] = next() as u8;
            }
            match a.take(&r) {
                Got::Message(m) => assert!(m.data.len() <= MAX_MSG),
                Got::Error(..) | Got::Nothing => {}
            }
            if let Some(p) = a.partial.as_ref() {
                assert!(p.len <= MAX_MSG && p.data.len() < p.len);
            }
        }
    }

    #[test]
    fn a_message_whose_rest_never_comes_times_out() {
        let reports = frames(1, CBOR, &[5; 100]);
        let mut a = Assembler::default();
        assert_eq!(a.take(&reports[0]), Got::Nothing);
        assert_eq!(a.timed_out(), None);
        if let Some(p) = a.partial.as_mut() {
            p.started -= MSG_TIMEOUT;
        }
        assert_eq!(a.timed_out(), Some(1));
        // the channel is free again
        assert!(matches!(a.take(&frames(2, PING, &[1])[0]), Got::Message(_)));
    }
}

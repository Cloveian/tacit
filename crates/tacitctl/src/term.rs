// prompts go to stderr so stdout stays clean for export
use std::io::{self, IsTerminal, Read, Write};
use std::os::fd::AsFd;
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

// 24 recovery words fit in under 250
const LINE_MAX: usize = 1024;

// a byte at a time through an unbuffered handle into a buffer that never grows: stdin's own BufReader, or a
// String that reallocates, would keep a copy of a password nobody wipes
fn line(prompt: &str) -> io::Result<Zeroizing<String>> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    // a dup of fd 0, /dev/stdin would open a `< file` again at its start
    let mut input = std::fs::File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let mut buf = Zeroizing::new(Vec::with_capacity(LINE_MAX));
    let mut byte = Zeroizing::new([0u8; 1]);
    loop {
        if input.read(&mut *byte)? == 0 {
            if buf.is_empty() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "no input"));
            }
            break;
        }
        let [b] = *byte;
        if b == b'\n' {
            break;
        }
        if buf.len() == LINE_MAX {
            return Err(io::Error::other(format!("a line over {LINE_MAX} bytes")));
        }
        buf.push(b);
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    let text = std::str::from_utf8(&buf).map_err(|_| io::Error::other("that isn't UTF-8"))?;
    let mut s = Zeroizing::new(String::with_capacity(text.len()));
    s.push_str(text);
    Ok(s)
}

fn stty(arg: &str) -> io::Result<()> {
    Command::new("stty")
        .arg(arg)
        .stdin(Stdio::inherit())
        .status()
        .map(|_| ())
}

// the environment variable when one is named and set (scripts, the demo), otherwise the terminal with echo off. an env var is readable by the same user's other processes, which is fine here
pub fn secret(prompt: &str, var: Option<&str>) -> io::Result<Zeroizing<String>> {
    if let Some(v) = var.and_then(|v| std::env::var(v).ok()) {
        return Ok(Zeroizing::new(v));
    }
    let tty = io::stdin().is_terminal();
    if tty {
        stty("-echo")?;
    }
    let typed = line(prompt);
    if tty {
        let _ = stty("echo");
        eprintln!();
    }
    typed
}

// asked twice, for a new PIN or password
pub fn new_secret(what: &str, var: &str) -> io::Result<Zeroizing<String>> {
    let first = secret(&format!("{what}: "), Some(var))?;
    let second = secret(&format!("{what} again: "), Some(var))?;
    if first.is_empty() {
        return Err(io::Error::other(format!("the {what} can't be empty")));
    }
    if *first != *second {
        return Err(io::Error::other(format!(
            "the two typings of the {what} differ"
        )));
    }
    Ok(first)
}

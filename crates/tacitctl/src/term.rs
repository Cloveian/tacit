// prompts go to stderr so stdout stays clean for export
use std::io::{self, BufRead, IsTerminal, Write};
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

fn line(prompt: &str) -> io::Result<Zeroizing<String>> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut s = Zeroizing::new(String::new());
    if io::stdin().lock().read_line(&mut s)? == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "no input"));
    }
    let len = s.trim_end_matches(['\n', '\r']).len();
    s.truncate(len);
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

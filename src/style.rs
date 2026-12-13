//! Terminal colors and layout. Colors only when stdout is a real terminal
//! (never in pipes or files) and NO_COLOR is not set.

use std::io::IsTerminal;
use std::sync::OnceLock;

static ON: OnceLock<bool> = OnceLock::new();

/// Turn on ANSI handling (Windows consoles need it switched on) and decide once.
pub fn init() {
    let wanted = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let _ = ON.set(wanted && enable_vt());
}

#[cfg(windows)]
fn enable_vt() -> bool {
    use windows_sys::Win32::System::Console::{ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetStdHandle, STD_OUTPUT_HANDLE, SetConsoleMode};
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        let mut mode = 0;
        GetConsoleMode(h, &mut mode) != 0 && SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

#[cfg(not(windows))]
fn enable_vt() -> bool {
    true
}

pub fn on() -> bool {
    *ON.get().unwrap_or(&false)
}

fn paint(code: &str, s: &str) -> String {
    if on() { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
}

pub fn bold(s: &str) -> String {
    paint("1", s)
}
pub fn dim(s: &str) -> String {
    paint("2", s)
}
pub fn cyan(s: &str) -> String {
    paint("36", s)
}
pub fn green(s: &str) -> String {
    paint("32", s)
}
pub fn yellow(s: &str) -> String {
    paint("33", s)
}
pub fn red(s: &str) -> String {
    paint("31", s)
}
pub fn magenta(s: &str) -> String {
    paint("35", s)
}
pub fn blue(s: &str) -> String {
    paint("94", s)
}

/// A notice from the program (someone joined, a link came up...).
pub fn note(msg: &str) {
    println!("\r{} {}", yellow("•"), msg);
}

/// Something went wrong or was refused.
pub fn err(msg: &str) {
    println!("{} {}", red("!"), msg);
}

/// A code to copy: set apart with blank lines and highlighted.
pub fn code(c: &str) -> String {
    format!("\n  {}\n", bold(&cyan(c)))
}

/// One chat line: [time] place · who: text. `mine` dims my own name.
pub fn chat_line(ts: &str, place: Option<String>, who: &str, mine: bool, text: &str) -> String {
    let who = if mine { dim(who) } else { bold(who) };
    let ts = dim(&format!("[{ts}]"));
    match place {
        Some(p) => format!("{ts} {p} {} {who}{} {text}", dim("·"), dim(":")),
        None => format!("{ts} {who}{} {text}", dim(":")),
    }
}

pub fn group_tag(name: &str) -> String {
    blue(&format!("#{name}"))
}

pub fn room_tag(name: &str) -> String {
    magenta(&format!("~{name}"))
}

/// Delivery mark after my own messages.
pub fn mark(delivered: bool, detail: &str) -> String {
    if delivered { format!(" {}", green("✓")) } else { format!(" {}{}", yellow("…"), detail) }
}

/// Color a help block: headings bold, the command column cyan, other
/// /commands inside sentences cyan, English aliases in parentheses dim.
pub fn help(text: &str) -> String {
    let mut out = String::new();
    for (i, line) in text.lines().enumerate() {
        let styled = if i == 0 || (!line.starts_with(' ') && line.ends_with(':')) {
            bold(line)
        } else if let Some(rest) = line.strip_prefix("  ").filter(|r| r.starts_with('/') || r.starts_with("kuytu")) {
            // "  /cmd args      description   (/alias)"
            let (cmd, desc) = rest.split_at(rest.find("  ").unwrap_or(rest.len()));
            let (desc, alias) = match desc.rfind("(/") {
                Some(j) if desc.trim_end().ends_with(')') => (&desc[..j], dim(&desc[j..])),
                _ => (desc, String::new()),
            };
            format!("  {}{}{}", cyan(cmd), inline_cmds(desc), alias)
        } else if let Some((num, rest)) = line.split_once(". ").filter(|(n, _)| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit())) {
            format!("{} {}", bold(&cyan(&format!("{num}."))), inline_cmds(rest))
        } else {
            inline_cmds(line)
        };
        out.push_str(&styled);
        out.push('\n');
    }
    out.trim_end().to_string()
}

/// Cyan for every /command word inside running text.
fn inline_cmds(s: &str) -> String {
    if !on() {
        return s.to_string();
    }
    let mut out = String::new();
    let mut word = String::new();
    let flush = |w: &mut String, out: &mut String| {
        if w.starts_with('/') && w.len() > 1 && w[1..].starts_with(|c: char| c.is_alphabetic()) {
            out.push_str(&cyan(w));
        } else {
            out.push_str(w);
        }
        w.clear();
    };
    for c in s.chars() {
        if c.is_whitespace() || c == ',' || c == ')' || c == '(' || c == ';' {
            flush(&mut word, &mut out);
            out.push(c);
        } else {
            word.push(c);
        }
    }
    flush(&mut word, &mut out);
    out
}

/// Startup banner.
pub fn banner(version: &str) {
    println!();
    println!("  {}  {}", bold(&cyan("kuytu")), dim(&format!("v{version}")));
    println!("  {}", dim("sunucusuz · uçtan uca şifreli · takip edilemez"));
    println!();
}

/// "  ● label  detail" status line used at startup.
pub fn status(good: bool, label: &str, detail: &str) {
    let dot = if good { green("●") } else { dim("○") };
    println!("  {dot} {}  {}", bold(label), dim(detail));
}

/// Clears only a real terminal; returns whether it did.
pub fn clear_screen() -> bool {
    use std::io::Write;
    let tty = std::io::stdout().is_terminal();
    if tty {
        print!("\x1b[3J\x1b[2J\x1b[H");
        let _ = std::io::stdout().flush();
    }
    tty
}

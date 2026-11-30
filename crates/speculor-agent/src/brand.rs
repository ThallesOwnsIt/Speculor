//! The terminal identity, from the approved brand sheet (v1.0): the palette,
//! the mark at three sizes, and when to use them. Color only in a terminal
//! and never with `NO_COLOR`; outside a terminal the output is plain text,
//! the same that scripts and logs have always read.

use std::io::IsTerminal;

pub use crate::brand_marks::{BANNER, FETCH, MINI};

/// A 24-bit color.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

/// Text and the stroke's core.
pub const PAPER: Rgb = Rgb(0xE4, 0xE8, 0xEC);
/// The stroke's edge.
pub const TRACE: Rgb = Rgb(0xB9, 0xC2, 0xCC);
/// Secondary text: labels, the prompt, hints.
pub const MIST: Rgb = Rgb(0x8B, 0x96, 0xA3);
/// The accent, rare on purpose: something observed or just changed. Never
/// an error.
pub const SIGNAL: Rgb = Rgb(0xF2, 0xA5, 0x41);
pub const OK: Rgb = Rgb(0x7C, 0xC0, 0x8E);
pub const WARN: Rgb = Rgb(0xE3, 0xCF, 0x6A);
pub const CRITICAL: Rgb = Rgb(0xE5, 0x60, 0x4D);

/// How to write for whoever reads stdout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Style {
    pub color: bool,
    /// The cursor block (U+2588) can be shown; otherwise it is `#`.
    pub utf8: bool,
    /// Terminal width in columns, when known.
    pub width: Option<usize>,
}

impl Style {
    /// Plain text: no color, the mark left out by callers that check `color`.
    pub const PLAIN: Self = Self {
        color: false,
        utf8: true,
        width: None,
    };

    /// For stdout as it is now.
    pub fn detect() -> Self {
        let tty = std::io::stdout().is_terminal();
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        let locale = ["LC_ALL", "LC_CTYPE", "LANG"]
            .iter()
            .find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
            .unwrap_or_default()
            .to_ascii_uppercase();
        Self {
            color: tty && !no_color,
            utf8: locale.contains("UTF-8") || locale.contains("UTF8"),
            width: if tty { terminal_width() } else { None },
        }
    }

    /// For stderr: color only if stderr is a terminal (and no NO_COLOR).
    pub fn detect_stderr() -> Self {
        let tty = std::io::stderr().is_terminal();
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        Self {
            color: tty && !no_color,
            ..Self::detect()
        }
    }

    pub fn paint(&self, c: Rgb, s: &str) -> String {
        if self.color && !s.is_empty() {
            format!("\x1b[38;2;{};{};{}m{s}\x1b[0m", c.0, c.1, c.2)
        } else {
            s.to_string()
        }
    }

    /// One of the marks, colored by class, one string per line.
    pub fn mark(&self, rows: &[(&str, &str)]) -> Vec<String> {
        rows.iter()
            .map(|(text, classes)| {
                let mut out = String::new();
                for (ch, k) in text
                    .chars()
                    .zip(classes.chars().chain(std::iter::repeat(' ')))
                {
                    let ch = if ch == '\u{2588}' && !self.utf8 {
                        '#'
                    } else {
                        ch
                    };
                    let c = match k {
                        '1' => Some(PAPER),
                        '2' => Some(TRACE),
                        '4' => Some(SIGNAL),
                        _ => None,
                    };
                    match c {
                        Some(c) if ch != ' ' => out += &self.paint(c, &ch.to_string()),
                        _ => out.push(ch),
                    }
                }
                out
            })
            .collect()
    }

    /// The mark for the terminal's width: fetch from 80 columns, mini from
    /// 24, only the name below that.
    pub fn mark_for_width(&self) -> Vec<String> {
        match self.width {
            Some(w) if w < 24 => vec![self.paint(SIGNAL, "speculor")],
            Some(w) if w < 80 => self.mark(MINI),
            _ => self.mark(FETCH),
        }
    }
}

/// The terminal's width, from the kernel (TIOCGWINSZ on stdout), or
/// `COLUMNS`.
#[allow(unsafe_code)]
fn terminal_width() -> Option<usize> {
    // SAFETY: TIOCGWINSZ fills one winsize; stdout stays open meanwhile.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &raw mut ws) };
    if r == 0 && ws.ws_col > 0 {
        return Some(ws.ws_col.into());
    }
    std::env::var("COLUMNS").ok().and_then(|c| c.parse().ok())
}

/// `speculor --version` in a terminal: the banner, then what speculor is.
pub fn version_banner(style: &Style, version: &str) -> String {
    let mut out = String::new();
    if style.color && style.width.is_none_or(|w| w >= 72) {
        for l in style.mark(BANNER) {
            out += &l;
            out.push('\n');
        }
        out.push('\n');
    }
    out += &format!(
        "{} {}  {}\n",
        style.paint(SIGNAL, "speculor"),
        style.paint(PAPER, version),
        style.paint(
            MIST,
            "· cuts the kernel attack surface a host does not use, without a reboot"
        )
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_marks_have_the_sheet_s_sizes_and_classes() {
        for (name, rows, lines, width) in [
            ("mini", MINI, 6, 22),
            ("banner", BANNER, 9, 72),
            ("fetch", FETCH, 15, 46),
        ] {
            assert_eq!(rows.len(), lines, "{name}");
            for (text, classes) in rows {
                assert!(text.chars().count() <= width, "{name}: {text:?}");
                assert_eq!(
                    text.chars().count(),
                    classes.chars().count(),
                    "{name}: {text:?}"
                );
                for (ch, k) in text.chars().zip(classes.chars()) {
                    match ch {
                        ' ' => assert_eq!(k, ' ', "{name}"),
                        'A'..='Z' => assert_eq!(k, '1', "{name}: core is uppercase"),
                        _ => assert!(k == '2' || k == '4', "{name}: {ch:?} is {k:?}"),
                    }
                }
            }
        }
        // The name and the cursor carry the accent.
        assert!(
            BANNER
                .iter()
                .any(|(t, k)| t.contains("speculor") && k.contains("44444444"))
        );
        assert!(BANNER.iter().any(|(t, _)| t.contains('\u{2588}')));
    }

    #[test]
    fn plain_text_has_no_escapes_and_no_block_without_utf8() {
        let plain = Style::PLAIN;
        assert_eq!(plain.paint(SIGNAL, "x"), "x");
        let lines = plain.mark(BANNER).join("\n");
        assert!(!lines.contains('\x1b'));
        let ascii = Style {
            utf8: false,
            ..Style::PLAIN
        };
        let lines = ascii.mark(BANNER).join("\n");
        assert!(!lines.contains('\u{2588}') && lines.contains('#'));
        let colored = Style {
            color: true,
            ..Style::PLAIN
        };
        assert!(
            colored
                .paint(OK, "ok")
                .starts_with("\x1b[38;2;124;192;142m")
        );
    }

    #[test]
    fn the_mark_follows_the_width() {
        let at = |w| Style {
            width: Some(w),
            ..Style::PLAIN
        };
        assert_eq!(at(20).mark_for_width(), vec!["speculor".to_string()]);
        assert_eq!(at(60).mark_for_width().len(), MINI.len());
        assert_eq!(at(120).mark_for_width().len(), FETCH.len());
    }

    #[test]
    fn the_version_line_says_what_speculor_is() {
        let v = version_banner(&Style::PLAIN, "0.0.1");
        assert_eq!(
            v,
            "speculor 0.0.1  · cuts the kernel attack surface a host does not use, without a reboot\n"
        );
    }
}

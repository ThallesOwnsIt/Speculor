//! The terminal screen of `speculor review` (ratatui on crossterm).
//!
//! Left, every operation with allow rules, and under it each rule: checked
//! means allowed. Right, what is known about the line under the cursor.
//! The screen changes nothing on the host: it hands the new policy back to
//! the caller, which writes it once the terminal is restored.

use std::collections::HashMap;
use std::io;

use ratatui::Frame;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::crossterm::{cursor, execute};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols::border;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, List, ListItem, ListState, Paragraph, Wrap};

use speculor_bpf::allowlist::Service;

use super::{Group, Item, Review};
use crate::brand::{self, CRITICAL, MIST, OK, PAPER, Rgb, SIGNAL, TRACE, WARN};
use crate::learn::names;
use crate::policy;

/// What the screen shows besides the review.
#[derive(Debug, Clone, Default)]
pub struct Context {
    pub host: String,
    /// What the daemon does now (`speculor status`), if it answered.
    pub mode: Option<String>,
}

/// One line of the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Row {
    Group(usize),
    Item(usize, usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    List,
    Search,
    Help,
    Confirm,
    Discard,
}

#[derive(Debug)]
pub struct App {
    pub review: Review,
    ctx: Context,
    style: brand::Style,
    users: HashMap<u32, String>,
    collapsed: Vec<bool>,
    filter: String,
    screen: Screen,
    list: ListState,
    confirm_scroll: u16,
    message: Option<(String, Rgb)>,
}

impl App {
    pub fn new(review: Review, ctx: Context, style: brand::Style) -> Self {
        // Operations with something to decide start open: all of them when
        // there is no policy yet, else those learning proposes rules for.
        let collapsed = review
            .groups
            .iter()
            .map(|g| review.had_policy && g.items.iter().all(|i| i.was))
            .collect();
        let mut list = ListState::default();
        list.select(Some(0));
        let message = review.warning.clone().map(|w| (w, WARN));
        Self {
            review,
            ctx,
            style,
            users: names::users(),
            collapsed,
            filter: String::new(),
            screen: Screen::List,
            list,
            confirm_scroll: 0,
            message,
        }
    }

    fn matches(&self, g: &Group, i: &Item) -> bool {
        if self.filter.is_empty() {
            return true;
        }
        let f = self.filter.to_lowercase();
        let mut hay = format!("{} {}", g.title, g.surface.map_or("", |s| s.title));
        if let Some(e) = &i.spec.exe {
            hay += &format!(" {}", e.display());
        }
        hay += &format!(" {}", service_text(&i.spec.service));
        if let Some(s) = &i.seen {
            hay += &format!(" {}", s.comms.join(" "));
        }
        hay.to_lowercase().contains(&f)
    }

    fn rows(&self) -> Vec<Row> {
        let mut out = Vec::new();
        for (gi, g) in self.review.groups.iter().enumerate() {
            let items: Vec<usize> = (0..g.items.len())
                .filter(|&ii| self.matches(g, &g.items[ii]))
                .collect();
            if items.is_empty() && !self.filter.is_empty() {
                continue;
            }
            out.push(Row::Group(gi));
            if !self.collapsed[gi] || !self.filter.is_empty() {
                out.extend(items.into_iter().map(|ii| Row::Item(gi, ii)));
            }
        }
        out
    }

    fn current(&self) -> Option<Row> {
        let rows = self.rows();
        self.list.selected().and_then(|i| rows.get(i).copied())
    }

    fn select(&mut self, i: isize) {
        let n = self.rows().len() as isize;
        let i = if n == 0 { 0 } else { i.clamp(0, n - 1) };
        self.list.select(Some(i as usize));
    }

    fn moved(&mut self, by: isize) {
        let at = self.list.selected().unwrap_or(0) as isize;
        self.select(at + by);
    }

    /// Keeps the cursor on `row` after the list changed shape.
    fn keep(&mut self, row: Row) {
        if let Some(i) = self.rows().iter().position(|r| *r == row) {
            self.list.select(Some(i));
        } else {
            self.moved(0);
        }
    }

    /// Handles one key. `Some(text)` is the policy to write; `Some(None)`
    /// means leave without writing.
    pub fn handle(&mut self, k: KeyEvent) -> Option<Option<String>> {
        if k.kind != KeyEventKind::Press {
            return None;
        }
        if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c') {
            return Some(None);
        }
        self.message = None;
        match self.screen {
            Screen::Search => {
                match k.code {
                    KeyCode::Esc => {
                        self.filter.clear();
                        self.screen = Screen::List;
                    }
                    KeyCode::Enter => self.screen = Screen::List,
                    KeyCode::Backspace => {
                        self.filter.pop();
                    }
                    KeyCode::Char(c) => self.filter.push(c),
                    _ => {}
                }
                self.moved(0);
                None
            }
            Screen::Help => {
                self.screen = Screen::List;
                None
            }
            Screen::Discard => match k.code {
                KeyCode::Char('y' | 'Y') => Some(None),
                _ => {
                    self.screen = Screen::List;
                    None
                }
            },
            Screen::Confirm => match k.code {
                KeyCode::Char('y' | 'Y') => Some(Some(self.review.render())),
                KeyCode::Down | KeyCode::Char('j') => {
                    self.confirm_scroll = self.confirm_scroll.saturating_add(1);
                    None
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.confirm_scroll = self.confirm_scroll.saturating_sub(1);
                    None
                }
                KeyCode::PageDown | KeyCode::Char(' ') => {
                    self.confirm_scroll = self.confirm_scroll.saturating_add(10);
                    None
                }
                KeyCode::PageUp => {
                    self.confirm_scroll = self.confirm_scroll.saturating_sub(10);
                    None
                }
                _ => {
                    self.screen = Screen::List;
                    None
                }
            },
            Screen::List => self.list_key(k),
        }
    }

    fn list_key(&mut self, k: KeyEvent) -> Option<Option<String>> {
        match k.code {
            KeyCode::Char('q') | KeyCode::Esc => {
                if !self.filter.is_empty() && k.code == KeyCode::Esc {
                    self.filter.clear();
                    self.moved(0);
                } else if !self.review.touched() {
                    return Some(None);
                } else {
                    self.screen = Screen::Discard;
                }
            }
            KeyCode::Down | KeyCode::Char('j') => self.moved(1),
            KeyCode::Up | KeyCode::Char('k') => self.moved(-1),
            KeyCode::PageDown => self.moved(10),
            KeyCode::PageUp => self.moved(-10),
            KeyCode::Home | KeyCode::Char('g') => self.select(0),
            KeyCode::End | KeyCode::Char('G') => self.select(isize::MAX),
            KeyCode::Char(' ' | 'x') => match self.current() {
                Some(Row::Item(g, i)) => self.review.toggle(g, i),
                Some(Row::Group(g)) => {
                    self.collapsed[g] = !self.collapsed[g];
                    self.keep(Row::Group(g));
                }
                None => {}
            },
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => {
                if let Some(Row::Group(g)) = self.current() {
                    self.collapsed[g] = k.code == KeyCode::Enter && !self.collapsed[g];
                    self.keep(Row::Group(g));
                }
            }
            KeyCode::Left | KeyCode::Char('h') => {
                let g = match self.current() {
                    Some(Row::Group(g) | Row::Item(g, _)) => g,
                    None => return None,
                };
                self.collapsed[g] = true;
                self.keep(Row::Group(g));
            }
            KeyCode::Char('a') => {
                let g = match self.current() {
                    Some(Row::Group(g) | Row::Item(g, _)) => g,
                    None => return None,
                };
                let all = self.review.groups[g].items.iter().all(|i| i.checked);
                for i in &mut self.review.groups[g].items {
                    i.checked = !all;
                }
            }
            KeyCode::Char('/') => {
                self.screen = Screen::Search;
            }
            KeyCode::Char('?') => self.screen = Screen::Help,
            KeyCode::Char('w') => {
                if self.review.dirty() {
                    self.confirm_scroll = 0;
                    self.screen = Screen::Confirm;
                } else {
                    self.message = Some(("nothing changed".into(), MIST));
                }
            }
            _ => {}
        }
        None
    }

    fn fg(&self, c: Rgb) -> Style {
        if self.style.color {
            Style::default().fg(Color::Rgb(c.0, c.1, c.2))
        } else {
            Style::default()
        }
    }

    fn border(&self) -> border::Set<'static> {
        if self.style.utf8 {
            border::ROUNDED
        } else {
            border::Set {
                top_left: "+",
                top_right: "+",
                bottom_left: "+",
                bottom_right: "+",
                vertical_left: "|",
                vertical_right: "|",
                horizontal_top: "-",
                horizontal_bottom: "-",
            }
        }
    }

    fn block<'a>(&self, title: &'a str) -> Block<'a> {
        Block::bordered()
            .border_set(self.border())
            .border_style(self.fg(TRACE))
            .title(Span::styled(
                format!(" {title} "),
                self.fg(PAPER).add_modifier(Modifier::BOLD),
            ))
    }

    pub fn draw(&mut self, f: &mut Frame<'_>) {
        let area = f.area();
        if area.width < 48 || area.height < 12 {
            f.render_widget(
                Paragraph::new("speculor review needs a terminal of at least 48x12.")
                    .wrap(Wrap { trim: true }),
                area,
            );
            return;
        }
        let [head, body, foot] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Fill(1),
            Constraint::Length(1),
        ])
        .areas(area);
        self.draw_head(f, head);
        let (left, right) = if area.width >= 100 {
            let [l, r] =
                Layout::horizontal([Constraint::Percentage(48), Constraint::Fill(1)]).areas(body);
            (l, r)
        } else {
            let [l, r] =
                Layout::vertical([Constraint::Percentage(55), Constraint::Fill(1)]).areas(body);
            (l, r)
        };
        self.draw_list(f, left);
        self.draw_details(f, right);
        self.draw_foot(f, foot);
        match self.screen {
            Screen::Help => self.draw_help(f, body),
            Screen::Confirm => self.draw_confirm(f, body),
            Screen::Discard => self.draw_discard(f, body),
            Screen::List | Screen::Search => {}
        }
    }

    fn draw_head(&self, f: &mut Frame<'_>, area: Rect) {
        let mut spans = vec![
            Span::styled(
                " speculor review",
                self.fg(PAPER).add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!(" · {}", self.ctx.host), self.fg(MIST)),
        ];
        if let Some(m) = &self.ctx.mode {
            spans.push(Span::styled(format!(" · {m}"), self.fg(MIST)));
        }
        let (added, dropped) = self.review.changes();
        if !added.is_empty() || !dropped.is_empty() {
            spans.push(Span::styled(
                format!("   +{} −{} not written", added.len(), dropped.len()),
                self.fg(SIGNAL),
            ));
        } else if !self.review.had_policy {
            spans.push(Span::styled("   no policy yet", self.fg(WARN)));
        }
        f.render_widget(Line::from(spans), area);
    }

    fn draw_foot(&self, f: &mut Frame<'_>, area: Rect) {
        let line = if self.screen == Screen::Search {
            Line::from(vec![
                Span::styled(" search: ", self.fg(MIST)),
                Span::styled(format!("{}_", self.filter), self.fg(PAPER)),
                Span::styled("   enter keep · esc clear", self.fg(MIST)),
            ])
        } else if let Some((m, c)) = &self.message {
            Line::from(Span::styled(format!(" {m}"), self.fg(*c)))
        } else {
            let mut keys = String::from(
                " space allow/collapse · a whole group · / search · w write · ? help · q quit",
            );
            if !self.filter.is_empty() {
                keys = format!(" filter \"{}\" (esc clears) ·{}", self.filter, &keys[..]);
            }
            Line::from(Span::styled(keys, self.fg(MIST)))
        };
        f.render_widget(line, area);
    }

    fn arrow(&self, open: bool) -> &'static str {
        match (self.style.utf8, open) {
            (true, true) => "▾",
            (true, false) => "▸",
            (false, true) => "v",
            (false, false) => ">",
        }
    }

    fn draw_list(&mut self, f: &mut Frame<'_>, area: Rect) {
        let rows = self.rows();
        let width = area.width.saturating_sub(4) as usize;
        let items: Vec<ListItem<'_>> = rows
            .iter()
            .map(|r| match *r {
                Row::Group(gi) => {
                    let g = &self.review.groups[gi];
                    let open = !self.collapsed[gi] || !self.filter.is_empty();
                    let on = g.items.iter().filter(|i| i.checked).count();
                    let right = if g.cut {
                        format!("{on}/{} allowed", g.items.len())
                    } else {
                        "not cut".to_string()
                    };
                    let left = format!("{} {}", self.arrow(open), g.title);
                    let pad = width.saturating_sub(left.chars().count() + right.chars().count());
                    ListItem::new(Line::from(vec![
                        Span::styled(left, self.fg(PAPER).add_modifier(Modifier::BOLD)),
                        Span::raw(" ".repeat(pad.max(1))),
                        Span::styled(right, self.fg(if g.cut { MIST } else { WARN })),
                    ]))
                }
                Row::Item(gi, ii) => {
                    let g = &self.review.groups[gi];
                    let i = &g.items[ii];
                    let changed = i.checked != (i.was && self.review.had_policy);
                    let mark = if i.checked { "[x]" } else { "[ ]" };
                    let who = match &i.spec.exe {
                        Some(e) => e.display().to_string(),
                        None => "any program".into(),
                    };
                    let mut spans = vec![
                        Span::raw("  "),
                        Span::styled(mark, self.fg(if i.checked { OK } else { MIST })),
                        Span::styled(if changed { "•" } else { " " }.to_string(), self.fg(SIGNAL)),
                        Span::styled(who, self.fg(if g.cut { PAPER } else { MIST })),
                    ];
                    let scope = match (&i.spec.service, i.spec.euid) {
                        (Some(s), _) => service_text(&Some(s.clone())),
                        (None, Some(u)) => self.user(u),
                        (None, None) => String::new(),
                    };
                    if !scope.is_empty() {
                        spans.push(Span::styled(format!("  {scope}"), self.fg(MIST)));
                    }
                    if i.note.is_some() {
                        spans.push(Span::styled(" !", self.fg(WARN)));
                    }
                    ListItem::new(Line::from(spans))
                }
            })
            .collect();
        let empty = items.is_empty();
        let list = List::new(items)
            .block(self.block("allow rules"))
            .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
        f.render_stateful_widget(list, area, &mut self.list);
        if empty {
            let inner = area.inner(ratatui::layout::Margin::new(2, 1));
            let text = if self.filter.is_empty() {
                "No allow rules, and learning proposes none: nothing a cut would deny was seen."
            } else {
                "Nothing matches the search."
            };
            f.render_widget(
                Paragraph::new(text)
                    .style(self.fg(MIST))
                    .wrap(Wrap { trim: true }),
                inner,
            );
        }
    }

    fn user(&self, uid: u32) -> String {
        match self.users.get(&uid) {
            Some(n) => format!("uid {uid} ({n})"),
            None => format!("uid {uid}"),
        }
    }

    fn field(&self, name: &str, value: impl Into<String>) -> Line<'static> {
        Line::from(vec![
            Span::styled(format!("{name:<10}"), self.fg(MIST)),
            Span::styled(value.into(), self.fg(PAPER)),
        ])
    }

    fn surface_lines(&self, g: &Group, out: &mut Vec<Line<'static>>) {
        out.push(self.field("Operation", g.title.clone()));
        if let Some(s) = g.surface {
            out.push(self.field("Surface", s.title));
            if let Some(u) = s.used_by {
                out.push(self.field("Used by", u));
            }
            if let Some(m) = s.module {
                out.push(self.field("Module", m));
            }
            if let Some((n, since)) = s.bugs {
                out.push(self.field("syzbot", format!("{n} bugs found in it since {since}")));
            }
        }
        out.push(if g.cut {
            Line::styled(
                "Cut by this policy: without a rule, it is denied.",
                self.fg(MIST),
            )
        } else {
            Line::styled(
                "Not cut by this policy: open to every program, so these rules change nothing until it is.",
                self.fg(WARN),
            )
        });
    }

    fn draw_details(&self, f: &mut Frame<'_>, area: Rect) {
        let mut out: Vec<Line<'static>> = Vec::new();
        match self.current() {
            Some(Row::Group(gi)) => {
                let g = &self.review.groups[gi];
                self.surface_lines(g, &mut out);
                out.push(Line::raw(""));
                let on = g.items.iter().filter(|i| i.checked).count();
                out.push(self.field("Rules", format!("{} ({on} allowed)", g.items.len())));
            }
            Some(Row::Item(gi, ii)) => {
                let g = &self.review.groups[gi];
                let i = &g.items[ii];
                let state = match (i.checked, i.was && self.review.had_policy) {
                    (true, true) => ("allowed (in the policy)", OK),
                    (true, false) => ("will be allowed when written", SIGNAL),
                    (false, true) => ("will be removed when written", SIGNAL),
                    (false, false) => ("not allowed (proposed by learning)", MIST),
                };
                out.push(Line::from(vec![
                    Span::styled(format!("{:<10}", "State"), self.fg(MIST)),
                    Span::styled(state.0, self.fg(state.1)),
                ]));
                out.push(
                    self.field(
                        "Program",
                        i.spec
                            .exe
                            .as_ref()
                            .map_or("any program".into(), |e| e.display().to_string()),
                    ),
                );
                out.push(self.field(
                    "Service",
                    match &i.spec.service {
                        None => "any".into(),
                        s => service_text(s),
                    },
                ));
                out.push(self.field("User", i.spec.euid.map_or("any".into(), |u| self.user(u))));
                if let Some(s) = &i.seen {
                    out.push(self.field(
                        "Seen",
                        format!(
                            "{} times · first {} · last {}",
                            s.count,
                            names::utc(s.first),
                            names::utc(s.last)
                        ),
                    ));
                    if !s.comms.is_empty() {
                        out.push(self.field("Names", s.comms.join(", ")));
                    }
                    if !s.euids.is_empty() {
                        let us: Vec<String> = s.euids.iter().map(|u| self.user(*u)).collect();
                        out.push(self.field("As", us.join(", ")));
                    }
                } else {
                    out.push(self.field("Seen", "not by learning (a rule written by hand)"));
                }
                if let Some(n) = &i.note {
                    out.push(Line::raw(""));
                    out.push(Line::styled(n.replace('\n', " "), self.fg(WARN)));
                }
                out.push(Line::raw(""));
                self.surface_lines(g, &mut out);
                if let Some(t) = policy::render_spec(&i.spec) {
                    out.push(Line::raw(""));
                    out.extend(
                        t.lines()
                            .map(|l| Line::styled(l.to_string(), self.fg(TRACE))),
                    );
                }
            }
            None => {}
        }
        f.render_widget(
            Paragraph::new(out)
                .wrap(Wrap { trim: false })
                .block(self.block("details")),
            area,
        );
    }

    fn overlay(&self, area: Rect, w: u16, h: u16) -> Rect {
        let w = w.min(area.width);
        let h = h.min(area.height);
        Rect {
            x: area.x + (area.width - w) / 2,
            y: area.y + (area.height - h) / 2,
            width: w,
            height: h,
        }
    }

    fn draw_help(&self, f: &mut Frame<'_>, area: Rect) {
        let r = self.overlay(area, 72, 18);
        let lines = vec![
            self.field("↑ ↓ j k", "move (PgUp PgDn, g G: first, last)"),
            self.field(
                "space x",
                "allow or not the rule under the cursor; open or close an operation",
            ),
            self.field("→ ←", "open, close an operation"),
            self.field("a", "allow every rule of the operation (again: none)"),
            self.field("/", "search programs, services, names, operations"),
            self.field("w", "write: shows what changes, then asks"),
            self.field("q", "leave (asks if something is not written)"),
            Line::raw(""),
            Line::styled(
                "Checked means allowed. • marks what differs from the policy on disk; \
                 ! a rule learning would not enable by itself (look before allowing it).",
                self.fg(MIST),
            ),
            Line::styled(
                "Writing keeps the old policy beside it (policy.toml.<time>.bak) and \
                 reloads speculor; nothing outside the [[allow]] rules changes.",
                self.fg(MIST),
            ),
        ];
        f.render_widget(Clear, r);
        f.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .block(self.block("keys")),
            r,
        );
    }

    fn draw_discard(&self, f: &mut Frame<'_>, area: Rect) {
        let r = self.overlay(area, 52, 5);
        f.render_widget(Clear, r);
        f.render_widget(
            Paragraph::new(vec![
                Line::styled("Leave without writing the changes?", self.fg(PAPER)),
                Line::styled("y: leave · any other key: back", self.fg(MIST)),
            ])
            .block(self.block("not written")),
            r,
        );
    }

    fn draw_confirm(&self, f: &mut Frame<'_>, area: Rect) {
        let r = self.overlay(
            area,
            area.width.saturating_sub(4),
            area.height.saturating_sub(2),
        );
        let (added, dropped) = self.review.changes();
        let mut lines: Vec<Line<'static>> = Vec::new();
        let rule = |i: &Item| {
            let who = i
                .spec
                .exe
                .as_ref()
                .map_or("any program".into(), |e| e.display().to_string());
            let scope = service_text(&i.spec.service);
            let op = crate::learn::Operation::of_spec(&i.spec).describe();
            format!(
                "{who}{}  ({op})",
                if scope.is_empty() {
                    String::new()
                } else {
                    format!(" in {scope}")
                }
            )
        };
        for i in &added {
            lines.push(Line::styled(format!("+ allow {}", rule(i)), self.fg(OK)));
        }
        for i in &dropped {
            lines.push(Line::styled(
                format!("- no longer {}", rule(i)),
                self.fg(CRITICAL),
            ));
        }
        lines.push(Line::raw(""));
        let path = self.review.policy_path.display().to_string();
        if self.review.had_policy {
            lines.push(Line::styled(
                format!("Writes {path} (the current one is kept as a .bak beside it) and reloads speculor."),
                self.fg(PAPER),
            ));
        } else {
            lines.push(Line::styled(
                format!("There is no policy yet: this creates {path} from the candidate file and reloads speculor."),
                self.fg(WARN),
            ));
            lines.push(Line::styled(
                if self.ctx.mode.as_deref() == Some("observing") {
                    "speculor runs observing (--observe): it reports what the policy would deny and denies nothing."
                } else {
                    "From then on speculor DENIES what the cut lists, except what is allowed here."
                },
                self.fg(WARN),
            ));
        }
        lines.push(Line::styled(
            "y: write · any other key: back · ↑ ↓ scroll",
            self.fg(MIST),
        ));
        lines.push(Line::raw(""));
        lines.push(Line::styled("The new policy:", self.fg(MIST)));
        lines.extend(
            self.review
                .render()
                .lines()
                .map(|l| Line::styled(format!("  {l}"), self.fg(TRACE))),
        );
        f.render_widget(Clear, r);
        f.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .scroll((self.confirm_scroll, 0))
                .block(self.block("write the policy?")),
            r,
        );
    }
}

fn service_text(s: &Option<Service>) -> String {
    match s {
        Some(Service::Unit(u)) => u.clone(),
        Some(Service::Cgroup(p)) => format!("cgroup {}", p.display()),
        None => String::new(),
    }
}

/// Restores the terminal however the screen ends (a panic included).
struct Restore;

impl Drop for Restore {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, cursor::Show);
    }
}

/// Runs the screen. `Ok(Some(text))`: the policy to write.
pub fn run(review: Review, ctx: Context) -> io::Result<Option<String>> {
    let style = brand::Style::detect();
    let mut app = App::new(review, ctx, style);
    enable_raw_mode()?;
    let _restore = Restore;
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |p| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, cursor::Show);
        hook(p);
    }));
    execute!(io::stdout(), EnterAlternateScreen, cursor::Hide)?;
    let mut term = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    loop {
        term.draw(|f| app.draw(f))?;
        if let Event::Key(k) = event::read()?
            && let Some(out) = app.handle(k)
        {
            return Ok(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    fn key(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }

    fn app() -> App {
        let style = brand::Style {
            color: false,
            ..brand::Style::detect()
        };
        App::new(super::super::tests::review(), Context::default(), style)
    }

    fn screen(app: &mut App, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| app.draw(f)).unwrap();
        let buf = t.backend().buffer().clone();
        (0..h)
            .map(|y| {
                (0..w)
                    .map(|x| buf[(x, y)].symbol().to_string())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn lists_operations_and_rules_with_details() {
        let mut a = app();
        let s = screen(&mut a, 120, 30);
        assert!(s.contains("socket_create AF_PACKET (17)"), "{s}");
        assert!(s.contains("[x] /usr/bin/dockerd"), "{s}");
        assert!(s.contains("[ ] /usr/sbin/tcpdump"), "{s}");
        a.handle(key(KeyCode::Down));
        let s = screen(&mut a, 120, 30);
        assert!(
            s.contains("allowed (in the policy)"),
            "details of dockerd:\n{s}"
        );
        assert!(s.contains("214 times"), "{s}");
    }

    #[test]
    fn checking_then_writing_hands_back_the_policy() {
        let mut a = app();
        // Down to tcpdump, allow it, write, confirm.
        for k in [
            KeyCode::Down,
            KeyCode::Down,
            KeyCode::Char(' '),
            KeyCode::Char('w'),
        ] {
            assert_eq!(a.handle(key(k)), None);
        }
        let s = screen(&mut a, 120, 30);
        assert!(s.contains("+ allow /usr/sbin/tcpdump"), "{s}");
        let out = a
            .handle(key(KeyCode::Char('y')))
            .expect("leaves")
            .expect("writes");
        assert!(out.contains("/usr/sbin/tcpdump") && out.contains("[shields]"));
    }

    #[test]
    fn leaving_with_changes_asks_and_search_filters() {
        let mut a = app();
        assert_eq!(
            a.handle(key(KeyCode::Char('q'))),
            Some(None),
            "nothing changed: leaves"
        );
        let mut a = app();
        a.handle(key(KeyCode::Down));
        a.handle(key(KeyCode::Char(' ')));
        assert_eq!(a.handle(key(KeyCode::Char('q'))), None, "asks first");
        assert_eq!(a.handle(key(KeyCode::Char('n'))), None, "back");
        for k in [
            KeyCode::Char('/'),
            KeyCode::Char('i'),
            KeyCode::Char('w'),
            KeyCode::Char('d'),
            KeyCode::Enter,
        ] {
            a.handle(key(k));
        }
        let s = screen(&mut a, 120, 30);
        assert!(
            s.contains("/usr/lib/iwd/iwd") && !s.contains("tcpdump"),
            "{s}"
        );
    }

    #[test]
    fn without_a_policy_q_leaves_unless_a_box_changed() {
        let learned = "[cut]\nsocket_families = [38]\n\n[[allow]]\nhook = \"socket_create\"\nfamily = 38\nexe = \"/usr/lib/iwd/iwd\"\nunit = \"iwd.service\"\n";
        let style = brand::Style {
            color: false,
            ..brand::Style::detect()
        };
        let r = Review::build(None, Some(learned), Vec::new(), std::path::Path::new("/x")).unwrap();
        let mut a = App::new(r.clone(), Context::default(), style);
        assert_eq!(
            a.handle(key(KeyCode::Char('q'))),
            Some(None),
            "nothing touched"
        );
        let mut a = App::new(r, Context::default(), style);
        a.handle(key(KeyCode::Down));
        a.handle(key(KeyCode::Char(' ')));
        assert_eq!(
            a.handle(key(KeyCode::Char('q'))),
            None,
            "a box changed: asks"
        );
    }

    #[test]
    fn narrow_terminals_stack_and_tiny_ones_say_so() {
        let mut a = app();
        let s = screen(&mut a, 70, 30);
        assert!(s.contains("allow rules") && s.contains("details"), "{s}");
        let s = screen(&mut a, 40, 10);
        assert!(s.contains("48x12"), "{s}");
    }
}

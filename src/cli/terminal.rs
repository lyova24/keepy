mod access;
mod actions;
mod fields;
mod keys;
mod manage;
mod moves;
mod nodes;
mod search;
mod secrets;
mod tags;
use super::{Client, Error};
use crossterm::{
    cursor,
    event::{
        self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEventKind,
        KeyModifiers,
    },
    execute,
    terminal::{self, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen},
};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::HashSet,
    io::{self, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

#[derive(Default)]
struct FrameCache {
    size: (u16, u16),
    bytes: Zeroizing<Vec<u8>>,
}
thread_local! {
    static FRAME:RefCell<FrameCache>=RefCell::new(FrameCache::default());
    static NOTICE:RefCell<Option<(String, Instant)>>=const { RefCell::new(None) };
}
fn notice(text: &str) {
    NOTICE.with(|value| *value.borrow_mut() = Some((text.into(), Instant::now())));
}
struct Terminal {
    stop: Arc<AtomicBool>,
    signals: RefCell<Vec<signal_hook::SigId>>,
    paste: RefCell<Option<Zeroizing<String>>>,
    alternate_screen: bool,
}
impl Terminal {
    fn enter() -> Result<Self, Error> {
        Self::raw(true)
    }
    fn raw(alternate_screen: bool) -> Result<Self, Error> {
        let guard = Self {
            stop: Arc::new(AtomicBool::new(false)),
            signals: RefCell::new(Vec::new()),
            paste: RefCell::new(None),
            alternate_screen,
        };
        #[cfg(unix)]
        for signal in [
            signal_hook::consts::SIGINT,
            signal_hook::consts::SIGTERM,
            signal_hook::consts::SIGHUP,
        ] {
            guard
                .signals
                .borrow_mut()
                .push(signal_hook::flag::register(signal, guard.stop.clone())?);
        }
        terminal::enable_raw_mode()?;
        if alternate_screen {
            execute!(
                io::stdout(),
                EnterAlternateScreen,
                cursor::Hide,
                EnableBracketedPaste
            )?;
        }
        Ok(guard)
    }
    fn process(&self, program: &str, args: &[String]) -> io::Result<std::process::ExitStatus> {
        struct Resume;
        impl Drop for Resume {
            fn drop(&mut self) {
                let _ = terminal::enable_raw_mode();
                let _ = execute!(
                    io::stdout(),
                    EnterAlternateScreen,
                    cursor::Hide,
                    EnableBracketedPaste
                );
                FRAME.with(|frame| frame.borrow_mut().bytes.zeroize());
            }
        }
        let _resume = Resume;
        self.paste.borrow_mut().take();
        execute!(
            io::stdout(),
            cursor::Show,
            DisableBracketedPaste,
            LeaveAlternateScreen
        )?;
        terminal::disable_raw_mode()?;
        std::process::Command::new(program).args(args).status()
    }
    fn key(&self) -> Result<KeyCode, Error> {
        loop {
            if self.stop.load(Ordering::Relaxed) {
                return Ok(KeyCode::Char('\u{3}'));
            }
            if event::poll(Duration::from_millis(100))? {
                let event = event::read()?;
                if let Event::Paste(text) = event {
                    self.paste.replace(Some(Zeroizing::new(text)));
                    return Ok(KeyCode::F(24));
                }
                if let Event::Key(key) = event {
                    if key.kind == KeyEventKind::Release {
                        continue;
                    }
                    if key.modifiers.contains(KeyModifiers::CONTROL)
                        && key.code == KeyCode::Char('c')
                    {
                        self.stop.store(true, Ordering::Relaxed);
                        return Ok(KeyCode::Char('\u{3}'));
                    }
                    if key.modifiers.contains(KeyModifiers::CONTROL) {
                        match key.code {
                            KeyCode::Char('n') => return Ok(KeyCode::Char('\n')),
                            KeyCode::Char('u') => return Ok(KeyCode::Char('\u{15}')),
                            _ => {}
                        }
                    }
                    return Ok(key.code);
                }
                return Ok(KeyCode::Null);
            }
            return Ok(KeyCode::Null);
        }
    }
}
impl Drop for Terminal {
    fn drop(&mut self) {
        FRAME.with(|frame| frame.borrow_mut().bytes.zeroize());
        if self.alternate_screen {
            let _ = execute!(
                io::stdout(),
                cursor::Show,
                DisableBracketedPaste,
                LeaveAlternateScreen
            );
        }
        let _ = terminal::disable_raw_mode();
        for signal in self.signals.get_mut().drain(..) {
            signal_hook::low_level::unregister(signal);
        }
    }
}

pub(super) struct RunCancellation {
    stop: Arc<AtomicBool>,
    signals: Vec<signal_hook::SigId>,
}

impl RunCancellation {
    pub(super) fn check(&self) -> Result<(), Error> {
        if self.stop.load(Ordering::Relaxed) {
            return Err(run_cancelled());
        }
        Ok(())
    }
}

impl Drop for RunCancellation {
    fn drop(&mut self) {
        for signal in self.signals.drain(..) {
            signal_hook::low_level::unregister(signal);
        }
    }
}

fn run_cancelled() -> Error {
    Error::new("run_cancelled", "Password authorization cancelled.", 130)
}

pub(super) fn prompt_run_password() -> Result<(Zeroizing<String>, RunCancellation), Error> {
    let terminal = Terminal::raw(false)?;
    let mut prompt = io::stderr().lock();
    prompt.write_all(b"Keepy master password (input hidden, Esc cancels): ")?;
    prompt.flush()?;
    let result = (|| {
        let mut password = Input::new("password", "Master password", true, "");
        let mut position = 0;
        loop {
            match terminal.key()? {
                KeyCode::Enter => return Ok(password.value),
                KeyCode::Esc | KeyCode::Char('\u{3}' | '\u{4}') => {
                    return Err(run_cancelled());
                }
                key => {
                    password.edit(key, &mut position);
                }
            }
        }
    })();
    let _ = prompt.write_all(b"\r\n");
    let password = result?;
    // Restore the terminal now while retaining its signal handlers until launch.
    let cancellation = RunCancellation {
        stop: terminal.stop.clone(),
        signals: terminal.signals.take(),
    };
    Ok((password, cancellation))
}

fn safe(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}
fn draw(title: &str, lines: &[String], selected: usize, footer: &str) -> Result<(), Error> {
    let size = terminal::size()?;
    let (width, height) = size;
    let width = usize::from(width).saturating_sub(2).max(1);
    let height = usize::from(height).saturating_sub(5).max(1);
    let start = selected.saturating_sub(height - 1);
    let mut bytes = Zeroizing::new(Vec::new());
    let out = &mut *bytes;
    execute!(out, cursor::MoveTo(0, 0), Clear(ClearType::All))?;
    write!(
        out,
        "{}\r\n\r\n",
        safe(title).chars().take(width).collect::<String>()
    )?;
    for (i, line) in lines.iter().enumerate().skip(start).take(height) {
        let prefix = if i == selected { "> " } else { "  " };
        write!(
            out,
            "{prefix}{}\r\n",
            safe(line)
                .chars()
                .take(width.saturating_sub(2))
                .collect::<String>()
        )?;
    }
    execute!(
        out,
        cursor::MoveTo(0, height.saturating_add(3).try_into().unwrap_or(u16::MAX))
    )?;
    let footer = safe(footer).chars().take(width * 2).collect::<Vec<_>>();
    for (line, chunk) in footer.chunks(width).enumerate() {
        if line > 0 {
            write!(out, "\r\n")?;
        }
        write!(out, "{}", chunk.iter().collect::<String>())?;
    }
    let changed = FRAME.with(|frame| {
        let mut frame = frame.borrow_mut();
        if frame.size == size && frame.bytes.as_slice() == bytes.as_slice() {
            return false;
        }
        frame.size = size;
        frame.bytes.zeroize();
        frame.bytes.extend_from_slice(&bytes);
        true
    });
    if changed {
        let mut output = io::stdout().lock();
        output.write_all(&bytes)?;
        output.flush()?;
    }
    Ok(())
}
fn menu(term: &Terminal, title: &str, items: &[String]) -> Result<Option<usize>, Error> {
    menu_selected(term, title, items, 0)
}
fn menu_selected(
    term: &Terminal,
    title: &str,
    items: &[String],
    selected: usize,
) -> Result<Option<usize>, Error> {
    menu_guard(term, title, items, selected, None)
}
fn menu_guard(
    term: &Terminal,
    title: &str,
    items: &[String],
    selected: usize,
    client: Option<&mut Client>,
) -> Result<Option<usize>, Error> {
    menu_client(term, title, items, selected, client, true)
}
fn menu_client(
    term: &Terminal,
    title: &str,
    items: &[String],
    mut selected: usize,
    mut client: Option<&mut Client>,
    require_authorization: bool,
) -> Result<Option<usize>, Error> {
    let mut checked = Instant::now();
    loop {
        if checked.elapsed() >= Duration::from_millis(500) {
            if let Some(client) = client.as_mut()
                && client.request("status", json!({}))?["authorized"] != true
                && require_authorization
            {
                return Err(Error::new("locked", "Session expired; unlock again.", 3));
            }
            checked = Instant::now();
        }

        draw(
            title,
            items,
            selected,
            "↑↓ select · Enter open · Esc back · Ctrl-C exit",
        )?;
        let key = term.key()?;
        if key != KeyCode::Null
            && let Some(client) = client.as_mut()
        {
            client.record_activity()?;
        }
        match key {
            KeyCode::Up => selected = selected.saturating_sub(1),
            KeyCode::Down => selected = (selected + 1).min(items.len().saturating_sub(1)),
            KeyCode::Home => selected = 0,
            KeyCode::End => selected = items.len().saturating_sub(1),
            KeyCode::PageUp => selected = selected.saturating_sub(15),
            KeyCode::PageDown => selected = (selected + 15).min(items.len().saturating_sub(1)),
            KeyCode::Enter | KeyCode::Right => return Ok(Some(selected)),
            KeyCode::Esc | KeyCode::Left | KeyCode::Char('\u{3}') => return Ok(None),
            _ => {}
        }
    }
}
fn message(term: &Terminal, title: &str, text: &str) -> Result<(), Error> {
    let mut scroll = 0;
    loop {
        let width = usize::from(terminal::size()?.0).saturating_sub(4).max(1);
        let lines = Zeroizing::new(
            text.lines()
                .flat_map(|line| {
                    let chars: Vec<_> = safe(line).chars().collect();
                    if chars.is_empty() {
                        vec![String::new()]
                    } else {
                        chars
                            .chunks(width)
                            .map(|part| part.iter().collect::<String>())
                            .collect()
                    }
                })
                .collect::<Vec<_>>(),
        );
        scroll = scroll.min(lines.len().saturating_sub(1));
        draw(title, &lines, scroll, "↑↓ scroll · Enter/Esc back")?;
        match term.key()? {
            KeyCode::Up => scroll = scroll.saturating_sub(1),
            KeyCode::Down => scroll = (scroll + 1).min(lines.len().saturating_sub(1)),
            KeyCode::Enter | KeyCode::Esc | KeyCode::Left | KeyCode::Char('\u{3}') => return Ok(()),
            _ => {}
        }
    }
}

struct Input<'a> {
    key: &'a str,
    label: &'a str,
    secret: bool,
    value: Zeroizing<String>,
    choices: &'static [&'static str],
    multiline: bool,
}
impl<'a> Input<'a> {
    fn new(key: &'a str, label: &'a str, secret: bool, value: &str) -> Self {
        Self {
            key,
            label,
            secret,
            value: Zeroizing::new(value.to_owned()),
            choices: &[],
            multiline: false,
        }
    }
}
impl<'a> Input<'a> {
    fn choice(key: &'a str, label: &'a str, choices: &'static [&'static str], value: &str) -> Self {
        let mut input = Self::new(key, label, false, value);
        input.choices = choices;
        input
    }
    fn multiline(mut self) -> Self {
        self.multiline = true;
        self
    }
}
impl Input<'_> {
    fn display(&self, active: bool, position: usize, width: usize) -> String {
        let label = self
            .label
            .chars()
            .take((width / 2).max(1))
            .collect::<String>();
        let prefix = format!("{label}: ");
        let space = width.saturating_sub(prefix.chars().count()).max(2);
        if !self.choices.is_empty() {
            return format!(
                "{prefix}{}{}{}",
                if active { "‹ " } else { "" },
                self.value.as_str(),
                if active { " ›" } else { "" }
            );
        }
        let mut chars = Zeroizing::new(
            self.value
                .chars()
                .map(|ch| {
                    if self.secret {
                        '*'
                    } else {
                        match ch {
                            '\n' => '↵',
                            '\r' => '␍',
                            '\t' => '⇥',
                            ch if ch.is_control() => ' ',
                            _ => ch,
                        }
                    }
                })
                .collect::<Vec<_>>(),
        );
        let cursor = if active {
            self.value
                .get(..position)
                .unwrap_or_default()
                .chars()
                .count()
        } else {
            chars.len()
        };
        if active {
            let insertion = cursor.min(chars.len());
            chars.insert(insertion, '│');
        }
        let start = cursor.saturating_sub(space.saturating_sub(2));
        format!(
            "{prefix}{}{}",
            if start > 0 { "…" } else { "" },
            chars
                .iter()
                .skip(start)
                .take(if start > 0 { space - 1 } else { space })
                .collect::<String>()
        )
    }
    fn edit(&mut self, key: KeyCode, position: &mut usize) -> bool {
        if !self.choices.is_empty() {
            let index = self
                .choices
                .iter()
                .position(|s| *s == self.value.as_str())
                .unwrap_or(0);
            let next = match key {
                KeyCode::Left => (index + self.choices.len() - 1) % self.choices.len(),
                KeyCode::Right | KeyCode::Char(' ') => (index + 1) % self.choices.len(),
                _ => return false,
            };
            self.value.clear();
            self.value.push_str(self.choices[next]);
            *position = self.value.len();
            return true;
        }
        if key == KeyCode::Char('\u{15}') {
            zeroize::Zeroize::zeroize(&mut *self.value);
            *position = 0;
            return true;
        }
        let start = self.value[..*position]
            .char_indices()
            .last()
            .map_or(0, |(i, _)| i);
        match key {
            KeyCode::Left => *position = start,
            KeyCode::Right => {
                *position += self.value[*position..]
                    .chars()
                    .next()
                    .map_or(0, char::len_utf8);
            }
            KeyCode::Home => *position = 0,
            KeyCode::End => *position = self.value.len(),
            KeyCode::Backspace if *position > 0 => {
                self.value.replace_range(start..*position, "");
                *position = start;
                return true;
            }
            KeyCode::Delete => {
                if let Some(ch) = self.value[*position..].chars().next() {
                    self.value
                        .replace_range(*position..*position + ch.len_utf8(), "");
                    return true;
                }
            }
            KeyCode::Char(ch)
                if (!ch.is_control() || self.multiline && ch == '\n')
                    && self.value.len() < super::MAX_REQUEST =>
            {
                self.value.insert(*position, ch);
                *position += ch.len_utf8();
                return true;
            }
            _ => {}
        }
        false
    }
}

fn paste_into(
    field: &mut Input<'_>,
    position: &mut usize,
    paste: &str,
) -> Result<bool, &'static str> {
    if !field.choices.is_empty() {
        return Ok(false);
    }
    if paste
        .chars()
        .any(|c| c.is_control() && !(field.multiline && ['\n', '\r', '\t'].contains(&c)))
        || field.value.len() + paste.len() > super::MAX_REQUEST
    {
        return Err(
            "Paste rejected: control characters or input limit. Use a multiline Text field.",
        );
    }
    field.value.insert_str(*position, paste);
    *position += paste.len();
    Ok(true)
}
fn form(term: &Terminal, title: &str, fields: Vec<Input<'_>>) -> Result<Option<Value>, Error> {
    form_guard(term, title, fields, None)
}
fn form_guard(
    term: &Terminal,
    title: &str,
    mut fields: Vec<Input<'_>>,
    mut client: Option<&mut Client>,
) -> Result<Option<Value>, Error> {
    let mut checked = Instant::now();
    let mut notice = String::new();
    let mut selected = 0;
    let mut dirty = false;
    let mut position = fields.first().map_or(0, |f| f.value.len());
    loop {
        if checked.elapsed() >= Duration::from_millis(500) {
            if let Some(client) = client.as_mut()
                && client.request("status", json!({}))?["authorized"] != true
            {
                return Err(Error::new(
                    "locked",
                    "Session expired; unsaved field values were cleared.",
                    3,
                ));
            }
            checked = Instant::now();
        }

        let width = usize::from(terminal::size()?.0).saturating_sub(4).max(1);
        let mut lines: Vec<_> = fields
            .iter()
            .enumerate()
            .map(|(index, field)| field.display(index == selected, position, width))
            .collect();
        lines.push(form_action(title).into());
        lines.push("Cancel".into());
        draw(
            title,
            &lines,
            selected,
            if notice.is_empty() {
                "Enter confirm/next · Tab/↑↓ move · ←→ edit · Ctrl-N newline · Esc cancel"
            } else {
                &notice
            },
        )?;
        let key = term.key()?;
        if key != KeyCode::Null
            && let Some(client) = client.as_mut()
        {
            client.record_activity()?;
        }
        match key {
            KeyCode::F(24) => {
                if let Some(paste) = term.paste.borrow_mut().take()
                    && let Some(field) = fields.get_mut(selected)
                {
                    match paste_into(field, &mut position, &paste) {
                        Ok(changed) => {
                            dirty |= changed;
                            notice.clear();
                        }
                        Err(error) => error.clone_into(&mut notice),
                    }
                }
            }
            KeyCode::Tab | KeyCode::Down => {
                selected = (selected + 1) % (fields.len() + 2);
                position = fields.get(selected).map_or(0, |f| f.value.len());
            }
            KeyCode::BackTab | KeyCode::Up => {
                selected = (selected + fields.len() + 1) % (fields.len() + 2);
                position = fields.get(selected).map_or(0, |f| f.value.len());
            }
            KeyCode::Enter if selected == fields.len() || selected + 1 == fields.len() => {
                return Ok(Some(Value::Object(
                    fields
                        .iter()
                        .map(|f| (f.key.to_owned(), json!(f.value.as_str())))
                        .collect(),
                )));
            }
            KeyCode::Enter if selected < fields.len() => {
                selected += 1;
                position = fields.get(selected).map_or(0, |f| f.value.len());
            }
            key @ (KeyCode::Esc | KeyCode::Char('\u{3}') | KeyCode::Enter) => {
                if key == KeyCode::Char('\u{3}')
                    || !dirty
                    || title == "Unlock vault"
                    || menu(
                        term,
                        "Discard unsaved changes?",
                        &["Keep editing".into(), "Discard".into()],
                    )? == Some(1)
                {
                    return Ok(None);
                }
            }
            key => {
                if let Some(field) = fields.get_mut(selected) {
                    dirty |= field.edit(key, &mut position);
                }
            }
        }
    }
}
fn form_action(title: &str) -> &str {
    if title == "Unlock vault" {
        "Unlock"
    } else if title.starts_with("Connect SSH") {
        "Connect"
    } else if title.starts_with("Create") || title.starts_with("New ") {
        "Create"
    } else if title.starts_with("Import") {
        "Import"
    } else {
        "Confirm"
    }
}
fn show_result(term: &Terminal, result: Result<Value, Error>) -> Result<(), Error> {
    match result {
        Ok(value) => {
            drop(super::Sensitive(value));
            notice("Completed");
            Ok(())
        }
        Err(e) => message(term, "Cannot complete operation", &e.message),
    }
}
fn show_details(term: &Terminal, result: Result<Value, Error>) -> Result<(), Error> {
    match result {
        Ok(value) => {
            let value = super::Sensitive(value);
            let text = Zeroizing::new(serde_json::to_string_pretty(&value.0).unwrap_or_default());
            message(term, "Details", &text)
        }
        Err(e) => message(term, "Cannot show details", &e.message),
    }
}
fn unlock(term: &Terminal, client: &mut Client) -> Result<(), Error> {
    let vaults = client.request("vault_list", json!({}))?;
    let list = vaults.as_array().ok_or_else(Error::invalid)?;
    if list.is_empty() {
        return message(
            term,
            "No vaults",
            "Use Create vault to make your first vault.",
        );
    }
    let labels: Vec<_> = list
        .iter()
        .map(|v| {
            format!(
                "{} ({})",
                v["name"].as_str().unwrap_or_default(),
                v["id"].as_str().unwrap_or_default()
            )
        })
        .collect();
    let selection = if list.len() == 1 {
        Some(0)
    } else {
        menu(
            term,
            "Select a vault — password required in this client",
            &labels,
        )?
    };
    if let Some(index) = selection {
        let id = &list[index]["id"];
        client.request("vault_select", json!({"vault_id":id}))?;
        if let Some(mut params) = form(
            term,
            "Unlock vault",
            vec![Input::new("password", "Master password", true, "")],
        )? {
            params["vault_id"] = id.clone();
            client.request("vault_unlock", params)?;
            browse(term, client)?;
        }
    }
    Ok(())
}
fn browse(term: &Terminal, client: &mut Client) -> Result<(), Error> {
    let mut selected = client.selected_node;
    let mut expanded = HashSet::new();
    let mut rows: Vec<Value> = Vec::new();
    let mut refreshed = Instant::now();
    let mut saved = None;
    let mut shown = Zeroizing::new(String::new());
    loop {
        if rows.is_empty() || refreshed.elapsed() >= Duration::from_millis(500) {
            rows = search::refresh(
                client,
                &mut selected,
                &mut expanded,
                &mut saved,
                &mut shown,
                rows.is_empty(),
            )?;
            refreshed = Instant::now();
        }
        let visible = visible_rows(&rows, &expanded);
        if visible.is_empty() {
            return message(term, "Empty vault", "No visible items.");
        }
        let index = visible
            .iter()
            .position(|row| {
                row["id"]
                    .as_str()
                    .and_then(|s| uuid::Uuid::parse_str(s).ok())
                    == selected
            })
            .unwrap_or(0);
        selected = visible[index]["id"]
            .as_str()
            .and_then(|s| uuid::Uuid::parse_str(s).ok());
        client.selected_node = selected;
        draw_tree(client, &rows, &visible, index, &expanded)?;
        let id = visible[index]["id"].as_str().unwrap_or_default().to_owned();
        let mut key = term.key()?;
        if key == KeyCode::Char(' ') {
            key = actions::choose(term, client, visible[index])?.unwrap_or(KeyCode::Null);
        }
        if key != KeyCode::Null {
            client.record_activity()?;
        }
        if navigate(key, &visible, index, &mut selected, &mut expanded) {
            continue;
        }
        match key {
            KeyCode::Enter => {
                if visible[index]["type"] == "field" {
                    if let Err(error) = actions::primary(term, client, visible[index]) {
                        message(term, "Cannot complete action", &error.message)?;
                    }
                } else if !expanded.remove(&id) {
                    expanded.insert(id);
                }
            }
            KeyCode::Char('/') => {
                if search::edit(term, client)? {
                    rows.clear();
                }
            }
            KeyCode::Char('c') if !client.query.is_empty() || !client.tag_filters.is_empty() => {
                client.query.zeroize();
                client.tag_filters.clear();
                rows.clear();
            }
            KeyCode::Char('i') => show_details(term, client.request("get", json!({"id":id})))?,
            KeyCode::Char('?') => message(
                term,
                "Keyboard help",
                "↑↓ select · ←→ expand/collapse\nEnter: Text/Secret → copy; URL → browser; SSH → connect\nSpace: actions menu · y: copy · v: reveal for manual copying\n/: search · c: clear filter · i: reference details\ng: create folder · n: create entry · a: add field · e: edit\nr: rename · m: move/reorder · Delete: delete\nt: tags · f: tag filter · N: tag names\nEsc: main menu · Ctrl-C: exit",
            )?,
            KeyCode::Esc | KeyCode::Char('\u{3}') => return Ok(()),
            key => {
                let result = edit_action(term, client, &rows, visible[index], key, &mut expanded);
                match result {
                    Ok(true) => {
                        selected = client.selected_node;
                        rows.clear();
                    }
                    Err(e) => message(term, "Cannot change vault", &e.message)?,
                    _ => {}
                }
            }
        }
    }
}
fn navigate(
    key: KeyCode,
    visible: &[&Value],
    index: usize,
    selected: &mut Option<uuid::Uuid>,
    expanded: &mut HashSet<String>,
) -> bool {
    let id = visible[index]["id"].as_str().unwrap_or_default().to_owned();
    match key {
        KeyCode::Down => {
            *selected = visible[(index + 1).min(visible.len() - 1)]["id"]
                .as_str()
                .and_then(|s| uuid::Uuid::parse_str(s).ok());
        }
        KeyCode::Up => {
            *selected = visible[index.saturating_sub(1)]["id"]
                .as_str()
                .and_then(|s| uuid::Uuid::parse_str(s).ok());
        }
        KeyCode::Right if visible[index]["child_count"].as_u64().unwrap_or(0) > 0 => {
            if !expanded.insert(id) && index + 1 < visible.len() {
                *selected = visible[index + 1]["id"]
                    .as_str()
                    .and_then(|s| uuid::Uuid::parse_str(s).ok());
            }
        }
        KeyCode::Left => {
            if visible[index]["child_count"].as_u64().unwrap_or(0) == 0 || !expanded.remove(&id) {
                *selected = visible[index]["parent_id"]
                    .as_str()
                    .and_then(|s| uuid::Uuid::parse_str(s).ok());
            }
        }
        _ => return false,
    }
    true
}
fn draw_tree(
    client: &Client,
    rows: &[Value],
    visible: &[&Value],
    index: usize,
    expanded: &HashSet<String>,
) -> Result<(), Error> {
    let lines = tree_lines(visible, expanded);
    let path = visible[index]["path"]
        .as_array()
        .map_or(String::new(), |p| {
            p.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" / ")
        });
    draw(
        &format!(
            "{} — {}",
            if rows.first().is_some_and(|r| r["no_matches"] == true) {
                "No matches"
            } else if client.query.is_empty() && client.tag_filters.is_empty() {
                "Vault"
            } else {
                "Filtered vault"
            },
            path
        ),
        &lines,
        index,
        &browse_footer(visible[index]),
    )
}
fn browse_footer(row: &Value) -> String {
    let action = match row["kind"].as_str() {
        Some("url") => "Enter open URL",
        Some("ssh") => "Enter connect SSH",
        Some(_) => "Enter copy · v reveal",
        None => "Enter expand/collapse",
    };
    let status = NOTICE.with(|value| {
        value
            .borrow()
            .as_ref()
            .filter(|(_, time)| time.elapsed() < Duration::from_secs(3))
            .map(|(text, _)| format!("{text} · "))
            .unwrap_or_default()
    });
    format!("{status}{action} · Space actions · ? help · / search · Esc menu")
}
fn edit_action(
    term: &Terminal,
    client: &mut Client,
    rows: &[Value],
    row: &Value,
    key: KeyCode,
    expanded: &mut HashSet<String>,
) -> Result<bool, Error> {
    if key == KeyCode::Char('s') {
        return actions::ssh(term, client, row);
    }
    if key == KeyCode::Char('o') {
        return actions::url(term, client, row);
    }
    if key == KeyCode::Char('y') {
        return actions::copy(term, client, row);
    }
    if matches!(key, KeyCode::Char('t' | 'f' | 'N')) {
        return tags::action(term, client, row, key);
    }
    if key == KeyCode::Char('v') {
        return secrets::reveal(term, client, row);
    }
    if key == KeyCode::Char('m') && (!client.query.is_empty() || !client.tag_filters.is_empty()) {
        return Err(Error::new(
            "filtered_move",
            "Clear search before moving or reordering items.",
            2,
        ));
    }
    if key == KeyCode::Char('m') {
        return moves::action(term, client, rows, row, expanded);
    }
    if matches!(key, KeyCode::Char('a' | 'e'))
        || matches!(key, KeyCode::Delete | KeyCode::Backspace) && row["type"] == "field"
    {
        fields::action(term, client, row, key, expanded)
    } else {
        nodes::action(term, client, rows, row, key, expanded)
    }
}
fn tree_lines(visible: &[&Value], expanded: &HashSet<String>) -> Vec<String> {
    visible
        .iter()
        .map(|row| {
            let id = row["id"].as_str().unwrap_or_default();
            let marker = if row["child_count"].as_u64().unwrap_or(0) == 0 {
                "·"
            } else if expanded.contains(id) {
                "▾"
            } else {
                "▸"
            };
            let name = row
                .get("name")
                .or_else(|| row.get("label"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            format!(
                "{}{} {}{}{}",
                "  ".repeat(usize::try_from(row["depth"].as_u64().unwrap_or(0)).unwrap_or(0)),
                marker,
                name,
                if row["masked"] == true {
                    " [masked]"
                } else {
                    ""
                },
                row["tag_labels"]
                    .as_array()
                    .filter(|a| !a.is_empty())
                    .map_or(String::new(), |a| format!(
                        " [{}]",
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ))
            )
        })
        .collect()
}
fn visible_rows<'a>(rows: &'a [Value], expanded: &HashSet<String>) -> Vec<&'a Value> {
    let mut visible = HashSet::new();
    rows.iter()
        .filter(|row| {
            let parent = row["parent_id"].as_str();
            let show = parent.is_none_or(|p| expanded.contains(p) && visible.contains(p));
            if show && let Some(id) = row["id"].as_str() {
                visible.insert(id.to_owned());
            }
            show
        })
        .collect()
}
pub(super) fn run(client: &mut Client) -> Result<(), Error> {
    let term = Terminal::enter()?;
    if !client
        .request("vault_list", json!({}))?
        .as_array()
        .is_none_or(Vec::is_empty)
        && let Err(error) = unlock(&term, client)
    {
        message(&term, "Cannot unlock", &error.message)?;
    }
    while let Some(choice) = menu_client(
        &term,
        "Keepy CLI",
        &[
            "Unlock / select vault".into(),
            "Create vault".into(),
            "Lock current vault".into(),
            "Browse vault".into(),
            "Session status".into(),
            "Help / agent protocol".into(),
            "SSH keys".into(),
            "Import YAML".into(),
            "Vault management".into(),
            "Preferences".into(),
            "Agent access".into(),
            "Reusable agent grants".into(),
            "Quit".into(),
        ],
        0,
        Some(client),
        false,
    )? {
        match choice {
            0 => {
                if let Err(e) = unlock(&term, client) {
                    message(&term, "Cannot unlock", &e.message)?;
                }
            }
            1 => {
                if let Some(params) = form(
                    &term,
                    "Create vault",
                    vec![
                        Input::new("name", "Vault name", false, ""),
                        Input::new("password", "Master password", true, ""),
                        Input::new("confirmation", "Confirm password", true, ""),
                    ],
                )? {
                    match client.request("vault_create", params) {
                        Ok(_) => browse(&term, client)?,
                        Err(error) => message(&term, "Cannot create vault", &error.message)?,
                    }
                }
            }
            2 => show_result(&term, client.request("vault_lock", json!({})))?,
            3 => {
                if let Err(e) = browse(&term, client) {
                    message(&term, "Cannot browse", &e.message)?;
                }
            }
            4 => show_details(&term, client.request("status", json!({})))?,
            5 => message(
                &term,
                "Keepy help",
                "Unlock a vault to browse folders, entries and fields.\nEnter copies text/passwords, opens URLs or connects SSH.\nSpace opens available actions; ? shows keyboard help.\nAgents use keepy-cli session with versioned JSON requests.\nSee docs/CLI.md for the machine interface.",
            )?,
            6 => {
                if let Err(error) = keys::manage(&term, client) {
                    message(&term, "Cannot open SSH keys", &error.message)?;
                }
            }
            7 => {
                if let Err(error) = actions::import(&term, client) {
                    message(&term, "Cannot import YAML", &error.message)?;
                }
            }
            8 => {
                if let Err(error) = manage::vault(&term, client) {
                    message(&term, "Cannot manage vault", &error.message)?;
                }
            }
            9 => {
                if let Err(error) = manage::preferences(&term, client) {
                    message(&term, "Cannot change preferences", &error.message)?;
                }
            }
            10 => access::manage(&term, client)?,
            11 => access::reusable(&term, client)?,
            _ => break,
        }
    }
    Ok(())
}
pub(super) fn approve(client: &mut Client) -> Result<(), Error> {
    let term = Terminal::enter()?;
    access::manage(&term, client)
}

pub(super) fn grant(client: &mut Client) -> Result<(), Error> {
    let term = Terminal::enter()?;
    access::reusable(&term, client)
}

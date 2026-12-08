use std::{
    io::Stdout,
    path::Path,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use nexus_core::{Id, parse_id};
use ratatui::{
    Terminal,
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::Line,
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Tabs, Wrap},
};
use serde_json::Value;

use crate::control::{Request, call};

const TABS: [&str; 4] = ["Messages", "Peers and topology", "Groups", "Files"];

struct Screen;

impl Drop for Screen {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(
            std::io::stdout(),
            LeaveAlternateScreen,
            crossterm::cursor::Show
        );
    }
}

struct Composer {
    target: Id,
    group: bool,
    label: String,
    text: String,
}

struct App {
    snapshot: Value,
    tab: usize,
    selected: usize,
    conversation: Option<Id>,
    status: String,
    composer: Option<Composer>,
}

struct Row {
    text: String,
    target: Option<(Id, bool)>,
    invitation: Option<Id>,
    file: Option<Id>,
}

impl Row {
    fn plain(text: String) -> Self {
        Self {
            text,
            target: None,
            invitation: None,
            file: None,
        }
    }
}

fn clean(text: &str) -> String {
    text.chars()
        .map(|character| {
            if character.is_control()
                || matches!(character, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            {
                ' '
            } else {
                character
            }
        })
        .collect()
}

fn text(value: &Value, key: &str) -> String {
    clean(value[key].as_str().unwrap_or(""))
}

fn short(id: &str) -> &str {
    id.get(..12).unwrap_or(id)
}

fn list<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    value[key].as_array().into_iter().flatten()
}

fn panel<'a>(title: &'a str) -> Block<'a> {
    Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray))
}

impl App {
    fn name(&self, id: &str) -> String {
        for contact in list(&self.snapshot, "contacts") {
            if contact["id"].as_str() == Some(id) {
                let name = text(contact, "alias");
                if !name.is_empty() {
                    return format!("{name} {}", short(id));
                }
            }
        }
        for group in list(&self.snapshot, "groups") {
            if group["id"].as_str() == Some(id) {
                return text(group, "title");
            }
        }
        short(id).to_owned()
    }

    fn rows(&self) -> Vec<Row> {
        let mut rows = Vec::new();
        match self.tab {
            0 => {
                if self.conversation.is_none() {
                    for contact in list(&self.snapshot, "contacts") {
                        if !contact["fingerprint"].is_null()
                            && let Some(id) = contact["id"].as_str()
                        {
                            let mut row = Row::plain(format!("Direct  {}", self.name(id)));
                            row.target = parse_id(id).ok().map(|id| (id, false));
                            rows.push(row);
                        }
                    }
                    for group in list(&self.snapshot, "groups") {
                        if group["active"].as_bool() == Some(true)
                            && let Some(id) = group["id"].as_str()
                        {
                            let mut row = Row::plain(format!("Group   {}", self.name(id)));
                            row.target = parse_id(id).ok().map(|id| (id, true));
                            rows.push(row);
                        }
                    }
                }
                for message in list(&self.snapshot, "messages") {
                    let id = text(message, "conversation");
                    if self
                        .conversation
                        .is_some_and(|selected| parse_id(&id).ok() != Some(selected))
                    {
                        continue;
                    }
                    let state = text(message, "status");
                    let delivered = message["delivered"].as_u64().unwrap_or(0);
                    let total = message["recipients"].as_u64().unwrap_or(0);
                    let receipt = if total > 1 {
                        format!(" {delivered}/{total}")
                    } else {
                        String::new()
                    };
                    let mut row = Row::plain(format!(
                        "{}  [{}{}]  {}",
                        self.name(&id),
                        state,
                        receipt,
                        text(message, "text")
                    ));
                    row.target = parse_id(&id)
                        .ok()
                        .map(|id| (id, message["group"].as_bool().unwrap_or(false)));
                    rows.push(row);
                }
            }
            1 => {
                for neighbor in list(&self.snapshot, "topology") {
                    let id = clean(neighbor[0].as_str().unwrap_or(""));
                    let state = if neighbor[1].as_bool() == Some(true) {
                        "connected"
                    } else {
                        "offline"
                    };
                    let addresses = neighbor[2]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .map(clean)
                        .collect::<Vec<_>>()
                        .join("  ");
                    rows.push(Row::plain(format!(
                        "This node → {id}  {state}  {addresses}"
                    )));
                }
                for contact in list(&self.snapshot, "contacts") {
                    let id = text(contact, "id");
                    let fingerprint = text(contact, "fingerprint");
                    if !fingerprint.is_empty() {
                        rows.push(Row::plain(format!(
                            "Verified  {}  {}",
                            self.name(&id),
                            short(&fingerprint)
                        )));
                    }
                }
            }
            2 => {
                for invite in list(&self.snapshot, "invitations") {
                    let incoming = invite["incoming"].as_bool() == Some(true);
                    let accepted = invite["accepted"].as_bool() == Some(true);
                    let state = match (incoming, accepted) {
                        (true, true) => "accepted",
                        (true, false) => "incoming",
                        (false, _) => "outgoing",
                    };
                    let mut row = Row::plain(format!(
                        "Invitation {state}  {}  {}",
                        text(invite, "title"),
                        self.name(&text(invite, "peer"))
                    ));
                    if incoming && !accepted {
                        row.invitation = parse_id(&text(invite, "token")).ok();
                    }
                    rows.push(row);
                }
                for group in list(&self.snapshot, "groups") {
                    let state = if group["recovery_required"].as_bool() == Some(true) {
                        "recovery required"
                    } else if group["active"].as_bool() == Some(true) {
                        "active"
                    } else {
                        "inactive"
                    };
                    let members = group["members"].as_array().map_or(0, Vec::len);
                    let text = format!("{}  {state}  {members} members", text(group, "title"));
                    rows.push(Row::plain(text));
                }
            }
            _ => {
                for transfer in list(&self.snapshot, "transfers") {
                    let name = text(transfer, "name");
                    let state = text(transfer, "state");
                    let size = transfer["size"].as_u64().unwrap_or(0);
                    let chunks = transfer["chunks"].as_u64().unwrap_or(0);
                    let mut row = Row::plain(format!("{name}  {state}  {size} B  {chunks} chunks"));
                    if state == "offered" {
                        row.file = parse_id(&text(transfer, "id")).ok();
                    }
                    rows.push(row);
                }
            }
        }
        rows
    }
}

fn draw(terminal: &mut Terminal<CrosstermBackend<Stdout>>, app: &App, rows: &[Row]) -> Result<()> {
    terminal.draw(|frame| {
        let layout = Layout::default().direction(Direction::Vertical).constraints([
            Constraint::Length(3), Constraint::Min(3), Constraint::Length(if app.composer.is_some() { 5 } else { 3 }),
        ]).split(frame.area());
        let tabs = Tabs::new(TABS).select(app.tab).block(panel("Nexus"))
            .highlight_style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
        frame.render_widget(tabs, layout[0]);
        let label = app.conversation.map(|id| app.name(&hex::encode(id)))
            .filter(|_| app.tab == 0).unwrap_or_else(|| TABS[app.tab].into());
        let items = if rows.is_empty() {
            vec![ListItem::new("No entries")]
        } else {
            rows.iter().map(|row| ListItem::new(row.text.as_str())).collect()
        };
        let mut selected = ListState::default().with_selected((!rows.is_empty()).then_some(app.selected));
        let items = List::new(items).block(panel(&label))
            .highlight_symbol("› ").highlight_style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
        frame.render_stateful_widget(items, layout[1], &mut selected);
        let (title, body) = if let Some(composer) = &app.composer {
            let status = if app.status.is_empty() { String::new() } else { format!("  ·  {}", clean(&app.status)) };
            (format!("To {}  ·  Enter sends  ·  Esc cancels{status}", composer.label), clean(&composer.text))
        } else {
            ("Tab / Shift+Tab switch views  ·  ↑↓ select  ·  Enter open or accept  ·  n compose  ·  Esc back  ·  q quit".into(), clean(&app.status))
        };
        frame.render_widget(Paragraph::new(Line::from(body)).block(panel(&title)).wrap(Wrap { trim: true }), layout[2]);
    })?;
    Ok(())
}

pub async fn run(profile: &Path) -> Result<()> {
    let initial = call(profile, Request::Dashboard { conversation: None })
        .await
        .context("load Nexus dashboard")?;
    enable_raw_mode()?;
    let _screen = Screen;
    execute!(std::io::stdout(), EnterAlternateScreen)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(std::io::stdout()))?;
    let mut app = App {
        snapshot: initial,
        tab: 0,
        selected: 0,
        conversation: None,
        status: String::new(),
        composer: None,
    };
    let mut refreshed = Instant::now();
    let mut redraw = true;
    let mut rows = Vec::new();
    loop {
        if refreshed.elapsed() >= Duration::from_millis(500) {
            match call(
                profile,
                Request::Dashboard {
                    conversation: app.conversation,
                },
            )
            .await
            {
                Ok(snapshot) => app.snapshot = snapshot,
                Err(error) => {
                    app.status = error.to_string();
                }
            }
            refreshed = Instant::now();
            redraw = true;
        }
        if redraw {
            rows = app.rows();
            app.selected = app.selected.min(rows.len().saturating_sub(1));
            draw(&mut terminal, &app, &rows)?;
            redraw = false;
        }
        if !event::poll(Duration::ZERO)? {
            tokio::time::sleep(Duration::from_millis(60)).await;
            continue;
        }
        let key = match event::read()? {
            Event::Key(key) => key,
            Event::Resize(_, _) => {
                redraw = true;
                continue;
            }
            _ => continue,
        };
        if key.kind == KeyEventKind::Release {
            continue;
        }
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            break;
        }
        redraw = true;
        if let Some(composer) = &mut app.composer {
            match key.code {
                KeyCode::Esc => app.composer = None,
                KeyCode::Enter if !composer.text.trim().is_empty() => {
                    match call(
                        profile,
                        Request::Send {
                            target: composer.target,
                            group: composer.group,
                            text: composer.text.clone(),
                        },
                    )
                    .await
                    {
                        Ok(_) => {
                            app.status = "Message queued".into();
                            app.composer = None;
                        }
                        Err(error) => {
                            app.status = error.to_string();
                        }
                    }
                }
                KeyCode::Backspace => {
                    composer.text.pop();
                }
                KeyCode::Char(character)
                    if !character.is_control()
                        && !key.modifiers.contains(KeyModifiers::CONTROL)
                        && composer.text.len() + character.len_utf8() <= 16 * 1024 =>
                {
                    composer.text.push(character)
                }
                _ => {}
            }
            continue;
        }
        let selected = rows.get(app.selected);
        match key.code {
            KeyCode::Char('q') => break,
            KeyCode::Esc => {
                app.conversation = None;
                app.selected = 0;
            }
            KeyCode::Tab => {
                app.tab = (app.tab + 1) % TABS.len();
                app.selected = 0;
            }
            KeyCode::BackTab => {
                app.tab = (app.tab + TABS.len() - 1) % TABS.len();
                app.selected = 0;
            }
            KeyCode::Up => app.selected = app.selected.saturating_sub(1),
            KeyCode::Down => app.selected = (app.selected + 1).min(rows.len().saturating_sub(1)),
            KeyCode::Home => app.selected = 0,
            KeyCode::End => app.selected = rows.len().saturating_sub(1),
            KeyCode::Char('n') if app.tab == 0 => {
                let target = selected.and_then(|row| row.target).or_else(|| {
                    app.conversation.map(|id| {
                        let hex = hex::encode(id);
                        let group = list(&app.snapshot, "groups")
                            .any(|entry| entry["id"].as_str() == Some(&hex));
                        (id, group)
                    })
                });
                if let Some((target, group)) = target {
                    app.status.clear();
                    app.composer = Some(Composer {
                        target,
                        group,
                        label: app.name(&hex::encode(target)),
                        text: String::new(),
                    });
                }
            }
            KeyCode::Enter => {
                if let Some(row) = selected {
                    if let Some((target, _)) = row.target {
                        app.conversation = Some(target);
                        app.selected = 0;
                    } else {
                        let request = row
                            .invitation
                            .map(|token| Request::AcceptInvite { token })
                            .or_else(|| row.file.map(|id| Request::AcceptFile { id }));
                        if let Some(request) = request {
                            app.status = call(profile, request)
                                .await
                                .map_or_else(|error| error.to_string(), |_| "Accepted".into());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

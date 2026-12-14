//! Independent, functional standalone diagnostic workspace. Uses the same
//! terminal, catalogue, exact plan consent and backend as the CLI.
use super::{
    event, io, tui_widgets, workspace_columns, ActionItem, Actions, Constraint, CrosstermBackend,
    Event, Field, Form, Frame, IsTerminal, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, Layout,
    Modifier, Paragraph, Rect, RoutingPanel, Row, Style, Table, Terminal, TerminalGuard, TuiError,
    Wrap, ACCENT, ERROR, FOCUS, MUTED, SURFACE, TEXT, WARNING,
};
use crate::anti_dpi::{
    authority::Candidate,
    catalog::{Catalog, Overlay, MAX_JOB_DOMAINS, VERSION},
    diagnostic::{
        column_by_id, columns as diagnostic_columns, recommend_tcp, CellResult, CellStatus,
        DiagnosticPath, Plan, Protocol, Reason, Report, Stage,
    },
    Document,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::{Duration, Instant},
};

fn column_label(id: &str) -> &str {
    column_by_id(id).map_or(id, |column| column.short_label())
}

fn status(cell: Option<&CellResult>) -> &'static str {
    match cell {
        None => "—",
        Some(cell) if cell.stale => "устар.",
        Some(cell) => match cell.status {
            CellStatus::Available => "доступ",
            CellStatus::Redirect => "3xx",
            CellStatus::HttpError => "HTTP",
            CellStatus::Unavailable => "нет",
            CellStatus::DnsError => "DNS",
            CellStatus::SecurityError => "TLS",
            CellStatus::PolicyDenied => "запрет",
            CellStatus::Unsupported => "н/п",
            CellStatus::NotApplicable => "н/пр",
            CellStatus::NotChecked => "—",
            CellStatus::Cancelled => "отмена",
        },
    }
}

const SECTIONS: &[&str] = &["Подключение", "Сайты", "Диагностика", "Настройки"];
const CONNECTION: usize = 0;
const ROUTING: usize = 1;
const DIAGNOSTICS: usize = 2;
const SETTINGS: usize = 3;

fn yes(value: bool) -> &'static str {
    if value {
        "Разрешено"
    } else {
        "Запрещено"
    }
}

fn stage(value: Stage) -> &'static str {
    match value {
        Stage::Passed => "Пройдено",
        Stage::Failed => "Ошибка",
        Stage::NotRun => "Не выполнялось",
    }
}
fn reason(value: Reason) -> &'static str {
    match value {
        Reason::None => "Нет ошибки",
        Reason::MissingEndpointMetadata => "Нет сведений о поддержке протокола этим сервером",
        Reason::ConsentRequired => "Нужно отдельное разрешение STUN в настройках",
        Reason::Budget => "Исчерпан бюджет задания",
        Reason::Cancelled => "Отменено пользователем",
        Reason::ContextChanged => "Изменился контекст политики или сети",
        Reason::Dns(_) => "Ошибка защищённого DNS",
        Reason::Timeout => "Истёк срок ожидания",
        Reason::Network => "Сетевая ошибка",
        Reason::Tls => "Ошибка TLS или проверки безопасности",
        Reason::Protocol => "Некорректный ответ протокола",
        Reason::NoTransformation => "Фактическая модификация не подтверждена",
        Reason::ProtectiveDenial => "Защитный отказ политики",
        Reason::TunIngressUnavailable => {
            "Проверка реального захвата TUN недоступна; сетевые запросы не выполнялись"
        }
        Reason::TunCaptureUnconfirmed => "Ответ через собственный Wintun-поток не подтверждён",
        Reason::TunPolicyMismatch => "Запрошенная стратегия не разрешена действующей политикой TUN",
    }
}
fn status_long(value: CellStatus) -> &'static str {
    match value {
        CellStatus::Available => "Доступно (проверенный endpoint)",
        CellStatus::Redirect => "Перенаправление (цель не проверялась)",
        CellStatus::HttpError => "Ограничено / HTTP-ошибка",
        CellStatus::Unavailable => "Недоступно",
        CellStatus::DnsError => "Ошибка DNS",
        CellStatus::SecurityError => "Ошибка TLS / безопасности",
        CellStatus::PolicyDenied => "Запрещено политикой",
        CellStatus::Unsupported => "Не поддерживается",
        CellStatus::NotApplicable => "Неприменимо",
        CellStatus::NotChecked => "Не проверено",
        CellStatus::Cancelled => "Отменено",
    }
}
fn cell_explanation(cell: &CellResult) -> &'static str {
    if cell.stale {
        return "Условия изменились. Этот результат больше не актуален; нужна новая проверка.";
    }
    match cell.status {
        CellStatus::Available => {
            if cell.strategy_id == "direct" || cell.strategy_id.ends_with("_direct") {
                "Цель ответила напрямую. Для этой проверки Anti-DPI не требовался."
            } else {
                "Цель ответила при проверке стратегии. Это не гарантия обхода DPI."
            }
        }
        CellStatus::Redirect => "Цель перенаправила запрос. Новый адрес не проверялся.",
        CellStatus::HttpError => {
            "Сервер ответил ошибкой или ограничением; содержимое не подтверждено."
        }
        CellStatus::Unavailable => {
            "Ответ не получен или проверка завершилась ошибкой. Причина блокировки не доказана."
        }
        CellStatus::DnsError => {
            "Не удалось получить адрес сайта через защищённый DNS. Проверьте DNS и сеть."
        }
        CellStatus::SecurityError => {
            "Проверка безопасности не пройдена. Не отключайте проверку сертификатов."
        }
        CellStatus::PolicyDenied => {
            "Действующие правила или ограничения безопасности запретили проверку."
        }
        CellStatus::Unsupported => {
            "Этот способ пока недоступен. Проверка не доказывает недоступность сайта."
        }
        CellStatus::NotApplicable => "Этот способ не подходит для данной цели.",
        CellStatus::NotChecked => "Проверка не выполнена; вывод о доступности сделать нельзя.",
        CellStatus::Cancelled => "Проверка отменена; вывод о доступности сделать нельзя.",
    }
}

fn cell_color(cell: Option<&CellResult>) -> ratatui::style::Color {
    match cell {
        Some(c) if c.stale => MUTED,
        Some(c) => match c.status {
            CellStatus::Available => ACCENT,
            CellStatus::Redirect | CellStatus::HttpError => WARNING,
            CellStatus::Unavailable
            | CellStatus::DnsError
            | CellStatus::SecurityError
            | CellStatus::PolicyDenied => ERROR,
            _ => MUTED,
        },
        None => MUTED,
    }
}

// Production selections are independent of diagnostic selections and overlay.
struct SitePicker {
    initial: BTreeSet<String>,
    selected: BTreeSet<String>,
    custom: BTreeSet<String>,
    filter: String,
    input: Option<(bool, String)>,
    row: usize,
}

impl SitePicker {
    fn new(doc: &Document) -> Self {
        let initial: BTreeSet<_> = Draft::simple_rule_indices(doc)
            .into_iter()
            .flat_map(|i| doc.anti_dpi.rules[i].domains.iter())
            .filter_map(|s| s.strip_prefix("full:").map(str::to_owned))
            .collect();
        Self {
            selected: initial.clone(),
            custom: initial.clone(),
            initial,
            filter: String::new(),
            input: None,
            row: 0,
        }
    }

    fn rows(&self, catalogue: &Catalog) -> Vec<(String, String)> {
        let mut rows: BTreeMap<String, String> = self
            .custom
            .iter()
            .map(|h| (h.clone(), "Свой сайт".into()))
            .collect();
        for entry in catalogue.entries() {
            rows.insert(
                entry.hostname.clone(),
                entry
                    .provenance
                    .as_ref()
                    .map_or_else(|| "Свой сайт".into(), |p| p.service.to_string()),
            );
        }
        let mut rows: Vec<_> = rows
            .into_iter()
            .filter(|(h, service)| {
                h.contains(&self.filter) || service.to_lowercase().contains(&self.filter)
            })
            .collect();
        rows.sort_by(|a, b| {
            (!self.initial.contains(&a.0), &a.1, &a.0).cmp(&(
                !self.initial.contains(&b.0),
                &b.1,
                &b.0,
            ))
        });
        rows
    }

    fn render(&self, catalogue: &Catalog, frame: &mut Frame<'_>, area: Rect) {
        let parts = Layout::vertical([
            Constraint::Length(3),
            Constraint::Min(2),
            Constraint::Length(2),
        ])
        .split(area);
        let dirty = self.initial != self.selected;
        let header = format!(
            "Сайты Anti-DPI · выбрано {}{}\nПоиск: {}",
            self.selected.len(),
            if dirty {
                " · есть изменения"
            } else {
                ""
            },
            if self.filter.is_empty() {
                "все"
            } else {
                &self.filter
            }
        );
        frame.render_widget(
            Paragraph::new(header)
                .style(Style::default().fg(TEXT))
                .wrap(Wrap { trim: true }),
            parts[0],
        );
        let rows = self.rows(catalogue);
        let height = usize::from(parts[1].height.saturating_sub(1)).max(1);
        let row = self.row.min(rows.len().saturating_sub(1));
        let offset = row.saturating_sub(height.saturating_sub(1));
        let data = rows
            .iter()
            .enumerate()
            .skip(offset)
            .take(height)
            .map(|(i, (host, service))| {
                Row::new(vec![
                    if self.selected.contains(host) {
                        "✓"
                    } else {
                        "□"
                    }
                    .to_owned(),
                    format!("{service} · {host}"),
                    if self.initial.contains(host) {
                        "Сохранён"
                    } else {
                        "Каталог"
                    }
                    .to_owned(),
                ])
                .style(Style::default().fg(TEXT).bg(if i == row {
                    FOCUS
                } else {
                    SURFACE
                }))
            })
            .collect::<Vec<_>>();
        frame.render_widget(
            Table::new(
                data,
                [
                    Constraint::Length(3),
                    Constraint::Min(12),
                    Constraint::Length(10),
                ],
            )
            .header(Row::new(["", "Сайт", "Источник"]).style(Style::default().fg(ACCENT))),
            parts[1],
        );
        let hint = self.input.as_ref().map_or_else(
            || {
                if dirty {
                    "Enter — проверить изменения · / поиск · + свой сайт".into()
                } else {
                    "Пробел — изменить выбор · / поиск · + свой сайт".into()
                }
            },
            |(custom, value)| {
                format!(
                    "{}: {value}",
                    if *custom {
                        "Свой сайт"
                    } else {
                        "Поиск"
                    }
                )
            },
        );
        frame.render_widget(
            Paragraph::new(hint)
                .style(Style::default().fg(MUTED))
                .wrap(Wrap { trim: true }),
            parts[2],
        );
    }
}

/// All edits stay in this local draft until a separate reviewed Save.
/// Existing routing rules are never implicitly populated from the catalogue.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SetupStep {
    Mode,
    Domains,
    DomainInput,
    Dns,
    CustomDns,
    Direct,
    Modify,
    Settings,
    Advanced,
    RulePick,
}

struct Draft {
    sites: Option<SitePicker>,
    #[cfg(windows)]
    live_review: Option<crate::anti_dpi::session::Binding>,
    #[cfg(all(windows, target_arch = "x86_64"))]
    tun_review: Option<[u8; 32]>,
    routing_review: Option<RoutingPanel>,
    step: SetupStep,
    choice: usize,
    input_backup: Option<[String; 5]>,
    adding_sites: bool,
    diagnostic_proposal: bool,
    edit_rule: Option<usize>,
    delete_rule: bool,
    original: Document,
    expected: Option<Vec<u8>>,
    values: [String; 5],
    flags: [bool; 3],
    selected: usize,
    error: String,
}
impl Draft {
    fn new(original: Document, expected: Option<Vec<u8>>) -> Self {
        let local = &original.anti_dpi;
        let values = [
            local
                .resolver
                .as_ref()
                .map_or_else(String::new, |r| r.hostname.clone()),
            local.resolver.as_ref().map_or_else(String::new, |r| {
                r.bootstrap
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            }),
            local.proxy.http_listen.clone(),
            local.proxy.socks5_listen.clone(),
            String::new(),
        ];
        let flags = [
            local.consent.direct_egress,
            local.consent.direct_dpi,
            local.consent.direct_dpi_stun,
        ];
        Self {
            sites: None,
            #[cfg(windows)]
            live_review: None,
            #[cfg(all(windows, target_arch = "x86_64"))]
            tun_review: None,
            routing_review: None,
            step: if expected.is_none() {
                SetupStep::Mode
            } else {
                SetupStep::Settings
            },
            choice: 0,
            input_backup: None,
            adding_sites: false,
            diagnostic_proposal: false,
            edit_rule: None,
            delete_rule: false,
            original,
            expected,
            values,
            flags,
            selected: 0,
            error: String::new(),
        }
    }

    fn simple_rule_indices(doc: &Document) -> Vec<usize> {
        doc.anti_dpi
            .rules
            .iter()
            .enumerate()
            .filter(|(_, rule)| {
                rule.action == crate::routing::Action::DirectDpi
                    && rule.ips.is_empty()
                    && rule.applications.is_empty()
                    && !rule.domains.is_empty()
                    && rule.domains.len() <= MAX_JOB_DOMAINS
                    && rule.domains.iter().all(|domain| {
                        domain.strip_prefix("full:").is_some_and(|host| {
                            crate::routing::domain_name(host)
                                .is_ok_and(|normalized| normalized == host)
                        })
                    })
            })
            .map(|(index, _)| index)
            .collect()
    }

    fn first_run(&self) -> bool {
        self.expected.is_none()
    }
    fn count(&self) -> usize {
        7
    }
    fn input_index(&self) -> Option<usize> {
        if self.step != SetupStep::Advanced {
            return match self.step {
                SetupStep::DomainInput => Some(4),
                SetupStep::CustomDns => Some(self.selected.min(1)),
                _ => None,
            };
        }
        match self.selected {
            0..=3 => Some(self.selected),
            _ => None,
        }
    }
    fn paste(&mut self, value: &str) {
        if let Some(picker) = &mut self.sites {
            if let Some((_, text)) = &mut picker.input {
                if !value.chars().any(char::is_control) && text.len() + value.len() <= 253 {
                    text.push_str(value);
                }
            }
            return;
        }
        if let Some(i) = self.input_index() {
            if !value.chars().any(char::is_control) && self.values[i].len() + value.len() <= 16_384
            {
                self.values[i].push_str(value);
            }
        }
    }
    fn move_to(&mut self, step: SetupStep) {
        self.step = step;
        self.choice = 0;
        self.selected = 0;
        self.error.clear();
    }

    fn wizard_choices(&self) -> (&'static str, String, Vec<ActionItem>) {
        let item = |key, label| ActionItem { key, label };
        let domains = self.values[4]
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|s| !s.is_empty())
            .count();
        let (title, text, mut items) = match self.step {
            SetupStep::Mode => ("Настройка Anti-DPI",
                format!("Режим: {}\nСайты Anti-DPI: {domains}\nDNS: {}\nПрямой выход: {} · Anti-DPI: {}\n\nВаш публичный IP виден DNS и сайтам. При отказе Anti-DPI нет обходного прямого маршрута. Настройка не запускает сеть.",
                    if self.original.anti_dpi.ingress_mode == crate::config::IngressMode::Tun { "TUN" } else { "Системный прокси" },
                    if self.values[0].is_empty() { "не выбран" } else { &self.values[0] },
                    yes(self.flags[0]), yes(self.flags[1])),
                vec![item('1', if self.original.anti_dpi.ingress_mode == crate::config::IngressMode::Tun { "Режим · переключить на системный прокси" } else if cfg!(all(windows, target_arch = "x86_64")) { "Режим · переключить на TUN" } else { "Режим · системный прокси" }),
                    item('2', "Выбрать сайты"),
                    item('3', "Выбрать DNS"),
                    item('4', if self.flags[0] { "Запретить прямой выход" } else { "Разрешить прямой выход" }),
                    item('5', if self.flags[1] { "Выключить Anti-DPI" } else { "Разрешить Anti-DPI" }),
                    item('6', "Сохранить настройки"),
                    item('7', "Расширенные настройки")]),
            SetupStep::Domains => (if self.edit_rule.is_some() { "Изменить список сайтов" } else if self.adding_sites { "Добавить сайты для Anti-DPI" } else { "Выбор сайтов" },
                format!("Укажите сайты, для которых хотите использовать Anti-DPI. Остальные не получат это правило.\n\nВыбрано: {domains}\n{}\n\nПока это только черновик. Для продолжения нужен хотя бы один сайт.", if self.values[4].is_empty() { "Пока ничего не выбрано" } else { &self.values[4] }),
                vec![item('1', "Выбрать сайты из каталога"), item('2', "Ввести свои сайты"), item('3', if self.edit_rule.is_some() { "Проверить изменения" } else if self.adding_sites { "Проверить новое правило" } else { "Готово" })]),
            SetupStep::Settings => ("Настройки · Что изменить?",
                format!("DNS: {}\nПрямой выход: {} · Anti-DPI: {} · STUN: {}\n\nВыберите только то, что хотите изменить. Правила сайтов и адреса локальных прокси сохраняются без изменений.", if self.values[0].is_empty() { "не настроен" } else { &self.values[0] }, yes(self.flags[0]), yes(self.flags[1]), yes(self.flags[2])),
                vec![item('1', "Выбрать защищённый DNS"), item('2', "Изменить разрешения"), item('3', "Расширенные настройки · адреса прокси, STUN")]),
            SetupStep::Dns => ("Защищённый DNS",
                "Защищённый DNS получает адреса сайтов по шифрованному соединению.\nВыберите поставщика самостоятельно: он сможет видеть ваши DNS-запросы и публичный IP.\nCloudflare — обычное разрешение имён; Quad9 фильтрует известные вредоносные домены.\nНи один вариант не гарантирует доступность сайтов. Пока соединение не проверялось.\nБез DNS доменные операции недоступны; системный DNS не используется как запасной.".into(),
                vec![item('1', "Cloudflare · обычный DNS без фильтра вредоносных сайтов"), item('2', "Quad9 · с фильтром известных вредоносных сайтов"), item('3', "Другой DNS · ввести параметры"), item('4', "Без DNS · подключение пока недоступно")]),
            SetupStep::Direct => ("Выход в интернет",
                "Чтобы проверить сайты или подключаться к ним напрямую, требуется ваше разрешение.\nDNS-провайдер и сайты могут видеть ваш публичный IP. Anti-DPI не является VPN.\nЕсли не разрешить прямой выход, рабочий трафик не будет отправляться.\nЭто не запускает подключение. Разрешение можно изменить в настройках.".into(),
                vec![item('1', "Пока не разрешать"), item('2', "Разрешить прямое подключение")]),
            SetupStep::Modify => ("Разрешение Anti-DPI",
                "Разрешить изменение трафика только для сайтов, указанных в правилах.\nПри невозможности применить Anti-DPI соединение блокируется, а не отправляется напрямую.\nSTUN не включается этим шагом. Его отдельное разрешение доступно в расширенных настройках.".into(),
                vec![item('1', "Пока не разрешать · Anti-DPI не активен"), item('2', "Разрешить Anti-DPI")]),
            SetupStep::DomainInput | SetupStep::CustomDns | SetupStep::Advanced | SetupStep::RulePick => ("", String::new(), Vec::new()),
        };
        let mut text = text;
        if self.step == SetupStep::Domains {
            if let Some(index) = self.edit_rule {
                text.push_str(&format!("\nРедактируется правило №{}: {}. Порядок и разрешения не меняются.\nУдалённые сайты будут обрабатываться остальными правилами или маршрутом по умолчанию.", index + 1, self.original.anti_dpi.rules[index].name));
                items.push(item('4', "Удалить это правило целиком"));
            } else if self.adding_sites {
                text.push_str("\nНовое правило добавится после существующих. Более ранние правила имеют приоритет. Разрешения не меняются.");
            }
        }
        if !self.first_run() {
            match self.step {
                SetupStep::Dns => text.push_str(&format!(
                    "\nТекущий DNS: {}",
                    if self.values[0].is_empty() {
                        "не настроен"
                    } else {
                        &self.values[0]
                    }
                )),
                SetupStep::Direct => text.push_str(&format!("\nСейчас: {}", yes(self.flags[0]))),
                SetupStep::Modify => text.push_str(&format!(
                    "\nСейчас: Anti-DPI — {}; STUN — {}. Запрет Anti-DPI отключит также STUN.",
                    yes(self.flags[1]),
                    yes(self.flags[2])
                )),
                _ => {}
            }
        }
        (title, text, items)
    }

    fn wizard_form(&self) -> Form {
        let fields = if self.step == SetupStep::DomainInput {
            vec![Field {
                id: 0,
                label: "Адреса сайтов через запятую",
                value: self.values[4].clone(),
                hint: "Например: example.org, example.net. Только имена, без https:// и путей.",
            }]
        } else {
            vec![
                Field {
                    id: 0,
                    label: "Имя сервера DNS-over-HTTPS",
                    value: self.values[0].clone(),
                    hint: "Имя сервера из документации вашего поставщика, без https:// и пути.",
                },
                Field {
                    id: 1,
                    label: "Доверенные IP-адреса сервера",
                    value: self.values[1].clone(),
                    hint: "Публичные адреса из документации поставщика. Разделите запятыми.",
                },
            ]
        };
        Form {
            fields,
            selected: self.selected,
            lead: "Введите данные · Enter далее · Esc назад".into(),
            error: self.error.clone(),
        }
    }

    fn render_wizard(&self, frame: &mut Frame<'_>, area: Rect) {
        if self.step == SetupStep::RulePick {
            let indices = Self::simple_rule_indices(&self.original);
            let regions = Layout::vertical([Constraint::Length(4), Constraint::Min(1)]).split(area);
            super::panel(
                frame,
                regions[0],
                "Изменить или удалить сайты",
                "Выберите список сайтов. Сложные правила доступны в расширенном редакторе.",
                true,
            );
            let height = usize::from(regions[1].height).max(1);
            let start = self.choice.saturating_sub(height.saturating_sub(1));
            let rows = indices
                .iter()
                .enumerate()
                .skip(start)
                .take(height)
                .map(|(i, &index)| {
                    let rule = &self.original.anti_dpi.rules[index];
                    let sites = rule
                        .domains
                        .iter()
                        .map(|d| d.strip_prefix("full:").unwrap_or(d))
                        .collect::<Vec<_>>()
                        .join(", ");
                    Row::new(vec![format!("{}. {}", index + 1, rule.name), sites]).style(
                        Style::default()
                            .fg(if i == self.choice { ACCENT } else { TEXT })
                            .bg(if i == self.choice { FOCUS } else { SURFACE }),
                    )
                })
                .collect::<Vec<_>>();
            frame.render_widget(
                Table::new(
                    rows,
                    [Constraint::Percentage(35), Constraint::Percentage(65)],
                ),
                regions[1],
            );
            return;
        }
        if matches!(self.step, SetupStep::DomainInput | SetupStep::CustomDns) {
            self.wizard_form().render(
                frame,
                area,
                if self.step == SetupStep::DomainInput {
                    if self.edit_rule.is_some() {
                        "Изменить адреса сайтов"
                    } else if self.adding_sites {
                        "Добавить свои сайты"
                    } else {
                        "Свои сайты"
                    }
                } else {
                    "Другой DNS"
                },
            );
            return;
        }
        let (title, mut text, items) = self.wizard_choices();
        if !self.error.is_empty() {
            text.push_str("\n\n");
            text.push_str(&self.error);
        }
        let width = usize::from(area.width.saturating_sub(4).max(1));
        let rows = text
            .lines()
            .map(|line| line.chars().count().div_ceil(width).max(1))
            .sum::<usize>()
            + 2;
        let [content, controls] = tui_widgets::action_layout_rows(area, items.len(), rows)
            .unwrap_or([area, Rect::new(area.x, area.bottom(), area.width, 0)]);
        super::panel(frame, content, title, &text, true);
        Actions {
            items: &items,
            selected: self.choice,
        }
        .render_with_focus(frame, controls, true);
    }

    fn form(&self) -> Form {
        let fields = vec![
            Field { id: 0, label: "Имя защищённого DNS (DoH)", value: self.values[0].clone(), hint: "Введите выбранное вами имя HTTPS DNS. Без системного DNS и fallback." },
            Field { id: 1, label: "Доверенные IP-адреса DNS", value: self.values[1].clone(), hint: "Публичные IP выбранного DNS-провайдера через запятую. Не угадываются автоматически." },
            Field { id: 2, label: "Локальный HTTP-прокси", value: self.values[2].clone(), hint: "Только loopback. Изменение требует отключения активной сессии." },
            Field { id: 3, label: "Локальный SOCKS5-прокси", value: self.values[3].clone(), hint: "Только loopback. UDP ASSOCIATE не означает перехват всего UDP системы." },
            Field { id: 4, label: "Прямой выход в сеть (Пробел)", value: yes(self.flags[0]).into(), hint: "Ваш IP виден DNS-провайдеру и получателям. По умолчанию запрещено." },
            Field { id: 5, label: "Anti-DPI (Пробел)", value: yes(self.flags[1]).into(), hint: "При отказе нет перехода на прямой маршрут." },
            Field { id: 6, label: "STUN (отдельное разрешение)", value: yes(self.flags[2]).into(), hint: "Только совместимый credential-free Binding; отдельное согласие." },
        ];
        Form {
            fields,
            selected: self.selected,
            lead: "Черновик · ↑↓ поля · Пробел разрешения/режим · F5 проверить · Esc отменить"
                .into(),
            error: self.error.clone(),
        }
    }

    fn domain_values(&self) -> Result<BTreeSet<String>, String> {
        let domains = self.values[4]
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|s| !s.is_empty())
            .map(|s| {
                crate::routing::domain_name(s).map_err(|_| {
                    "Некорректное имя сайта. Введите только домен, без https:// и пути.".to_owned()
                })
            })
            .collect::<Result<BTreeSet<_>, _>>()?;
        if domains.is_empty() || domains.len() > MAX_JOB_DOMAINS {
            return Err("Выберите от 1 до 64 сайтов.".into());
        }
        let overlay = Overlay {
            custom: domains.iter().cloned().collect(),
            ..Overlay::default()
        };
        Catalog::build(&overlay).map_err(|e| e.to_string())?;
        Ok(domains)
    }

    fn next_document(&self) -> Result<Document, String> {
        let mut next = self.original.clone();
        if let Some(picker) = &self.sites {
            if picker.initial == picker.selected {
                return Ok(next);
            }
            let indices = Self::simple_rule_indices(&self.original);
            for index in indices.into_iter().rev() {
                let rule = &mut next.anti_dpi.rules[index];
                rule.domains.retain(|d| {
                    d.strip_prefix("full:")
                        .is_some_and(|h| picker.selected.contains(h))
                });
                if rule.domains.is_empty() {
                    next.anti_dpi.rules.remove(index);
                }
            }
            let revision = next
                .anti_dpi
                .revision
                .checked_add(1)
                .ok_or("Исчерпан номер ревизии")?;
            let additions = picker
                .selected
                .difference(&picker.initial)
                .cloned()
                .collect::<Vec<_>>();
            // Append new sites without changing existing first-match priorities.
            for (i, chunk) in additions.chunks(MAX_JOB_DOMAINS).enumerate() {
                let mut name = format!("Сайты Anti-DPI ({revision}.{i})");
                while next.anti_dpi.rules.iter().any(|rule| rule.name == name) {
                    name.push('_');
                }
                next.anti_dpi.rules.push(crate::routing::Rule {
                    name,
                    action: crate::routing::Action::DirectDpi,
                    domains: chunk.iter().map(|h| format!("full:{h}")).collect(),
                    ips: Vec::new(),
                    applications: Vec::new(),
                });
            }
            next.anti_dpi.revision = revision;
            next.prepare().map_err(|e| e.to_string())?;
            return Ok(next);
        }
        if let Some(index) = self.edit_rule {
            if !Self::simple_rule_indices(&self.original).contains(&index) {
                return Err("Это правило нужно менять в расширенном редакторе.".into());
            }
            if self.delete_rule {
                next.anti_dpi.rules.remove(index);
            } else {
                next.anti_dpi.rules[index].domains = self
                    .domain_values()?
                    .into_iter()
                    .map(|name| format!("full:{name}"))
                    .collect();
            }
            if next != self.original {
                next.anti_dpi.revision = self
                    .original
                    .anti_dpi
                    .revision
                    .checked_add(1)
                    .ok_or("Исчерпан номер ревизии")?;
            }
            next.prepare().map_err(|e| e.to_string())?;
            return Ok(next);
        }
        if self.adding_sites {
            let domains = self.domain_values()?;
            let revision = next
                .anti_dpi
                .revision
                .checked_add(1)
                .ok_or("Исчерпан номер ревизии")?;
            let mut name = format!("Сайты Anti-DPI ({revision})");
            while next.anti_dpi.rules.iter().any(|rule| rule.name == name) {
                name.push('_');
            }
            next.anti_dpi.rules.push(crate::routing::Rule {
                name,
                action: crate::routing::Action::DirectDpi,
                domains: domains
                    .into_iter()
                    .map(|name| format!("full:{name}"))
                    .collect(),
                ips: Vec::new(),
                applications: Vec::new(),
            });
            next.anti_dpi.revision = revision;
            next.prepare().map_err(|e| e.to_string())?;
            return Ok(next);
        }
        let local = &mut next.anti_dpi;
        local.proxy.http_listen = self.values[2].trim().to_owned();
        local.proxy.socks5_listen = self.values[3].trim().to_owned();
        local.consent = crate::anti_dpi::Consent {
            direct_egress: self.flags[0],
            direct_dpi: self.flags[1],
            direct_dpi_stun: self.flags[2],
        };
        let hostname = self.values[0].trim();
        let bootstrap = self.values[1]
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.parse::<std::net::IpAddr>()
                    .map_err(|_| "Некорректный bootstrap IP".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?;
        local.resolver = if hostname.is_empty() && bootstrap.is_empty() {
            None
        } else {
            Some(crate::anti_dpi::Resolver {
                hostname: hostname.to_owned(),
                bootstrap,
            })
        };
        if self.first_run() && !self.values[4].trim().is_empty() {
            let domains = self.domain_values()?;
            local.rules = vec![crate::routing::Rule {
                name: "Выбранные домены".into(),
                action: crate::routing::Action::DirectDpi,
                domains: domains
                    .into_iter()
                    .map(|name| format!("full:{name}"))
                    .collect(),
                ips: Vec::new(),
                applications: Vec::new(),
            }];
        }
        if self.expected.is_some() && next != self.original {
            next.anti_dpi.revision = self
                .original
                .anti_dpi
                .revision
                .checked_add(1)
                .ok_or("Исчерпан номер ревизии")?;
        }
        next.prepare().map_err(|e| e.to_string())?;
        Ok(next)
    }
}

fn plain_summary(doc: &Document) -> String {
    let local = &doc.anti_dpi;
    let modify = local
        .rules
        .iter()
        .filter(|r| r.action == crate::routing::Action::DirectDpi)
        .count();
    format!("Что будет после сохранения?\n• Настройки будут записаны только после подтверждения.\n• Подключение использует сохранённые настройки.\n• Правил Anti-DPI: {modify}. Выход в интернет: {}. Anti-DPI: {}.\n• DNS: {}. Публичный IP виден получателям при выходе в сеть.\n• Если Anti-DPI не сработает, соответствующее соединение будет заблокировано.\n\nТочные параметры и порядок правил:", yes(local.consent.direct_egress), yes(local.consent.direct_dpi), local.resolver.as_ref().map_or("не настроен", |r| r.hostname.as_str()))
}

fn policy_text(doc: &Document) -> String {
    use std::fmt::Write as _;
    let local = &doc.anti_dpi;
    let mut text = format!(
        "Ревизия: {} · Правил: {}\n{}\n",
        local.revision,
        local.rules.len(),
        if local.ingress_mode == crate::config::IngressMode::Tun {
            "TUN · системный TCP/UDP IPv4/IPv6".into()
        } else {
            format!(
                "Системный прокси · HTTP {} · SOCKS5 {}",
                local.proxy.http_listen, local.proxy.socks5_listen
            )
        }
    );
    let _ = writeln!(
        text,
        "Защищённый DNS: {}",
        local.resolver.as_ref().map_or_else(
            || "не настроен".into(),
            |r| format!(
                "https://{}/dns-query · {}",
                r.hostname,
                r.bootstrap
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        )
    );
    let _ = writeln!(
        text,
        "Прямой выход: {} · Anti-DPI: {} · STUN: {}",
        yes(local.consent.direct_egress),
        yes(local.consent.direct_dpi),
        yes(local.consent.direct_dpi_stun)
    );
    let _ = writeln!(text, "\nПорядок правил (первое совпадение; условия ИЛИ):");
    for (i, rule) in local.rules.iter().enumerate() {
        let _ = writeln!(
            text,
            "{}. {} · {} · домены: {} · IP: {}",
            i + 1,
            rule.name,
            match rule.action {
                crate::routing::Action::Direct => "Напрямую",
                crate::routing::Action::DirectDpi => "Anti-DPI",
                crate::routing::Action::Blocked => "Блокировать",
                _ => "Недопустимый маршрут",
            },
            rule.domains.join(", "),
            rule.ips.join(", ")
        );
    }
    let _ = writeln!(text, "По умолчанию: напрямую только если ни одно правило не совпало.\nНеопределённость или отказ Anti-DPI: блокировать, не переключать на прямой маршрут.");
    if local.rules.is_empty() || !local.consent.direct_dpi {
        let _ = writeln!(text, "ВНИМАНИЕ: Anti-DPI не активен.");
    }
    if local.resolver.is_none() || !local.consent.direct_egress {
        let _ = writeln!(
            text,
            "ВНИМАНИЕ: подключение недоступно до настройки DNS и разрешения выхода в интернет."
        );
    }
    let _ = writeln!(text, "Прямое подключение раскрывает публичный IP.");
    text
}

struct ReportContext {
    config: Vec<u8>,
    overlay: Option<Vec<u8>>,
    epoch: Option<u64>,
    checked: Instant,
    stale: bool,
}
impl ReportContext {
    fn read(path: &Path, overlay: Option<Vec<u8>>) -> Option<Self> {
        Some(Self {
            config: crate::config::editor_bytes(path).ok()?,
            overlay,
            epoch: crate::network_scope::generation(),
            checked: Instant::now(),
            stale: false,
        })
    }
    fn current(&self, path: &Path, overlay_path: &Path) -> bool {
        let overlay_current = match &self.overlay {
            Some(bytes) => {
                crate::config::editor_bytes(overlay_path).is_ok_and(|value| &value == bytes)
            }
            None => std::fs::symlink_metadata(overlay_path)
                .is_err_and(|e| e.kind() == io::ErrorKind::NotFound),
        };
        !self.stale
            && overlay_current
            && crate::network_scope::generation() == self.epoch
            && crate::config::editor_bytes(path).is_ok_and(|value| value == self.config)
    }
    fn refresh(&mut self, path: &Path, overlay_path: &Path) {
        if self.stale || self.checked.elapsed() < Duration::from_secs(1) {
            return;
        }
        self.checked = Instant::now();
        self.stale = !self.current(path, overlay_path);
    }
}

#[cfg(windows)]
use crate::anti_dpi::session::{Control, DiagnosticUpdate as Update, Phase};

#[cfg(not(windows))]
enum Update {
    Cells(Vec<CellResult>),
    Done(Result<Report, String>),
}

struct Worker {
    cancel: Arc<AtomicBool>,
    updates: mpsc::Receiver<Update>,
    thread: Option<thread::JoinHandle<()>>,
    total: usize,
}

impl Worker {
    fn start(plan: Plan) -> Result<Self, TuiError> {
        let total = plan.planned_cells();
        let digest = plan.digest();
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        let (send, updates) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("theia-anti-dpi-diagnostic".into())
            .spawn(move || {
                let result = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|_| "Не удалось создать runtime".to_owned())
                    .and_then(|runtime| {
                        runtime
                            .block_on(plan.run_with_progress(digest, &flag, |cells| {
                                let _ = send.send(Update::Cells(cells.to_vec()));
                            }))
                            .map_err(|error| error.to_string())
                    });
                let _ = send.send(Update::Done(result));
            })
            .map_err(|_| TuiError::Io)?;
        Ok(Self {
            cancel,
            updates,
            thread: Some(thread),
            total,
        })
    }

    #[cfg(windows)]
    fn start_owned(plan: Plan, control: &Control) -> Result<Self, String> {
        let total = plan.planned_cells();
        let cancel = Arc::new(AtomicBool::new(false));
        let (send, updates) = mpsc::channel();
        control
            .diagnose(plan, cancel.clone(), send)
            .map_err(|e| e.to_string())?;
        Ok(Self {
            cancel,
            updates,
            thread: None,
            total,
        })
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    fn start_tun(
        path: PathBuf,
        plan: Plan,
        binding: tun_service::DiagnosticTicket,
    ) -> Result<Self, TuiError> {
        let total = plan.planned_cells();
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        let (send, updates) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("theia-tun-diagnostic".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let result = tun_call(tun_service::run_diagnostic(
                    &path,
                    plan,
                    binding,
                    &flag,
                    |cells| {
                        let _ = send.send(Update::Cells(cells));
                    },
                ));
                let _ = send.send(Update::Done(result));
            })
            .map_err(|_| TuiError::Io)?;
        Ok(Self {
            cancel,
            updates,
            thread: Some(thread),
            total,
        })
    }

    fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.cancel();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

enum Review {
    Diagnostic(Plan),
    #[cfg(all(windows, target_arch = "x86_64"))]
    TunDiagnostic(Plan, tun_service::DiagnosticTicket),
    Policy(Candidate, bool),
    Save(Box<Draft>, Document),
    DiscardRouting,
    Export(String, PathBuf),
    TraceExport,
    #[cfg(all(windows, target_arch = "x86_64"))]
    TunSetup(tun_service::setup::Plan),
    #[cfg(all(windows, target_arch = "x86_64"))]
    TunBroker(tun_service::setup::BrokerPlan),
    #[cfg(all(windows, target_arch = "x86_64"))]
    TunDisconnect([u8; 32]),
    #[cfg(all(windows, target_arch = "x86_64"))]
    TunRecover([u8; 32], String),
    #[cfg(all(windows, target_arch = "x86_64"))]
    TunMaintenance(tun_service::setup::MaintenanceOperation, [u8; 32]),
    #[cfg(windows)]
    Connect(Candidate, crate::windows_system_proxy::ApplyReview, bool),
    #[cfg(windows)]
    Recover(crate::windows_system_proxy::RecoveryReview),
    #[cfg(windows)]
    Disconnect(bool),
}

#[cfg(windows)]
struct OwnedSession {
    control: Arc<Control>,
    thread: Option<thread::JoinHandle<Result<(), String>>>,
}

#[cfg(windows)]
impl OwnedSession {
    fn start(
        candidate: Candidate,
        review: crate::windows_system_proxy::ApplyReview,
        enroll: bool,
    ) -> Result<Self, String> {
        let digest = candidate.digest();
        let (control, commands) = Control::channel().map_err(|error| error.to_string())?;
        let owner = control.clone();
        let thread = thread::Builder::new()
            .name("theia-tun-owner".into())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_stack_size(8 * 1024 * 1024)
                    .enable_all()
                    .build()
                    .map_err(|_| "Не удалось создать runtime".to_owned())?;
                runtime
                    .block_on(crate::local_proxy::run_standalone_controlled(
                        candidate, digest, owner, commands, review, enroll,
                    ))
                    .map_err(|error| error.to_string())
            })
            .map_err(|_| "Не удалось запустить локальный runtime".to_owned())?;
        Ok(Self {
            control,
            thread: Some(thread),
        })
    }
}

#[cfg(windows)]
impl Drop for OwnedSession {
    fn drop(&mut self) {
        self.control.disconnect();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
use crate::routing::windows_guard::service::{
    self as tun_service, SetupIssue, UiState as TunState,
};

#[cfg(all(windows, target_arch = "x86_64"))]
enum TunResult {
    Action(Result<String, String>, Option<u64>),
    DiagnosticPreview(Result<(Box<Plan>, tun_service::DiagnosticTicket), String>),
}
#[cfg(all(windows, target_arch = "x86_64"))]
fn tun_worker<T: Send + 'static>(
    task: impl FnOnce() -> T + Send + 'static,
) -> Option<mpsc::Receiver<T>> {
    let (send, receive) = mpsc::channel();
    thread::Builder::new()
        .name("theia-tun-management".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let _ = send.send(task());
        })
        .ok()?;
    Some(receive)
}
#[cfg(all(windows, target_arch = "x86_64"))]
fn tun_runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}
#[cfg(all(windows, target_arch = "x86_64"))]
fn setup_text(issue: SetupIssue) -> &'static str {
    match issue {
        SetupIssue::MissingInstallation => "TUN не установлен.",
        SetupIssue::IncompleteInstallation => {
            "Установка TUN неполная. Требуется восстановить компоненты, не удаляя журнал."
        }
        SetupIssue::MaintenancePending => "Обновление TUN не завершено. Требуется тот же подтверждённый новый EXE; подключение недоступно.",
        SetupIssue::RetirementPending => "Компоненты TUN удалены или переустановка не завершена. Восстановите сохранённый пакет.",
        SetupIssue::WrongPolicy => "Требуется проверка установленного профиля.",
        SetupIssue::Administrator => "Для управления TUN нужны права Windows.",
        SetupIssue::MissingService => {
            "Служба владельца TUN отсутствует. Установка повреждена; подробности в журналах."
        }
        SetupIssue::InvalidInstallation => {
            "Защищённая установка TUN не подтверждена. Проверьте конфигурацию службы."
        }
    }
}
#[cfg(all(windows, target_arch = "x86_64"))]
fn tun_error_text(error: &io::Error) -> String {
    if let Some(issue) = tun_service::ConnectIssue::from_error(error) {
        return issue.message();
    }
    if let Some(issue) = SetupIssue::from_error(error) {
        return format!("{} Журналы: F8.", setup_text(issue));
    }
    // Never surface arbitrary provider error text, paths or untrusted
    // external process output. Keep only a fixed category and OS code.
    let (category, detail) = match error.kind() {
        io::ErrorKind::PermissionDenied => ("ACCESS", "Windows отказала в доступе."),
        io::ErrorKind::NotFound => ("MISSING", "Компонент управления недоступен."),
        io::ErrorKind::TimedOut => ("TIMEOUT", "Время ожидания операции истекло."),
        io::ErrorKind::Interrupted => ("INTERRUPTED", "Операция прервана."),
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => {
            ("INVALID", "Проверка данных не пройдена.")
        }
        _ => ("UNKNOWN", "Результат операции не подтверждён."),
    };
    let os = error
        .raw_os_error()
        .map_or_else(String::new, |code| format!(" Windows: {code}."));
    format!("TUN-{category}: {detail}{os} Проверьте состояние восстановления. Журналы: F8.")
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn tun_call<T>(future: impl std::future::Future<Output = io::Result<T>>) -> Result<T, String> {
    tun_runtime()
        .and_then(|runtime| runtime.block_on(future))
        .map_err(|error| tun_error_text(&error))
}

#[derive(Default)]
struct DiagnosticSnapshot {
    results: BTreeMap<(String, &'static str), CellResult>,
    hosts: BTreeSet<String>,
    context: Option<ReportContext>,
}

// The same typed observation drives the status line and the main action.
#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Windows backend observations are unavailable on other targets.
enum ConnectionView {
    Configure,
    Invalid,
    Dns,
    Consent,
    Ready,
    Preparing,
    Connected,
    Interrupted,
    Stopping,
    Recovery,
    Install,
    Repair,
    Maintenance,
    Retired,
    Authority,
    Unknown,
    Conflict,
    Unsupported,
    Failed,
}
impl ConnectionView {
    fn status(self) -> &'static str {
        match self {
            Self::Configure => "Настройте Anti-DPI",
            Self::Invalid => "Настройки не прочитаны",
            Self::Dns => "Не выбран DNS",
            Self::Consent => "Не разрешён выход в интернет",
            Self::Ready => "Отключено",
            Self::Preparing => "Подключение…",
            Self::Connected => "Подключено",
            Self::Interrupted => "Приём трафика остановлен",
            Self::Stopping => "Отключение / восстановление…",
            Self::Recovery => "Требуется восстановление · сеть может быть заблокирована",
            Self::Install => "TUN не установлен",
            Self::Repair => "Установка TUN не завершена",
            Self::Maintenance => "Обновление TUN не завершено",
            Self::Retired => "Компоненты TUN удалены / ожидают восстановления",
            Self::Authority => "Требуются права Windows для проверки TUN",
            Self::Unknown => "Состояние сети не подтверждено",
            Self::Conflict => "Установка или настройки сети требуют проверки",
            Self::Unsupported => "Подключение доступно только на Windows",
            Self::Failed => "Ошибка подключения",
        }
    }
    fn primary(self) -> Option<ActionItem> {
        let (key, label) = match self {
            Self::Configure => ('n', "Настроить Anti-DPI"),
            Self::Invalid => ('t', "Проверить настройки"),
            Self::Dns => ('t', "Выбрать DNS"),
            Self::Consent => ('t', "Разрешить выход в интернет"),
            Self::Ready => ('p', "Подключить"),
            Self::Connected | Self::Interrupted => ('p', "Отключить"),
            Self::Recovery => ('v', "Восстановить сеть"),
            Self::Install => ('i', "Подключить с установкой"),
            Self::Repair => ('r', "Восстановить установку"),
            Self::Maintenance => ('u', "Завершить обновление TUN"),
            Self::Retired => ('k', "Восстановить компоненты TUN"),
            Self::Authority => ('i', "Подключить TUN"),
            Self::Failed => ('p', "Отключить"),
            _ => return None,
        };
        Some(ActionItem { key, label })
    }
}

struct Panel {
    #[cfg(all(windows, target_arch = "x86_64"))]
    tun_state: TunState,
    #[cfg(all(windows, target_arch = "x86_64"))]
    broker: Option<tun_service::setup::Broker>,
    #[cfg(all(windows, target_arch = "x86_64"))]
    broker_generation: u64,
    #[cfg(all(windows, target_arch = "x86_64"))]
    tun_task: Option<mpsc::Receiver<TunResult>>,
    #[cfg(all(windows, target_arch = "x86_64"))]
    tun_status_task: Option<mpsc::Receiver<TunState>>,
    #[cfg(all(windows, target_arch = "x86_64"))]
    tun_checked: Option<Instant>,
    path: PathBuf,
    overlay_path: PathBuf,
    overlay: Overlay,
    overlay_bytes: Option<Vec<u8>>,
    catalog: Catalog,
    selected: BTreeSet<String>,
    results: BTreeMap<(String, &'static str), CellResult>,
    diagnostic_path: DiagnosticPath,
    other_report: DiagnosticSnapshot,
    report_only: bool,
    report_hosts: BTreeSet<String>,
    diagnostic_menu: bool,
    strategy_details: bool,
    row: usize,
    offset: usize,
    filter: String,
    editing: Option<(bool, String)>,
    review: Option<Review>,
    review_scroll: u16,
    trace_result: Option<String>,
    trace_viewport: super::Viewport,
    worker: Option<Worker>,
    routing: Option<(RoutingPanel, Document, Vec<u8>)>,
    #[cfg(windows)]
    session: Option<OwnedSession>,
    #[cfg(windows)]
    apply_reply: Option<mpsc::Receiver<Result<(), String>>>,
    #[cfg(windows)]
    exit_after_stop: bool,
    leave_requested: bool,
    notice: String,
    page: usize,
    navigation: bool,
    action: usize,
    draft: Option<Draft>,
    catalogue_draft: Option<Draft>,
    setup_catalogue_return: Option<(BTreeSet<String>, String, usize, usize)>,
    confirm_selected: bool,
    help: bool,
    details: bool,
    details_viewport: super::Viewport,
    group: usize,
    column: usize,
    report_context: Option<ReportContext>,
    applied_revision: Option<u64>,
    newly_saved: bool,
    #[cfg(windows)]
    os_observation: Option<crate::windows_system_proxy::ObservedProxy>,
    #[cfg(windows)]
    os_checked: Option<Instant>,
}

impl Panel {
    fn new(path: PathBuf) -> Result<Self, TuiError> {
        let overlay_path = path.with_file_name("anti-dpi-domains.toml");
        let (overlay, overlay_bytes) = match std::fs::symlink_metadata(&overlay_path) {
            Ok(_) => {
                let bytes = crate::config::editor_bytes(&overlay_path)
                    .map_err(|_| TuiError::Configuration("unsafe diagnostic overlay"))?;
                let overlay = Overlay::parse(
                    std::str::from_utf8(&bytes)
                        .map_err(|_| TuiError::Configuration("overlay is not UTF-8"))?,
                )
                .map_err(|_| TuiError::Configuration("invalid diagnostic overlay"))?;
                (overlay, Some(bytes))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (Overlay::default(), None),
            Err(_) => return Err(TuiError::Configuration("cannot inspect diagnostic overlay")),
        };
        let catalog = Catalog::build(&overlay)
            .map_err(|_| TuiError::Configuration("invalid diagnostic catalogue"))?;
        let draft = if std::fs::symlink_metadata(&path)
            .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
        {
            Some(Draft::new(
                Document::parse(include_str!("../../../../examples/anti-dpi.toml"))
                    .map_err(|_| TuiError::Configuration("invalid embedded standalone example"))?,
                None,
            ))
        } else {
            None
        };
        #[cfg(all(windows, target_arch = "x86_64"))]
        let first_tun = draft.is_none()
            && Document::read(&path)
                .is_ok_and(|doc| doc.anti_dpi.ingress_mode == crate::config::IngressMode::Tun)
            && tun_service::setup::first_publication(&path);
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        let first_tun = false;
        Ok(Self {
            #[cfg(all(windows, target_arch = "x86_64"))]
            tun_state: TunState::Unknown,
            #[cfg(all(windows, target_arch = "x86_64"))]
            broker: None,
            #[cfg(all(windows, target_arch = "x86_64"))]
            broker_generation: 0,
            #[cfg(all(windows, target_arch = "x86_64"))]
            tun_task: None,
            #[cfg(all(windows, target_arch = "x86_64"))]
            tun_status_task: None,
            #[cfg(all(windows, target_arch = "x86_64"))]
            tun_checked: None,
            path,
            overlay_path,
            overlay,
            overlay_bytes,
            catalog,
            selected: BTreeSet::new(),
            results: BTreeMap::new(),
            diagnostic_path: DiagnosticPath::StrategyProbe,
            other_report: DiagnosticSnapshot::default(),
            report_only: false,
            report_hosts: BTreeSet::new(),
            diagnostic_menu: false,
            strategy_details: false,
            row: 0,
            offset: 0,
            filter: String::new(),
            editing: None,
            review: None,
            review_scroll: 0,
            trace_result: None,
            trace_viewport: super::Viewport::default(),
            worker: None,
            routing: None,
            #[cfg(windows)]
            session: None,
            #[cfg(windows)]
            apply_reply: None,
            #[cfg(windows)]
            exit_after_stop: false,
            leave_requested: false,
            notice: "Сетевые запросы только после подтверждения.".into(),
            page: CONNECTION,
            navigation: false,
            action: 0,
            draft,
            catalogue_draft: None,
            setup_catalogue_return: None,
            confirm_selected: false,
            help: false,
            details: false,
            details_viewport: super::Viewport::default(),
            group: 0,
            column: 0,
            report_context: None,
            applied_revision: None,
            newly_saved: first_tun,
            #[cfg(windows)]
            os_observation: None,
            #[cfg(windows)]
            os_checked: None,
        })
    }

    fn visible(&self) -> Vec<&crate::anti_dpi::catalog::Entry> {
        self.catalog
            .entries()
            .iter()
            .filter(|e| {
                (e.hostname.contains(&self.filter)
                    || e.provenance
                        .as_ref()
                        .is_some_and(|p| p.service.to_ascii_lowercase().contains(&self.filter)))
                    && (self.catalogue_draft.is_some()
                        || !self.report_only
                        || self.report_hosts.contains(&e.hostname))
            })
            .collect()
    }

    fn set_overlay(&mut self, next: Overlay) {
        match next.save(&self.overlay_path, self.overlay_bytes.as_deref()) {
            Ok(()) => match Self::new(self.path.clone()) {
                Ok(new) => {
                    self.overlay = new.overlay;
                    self.overlay_bytes = new.overlay_bytes;
                    self.catalog = new.catalog;
                    self.selected.retain(|host| {
                        self.catalog
                            .entries()
                            .iter()
                            .any(|entry| &entry.hostname == host && !entry.excluded)
                    });
                    self.mark_stale();
                    self.row = 0;
                    self.offset = 0;
                    self.notice = "Список сохранён; правила маршрутизации не изменены.".into();
                }
                Err(_) => self.notice = "Сохранено, но перечитать список не удалось.".into(),
            },
            Err(error) => self.notice = format!("Не удалось сохранить список: {error:?}"),
        }
    }

    fn switch_diagnostic_path(&mut self) {
        if self.worker.is_some() || self.review.is_some() {
            return;
        }
        self.diagnostic_path = match self.diagnostic_path {
            DiagnosticPath::StrategyProbe => DiagnosticPath::TunIngress,
            DiagnosticPath::TunIngress => DiagnosticPath::StrategyProbe,
        };
        std::mem::swap(&mut self.results, &mut self.other_report.results);
        std::mem::swap(&mut self.report_hosts, &mut self.other_report.hosts);
        std::mem::swap(&mut self.report_context, &mut self.other_report.context);
        if let Some(context) = &mut self.report_context {
            if !context.current(&self.path, &self.overlay_path) {
                context.stale = true;
                for cell in self.results.values_mut() {
                    cell.stale = true;
                }
            }
        }
        self.report_only = !self.report_hosts.is_empty();
        self.strategy_details = false;
        self.group = 0;
        self.column = 0;
        self.row = 0;
        self.offset = 0;
        self.filter.clear();
        self.action = 0;
        self.diagnostic_menu = false;
        self.notice = self.diagnostic_path.label().into();
    }

    fn mark_stale(&mut self) {
        if let Some(context) = &mut self.other_report.context {
            context.stale = true;
        }
        for cell in self.other_report.results.values_mut() {
            cell.stale = true;
        }
        if let Some(context) = &mut self.report_context {
            context.stale = true;
        }
        for cell in self.results.values_mut() {
            cell.stale = true;
        }
    }

    fn selected_tun(&self) -> bool {
        Document::read(&self.path)
            .is_ok_and(|doc| doc.anti_dpi.ingress_mode == crate::config::IngressMode::Tun)
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    fn start_tun(&mut self, task: impl FnOnce() -> TunResult + Send + 'static) {
        if self.tun_task.is_none() {
            self.tun_task = tun_worker(task);
            self.notice = if self.tun_task.is_some() {
                // A read started before this operation cannot attest its
                // result. Dropping the receiver fences the old observation.
                self.tun_status_task = None;
                self.tun_checked = None;
                "Выполняется операция TUN…".into()
            } else {
                "Не удалось запустить управление TUN.".into()
            };
        }
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    fn poll_tun(&mut self) {
        if let Some(broker) = &self.broker {
            let (view, finished): (tun_service::setup::BrokerView, bool) = broker.poll_snapshot();
            let revision =
                if finished || broker.management_only() || view.state != TunState::Connected {
                    None
                } else {
                    view.revision
                };
            let changed = self.tun_state != view.state || self.applied_revision != revision;
            if view.generation != self.broker_generation {
                self.broker_generation = view.generation;
                self.notice = view.notice;
                if let (Some(op), Some(pin)) = (broker.maintenance_operation(), view.release) {
                    self.review = Some(Review::TunMaintenance(op, pin));
                    self.review_scroll = 0;
                    self.confirm_selected = false;
                }
            }
            self.tun_state = view.state;
            // A stopped, failed or external owner cannot attest the local
            // profile's active revision. Never retain a previous live value.
            self.applied_revision = revision;
            if revision.is_some() {
                self.newly_saved = false;
            }
            if changed {
                self.mark_stale();
            }
            if (finished || view.state != TunState::Connected)
                && self.diagnostic_path == DiagnosticPath::TunIngress
            {
                if let Some(worker) = &self.worker {
                    worker.cancel();
                }
            }
            if finished {
                if matches!(self.review, Some(Review::TunMaintenance(_, _))) {
                    self.review = None;
                    self.review_scroll = 0;
                    self.confirm_selected = false;
                }
                self.broker = None;
                self.tun_checked = Some(Instant::now());
            } else {
                // All privileged state is observed through this exact broker,
                // never inferred from ordinary-user SCM access failures.
                return;
            }
        }
        let response = self
            .tun_task
            .as_ref()
            .and_then(|task| match task.try_recv() {
                Ok(result) => Some(result),
                Err(mpsc::TryRecvError::Disconnected) => Some(TunResult::Action(
                    Err("Ответ службы не получен; проверьте состояние.".into()),
                    None,
                )),
                Err(mpsc::TryRecvError::Empty) => None,
            });
        if let Some(response) = response {
            self.tun_task = None;
            self.tun_checked = None;
            match response {
                TunResult::Action(result, revision) => {
                    if result.is_ok() {
                        if let Some(revision) = revision {
                            self.applied_revision = Some(revision);
                            self.newly_saved = false;
                            self.mark_stale();
                        }
                    }
                    self.notice = result.unwrap_or_else(|error| error);
                }
                TunResult::DiagnosticPreview(result) => match result {
                    Ok((plan, binding)) => {
                        self.review = Some(Review::TunDiagnostic(*plan, binding));
                        self.review_scroll = 0;
                        self.confirm_selected = false;
                    }
                    Err(error) => self.notice = error,
                },
            }
        }
        let status = self
            .tun_status_task
            .as_ref()
            .and_then(|task| match task.try_recv() {
                Ok(state) => Some(state),
                Err(mpsc::TryRecvError::Disconnected) => Some(TunState::Unknown),
                Err(mpsc::TryRecvError::Empty) => None,
            });
        if let Some(status) = status {
            if self.tun_state != status {
                self.mark_stale();
            }
            // An ordinary observation has no revision/owner binding.
            // A live broker or local proxy session can attest its own
            // revision, but an unbound SCM observation cannot.
            if self.session.is_none() {
                self.applied_revision = None;
            }
            if status != TunState::Connected && self.diagnostic_path == DiagnosticPath::TunIngress {
                if let Some(worker) = &self.worker {
                    worker.cancel();
                }
            }
            self.tun_state = status;
            self.tun_status_task = None;
        }
        if self.tun_status_task.is_none()
            && self.tun_task.is_none()
            && self
                .tun_checked
                .is_none_or(|last| last.elapsed() >= Duration::from_secs(2))
        {
            self.tun_checked = Some(Instant::now());
            let path = self.path.clone();
            self.tun_status_task = tun_worker(move || {
                tun_runtime()
                    .map(|runtime| runtime.block_on(tun_service::ui_state(&path)))
                    .unwrap_or(TunState::Unknown)
            });
        }
    }

    fn poll(&mut self) {
        #[cfg(all(windows, target_arch = "x86_64"))]
        self.poll_tun();
        if let Some(context) = &mut self.report_context {
            context.refresh(&self.path, &self.overlay_path);
        }
        if let Some((panel, _, _)) = &mut self.routing {
            panel.poll();
        }
        #[cfg(windows)]
        {
            if self
                .os_checked
                .is_none_or(|last| last.elapsed() >= Duration::from_secs(1))
            {
                self.os_checked = Some(Instant::now());
                self.os_observation = crate::windows_system_proxy::observed_proxy().ok();
            }
            if let Some(reply) = &self.apply_reply {
                match reply.try_recv() {
                    Ok(result) => {
                        self.apply_reply = None;
                        if result.is_ok() {
                            self.mark_stale();
                        }
                        self.notice = result.map_or_else(
                            |e| e,
                            |_| {
                                "Политика применена без перезапуска; прежние потоки отозваны."
                                    .into()
                            },
                        );
                    }
                    Err(mpsc::TryRecvError::Disconnected) => {
                        self.apply_reply = None;
                        self.notice =
                            "Apply: ответ владельца не получен; проверьте состояние.".into();
                    }
                    Err(mpsc::TryRecvError::Empty) => {}
                }
            }
            if let Some(session) = &self.session {
                let status = session.control.status();
                if status.admitting {
                    self.applied_revision = Some(status.revision);
                    self.newly_saved = false;
                }
            }
            if self
                .session
                .as_ref()
                .and_then(|s| s.thread.as_ref())
                .is_some_and(|t| t.is_finished())
            {
                if let Some(mut session) = self.session.take() {
                    let result = session
                        .thread
                        .take()
                        .unwrap()
                        .join()
                        .unwrap_or_else(|_| Err("Runtime завершился аварийно".into()));
                    self.leave_requested = self.exit_after_stop && result.is_ok();
                    self.exit_after_stop = false;
                    self.notice = result.map_or_else(
                        |error| format!("Остановка: {error}; проверьте восстановление прокси."),
                        |_| "Отключено; условное восстановление завершено.".into(),
                    );
                }
            }
        }
        let mut done = None;
        if let Some(worker) = &self.worker {
            loop {
                match worker.updates.try_recv() {
                    Ok(Update::Cells(cells)) => {
                        for cell in cells {
                            self.results
                                .insert((cell.domain.clone(), cell.strategy_id), cell);
                        }
                    }
                    Ok(Update::Done(result)) => {
                        done = Some(result);
                        break;
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        done = Some(Err("Диагностический worker завершился без отчёта.".into()));
                        break;
                    }
                }
            }
        }
        if let Some(result) = done {
            self.worker.take();
            match result {
                Ok(report) => {
                    self.results.clear();
                    for cell in report.cells {
                        self.results
                            .insert((cell.domain.clone(), cell.strategy_id), cell);
                    }
                    self.notice = match self.diagnostic_path {
                        DiagnosticPath::StrategyProbe => {
                            "Проверка стратегии завершена. Доступность не доказывает обход DPI."
                        }
                        DiagnosticPath::TunIngress
                            if self
                                .results
                                .values()
                                .all(|cell| cell.actual_modification.is_none()) =>
                        {
                            "Нет подтверждённых результатов захвата. Смотрите причины в ячейках."
                        }
                        DiagnosticPath::TunIngress => {
                            "Проверка через TUN завершена. Доступность не доказывает обход DPI."
                        }
                    }
                    .into();
                }
                Err(error) => self.notice = error,
            }
        }
        if self.report_context.as_ref().is_some_and(|c| c.stale) {
            for cell in self.results.values_mut() {
                cell.stale = true;
            }
        }
    }

    fn open_routing(&mut self) {
        let result = (|| {
            let bytes = crate::config::editor_bytes(&self.path).map_err(|e| e.to_string())?;
            let document = Document::parse(
                std::str::from_utf8(&bytes).map_err(|_| "Некорректный UTF-8".to_owned())?,
            )
            .map_err(|e| e.to_string())?;
            let panel = RoutingPanel::for_standalone(&document, &self.path);
            Ok::<_, String>((panel, document, bytes))
        })();
        match result {
            Ok(panel) => self.routing = Some(panel),
            Err(error) => self.notice = error,
        }
    }

    fn routing_key(&mut self, key: KeyEvent) {
        let Some((mut panel, document, bytes)) = self.routing.take() else {
            return;
        };
        if panel.key(key, None) {
            self.routing = Some((panel, document, bytes));
            return;
        }
        if !panel.save_requested {
            if panel.settings != panel.original {
                self.routing = Some((panel, document, bytes));
                self.review = Some(Review::DiscardRouting);
                self.review_scroll = 0;
                self.confirm_selected = false;
            } else {
                self.navigation = false;
                self.action = 0;
            }
            return;
        }
        panel.save_requested = false;
        let mut next = document.clone();
        let result = (|| {
            next.anti_dpi.revision = document
                .anti_dpi
                .revision
                .checked_add(1)
                .ok_or("Исчерпан номер ревизии".to_owned())?;
            next.anti_dpi.rules = panel.settings.rules.clone();
            next.anti_dpi.geodata =
                match (&panel.settings.geodata_directory, &panel.settings.datasets) {
                    (Some(directory), Some(manifest)) => Some(crate::anti_dpi::GeoData {
                        directory: directory.clone(),
                        manifest: manifest.clone(),
                    }),
                    (None, None) => None,
                    _ => return Err("Неполная пара GeoData".into()),
                };
            next.prepare().map_err(|e| e.to_string())?;
            Ok::<(), String>(())
        })();
        match result {
            Ok(()) => {
                #[allow(unused_mut)]
                let mut draft = Draft::new(document, Some(bytes));
                #[cfg(windows)]
                if let Some(session) = &self.session {
                    let status = session.control.status();
                    if !status.admitting || !session.control.matches(status.binding) {
                        panel.message = "Дождитесь готовности подключения.".into();
                        self.routing =
                            Some((panel, draft.original, draft.expected.unwrap_or_default()));
                        return;
                    }
                    draft.live_review = Some(status.binding);
                }
                #[cfg(all(windows, target_arch = "x86_64"))]
                if self.tun_state == TunState::Connected {
                    let pin = self
                        .broker
                        .as_ref()
                        .filter(|b| !b.management_only())
                        .and_then(|b| b.snapshot().release);
                    if pin.is_none() {
                        panel.message = "Сначала отключите TUN.".into();
                        self.routing =
                            Some((panel, draft.original, draft.expected.unwrap_or_default()));
                        return;
                    }
                    draft.tun_review = pin;
                }
                draft.routing_review = Some(panel);
                self.review = Some(Review::Save(Box::new(draft), next));
                self.confirm_selected = false;
                self.review_scroll = 0;
            }
            Err(error) => {
                panel.message = error;
                self.routing = Some((panel, document, bytes));
            }
        }
    }

    fn open_settings(&mut self) {
        let result = (|| {
            let bytes = crate::config::editor_bytes(&self.path).map_err(|e| e.to_string())?;
            let document = Document::parse(
                std::str::from_utf8(&bytes).map_err(|_| "Некорректный UTF-8".to_owned())?,
            )
            .map_err(|e| e.to_string())?;
            Ok::<_, String>(Draft::new(document, Some(bytes)))
        })();
        match result {
            Ok(draft) => self.draft = Some(draft),
            Err(error) => self.notice = format!("Файл не изменён: {error}. Откройте исправный файл или создайте новый по другому пути."),
        }
    }

    fn select_sites(&mut self) {
        self.open_settings();
        if let Some(draft) = &mut self.draft {
            draft.sites = Some(SitePicker::new(&draft.original));
        }
    }

    #[cfg(test)]
    fn add_sites(&mut self) {
        self.open_settings();
        if let Some(draft) = &mut self.draft {
            draft.adding_sites = true;
            draft.move_to(SetupStep::Domains);
        }
    }

    #[cfg(test)]
    fn edit_sites(&mut self) {
        self.open_settings();
        if let Some(mut draft) = self.draft.take() {
            if Draft::simple_rule_indices(&draft.original).is_empty() {
                self.notice = "Нет простых списков сайтов. Для сложных правил используйте расширенный редактор.".into();
            } else {
                draft.adding_sites = true;
                draft.move_to(SetupStep::RulePick);
                self.draft = Some(draft);
            }
        }
    }

    fn create_config(&mut self) {
        if !std::fs::symlink_metadata(&self.path)
            .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
        {
            self.notice = "Файл уже существует; создание не перезаписывает его.".into();
            return;
        }
        match Document::parse(include_str!("../../../../examples/anti-dpi.toml")) {
            Ok(doc) => self.draft = Some(Draft::new(doc, None)),
            Err(error) => self.notice = error.to_string(),
        }
    }

    fn restore_save_draft(&mut self, mut draft: Draft) {
        if let Some(panel) = draft.routing_review.take() {
            if let Some(bytes) = draft.expected.take() {
                self.routing = Some((panel, draft.original, bytes));
                return;
            }
        }
        self.draft = Some(draft);
    }

    fn preview_draft(&mut self, mut draft: Draft) {
        match draft.next_document() {
            Ok(next) => {
                #[cfg(windows)]
                {
                    draft.live_review = None;
                    if let Some(session) = &self.session {
                        let status = session.control.status();
                        if !status.admitting
                            || !session.control.matches(status.binding)
                            || next.anti_dpi.proxy != draft.original.anti_dpi.proxy
                            || next.anti_dpi.ingress_mode != draft.original.anti_dpi.ingress_mode
                        {
                            draft.error =
                                "Для изменения режима или локальных адресов сначала отключитесь."
                                    .into();
                            self.draft = Some(draft);
                            return;
                        }
                        draft.live_review = Some(status.binding);
                    }
                }
                #[cfg(all(windows, target_arch = "x86_64"))]
                {
                    draft.tun_review = None;
                    if self.tun_state == TunState::Connected {
                        let pin = self
                            .broker
                            .as_ref()
                            .filter(|b| !b.management_only())
                            .and_then(|b| b.snapshot().release);
                        if pin.is_none()
                            || next.anti_dpi.ingress_mode != draft.original.anti_dpi.ingress_mode
                            || !next.anti_dpi.consent.direct_egress
                            || next.anti_dpi.resolver.is_none()
                        {
                            draft.error = "Для этого изменения сначала отключите TUN.".into();
                            self.draft = Some(draft);
                            return;
                        }
                        draft.tun_review = pin;
                    }
                }
                self.review = Some(Review::Save(Box::new(draft), next));
                self.review_scroll = 0;
                self.confirm_selected = false;
            }
            Err(error) => {
                draft.error = format!("Проверьте введённые данные: {error}");
                self.draft = Some(draft);
            }
        }
    }

    fn wizard_key(&mut self, mut draft: Draft, code: KeyCode) {
        use SetupStep::*;
        if code == KeyCode::Esc {
            let previous = match draft.step {
                Mode => {
                    self.notice = "Настройка отменена; файл не создан.".into();
                    return;
                }
                Settings | Advanced | RulePick => {
                    self.notice = "Черновик отменён; файл не изменён.".into();
                    return;
                }
                Domains if draft.edit_rule.is_some() => {
                    draft.edit_rule = None;
                    draft.delete_rule = false;
                    draft.values[4].clear();
                    RulePick
                }
                Domains if draft.adding_sites => {
                    self.notice = "Добавление сайтов отменено; правила не изменены.".into();
                    return;
                }
                Domains => Mode,
                DomainInput => Domains,
                Dns => {
                    if !draft.first_run() {
                        Settings
                    } else {
                        Mode
                    }
                }
                CustomDns => Dns,
                Direct => {
                    if draft.first_run() {
                        Mode
                    } else {
                        Settings
                    }
                }
                Modify => Direct,
            };
            if let Some(values) = draft.input_backup.take() {
                draft.values = values;
            }
            if previous == Settings {
                draft = Draft::new(draft.original, draft.expected);
            }
            draft.move_to(previous);
            self.draft = Some(draft);
            return;
        }
        if draft.step == RulePick {
            let indices = Draft::simple_rule_indices(&draft.original);
            match code {
                KeyCode::Up | KeyCode::BackTab => draft.choice = draft.choice.saturating_sub(1),
                KeyCode::Down | KeyCode::Tab => {
                    draft.choice = (draft.choice + 1).min(indices.len().saturating_sub(1))
                }
                KeyCode::Enter => {
                    if let Some(&index) = indices.get(draft.choice) {
                        draft.values[4] = draft.original.anti_dpi.rules[index]
                            .domains
                            .iter()
                            .map(|d| d.strip_prefix("full:").unwrap_or(d))
                            .collect::<Vec<_>>()
                            .join(", ");
                        draft.edit_rule = Some(index);
                        draft.delete_rule = false;
                        draft.move_to(Domains);
                    }
                }
                _ => {}
            }
            self.draft = Some(draft);
            return;
        }
        if matches!(draft.step, DomainInput | CustomDns) {
            match code {
                KeyCode::Up | KeyCode::BackTab => draft.selected = 0,
                KeyCode::Down | KeyCode::Tab if draft.step == CustomDns => draft.selected = 1,
                KeyCode::Enter if draft.step == DomainInput => match draft.domain_values() {
                    Ok(_) => {
                        draft.input_backup = None;
                        draft.move_to(if draft.first_run() { Mode } else { Domains });
                    }
                    Err(error) => draft.error = error,
                },
                KeyCode::Enter if draft.step == CustomDns && draft.selected == 0 => {
                    draft.selected = 1
                }
                KeyCode::Enter if draft.step == CustomDns => {
                    if draft.values[0].trim().is_empty() || draft.values[1].trim().is_empty() {
                        draft.error = "Нужны имя DNS-сервера и доверенные адреса.".into();
                    } else {
                        match draft.next_document() {
                            Ok(_) => {
                                draft.input_backup = None;
                                if !draft.first_run() {
                                    self.preview_draft(draft);
                                    return;
                                }
                                draft.move_to(Mode);
                            }
                            Err(error) => draft.error = format!("Проверьте параметры DNS: {error}"),
                        }
                    }
                }
                KeyCode::Backspace => {
                    if let Some(i) = draft.input_index() {
                        draft.values[i].pop();
                        draft.error.clear();
                    }
                }
                KeyCode::Delete => {
                    if let Some(i) = draft.input_index() {
                        draft.values[i].clear();
                        draft.error.clear();
                    }
                }
                KeyCode::Char(ch) if !ch.is_control() => draft.paste(&ch.to_string()),
                _ => {}
            }
            self.draft = Some(draft);
            return;
        }
        let (_, _, items) = draft.wizard_choices();
        // Only Enter commits a highlighted option. Movement never grants
        // permission or changes a resolver.
        let code = if code == KeyCode::Enter {
            tui_widgets::action_key(&items, &mut draft.choice, code)
        } else {
            if matches!(
                code,
                KeyCode::Up
                    | KeyCode::Down
                    | KeyCode::Tab
                    | KeyCode::BackTab
                    | KeyCode::Home
                    | KeyCode::End
            ) {
                let _ = tui_widgets::action_key(&items, &mut draft.choice, code);
            }
            None
        };
        match (draft.step, code) {
            (Settings, Some(KeyCode::Char('1'))) => draft.move_to(Dns),
            (Settings, Some(KeyCode::Char('2'))) => draft.move_to(Direct),
            (Settings, Some(KeyCode::Char('3'))) => draft.move_to(Advanced),
            (Mode, Some(KeyCode::Char('1'))) => {
                if cfg!(all(windows, target_arch = "x86_64")) {
                    draft.original.anti_dpi.ingress_mode = if draft.original.anti_dpi.ingress_mode
                        == crate::config::IngressMode::Tun
                    {
                        crate::config::IngressMode::SystemProxy
                    } else {
                        crate::config::IngressMode::Tun
                    };
                }
            }
            (Mode, Some(KeyCode::Char('2'))) => draft.move_to(Domains),
            (Mode, Some(KeyCode::Char('3'))) => draft.move_to(Dns),
            (Mode, Some(KeyCode::Char('4'))) => {
                draft.flags[0] = !draft.flags[0];
                if !draft.flags[0] {
                    draft.flags[1] = false;
                    draft.flags[2] = false;
                }
                draft.error.clear();
            }
            (Mode, Some(KeyCode::Char('5'))) => {
                if draft.flags[0] {
                    draft.flags[1] = !draft.flags[1];
                    if !draft.flags[1] {
                        draft.flags[2] = false;
                    }
                    draft.error.clear();
                } else {
                    draft.error = "Сначала разрешите прямой выход в сеть.".into();
                }
            }
            (Mode, Some(KeyCode::Char('6'))) => {
                self.preview_draft(draft);
                return;
            }
            (Mode, Some(KeyCode::Char('7'))) => draft.move_to(Advanced),
            (Domains, Some(KeyCode::Char('1'))) => {
                self.setup_catalogue_return = Some((
                    std::mem::take(&mut self.selected),
                    std::mem::take(&mut self.filter),
                    self.row,
                    self.offset,
                ));
                self.selected = draft.values[4]
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .filter(|s| !s.is_empty())
                    .filter(|s| {
                        self.catalog
                            .entries()
                            .iter()
                            .any(|e| e.hostname == *s && !e.excluded)
                    })
                    .map(str::to_owned)
                    .collect();
                self.filter.clear();
                self.row = 0;
                self.offset = 0;
                self.catalogue_draft = Some(draft);
                self.open_page(DIAGNOSTICS);
                self.notice = "Отметьте нужные сайты. Enter — принять выбор; Esc — назад. Проверки не запускаются.".into();
                return;
            }
            (Domains, Some(KeyCode::Char('2'))) => {
                draft.input_backup = Some(draft.values.clone());
                draft.move_to(DomainInput);
            }
            (Domains, Some(KeyCode::Char('4'))) if draft.edit_rule.is_some() => {
                draft.delete_rule = true;
                self.preview_draft(draft);
                return;
            }
            (Domains, Some(KeyCode::Char('3'))) => {
                draft.delete_rule = false;
                match draft.domain_values() {
                    Ok(_) if draft.adding_sites => {
                        self.preview_draft(draft);
                        return;
                    }
                    Ok(_) => draft.move_to(Mode),
                    Err(error) => draft.error = error,
                }
            }
            (Dns, Some(KeyCode::Char('1' | '2'))) => {
                // Bundled public DoH endpoints, from the providers' official
                // documentation: developers.cloudflare.com/1.1.1.1/infrastructure/network-operators/
                // and docs.quad9.net/services/. No implicit resolver or fallback.
                let cloudflare = code == Some(KeyCode::Char('1'));
                let (host, ips) = if cloudflare {
                    ("cloudflare-dns.com", "1.1.1.1, 1.0.0.1")
                } else {
                    ("dns.quad9.net", "9.9.9.9, 149.112.112.112")
                };
                draft.values[0] = host.into();
                draft.values[1] = ips.into();
                if !draft.first_run() {
                    self.preview_draft(draft);
                    return;
                }
                draft.move_to(Mode);
            }
            (Dns, Some(KeyCode::Char('3'))) => {
                draft.input_backup = Some(draft.values.clone());
                draft.move_to(CustomDns);
            }
            (Dns, Some(KeyCode::Char('4'))) => {
                draft.values[0].clear();
                draft.values[1].clear();
                if !draft.first_run() {
                    self.preview_draft(draft);
                    return;
                }
                draft.move_to(Mode);
            }
            (Direct, Some(KeyCode::Char('1'))) => {
                draft.flags[0] = false;
                draft.flags[1] = false;
                draft.flags[2] = false;
                self.preview_draft(draft);
                return;
            }
            (Direct, Some(KeyCode::Char('2'))) => {
                draft.flags[0] = true;
                draft.move_to(Modify);
            }
            (Modify, Some(KeyCode::Char('1' | '2'))) => {
                draft.flags[1] = code == Some(KeyCode::Char('2'));
                if draft.first_run() || !draft.flags[1] {
                    draft.flags[2] = false;
                }
                self.preview_draft(draft);
                return;
            }
            _ => {}
        }
        self.draft = Some(draft);
    }

    fn site_picker_key(&mut self, mut draft: Draft, code: KeyCode) {
        let picker = draft.sites.as_mut().expect("site picker");
        if let Some((custom, mut value)) = picker.input.take() {
            match code {
                KeyCode::Esc => {}
                KeyCode::Enter if custom => {
                    let result = crate::routing::domain_name(value.trim())
                        .map_err(|_| "Введите домен без https:// и пути.".to_owned())
                        .and_then(|host| {
                            Catalog::build(&Overlay {
                                custom: vec![host.clone()],
                                ..Overlay::default()
                            })
                            .map(|_| host)
                            .map_err(|e| e.to_string())
                        });
                    match result {
                        Ok(host) => {
                            picker.custom.insert(host.clone());
                            picker.selected.insert(host);
                            picker.filter.clear();
                            picker.row = 0;
                            draft.error.clear();
                        }
                        Err(error) => {
                            draft.error = error;
                            picker.input = Some((custom, value));
                        }
                    }
                }
                KeyCode::Enter => {
                    picker.filter = value.to_lowercase();
                    picker.row = 0;
                }
                KeyCode::Backspace => {
                    value.pop();
                    picker.input = Some((custom, value));
                }
                KeyCode::Char(ch) if !ch.is_control() && value.len() < 253 => {
                    value.push(ch);
                    picker.input = Some((custom, value));
                }
                _ => picker.input = Some((custom, value)),
            }
        } else {
            let rows = picker.rows(&self.catalog);
            match code {
                KeyCode::Esc => {
                    self.notice = "Изменения сайтов отменены.".into();
                    return;
                }
                KeyCode::Up | KeyCode::BackTab => picker.row = picker.row.saturating_sub(1),
                KeyCode::Down | KeyCode::Tab => {
                    picker.row = (picker.row + 1).min(rows.len().saturating_sub(1))
                }
                KeyCode::PageUp => picker.row = picker.row.saturating_sub(12),
                KeyCode::PageDown => {
                    picker.row = (picker.row + 12).min(rows.len().saturating_sub(1))
                }
                KeyCode::Char(' ') | KeyCode::Delete => {
                    if let Some((host, _)) = rows.get(picker.row) {
                        if !picker.selected.remove(host) && code != KeyCode::Delete {
                            picker.selected.insert(host.clone());
                        }
                    }
                }
                KeyCode::Char('/') => picker.input = Some((false, picker.filter.clone())),
                KeyCode::Char('+') => picker.input = Some((true, String::new())),
                KeyCode::Enter if picker.selected != picker.initial => {
                    self.preview_draft(draft);
                    return;
                }
                _ => {}
            }
        }
        self.draft = Some(draft);
    }

    fn draft_key(&mut self, code: KeyCode) {
        let Some(mut draft) = self.draft.take() else {
            return;
        };
        if draft.sites.is_some() {
            self.site_picker_key(draft, code);
            return;
        }
        if draft.step != SetupStep::Advanced {
            self.wizard_key(draft, code);
            return;
        }
        match code {
            KeyCode::Esc => {
                if draft.first_run() {
                    draft.move_to(SetupStep::Mode);
                    self.draft = Some(draft);
                } else {
                    self.draft = Some(Draft::new(draft.original, draft.expected));
                }
                return;
            }
            KeyCode::Up | KeyCode::BackTab => draft.selected = draft.selected.saturating_sub(1),
            KeyCode::Down | KeyCode::Tab => {
                draft.selected = (draft.selected + 1).min(draft.count() - 1)
            }
            KeyCode::F(5) => match draft.next_document() {
                Ok(next) => {
                    self.review = Some(Review::Save(Box::new(draft), next));
                    self.review_scroll = 0;
                    self.confirm_selected = false;
                    return;
                }
                Err(error) => draft.error = error,
            },
            KeyCode::Char(' ') | KeyCode::Enter if (4..=6).contains(&draft.selected) => {
                let index = draft.selected - 4;
                draft.flags[index] = !draft.flags[index];
                draft.error.clear();
            }
            KeyCode::Backspace => {
                if let Some(i) = draft.input_index() {
                    draft.values[i].pop();
                    draft.error.clear();
                }
            }
            KeyCode::Delete => {
                if let Some(i) = draft.input_index() {
                    draft.values[i].clear();
                    draft.error.clear();
                }
            }
            KeyCode::Char(ch) if !ch.is_control() => draft.paste(&ch.to_string()),
            _ => {}
        }
        self.draft = Some(draft);
    }

    fn open_page(&mut self, page: usize) {
        self.page = page.min(SECTIONS.len() - 1);
        self.navigation = false;
        self.action = 0;
        self.diagnostic_menu = false;
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    fn maintenance_actions(&self) -> Vec<ActionItem> {
        if self.session.is_some()
            || self.broker.is_some()
            || matches!(
                self.tun_state,
                TunState::Connected | TunState::Preparing | TunState::Stopping | TunState::Recovery
            )
        {
            return Vec::new();
        }
        // Unknown ordinary-user observations permit a reviewed privileged
        // preview only, not a direct change to the installed components.
        let options: &[(char, &'static str)] = match self.tun_state {
            TunState::Unavailable(
                SetupIssue::MissingInstallation | SetupIssue::IncompleteInstallation,
            ) => &[],
            TunState::Unavailable(SetupIssue::RetirementPending) => &[
                ('x', "Завершить удаление TUN"),
                ('k', "Восстановить компоненты TUN"),
            ],
            TunState::Unavailable(SetupIssue::MaintenancePending) => {
                &[('u', "Завершить обновление TUN")]
            }
            TunState::Disconnected => &[
                ('u', "Обновить компоненты TUN"),
                ('x', "Удалить компоненты TUN"),
            ],
            _ => &[
                ('u', "Обновить компоненты TUN"),
                ('x', "Удалить компоненты TUN"),
                ('k', "Переустановить компоненты TUN"),
            ],
        };
        options
            .iter()
            .map(|&(key, label)| ActionItem { key, label })
            .collect()
    }

    fn actions(&self) -> Vec<ActionItem> {
        let item = |key, label| ActionItem { key, label };
        match self.page {
            CONNECTION => {
                let document = Document::read(&self.path).ok();
                let state = self.connection_view(document.as_ref());
                let mut actions = state.primary().into_iter().collect::<Vec<_>>();
                let ready = document.as_ref().is_some_and(|doc| {
                    doc.anti_dpi.resolver.is_some() && doc.anti_dpi.consent.direct_egress
                });
                #[cfg(all(windows, target_arch = "x86_64"))]
                {
                    if !self.owner_active()
                        && self.broker.as_ref().is_none_or(|b| b.management_only())
                        && !matches!(self.tun_state, TunState::Preparing | TunState::Stopping)
                    {
                        actions.push(item('m', "Проверить владельца / восстановление TUN"));
                    }
                    // Pending transactions remain explicit primary actions on
                    // the connection screen; routine maintenance lives in Settings.
                    if state == ConnectionView::Retired {
                        for action in self.maintenance_actions() {
                            if !actions.iter().any(|existing| existing.key == action.key) {
                                actions.push(action);
                            }
                        }
                    }
                    if self.selected_tun()
                        && state == ConnectionView::Unknown
                        && self.broker.is_none()
                        && ready
                    {
                        actions.push(item('i', "Проверить и подключить TUN"));
                    }
                    if document.is_some() && !self.owner_active() && !self.tun_state.busy() {
                        actions.push(item(
                            'g',
                            if self.selected_tun() {
                                "Выбрать системный прокси"
                            } else {
                                "Выбрать TUN"
                            },
                        ));
                    }
                }
                #[cfg(windows)]
                if let Some(doc) = &document {
                    if self.owner_active() && self.applied_revision != Some(doc.anti_dpi.revision) {
                        actions.push(item('a', "Применить сохранённые изменения"));
                    } else if ready
                        && state == ConnectionView::Ready
                        && !self.selected_tun()
                        && !self.newly_saved
                        && Candidate::read(&self.path).is_ok_and(|candidate| {
                            candidate.floor_absent().is_ok_and(|absent| absent)
                        })
                    {
                        actions.push(item('e', "Первичное подключение (новый профиль)"));
                    }
                }
                #[cfg(not(windows))]
                let _ = ready;
                if document.is_some() && !actions.iter().any(|a| a.key == 't') {
                    actions.push(item('t', "Настройки подключения"));
                }
                actions.push(item('o', "Открыть папку журналов"));
                actions.push(item('l', "Экспорт журналов"));
                actions.push(item('j', "Подробности подключения"));
                actions
            }
            ROUTING => {
                if let Ok(doc) = Document::read(&self.path) {
                    let _ = doc;
                    vec![item('w', "Выбрать сайты"), item('r', "Расширенные правила")]
                } else if std::fs::symlink_metadata(&self.path)
                    .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
                {
                    vec![item('n', "Сначала настроить Anti-DPI")]
                } else {
                    vec![item('t', "Проверить конфигурацию")]
                }
            }
            SETTINGS => {
                let items = vec![
                    item('t', "Настроить DNS и разрешения"),
                    item('l', "Экспорт журналов"),
                    item('o', "Открыть папку журналов"),
                ];
                #[cfg(all(windows, target_arch = "x86_64"))]
                let items = {
                    let mut items = items;
                    items.extend(self.maintenance_actions());
                    items
                };
                items
            }
            _ => Vec::new(),
        }
    }

    fn selected_recommendation(&self) -> Option<&CellResult> {
        if self.diagnostic_path != DiagnosticPath::StrategyProbe
            || self.group != 0
            || self.worker.is_some()
            || !self.report_only
            || !self
                .report_context
                .as_ref()
                .is_some_and(|context| !context.stale && context.epoch.is_some())
        {
            return None;
        }
        let visible = self.visible();
        let host = &visible.get(self.row)?.hostname;
        let direct = self.results.get(&(host.clone(), "direct"))?;
        recommend_tcp(
            direct,
            self.results.values().filter(|cell| cell.domain == *host),
        )
    }

    fn recommend_route(&mut self) {
        // Suggestions are not strategy pins, consent or production evidence.
        // Recheck the report against current files and the network before
        // constructing a guarded, separately reviewed routing draft.
        let Some(cell) = self.selected_recommendation().cloned() else {
            self.notice = "Нет сопоставимого успешного результата Anti-DPI.".into();
            return;
        };
        let Some(context) = &self.report_context else {
            return;
        };
        if context.epoch.is_none() || !context.current(&self.path, &self.overlay_path) {
            self.mark_stale();
            self.notice = "Условия изменились. Повторите диагностику.".into();
            return;
        }
        if cell.policy_action == Some(crate::anti_dpi::Decision::Modify) {
            self.notice = "Для сайта уже действует правило Anti-DPI; рабочий движок сам выбирает доступный способ.".into();
            return;
        }
        let expected = context.config.clone();
        self.open_settings();
        let Some(mut draft) = self.draft.take() else {
            return;
        };
        if draft.expected.as_ref() != Some(&expected) {
            self.mark_stale();
            self.notice = "Файл изменился. Повторите диагностику.".into();
            return;
        }
        if !draft.flags[0] || !draft.flags[1] {
            self.notice = "Сначала отдельно разрешите Anti-DPI и прямой выход в настройках.".into();
            return;
        }
        draft.adding_sites = true;
        draft.diagnostic_proposal = true;
        draft.values[4] = cell.domain;
        draft.move_to(SetupStep::Domains);
        // Never reorder an earlier rule. Refuse a suggestion that would be
        // shadowed even at the exact observed endpoint.
        let effective = draft
            .next_document()
            .ok()
            .and_then(|next| next.prepare().ok())
            .zip(cell.endpoint)
            .is_some_and(|(policy, endpoint)| {
                policy.classify_resolved(&draft.values[4], &[endpoint.ip()])
                    == crate::anti_dpi::Decision::Modify
            });
        if !effective {
            self.notice =
                "Более раннее правило имеет приоритет. Проверьте маршрутизацию вручную.".into();
            return;
        }
        self.preview_draft(draft);
    }

    fn toggle_udp_endpoint(&mut self, key: char) {
        let Some(host) = self
            .visible()
            .get(self.row)
            .filter(|entry| !entry.excluded)
            .map(|entry| entry.hostname.clone())
        else {
            return;
        };
        let mut next = self.overlay.clone();
        let list = match key {
            'h' => &mut next.quic_v1,
            'H' => &mut next.quic_v2,
            'S' => &mut next.stun,
            _ => return,
        };
        if list.contains(&host) {
            list.retain(|entry| entry != &host);
        } else {
            list.push(host);
        }
        self.set_overlay(next);
    }

    fn diagnostic_actions(&self) -> Vec<ActionItem> {
        let item = |key, label| ActionItem { key, label };
        if self.report_only {
            let mut items = vec![
                item('j', "Объяснить выбранный результат"),
                item(
                    'y',
                    if self.strategy_details {
                        "Краткие результаты"
                    } else {
                        "Подробные результаты стратегий"
                    },
                ),
                item('v', "Вернуться к каталогу сайтов"),
                item(
                    'g',
                    match self.diagnostic_path {
                        DiagnosticPath::StrategyProbe => "Через TUN",
                        DiagnosticPath::TunIngress => "Проверка стратегии",
                    },
                ),
            ];
            if self.strategy_details {
                items.extend([
                    item('[', "Предыдущий протокол"),
                    item(']', "Следующий протокол"),
                ]);
            }
            if self.selected_recommendation().is_some() {
                items.push(item('u', "Добавить сайт в Anti-DPI"));
            }
            if !self.results.is_empty() {
                items.extend([
                    item('b', "Повторить неуспешные проверки"),
                    item('z', "Сохранить обезличенный отчёт"),
                ]);
            }
            items
        } else {
            let mut items = vec![
                item('k', "Проверить отмеченные сайты"),
                item(' ', "Отметить / снять отметку с сайта"),
                item('/', "Найти сайт"),
                item('i', "Добавить свой сайт"),
                item('s', "Отметить все видимые сайты"),
                item('c', "Очистить выбор"),
                item('x', "Исключить / вернуть сайт"),
                item('R', "Вернуть исключённые сайты"),
                item('h', "Указать / снять свой QUIC v1 (UDP 443)"),
                item('H', "Указать / снять свой QUIC v2 (UDP 443)"),
                item('S', "Указать / снять STUN для сервера (UDP 3478)"),
                item(
                    'g',
                    match self.diagnostic_path {
                        DiagnosticPath::StrategyProbe => "Через TUN",
                        DiagnosticPath::TunIngress => "Проверка стратегии",
                    },
                ),
            ];
            if !self.report_hosts.is_empty() {
                items.push(item('v', "Открыть последний отчёт"));
            }
            items
        }
    }

    fn owner_active(&self) -> bool {
        #[cfg(windows)]
        {
            self.session.is_some()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    fn begin_export(&mut self) {
        if self.results.is_empty() || self.worker.is_some() {
            self.notice = "Сначала завершите диагностическое задание.".into();
            return;
        }
        let report = Report {
            catalog_version: VERSION,
            catalog_digest: Catalog::builtin_digest(),
            plan_digest: [0; 32],
            cells: self.results.values().cloned().collect(),
        };
        self.review = Some(Review::Export(
            report.anonymous_summary(),
            self.path.with_file_name("anti-dpi-diagnostic-report.txt"),
        ));
        self.review_scroll = 0;
        self.confirm_selected = false;
    }

    fn begin_review(&mut self, enroll: Option<bool>) {
        #[cfg(all(windows, target_arch = "x86_64"))]
        if enroll.is_some() && self.selected_tun() {
            if let TunState::Unavailable(issue) = self.tun_state {
                self.open_page(CONNECTION);
                self.notice = setup_text(issue).into();
                return;
            }
        }
        self.review_scroll = 0;
        self.confirm_selected = false;
        match enroll {
            Some(enroll) => match Candidate::read(&self.path) {
                Ok(candidate) => self.review = Some(Review::Policy(candidate, enroll)),
                Err(error) => self.notice = error.to_string(),
            },
            None => {
                if self.selected.is_empty() {
                    self.notice =
                        "Сначала отметьте хотя бы один сайт пробелом или через меню действий."
                            .into();
                    return;
                }
                let hosts = self.selected.iter().cloned().collect::<Vec<_>>();
                let overlay = self
                    .overlay_bytes
                    .as_ref()
                    .map(|_| self.overlay_path.as_path());
                #[cfg(all(windows, target_arch = "x86_64"))]
                if self.diagnostic_path == DiagnosticPath::TunIngress {
                    if self.tun_state != TunState::Connected {
                        self.notice = "Сначала подключите TUN в разделе подключения.".into();
                        return;
                    }
                    let plan = match Plan::prepare_for(
                        &self.path,
                        overlay,
                        &hosts,
                        self.diagnostic_path,
                    ) {
                        Ok(plan) => plan,
                        Err(error) => {
                            self.notice = error.to_string();
                            return;
                        }
                    };
                    let path = self.path.clone();
                    self.start_tun(move || {
                        TunResult::DiagnosticPreview(
                            tun_call(tun_service::preview_diagnostic(&path, &plan))
                                .map(|binding| (Box::new(plan), binding)),
                        )
                    });
                    return;
                }
                match Plan::prepare_for(&self.path, overlay, &hosts, self.diagnostic_path) {
                    Ok(plan) => self.review = Some(Review::Diagnostic(plan)),
                    Err(error) => self.notice = error.to_string(),
                }
            }
        }
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    fn review_tun_management(&mut self) {
        if self.session.is_some()
            || self.broker.as_ref().is_some_and(|b| !b.management_only())
            || matches!(self.tun_state, TunState::Preparing | TunState::Stopping)
        {
            self.notice = "Сначала завершите текущее управление.".into();
            return;
        }
        match tun_service::setup::BrokerPlan::prepare_management() {
            Ok(plan) => {
                self.review = Some(Review::TunBroker(plan));
                self.review_scroll = 0;
                self.confirm_selected = false;
            }
            Err(_) => {
                self.notice = "Не удалось проверить исполняемый файл для управления TUN.".into()
            }
        }
    }

    fn show_log_directory(&mut self, result: io::Result<()>) {
        self.trace_viewport.reset();
        let message = match result {
            Ok(()) => "Запрошено открытие папки журналов. Если Проводник не открылся, используйте путь ниже.".into(),
            Err(error) => format!("Не удалось открыть папку журналов: {:?}.", error.kind()),
        };
        self.trace_result = Some(format!(
            "{message}\n\n{}",
            crate::diagnostics::trace_status()
        ));
    }

    fn log_shortcut(&mut self, code: KeyCode, open: impl FnOnce() -> io::Result<()>) -> bool {
        if code != KeyCode::F(8) {
            return false;
        }
        self.show_log_directory(open());
        true
    }

    fn key(&mut self, code: KeyCode) -> Result<bool, TuiError> {
        if self.log_shortcut(code, crate::diagnostics::open_log_directory) {
            return Ok(false);
        }
        if self.trace_result.is_some() {
            match code {
                KeyCode::Esc | KeyCode::Enter => {
                    self.trace_result = None;
                    self.trace_viewport.reset();
                }
                KeyCode::Up => self.trace_viewport.move_by(-1),
                KeyCode::Down => self.trace_viewport.move_by(1),
                KeyCode::PageUp => self
                    .trace_viewport
                    .move_by(-(self.trace_viewport.page.get() as isize)),
                KeyCode::PageDown => self
                    .trace_viewport
                    .move_by(self.trace_viewport.page.get() as isize),
                KeyCode::Home => self.trace_viewport.move_by(isize::MIN),
                KeyCode::End => self.trace_viewport.move_by(isize::MAX),
                _ => {}
            }
            return Ok(false);
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        if self.tun_task.is_some()
            || (self.broker.is_some()
                && matches!(self.tun_state, TunState::Preparing | TunState::Stopping))
        {
            if code == KeyCode::Esc && self.tun_state == TunState::Preparing {
                if let Some(broker) = &self.broker {
                    if broker.cancel_preparation() {
                        self.notice =
                            "Отмена подключения запрошена. Безопасное завершение подготовки…"
                                .into();
                    }
                }
            }
            return Ok(false);
        }
        #[cfg(windows)]
        if self.apply_reply.is_some() {
            return Ok(false);
        }
        if self.help {
            if matches!(code, KeyCode::Esc | KeyCode::F(1)) {
                self.help = false;
            }
            return Ok(false);
        }
        if self.draft.is_some() {
            self.draft_key(code);
            return Ok(false);
        }
        if let Some((custom, mut text)) = self.editing.take() {
            match code {
                KeyCode::Esc => {}
                KeyCode::Enter => {
                    if custom {
                        let mut next = self.overlay.clone();
                        next.custom.push(text);
                        self.set_overlay(next);
                    } else {
                        self.filter = text.to_ascii_lowercase();
                        self.row = 0;
                        self.offset = 0;
                    }
                }
                KeyCode::Backspace => {
                    text.pop();
                    self.editing = Some((custom, text));
                }
                KeyCode::Char(ch) if !ch.is_control() && text.len() < 253 => {
                    text.push(ch);
                    self.editing = Some((custom, text));
                }
                _ => self.editing = Some((custom, text)),
            }
            return Ok(false);
        }
        if self.review.is_some() {
            match code {
                KeyCode::Esc => match self.review.take() {
                    Some(Review::Save(draft, _)) => self.restore_save_draft(*draft),
                    #[cfg(all(windows, target_arch = "x86_64"))]
                    Some(Review::TunMaintenance(_, _)) => {
                        self.broker = None;
                        self.tun_checked = None;
                        self.notice = "Обслуживание отменено до изменения компонентов.".into();
                    }
                    _ => {}
                },
                KeyCode::Left | KeyCode::Right | KeyCode::Tab | KeyCode::BackTab => {
                    self.confirm_selected = !self.confirm_selected
                }
                KeyCode::Enter if !self.confirm_selected => match self.review.take() {
                    Some(Review::Save(draft, _)) => self.restore_save_draft(*draft),
                    #[cfg(all(windows, target_arch = "x86_64"))]
                    Some(Review::TunMaintenance(_, _)) => {
                        self.broker = None;
                        self.tun_checked = None;
                        self.notice = "Обслуживание отменено до изменения компонентов.".into();
                    }
                    _ => {}
                },
                KeyCode::Up => self.review_scroll = self.review_scroll.saturating_sub(1),
                KeyCode::Down => self.review_scroll = self.review_scroll.saturating_add(1),
                KeyCode::PageUp => self.review_scroll = self.review_scroll.saturating_sub(10),
                KeyCode::PageDown => self.review_scroll = self.review_scroll.saturating_add(10),
                KeyCode::Enter | KeyCode::Char('y')
                    if self.confirm_selected || code == KeyCode::Char('y') =>
                {
                    if let Some(review) = self.review.take() {
                        match review {
                            Review::Save(draft, next) => {
                                if draft.diagnostic_proposal
                                    && !self.report_context.as_ref().is_some_and(|context| {
                                        context.epoch.is_some()
                                            && context.current(&self.path, &self.overlay_path)
                                            && draft.expected.as_ref() == Some(&context.config)
                                    })
                                {
                                    self.mark_stale();
                                    self.notice = "Условия изменились. Правило не сохранено; повторите диагностику.".into();
                                    return Ok(false);
                                }
                                #[cfg(windows)]
                                if match (&self.session, draft.live_review) {
                                    (Some(session), Some(binding)) => {
                                        !session.control.matches(binding)
                                    }
                                    (None, None) => false,
                                    _ => true,
                                } {
                                    self.notice = "Состояние подключения изменилось. Повторите подтверждение.".into();
                                    self.restore_save_draft(*draft);
                                    return Ok(false);
                                }
                                #[cfg(all(windows, target_arch = "x86_64"))]
                                {
                                    let current = self
                                        .broker
                                        .as_ref()
                                        .filter(|b| !b.management_only())
                                        .and_then(|b| b.snapshot().release);
                                    if (self.tun_state == TunState::Connected
                                        && (draft.tun_review.is_none()
                                            || current != draft.tun_review))
                                        || (draft.tun_review.is_some()
                                            && self.tun_state != TunState::Connected)
                                    {
                                        self.notice =
                                            "Состояние TUN изменилось; повторите подтверждение."
                                                .into();
                                        self.restore_save_draft(*draft);
                                        return Ok(false);
                                    }
                                }
                                match next.save(&self.path, draft.expected.as_deref()) {
                                    Ok(()) => {
                                        self.notice =
                                            "Настройки сохранены. Сеть не запускалась.".into();
                                        self.applied_revision = None;
                                        self.newly_saved = draft.first_run() || self.newly_saved;
                                        self.mark_stale();
                                        self.open_page(CONNECTION);
                                        #[cfg(all(windows, target_arch = "x86_64"))]
                                        if let (Some(broker), Some(pin)) =
                                            (&self.broker, draft.tun_review)
                                        {
                                            match broker.apply(pin, &self.path, &next) {
                                                Ok(()) => {
                                                    self.tun_state = TunState::Preparing;
                                                    self.notice =
                                                        "Настройки сохранены. Переподключение TUN…"
                                                            .into();
                                                }
                                                Err(error) => {
                                                    self.notice = format!("Настройки сохранены, но не применены: {error}");
                                                }
                                            }
                                        }
                                        #[cfg(windows)]
                                        if let (Some(session), Some(binding)) =
                                            (&self.session, draft.live_review)
                                        {
                                            let apply = Candidate::read(&self.path)
                                                .and_then(|candidate| {
                                                    if candidate.document() != &next {
                                                        return Err(crate::config::ConfigError::new("anti_dpi", "saved policy changed before publication"));
                                                    }
                                                    session.control.apply_bound(binding, candidate)
                                                });
                                            match apply {
                                                Ok(reply) => {
                                                    self.apply_reply = Some(reply);
                                                    self.notice = "Настройки сохранены. Применение изменений…".into();
                                                }
                                                Err(error) => {
                                                    self.notice = format!("Настройки сохранены, но не применены: {error}.");
                                                }
                                            }
                                        }
                                    }
                                    Err(error) => {
                                        let mut draft = *draft;
                                        draft.error =
                                            format!("Сохранение не подтверждено: {error:?}");
                                        self.restore_save_draft(draft);
                                    }
                                }
                            }
                            Review::DiscardRouting => {
                                self.routing = None;
                                self.navigation = false;
                                self.action = 0;
                                self.notice = "Черновик маршрутизации отменён.".into();
                            }
                            Review::TraceExport => {
                                self.trace_viewport.reset();
                                self.trace_result = Some(crate::diagnostics::export_message());
                            }
                            Review::Export(summary, path) => {
                                use std::io::Write as _;
                                let result = std::fs::OpenOptions::new()
                                    .create_new(true)
                                    .write(true)
                                    .open(&path)
                                    .and_then(|mut file| {
                                        file.write_all(summary.as_bytes())?;
                                        file.sync_all()
                                    });
                                self.notice = match result {
                                Ok(()) => format!("Обезличенный отчёт сохранён: {}", path.display()),
                                Err(error) => format!("Экспорт не подтверждён: {error}. Существующий файл не перезаписывается."),
                            };
                            }
                            Review::Policy(candidate, enroll) => {
                                if candidate.document().anti_dpi.ingress_mode
                                    == crate::config::IngressMode::Tun
                                {
                                    #[cfg(all(windows, target_arch = "x86_64"))]
                                    {
                                        let revision = candidate.document().anti_dpi.revision;
                                        let digest = candidate.digest();
                                        self.start_tun(move || {
                                            TunResult::Action(
                                                tun_call(tun_service::publish(
                                                    candidate, digest, enroll,
                                                )),
                                                Some(revision),
                                            )
                                        });
                                    }
                                    #[cfg(not(all(windows, target_arch = "x86_64")))]
                                    {
                                        self.notice = "TUN доступен только на Windows x64.".into();
                                    }
                                    return Ok(false);
                                }
                                #[cfg(windows)]
                                if let Some(session) = &self.session {
                                    if enroll {
                                        self.notice =
                                            "Регистрация недоступна при активном владельце.".into();
                                    } else {
                                        match session.control.apply(candidate) {
                                            Ok(reply) => {
                                                self.apply_reply = Some(reply);
                                                self.notice =
                                                    "Apply выполняется владельцем…".into();
                                            }
                                            Err(error) => self.notice = error.to_string(),
                                        }
                                    }
                                    return Ok(false);
                                }
                                let revision = candidate.document().anti_dpi.revision;
                                let digest = candidate.digest();
                                let result = if enroll {
                                    candidate.enroll(digest)
                                } else {
                                    candidate.apply(digest)
                                };
                                if result.is_ok() {
                                    self.applied_revision = Some(revision);
                                    self.newly_saved = false;
                                    self.mark_stale();
                                }
                                self.notice = result.map_or_else(|e| e.to_string(),
                                |_| "Локальная политика применена; сеть и системный прокси не изменены.".into());
                            }
                            #[cfg(all(windows, target_arch = "x86_64"))]
                            Review::TunDiagnostic(plan, binding) => {
                                if self.diagnostic_path != DiagnosticPath::TunIngress
                                    || self.tun_state != TunState::Connected
                                {
                                    self.notice =
                                        "Состояние TUN изменилось. Повторите подтверждение.".into();
                                    return Ok(false);
                                }
                                let worker = Worker::start_tun(self.path.clone(), plan, binding)?;
                                self.results.clear();
                                self.report_hosts = self.selected.clone();
                                self.report_only = true;
                                self.strategy_details = false;
                                self.group = 0;
                                self.column = 0;
                                self.filter.clear();
                                self.row = 0;
                                self.offset = 0;
                                self.report_context =
                                    ReportContext::read(&self.path, self.overlay_bytes.clone());
                                self.worker = Some(worker);
                                self.notice = "Проверка через TUN · Esc отменяет задание.".into();
                            }
                            Review::Diagnostic(plan) => {
                                if plan.path() != self.diagnostic_path {
                                    self.notice =
                                        "Режим диагностики изменился. Повторите подтверждение."
                                            .into();
                                    return Ok(false);
                                }
                                self.results.clear();
                                self.report_hosts = self.selected.clone();
                                self.report_only = true;
                                self.strategy_details = false;
                                self.group = 0;
                                self.column = 0;
                                self.filter.clear();
                                self.row = 0;
                                self.offset = 0;
                                self.report_context =
                                    ReportContext::read(&self.path, self.overlay_bytes.clone());
                                #[cfg(windows)]
                                if plan.path() == DiagnosticPath::StrategyProbe {
                                    if let Some(session) = &self.session {
                                        match Worker::start_owned(plan, &session.control) {
                                            Ok(worker) => {
                                                self.worker = Some(worker);
                                                self.notice =
                                                    "Диагностика в собственной сессии; Esc отменяет."
                                                        .into();
                                            }
                                            Err(error) => self.notice = error,
                                        }
                                        return Ok(false);
                                    }
                                }
                                self.worker = Some(Worker::start(plan)?);
                                self.notice =
                                    "Диагностика выполняется. Esc отменяет задание.".into();
                            }
                            #[cfg(all(windows, target_arch = "x86_64"))]
                            Review::TunSetup(plan) => {
                                self.start_tun(move || TunResult::Action(plan.launch(), None));
                            }
                            #[cfg(all(windows, target_arch = "x86_64"))]
                            Review::TunBroker(plan) => {
                                let managing = plan.manages();
                                match tun_service::setup::Broker::start(plan) {
                                    Ok(broker) => {
                                        self.broker = Some(broker);
                                        self.broker_generation = 0;
                                        self.tun_state = TunState::Preparing;
                                        self.applied_revision = None;
                                        self.tun_status_task = None;
                                        self.mark_stale();
                                        self.notice = if managing {
                                            "Проверка владельца TUN · подтвердите запрос Windows. Esc отменяет проверку.".into()
                                        } else {
                                            "Подготовка TUN · подтвердите запрос Windows. Esc отменяет до активации.".into()
                                        };
                                    }
                                    Err(error) => self.notice = error,
                                }
                            }
                            #[cfg(all(windows, target_arch = "x86_64"))]
                            Review::TunDisconnect(pin) => {
                                if let Some(broker) = &self.broker {
                                    match broker.disconnect(pin) {
                                        Ok(()) => {
                                            self.tun_state = TunState::Stopping;
                                            self.notice = "Отключение TUN…".into();
                                        }
                                        Err(error) => self.notice = error,
                                    }
                                    return Ok(false);
                                }
                                self.notice =
                                    "Управляющий процесс завершился. Повторите проверку владельца."
                                        .into();
                            }
                            #[cfg(all(windows, target_arch = "x86_64"))]
                            Review::TunMaintenance(op, pin) => {
                                match self.broker.as_ref().map(|b| b.commit_maintenance(op, pin)) {
                                    Some(Ok(())) => {
                                        self.tun_state = TunState::Preparing;
                                        self.notice = "Выполняется обслуживание TUN…".into();
                                    }
                                    Some(Err(error)) => self.notice = error,
                                    None => {
                                        self.notice =
                                            "Подтверждение устарело; повторите проверку.".into()
                                    }
                                }
                            }
                            #[cfg(all(windows, target_arch = "x86_64"))]
                            Review::TunRecover(pin, _) => {
                                if let Some(broker) = &self.broker {
                                    match broker.recover(pin) {
                                        Ok(()) => {
                                            self.tun_state = TunState::Stopping;
                                            self.notice = "Восстановление сети…".into();
                                        }
                                        Err(error) => self.notice = error,
                                    }
                                    return Ok(false);
                                }
                                self.notice = "Управляющий процесс завершился. Повторите проверку восстановления.".into();
                            }
                            #[cfg(windows)]
                            Review::Connect(candidate, review, enroll) => {
                                match OwnedSession::start(candidate, review, enroll) {
                                    Ok(session) => {
                                        self.session = Some(session);
                                        self.notice = "Подготовка listeners и WinINet…".into();
                                    }
                                    Err(error) => self.notice = error,
                                }
                            }
                            #[cfg(windows)]
                            Review::Recover(review) => {
                                self.notice = match crate::windows_system_proxy::recover_reviewed(review) {
                                Ok(_) => "Условное восстановление завершено; чужие изменения не перезаписывались.".into(),
                                Err(error) => format!("Восстановление не выполнено: {error:?}. Не изменяйте чужие настройки."),
                            };
                                self.os_checked = None;
                            }
                            #[cfg(windows)]
                            Review::Disconnect(exit) => {
                                if let Some(session) = &self.session {
                                    self.exit_after_stop = exit;
                                    session.control.disconnect();
                                    self.notice =
                                        "Отключение и условное восстановление настроек…".into();
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            return Ok(false);
        }
        if self.routing.is_some() {
            self.routing_key(KeyEvent::new(code, KeyModifiers::NONE));
            return Ok(false);
        }
        if self.catalogue_draft.is_some() {
            if matches!(code, KeyCode::F(3) | KeyCode::Esc | KeyCode::Enter) {
                let mut draft = self.catalogue_draft.take().unwrap();
                if code != KeyCode::Esc {
                    // Keep explicit custom names outside the selectable catalogue.
                    let mut hosts: BTreeSet<String> = draft.values[4]
                        .split(|c: char| c == ',' || c.is_whitespace())
                        .filter(|s| {
                            !s.is_empty()
                                && !self
                                    .catalog
                                    .entries()
                                    .iter()
                                    .any(|e| e.hostname == *s && !e.excluded)
                        })
                        .map(str::to_owned)
                        .collect();
                    hosts.extend(self.selected.iter().cloned());
                    if hosts.len() > MAX_JOB_DOMAINS {
                        self.notice =
                            "Лимит: 64 сайта вместе с введёнными вручную. Снимите часть отметок."
                                .into();
                        self.catalogue_draft = Some(draft);
                        return Ok(false);
                    }
                    draft.values[4] = hosts.into_iter().collect::<Vec<_>>().join(", ");
                    draft.error.clear();
                }
                draft.move_to(if draft.first_run() {
                    SetupStep::Mode
                } else {
                    SetupStep::Domains
                });
                if let Some((selected, filter, row, offset)) = self.setup_catalogue_return.take() {
                    self.selected = selected;
                    self.filter = filter;
                    self.row = row;
                    self.offset = offset;
                }
                self.notice = "Сайты выбираются только для черновика; сеть не запускается.".into();
                self.page = if draft.adding_sites {
                    ROUTING
                } else {
                    CONNECTION
                };
                self.draft = Some(draft);
                return Ok(false);
            }
            if !matches!(
                code,
                KeyCode::Up
                    | KeyCode::Down
                    | KeyCode::PageUp
                    | KeyCode::PageDown
                    | KeyCode::Char(' ')
                    | KeyCode::Char('s')
                    | KeyCode::Char('c')
                    | KeyCode::Char('/')
            ) {
                return Ok(false);
            }
        }
        if code == KeyCode::F(1) {
            self.help = true;
            return Ok(false);
        }
        if self.details {
            match code {
                KeyCode::Esc | KeyCode::F(7) => {
                    self.details = false;
                    self.details_viewport.reset();
                }
                KeyCode::Up => self.details_viewport.move_by(-1),
                KeyCode::Down => self.details_viewport.move_by(1),
                KeyCode::PageUp => self
                    .details_viewport
                    .move_by(-(self.details_viewport.page.get() as isize)),
                KeyCode::PageDown => self
                    .details_viewport
                    .move_by(self.details_viewport.page.get() as isize),
                KeyCode::Home => self.details_viewport.move_by(isize::MIN),
                KeyCode::End => self.details_viewport.move_by(isize::MAX),
                _ => {}
            }
            return Ok(false);
        }
        if let Some(worker) = &self.worker {
            if matches!(code, KeyCode::Esc | KeyCode::Char('q')) {
                worker.cancel();
                self.notice = "Отмена; сохраняются завершённые проверки.".into();
                return Ok(false);
            }
            if !matches!(
                code,
                KeyCode::Up
                    | KeyCode::Down
                    | KeyCode::Left
                    | KeyCode::Right
                    | KeyCode::PageUp
                    | KeyCode::PageDown
                    | KeyCode::Char('[')
                    | KeyCode::Char(']')
                    | KeyCode::F(7)
            ) {
                return Ok(false);
            }
        }
        if self.navigation {
            match code {
                KeyCode::Up | KeyCode::BackTab => self.page = self.page.saturating_sub(1),
                KeyCode::Down | KeyCode::Tab => self.page = (self.page + 1).min(SECTIONS.len() - 1),
                KeyCode::Enter | KeyCode::Right => self.open_page(self.page),
                KeyCode::Esc | KeyCode::F(2) => self.navigation = false,
                _ => {}
            }
            return Ok(false);
        }
        if self.page == DIAGNOSTICS && self.catalogue_draft.is_none() && self.worker.is_none() {
            if self.diagnostic_menu {
                if matches!(
                    code,
                    KeyCode::Esc | KeyCode::F(3) | KeyCode::Tab | KeyCode::BackTab
                ) {
                    self.diagnostic_menu = false;
                    return Ok(false);
                }
                if code == KeyCode::F(2) {
                    self.diagnostic_menu = false;
                    self.navigation = true;
                    return Ok(false);
                }
                let items = self.diagnostic_actions();
                if code == KeyCode::Enter {
                    if let Some(action) = tui_widgets::action_key(&items, &mut self.action, code) {
                        self.diagnostic_menu = false;
                        return self.key(action);
                    }
                } else if matches!(
                    code,
                    KeyCode::Up | KeyCode::Down | KeyCode::Home | KeyCode::End
                ) {
                    let _ = tui_widgets::action_key(&items, &mut self.action, code);
                }
                return Ok(false);
            }
            if matches!(code, KeyCode::Tab | KeyCode::BackTab | KeyCode::F(3)) {
                self.diagnostic_menu = true;
                self.action = 0;
                return Ok(false);
            }
        }
        if code == KeyCode::F(2)
            || (matches!(code, KeyCode::Left | KeyCode::Tab | KeyCode::BackTab)
                && self.page != DIAGNOSTICS)
        {
            self.navigation = true;
            return Ok(false);
        }
        let code = if self.page != DIAGNOSTICS {
            let actions = self.actions();
            match tui_widgets::action_key(&actions, &mut self.action, code) {
                Some(KeyCode::Char(key)) if key != 'q' && !actions.iter().any(|a| a.key == key) => {
                    return Ok(false);
                }
                Some(code) => code,
                None => return Ok(false),
            }
        } else {
            code
        };
        match code {
            KeyCode::Esc | KeyCode::Char('q') => {
                #[cfg(windows)]
                if self.session.is_some() {
                    self.review = Some(Review::Disconnect(true));
                    self.review_scroll = 0;
                    self.confirm_selected = false;
                    return Ok(false);
                }
                return Ok(true);
            }
            KeyCode::Tab | KeyCode::BackTab if self.page == DIAGNOSTICS => self.navigation = true,
            KeyCode::Char('n') if self.page != DIAGNOSTICS => self.create_config(),
            KeyCode::Char('t') if self.page != DIAGNOSTICS => {
                let from_overview = self.page == CONNECTION;
                self.page = SETTINGS;
                self.open_settings();
                if from_overview {
                    if let Some(draft) = &mut self.draft {
                        if draft.values[0].is_empty() {
                            draft.move_to(SetupStep::Dns);
                        } else if !draft.flags[0] {
                            draft.move_to(SetupStep::Direct);
                        }
                    }
                }
            }
            KeyCode::Char('d') if self.page != DIAGNOSTICS => self.open_page(DIAGNOSTICS),
            KeyCode::Char('j') if self.page == CONNECTION => {
                self.details_viewport.reset();
                self.details = true;
            }
            KeyCode::Char('o') if matches!(self.page, CONNECTION | SETTINGS) => {
                self.show_log_directory(crate::diagnostics::open_log_directory());
            }
            KeyCode::Char('l') if matches!(self.page, CONNECTION | SETTINGS) => {
                self.review = Some(Review::TraceExport);
                self.review_scroll = 0;
                self.confirm_selected = false;
            }
            KeyCode::Char('e') if self.page != DIAGNOSTICS => self.begin_review(Some(true)),
            KeyCode::Char('a') if self.page != DIAGNOSTICS => self.begin_review(Some(false)),
            KeyCode::Char('r') if self.page == ROUTING => self.open_routing(),
            KeyCode::Char('w') if self.page == ROUTING => {
                self.open_page(ROUTING);
                self.select_sites();
            }
            #[cfg(all(windows, target_arch = "x86_64"))]
            KeyCode::Char('r')
                if self.page == CONNECTION
                    && self.selected_tun()
                    && matches!(
                        self.tun_state,
                        TunState::Unavailable(SetupIssue::IncompleteInstallation)
                    ) =>
            {
                match tun_service::setup::Plan::prepare_repair(&self.path) {
                    Ok(plan) => self.review = Some(Review::TunSetup(plan)),
                    Err(_) => {
                        self.notice =
                            "Не удалось подготовить восстановление. Подробности в папке logs рядом с программой."
                                .into()
                    }
                }
                self.review_scroll = 0;
                self.confirm_selected = false;
            }
            #[cfg(all(windows, target_arch = "x86_64"))]
            KeyCode::Char('m') if self.page == CONNECTION => {
                self.review_tun_management();
            }
            #[cfg(all(windows, target_arch = "x86_64"))]
            KeyCode::Char(ch @ ('u' | 'x' | 'k')) if matches!(self.page, CONNECTION | SETTINGS) => {
                use tun_service::setup::MaintenanceOperation as Op;
                if self.session.is_some()
                    || self.broker.is_some()
                    || matches!(
                        self.tun_state,
                        TunState::Connected
                            | TunState::Preparing
                            | TunState::Stopping
                            | TunState::Recovery
                    )
                {
                    self.notice = "Сначала отключите TUN и завершите восстановление сети.".into();
                } else {
                    let op = match ch {
                        'u' => Op::Update,
                        'x' => Op::Uninstall,
                        _ => Op::Reinstall,
                    };
                    match tun_service::setup::BrokerPlan::prepare_maintenance(op) {
                        Ok(plan) => {
                            self.review = Some(Review::TunBroker(plan));
                            self.review_scroll = 0;
                            self.confirm_selected = false;
                        }
                        Err(_) => self.notice = "Запустите отдельный экземпляр theia-client.exe вне папки установленного TUN для обслуживания.".into(),
                    }
                }
            }
            #[cfg(all(windows, target_arch = "x86_64"))]
            KeyCode::Char('i') if self.page == CONNECTION && self.selected_tun() => {
                let issue = match self.tun_state {
                    TunState::Unavailable(issue) => Some(issue),
                    _ => None,
                };
                match tun_service::setup::BrokerPlan::prepare(&self.path, issue) {
                    Ok(plan) => self.review = Some(Review::TunBroker(plan)),
                    _ => self.notice = "Проверьте настройки TUN и журнал.".into(),
                }
                self.review_scroll = 0;
                self.confirm_selected = false;
            }
            KeyCode::Char('g') if self.page == CONNECTION => {
                if self.owner_active() {
                    self.notice = "Сначала отключите текущий режим.".into();
                    return Ok(false);
                }
                #[cfg(all(windows, target_arch = "x86_64"))]
                {
                    if self.tun_state.busy() {
                        self.notice = "Сначала проверьте состояние TUN и восстановление.".into();
                        return Ok(false);
                    }
                    match (
                        Document::read(&self.path),
                        crate::config::editor_bytes(&self.path),
                    ) {
                        (Ok(doc), Ok(bytes)) => {
                            let mut next = doc.clone();
                            next.anti_dpi.ingress_mode =
                                if next.anti_dpi.ingress_mode == crate::config::IngressMode::Tun {
                                    crate::config::IngressMode::SystemProxy
                                } else {
                                    crate::config::IngressMode::Tun
                                };
                            if let Some(revision) = next.anti_dpi.revision.checked_add(1) {
                                next.anti_dpi.revision = revision;
                                self.review = Some(Review::Save(
                                    Box::new(Draft::new(doc, Some(bytes))),
                                    next,
                                ));
                                self.review_scroll = 0;
                                self.confirm_selected = false;
                            }
                        }
                        _ => self.notice = "Сначала сохраните корректную конфигурацию.".into(),
                    }
                }
                #[cfg(not(all(windows, target_arch = "x86_64")))]
                {
                    self.notice = "TUN доступен только на Windows x64.".into();
                }
            }
            KeyCode::Char('p') if self.page != DIAGNOSTICS => {
                if self.page != CONNECTION {
                    self.open_page(CONNECTION);
                    return Ok(false);
                }
                self.confirm_selected = false;
                #[cfg(all(windows, target_arch = "x86_64"))]
                if self.session.is_none()
                    && (self.selected_tun() || self.tun_state == TunState::Connected)
                {
                    self.review_scroll = 0;
                    match self.tun_state {
                        TunState::Connected => {
                            if let Some(broker) = &self.broker {
                                if let Some(pin) = broker.snapshot().release {
                                    self.review = Some(Review::TunDisconnect(pin));
                                } else {
                                    self.notice =
                                        "Состояние TUN изменилось. Повторите проверку.".into();
                                }
                            } else {
                                self.review_tun_management();
                            }
                        }
                        TunState::Disconnected => {
                            match tun_service::setup::BrokerPlan::prepare(&self.path, None) {
                                Ok(plan) => self.review = Some(Review::TunBroker(plan)),
                                Err(_) => {
                                    self.notice = "Не удалось проверить настройки TUN.".into()
                                }
                            }
                        }
                        TunState::Unavailable(issue) => self.notice = setup_text(issue).into(),
                        TunState::Recovery => {
                            self.notice =
                                "Требуется восстановление TUN. Используйте действие «Восстановить»."
                                    .into()
                        }
                        _ => self.notice = "Состояние TUN ещё не подтверждено.".into(),
                    }
                    return Ok(false);
                }
                if self.selected_tun() {
                    self.notice = "TUN доступен только на Windows x64.".into();
                    return Ok(false);
                }
                #[cfg(windows)]
                {
                    self.review_scroll = 0;
                    if self.session.is_some() {
                        self.review = Some(Review::Disconnect(false));
                    } else {
                        match Candidate::read(&self.path) {
                            Ok(candidate) => {
                                let bind = candidate
                                    .document()
                                    .anti_dpi
                                    .proxy
                                    .http_listen
                                    .parse::<std::net::SocketAddr>();
                                match bind.ok().and_then(|bind| crate::windows_system_proxy::review_apply(bind).ok()) {
                                Some(review) => self.review = Some(Review::Connect(candidate, review, self.newly_saved)),
                                None => self.notice = "Не удалось получить безопасный снимок WinINet: возможен другой владелец, журнал восстановления или неподходящий listener. Не перезаписываем настройки.".into(),
                            }
                            }
                            Err(error) => self.notice = error.to_string(),
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    self.notice = "System Proxy MVP доступен только на Windows.".into();
                }
            }
            KeyCode::Char('v') if self.page == CONNECTION => {
                #[cfg(all(windows, target_arch = "x86_64"))]
                if self.session.is_none()
                    && (self.selected_tun() || self.tun_state == TunState::Recovery)
                {
                    if let Some(broker) = &self.broker {
                        let view = broker.snapshot();
                        if view.state == TunState::Recovery {
                            if let Some(pin) = view.release {
                                self.review = Some(Review::TunRecover(pin, "Восстановить сеть по проверенному журналу: остановить принадлежащие Theia потоки, восстановить маршруты и DNS, снять собственный Guard последним. Чужие объекты не изменяются.".into()));
                                self.review_scroll = 0;
                                self.confirm_selected = false;
                            } else {
                                self.notice = "Безопасное восстановление не подтверждено. Подробности в журналах.".into();
                            }
                            return Ok(false);
                        }
                    }
                    if self.broker.is_none() {
                        self.review_tun_management();
                    } else {
                        self.notice = "Точное состояние восстановления не подтверждено.".into();
                    }
                    return Ok(false);
                }
                #[cfg(windows)]
                if self.session.is_none() {
                    match crate::windows_system_proxy::review_recovery() {
                        Ok(review) => {
                            self.review = Some(Review::Recover(review));
                            self.review_scroll = 0;
                            self.confirm_selected = false;
                        }
                        Err(error) => {
                            self.notice = format!("Восстановление недоступно: {error:?}.");
                            self.notice.push_str(" Чужой процесс не останавливаем.");
                        }
                    }
                } else {
                    self.notice = "Сначала штатно отключите собственную сессию.".into();
                }
            }
            KeyCode::Char('y') if self.page == DIAGNOSTICS && self.report_only => {
                self.strategy_details = !self.strategy_details;
                self.group = 0;
                self.column = 0;
            }
            KeyCode::Char('g') if self.page == DIAGNOSTICS => self.switch_diagnostic_path(),
            KeyCode::Char('v') if self.page == DIAGNOSTICS => {
                if self.report_hosts.is_empty() {
                    self.notice = "Сначала выберите сайты и запустите проверку.".into();
                } else {
                    self.report_only = !self.report_only;
                    self.strategy_details = false;
                    self.group = 0;
                    self.column = 0;
                    self.filter.clear();
                    self.row = 0;
                    self.offset = 0;
                }
            }
            KeyCode::Char('/') if self.page == DIAGNOSTICS => {
                self.editing = Some((false, self.filter.clone()))
            }
            KeyCode::Char('i') if self.page == DIAGNOSTICS && !self.report_only => {
                self.editing = Some((true, String::new()))
            }
            KeyCode::Up if self.page == DIAGNOSTICS => self.row = self.row.saturating_sub(1),
            KeyCode::Down if self.page == DIAGNOSTICS => {
                self.row = (self.row + 1).min(self.visible().len().saturating_sub(1))
            }
            KeyCode::PageUp if self.page == DIAGNOSTICS => self.row = self.row.saturating_sub(12),
            KeyCode::PageDown if self.page == DIAGNOSTICS => {
                self.row = (self.row + 12).min(self.visible().len().saturating_sub(1))
            }
            KeyCode::Left if self.page == DIAGNOSTICS => {
                self.column = self.column.saturating_sub(1)
            }
            KeyCode::Right if self.page == DIAGNOSTICS => {
                self.column = (self.column + 1).min(self.columns().len().saturating_sub(1))
            }
            KeyCode::Char('[') if self.page == DIAGNOSTICS => {
                self.strategy_details = true;
                self.group = self.group.saturating_sub(1);
                self.column = 0;
            }
            KeyCode::Char(']') if self.page == DIAGNOSTICS => {
                self.strategy_details = true;
                self.group = (self.group + 1).min(Protocol::ALL.len() - 1);
                self.column = 0;
            }
            KeyCode::F(7) | KeyCode::Char('j') if self.page == DIAGNOSTICS => {
                self.details_viewport.reset();
                self.details = true;
            }
            KeyCode::Char('z') if self.page == DIAGNOSTICS => self.begin_export(),
            KeyCode::Char('u') if self.page == DIAGNOSTICS => self.recommend_route(),
            KeyCode::Char('b') if self.page == DIAGNOSTICS => {
                let failed = self
                    .results
                    .values()
                    .filter(|c| {
                        !c.stale
                            && matches!(
                                c.status,
                                CellStatus::Unavailable
                                    | CellStatus::HttpError
                                    | CellStatus::DnsError
                            )
                    })
                    .map(|c| c.domain.clone())
                    .collect::<BTreeSet<_>>();
                self.selected = failed
                    .into_iter()
                    .filter(|h| {
                        self.catalog
                            .entries()
                            .iter()
                            .any(|e| &e.hostname == h && !e.excluded)
                    })
                    .take(MAX_JOB_DOMAINS)
                    .collect();
                if self.selected.is_empty() {
                    self.notice = "Нет разрешённых неуспешных проверок для повтора.".into();
                } else {
                    self.begin_review(None);
                }
            }
            KeyCode::Char(key @ ('h' | 'H' | 'S'))
                if self.page == DIAGNOSTICS
                    && !self.report_only
                    && self.catalogue_draft.is_none() =>
            {
                self.toggle_udp_endpoint(key);
            }
            KeyCode::Char('R') if self.page == DIAGNOSTICS && !self.report_only => {
                self.set_overlay(Overlay {
                    excluded: Vec::new(),
                    ..self.overlay.clone()
                });
            }
            KeyCode::Char(' ')
                if self.page == DIAGNOSTICS
                    && (!self.report_only || self.catalogue_draft.is_some()) =>
            {
                let chosen = self
                    .visible()
                    .get(self.row)
                    .filter(|e| !e.excluded)
                    .map(|e| e.hostname.clone());
                if let Some(host) = chosen {
                    if !self.selected.remove(&host) {
                        if self.selected.len() < MAX_JOB_DOMAINS {
                            self.selected.insert(host);
                        } else {
                            self.notice = "Лимит: 64 домена за задание.".into();
                        }
                    }
                }
            }
            KeyCode::Char('s')
                if self.page == DIAGNOSTICS
                    && (!self.report_only || self.catalogue_draft.is_some()) =>
            {
                let hosts = self
                    .visible()
                    .iter()
                    .filter(|e| !e.excluded)
                    .map(|e| e.hostname.clone())
                    .collect::<Vec<_>>();
                for host in hosts {
                    if self.selected.len() >= MAX_JOB_DOMAINS {
                        break;
                    }
                    self.selected.insert(host);
                }
            }
            KeyCode::Char('c')
                if self.page == DIAGNOSTICS
                    && (!self.report_only || self.catalogue_draft.is_some()) =>
            {
                self.selected.clear()
            }
            KeyCode::Char('x') if self.page == DIAGNOSTICS && !self.report_only => {
                let chosen = self
                    .visible()
                    .get(self.row)
                    .map(|e| (e.hostname.clone(), e.excluded));
                if let Some((host, excluded)) = chosen {
                    let mut next = self.overlay.clone();
                    if excluded {
                        next.excluded.retain(|e| e != &host);
                    } else {
                        next.excluded.push(host);
                    }
                    self.set_overlay(next);
                }
            }
            KeyCode::Enter if self.page == DIAGNOSTICS && self.report_only => {
                self.details_viewport.reset();
                self.details = true;
            }
            KeyCode::Enter | KeyCode::Char('k')
                if self.page == DIAGNOSTICS && !self.report_only =>
            {
                self.begin_review(None)
            }
            _ => {}
        }
        Ok(false)
    }

    fn connection_view(&self, document: Option<&Document>) -> ConnectionView {
        #[cfg(windows)]
        if let Some(session) = &self.session {
            let status = session.control.status();
            return match status.phase {
                Phase::Starting => ConnectionView::Preparing,
                Phase::Connected if status.admitting => ConnectionView::Connected,
                Phase::Connected => ConnectionView::Interrupted,
                Phase::Stopping => ConnectionView::Stopping,
                Phase::Stopped => ConnectionView::Ready,
                Phase::Failed => ConnectionView::Failed,
            };
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            if self.tun_task.is_some() {
                return ConnectionView::Preparing;
            }
            match self.tun_state {
                TunState::Connected => return ConnectionView::Connected,
                TunState::Preparing => return ConnectionView::Preparing,
                TunState::Stopping => return ConnectionView::Stopping,
                TunState::Recovery => return ConnectionView::Recovery,
                TunState::Unavailable(SetupIssue::MaintenancePending) if self.selected_tun() => {
                    return ConnectionView::Maintenance
                }
                TunState::Unavailable(SetupIssue::RetirementPending) if self.selected_tun() => {
                    return ConnectionView::Retired
                }
                _ => {}
            }
        }
        #[cfg(windows)]
        if !self.selected_tun()
            && matches!(
                self.os_observation,
                Some(crate::windows_system_proxy::ObservedProxy::Journal(
                    crate::windows_system_proxy::ProxyStatus::PendingOwned
                        | crate::windows_system_proxy::ProxyStatus::PendingConflict
                        | crate::windows_system_proxy::ProxyStatus::PendingAlreadyRestored
                ))
            )
        {
            return ConnectionView::Recovery;
        }
        let Some(doc) = document else {
            return if std::fs::symlink_metadata(&self.path)
                .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
            {
                ConnectionView::Configure
            } else {
                ConnectionView::Invalid
            };
        };
        #[cfg(all(windows, target_arch = "x86_64"))]
        if self.selected_tun()
            && self.tun_state == TunState::Unavailable(SetupIssue::IncompleteInstallation)
        {
            return ConnectionView::Repair;
        }
        if doc.anti_dpi.resolver.is_none() {
            return ConnectionView::Dns;
        }
        if !doc.anti_dpi.consent.direct_egress {
            return ConnectionView::Consent;
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        if self.selected_tun() {
            return match self.tun_state {
                TunState::Unavailable(SetupIssue::MissingInstallation) => ConnectionView::Install,
                TunState::Unavailable(SetupIssue::IncompleteInstallation) => ConnectionView::Repair,
                TunState::Unavailable(SetupIssue::WrongPolicy | SetupIssue::Administrator) => {
                    ConnectionView::Authority
                }
                TunState::Unavailable(_) => ConnectionView::Conflict,
                TunState::Disconnected => ConnectionView::Ready,
                TunState::Unknown => ConnectionView::Unknown,
                _ => ConnectionView::Unknown,
            };
        }
        if cfg!(windows) && !self.selected_tun() {
            ConnectionView::Ready
        } else {
            ConnectionView::Unsupported
        }
    }

    fn owner_text(&self) -> &'static str {
        self.connection_view(Document::read(&self.path).ok().as_ref())
            .status()
    }

    #[cfg(windows)]
    fn prepared_strategy_text(counts: [u64; 6]) -> String {
        let [a, b, c, d, e, f] = counts;
        format!("\nПодготовленные relay за сессию (не доставка):\nTCP Header {a} · Middle {b} · Balanced {c}\nUDP QUIC v1 {d} · v2 {e} · STUN {f}")
    }

    fn confirmed_active_revision(&self) -> Option<u64> {
        #[cfg(windows)]
        if let Some(session) = &self.session {
            let status = session.control.status();
            return status.admitting.then_some(status.revision);
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(broker) = &self.broker {
            let (view, finished) = broker.poll_snapshot();
            if !finished && !broker.management_only() && view.state == TunState::Connected {
                return view.revision;
            }
        }
        None
    }

    fn connection_details_text(&self) -> String {
        let mut text = self.connection_text(Document::read(&self.path).ok().as_ref());
        use std::fmt::Write as _;
        if !self.notice.is_empty() {
            let _ = write!(text, "\n\nПоследнее сообщение:\n{}", self.notice);
        }
        if let Ok(doc) = Document::read(&self.path) {
            let _ = write!(
                text,
                "\n\nСохранённая ревизия: {}\nПодтверждённая активная ревизия: {}",
                doc.anti_dpi.revision,
                self.confirmed_active_revision()
                    .map_or_else(|| "неизвестна".into(), |rev| rev.to_string())
            );
        }
        #[cfg(windows)]
        if let Some(session) = &self.session {
            let s = session.control.status();
            let _ = write!(
                text,
                "\nПринято соединений: {}\nОшибок: {}\nБайт к цели: {}\nБайт от цели: {}",
                s.accepted, s.errors, s.uploaded, s.downloaded
            );
            text.push_str(&Self::prepared_strategy_text(
                session.control.strategy_counts(),
            ));
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        if self.selected_tun()
            || self
                .broker
                .as_ref()
                .is_some_and(|broker| broker.management_only())
        {
            let view = self
                .broker
                .as_ref()
                .filter(|broker| !broker.finished())
                .map(|broker| broker.snapshot());
            if let Some(counters) = view.as_ref().and_then(|view| view.counters()) {
                let _ = write!(text, "\n\nИсточник: служба TUN (свежий снимок)\nАктивных задач TCP/UDP/DNS: {}\nСоздано задач за сессию: {}\nОтклонено новых задач: {}\nИз адаптера: {} пакетов, {} байт\nВ адаптер: {} пакетов, {} байт\nЛокальные IP-пакеты, включая служебные и повторные; не доставка peer.", counters.active, counters.created, counters.rejected, counters.received_packets, counters.received_bytes, counters.injected_packets, counters.injected_bytes);
                text.push_str(&Self::prepared_strategy_text(counters.strategy_prepared));
            } else {
                text.push_str("\n\nСчётчики TUN: неизвестны (нет свежего снимка владельца).");
            }
        }
        text
    }

    fn file_state(&self, document: Option<&Document>) -> String {
        if self.draft.is_some()
            || self.catalogue_draft.is_some()
            || self
                .routing
                .as_ref()
                .is_some_and(|(p, _, _)| p.settings != p.original || p.fields.is_some())
        {
            return "Несохранённые изменения".into();
        }
        if matches!(&self.review, Some(Review::Save(_, _))) {
            return "Подтвердите изменения".into();
        }
        let Some(document) = document else {
            return "Настройки не готовы".into();
        };
        if document.anti_dpi.ingress_mode == crate::config::IngressMode::Tun {
            "Режим: TUN".into()
        } else {
            "Режим: системный прокси".into()
        }
    }

    fn connection_text(&self, document: Option<&Document>) -> String {
        use std::fmt::Write as _;
        let mut text = self.owner_text().to_owned();
        if let Some(doc) = document {
            let local = &doc.anti_dpi;
            let mode = if local.ingress_mode == crate::config::IngressMode::Tun {
                "TUN · весь компьютер (TCP/UDP)"
            } else {
                "Системный прокси · совместимые приложения"
            };
            let sites: BTreeSet<_> = Draft::simple_rule_indices(doc)
                .into_iter()
                .flat_map(|i| local.rules[i].domains.iter())
                .collect();
            let has_modify = local
                .rules
                .iter()
                .any(|r| r.action == crate::routing::Action::DirectDpi);
            let _ = write!(
                text,
                "\n\nРежим: {mode}\nDNS: {}\nСайтов в простых правилах: {}",
                local
                    .resolver
                    .as_ref()
                    .map_or("не выбран", |r| r.hostname.as_str()),
                sites.len()
            );
            if !has_modify || !local.consent.direct_dpi {
                text.push_str("\nAnti-DPI не активен");
            }
            if !local.consent.direct_egress {
                text.push_str("\nРазрешите выход в интернет в настройках.");
            }
        } else {
            text.push_str("\n\nНастройте режим, сайты и DNS.");
        }
        #[cfg(windows)]
        if let Some(session) = &self.session {
            let status = session.control.status();
            if status.admitting {
                let _ = write!(
                    text,
                    "\nСоединений: {} · Ошибок: {}",
                    status.active, status.errors
                );
            }
        }
        text
    }

    fn draw_page(&self, frame: &mut Frame<'_>, area: Rect, document: Option<&Document>) {
        use std::fmt::Write as _;
        let mut text = String::new();
        let local = document.map(|doc| &doc.anti_dpi);
        match self.page {
            CONNECTION => text = self.connection_text(document),
            SETTINGS => {
                if let Some(doc) = document {
                    let local = &doc.anti_dpi;
                    let _ = writeln!(
                        text,
                        "DNS: {}\nВыход в интернет: {}\nAnti-DPI: {}\nSTUN: {}\n\n{}",
                        local
                            .resolver
                            .as_ref()
                            .map_or("не выбран", |r| r.hostname.as_str()),
                        yes(local.consent.direct_egress),
                        yes(local.consent.direct_dpi),
                        yes(local.consent.direct_dpi_stun),
                        crate::diagnostics::trace_status()
                    );
                } else {
                    text = "Сохранённая конфигурация не прочитана. Ошибочный файл не перезаписывается автоматически.".into();
                }
            }
            ROUTING => {
                if let Some(local) = local {
                    let sites: BTreeSet<_> = document
                        .into_iter()
                        .flat_map(|doc| {
                            Draft::simple_rule_indices(doc)
                                .into_iter()
                                .flat_map(move |i| doc.anti_dpi.rules[i].domains.iter())
                        })
                        .collect();
                    let _ = writeln!(
                        text,
                        "Сайты в сохранённых списках: {}\nAnti-DPI: {}",
                        sites.len(),
                        yes(local.consent.direct_dpi)
                    );
                    for site in sites.iter().take(5) {
                        let _ = writeln!(text, "✓ {}", site.strip_prefix("full:").unwrap_or(site));
                    }
                    if sites.len() > 5 {
                        let _ = writeln!(text, "… ещё {}", sites.len() - 5);
                    }
                    if sites.is_empty() {
                        text.push_str("Добавьте нужные сайты из каталога или введите адрес.");
                    }
                } else {
                    text = "Сначала создайте или откройте исправную конфигурацию. Правила пока недоступны.".into();
                }
            }
            _ => {}
        }
        let items = self.actions();
        let width = usize::from(area.width.saturating_sub(4).max(1));
        let rows = text
            .lines()
            .map(|line| line.chars().count().div_ceil(width).max(1))
            .sum::<usize>()
            + 2;
        let [content, controls] = tui_widgets::action_layout_rows(area, items.len(), rows)
            .unwrap_or([area, Rect::new(area.x, area.bottom(), area.width, 0)]);
        super::panel(frame, content, SECTIONS[self.page], &text, !self.navigation);
        Actions {
            items: &items,
            selected: self.action,
        }
        .render_with_focus(frame, controls, !self.navigation);
    }

    fn columns(&self) -> Vec<Option<&'static str>> {
        let protocol = Protocol::ALL[self.group.min(Protocol::ALL.len() - 1)];
        diagnostic_columns()
            .into_iter()
            .filter(|column| column.protocol() == protocol)
            .map(|column| Some(column.id()))
            .collect()
    }

    fn draw_setup_catalogue(&mut self, frame: &mut Frame<'_>, area: Rect) {
        use ratatui::widgets::Cell;
        let body = Layout::vertical([
            Constraint::Length(4),
            Constraint::Min(2),
            Constraint::Length(2),
        ])
        .split(area);
        let title = if self
            .catalogue_draft
            .as_ref()
            .is_some_and(|d| d.adding_sites)
        {
            "Добавить сайты · Каталог"
        } else {
            "Выберите сайты"
        };
        let header = format!("{title}\nОтмечено в каталоге: {} из 64 · Поиск: {}\nПопулярные сервисы с ограничениями. Выбор не запускает сеть.", self.selected.len(), if self.filter.is_empty() { "нет" } else { &self.filter });
        frame.render_widget(
            Paragraph::new(header)
                .style(Style::default().fg(TEXT))
                .wrap(Wrap { trim: true }),
            body[0],
        );
        let height = usize::from(body[1].height.saturating_sub(1)).max(1);
        let len = self.visible().len();
        self.row = self.row.min(len.saturating_sub(1));
        if self.row < self.offset {
            self.offset = self.row;
        }
        if self.row >= self.offset + height {
            self.offset = self.row + 1 - height;
        }
        self.offset = self.offset.min(len.saturating_sub(1));
        let rows = self
            .visible()
            .iter()
            .enumerate()
            .skip(self.offset)
            .take(height)
            .map(|(i, entry)| {
                let mark = if entry.excluded {
                    "×"
                } else if self.selected.contains(&entry.hostname) {
                    "✓"
                } else {
                    "□"
                };
                Row::new(vec![
                    Cell::from(mark),
                    Cell::from(format!(
                        "{} · {}",
                        entry.provenance.as_ref().map_or("Свой сайт", |p| p.service),
                        entry.hostname
                    )),
                    Cell::from(if entry.excluded {
                        "Исключён"
                    } else if self.selected.contains(&entry.hostname) {
                        "Выбран"
                    } else {
                        ""
                    }),
                ])
                .style(
                    Style::default()
                        .fg(if entry.excluded { MUTED } else { TEXT })
                        .bg(if i == self.row { FOCUS } else { SURFACE }),
                )
            })
            .collect::<Vec<_>>();
        frame.render_widget(
            Table::new(
                rows,
                [
                    Constraint::Length(3),
                    Constraint::Min(16),
                    Constraint::Length(23),
                ],
            )
            .header(Row::new(["", "Сайт", "Выбор"]).style(Style::default().fg(ACCENT))),
            body[1],
        );
        frame.render_widget(
            Paragraph::new("Пробел — отметить · Enter — принять выбор")
                .style(Style::default().fg(MUTED))
                .wrap(Wrap { trim: true }),
            body[2],
        );
    }

    fn draw_diagnostic_catalogue(&mut self, frame: &mut Frame<'_>, area: Rect) {
        let regions = Layout::vertical([
            Constraint::Length(4),
            Constraint::Min(2),
            Constraint::Length(2),
        ])
        .split(area);
        let text = format!("{} · отмечено {}/64\nПоиск: {} · доступно в списке: {}\nПробел — отметить; Enter — проверить; g — режим.", self.diagnostic_path.label(), self.selected.len(), if self.filter.is_empty() { "нет" } else { &self.filter }, self.visible().len());
        super::panel(
            frame,
            regions[0],
            "Диагностика · Каталог сайтов",
            &text,
            true,
        );
        let height = usize::from(regions[1].height.saturating_sub(1)).max(1);
        let len = self.visible().len();
        self.row = self.row.min(len.saturating_sub(1));
        self.offset = self
            .offset
            .min(self.row)
            .max(self.row.saturating_sub(height.saturating_sub(1)));
        let rows = self
            .visible()
            .iter()
            .enumerate()
            .skip(self.offset)
            .take(height)
            .map(|(index, entry)| {
                let mark = if entry.excluded {
                    "×"
                } else if self.selected.contains(&entry.hostname) {
                    "✓"
                } else {
                    "□"
                };
                let label = if entry.excluded {
                    "Исключён"
                } else if self.selected.contains(&entry.hostname) {
                    "Отмечен"
                } else {
                    ""
                };
                Row::new(vec![
                    mark.to_owned(),
                    format!(
                        "{} · {}",
                        entry.provenance.as_ref().map_or("Свой сайт", |p| p.service),
                        entry.hostname
                    ),
                    label.to_owned(),
                ])
                .style(
                    Style::default()
                        .fg(if entry.excluded { MUTED } else { TEXT })
                        .bg(if index == self.row { FOCUS } else { SURFACE }),
                )
            })
            .collect::<Vec<_>>();
        frame.render_widget(
            Table::new(
                rows,
                [
                    Constraint::Length(3),
                    Constraint::Min(12),
                    Constraint::Length(12),
                ],
            )
            .header(Row::new(["", "Сайт", "Выбор"]).style(Style::default().fg(ACCENT))),
            regions[1],
        );
        frame.render_widget(Paragraph::new("Ограничения сервисов не доказывают блокировку каждого адреса. Правила не меняются.").style(Style::default().fg(MUTED)).wrap(Wrap { trim: true }), regions[2]);
    }

    // Compare only the TCP/HTTPS group in the ordinary view. Keep the
    // other protocol/version baselines separate in the strategy matrix.
    fn summary_pair(&self, host: &str) -> (Option<&CellResult>, Option<&CellResult>) {
        let direct = self.results.get(&(host.to_owned(), "direct"));
        let Some(base) = direct.filter(|c| {
            !c.stale
                && c.attempts == 1
                && c.actual_modification == Some(false)
                && c.endpoint.is_some()
                && c.source.is_some()
                && matches!(
                    c.policy_action,
                    Some(crate::anti_dpi::Decision::Pass | crate::anti_dpi::Decision::Modify)
                )
        }) else {
            return (direct, None);
        };
        let compared = diagnostic_columns()
            .into_iter()
            .filter(|column| column.protocol() == Protocol::TcpHttps && column.modifies())
            .filter_map(|column| self.results.get(&(host.to_owned(), column.id())))
            .filter(|c| {
                !c.stale
                    && c.protocol == base.protocol
                    && c.path == base.path
                    && c.endpoint == base.endpoint
                    && c.source == base.source
                    && c.policy_action == base.policy_action
                    && c.attempts == 1
                    && c.actual_modification == Some(true)
                    && (c.status != CellStatus::Available
                        || (c.reason == Reason::None
                            && c.network == Stage::Passed
                            && c.tls == Stage::Passed
                            && c.application == Stage::Passed
                            && c.http_status
                                .is_some_and(|code| (200..=299).contains(&code))))
            })
            .min_by_key(|c| {
                (
                    c.status != CellStatus::Available,
                    c.duration_ms,
                    c.strategy_id,
                )
            });
        (direct, compared)
    }

    fn draw_diagnostic_summary(&mut self, frame: &mut Frame<'_>, area: Rect) {
        use ratatui::widgets::Cell;
        let parts = Layout::vertical([
            Constraint::Length(3),
            Constraint::Min(2),
            Constraint::Length(2),
        ])
        .split(area);
        let progress = self.worker.as_ref().map_or_else(
            || "Последняя проверка".to_owned(),
            |w| format!("Проверка: {} / {}", self.results.len(), w.total),
        );
        let header = format!(
            "{progress} · {}\nHTTPS (TCP) · результаты других протоколов в подробностях",
            self.diagnostic_path.label()
        );
        frame.render_widget(
            Paragraph::new(header)
                .style(Style::default().fg(MUTED))
                .wrap(Wrap { trim: true }),
            parts[0],
        );
        let height = usize::from(parts[1].height.saturating_sub(1)).max(1);
        let len = self.visible().len();
        self.row = self.row.min(len.saturating_sub(1));
        self.offset = self.offset.min(self.row);
        if self.row >= self.offset + height {
            self.offset = self.row + 1 - height;
        }
        let rows = self
            .visible()
            .into_iter()
            .enumerate()
            .skip(self.offset)
            .take(height)
            .map(|(i, entry)| {
                let (direct, compared) = self.summary_pair(&entry.hostname);
                let name = entry.hostname.as_str();
                let with = compared.map_or("Нет сравнения", |c| status_long(c.status));
                Row::new(vec![
                    Cell::from(name),
                    Cell::from(direct.map_or("Не проверено", |c| {
                        if c.stale {
                            "Устарело"
                        } else {
                            status_long(c.status)
                        }
                    }))
                    .style(Style::default().fg(cell_color(direct))),
                    Cell::from(with).style(Style::default().fg(cell_color(compared))),
                ])
                .style(Style::default().fg(TEXT).bg(if i == self.row {
                    FOCUS
                } else {
                    SURFACE
                }))
            })
            .collect::<Vec<_>>();
        frame.render_widget(
            Table::new(
                rows,
                [
                    Constraint::Min(16),
                    Constraint::Length(17),
                    Constraint::Length(19),
                ],
            )
            .header(
                Row::new(["Сайт", "Без Anti-DPI", "С Anti-DPI"]).style(Style::default().fg(ACCENT)),
            ),
            parts[1],
        );
        let hint = if self.worker.is_some() {
            "Esc — остановить проверку"
        } else if self.selected_recommendation().is_some() {
            "Есть подходящий способ · Tab — действия · y — стратегии"
        } else {
            "Tab — действия · y — стратегии · Enter — подробности"
        };
        frame.render_widget(
            Paragraph::new(hint)
                .style(Style::default().fg(MUTED))
                .wrap(Wrap { trim: true }),
            parts[2],
        );
    }

    fn draw_diagnostics(&mut self, frame: &mut Frame<'_>, area: Rect) {
        if !self.report_only {
            self.draw_diagnostic_catalogue(frame, area);
            return;
        }
        if !self.strategy_details {
            self.draw_diagnostic_summary(frame, area);
            return;
        }
        use ratatui::widgets::Cell;
        let groups = Protocol::ALL.map(Protocol::label);
        let cols = self.columns();
        let counts = self
            .results
            .values()
            .filter(|c| cols.contains(&Some(c.strategy_id)))
            .fold([0usize; 5], |mut acc, c| {
                let i = if c.stale {
                    4
                } else {
                    match c.status {
                        CellStatus::Available => 0,
                        CellStatus::Unsupported
                        | CellStatus::NotApplicable
                        | CellStatus::NotChecked => 2,
                        CellStatus::Cancelled => 3,
                        _ => 1,
                    }
                };
                acc[i] += 1;
                acc
            });
        let progress = self.worker.as_ref().map_or_else(
            || {
                if self.results.is_empty() {
                    "Ожидает запуска".into()
                } else {
                    "Результаты последнего задания".into()
                }
            },
            |w| format!("Выполняется: {}/{} ячеек", self.results.len(), w.total),
        );
        let view = if self.report_only {
            "Результаты проверки"
        } else {
            "Каталог сайтов"
        };
        let hint = if self.worker.is_some() {
            "Esc — остановить проверку"
        } else if self.report_only {
            "Enter — объяснить результат · Tab — меню действий"
        } else {
            "Пробел — отметить сайт · Enter — проверить · Tab — меню действий"
        };
        let totals = if self.results.is_empty() {
            "Результатов пока нет.".to_owned()
        } else if counts.iter().sum::<usize>() == 0 {
            "Для этого протокола результатов нет.".to_owned()
        } else {
            format!(
                "Доступно {} · ошибки/ограничения {} · без проверки {} · отменено {} · устарело {}",
                counts[0], counts[1], counts[2], counts[3], counts[4]
            )
        };
        let header = format!(
            "{view} · {progress}\n{} · {} · сайтов: {}\n{totals}\n{hint}",
            self.diagnostic_path.label(),
            groups[self.group],
            self.visible().len()
        );
        let header_h = if area.width < 90 { 7 } else { 5 };
        let details_h = if area.height >= 20 { 7 } else { 3 };
        let table_h = (self
            .visible()
            .len()
            .saturating_add(1)
            .min(u16::MAX as usize) as u16)
            .max(2)
            .min(area.height.saturating_sub(header_h + details_h).max(2));
        let body = Layout::vertical([
            Constraint::Length(header_h),
            Constraint::Length(table_h),
            Constraint::Length(details_h),
            Constraint::Min(0),
        ])
        .split(area);
        frame.render_widget(
            Paragraph::new(header)
                .style(Style::default().fg(MUTED))
                .wrap(Wrap { trim: true }),
            body[0],
        );
        let height = usize::from(body[1].height.saturating_sub(1)).max(1);
        let visible_len = self.visible().len();
        self.row = self.row.min(visible_len.saturating_sub(1));
        if self.row < self.offset {
            self.offset = self.row;
        }
        if self.row >= self.offset + height {
            self.offset = self.row + 1 - height;
        }
        self.offset = self.offset.min(visible_len.saturating_sub(1));
        // Keep the domain and focused strategy visible on small terminals;
        // expose every other strategy using the same left/right navigation.
        let max_cols = usize::from(body[1].width.saturating_sub(19) / 11).max(1);
        let count = max_cols.min(cols.len());
        self.column = self.column.min(cols.len().saturating_sub(1));
        let start = self
            .column
            .saturating_sub(count.saturating_sub(1))
            .min(cols.len().saturating_sub(count));
        let window = &cols[start..start + count];
        let rows = self
            .visible()
            .iter()
            .enumerate()
            .skip(self.offset)
            .take(height)
            .map(|(index, entry)| {
                let name = format!(
                    "{}{}",
                    if entry.excluded {
                        "× "
                    } else if self.selected.contains(&entry.hostname) {
                        "✓ "
                    } else {
                        "  "
                    },
                    entry.hostname
                );
                let mut values = vec![Cell::from(name)];
                for (i, &id) in window.iter().enumerate() {
                    let result = id.and_then(|id| self.results.get(&(entry.hostname.clone(), id)));
                    let label = if id.is_none() {
                        "нет базы".into()
                    } else if let Some(c) = result.filter(|c| !c.stale) {
                        if let Some(code) = c.http_status {
                            code.to_string()
                        } else {
                            status(Some(c)).into()
                        }
                    } else {
                        status(result).into()
                    };
                    let focus = index == self.row && start + i == self.column;
                    let style = Style::default().fg(cell_color(result)).bg(if focus {
                        super::INPUT
                    } else if index == self.row {
                        FOCUS
                    } else {
                        SURFACE
                    });
                    values.push(Cell::from(label).style(if focus {
                        style.add_modifier(Modifier::BOLD)
                    } else {
                        style
                    }));
                }
                Row::new(values).style(Style::default().fg(TEXT).bg(if index == self.row {
                    FOCUS
                } else {
                    SURFACE
                }))
            })
            .collect::<Vec<_>>();
        let widths = std::iter::once(Constraint::Min(16))
            .chain(window.iter().map(|_| Constraint::Length(10)))
            .collect::<Vec<_>>();
        let headers = std::iter::once("Домен")
            .chain(window.iter().map(|id| id.map_or("Прямой*", column_label)))
            .collect::<Vec<_>>();
        frame.render_widget(
            Table::new(rows, widths).header(Row::new(headers).style(Style::default().fg(ACCENT))),
            body[1],
        );
        let selected = self
            .visible()
            .get(self.row)
            .map(|entry| {
                let source = entry.provenance.as_ref().map_or_else(
                    || "Свой домен; нет исторического доказательства".into(),
                    |p| format!("{} · сведения от {}", p.service, p.evidence_day),
                );
                format!("{} · {source}", entry.hostname)
            })
            .unwrap_or_else(|| "Нет совпадений".into());
        let legend = if self.group == 0 {
            "2xx — ответ получен · 3xx — перенаправление · 4xx/5xx — HTTP-ошибка\nн/п — не поддерживается · н/пр — неприменимо · — не проверено"
        } else {
            "Прямой — контроль выбранного UDP-протокола. Сравнение с TCP недопустимо.\nн/п — не поддерживается · — не проверено"
        };
        let recommendation = if self.group != 0 {
            "Сравнивайте прямой контроль и Anti-DPI одного протокола.".into()
        } else if let Some(cell) = self.selected_recommendation() {
            format!("Подошёл способ {} ({} мс). u — подготовить правило; выбор способа в работе автоматический.", column_label(cell.strategy_id), cell.duration_ms)
        } else if self.worker.is_some() {
            "Дождитесь завершения проверки.".into()
        } else {
            "Нет подтверждённого улучшения относительно прямого подключения.".into()
        };
        let summary = format!(
            "{selected}\n{recommendation}\n{legend}\nДоступность не доказывает обход DPI. [ ] — сменить протокол."
        );
        frame.render_widget(
            Paragraph::new(summary)
                .style(Style::default().fg(MUTED))
                .wrap(Wrap { trim: true }),
            body[2],
        );
    }

    fn detail_text(&self) -> String {
        let visible = self.visible();
        let Some(entry) = visible.get(self.row) else {
            return "Нет выбранной строки".into();
        };
        if self.report_only && !self.strategy_details {
            let (direct, modified) = self.summary_pair(&entry.hostname);
            let describe = |cell: Option<&CellResult>| {
                cell.map_or_else(
                    || "Нет сопоставимого результата".to_owned(),
                    |c| {
                        format!(
                            "{} · {}\n{}",
                            if c.stale {
                                "Устарело"
                            } else {
                                status_long(c.status)
                            },
                            reason(c.reason),
                            cell_explanation(c)
                        )
                    },
                )
            };
            return format!(
                "{} · HTTPS (TCP)\n\nБез Anti-DPI:\n{}\n\nС Anti-DPI:\n{}\n\n{}",
                entry.hostname,
                describe(direct),
                describe(modified),
                if self.selected_recommendation().is_some() {
                    "В меню действий можно добавить сайт в Anti-DPI."
                } else {
                    "Подробная матрица доступна в меню действий."
                }
            );
        }
        let cols = self.columns();
        let id = cols.get(self.column).copied().flatten();
        let name = id.map_or("Прямой контроль (UDP)", column_label);
        let provenance = entry.provenance.as_ref().map_or_else(
            || "Свой домен; без доказательства ограничения".into(),
            |p| {
                format!(
                    "Сервис: {}\nИсточник: {}\nДата сведения: {}\n{}",
                    p.service,
                    p.source,
                    p.evidence_day,
                    match p.restriction_scope {
                        crate::anti_dpi::catalog::RestrictionScope::Host =>
                            "Измерения этого имени; не всех URL и протоколов.",
                        crate::anti_dpi::catalog::RestrictionScope::Service =>
                            "Ограничения сервиса; блокировка этого имени не подтверждена отдельно.",
                    }
                )
            },
        );
        let mut text = format!("{} · {name}\n\n", entry.hostname);
        if let Some(c) = id.and_then(|id| self.results.get(&(entry.hostname.clone(), id))) {
            text.push_str(&format!("Что это значит: {}\n\nСтатус: {}\nАктуальность: {}\nПричина: {}\nПротокол: {:?}\nСеть: {} · TLS: {} · Приложение: {}\nHTTP: {} · Длительность: {} мс · Попыток: {}\nМодификация: {}\nEndpoint: {} · Source: {}\nРешение политики: {:?}",
                cell_explanation(c), status_long(c.status), if c.stale { "Устарело" } else { "На момент проверки" }, reason(c.reason), c.protocol,
                stage(c.network), stage(c.tls), stage(c.application), c.http_status.map_or_else(|| "—".into(), |code| code.to_string()),
                c.duration_ms, c.attempts, c.actual_modification.map_or("Не подтверждена", |m| if m { "Да" } else { "Нет" }),
                c.endpoint.map_or_else(|| "—".into(), |e| e.to_string()), c.source.map_or_else(|| "—".into(), |ip| ip.to_string()), c.policy_action));
        } else {
            text.push_str(if id.is_none() {
                "Нет данных о совместимом UDP-сервере для выбранного протокола."
            } else {
                "Нет результата. Для UDP проверьте сведения о поддержке протокола в каталоге."
            });
        }
        text.push_str(&format!(
            "\n\nИстория каталога (не результат текущей проверки):\n{provenance}"
        ));
        text
    }

    /// Clicking a section only moves the workspace focus. Never invoke
    /// setup, network operations or a review confirmation from navigation.
    fn mouse_navigation(&mut self, x: u16, y: u16, area: Rect) {
        if self.draft.is_some()
            || self.catalogue_draft.is_some()
            || self.review.is_some()
            || self.trace_result.is_some()
            || self.routing.is_some()
            || self.help
            || self.details
            || self.editing.is_some()
            || self.worker.is_some()
        {
            return;
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        if self.tun_task.is_some() {
            return;
        }
        #[cfg(windows)]
        if self.apply_reply.is_some() {
            return;
        }
        if area.width < 40 || area.height < 14 {
            return;
        }
        let parts = Layout::vertical([
            Constraint::Length(2),
            Constraint::Min(6),
            Constraint::Length(3),
        ])
        .split(area);
        let nav = workspace_columns(parts[1])
            .map(|[nav, _, _]| nav)
            .or_else(|| self.navigation.then_some(parts[1]));
        if let Some(nav) = nav {
            if x > nav.x
                && x < nav.right().saturating_sub(1)
                && y > nav.y
                && y < nav.bottom().saturating_sub(1)
            {
                let page = usize::from(y - nav.y - 1);
                if page < SECTIONS.len() {
                    self.open_page(page);
                }
            }
        }
    }

    fn draw(&mut self, frame: &mut Frame<'_>) {
        let area = frame.area();
        tui_widgets::canvas(frame, area);
        if area.width < 40 || area.height < 14 {
            frame.render_widget(
                Paragraph::new("Увеличьте терминал (минимум 40×14).").wrap(Wrap { trim: true }),
                area,
            );
            return;
        }
        let document = Document::read(&self.path).ok();
        let parts = Layout::vertical([
            Constraint::Length(2),
            Constraint::Min(6),
            Constraint::Length(3),
        ])
        .split(area);
        tui_widgets::shell_header(
            frame,
            parts[0],
            "THEIA  •  Anti-DPI",
            self.owner_text(),
            &self.file_state(document.as_ref()),
        );
        let modal = self.draft.is_some()
            || self.catalogue_draft.is_some()
            || self.review.is_some()
            || self.trace_result.is_some()
            || self.details;
        let body = if modal {
            parts[1]
        } else if let Some([nav, _, details]) = workspace_columns(parts[1]) {
            tui_widgets::section_navigation(frame, nav, SECTIONS, self.page, self.navigation);
            details
        } else if self.navigation && self.review.is_none() && self.draft.is_none() {
            tui_widgets::section_navigation(frame, parts[1], SECTIONS, self.page, true);
            frame.render_widget(
                Paragraph::new(tui_widgets::key_line(
                    "↑ ↓ разделы · Enter открыть · Esc назад",
                ))
                .style(Style::default().bg(SURFACE)),
                parts[2],
            );
            return;
        } else {
            parts[1]
        };

        let footer: String;
        if let Some(result) = &self.trace_result {
            super::panel_at(
                frame,
                body,
                "Журналы Theia",
                result,
                true,
                Some(&self.trace_viewport),
            );
            footer = "↑↓ просмотр · PgUp/PgDn · Enter / Esc закрыть".into();
        } else if self.help {
            super::panel(frame, body, "Справка Anti-DPI",
                "F2 — разделы; ↑↓ выбор; Enter открыть; Esc назад.\nСохранённые настройки применяются при подключении.\nДиагностика: Пробел отметить, s все, c очистить, / поиск, i свой домен, x исключить/вернуть, R восстановить встроенные.\n[ ] протоколы, ←→ ячейка, F7 подробности, b повтор, z экспорт, g режим проверки.\nСеть только после явного согласия. Отказ Anti-DPI не превращается в прямой маршрут.\nF8 — открыть папку журналов Theia.", true);
            footer = "Esc закрыть · F1 справка".into();
        } else if let Some(review) = &self.review {
            let (title, text, label) = match review {
                Review::Diagnostic(plan) => ("Подтверждение диагностики", plan.ui_preview(self.owner_active()), "Запустить проверку"),
                #[cfg(all(windows, target_arch = "x86_64"))]
                Review::TunDiagnostic(plan, binding) => ("Проверить через TUN", format!("{}\nРевизия подключённой политики: {}. Подтверждение действует 2 мин.\nEsc — отменить.", plan.native_preview(), binding.binding.revision), "Запустить проверку"),
                Review::Policy(candidate, enroll) => ("Применение локальной политики", format!("{}\n\n{}\nСеть и настройки ОС не меняются этой операцией.\nСтарые разрешения потоков отзываются при публикации.",
                    if *enroll { "Первичная регистрация локальной ревизии (не регистрация на сервере)." } else { "Применить сохранённую ревизию." },
                    policy_text(candidate.document())), "Применить"),
                Review::Save(draft, next) => {
                    let change = if let Some(picker) = &draft.sites {
                        format!("Добавлено: {} · Удалено: {}\nПорядок остальных правил сохраняется; новые сайты добавляются в конец.\n\n", picker.selected.difference(&picker.initial).count(), picker.initial.difference(&picker.selected).count())
                    } else if draft.adding_sites && draft.edit_rule.is_none() {
                        "Новое правило будет последним. Существующие правила сохраняются и имеют приоритет. Способ Anti-DPI выбирается автоматически; диагностика не выдаёт рабочее разрешение.\n\n".into()
                    } else if let Some(index) = draft.edit_rule {
                        let old = &draft.original.anti_dpi.rules[index];
                        let before = old.domains.iter().map(|d| d.strip_prefix("full:").unwrap_or(d)).collect::<Vec<_>>().join(", ");
                        let after = if draft.delete_rule { "Правило будет удалено".into() } else { next.anti_dpi.rules[index].domains.iter().map(|d| d.strip_prefix("full:").unwrap_or(d)).collect::<Vec<_>>().join(", ") };
                        format!("Правило №{}: {}\nБыло: {before}\nСтанет: {after}\nСайты вне этого правила будут обработаны остальными правилами или напрямую при отсутствии совпадений.\n\n", index + 1, old.name)
                    } else { String::new() };
                    #[cfg(windows)]
                    let live = draft.live_review.is_some();
                    #[cfg(not(windows))]
                    let live = false;
                    #[cfg(all(windows, target_arch = "x86_64"))]
                    let tun_live = draft.tun_review.is_some();
                    #[cfg(not(all(windows, target_arch = "x86_64")))]
                    let tun_live = false;
                    let live = live || tun_live;
                    (if live { "Применить изменения" } else { "Сохранить настройки" }, format!("{}\n\n{change}{}\n\n{}", if tun_live { "Сохранить настройки и штатно переподключить TUN. На время переподключения защита будет снята; прежние потоки закроются." } else if live { "Сохранить и применить настройки в текущем подключении. Прежние потоки будут отозваны." } else if draft.first_run() { "Создать новый файл без перезаписи." } else { "Настройки будут использованы при следующем подключении." }, plain_summary(next), policy_text(next)), if live { "Применить" } else { "Сохранить" })
                },
                Review::DiscardRouting => ("Отменить черновик?", "Несохранённые изменения маршрутизации будут потеряны. Рабочая политика не меняется.".into(), "Отменить изменения"),
                Review::TraceExport => ("Журналы Theia", format!("{}\n\nЭкспортировать последние записи в отдельные локальные файлы (до 16 MiB на каталог). Системные журналы TUN включаются при наличии прав. Конфигурация и журнал восстановления не включаются. Ничего не отправляется.", crate::diagnostics::trace_status()), "Экспортировать"),
                Review::Export(_, path) => ("Обезличенный экспорт", format!("Сохранить агрегированный отчёт в:\n{}\n\nБез доменов, IP, секретов и идентификаторов. Существующий файл не перезаписывается.", path.display()), "Экспортировать"),
                #[cfg(all(windows, target_arch = "x86_64"))]
                Review::TunSetup(plan) if plan.is_repair() => ("Восстановить установку TUN", "Восстановить собственную незавершённую установку, сохранив установленный профиль. Theia проверит официальный Wintun и при необходимости заменит старый EXE текущей сборкой. Windows запросит права администратора; сеть не изменится.".into(), "Восстановить"),
                #[cfg(all(windows, target_arch = "x86_64"))]
                Review::TunSetup(_) => ("Установить TUN", "Theia скачает официальный Wintun 0.14.1, проверит SHA-256 и подпись, установит защищённую службу. Windows запросит права администратора. Служба останется остановленной.".into(), "Установить"),
                #[cfg(all(windows, target_arch = "x86_64"))]
                Review::TunBroker(plan) if plan.maintenance_operation().is_some() => ("Обслуживание TUN", "Запрос прав Windows для проверки установленного пакета. Компоненты пока не изменяются; после проверки требуется отдельное подтверждение.".into(), "Проверить"),
                #[cfg(all(windows, target_arch = "x86_64"))]
                Review::TunBroker(plan) if plan.manages() => ("Управление существующим TUN", "Запрос прав Windows для проверки существующей службы и журнала восстановления. Не устанавливает компоненты, не подключает TUN и не меняет профиль. Отключение или восстановление сети требуют отдельного подтверждения.".into(), "Проверить"),
                #[cfg(all(windows, target_arch = "x86_64"))]
                Review::TunBroker(plan) => ("Подключить TUN", format!("Весь TCP/UDP IPv4/IPv6 компьютера. При аварии сеть может оставаться заблокированной до восстановления.\n{}\nОдин запрос Windows предоставит права узкому управляющему процессу этой панели.\n\n{}", if plan.installs() { "Theia скачает и проверит официальный Wintun, установит службу и подключится." } else if plan.repairs() { "Theia восстановит собственную незавершённую установку и подключится только при совпадении профиля." } else { "Theia проверит установленную службу и выбранный профиль." }, plan.document().map(policy_text).unwrap_or_default()), "Подключить"),
                #[cfg(all(windows, target_arch = "x86_64"))]
                Review::TunDisconnect(_) => ("Отключить TUN", "Остановить потоки, восстановить принадлежащие Theia маршруты и DNS, снять Guard. После отключения сеть больше не защищена Theia.".into(), "Отключить"),
                #[cfg(all(windows, target_arch = "x86_64"))]
                Review::TunRecover(_, preview) => ("Восстановить TUN", preview.clone(), "Восстановить"),
                #[cfg(all(windows, target_arch = "x86_64"))]
                Review::TunMaintenance(op, pin) => {
                    use tun_service::setup::MaintenanceOperation as Op;
                    let description = match op {
                        Op::Update => "Заменить установленный EXE текущим запущенным клиентом. Сохранить профиль, драйвер и историю адресов.",
                        Op::Uninstall => "Удалить регистрацию остановленной службы и переместить рабочие компоненты в защищённый архив. Настройки, история адресов и общие драйверы сохраняются.",
                        Op::Reinstall => "Восстановить ранее сохранённый пакет и службу без подключения и сброса истории адресов.",
                    };
                    ("Подтвердить обслуживание", format!("{}\n\nПодтверждение: {}", description, pin.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("")), "Выполнить")
                },
                #[cfg(windows)]
                Review::Connect(candidate, review, enroll) => ("Подключение", format!("{}\n{}\n\n{}\nПрокси WinINet будет изменён только при совпадении проверенного снимка.\nПри отказе Modify трафик блокируется. Публичный IP виден получателям.\n{}", review.description(), "Системный прокси, не TUN и не полный перехват UDP.", if *enroll { "Первое подключение: зарегистрировать и применить эту политику." } else { "Применить сохранённую политику и подключиться." }, policy_text(candidate.document())), "Подключить"),
                #[cfg(windows)]
                Review::Recover(_) => ("Восстановление системного прокси", "Восстановить только точный проверенный журнал и снимок Windows. Чужой владелец или изменённые настройки не будут перезаписаны.".into(), "Восстановить"),
                #[cfg(windows)]
                Review::Disconnect(exit) => ("Отключение", format!("Остановить принадлежащую панели сессию, отозвать потоки и выполнить условное восстановление настроек Windows.\n{}", if *exit { "Затем выйти из панели." } else { "Остаться в панели." }), "Отключить"),
            };
            let rects = Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).split(body);
            frame.render_widget(
                Paragraph::new(title)
                    .style(Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)),
                rects[0],
            );
            // Estimate a conservative upper bound for wrapped lines, so a
            // long selector or DNS/target list never hides the end of consent.
            let width = usize::from(rects[1].width.max(1));
            let wrapped = text
                .lines()
                .map(|line| line.chars().count().div_ceil(width).max(1) + 1)
                .sum::<usize>();
            let scroll = self
                .review_scroll
                .min(wrapped.saturating_sub(1).min(u16::MAX as usize) as u16);
            frame.render_widget(
                Paragraph::new(text)
                    .style(Style::default().fg(TEXT))
                    .wrap(Wrap { trim: false })
                    .scroll((scroll, 0)),
                rects[1],
            );
            tui_widgets::confirmation_bar(
                frame,
                parts[2],
                if area.width < 70 {
                    "↑↓ просмотр · ←→ выбор · Enter · Esc"
                } else {
                    "↑↓ / PgUp PgDn просмотр · ←→ выбор · Enter · Esc отменить"
                },
                false,
                label,
                self.confirm_selected,
            );
            return;
        } else if let Some(draft) = &self.draft {
            if let Some(picker) = &draft.sites {
                picker.render(&self.catalog, frame, body);
                footer = "↑ ↓ сайты · Пробел выбор · / поиск · + свой сайт · Enter сохранить · Esc назад".into();
            } else if draft.step != SetupStep::Advanced {
                draft.render_wizard(frame, body);
                footer = if matches!(draft.step, SetupStep::DomainInput | SetupStep::CustomDns) {
                    "↑ ↓ поля · Enter далее · Del очистить · Esc назад".into()
                } else {
                    "↑ ↓ выбор · Enter далее · Esc назад".into()
                };
            } else {
                draft
                    .form()
                    .render(frame, body, "Настройки локальной конфигурации");
                footer = "↑ ↓ поля · Пробел выбор · Del очистить · F5 проверить · Esc назад".into();
            }
        } else if let Some((panel, _, _)) = &self.routing {
            panel.render(frame, body, true);
            footer =
                "↑ ↓ выбор · Tab действия · Enter открыть · s сохранить · Esc назад · F6 GeoData"
                    .into();
        } else if self.details {
            super::panel_at(
                frame,
                body,
                if self.page == CONNECTION {
                    "Подробности подключения"
                } else {
                    "Подробности проверки"
                },
                &if self.page == CONNECTION {
                    self.connection_details_text()
                } else {
                    self.detail_text()
                },
                true,
                Some(&self.details_viewport),
            );
            footer = "↑↓ просмотр · PgUp/PgDn · Esc назад".into();
        } else if self.page == DIAGNOSTICS && self.diagnostic_menu {
            let items = self.diagnostic_actions();
            let host = self
                .visible()
                .get(self.row)
                .map_or("нет выбранного сайта", |entry| {
                    entry.hostname.as_str()
                })
                .to_owned();
            let text = if self.report_only {
                format!("Выбран: {host}. Повтор проверки потребует нового согласия.")
            } else {
                format!("Выбран: {host} · отмечено: {}. Проверка начнётся только после отдельного подтверждения.", self.selected.len())
            };
            let [content, controls] = tui_widgets::action_layout_rows(body, items.len(), 3)
                .unwrap_or([body, Rect::new(body.x, body.bottom(), body.width, 0)]);
            super::panel(frame, content, "Диагностика · Действия", &text, true);
            Actions {
                items: &items,
                selected: self.action,
            }
            .render_with_focus(frame, controls, true);
            footer = "↑ ↓ выбор · Enter выполнить · Tab / Esc назад · F2 разделы".into();
        } else if self.page == DIAGNOSTICS {
            if self.catalogue_draft.is_some() {
                self.draw_setup_catalogue(frame, body);
            } else {
                self.draw_diagnostics(frame, body);
            }
            footer = if let Some((custom, text)) = &self.editing {
                format!(
                    "{}: {text} · Enter принять · Esc отменить",
                    if *custom {
                        "Свой домен"
                    } else {
                        "Поиск"
                    }
                )
            } else if self.catalogue_draft.is_some() {
                "↑ ↓ сайты · Пробел отметить · s все · c очистить · / поиск · Enter принять · Esc назад".into()
            } else if self.worker.is_some() {
                "Esc отменить · ↑ ↓ строки · ← → ячейки · [ ] протокол · F7 детали".into()
            } else {
                if self.report_only {
                    if self.strategy_details {
                        "↑ ↓ сайты · ← → ячейки · Tab действия · y сводка · F2 разделы".into()
                    } else {
                        "↑ ↓ сайты · Enter подробнее · Tab действия · y стратегии · F2 разделы"
                            .into()
                    }
                } else {
                    "↑ ↓ сайты · Пробел отметить · Enter проверить · Tab действия · F2 разделы"
                        .into()
                }
            };
        } else {
            self.draw_page(frame, body, document.as_ref());
            footer = if self.navigation {
                "↑ ↓ разделы · Enter открыть · Esc назад".into()
            } else {
                "↑ ↓ действия · Enter открыть · F2 разделы · F1 помощь · Esc назад".into()
            };
        }
        let footer_rects =
            Layout::vertical([Constraint::Length(1), Constraint::Length(2)]).split(parts[2]);
        let notice = if let Some(draft) = &self.draft {
            if draft.error.is_empty() {
                "Настройки не сохранены. Сеть не запускается."
            } else {
                &draft.error
            }
        } else {
            &self.notice
        };
        frame.render_widget(
            Paragraph::new(tui_widgets::fit_value(notice, footer_rects[0].width, false))
                .style(Style::default().fg(WARNING).bg(SURFACE)),
            footer_rects[0],
        );
        frame.render_widget(
            Paragraph::new(tui_widgets::key_line(&footer))
                .style(Style::default().bg(SURFACE))
                .wrap(Wrap { trim: true }),
            footer_rects[1],
        );
    }
}

pub(super) fn run_in(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    path: &Path,
) -> Result<(), TuiError> {
    let mut panel = Panel::new(path.to_path_buf())?;
    loop {
        panel.poll();
        if panel.leave_requested {
            return Ok(());
        }
        terminal.draw(|frame| panel.draw(frame))?;
        if event::poll(Duration::from_millis(50))? {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    let code = if key.modifiers.contains(KeyModifiers::CONTROL)
                        && key.code == KeyCode::Char('c')
                    {
                        KeyCode::Esc
                    } else {
                        key.code
                    };
                    if panel.routing.is_some()
                        && panel.review.is_none()
                        && !panel.help
                        && panel.trace_result.is_none()
                        && code != KeyCode::F(8)
                    {
                        panel.routing_key(if code == KeyCode::Esc {
                            KeyEvent::new(code, KeyModifiers::NONE)
                        } else {
                            key
                        });
                    } else if panel.key(code)? {
                        return Ok(());
                    }
                }
                Event::Mouse(mouse)
                    if mouse.kind == event::MouseEventKind::Down(event::MouseButton::Left) =>
                {
                    let area = terminal.size()?;
                    panel.mouse_navigation(
                        mouse.column,
                        mouse.row,
                        Rect::new(0, 0, area.width, area.height),
                    );
                }
                Event::Paste(value) => {
                    if let Some(draft) = &mut panel.draft {
                        draft.paste(&value);
                    } else if panel.review.is_none() && panel.routing.is_some() {
                        if let Some((routing, _, _)) = &mut panel.routing {
                            routing.paste(&value);
                        }
                    } else if let Some((_, text)) = &mut panel.editing {
                        if !value.chars().any(char::is_control) && text.len() + value.len() <= 253 {
                            text.push_str(&value);
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

pub(super) fn run(path: &Path) -> Result<(), TuiError> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(TuiError::NotInteractive);
    }
    let _guard = TerminalGuard::enter()?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    run_in(&mut terminal, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    /// Exercise the actual third-panel renderer. Gallery publication is
    /// optional; the ordinary test does not require the review environment.
    #[test]
    fn anti_dpi_panel_gallery_capture() {
        use crate::anti_dpi::diagnostic::Protocol;
        use std::io::Write;
        let root =
            std::env::temp_dir().join(format!("theia-anti-dpi-review-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let root = Scratch(root);
        let path = root.0.join("anti-dpi.toml");
        let cells = std::env::var_os("THEIA_REVIEW_CELLS").map(PathBuf::from);
        let capture = |name: &str, panel: &mut Panel| {
            let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
            terminal.draw(|frame| panel.draw(frame)).unwrap();
            let buffer = terminal.backend().buffer();
            assert!(buffer.content().iter().any(|cell| cell.symbol() != " "));
            if let Some(dir) = &cells {
                let mut out = std::io::BufWriter::new(
                    std::fs::File::create(dir.join(format!("{name}.cells"))).unwrap(),
                );
                writeln!(out, "120\t40").unwrap();
                for cell in buffer.content() {
                    write!(out, "{:?}\t{:?}\t{:?}\t", cell.fg, cell.bg, cell.modifier).unwrap();
                    for byte in cell.symbol().as_bytes() {
                        write!(out, "{byte:02x}").unwrap();
                    }
                    writeln!(out).unwrap();
                }
                out.flush().unwrap();
            }
        };
        let mut panel = Panel::new(path.clone()).unwrap();
        capture("anti-dpi-first-run", &mut panel);
        panel.key(KeyCode::Down).unwrap();
        panel.key(KeyCode::Enter).unwrap();
        capture("anti-dpi-setup-domains", &mut panel);
        panel.key(KeyCode::Enter).unwrap();
        panel.key(KeyCode::Char(' ')).unwrap();
        capture("anti-dpi-setup-catalog", &mut panel);
        panel.key(KeyCode::Enter).unwrap();
        panel.key(KeyCode::Down).unwrap();
        panel.key(KeyCode::Down).unwrap();
        panel.key(KeyCode::Enter).unwrap();
        capture("anti-dpi-setup-dns", &mut panel);
        panel.key(KeyCode::Down).unwrap();
        panel.key(KeyCode::Down).unwrap();
        panel.key(KeyCode::Enter).unwrap();
        capture("anti-dpi-setup-custom-dns", &mut panel);
        panel.key(KeyCode::Esc).unwrap();
        panel.key(KeyCode::Enter).unwrap();
        for _ in 0..3 {
            panel.key(KeyCode::Down).unwrap();
        }
        capture("anti-dpi-setup-direct", &mut panel);
        panel.key(KeyCode::Enter).unwrap();
        panel.key(KeyCode::Down).unwrap();
        capture("anti-dpi-setup-modify", &mut panel);
        panel.key(KeyCode::Down).unwrap();
        panel.key(KeyCode::Enter).unwrap();
        assert!(panel.review.is_some());
        capture("anti-dpi-first-run-preview", &mut panel);
        assert!(!path.exists());
        assert!(panel.worker.is_none());
        panel.key(KeyCode::Esc).unwrap();
        while panel.draft.is_some() {
            panel.key(KeyCode::Esc).unwrap();
        }
        panel.create_config();
        capture("anti-dpi-setup-manual", &mut panel);
        while panel.draft.is_some() {
            panel.key(KeyCode::Esc).unwrap();
        }
        assert!(!path.exists());
        std::fs::write(
            &path,
            format!(
                "{}\n[anti_dpi.resolver]\nhostname='dns.example.com'\nbootstrap=['1.1.1.1']\n",
                include_str!("../../../../examples/anti-dpi.toml")
            ),
        )
        .unwrap();
        panel.notice = "Конфигурация прочитана. Сеть не запускалась.".into();
        capture("anti-dpi-overview", &mut panel);
        panel.open_page(CONNECTION);
        capture("anti-dpi-connection", &mut panel);
        // Legacy gallery filename retained for the combined connection screen.
        capture("anti-dpi-statistics", &mut panel);
        panel.open_page(SETTINGS);
        capture("anti-dpi-settings", &mut panel);
        panel.open_settings();
        capture("anti-dpi-settings-guided", &mut panel);
        panel.key(KeyCode::Enter).unwrap();
        capture("anti-dpi-settings-dns", &mut panel);
        panel.key(KeyCode::Esc).unwrap();
        panel.key(KeyCode::Down).unwrap();
        panel.key(KeyCode::Enter).unwrap();
        capture("anti-dpi-settings-permissions", &mut panel);
        panel.key(KeyCode::Esc).unwrap();
        panel.key(KeyCode::Down).unwrap();
        panel.key(KeyCode::Down).unwrap();
        panel.key(KeyCode::Enter).unwrap();
        capture("anti-dpi-settings-editor", &mut panel);
        panel.key(KeyCode::Esc).unwrap();
        panel.key(KeyCode::Esc).unwrap();
        panel.open_page(ROUTING);
        capture("anti-dpi-routing", &mut panel);
        panel.key(KeyCode::Enter).unwrap();
        capture("anti-dpi-sites-picker", &mut panel);
        panel.key(KeyCode::Esc).unwrap();
        panel.add_sites();
        capture("anti-dpi-routing-sites", &mut panel);
        panel.key(KeyCode::Down).unwrap();
        panel.key(KeyCode::Enter).unwrap();
        panel.draft.as_mut().unwrap().paste("example.org");
        panel.key(KeyCode::Enter).unwrap();
        panel.key(KeyCode::Down).unwrap();
        panel.key(KeyCode::Down).unwrap();
        panel.key(KeyCode::Enter).unwrap();
        assert!(matches!(panel.review, Some(Review::Save(_, _))));
        capture("anti-dpi-routing-sites-preview", &mut panel);
        panel.key(KeyCode::Esc).unwrap();
        panel.key(KeyCode::Esc).unwrap();
        panel.key(KeyCode::Down).unwrap();
        panel.key(KeyCode::Enter).unwrap();
        assert!(panel.routing.is_some());
        panel.routing_key(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE));
        capture("anti-dpi-routing-editor", &mut panel);
        panel.routing_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        panel.routing_key(KeyEvent::new(KeyCode::Char('B'), KeyModifiers::NONE));
        capture("anti-dpi-geodata", &mut panel);
        panel.routing = None;
        panel.open_page(DIAGNOSTICS);
        panel.key(KeyCode::Char('s')).unwrap();
        capture("anti-dpi-catalog", &mut panel);
        panel.key(KeyCode::Tab).unwrap();
        assert!(panel.diagnostic_menu);
        capture("anti-dpi-diagnostic-actions", &mut panel);
        panel.key(KeyCode::Esc).unwrap();
        panel.selected = panel
            .catalog
            .entries()
            .iter()
            .take(6)
            .map(|entry| entry.hostname.clone())
            .collect();
        panel.begin_review(None);
        assert!(panel.review.is_some());
        if let Some(Review::Diagnostic(plan)) = &panel.review {
            let preview = plan.ui_preview(false);
            let runnable = plan.runnable_cells();
            assert!(preview.contains(&format!(
                "Запланировано сетевых проверок сайтов: {runnable}."
            )));
            assert!(preview.contains(&format!(
                "Недоступных ячеек: {}.",
                plan.planned_cells() - runnable
            )));
            assert_eq!(
                preview.contains("Anti-DPI не будет проверен"),
                runnable == 6
            );
            assert!(preview.contains("Esc — отменить"));
            assert!(preview.contains("SHA256 плана"));
            assert!(!preview.contains("приёмк"));
            assert!(runnable >= 6 * 4);
        }
        capture("anti-dpi-diagnostic-consent", &mut panel);
        panel.review = None;
        for (index, entry) in panel.catalog.entries().iter().take(6).enumerate() {
            let host = entry.hostname.clone();
            let available = index % 2 == 0;
            let direct = CellResult {
                domain: host.clone(),
                protocol: Protocol::TcpHttps,
                strategy_id: "direct",
                path: DiagnosticPath::StrategyProbe,
                status: if available {
                    CellStatus::Available
                } else {
                    CellStatus::Unavailable
                },
                network: Stage::Passed,
                tls: if available {
                    Stage::Passed
                } else {
                    Stage::Failed
                },
                application: if available {
                    Stage::Passed
                } else {
                    Stage::NotRun
                },
                reason: if available {
                    Reason::None
                } else {
                    Reason::Timeout
                },
                actual_modification: Some(false),
                http_status: available.then_some(200),
                duration_ms: if available { 120 } else { 6000 },
                attempts: 1,
                endpoint: None,
                source: None,
                policy_action: Some(crate::anti_dpi::Decision::Pass),
                stale: false,
            };
            panel.results.insert((host.clone(), "direct"), direct);
            for column in diagnostic_columns()
                .into_iter()
                .filter(|column| column.id() != "direct")
            {
                let strategy_id = column.id();
                let protocol = column.protocol();
                panel.results.insert(
                    (host.clone(), strategy_id),
                    CellResult {
                        domain: host.clone(),
                        protocol,
                        strategy_id,
                        path: DiagnosticPath::StrategyProbe,
                        status: if protocol == Protocol::TcpHttps {
                            CellStatus::Cancelled
                        } else {
                            CellStatus::NotChecked
                        },
                        network: Stage::NotRun,
                        tls: Stage::NotRun,
                        application: Stage::NotRun,
                        reason: if protocol == Protocol::TcpHttps {
                            Reason::Cancelled
                        } else {
                            Reason::MissingEndpointMetadata
                        },
                        actual_modification: None,
                        http_status: None,
                        duration_ms: 0,
                        attempts: 0,
                        endpoint: None,
                        source: None,
                        policy_action: None,
                        stale: false,
                    },
                );
            }
        }
        panel.report_hosts = panel.selected.clone();
        panel.report_only = true;
        panel.row = 0;
        panel.offset = 0;
        panel.notice = "СИНТЕТИЧЕСКИЙ ОФЛАЙН-ПРИМЕР · сеть не проверялась".into();
        capture("state-anti-dpi-diagnostic-summary", &mut panel);
        panel.key(KeyCode::Char('y')).unwrap();
        assert!(panel.strategy_details);
        capture("state-anti-dpi-diagnostic-report", &mut panel);
        panel.key(KeyCode::Char('y')).unwrap();
        panel.key(KeyCode::Tab).unwrap();
        capture("state-anti-dpi-report-actions", &mut panel);
        panel.key(KeyCode::Esc).unwrap();
        assert_eq!(panel.visible().len(), 6);
        panel.key(KeyCode::Char('v')).unwrap();
        assert_eq!(panel.visible().len(), 61);
        panel.key(KeyCode::Char('v')).unwrap();
        assert_eq!(panel.visible().len(), 6);
        let (_send, updates) = mpsc::channel();
        panel.worker = Some(Worker {
            cancel: Arc::new(AtomicBool::new(false)),
            updates,
            thread: None,
            total: 60,
        });
        panel.notice = "СИНТЕТИЧЕСКИЙ ОФЛАЙН-ПРИМЕР · проверка выполняется".into();
        capture("state-anti-dpi-diagnostic-progress", &mut panel);
        panel.key(KeyCode::Esc).unwrap();
        assert!(panel
            .worker
            .as_ref()
            .unwrap()
            .cancel
            .load(Ordering::Acquire));
        panel.worker.take();
        panel.notice =
            "СИНТЕТИЧЕСКИЙ ОФЛАЙН-ПРИМЕР · задание отменено, частичные результаты".into();
        capture("state-anti-dpi-diagnostic-cancelled", &mut panel);
        panel.notice = "СИНТЕТИЧЕСКИЙ ОФЛАЙН-ПРИМЕР · сеть не проверялась".into();
        panel.details = true;
        capture("state-anti-dpi-diagnostic-cell", &mut panel);
        panel.details = false;
        panel.strategy_details = true;
        panel.group = 1;
        capture("state-anti-dpi-diagnostic-quic", &mut panel);
        panel.group = 0;
        panel.begin_export();
        capture("state-anti-dpi-export-confirm", &mut panel);
        panel.key(KeyCode::Esc).unwrap();
        assert!(panel.worker.is_none());
        assert!(!panel.results.is_empty());
        let mut doc = Document::read(&path).unwrap();
        doc.anti_dpi.rules.push(crate::routing::Rule {
            name: "Мои сайты".into(),
            action: crate::routing::Action::DirectDpi,
            domains: vec!["full:example.org".into(), "full:example.net".into()],
            ips: Vec::new(),
            applications: Vec::new(),
        });
        std::fs::write(&path, doc.to_toml().unwrap()).unwrap();
        panel.open_page(ROUTING);
        panel.edit_sites();
        capture("anti-dpi-routing-edit-list", &mut panel);
        panel.key(KeyCode::Enter).unwrap();
        capture("anti-dpi-routing-edit-sites", &mut panel);
        panel.key(KeyCode::End).unwrap();
        panel.key(KeyCode::Enter).unwrap();
        assert!(
            matches!(&panel.review, Some(Review::Save(_, next)) if next.anti_dpi.rules.is_empty())
        );
        capture("anti-dpi-routing-delete-preview", &mut panel);
        panel.key(KeyCode::Esc).unwrap();
        assert_eq!(Document::read(&path).unwrap(), doc);
    }

    #[test]
    fn diagnostic_summary_does_not_compare_stale_or_different_endpoints() {
        use crate::anti_dpi::diagnostic::Protocol;
        let path = std::env::temp_dir()
            .join(format!("theia-anti-dpi-summary-{}", std::process::id()))
            .join("anti-dpi.toml");
        let mut panel = Panel::new(path).unwrap();
        let host = "example.org".to_owned();
        let sample = |strategy_id, modified| CellResult {
            domain: host.clone(),
            protocol: Protocol::TcpHttps,
            strategy_id,
            path: DiagnosticPath::StrategyProbe,
            status: CellStatus::Available,
            network: Stage::Passed,
            tls: Stage::Passed,
            application: Stage::Passed,
            reason: Reason::None,
            actual_modification: Some(modified),
            http_status: Some(200),
            duration_ms: 100,
            attempts: 1,
            endpoint: Some("192.0.2.1:443".parse().unwrap()),
            source: Some("192.0.2.2".parse().unwrap()),
            policy_action: Some(crate::anti_dpi::Decision::Pass),
            stale: false,
        };
        panel
            .results
            .insert((host.clone(), "direct"), sample("direct", false));
        let key = (host.clone(), "tcp_header");
        panel
            .results
            .insert(key.clone(), sample("tcp_header", true));
        assert!(panel.summary_pair(&host).1.is_some());
        panel.results.get_mut(&key).unwrap().endpoint = Some("192.0.2.3:443".parse().unwrap());
        assert!(panel.summary_pair(&host).1.is_none());
        panel
            .results
            .insert(key.clone(), sample("tcp_header", true));
        panel.results.get_mut(&key).unwrap().stale = true;
        assert!(panel.summary_pair(&host).1.is_none());
        panel
            .results
            .insert(key.clone(), sample("tcp_header", true));
        panel.results.get_mut(&key).unwrap().actual_modification = Some(false);
        assert!(panel.summary_pair(&host).1.is_none());
    }

    #[test]
    fn site_picker_preserves_complex_rules_and_only_changes_explicit_sites() {
        let mut doc = Document::parse(include_str!("../../../../examples/anti-dpi.toml")).unwrap();
        let complex = crate::routing::Rule {
            name: "blocked".into(),
            action: crate::routing::Action::Blocked,
            domains: vec!["full:blocked.example.org".into()],
            ips: Vec::new(),
            applications: Vec::new(),
        };
        let first = crate::routing::Rule {
            name: "sites".into(),
            action: crate::routing::Action::DirectDpi,
            domains: vec!["full:example.org".into(), "full:example.net".into()],
            ips: Vec::new(),
            applications: Vec::new(),
        };
        doc.anti_dpi.rules = vec![complex.clone(), first];
        let mut draft = Draft::new(doc.clone(), Some(doc.to_toml().unwrap().into_bytes()));
        draft.sites = Some(SitePicker::new(&doc));
        assert_eq!(draft.next_document().unwrap(), doc);
        let picker = draft.sites.as_mut().unwrap();
        picker.selected.remove("example.org");
        picker.selected.insert("new.example.org".into());
        let next = draft.next_document().unwrap();
        assert_eq!(next.anti_dpi.rules[0], complex);
        assert_eq!(next.anti_dpi.rules[1].domains, ["full:example.net"]);
        assert_eq!(next.anti_dpi.rules[2].domains, ["full:new.example.org"]);
        assert_eq!(next.anti_dpi.revision, doc.anti_dpi.revision + 1);
        assert_eq!(next.anti_dpi.consent, doc.anti_dpi.consent);
    }

    #[test]
    fn connection_action_never_claims_unknown_is_connected() {
        assert_eq!(ConnectionView::Ready.primary().unwrap().key, 'p');
        assert_eq!(
            ConnectionView::Connected.primary().unwrap().label,
            "Отключить"
        );
        assert!(ConnectionView::Unknown.primary().is_none());
        assert!(ConnectionView::Preparing.primary().is_none());
        assert_eq!(ConnectionView::Recovery.primary().unwrap().key, 'v');
        assert_eq!(ConnectionView::Maintenance.primary().unwrap().key, 'u');
        assert_eq!(ConnectionView::Retired.primary().unwrap().key, 'k');
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn tun_management_fences_older_status_and_unbound_revision() {
        let path = std::env::temp_dir()
            .join(format!("theia-tun-status-fence-{}", std::process::id()))
            .join("anti-dpi.toml");
        let mut panel = Panel::new(path).unwrap();
        let (old_tx, old_rx) = mpsc::channel();
        panel.tun_status_task = Some(old_rx);
        let (release, wait) = mpsc::channel();
        panel.start_tun(move || {
            let _ = wait.recv();
            TunResult::Action(Ok("fixture completed".into()), None)
        });
        assert!(panel.tun_task.is_some());
        assert!(old_tx.send(TunState::Connected).is_err());
        assert_eq!(panel.connection_view(None), ConnectionView::Preparing);
        // No real SCM operations or asynchronous observation are needed
        // to exercise the exact stale-result branch.
        release.send(()).unwrap();
        panel.tun_task = None;
        let (tx, rx) = mpsc::channel();
        tx.send(TunState::Recovery).unwrap();
        panel.tun_status_task = Some(rx);
        panel.tun_checked = Some(Instant::now());
        panel.tun_state = TunState::Connected;
        panel.applied_revision = Some(77);
        panel.poll_tun();
        assert_eq!(panel.tun_state, TunState::Recovery);
        assert!(panel.applied_revision.is_none());
        assert!(panel.confirmed_active_revision().is_none());
        assert_eq!(panel.connection_view(None), ConnectionView::Recovery);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn tun_error_text_does_not_expose_provider_error_contents() {
        let error = io::Error::new(io::ErrorKind::PermissionDenied, "SECRET_PROVIDER_DETAIL");
        let text = tun_error_text(&error);
        assert!(text.contains("TUN-ACCESS"));
        assert!(text.contains("F8"));
        assert!(!text.contains("SECRET_PROVIDER_DETAIL"));
        assert!(tun_error_text(&io::Error::from_raw_os_error(5)).contains("Windows: 5"));
    }

    #[test]
    fn f8_opens_logs_without_changing_review_or_connection_error() {
        let path = std::env::temp_dir()
            .join(format!("theia-log-shortcut-{}", std::process::id()))
            .join("anti-dpi.toml");
        let mut panel = Panel::new(path).unwrap();
        panel.open_page(CONNECTION);
        panel.notice = "TUN-39".into();
        assert!(!panel.log_shortcut(KeyCode::F(7), || panic!("not a log action")));
        assert!(panel.log_shortcut(KeyCode::F(8), || Err(io::ErrorKind::NotFound.into())));
        assert!(panel.trace_result.as_ref().unwrap().contains("Каталог:"));
        assert!(panel.trace_result.as_ref().unwrap().contains("NotFound"));
        assert_eq!(panel.notice, "TUN-39");
        assert!(panel.review.is_none());
        panel.key(KeyCode::Esc).unwrap();
        assert!(panel.trace_result.is_none());
        panel.help = true;
        assert!(panel.log_shortcut(KeyCode::F(8), || Ok(())));
        assert!(panel.help);
        assert!(panel
            .trace_result
            .as_ref()
            .unwrap()
            .contains("Запрошено открытие"));
        assert!(panel.review.is_none());
        panel.key(KeyCode::Enter).unwrap();
        assert!(panel.trace_result.is_none());
        #[cfg(not(windows))]
        {
            // The real global dispatch cannot launch Explorer on Linux.
            // Still require a visible result and the exact local log path.
            panel.help = false;
            panel.key(KeyCode::F(8)).unwrap();
            assert!(panel.trace_result.as_ref().unwrap().contains("Каталог:"));
            assert!(panel.review.is_none());
            assert_eq!(panel.notice, "TUN-39");
        }
    }

    #[test]
    fn long_log_result_scrolls_and_details_never_claim_saved_revision_is_active() {
        let path = std::env::temp_dir()
            .join(format!("theia-log-scroll-{}", std::process::id()))
            .join("anti-dpi.toml");
        let mut panel = Panel::new(path).unwrap();
        panel.open_page(CONNECTION);
        panel.notice = "TUN-57: полный текст ошибки подключения".into();
        panel.applied_revision = Some(77);
        assert!(panel.confirmed_active_revision().is_none());
        assert!(panel.connection_details_text().contains(&panel.notice));
        panel.trace_result = Some(
            (0..30)
                .map(|row| format!("Журнал {row}"))
                .collect::<Vec<_>>()
                .join("\n"),
        );
        let mut terminal = Terminal::new(TestBackend::new(40, 14)).unwrap();
        terminal.draw(|frame| panel.draw(frame)).unwrap();
        assert!(panel.trace_viewport.max.get() > 0);
        panel.key(KeyCode::End).unwrap();
        terminal.draw(|frame| panel.draw(frame)).unwrap();
        assert_eq!(
            panel.trace_viewport.offset.get(),
            panel.trace_viewport.max.get()
        );
        panel.key(KeyCode::Home).unwrap();
        assert_eq!(panel.trace_viewport.offset.get(), 0);
        panel.key(KeyCode::Char('i')).unwrap();
        assert!(panel.review.is_none());
        panel.key(KeyCode::Esc).unwrap();
        assert!(panel.trace_result.is_none());
        assert!(panel.notice.contains("TUN-57"));
    }

    #[test]
    fn compact_details_are_scrollable_and_do_not_dispatch_actions() {
        let root =
            std::env::temp_dir().join(format!("theia-compact-details-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("anti-dpi.toml");
        let bytes = format!(
            "{}\n[anti_dpi.resolver]\nhostname='dns.example.com'\nbootstrap=['1.1.1.1']\n",
            include_str!("../../../../examples/anti-dpi.toml")
        );
        std::fs::write(&path, &bytes).unwrap();
        let mut panel = Panel::new(path.clone()).unwrap();
        panel.open_page(CONNECTION);
        panel.key(KeyCode::Char('j')).unwrap();
        assert!(panel.details);
        let mut terminal = Terminal::new(TestBackend::new(40, 14)).unwrap();
        terminal.draw(|frame| panel.draw(frame)).unwrap();
        assert!(panel.details_viewport.max.get() > 0);
        panel.key(KeyCode::End).unwrap();
        terminal.draw(|frame| panel.draw(frame)).unwrap();
        assert_eq!(
            panel.details_viewport.offset.get(),
            panel.details_viewport.max.get()
        );
        panel.key(KeyCode::Home).unwrap();
        assert_eq!(panel.details_viewport.offset.get(), 0);
        panel.key(KeyCode::Enter).unwrap();
        assert!(panel.review.is_none());
        assert!(panel.worker.is_none());
        panel.key(KeyCode::Esc).unwrap();
        assert!(!panel.details);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn compact_confirmation_keeps_cancel_and_confirm_visible() {
        let path = std::env::temp_dir()
            .join(format!("theia-compact-confirm-{}", std::process::id()))
            .join("anti-dpi.toml");
        let mut panel = Panel::new(path.clone()).unwrap();
        panel.key(KeyCode::Esc).unwrap();
        panel.review = Some(Review::TraceExport);
        panel.confirm_selected = false;
        let mut terminal = Terminal::new(TestBackend::new(40, 14)).unwrap();
        terminal.draw(|frame| panel.draw(frame)).unwrap();
        let buffer = terminal.backend().buffer();
        let rendered = buffer
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect::<String>();
        assert!(rendered.contains("Отменить"));
        assert!(rendered.contains("Экспортировать"));
        assert!(rendered.contains("Enter · Esc"));
        panel.key(KeyCode::Esc).unwrap();
        assert!(panel.review.is_none());
        assert!(!path.exists());
    }

    #[test]
    fn four_sections_render_at_common_terminal_sizes_without_network() {
        let path = std::env::temp_dir()
            .join(format!(
                "theia-anti-dpi-four-sections-{}",
                std::process::id()
            ))
            .join("anti-dpi.toml");
        let mut panel = Panel::new(path.clone()).unwrap();
        panel.key(KeyCode::Esc).unwrap();
        for page in 0..SECTIONS.len() {
            panel.open_page(page);
            for (width, height) in [(40, 14), (60, 18), (80, 24), (120, 40), (160, 50)] {
                let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
                terminal.draw(|frame| panel.draw(frame)).unwrap();
                assert!(terminal
                    .backend()
                    .buffer()
                    .content()
                    .iter()
                    .any(|cell| cell.symbol() != " "));
            }
        }
        assert!(panel.worker.is_none());
        assert!(!path.exists());
        panel.open_page(CONNECTION);
        panel.key(KeyCode::Char('p')).unwrap(); // hidden connect shortcut
        assert!(panel.review.is_none());
        let area = Rect::new(0, 0, 160, 50);
        let parts = Layout::vertical([
            Constraint::Length(2),
            Constraint::Min(6),
            Constraint::Length(3),
        ])
        .split(area);
        if let Some([nav, _, _]) = workspace_columns(parts[1]) {
            panel.mouse_navigation(nav.x + 1, nav.y + 1 + ROUTING as u16, area);
            assert_eq!(panel.page, ROUTING);
        }
        assert!(panel.worker.is_none());
        assert!(!path.exists());
    }

    #[test]
    fn offline_panel_selects_catalog_without_network_or_configuration() {
        let path = std::env::temp_dir()
            .join(format!("theia-anti-dpi-panel-{}", std::process::id()))
            .join("anti-dpi.toml");
        let mut panel = Panel::new(path.clone()).unwrap();
        assert_eq!(panel.page, CONNECTION);
        assert_eq!(
            SECTIONS,
            ["Подключение", "Сайты", "Диагностика", "Настройки"]
        );
        assert!(panel.draft.is_some());
        panel.key(KeyCode::Esc).unwrap();
        panel.open_page(DIAGNOSTICS);
        panel.key(KeyCode::Char('s')).unwrap();
        assert_eq!(panel.selected.len(), 61);
        assert!(panel.results.is_empty());
        assert!(panel.worker.is_none());
        assert!(!path.exists());
        let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
        terminal.draw(|frame| panel.draw(frame)).unwrap();
        panel.key(KeyCode::Char('c')).unwrap();
        assert!(panel.selected.is_empty());
    }

    #[test]
    fn guided_edit_and_delete_preserve_other_rules_and_consent() {
        let mut doc = Document::parse(include_str!("../../../../examples/anti-dpi.toml")).unwrap();
        for (name, action, domain) in [
            ("block", crate::routing::Action::Blocked, "full:example.org"),
            (
                "sites",
                crate::routing::Action::DirectDpi,
                "full:example.net",
            ),
            ("direct", crate::routing::Action::Direct, "full:example.com"),
        ] {
            doc.anti_dpi.rules.push(crate::routing::Rule {
                name: name.into(),
                action,
                domains: vec![domain.into()],
                ips: Vec::new(),
                applications: Vec::new(),
            });
        }
        assert_eq!(Draft::simple_rule_indices(&doc), vec![1]);
        let mut draft = Draft::new(doc.clone(), Some(Vec::new()));
        draft.edit_rule = Some(1);
        draft.adding_sites = true;
        draft.values[4] = "example.org".into();
        let next = draft.next_document().unwrap();
        assert_eq!(next.anti_dpi.rules[0], doc.anti_dpi.rules[0]);
        assert_eq!(next.anti_dpi.rules[2], doc.anti_dpi.rules[2]);
        assert_eq!(next.anti_dpi.rules[1].domains, ["full:example.org"]);
        assert_eq!(next.anti_dpi.consent, doc.anti_dpi.consent);
        draft.delete_rule = true;
        let next = draft.next_document().unwrap();
        assert_eq!(
            next.anti_dpi.rules,
            vec![doc.anti_dpi.rules[0].clone(), doc.anti_dpi.rules[2].clone()]
        );
        assert_eq!(next.anti_dpi.consent, doc.anti_dpi.consent);
        draft.edit_rule = Some(0);
        assert!(draft.next_document().is_err());
    }

    #[test]
    fn guided_sites_append_rule_without_changing_existing_policy_or_permissions() {
        let mut doc = Document::parse(include_str!("../../../../examples/anti-dpi.toml")).unwrap();
        doc.anti_dpi.rules.push(crate::routing::Rule {
            name: "Existing block".into(),
            action: crate::routing::Action::Blocked,
            domains: vec!["full:example.org".into()],
            ips: Vec::new(),
            applications: Vec::new(),
        });
        let mut draft = Draft::new(doc.clone(), Some(Vec::new()));
        draft.adding_sites = true;
        draft.values[4] = "example.org, example.net".into();
        let next = draft.next_document().unwrap();
        assert_eq!(next.anti_dpi.rules.len(), 2);
        assert_eq!(next.anti_dpi.rules[0], doc.anti_dpi.rules[0]);
        assert_eq!(
            next.anti_dpi.rules[1].action,
            crate::routing::Action::DirectDpi
        );
        assert_eq!(
            next.anti_dpi.rules[1].domains,
            ["full:example.net", "full:example.org"]
        );
        assert_eq!(next.anti_dpi.consent, doc.anti_dpi.consent);
        assert_eq!(next.anti_dpi.resolver, doc.anti_dpi.resolver);
        assert_eq!(next.anti_dpi.proxy, doc.anti_dpi.proxy);
        assert_eq!(next.anti_dpi.revision, doc.anti_dpi.revision + 1);
    }

    #[test]
    fn diagnostic_menu_navigation_is_offline_and_report_enter_explains() {
        let path = std::env::temp_dir()
            .join(format!("theia-anti-dpi-menu-{}", std::process::id()))
            .join("anti-dpi.toml");
        let mut panel = Panel::new(path.clone()).unwrap();
        panel.key(KeyCode::Esc).unwrap();
        panel.open_page(DIAGNOSTICS);
        panel.key(KeyCode::Tab).unwrap();
        assert!(panel.diagnostic_menu);
        panel.key(KeyCode::Down).unwrap();
        assert!(panel.selected.is_empty());
        panel.key(KeyCode::Enter).unwrap();
        assert_eq!(panel.selected.len(), 1);
        assert!(panel.review.is_none());
        assert!(panel.worker.is_none());
        panel.report_hosts = panel.selected.clone();
        panel.report_only = true;
        panel.key(KeyCode::Enter).unwrap();
        assert!(panel.details);
        assert!(panel.review.is_none());
        assert!(!path.exists());
    }

    #[test]
    fn switching_diagnostic_path_keeps_report_hosts_separate_and_is_offline() {
        let path = std::env::temp_dir()
            .join(format!("theia-anti-dpi-path-{}", std::process::id()))
            .join("anti-dpi.toml");
        let mut panel = Panel::new(path.clone()).unwrap();
        panel.key(KeyCode::Esc).unwrap();
        panel.open_page(DIAGNOSTICS);
        let host = panel.catalog.entries()[0].hostname.clone();
        panel.report_hosts.insert(host.clone());
        panel.report_only = true;
        panel.key(KeyCode::Char('g')).unwrap();
        assert_eq!(panel.diagnostic_path, DiagnosticPath::TunIngress);
        assert!(panel.report_hosts.is_empty());
        panel.key(KeyCode::Char('g')).unwrap();
        assert_eq!(panel.diagnostic_path, DiagnosticPath::StrategyProbe);
        assert!(panel.report_hosts.contains(&host));
        assert!(panel.worker.is_none());
        assert!(!path.exists());
    }

    #[test]
    fn diagnostic_view_is_separate_from_selection_and_catalogue() {
        let path = std::env::temp_dir()
            .join(format!("theia-anti-dpi-report-view-{}", std::process::id()))
            .join("anti-dpi.toml");
        let mut panel = Panel::new(path.clone()).unwrap();
        panel.key(KeyCode::Esc).unwrap();
        panel.open_page(DIAGNOSTICS);
        let host = panel.catalog.entries()[0].hostname.clone();
        panel.report_hosts.insert(host.clone());
        panel.report_only = true;
        assert_eq!(panel.visible().len(), 1);
        panel.key(KeyCode::Char('v')).unwrap();
        assert_eq!(panel.visible().len(), 61);
        panel.key(KeyCode::Char('v')).unwrap();
        assert_eq!(panel.visible()[0].hostname, host);
        assert!(panel.selected.is_empty());
        assert!(panel.worker.is_none());
        assert!(!path.exists());
    }

    #[test]
    fn setup_catalogue_preserves_custom_sites_and_diagnostic_selection() {
        let path = std::env::temp_dir()
            .join(format!("theia-anti-dpi-selection-{}", std::process::id()))
            .join("anti-dpi.toml");
        let mut panel = Panel::new(path.clone()).unwrap();
        let prior = panel.catalog.entries()[0].hostname.clone();
        panel.selected.insert(prior.clone());
        panel.filter = "prior".into();
        panel.key(KeyCode::Down).unwrap();
        panel.key(KeyCode::Enter).unwrap(); // sites
        panel.key(KeyCode::Down).unwrap();
        panel.key(KeyCode::Enter).unwrap(); // custom sites
        panel.draft.as_mut().unwrap().paste("example.org");
        panel.key(KeyCode::Enter).unwrap();
        panel.key(KeyCode::Down).unwrap();
        panel.key(KeyCode::Enter).unwrap(); // sites again
        panel.key(KeyCode::Enter).unwrap(); // catalogue
        panel.key(KeyCode::Char(' ')).unwrap();
        panel.key(KeyCode::Enter).unwrap();
        let hosts = panel.draft.as_ref().unwrap().domain_values().unwrap();
        assert!(hosts.contains("example.org"));
        assert!(hosts.contains(&prior));
        assert_eq!(panel.selected, BTreeSet::from([prior]));
        assert_eq!(panel.filter, "prior");
        assert!(!path.exists());
        assert!(panel.worker.is_none());
    }

    #[test]
    fn guided_settings_preview_changes_only_dns_and_preserves_cancellation() {
        let root =
            std::env::temp_dir().join(format!("theia-anti-dpi-settings-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("anti-dpi.toml");
        let original = include_str!("../../../../examples/anti-dpi.toml");
        std::fs::write(&path, original).unwrap();
        let mut panel = Panel::new(path.clone()).unwrap();
        panel.open_settings();
        assert!(panel.draft.as_ref().unwrap().step == SetupStep::Settings);
        panel.key(KeyCode::Enter).unwrap(); // DNS
        panel.key(KeyCode::Down).unwrap();
        panel.key(KeyCode::Enter).unwrap(); // Quad9
        if let Some(Review::Save(draft, next)) = &panel.review {
            assert_eq!(
                next.anti_dpi.resolver.as_ref().unwrap().hostname,
                "dns.quad9.net"
            );
            assert_eq!(next.anti_dpi.rules, draft.original.anti_dpi.rules);
            assert_eq!(next.anti_dpi.consent, draft.original.anti_dpi.consent);
            assert_eq!(next.anti_dpi.proxy, draft.original.anti_dpi.proxy);
        } else {
            panic!("expected reviewed Save");
        }
        panel.key(KeyCode::Esc).unwrap();
        panel.key(KeyCode::Esc).unwrap();
        panel.key(KeyCode::Esc).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        assert!(panel.worker.is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn tun_setup_menu_is_local_and_declining_open_never_launches_worker() {
        let root =
            std::env::temp_dir().join(format!("theia-anti-dpi-tun-setup-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("anti-dpi.toml");
        let text = include_str!("../../../../examples/anti-dpi.toml")
            .replace("system_proxy", "tun")
            .replace("direct_egress = false", "direct_egress = true")
            + "\n[anti_dpi.resolver]\nhostname='dns.quad9.net'\nbootstrap=['9.9.9.9']\n";
        std::fs::write(&path, &text).unwrap();
        let mut panel = Panel::new(path.clone()).unwrap();
        panel.open_page(CONNECTION);
        panel.tun_state = TunState::Unavailable(SetupIssue::MissingInstallation);
        assert!(panel
            .actions()
            .iter()
            .any(|a| a.key == 'i' && a.label == "Подключить с установкой"));
        assert!(!panel
            .actions()
            .iter()
            .any(|a| matches!(a.key, 'p' | 'a' | 'e')));
        let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
        terminal.draw(|frame| panel.draw(frame)).unwrap();
        let buffer = terminal.backend().buffer();
        let rendered = buffer
            .content()
            .chunks(120)
            .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(rendered.contains("Подключить с установкой"));
        panel.tun_state = TunState::Unavailable(SetupIssue::IncompleteInstallation);
        assert!(panel.actions().iter().any(|a| a.key == 'r'));
        panel.tun_state = TunState::Unavailable(SetupIssue::WrongPolicy);
        assert!(!panel.actions().iter().any(|a| a.key == 'r'));
        panel.key(KeyCode::Char('i')).unwrap();
        assert!(matches!(panel.review, Some(Review::TunBroker(_))));
        panel.key(KeyCode::Esc).unwrap();
        assert!(panel.review.is_none());
        assert!(panel.tun_task.is_none());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn maintenance_review_requires_no_local_profile_and_decline_has_no_side_effects() {
        let root =
            std::env::temp_dir().join(format!("theia-maintenance-review-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("anti-dpi.toml");
        let mut panel = Panel::new(path.clone()).unwrap();
        panel.draft = None;
        panel.open_page(CONNECTION);
        panel.tun_state = TunState::Unknown;
        for key in ['u', 'x', 'k'] {
            assert!(!panel.actions().iter().any(|a| a.key == key));
            panel.key(KeyCode::Char(key)).unwrap();
            assert!(panel.review.is_none());
        }
        panel.open_page(SETTINGS);
        for key in ['u', 'x', 'k'] {
            assert!(panel.actions().iter().any(|a| a.key == key));
            panel.key(KeyCode::Char(key)).unwrap();
            assert!(
                matches!(&panel.review, Some(Review::TunBroker(plan)) if plan.maintenance_operation().is_some())
            );
            panel.key(KeyCode::Esc).unwrap();
            assert!(panel.review.is_none());
            assert!(panel.broker.is_none());
            assert!(!path.exists());
        }
        panel.tun_state = TunState::Recovery;
        assert!(!panel
            .actions()
            .iter()
            .any(|a| matches!(a.key, 'u' | 'x' | 'k')));
        panel.tun_state = TunState::Unavailable(SetupIssue::MaintenancePending);
        assert!(panel.actions().iter().any(|a| a.key == 'u'));
        let text =
            include_str!("../../../../examples/anti-dpi.toml").replace("system_proxy", "tun");
        std::fs::write(&path, text).unwrap();
        panel.open_page(CONNECTION);
        assert!(panel.actions().iter().any(|a| a.key == 'u'));
        std::fs::remove_dir_all(root).unwrap();
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn management_review_needs_no_local_profile_and_decline_has_no_side_effects() {
        let root =
            std::env::temp_dir().join(format!("theia-management-review-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("anti-dpi.toml");
        let mut panel = Panel::new(path.clone()).unwrap();
        panel.draft = None;
        panel.open_page(CONNECTION);
        panel.tun_state = TunState::Unknown;
        assert!(panel.actions().iter().any(|a| a.key == 'm'));
        panel.key(KeyCode::Char('m')).unwrap();
        assert!(matches!(&panel.review, Some(Review::TunBroker(plan)) if plan.manages()));
        panel.key(KeyCode::Esc).unwrap();
        assert!(panel.review.is_none());
        assert!(panel.broker.is_none());
        assert!(panel.tun_task.is_none());
        assert!(!path.exists());
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn wizard_never_saves_without_review_and_preview_is_localized() {
        let root =
            std::env::temp_dir().join(format!("theia-anti-dpi-wizard-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("anti-dpi.toml");
        let mut panel = Panel::new(path.clone()).unwrap();
        assert_eq!(panel.draft.as_ref().unwrap().flags, [false; 3]);
        panel.key(KeyCode::F(5)).unwrap();
        assert!(panel.review.is_none());
        panel.key(KeyCode::Down).unwrap();
        panel.key(KeyCode::Enter).unwrap(); // sites
        panel.key(KeyCode::Down).unwrap();
        panel.key(KeyCode::Enter).unwrap(); // own domains
        panel.draft.as_mut().unwrap().paste("example.org");
        panel.key(KeyCode::Enter).unwrap(); // returns to compact settings
        assert!(panel.draft.as_ref().unwrap().step == SetupStep::Mode);
        assert!(panel.draft.as_ref().unwrap().values[0].is_empty());
        panel.key(KeyCode::Down).unwrap();
        panel.key(KeyCode::Down).unwrap();
        panel.key(KeyCode::Enter).unwrap(); // DNS
        panel.key(KeyCode::Enter).unwrap(); // explicit Cloudflare
        assert_eq!(
            panel.draft.as_ref().unwrap().values[0],
            "cloudflare-dns.com"
        );
        for _ in 0..3 {
            panel.key(KeyCode::Down).unwrap();
        }
        assert!(!panel.draft.as_ref().unwrap().flags[0]); // focus does not grant consent
        for _ in 0..2 {
            panel.key(KeyCode::Down).unwrap();
        }
        panel.key(KeyCode::Enter).unwrap(); // review, no network
        assert!(matches!(panel.review, Some(Review::Save(_, _))));
        assert!(!path.exists());
        panel.key(KeyCode::Enter).unwrap(); // cancel default
        assert!(panel.draft.is_some());
        assert!(!path.exists());
        panel.key(KeyCode::Enter).unwrap();
        panel.key(KeyCode::Right).unwrap();
        panel.key(KeyCode::Enter).unwrap();
        let saved = Document::read(&path).unwrap();
        assert_eq!(saved.anti_dpi.rules.len(), 1);
        assert_eq!(saved.anti_dpi.rules[0].domains, ["full:example.org"]);
        assert!(!saved.anti_dpi.consent.direct_egress);
        assert!(!saved.anti_dpi.consent.direct_dpi);
        assert!(!saved.anti_dpi.consent.direct_dpi_stun);
        assert_eq!(
            saved.anti_dpi.resolver.as_ref().unwrap().hostname,
            "cloudflare-dns.com"
        );
        assert!(panel.newly_saved);
        assert!(panel.applied_revision.is_none());
        assert!(!panel.owner_active());
        panel.open_page(DIAGNOSTICS);
        for (width, height) in [(80, 24), (120, 40), (160, 50)] {
            let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
            terminal.draw(|frame| panel.draw(frame)).unwrap();
            assert!(terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .any(|cell| cell.symbol() != " "));
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}

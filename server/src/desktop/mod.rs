mod access;
#[cfg(target_os = "macos")]
mod macos;
mod screenshots;
mod solution_toolbar;
mod sparkline;
mod web_link;

use std::{
    collections::{BTreeMap, HashMap},
    time::Duration,
};

use crate::protocol::{
    DailyCounts, DeviceList, FLEET_TREND_DAYS, Finding, FindingDetails, HostSummary, ImportStatus,
    JamfInventory, Operation, Overview, Responsibility, Solution,
};
use iced::{
    Color, Element, Fill, Font, Length, Task, Theme,
    alignment::Vertical,
    widget::{
        button, checkbox, column, container, markdown, pick_list, row, rule, scrollable, space,
        text, text_editor, text_input, tooltip,
    },
};

const PAGE: usize = 75;
const SOLUTION_TEXT_ID: &str = "solution-text";
const DETECTION_TEXT_ID: &str = "detection-text";
const DEVICE_RETRY_INTERVAL: chrono::TimeDelta = chrono::TimeDelta::minutes(15);
const DEFAULT_HELP: &str = "\
Kwetsbaarheden laat zien welke beveiligingsproblemen op je MacBook openstaan en hoe je ze oplost.

1. Open elke dag **Zelf oplossen** en bekijk welke acties voor jou openstaan.
2. Kies een kwetsbaarheid en volg de stappen onder **Oplossing**. Begin met acties die te laat zijn of waarvan de deadline dichtbij is.
3. Gebruik **Ververs** om de meest recente stand op te halen. Een uitgevoerde actie kan zichtbaar blijven totdat de volgende scan is verwerkt.

Kun je een actie niet uitvoeren of staat er geen instructie bij? Neem contact op met MacBook-beheer. Kwetsbaarheden die aan MacBook-beheer zijn toegewezen staan onder **Deze Mac**.";
const BLUE: Color = Color::from_rgb8(30, 106, 201);
const PURPLE: Color = Color::from_rgb8(113, 74, 190);
const TEAL: Color = Color::from_rgb8(22, 126, 112);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Tab {
    Macs,
    Findings,
    Solutions,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FindingTab {
    Solution,
    Description,
    Detection,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum HostSort {
    #[default]
    Name,
    Count,
}

impl std::fmt::Display for HostSort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Name => "Naam",
            Self::Count => "Aantal kwetsbaarheden",
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum FindingSort {
    #[default]
    Affected,
    FirstDetected,
    Due,
}

impl std::fmt::Display for FindingSort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Affected => "Aantal getroffen MacBooks",
            Self::FirstDetected => "Oudste open detectie",
            Self::Due => "Uiterlijk oplossen",
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Severity {
    #[default]
    All,
    Critical,
    High,
    Medium,
    Low,
    Unknown,
}

impl Severity {
    fn of(value: Option<u8>) -> Self {
        match value {
            Some(5) => Self::Critical,
            Some(4) => Self::High,
            Some(3) => Self::Medium,
            Some(1 | 2) => Self::Low,
            _ => Self::Unknown,
        }
    }

    fn includes(self, value: Option<u8>, minimum: bool) -> bool {
        if self == Self::All {
            return true;
        }
        let actual = Self::of(value);
        let limit = match self {
            Self::Critical => 5,
            Self::High => 4,
            Self::Medium => 3,
            Self::Low => 1,
            _ => 6,
        };
        actual == self || (minimum && value.is_some_and(|level| (limit..=5).contains(&level)))
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::All => "Alle ernstniveaus",
            Self::Critical => "Kritiek",
            Self::High => "Hoog",
            Self::Medium => "Gemiddeld",
            Self::Low => "Laag",
            Self::Unknown => "Ernst onbekend",
        })
    }
}
#[derive(Clone, Copy, Debug, Default)]
enum Selection {
    #[default]
    None,
    Host(u64),
    Finding(u64),
}

pub fn run(admin: bool) -> iced::Result {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let demo = args.iter().any(|arg| arg == "--demo");
    let demo_zero = demo && !admin && args.iter().any(|arg| arg == "--demo-zero");
    let preview_dark = if demo && args.iter().any(|arg| arg == "--light") {
        Some(false)
    } else if demo && args.iter().any(|arg| arg == "--dark") {
        Some(true)
    } else {
        None
    };
    let boot = move || {
        let (mut state, task) = State::start(admin, demo);
        if demo_zero && let Some(list) = state.device.as_mut() {
            list.host.count = 0;
            list.version.day = device_day(chrono::Utc::now()).to_string();
            list.findings.clear();
            state.findings.clear();
            state.detail_qid = None;
            state.help_open = false;
        }
        if let Some(dark) = preview_dark {
            state.dark = dark;
            state.override_theme = true;
        }
        (state, task)
    };
    let title = match (admin, demo) {
        (true, true) => "Kwetsbaarhedenbeheer – Voorbeeld",
        (false, true) => "Kwetsbaarheden – Voorbeeld",
        (true, false) => "Kwetsbaarhedenbeheer",
        (false, false) => "Kwetsbaarheden",
    };
    let subscription = |state: &State| {
        let keys = iced::keyboard::listen().filter_map(|event| match event {
            iced::keyboard::Event::KeyPressed {
                key: iced::keyboard::Key::Character(key),
                modifiers,
                ..
            } if modifiers.command() => match key.as_str() {
                "f" => Some(Message::Find),
                "1" => Some(Message::Shortcut(1)),
                "2" => Some(Message::Shortcut(2)),
                "3" => Some(Message::Shortcut(3)),
                _ => None,
            },
            _ => None,
        });
        let refresh = if state.demo {
            iced::Subscription::none()
        } else {
            iced::time::every(Duration::from_secs(if state.admin { 10 } else { 60 }))
                .map(|_| Message::Tick)
        };
        iced::Subscription::batch([
            keys,
            refresh,
            iced::system::theme_changes().map(Message::SystemTheme),
        ])
    };
    #[cfg(target_os = "macos")]
    let demo_notification = demo && args.iter().any(|arg| arg == "--demo-notification");
    #[cfg(target_os = "macos")]
    if !admin && (!demo || demo_notification) && macos::bundled() {
        macos::replace_previous()
            .map_err(|error| iced::Error::WindowCreationFailed(error.into_boxed_dyn_error()))?;
        let background = args.iter().any(|arg| arg == "--background");
        return iced::daemon(
            move || {
                let agent = macos::start();
                let (mut state, task) = boot();
                state.update_agent(demo_notification);
                let window = if background {
                    Task::none()
                } else {
                    state.show_window()
                };
                (state, Task::batch([task, agent, window]))
            },
            State::update,
            State::agent_view,
        )
        .title(move |_: &State, _| title.to_owned())
        .theme(|state: &State, _| theme(state.dark))
        .subscription(move |state| {
            iced::Subscription::batch([
                subscription(state),
                iced::window::close_events().map(Message::AgentWindowClosed),
            ])
        })
        .run();
    }
    iced::application(boot, State::update, State::view)
        .title(title)
        .theme(|state: &State| theme(state.dark))
        .subscription(subscription)
        .window(window_settings(admin))
        .run()
}

fn window_settings(admin: bool) -> iced::window::Settings {
    iced::window::Settings {
        size: if admin {
            iced::Size::new(1160.0, 756.0)
        } else {
            iced::Size::new(1040.0, 702.0)
        },
        min_size: Some(if admin {
            iced::Size::new(935.0, 540.0)
        } else {
            iced::Size::new(780.0, 500.0)
        }),
        ..iced::window::Settings::default()
    }
}

#[derive(Clone, Debug)]
enum Message {
    Tab(Tab),
    Search(String),
    RecentHosts(bool),
    SortHosts(HostSort),
    ReverseHosts,
    SortFindings(FindingSort),
    Severity(Severity),
    MinimumSeverity(bool),
    WithoutSolution(bool),
    HostFinding(u64, u64),
    BackToHost,
    Page(bool),
    Select(Selection),
    ToggleFilter(bool),
    FindingTab(FindingTab),
    Theme,
    SystemTheme(iced::theme::Mode),
    Find,
    Shortcut(u8),
    Edit(text_editor::Action),
    FormatSolution(solution_toolbar::Format),
    Title(String),
    NewSolution,
    EditSolution(i64),
    Save,
    #[cfg(target_os = "macos")]
    ChooseImage,
    #[cfg(target_os = "macos")]
    ImagePicked(u64, Result<Option<String>, String>),
    Assign(Responsibility),
    SetHidden(u64, bool),
    Link(Option<i64>),
    Refresh,
    ShowHelp,
    ReadHelp,
    Copy(String),
    ToggleSolutionText(u64),
    SelectSolutionText(text_editor::Action),
    ShowDetectionText(Option<String>),
    SelectDetectionText(text_editor::Action),
    StartImport,
    Confirm(i64),
    OpenSolutionLink(String),
    SolutionLinkOpened(Result<(), String>),
    Admin(Result<Box<Overview>, String>),
    Device {
        result: Result<Box<access::DeviceSnapshot>, String>,
        automatic: bool,
        after_wake: bool,
    },
    #[cfg(target_os = "macos")]
    Wake,
    Detail(u64, Result<Vec<Finding>, String>),
    Affected(u64, Result<Box<FindingDetails>, String>),
    Changed(Result<(), String>),
    Saved(Result<Solution, String>),
    Tick,
    #[cfg(target_os = "macos")]
    OpenDevice(bool),
    #[cfg(target_os = "macos")]
    AgentWindowClosed(iced::window::Id),
    #[cfg(target_os = "macos")]
    QuitAgent,
}

#[derive(Default)]
struct State {
    admin: bool,
    demo: bool,
    dark: bool,
    override_theme: bool,
    tab: Option<Tab>,
    selection: Selection,
    query: String,
    recent_hosts: bool,
    host_sort: HostSort,
    reverse_hosts: bool,
    finding_sort: FindingSort,
    severity: Severity,
    minimum_severity: bool,
    without_solution: bool,
    page: usize,
    own: bool,
    finding_tab: Option<FindingTab>,
    busy: bool,
    notice: Option<String>,
    hosts: Vec<HostSummary>,
    findings: Vec<Finding>,
    details: Vec<Finding>,
    affected: Vec<HostSummary>,
    selected_description: Option<String>,
    detail_qid: Option<u64>,
    device: Option<DeviceList>,
    help_open: bool,
    help_read: bool,
    help_document: screenshots::Document,
    last_automatic_day: Option<chrono::NaiveDate>,
    next_device_retry: Option<chrono::DateTime<chrono::Utc>>,
    wake_pending: bool,
    status: ImportStatus,
    daily_counts: Vec<DailyCounts>,
    solutions: Vec<Solution>,
    editing: Option<Solution>,
    title: String,
    editor: text_editor::Content,
    preview: screenshots::Document,
    editor_images: BTreeMap<String, String>,
    editor_id: u64,
    choosing_image: bool,
    rendered: HashMap<u64, screenshots::Document>,
    solution_text: Option<(u64, text_editor::Content)>,
    detection_text: Option<text_editor::Content>,
    #[cfg(target_os = "macos")]
    agent_window: Option<iced::window::Id>,
}

impl State {
    #[cfg(target_os = "macos")]
    fn agent_view(&self, _window: iced::window::Id) -> Element<'_, Message> {
        self.view()
    }

    #[cfg(target_os = "macos")]
    fn show_window(&mut self) -> Task<Message> {
        self.help_open |= !self.help_read;
        macos::activate();
        if let Some(window) = self.agent_window {
            iced::window::minimize(window, false).chain(iced::window::gain_focus(window))
        } else {
            let (window, task) = iced::window::open(window_settings(false));
            self.agent_window = Some(window);
            task.discard()
        }
    }

    #[cfg(target_os = "macos")]
    fn update_agent(&self, notify: bool) {
        macos::actions(
            self.findings
                .iter()
                .filter(|finding| finding.responsibility == Responsibility::User)
                .count(),
            self.device.is_some(),
            notify,
        );
    }

    fn start(admin: bool, demo: bool) -> (Self, Task<Message>) {
        let help_read = !admin && !demo && access::help_read();
        let mut state = Self {
            admin,
            demo,
            tab: admin.then_some(Tab::Macs),
            host_sort: HostSort::Count,
            reverse_hosts: true,
            help_open: !admin && !help_read,
            help_read,
            ..Self::default()
        };
        if !admin {
            state.set_help(None);
        }
        if demo {
            state.fixtures();
            return (state, iced::system::theme().map(Message::SystemTheme));
        }
        if !admin && let Some(cache) = access::cached_device() {
            state.last_automatic_day = cache.last_automatic_day;
            state.findings = cache.list.findings.clone();
            state.set_help(cache.list.help.as_deref());
            state.device = Some(cache.list);
        }
        state.render_solutions();
        let task = state.read(false);
        (
            state,
            Task::batch([task, iced::system::theme().map(Message::SystemTheme)]),
        )
    }

    fn set_help(&mut self, markdown: Option<&str>) {
        self.help_document = screenshots::Document::parse(markdown.unwrap_or(DEFAULT_HELP));
        if self.help_document.items.is_empty() {
            self.help_document = screenshots::Document::parse(DEFAULT_HELP);
        }
    }

    fn read(&mut self, manual: bool) -> Task<Message> {
        if self.demo
            || self.busy
            || (!self.admin
                && !manual
                && !self.wake_pending
                && !self.device_check_due(chrono::Utc::now()))
        {
            return Task::none();
        }
        self.busy = true;
        if self.admin {
            Task::perform(access::admin_data(), Message::Admin)
        } else {
            use access::DeviceReadMode;
            let mode = if std::mem::take(&mut self.wake_pending) {
                DeviceReadMode::Wake
            } else if manual {
                DeviceReadMode::Manual
            } else {
                DeviceReadMode::Daily
            };
            Task::perform(access::device_data(mode), move |result| {
                let (result, automatic) = match result {
                    Ok(read) => (Ok(Box::new(read.snapshot)), read.automatic),
                    Err(error) => (Err(error), mode == DeviceReadMode::Daily),
                };
                Message::Device {
                    result,
                    automatic,
                    after_wake: mode == DeviceReadMode::Wake,
                }
            })
        }
    }

    fn device_check_due(&self, now: chrono::DateTime<chrono::Utc>) -> bool {
        self.last_automatic_day
            .is_none_or(|day| day < device_day(now))
            && self.next_device_retry.is_none_or(|retry| now >= retry)
    }

    fn change(&mut self, operation: Operation) -> Task<Message> {
        self.busy = true;
        Task::perform(access::change(operation), Message::Changed)
    }

    fn fixtures(&mut self) {
        let hosts: Vec<_> = (1..=1000)
            .map(|id| HostSummary {
                id,
                name: format!("MacBook {id:04}"),
                serial: Some(format!("DEMO{id:06}")),
                last_scan: if id % 17 == 0 {
                    None
                } else {
                    Some("Gisteren, 23:41".into())
                },
                count: id % 28,
                group_last_online: None,
                activity: Some(crate::protocol::HostActivity {
                    last_online: Some(
                        (chrono::Utc::now() - chrono::Duration::days((id % 45) as i64))
                            .to_rfc3339(),
                    ),
                    email: Some("macbook-gebruiker@example.com".into()),
                    last_inventory: (id == 1)
                        .then(|| (chrono::Utc::now() - chrono::Duration::hours(2)).to_rfc3339()),
                    upn: Some("macbook-gebruiker@example.com".into()),
                    username: Some("voorbeeldgebruiker".into()),
                    jamf: (id == 1).then(|| crate::protocol::JamfInventory {
                        last_online: Some(chrono::Utc::now().to_rfc3339()),
                        enrolled: Some("2026-01-05T13:40:00Z".into()),
                        username: Some("demo-user".into()),
                        email: Some("demo-user@example.com".into()),
                        model: Some("MacBook Air (M3, 2024)".into()),
                        uptime: Some("3 dagen, 7 uur".into()),
                        full_name: Some("Sam Voorbeeld".into()),
                        nomad_email: Some("sam.voorbeeld@example.com".into()),
                        display_name: Some("Sam Voorbeeld (IT)".into()),
                        user_short_name: Some("svoorbeeld".into()),
                        asset_tag: Some("DEMO-1234".into()),
                    }),
                    ..Default::default()
                }),
            })
            .collect();
        self.findings = ["macOS-beveiligingsupdates", "Java Runtime bijwerken", "Safari-beveiligingsupdate",
            "Microsoft Office bijwerken", "Onbeveiligde systeeminstelling", "Python-beveiligingsupdate",
            "OpenSSL-beveiligingsupdate", "Verouderde browserextensie", "Zoom-client bijwerken", "Firmware bijwerken"]
            .into_iter().enumerate().map(|(index, title)| Finding {
                qid: 3000 + index as u64, title: title.into(), severity: Some((5 - index / 3) as u8),
                affected: (985 - index * 83) as u64, description: Some("Qualys heeft een softwareversie aangetroffen waarvoor een beveiligingsupdate beschikbaar is.".into()),
                first_detected_at: Some(chrono::Utc::now().timestamp() - (index as i64 + 1) * 86_400),
                due_at: Some(chrono::Utc::now().timestamp() + (index as i64 - 2) * 86_400),
                responsibility: if index < 2 { Responsibility::User } else { Responsibility::Management },
                solution_id: (index < 2).then_some(1),
                solution: (index < 2).then(|| "## Werk je Mac bij\n\nOpen **Systeeminstellingen → Algemeen → Software-update**. Installeer de aangeboden update en herstart je Mac.".into()),
                detection_results: if index == 5 {
                    vec![
                        "#table cols=\"3\"\nApplication Name\tVersion\tLocation\nVoorbeeldruntime\t1.2.3\t/Applications/Voorbeeldruntime.app".into(),
                        "PACKAGE\tPATH\tINSTALLED_VERSION\tREQUIRED_VERSION\nvoorbeeldruntime\t/opt/homebrew/Cellar/voorbeeldruntime/1.2.3\t1.2.3\t1.2.4".into(),
                    ]
                } else {
                    Vec::new()
                },
                ..Finding::default()
            }).collect();
        self.status.state = "published".into();
        self.status.attempted_at = Some(chrono::Utc::now().timestamp());
        self.status.published = Some(crate::protocol::Version {
            published_at: chrono::Utc::now().timestamp(),
            ..Default::default()
        });
        let today = device_day(chrono::Utc::now());
        let (occurrences, critical_occurrences) = self.finding_occurrences();
        let critical = self
            .findings
            .iter()
            .filter(|finding| finding.severity == Some(5))
            .count() as u64;
        let total_trend = [
            15, 15, 16, 13, 14, 14, 12, 12, 10, 11, 9, 9, 8, 8, 7, 8, 8, 6, 6, 6, 5, 5, 3, 4, 3, 3,
            2, 1, 1, 0,
        ];
        let critical_trend = [
            6, 6, 5, 6, 5, 5, 4, 4, 4, 4, 3, 3, 4, 3, 3, 3, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 2, 1, 1,
            0,
        ];
        self.daily_counts = (0..FLEET_TREND_DAYS)
            .rev()
            .zip(total_trend.into_iter().zip(critical_trend))
            .map(|(ago, (total, critical_extra))| DailyCounts {
                day: (today - chrono::Days::new(ago)).to_string(),
                total: self.findings.len() as u64 + total,
                critical: critical + critical_extra,
                occurrences: Some(occurrences + total * 100),
                critical_occurrences: Some(critical_occurrences + critical_extra * 100),
            })
            .collect();
        self.device = Some(DeviceList {
            host: hosts[0].clone(),
            findings: self.findings.clone(),
            help: None,
            fleet_average: None,
            version: crate::protocol::Version {
                published_at: chrono::Utc::now().timestamp(),
                ..Default::default()
            },
        });
        self.hosts = hosts;
        self.render_solutions();
        self.solutions = vec![Solution {
            id: 1,
            title: "Werk je Mac bij".into(),
            revision: 1,
            markdown: self.findings[0].solution.clone().unwrap_or_default(),
        }];
        if !self.admin {
            self.detail_qid = self.findings.first().map(|finding| finding.qid);
        }
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            #[cfg(target_os = "macos")]
            Message::OpenDevice(own) => {
                if own {
                    self.own = true;
                    self.query.clear();
                    self.detail_qid = self.filtered(&self.findings).first().map(|item| item.qid);
                    self.page = 0;
                    self.finding_tab = None;
                }
                return self.show_window();
            }
            #[cfg(target_os = "macos")]
            Message::AgentWindowClosed(window) if self.agent_window == Some(window) => {
                self.agent_window = None;
            }
            #[cfg(target_os = "macos")]
            Message::QuitAgent => return iced::exit(),
            Message::Tab(tab) => {
                self.tab = Some(tab);
                self.selection = Selection::None;
                self.detail_qid = None;
                self.query.clear();
                self.page = 0;
            }
            Message::Search(query) => {
                self.query = query;
                self.page = 0;
            }
            Message::RecentHosts(recent) => {
                self.recent_hosts = recent;
                self.page = 0;
            }
            Message::SortHosts(sort) => {
                self.host_sort = sort;
                self.reverse_hosts = sort == HostSort::Count;
                self.page = 0;
            }
            Message::ReverseHosts => {
                self.reverse_hosts = !self.reverse_hosts;
                self.page = 0;
            }
            Message::SortFindings(sort) => {
                self.finding_sort = sort;
                self.page = 0;
            }
            Message::Severity(severity) => {
                self.severity = severity;
                self.page = 0;
            }
            Message::MinimumSeverity(minimum) => {
                self.minimum_severity = minimum;
                self.page = 0;
            }
            Message::WithoutSolution(enabled) => {
                self.without_solution = enabled;
                self.page = 0;
                self.reconcile_solution_filter();
            }
            Message::HostFinding(host, qid) => {
                let task = if !matches!(self.selection, Selection::Host(id) if id == host) {
                    self.update(Message::Select(Selection::Host(host)))
                } else {
                    Task::none()
                };
                self.detail_qid = Some(qid);
                self.finding_tab = Some(FindingTab::Detection);
                return task;
            }
            Message::BackToHost => self.detail_qid = None,
            Message::OpenSolutionLink(link) => {
                return Task::perform(web_link::open(link), Message::SolutionLinkOpened);
            }
            Message::SolutionLinkOpened(Err(error)) => self.notice = Some(error),
            Message::Page(next) => {
                self.page = if next {
                    self.page + 1
                } else {
                    self.page.saturating_sub(1)
                }
            }
            Message::ToggleFilter(own) => {
                self.own = own;
                self.help_open = false;
                self.detail_qid = None;
                self.finding_tab = None;
                self.detection_text = None;
                self.page = 0;
            }
            Message::FindingTab(tab) => {
                if tab != FindingTab::Detection {
                    self.detection_text = None;
                }
                self.finding_tab = Some(tab);
            }
            Message::Theme => {
                self.dark = !self.dark;
                self.override_theme = true;
            }
            Message::SystemTheme(mode) if !self.override_theme => {
                self.dark = matches!(mode, iced::theme::Mode::Dark);
            }
            Message::Find => return iced::widget::operation::focus("desktop-search"),
            Message::Shortcut(key) if self.admin => {
                let tab = match key {
                    1 => Tab::Macs,
                    2 => Tab::Findings,
                    _ => Tab::Solutions,
                };
                return self.update(Message::Tab(tab));
            }
            Message::Shortcut(key) => return self.update(Message::ToggleFilter(key == 2)),
            Message::Select(selection) => {
                self.selection = selection;
                let detail_qid = match selection {
                    Selection::Finding(qid) => Some(qid),
                    _ => None,
                };
                if !self.admin && self.detail_qid != detail_qid {
                    self.finding_tab = None;
                }
                self.detail_qid = detail_qid;
                self.detection_text = None;
                self.details.clear();
                self.affected.clear();
                self.selected_description = None;
                if self.admin {
                    match selection {
                        Selection::Host(_) if self.demo => self.details = self.findings.clone(),
                        Selection::Finding(_) if self.demo => self.affected = self.hosts.clone(),
                        Selection::Host(id) => {
                            return Task::perform(access::host(id), move |reply| {
                                Message::Detail(id, reply)
                            });
                        }
                        Selection::Finding(qid) => {
                            return Task::perform(access::affected(qid), move |reply| {
                                Message::Affected(qid, reply)
                            });
                        }
                        _ => {}
                    }
                }
            }
            Message::Edit(action) => {
                let changed = action.is_edit();
                self.editor.perform(action);
                if changed {
                    self.update_preview();
                }
            }
            Message::FormatSolution(format) if self.admin && self.tab == Some(Tab::Solutions) => {
                format.apply(&mut self.editor);
                self.update_preview();
                return iced::widget::operation::focus(solution_toolbar::EDITOR_ID);
            }
            Message::Title(title) => self.title = title,
            Message::NewSolution => self.open_solution(None),
            Message::EditSolution(id) => {
                self.open_solution(self.solutions.iter().find(|item| item.id == id).cloned())
            }
            #[cfg(target_os = "macos")]
            Message::ChooseImage if self.admin && !self.busy && !self.choosing_image => {
                self.choosing_image = true;
                let id = self.editor_id;
                return Task::perform(screenshots::pick(), move |result| {
                    Message::ImagePicked(id, result)
                });
            }
            #[cfg(target_os = "macos")]
            Message::ImagePicked(id, result) => {
                self.choosing_image = false;
                if id == self.editor_id {
                    match result {
                        Ok(Some(url)) => {
                            let id = format!("screenshot:{}", self.editor_images.len() + 1);
                            let mut body = self.editor.text();
                            body.push_str(&format!("\n\n![Screenshot]({id})\n"));
                            self.editor_images.insert(id.clone(), url);
                            if screenshots::for_storage(&body, &self.editor_images).len()
                                > crate::protocol::SOLUTION_LIMIT
                            {
                                self.editor_images.remove(&id);
                                self.notice = Some("Met dit screenshot wordt de oplossing groter dan 1 MiB. Kies een kleiner screenshot of verwijder er een.".into());
                            } else {
                                self.notice = None;
                                self.editor = text_editor::Content::with_text(&body);
                                self.update_preview();
                            }
                        }
                        Ok(None) => {}
                        Err(error) => self.notice = Some(error),
                    }
                }
            }
            Message::Save if self.admin && !self.busy => {
                let title = self.title.trim().to_owned();
                let body = screenshots::for_storage(&self.editor.text(), &self.editor_images);
                if title.is_empty() || body.trim().is_empty() {
                    self.notice = Some("Vul een titel en oplossing in.".into());
                } else if body.len() > crate::protocol::SOLUTION_LIMIT {
                    self.notice = Some("De oplossing is te groot.".into());
                } else if self.demo {
                    let id = self
                        .editing
                        .as_ref()
                        .map_or(self.solutions.len() as i64 + 1, |solution| solution.id);
                    let solution = Solution {
                        id,
                        title,
                        markdown: body,
                        revision: 1,
                    };
                    self.solutions.retain(|entry| entry.id != id);
                    self.solutions.push(solution.clone());
                    self.open_solution(Some(solution));
                } else {
                    self.busy = true;
                    return Task::perform(
                        access::save(Operation::SaveSolution {
                            id: self.editing.as_ref().map(|s| s.id),
                            revision: self.editing.as_ref().map(|s| s.revision),
                            title,
                            markdown: body,
                        }),
                        Message::Saved,
                    );
                }
            }
            Message::Assign(responsibility) if self.admin && !self.busy => {
                if let Some(id) = self.detail_qid {
                    let linked = self.finding(id).and_then(|finding| finding.solution_id);
                    return self.assignment(id, responsibility, linked);
                }
            }
            Message::Link(solution) if self.admin && !self.busy => {
                if let Some(id) = self.detail_qid {
                    let responsibility = self
                        .finding(id)
                        .map_or(Responsibility::Management, |item| item.responsibility);
                    return self.assignment(id, responsibility, solution);
                }
            }
            Message::SetHidden(qid, hidden) if self.admin && !self.busy => {
                if self.demo {
                    if let Some(item) = self.findings.iter_mut().find(|item| item.qid == qid) {
                        item.hidden = hidden;
                    }
                    for item in self.details.iter_mut().filter(|item| item.qid == qid) {
                        item.hidden = hidden;
                    }
                } else {
                    return self.change(Operation::SetHidden { qid, hidden });
                }
            }
            Message::StartImport if self.admin && !self.demo && !self.busy => {
                return self.change(Operation::StartImport);
            }
            Message::Confirm(generation) if self.admin && !self.demo && !self.busy => {
                return self.change(Operation::ConfirmImport { generation });
            }
            Message::Tick if self.admin && self.status.state == "running" => {
                return self.read(false);
            }
            Message::Tick if !self.admin => {
                return self.read(false);
            }
            #[cfg(target_os = "macos")]
            Message::Wake if !self.demo => {
                self.wake_pending = true;
                return self.read(false);
            }
            Message::Refresh => return self.read(true),
            Message::ShowHelp if !self.admin => self.help_open = true,
            Message::ReadHelp if !self.admin && !self.help_read => {
                match if self.demo {
                    Ok(())
                } else {
                    access::mark_help_read()
                } {
                    Ok(()) => {
                        self.help_read = true;
                        self.help_open = false;
                    }
                    Err(error) => {
                        self.notice = Some(format!("Leesbevestiging opslaan mislukt. {error}"))
                    }
                }
            }
            Message::Copy(value) => {
                return iced::clipboard::write::<Message>(value);
            }
            Message::ToggleSolutionText(qid) => {
                if self
                    .solution_text
                    .as_ref()
                    .is_some_and(|(active, _)| *active == qid)
                {
                    self.solution_text = None;
                } else if let Some(body) =
                    self.finding(qid).and_then(|item| self.solution_body(item))
                {
                    let source = screenshots::for_selection(body);
                    self.solution_text = Some((qid, text_editor::Content::with_text(&source)));
                    return iced::widget::operation::focus(SOLUTION_TEXT_ID);
                }
            }
            Message::SelectSolutionText(action) if !action.is_edit() => {
                if let Some((_, content)) = &mut self.solution_text {
                    content.perform(action);
                }
            }
            Message::ShowDetectionText(source) => {
                self.detection_text = source.as_deref().map(text_editor::Content::with_text);
                if self.detection_text.is_some() {
                    return iced::widget::operation::focus(DETECTION_TEXT_ID);
                }
            }
            Message::SelectDetectionText(action) if !action.is_edit() => {
                if let Some(content) = &mut self.detection_text {
                    content.perform(action);
                }
            }
            Message::Saved(result) => {
                self.busy = false;
                match result {
                    Ok(solution) => {
                        self.editing = Some(solution);
                        return self.read(false);
                    }
                    Err(error) => self.notice = Some(error),
                }
            }
            Message::Changed(result) => {
                self.busy = false;
                if let Err(error) = result {
                    self.notice = Some(error);
                } else {
                    self.notice = None;
                    return self.read(false);
                }
            }
            Message::Admin(result) => {
                self.busy = false;
                match result {
                    Ok(data) => {
                        self.notice = None;
                        self.status = data.status;
                        self.daily_counts = data.daily_counts;
                        self.hosts = data.hosts;
                        self.findings = data.findings;
                        self.solutions = data.solutions;
                        self.render_solutions();
                        self.reconcile_solution_filter();
                        match self.selection {
                            Selection::Host(id) if self.hosts.iter().any(|host| host.id == id) => {
                                return Task::perform(access::host(id), move |reply| {
                                    Message::Detail(id, reply)
                                });
                            }
                            Selection::Finding(qid) if self.finding(qid).is_some() => {
                                return Task::perform(access::affected(qid), move |reply| {
                                    Message::Affected(qid, reply)
                                });
                            }
                            _ => {}
                        }
                    }
                    Err(error) => self.notice = Some(error),
                }
            }
            Message::Device {
                result,
                automatic,
                after_wake,
            } => {
                self.busy = false;
                let success = result.is_ok();
                let wake_queued_during_read = self.wake_pending;
                self.wake_pending |= after_wake && !success;
                if automatic {
                    self.next_device_retry =
                        (!success).then(|| chrono::Utc::now() + DEVICE_RETRY_INTERVAL);
                }
                match result {
                    Ok(snapshot) => {
                        self.notice = None;
                        if let Some(qid) = self.detail_qid {
                            let previous = self.finding(qid).map(|item| &item.detection_results);
                            let next = snapshot
                                .list
                                .findings
                                .iter()
                                .find(|item| item.qid == qid)
                                .map(|item| &item.detection_results);
                            if previous != next {
                                self.detection_text = None;
                            }
                        }
                        self.last_automatic_day = snapshot.last_automatic_day;
                        self.findings = snapshot.list.findings.clone();
                        let visible = self.filtered(&self.findings);
                        if !visible.iter().any(|item| Some(item.qid) == self.detail_qid) {
                            self.detail_qid = visible.first().map(|item| item.qid);
                            self.finding_tab = None;
                        }
                        self.render_solutions();
                        self.set_help(snapshot.list.help.as_deref());
                        self.device = Some(snapshot.list);
                    }
                    Err(error) => self.notice = Some(error),
                }
                #[cfg(target_os = "macos")]
                if success && macos::running() {
                    self.update_agent(automatic);
                }
                if wake_queued_during_read {
                    return self.read(false);
                }
            }
            Message::Detail(id, result) if matches!(self.selection, Selection::Host(selected) if selected == id) => {
                match result {
                    Ok(details) => self.details = details,
                    Err(error) => self.notice = Some(error),
                }
            }
            Message::Affected(qid, result) if self.detail_qid == Some(qid) => match result {
                Ok(result) => {
                    self.affected = result.hosts;
                    self.selected_description = result.finding.description;
                }
                Err(error) => self.notice = Some(error),
            },
            _ => {}
        }
        Task::none()
    }

    fn assignment(
        &mut self,
        qid: u64,
        responsibility: Responsibility,
        solution_id: Option<i64>,
    ) -> Task<Message> {
        if self.demo {
            if let Some(entry) = self.findings.iter_mut().find(|item| item.qid == qid) {
                entry.responsibility = responsibility;
                entry.solution_id = solution_id;
                entry.solution = solution_id
                    .and_then(|id| self.solutions.iter().find(|item| item.id == id))
                    .map(|item| item.markdown.clone());
            }
            self.render_solutions();
            self.reconcile_solution_filter();
            Task::none()
        } else {
            self.change(Operation::Assign {
                qid,
                responsibility,
                solution_id,
            })
        }
    }

    fn open_solution(&mut self, solution: Option<Solution>) {
        self.title = solution
            .as_ref()
            .map_or_else(String::new, |item| item.title.clone());
        let body = solution.as_ref().map_or("", |item| item.markdown.as_str());
        let (body, images) = screenshots::for_editor(body);
        self.editor = text_editor::Content::with_text(&body);
        self.editor_images = images;
        self.editor_id = self.editor_id.wrapping_add(1);
        self.update_preview();
        self.editing = solution;
    }

    fn update_preview(&mut self) {
        let body = screenshots::for_storage(&self.editor.text(), &self.editor_images);
        self.preview = screenshots::Document::parse(&body);
    }

    fn render_solutions(&mut self) {
        if let Some((qid, content)) = &self.solution_text
            && self
                .finding(*qid)
                .and_then(|finding| self.solution_body(finding))
                .is_none_or(|body| screenshots::for_selection(body).as_ref() != content.text())
        {
            self.solution_text = None;
        }
        self.rendered = self
            .findings
            .iter()
            .filter_map(|finding| {
                self.solution_body(finding)
                    .map(|body| (finding.qid, screenshots::Document::parse(body)))
            })
            .collect();
    }

    fn solution_body<'a>(&'a self, finding: &'a Finding) -> Option<&'a str> {
        finding.solution.as_deref().or_else(|| {
            finding
                .solution_id
                .and_then(|id| self.solutions.iter().find(|item| item.id == id))
                .map(|item| item.markdown.as_str())
        })
    }

    fn finding(&self, id: u64) -> Option<&Finding> {
        self.findings.iter().find(|finding| finding.qid == id)
    }

    fn view(&self) -> Element<'_, Message> {
        let view = if self.admin {
            self.admin_view()
        } else {
            self.device_view()
        };
        container(view).width(Fill).height(Fill).into()
    }

    fn appearance(&self) -> Element<'_, Message> {
        tooltip(
            button(symbol(
                if self.dark { c"sun.max" } else { c"moon" },
                "◐",
                16,
                self.dark,
            ))
            .padding(7)
            .style(subtle_button)
            .on_press(Message::Theme),
            text(if self.dark {
                "Lichte weergave"
            } else {
                "Donkere weergave"
            })
            .size(12),
            tooltip::Position::Bottom,
        )
        .into()
    }

    fn finding_occurrences(&self) -> (u64, u64) {
        self.findings
            .iter()
            .fold((0, 0), |(total, critical), finding| {
                let critical = if finding.severity == Some(5) {
                    critical + finding.affected
                } else {
                    critical
                };
                (total + finding.affected, critical)
            })
    }

    fn admin_view(&self) -> Element<'_, Message> {
        let current = self.tab.unwrap_or(Tab::Macs);
        let (title, subtitle, placeholder, icon, fallback, ink) = match current {
            Tab::Macs => (
                "MacBooks",
                "Apparaten in de vloot",
                "Zoek in MacBook-gegevens",
                c"laptopcomputer",
                "▱",
                BLUE,
            ),
            Tab::Findings => (
                "Kwetsbaarheden",
                "Openstaande kwetsbaarheden in de vloot",
                "Zoek op titel of QID",
                c"shield.lefthalf.filled",
                "◆",
                PURPLE,
            ),
            Tab::Solutions => (
                "Oplossingen",
                "Instructies voor gebruikers",
                "Zoek een oplossing",
                c"doc.text",
                "▤",
                TEAL,
            ),
        };
        let mut toolbar = row![
            space().width(Fill),
            search_field(placeholder, &self.query, self.dark),
        ]
        .spacing(12)
        .align_y(Vertical::Center);
        if current == Tab::Solutions {
            toolbar = toolbar.push(
                button(text("Nieuwe oplossing").size(13))
                    .padding([7, 11])
                    .style(accent_button)
                    .on_press(Message::NewSolution),
            );
        } else if !self.demo {
            toolbar = toolbar.push(self.refresh_button());
        }
        toolbar = toolbar.push(self.appearance());
        let content = match current {
            Tab::Solutions => self.solution_view(),
            Tab::Findings => self.split(
                self.finding_list(&self.admin_findings(), true),
                self.admin_detail(),
            ),
            Tab::Macs => self.split(self.host_list(), self.admin_detail()),
        };
        let filters = match current {
            Tab::Macs => Some(row![
                segments(
                    row![
                        pick(
                            "Alle MacBooks",
                            !self.recent_hosts,
                            Message::RecentHosts(false)
                        ),
                        pick(
                            "Laatste 30 dagen online",
                            self.recent_hosts,
                            Message::RecentHosts(true)
                        ),
                    ]
                    .spacing(1)
                ),
                pick_list(
                    [HostSort::Name, HostSort::Count],
                    Some(self.host_sort),
                    Message::SortHosts
                )
                .text_size(13)
                .padding([6, 9])
                .style(filter_style),
                button(
                    text(if self.reverse_hosts {
                        "Aflopend ↓"
                    } else {
                        "Oplopend ↑"
                    })
                    .size(13)
                )
                .padding([6, 9])
                .style(subtle_button)
                .on_press(Message::ReverseHosts),
            ]),
            Tab::Findings => Some(row![
                pick_list(
                    [
                        Severity::All,
                        Severity::Critical,
                        Severity::High,
                        Severity::Medium,
                        Severity::Low,
                        Severity::Unknown
                    ],
                    Some(self.severity),
                    Message::Severity
                )
                .text_size(13)
                .padding([6, 9])
                .style(filter_style),
                segments(
                    row![
                        pick(
                            "Exact",
                            !self.minimum_severity,
                            Message::MinimumSeverity(false)
                        ),
                        pick(
                            "Minimaal",
                            self.minimum_severity,
                            Message::MinimumSeverity(true)
                        ),
                    ]
                    .spacing(1)
                ),
                segments(
                    row![
                        pick(
                            "Alle",
                            !self.without_solution,
                            Message::WithoutSolution(false)
                        ),
                        pick(
                            "Zonder oplossing",
                            self.without_solution,
                            Message::WithoutSolution(true)
                        ),
                    ]
                    .spacing(1)
                ),
                pick_list(
                    [
                        FindingSort::Affected,
                        FindingSort::FirstDetected,
                        FindingSort::Due
                    ],
                    Some(self.finding_sort),
                    Message::SortFindings
                )
                .text_size(13)
                .padding([6, 9])
                .style(filter_style),
            ]),
            Tab::Solutions => None,
        };
        let mut header = row![
            emblem(icon, fallback, ink, 46, 24),
            title_block(title, subtitle),
            space().width(Fill),
        ]
        .spacing(13)
        .align_y(Vertical::Center);
        if self.status.published.is_some() {
            if current == Tab::Findings {
                let (total, critical) = self.finding_occurrences();
                let today = device_day(chrono::Utc::now());
                let total_ink = if self.dark {
                    Color::from_rgb8(182, 149, 242)
                } else {
                    PURPLE
                };
                let critical_tone = Some(Severity::Critical);
                let critical_ink = tone_color(self.dark, Severity::Critical);
                header = header
                    .push(trend_metric(
                        total,
                        "Totaal",
                        None,
                        sparkline::view(
                            &self.daily_counts,
                            today,
                            |point| point.occurrences,
                            total_ink,
                        ),
                    ))
                    .push(trend_metric(
                        critical,
                        "Kritiek",
                        critical_tone,
                        sparkline::view(
                            &self.daily_counts,
                            today,
                            |point| point.critical_occurrences,
                            critical_ink,
                        ),
                    ));
            } else {
                let total = if current == Tab::Macs {
                    self.hosts.len()
                } else {
                    self.solutions.len()
                };
                header = header.push(metric(total, "Totaal", None));
            }
        }
        let mut workspace =
            column![toolbar, container(header).width(Fill).padding([8, 2])].spacing(11);
        if let Some(filters) = filters {
            workspace = workspace.push(filters.spacing(9).align_y(Vertical::Center));
        }
        if self.notice.is_some() {
            workspace = workspace.push(self.notice_view());
        }
        self.shell(self.sidebar(current), workspace.push(content))
    }

    fn sidebar(&self, current: Tab) -> Element<'_, Message> {
        let (status, tone) = match self.status.state.as_str() {
            "running" => ("Import bezig", Some(Severity::Medium)),
            "failed" => ("Laatste import mislukt", Some(Severity::Critical)),
            "pending" => ("Wacht op bevestiging", Some(Severity::High)),
            "published" => ("Stand gepubliceerd", Some(Severity::Low)),
            _ => ("Nog geen stand", None),
        };
        let mut status_block =
            column![zone_heading("Importstatus"), status_label(status, tone)].spacing(7);
        if let Some(version) = &self.status.published {
            status_block =
                status_block.push(text(timestamp(version.published_at)).size(11).style(muted));
        }
        if let Some(attempt) = self.status.attempted_at {
            status_block = status_block.push(
                text(format!("Laatste poging {}", timestamp(attempt)))
                    .size(11)
                    .style(muted),
            );
        }
        if let Some(count) = self.status.candidate_count {
            status_block = status_block.push(
                text(format!("Kandidaat · {count} MacBooks"))
                    .size(11)
                    .style(muted),
            );
        }
        if self.demo {
            status_block = status_block.push(text("Voorbeeldgegevens").size(11).style(muted));
        } else if let Some(generation) = self.status.candidate_generation {
            status_block = status_block.push(
                button(text("Publiceer kandidaat").size(12))
                    .style(accent_button)
                    .padding([6, 9])
                    .on_press_maybe((!self.busy).then_some(Message::Confirm(generation))),
            );
        } else if self.status.state != "running" {
            status_block = status_block.push(
                button(
                    text(if self.status.state == "failed" {
                        "Probeer opnieuw"
                    } else {
                        "Start import"
                    })
                    .size(12),
                )
                .style(subtle_button)
                .padding([6, 9])
                .on_press_maybe((!self.busy).then_some(Message::StartImport)),
            );
        }
        navigation_panel(
            "Kwetsbaarhedenbeheer",
            column![
                nav_item(
                    emblem(c"laptopcomputer", "▱", BLUE, 22, 14),
                    "MacBooks",
                    current == Tab::Macs,
                    Message::Tab(Tab::Macs)
                ),
                nav_item(
                    emblem(c"shield.lefthalf.filled", "◆", PURPLE, 22, 14),
                    "Kwetsbaarheden",
                    current == Tab::Findings,
                    Message::Tab(Tab::Findings)
                ),
                nav_item(
                    emblem(c"doc.text", "▤", TEAL, 22, 14),
                    "Oplossingen",
                    current == Tab::Solutions,
                    Message::Tab(Tab::Solutions)
                ),
            ],
            status_block.into(),
            188,
        )
    }

    fn notice_view(&self) -> Element<'_, Message> {
        self.notice.as_ref().map_or_else(
            || space().height(0).into(),
            |notice| {
                container(status_label(notice, Some(Severity::Critical)))
                    .padding([9, 12])
                    .width(Fill)
                    .style(|theme| rounded_surface(theme, if is_dark(theme) { 0.08 } else { 0.06 }))
                    .into()
            },
        )
    }

    fn refresh_button(&self) -> Element<'_, Message> {
        button(
            row![
                symbol(c"arrow.clockwise", "↻", 15, self.dark),
                text(if self.busy { "Bezig…" } else { "Ververs" }).size(13),
            ]
            .spacing(5)
            .align_y(Vertical::Center),
        )
        .padding([7, 9])
        .style(subtle_button)
        .on_press_maybe((!self.busy && !self.demo).then_some(Message::Refresh))
        .into()
    }

    fn device_view(&self) -> Element<'_, Message> {
        let today = device_day(chrono::Utc::now()).to_string();
        let celebrate = self.show_zero_findings(&today);
        let (name, caption, status_tone) = self.device.as_ref().map_or_else(
            || ("Deze Mac", "Nog geen lokale lijst".into(), None),
            |list| {
                let stamp = timestamp(list.version.published_at);
                let (caption, tone) = if list.host.last_scan.is_none() {
                    (
                        format!("Scanstatus onbekend\n{stamp}"),
                        Some(Severity::Medium),
                    )
                } else if !list.version.day.is_empty() && list.version.day != today {
                    (format!("Oudere stand\n{stamp}"), Some(Severity::High))
                } else {
                    (format!("Bijgewerkt\n{stamp}"), Some(Severity::Low))
                };
                (list.host.name.as_str(), caption, tone)
            },
        );
        let matches = self.filtered(&self.findings);
        let detail = self
            .detail_qid
            .and_then(|id| matches.iter().find(|finding| finding.qid == id).copied());
        let sidebar = navigation_panel(
            "Kwetsbaarheden",
            column![
                nav_item(
                    emblem(c"laptopcomputer", "▱", BLUE, 22, 14),
                    "Deze Mac",
                    !self.help_open && !self.own,
                    Message::ToggleFilter(false)
                ),
                nav_item(
                    emblem(c"checkmark.shield", "✓", TEAL, 22, 14),
                    "Zelf oplossen",
                    !self.help_open && self.own,
                    Message::ToggleFilter(true)
                ),
                nav_item(
                    emblem(c"questionmark.circle", "?", BLUE, 22, 14),
                    "Help",
                    self.help_open,
                    Message::ShowHelp,
                ),
            ],
            column![
                zone_heading("Gegevensstand"),
                status_label(caption, status_tone),
                self.demo
                    .then(|| text("Voorbeeldgegevens").size(11).style(muted)),
            ]
            .spacing(7)
            .into(),
            168,
        );
        if self.help_open {
            return self.shell(sidebar, self.help_view());
        }
        let toolbar = row![
            space().width(Fill),
            search_field("Zoek op titel of QID", &self.query, self.dark),
            self.refresh_button(),
            self.appearance(),
        ]
        .align_y(Vertical::Center)
        .spacing(12);
        let (title, icon, fallback, ink) = if self.own {
            ("Zelf oplossen", c"checkmark.shield", "✓", TEAL)
        } else {
            (
                "Kwetsbaarheden op deze Mac",
                c"shield.lefthalf.filled",
                "◆",
                BLUE,
            )
        };
        let mut header = row![
            emblem(icon, fallback, ink, 46, 24),
            container(title_block(title, name)).width(Fill),
        ]
        .spacing(13)
        .align_y(Vertical::Center);
        if self.device.is_some() && !celebrate {
            let now = chrono::Utc::now().timestamp();
            let overdue = matches
                .iter()
                .filter(|finding| finding.due_at.is_some_and(|due| due <= now))
                .count();
            header = header
                .push(metric(
                    matches.len(),
                    if self.query.trim().is_empty() {
                        "Open"
                    } else {
                        "Gevonden"
                    },
                    None,
                ))
                .push(metric(
                    overdue,
                    "Te laat",
                    (overdue > 0).then_some(Severity::Critical),
                ));
        }
        let mut workspace =
            column![toolbar, container(header).width(Fill).padding([8, 2])].spacing(11);
        if self.notice.is_some() {
            workspace = workspace.push(self.notice_view());
        }
        if celebrate {
            return self.shell(sidebar, workspace.push(zero_findings_card()));
        }
        let empty_detail = if self.device.is_none() {
            "Nog geen lokale lijst"
        } else if matches.is_empty() {
            "Geen kwetsbaarheden in dit overzicht"
        } else {
            "Selecteer een kwetsbaarheid om de details te bekijken"
        };
        let content = self.split(
            self.finding_list(&matches, false),
            detail.map_or_else(
                || empty(empty_detail),
                |finding| self.finding_detail(finding, false),
            ),
        );
        self.shell(sidebar, workspace.push(content))
    }

    fn show_zero_findings(&self, today: &str) -> bool {
        self.query.trim().is_empty()
            && self.notice.is_none()
            && self.device.as_ref().is_some_and(|list| {
                list.version.day == today
                    && list.host.last_scan.is_some()
                    && list.findings.is_empty()
            })
    }

    fn help_view(&self) -> iced::widget::Column<'_, Message> {
        let waiting = self.device.is_none() && self.busy;
        let content = if waiting {
            text("Uitleg ophalen…").into()
        } else {
            render_markdown(&self.help_document, self.dark)
        };
        let mut view = column![
            row![
                space().width(Fill),
                self.refresh_button(),
                self.appearance()
            ]
            .spacing(12)
            .align_y(Vertical::Center),
            text("Help").size(25).font(semibold()),
        ]
        .spacing(11);
        if self.notice.is_some() {
            view = view.push(self.notice_view());
        }
        view.push(
            container(scrollable(content).height(Fill))
                .style(list_surface)
                .padding(16)
                .width(Fill)
                .height(Fill),
        )
        .push(
            checkbox(self.help_read)
                .label("Ik heb het gelezen")
                .on_toggle_maybe((!self.help_read && !waiting).then_some(|_| Message::ReadHelp)),
        )
    }

    fn shell<'a>(
        &self,
        sidebar: Element<'a, Message>,
        workspace: iced::widget::Column<'a, Message>,
    ) -> Element<'a, Message> {
        row![sidebar, workspace.width(Fill).height(Fill)]
            .height(Fill)
            .padding([12, 14])
            .spacing(16)
            .into()
    }

    fn filtered<'a>(&'a self, source: &'a [Finding]) -> Vec<&'a Finding> {
        let query = self.query.trim().to_lowercase();
        source
            .iter()
            .filter(|item| {
                (!self.own || item.responsibility == Responsibility::User)
                    && (query.is_empty()
                        || item.title.to_lowercase().contains(&query)
                        || item.qid.to_string().contains(&query))
            })
            .collect()
    }

    fn admin_findings(&self) -> Vec<&Finding> {
        let mut findings = self.filtered(&self.findings);
        findings.retain(|finding| {
            self.severity
                .includes(finding.severity, self.minimum_severity)
                && (!self.without_solution || finding.solution_id.is_none())
        });
        if self.finding_sort != FindingSort::Affected {
            findings.sort_by_key(|finding| {
                let date = if self.finding_sort == FindingSort::FirstDetected {
                    finding.first_detected_at
                } else {
                    finding.due_at
                };
                (date.is_none(), date)
            });
        }
        findings
    }

    fn reconcile_solution_filter(&mut self) {
        if self.tab != Some(Tab::Findings) || !self.without_solution {
            return;
        }
        if let Selection::Finding(qid) = self.selection
            && self
                .finding(qid)
                .is_none_or(|finding| finding.solution_id.is_some())
        {
            self.selection = Selection::None;
            self.detail_qid = None;
        }
        if self.page > 0 {
            self.page = self
                .page
                .min(self.admin_findings().len().saturating_sub(1) / PAGE);
        }
    }

    fn finding_list<'a>(&'a self, entries: &[&'a Finding], count: bool) -> Element<'a, Message> {
        let suffix_width = if count { 63 } else { 107 };
        let header = table_header(
            "Kwetsbaarheid",
            if count { "MacBooks" } else { "Voor wie" },
            suffix_width,
        );
        let now = chrono::Utc::now().timestamp();
        let mut list = column![];
        for (index, item) in entries.iter().skip(self.page * PAGE).take(PAGE).enumerate() {
            let suffix = if count {
                item.affected.to_string()
            } else {
                item.responsibility.label().into()
            };
            let severity = Severity::of(item.severity);
            let selected = self.detail_qid == Some(item.qid);
            let mut title = column![
                container(
                    text(&item.title)
                        .size(13)
                        .wrapping(iced::advanced::text::Wrapping::WordOrGlyph)
                        .font(if selected { semibold() } else { Font::DEFAULT })
                )
                .width(Fill)
                .clip(true),
                row![
                    text(format!("QID {}", item.qid)).size(11).style(muted),
                    severity_badge(severity),
                    item.hidden.then(|| text("Verborgen").size(11).style(muted)),
                ]
                .spacing(6)
                .align_y(Vertical::Center),
            ]
            .spacing(2)
            .width(Fill);
            if count && self.finding_sort == FindingSort::FirstDetected {
                let date = item
                    .first_detected_at
                    .map_or_else(|| "Onbekend".into(), timestamp);
                title = title.push(
                    text(format!("Oudste open detectie · {date}"))
                        .size(11)
                        .style(muted),
                );
            }
            if let Some(due) = item.due_at {
                let overdue = due <= now;
                let label = if overdue {
                    "Termijn overschreden"
                } else {
                    "Uiterlijk oplossen"
                };
                title = title.push(
                    text(format!("{label} · {}", timestamp(due)))
                        .size(11)
                        .style(move |theme| {
                            tone_text(theme, overdue.then_some(Severity::Critical))
                        }),
                );
            } else if count {
                title = title.push(text("Uiterlijk oplossen · Onbekend").size(11).style(muted));
            }
            let label = row![
                title,
                text(suffix).size(12).width(suffix_width).style(muted)
            ]
            .spacing(9)
            .align_y(Vertical::Center);
            if index > 0 {
                list = list.push(hairline());
            }
            list = list.push(
                button(label)
                    .width(Fill)
                    .padding([7, 9])
                    .style(move |theme, status| table_row(theme, status, selected))
                    .on_press(Message::Select(Selection::Finding(item.qid))),
            );
        }
        self.paged(
            header,
            list,
            entries.len(),
            if count && self.without_solution {
                "Geen kwetsbaarheden zonder oplossing gevonden"
            } else {
                "Geen kwetsbaarheden om te tonen"
            },
        )
    }

    fn host_list(&self) -> Element<'_, Message> {
        let query = self.query.trim().to_lowercase();
        let cutoff = chrono::Utc::now() - chrono::Duration::days(30);
        let mut entries: Vec<_> = self
            .hosts
            .iter()
            .filter(|item| {
                (!self.recent_hosts || recently_online(item, cutoff)) && host_matches(item, &query)
            })
            .collect();
        entries.sort_by_cached_key(|host| {
            (
                if self.host_sort == HostSort::Count {
                    host.count
                } else {
                    0
                },
                host.name.to_lowercase(),
                host.id,
            )
        });
        if self.reverse_hosts {
            entries.reverse();
        }
        let header = table_header("MacBook", "Kwetsbaarheden", 106);
        let mut list = column![];
        for (index, host) in entries.iter().skip(self.page * PAGE).take(PAGE).enumerate() {
            let selected = matches!(self.selection, Selection::Host(id) if id == host.id);
            let font = if selected { semibold() } else { Font::DEFAULT };
            let serial = host.serial.as_deref();
            let title = serial.map_or_else(|| host.name.clone(), str::to_ascii_uppercase);
            let subtitle = match serial {
                Some(serial) if serial.eq_ignore_ascii_case(&host.name) => None,
                Some(_) => Some(host.name.as_str()),
                None => Some("Serienummer onbekend"),
            };
            let label = row![
                column![
                    text(title).size(13).font(font),
                    subtitle.map(|label| text(label).size(11).style(muted)),
                    host.last_scan
                        .is_none()
                        .then(|| text("Scanstatus onbekend").size(11).style(muted)),
                ]
                .spacing(3)
                .width(Fill),
                text(host.count.to_string()).size(13).width(106)
            ]
            .align_y(Vertical::Center);
            if index > 0 {
                list = list.push(hairline());
            }
            list = list.push(
                button(label)
                    .width(Fill)
                    .padding([7, 9])
                    .style(move |theme, status| table_row(theme, status, selected))
                    .on_press(Message::Select(Selection::Host(host.id))),
            );
        }
        self.paged(header, list, entries.len(), "Geen MacBooks gevonden")
    }

    fn paged<'a>(
        &'a self,
        header: Element<'a, Message>,
        list: iced::widget::Column<'a, Message>,
        total: usize,
        empty_label: &'static str,
    ) -> Element<'a, Message> {
        let pages = total.div_ceil(PAGE);
        let body = if total == 0 {
            empty(empty_label)
        } else {
            table_scroll(list)
        };
        let table = column![header, body].spacing(4).height(Fill);
        if pages <= 1 {
            return table.into();
        }
        table
            .push(
                row![
                    text(format!("{total} resultaten")).size(12).style(muted),
                    space().width(Fill),
                    button(text("Vorige").size(12))
                        .on_press_maybe((self.page > 0).then_some(Message::Page(false)))
                        .style(subtle_button),
                    text(format!("{} / {}", self.page + 1, pages)).size(12),
                    button(text("Volgende").size(12))
                        .on_press_maybe((self.page + 1 < pages).then_some(Message::Page(true)))
                        .style(subtle_button)
                ]
                .spacing(6)
                .align_y(Vertical::Center),
            )
            .into()
    }

    fn copy_button(&self, value: String, label: &'static str) -> Element<'static, Message> {
        tooltip(
            button(symbol(c"square.on.square", "❐", 12, self.dark))
                .padding(4)
                .style(copy_icon_button)
                .on_press(Message::Copy(value)),
            text(label).size(12),
            tooltip::Position::Bottom,
        )
        .into()
    }

    fn admin_detail(&self) -> Element<'_, Message> {
        match self.selection {
            Selection::Host(id) => {
                let Some(host) = self.hosts.iter().find(|host| host.id == id) else {
                    return empty("Mac niet gevonden");
                };
                let serial = host.serial.as_deref();
                let title = serial.map_or_else(|| host.name.clone(), str::to_ascii_uppercase);
                if let Some(qid) = self.detail_qid {
                    let finding = self.details.iter().find(|item| item.qid == qid);
                    return column![
                        button(text(format!("← {title}")).size(13))
                            .style(subtle_button)
                            .on_press(Message::BackToHost),
                        finding.map_or_else(
                            || empty("Detectie voor deze MacBook niet beschikbaar"),
                            |item| self.finding_detail(item, false)
                        ),
                    ]
                    .spacing(10)
                    .height(Fill)
                    .into();
                }
                let username = host_username(host);
                let mut username_value =
                    row![text(username.unwrap_or("Onbekend").to_owned()).size(13)]
                        .spacing(6)
                        .align_y(Vertical::Center);
                if let Some(username) = username {
                    username_value = username_value
                        .push(self.copy_button(username.to_owned(), "Kopieer gebruikersnaam"));
                }
                let mut metadata = column![].spacing(8);
                for (label, value) in host_dates(host) {
                    metadata = metadata.push(host_field(label, host_time(value)));
                }
                metadata = metadata.push(field_row("Lokale gebruikersnaam", username_value.into()));
                for (label, value) in host_inventory(host) {
                    metadata =
                        metadata.push(host_field(label, value.unwrap_or("Onbekend").to_owned()));
                }
                let mut heading = row![text(title).size(23).font(semibold())]
                    .spacing(10)
                    .align_y(Vertical::Center);
                if let Some(serial) = serial {
                    heading = heading
                        .push(self.copy_button(serial.to_ascii_uppercase(), "Kopieer serienummer"));
                }
                let mut rows = column![
                    heading,
                    container(metadata)
                        .padding(10)
                        .width(Fill)
                        .style(inset_surface),
                    hairline(),
                    zone_heading("Kwetsbaarheden op deze MacBook"),
                ]
                .spacing(10);
                for item in &self.details {
                    rows = rows.push(
                        button(text(&item.title).size(14))
                            .style(subtle_button)
                            .on_press(Message::HostFinding(id, item.qid)),
                    );
                }
                scrollable(rows).spacing(8).height(Fill).into()
            }
            Selection::Finding(id) => self.finding(id).map_or_else(
                || empty("Kwetsbaarheid niet gevonden"),
                |item| self.finding_detail(item, true),
            ),
            Selection::None => empty(if self.tab == Some(Tab::Findings) {
                "Selecteer een kwetsbaarheid om de details te bekijken"
            } else {
                "Selecteer een MacBook om de details te bekijken"
            }),
        }
    }

    fn finding_detail<'a>(&'a self, item: &'a Finding, admin: bool) -> Element<'a, Message> {
        let solution = self.rendered.get(&item.qid);
        let host_selected = self.admin && matches!(self.selection, Selection::Host(_));
        let show_detection = !self.admin || host_selected;
        let tab = self
            .finding_tab
            .filter(|tab| *tab != FindingTab::Detection || show_detection)
            .unwrap_or(FindingTab::Solution);
        let mut details = column![
            text(&item.title).size(22).font(semibold()),
            row![
                severity_badge(Severity::of(item.severity)),
                text(format!(
                    "QID {} · {}",
                    item.qid,
                    item.responsibility.label()
                ))
                .size(12)
                .style(muted),
            ]
            .spacing(8)
            .align_y(Vertical::Center),
        ]
        .spacing(11);
        let mut dates = column![].spacing(8);
        if let Some(first) = item.first_detected_at {
            let elapsed = chrono::Utc::now().timestamp().saturating_sub(first).max(0);
            let age = if elapsed >= 86_400 {
                format!("{} d", elapsed / 86_400)
            } else {
                format!("{} u", elapsed / 3600)
            };
            dates = dates.push(host_field(
                if admin {
                    "Oudste open detectie"
                } else {
                    "Eerste detectie"
                },
                format!("{} · {age} oud", timestamp(first)),
            ));
        }
        if let Some(due) = item.due_at {
            let overdue = chrono::Utc::now().timestamp() >= due;
            dates = dates.push(host_field(
                "Uiterlijk oplossen",
                format!(
                    "{}{}",
                    timestamp(due),
                    if overdue { " · Overschreden" } else { "" }
                ),
            ));
        } else {
            dates = dates.push(host_field("Uiterlijk oplossen", "Onbekend".into()));
        }
        details = details.push(
            container(dates)
                .padding(10)
                .width(Fill)
                .style(inset_surface),
        );
        let mut tabs = row![
            pick(
                if admin { "Onze oplossing" } else { "Oplossing" },
                tab == FindingTab::Solution,
                Message::FindingTab(FindingTab::Solution)
            ),
            pick(
                if admin {
                    "Qualys-omschrijving"
                } else {
                    "Algemene info"
                },
                tab == FindingTab::Description,
                Message::FindingTab(FindingTab::Description)
            )
        ]
        .spacing(1);
        if show_detection {
            tabs = tabs.push(pick(
                if host_selected {
                    "Op deze MacBook"
                } else if cfg!(target_os = "macos") {
                    "Op deze Mac"
                } else {
                    "Op dit apparaat"
                },
                tab == FindingTab::Detection,
                Message::FindingTab(FindingTab::Detection),
            ));
        }
        details = details.push(segments(tabs));
        details = details.push(hairline());
        if tab == FindingTab::Detection {
            let results = &item.detection_results;
            if self.admin || results.is_empty() {
                details = details.push(detection_results(results));
            } else if let Some(content) = &self.detection_text {
                details = details.push(selectable_text(
                    content,
                    DETECTION_TEXT_ID,
                    Message::ShowDetectionText(None),
                    Message::SelectDetectionText,
                ));
            } else {
                details = details
                    .push(text_selection_button(
                        "Selecteer tekst",
                        Message::ShowDetectionText(Some(results.join("\n\n"))),
                    ))
                    .push(detection_results(results));
            }
        } else if tab == FindingTab::Description {
            if item.knowledge_stale {
                details = details.push(
                    text("Qualys-details zijn onvolledig of ouder.")
                        .size(12)
                        .style(muted),
                );
            }
            details = details.push(text(
                self.selected_description
                    .as_deref()
                    .or(item.description.as_deref())
                    .unwrap_or("Geen Qualys-omschrijving beschikbaar."),
            ));
        } else {
            details = if let Some(items) = solution.filter(|doc| !doc.items.is_empty()) {
                details.push(self.solution_text_view(item.qid, items))
            } else {
                details.push(text("Er is nog geen oplossing gekoppeld."))
            };
        }
        if admin {
            let owners = [
                Owner(Responsibility::Management),
                Owner(Responsibility::User),
            ];
            let mut solutions = vec![SolutionChoice {
                id: None,
                title: "Geen oplossing".into(),
            }];
            solutions.extend(self.solutions.iter().map(|solution| SolutionChoice {
                id: Some(solution.id),
                title: solution.title.clone(),
            }));
            let selected = solutions
                .iter()
                .find(|solution| solution.id == item.solution_id)
                .cloned();
            details = details
                .push(hairline())
                .push(
                    column![
                        row![
                            zone_heading("Verantwoordelijke").width(134),
                            pick_list(owners, Some(Owner(item.responsibility)), |owner| {
                                Message::Assign(owner.0)
                            })
                            .text_size(13)
                        ],
                        row![
                            zone_heading("Oplossing").width(134),
                            pick_list(solutions, selected, |choice| Message::Link(choice.id))
                                .text_size(13)
                        ],
                        row![
                            zone_heading("Zichtbaarheid").width(134),
                            checkbox(item.hidden)
                                .label("Verborgen voor gebruikers")
                                .text_size(13)
                                .on_toggle_maybe((!self.busy).then_some(move |hidden| {
                                    Message::SetHidden(item.qid, hidden)
                                })),
                        ]
                        .align_y(Vertical::Center),
                    ]
                    .spacing(8),
                )
                .push(
                    text(format!("{} getroffen MacBooks", item.affected))
                        .size(12)
                        .font(semibold())
                        .style(muted),
                );
            for host in &self.affected {
                details = details.push(
                    button(text(&host.name).size(13))
                        .style(subtle_button)
                        .on_press(if tab == FindingTab::Description {
                            Message::HostFinding(host.id, item.qid)
                        } else {
                            Message::Select(Selection::Host(host.id))
                        }),
                );
            }
        }
        scrollable(details)
            .spacing(8)
            .width(Fill)
            .height(Fill)
            .into()
    }

    fn solution_text_view<'a>(
        &'a self,
        qid: u64,
        document: &'a screenshots::Document,
    ) -> Element<'a, Message> {
        if let Some((_, content)) = self
            .solution_text
            .as_ref()
            .filter(|(active, _)| *active == qid)
        {
            selectable_text(
                content,
                SOLUTION_TEXT_ID,
                Message::ToggleSolutionText(qid),
                Message::SelectSolutionText,
            )
        } else {
            column![
                text_selection_button("Selecteer tekst", Message::ToggleSolutionText(qid)),
                render_markdown(document, self.dark)
            ]
            .spacing(8)
            .into()
        }
    }

    fn solution_view(&self) -> Element<'_, Message> {
        let mut list = column![].spacing(4);
        let query = self.query.trim().to_lowercase();
        let mut matches = self
            .solutions
            .iter()
            .filter(|solution| solution.title.to_lowercase().contains(&query))
            .peekable();
        let found = matches.peek().is_some();
        for solution in matches {
            let selected = self
                .editing
                .as_ref()
                .is_some_and(|entry| entry.id == solution.id);
            list = list.push(
                button(text(&solution.title).size(13))
                    .padding([7, 8])
                    .width(Fill)
                    .style(move |theme, status| table_row(theme, status, selected))
                    .on_press(Message::EditSolution(solution.id)),
            );
        }
        let actions = row![
            button(text("Opslaan en publiceren").size(13))
                .style(accent_button)
                .on_press_maybe((!self.busy && !self.choosing_image).then_some(Message::Save)),
        ]
        .spacing(8);
        #[cfg(target_os = "macos")]
        let actions = actions.push(
            button(text("Screenshot toevoegen").size(13))
                .style(subtle_button)
                .on_press_maybe(
                    (!self.busy && !self.choosing_image).then_some(Message::ChooseImage),
                ),
        );
        let editor = column![
            text_input("Titel", &self.title)
                .on_input(Message::Title)
                .padding(8),
            solution_toolbar::view(self.dark),
            text_editor(&self.editor)
                .id(solution_toolbar::EDITOR_ID)
                .placeholder("Schrijf de oplossing in Markdown…")
                .on_action(Message::Edit)
                .height(Length::Fixed(210.0)),
            actions,
            hairline(),
            zone_heading("Voorvertoning"),
            render_markdown(&self.preview, self.dark)
        ]
        .spacing(9);
        self.split(
            column![
                table_header("Oplossing", "", 0),
                if !found {
                    empty("Geen oplossingen gevonden")
                } else {
                    table_scroll(list)
                },
            ]
            .spacing(4)
            .height(Fill)
            .into(),
            scrollable(editor).spacing(8).height(Fill).into(),
        )
    }

    fn split<'a>(
        &self,
        left: Element<'a, Message>,
        right: Element<'a, Message>,
    ) -> Element<'a, Message> {
        row![
            container(left)
                .width(Length::FillPortion(5))
                .height(Fill)
                .padding(8)
                .style(list_surface),
            container(right)
                .width(Length::FillPortion(6))
                .height(Fill)
                .padding(15)
                .style(list_surface),
        ]
        .spacing(12)
        .height(Fill)
        .into()
    }
}

struct SoftwareDetectionTable<'a> {
    columns: &'static [(&'static str, u16)],
    rows: Vec<Vec<&'a str>>,
}

fn software_detection_table(result: &str) -> Option<SoftwareDetectionTable<'_>> {
    const APPLICATION: &[(&str, u16)] = &[("Applicatie", 3), ("Versie", 2), ("Locatie", 6)];
    const PACKAGE: &[(&str, u16)] = &[("Pakket", 3), ("Locatie", 6), ("Huidig", 3), ("Vereist", 3)];
    let mut lines = result.lines().filter(|line| !line.trim().is_empty());
    let mut header = lines.next()?.trim();
    if header == "#table" || header.starts_with("#table ") {
        header = lines.next()?.trim();
    }
    let header = header.replace('_', " ").to_ascii_lowercase();
    let columns = match header
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .as_str()
    {
        "application name version location" => APPLICATION,
        "package path installed version required version" => PACKAGE,
        _ => return None,
    };
    let rows = lines
        .map(|line| {
            if line.contains('\t') {
                let cells: Vec<_> = line.split('\t').map(str::trim).collect();
                return (cells.len() == columns.len()).then_some(cells);
            }
            if columns.len() != APPLICATION.len() {
                return None;
            }
            let line = line.trim();
            let location = line.find(" /")? + 1;
            let (package, path) = line.split_at(location);
            let (name, version) = package.trim_end().rsplit_once(char::is_whitespace)?;
            Some(vec![name.trim_end(), version, path])
        })
        .collect::<Option<Vec<_>>>()?;
    (!rows.is_empty()).then_some(SoftwareDetectionTable { columns, rows })
}

fn detection_display_text(value: &str) -> String {
    let mut value = value.replace('\t', "    ");
    value.retain(|character| character == '\n' || !character.is_control());
    value
}

fn text_selection_button(label: &'static str, message: Message) -> Element<'static, Message> {
    button(text(label).size(12))
        .padding([5, 9])
        .style(subtle_button)
        .on_press(message)
        .into()
}

fn selectable_text<'a>(
    content: &'a text_editor::Content,
    id: &'static str,
    show_formatting: Message,
    select: fn(text_editor::Action) -> Message,
) -> Element<'a, Message> {
    column![
        row![
            text_selection_button("Toon opmaak", show_formatting),
            button(text("Kopieer selectie").size(12))
                .padding([5, 9])
                .style(subtle_button)
                .on_press_maybe(content.selection().map(Message::Copy)),
        ]
        .spacing(6),
        text_editor(content)
            .id(id)
            .on_action(select)
            .size(14)
            .padding(8)
            .max_height(280)
            .wrapping(iced::advanced::text::Wrapping::WordOrGlyph),
    ]
    .spacing(8)
    .into()
}

fn detection_results(results: &[String]) -> Element<'_, Message> {
    if results.is_empty() {
        return text("Geen detectieresultaat beschikbaar voor dit apparaat.")
            .size(13)
            .style(muted)
            .into();
    }
    column(results.iter().map(|result| {
        let Some(SoftwareDetectionTable { columns, rows }) = software_detection_table(result)
        else {
            return container(
                text(detection_display_text(result))
                    .size(13)
                    .width(Fill)
                    .wrapping(iced::advanced::text::Wrapping::WordOrGlyph),
            )
            .padding(9)
            .style(inset_surface)
            .into();
        };
        let header = row(columns
            .iter()
            .map(|&(label, width)| zone_heading(label).width(Length::FillPortion(width)).into()))
        .spacing(8);
        let mut table = column![header].spacing(6);
        for values in rows {
            let cells = row(values
                .into_iter()
                .zip(columns)
                .map(|(value, &(label, width))| {
                    text(detection_display_text(value))
                        .size(12)
                        .font(if label == "Locatie" {
                            Font::MONOSPACE
                        } else {
                            Font::DEFAULT
                        })
                        .width(Length::FillPortion(width))
                        .wrapping(iced::advanced::text::Wrapping::WordOrGlyph)
                        .into()
                }))
            .spacing(8);
            table = table.push(hairline()).push(cells);
        }
        container(table)
            .width(Fill)
            .padding(9)
            .style(inset_surface)
            .into()
    }))
    .spacing(8)
    .into()
}

fn device_day(now: chrono::DateTime<chrono::Utc>) -> chrono::NaiveDate {
    now.with_timezone(&chrono_tz::Europe::Amsterdam)
        .date_naive()
}

fn timestamp(seconds: i64) -> String {
    chrono::DateTime::from_timestamp(seconds, 0)
        .map(|date| {
            date.with_timezone(&chrono_tz::Europe::Amsterdam)
                .format("%d-%m-%Y, %H:%M")
                .to_string()
        })
        .unwrap_or_default()
}

fn recently_online(host: &HostSummary, cutoff: chrono::DateTime<chrono::Utc>) -> bool {
    if let Some(online) = host.group_last_online {
        return online >= cutoff.timestamp();
    }
    host.activity
        .as_ref()
        .and_then(|activity| activity.last_online())
        .and_then(|stamp| chrono::DateTime::parse_from_rfc3339(stamp).ok())
        .is_some_and(|online| online >= cutoff)
}

fn host_jamf(host: &HostSummary) -> Option<&JamfInventory> {
    host.activity.as_ref()?.jamf.as_ref()
}

fn host_dates(host: &HostSummary) -> [(&'static str, Option<&str>); 3] {
    let activity = host.activity.as_ref();
    let jamf = host_jamf(host);
    [
        (
            if jamf.is_some_and(|item| item.last_online.is_some()) {
                "Laatste online (Jamf Pro)"
            } else {
                "Laatste online (Qualys)"
            },
            activity.and_then(|item| item.last_online()),
        ),
        (
            "Laatste kwetsbaarheidsscan (Qualys)",
            host.last_scan.as_deref(),
        ),
        (
            "Laatste enrollment",
            jamf.and_then(|item| item.enrolled.as_deref())
                .or_else(|| activity.and_then(|item| item.enrolled.as_deref())),
        ),
    ]
}

fn host_username(host: &HostSummary) -> Option<&str> {
    host_jamf(host)
        .and_then(|item| item.username.as_deref())
        .or_else(|| host.activity.as_ref()?.username.as_deref())
        .filter(|value| !value.trim().is_empty())
}

fn host_inventory(host: &HostSummary) -> [(&'static str, Option<&str>); 7] {
    let jamf = host_jamf(host);
    [
        ("Hardwaremodel", jamf.and_then(|item| item.model.as_deref())),
        ("Uptime", jamf.and_then(|item| item.uptime.as_deref())),
        (
            "Volledige naam",
            jamf.and_then(|item| item.full_name.as_deref()),
        ),
        (
            "E-mailadres (NoMAD)",
            jamf.and_then(|item| item.nomad_email.as_deref()),
        ),
        (
            "Weergavenaam (NoMAD)",
            jamf.and_then(|item| item.display_name.as_deref()),
        ),
        (
            "Korte gebruikersnaam (NoMAD)",
            jamf.and_then(|item| item.user_short_name.as_deref()),
        ),
        (
            "Stickernummer",
            jamf.and_then(|item| item.asset_tag.as_deref()),
        ),
    ]
}

fn host_matches(host: &HostSummary, query: &str) -> bool {
    let contains = |value: &str| value.to_lowercase().contains(query);
    query.is_empty()
        || [
            Some(host.name.as_str()),
            host.serial.as_deref(),
            host_username(host),
        ]
        .into_iter()
        .chain(host_inventory(host).map(|(_, value)| value))
        .flatten()
        .any(contains)
        || host_dates(host)
            .into_iter()
            .filter_map(|(_, value)| value)
            .any(|value| contains(value) || contains(&host_time(Some(value))))
}

fn host_time(value: Option<&str>) -> String {
    match value {
        Some(stamp) => chrono::DateTime::parse_from_rfc3339(stamp)
            .map(|date| timestamp(date.timestamp()))
            .unwrap_or_else(|_| stamp.to_owned()),
        None => "Onbekend".into(),
    }
}

fn host_field(label: &'static str, value: String) -> Element<'static, Message> {
    field_row(label, text(value).size(13).into())
}

fn field_row(label: &'static str, value: Element<'static, Message>) -> Element<'static, Message> {
    row![
        zone_heading(label).width(Length::FillPortion(5)),
        container(value).width(Length::FillPortion(6)),
    ]
    .spacing(8)
    .align_y(Vertical::Center)
    .into()
}

fn semibold() -> Font {
    Font {
        weight: iced::font::Weight::Semibold,
        ..Font::DEFAULT
    }
}

fn title_block<'a>(title: &'a str, subtitle: &'a str) -> Element<'a, Message> {
    column![
        text(title).size(25).font(semibold()),
        text(subtitle).size(13).style(muted),
    ]
    .spacing(3)
    .into()
}

fn symbol(
    name: &'static std::ffi::CStr,
    fallback: &'static str,
    size: u32,
    light: bool,
) -> Element<'static, Message> {
    #[cfg(target_os = "macos")]
    if let Some(handle) = macos::symbol(name, light) {
        return iced::widget::image(handle).width(size).height(size).into();
    }
    let _ = (name, light);
    text(fallback)
        .size(size)
        .align_x(iced::alignment::Horizontal::Center)
        .width(size)
        .style(move |_| text::Style {
            color: Some(if light {
                Color::WHITE
            } else {
                Color::from_rgb8(77, 77, 77)
            }),
        })
        .into()
}

fn emblem(
    name: &'static std::ffi::CStr,
    fallback: &'static str,
    ink: Color,
    size: u32,
    glyph_size: u32,
) -> Element<'static, Message> {
    container(symbol(name, fallback, glyph_size, true))
        .center_x(size)
        .center_y(size)
        .style(move |_| {
            container::Style::default()
                .background(ink)
                .border(iced::border::rounded(size as f32 / 4.0))
        })
        .into()
}

fn navigation_panel<'a>(
    label: &'static str,
    navigation: iced::widget::Column<'a, Message>,
    status: Element<'a, Message>,
    width: u32,
) -> Element<'a, Message> {
    container(
        column![
            container(text(label).size(12).font(semibold()).style(muted)).padding([7, 7]),
            navigation.spacing(3),
            space().height(Fill),
            container(status)
                .width(Fill)
                .padding(10)
                .style(inset_surface),
        ]
        .spacing(8),
    )
    .width(width)
    .height(Fill)
    .padding(9)
    .style(sidebar_surface)
    .into()
}

fn nav_item(
    icon: Element<'static, Message>,
    label: &'static str,
    selected: bool,
    message: Message,
) -> Element<'static, Message> {
    button(
        row![icon, text(label).size(13).font(semibold())]
            .spacing(8)
            .align_y(Vertical::Center),
    )
    .width(Fill)
    .padding([6, 8])
    .style(move |theme, status| {
        if selected {
            accent_button(theme, status)
        } else {
            list_button(theme, status)
        }
    })
    .on_press(message)
    .into()
}

fn metric(value: usize, label: &'static str, tone: Option<Severity>) -> Element<'static, Message> {
    container(metric_labels(value, label, 44, tone))
        .padding([5, 12])
        .style(inset_surface)
        .into()
}

fn trend_metric(
    value: u64,
    label: &'static str,
    tone: Option<Severity>,
    chart: Element<'static, Message>,
) -> Element<'static, Message> {
    container(metric_labels(value, label, sparkline::WIDTH, tone).push(chart))
        .padding([5, 12])
        .style(inset_surface)
        .into()
}

fn metric_labels(
    value: impl ToString,
    label: &'static str,
    width: u32,
    tone: Option<Severity>,
) -> iced::widget::Column<'static, Message> {
    let value = text(value.to_string()).size(24).font(semibold());
    let value = if tone.is_some() {
        value.style(move |theme| tone_text(theme, tone))
    } else {
        value
    };
    column![value, text(label).size(11).width(width).style(muted)].spacing(2)
}

fn tone_text(theme: &Theme, tone: Option<Severity>) -> text::Style {
    text::Style {
        color: Some(tone.map_or_else(
            || muted_color(theme),
            |tone| tone_color(is_dark(theme), tone),
        )),
    }
}

fn tone_color(dark: bool, tone: Severity) -> Color {
    match tone {
        Severity::Critical if dark => Color::from_rgb8(255, 156, 153),
        Severity::Critical => Color::from_rgb8(161, 41, 46),
        Severity::High if dark => Color::from_rgb8(255, 190, 131),
        Severity::High => Color::from_rgb8(148, 68, 20),
        Severity::Medium if dark => Color::from_rgb8(161, 199, 255),
        Severity::Medium => Color::from_rgb8(35, 91, 158),
        Severity::Low if dark => Color::from_rgb8(136, 219, 180),
        Severity::Low => Color::from_rgb8(28, 112, 78),
        _ if dark => Color::from_rgb8(195, 195, 205),
        _ => Color::from_rgb8(98, 98, 108),
    }
}

fn status_label<'a>(
    label: impl iced::widget::text::IntoFragment<'a>,
    tone: Option<Severity>,
) -> Element<'a, Message> {
    row![
        text("●").size(9).style(move |theme| tone_text(theme, tone)),
        text(label)
            .size(12)
            .style(move |theme| tone_text(theme, tone)),
    ]
    .spacing(6)
    .into()
}

fn severity_badge(severity: Severity) -> Element<'static, Message> {
    container(
        text(severity.to_string())
            .size(11)
            .font(semibold())
            .style(move |theme| tone_text(theme, Some(severity))),
    )
    .padding([2, 6])
    .style(move |theme| {
        let ink = tone_text(theme, Some(severity))
            .color
            .unwrap_or_else(|| muted_color(theme));
        container::Style::default()
            .background(subtle_fill(
                theme,
                ink,
                if is_dark(theme) { 0.19 } else { 0.10 },
            ))
            .border(iced::border::rounded(6))
    })
    .into()
}

fn table_header(
    first: &'static str,
    second: &'static str,
    width: u32,
) -> Element<'static, Message> {
    container(
        row![
            zone_heading(first).width(Fill),
            zone_heading(second).width(width)
        ]
        .spacing(9),
    )
    .padding([8, 9])
    .width(Fill)
    .style(inset_surface)
    .into()
}

fn table_scroll(list: iced::widget::Column<'_, Message>) -> Element<'_, Message> {
    scrollable(list)
        .direction(scrollable::Direction::Vertical(
            scrollable::Scrollbar::new().width(5).scroller_width(5),
        ))
        .style(|theme, status| {
            let mut style = scrollable::default(theme, status);
            style.vertical_rail.background = None;
            style.vertical_rail.scroller.background = muted_color(theme).scale_alpha(0.55).into();
            style
        })
        .height(Fill)
        .into()
}

fn search_field<'a>(placeholder: &str, query: &str, dark: bool) -> Element<'a, Message> {
    container(
        row![
            symbol(c"magnifyingglass", "⌕", 15, dark),
            text_input(placeholder, query)
                .id("desktop-search")
                .on_input(Message::Search)
                .size(13)
                .padding([7, 3])
                .style(search_input),
        ]
        .spacing(5)
        .align_y(Vertical::Center),
    )
    .padding([0, 8])
    .width(260)
    .style(|theme| rounded_surface(theme, if is_dark(theme) { 0.09 } else { 0.055 }))
    .into()
}

fn search_input(theme: &Theme, status: text_input::Status) -> text_input::Style {
    let mut style = text_input::default(theme, status);
    style.background = Color::TRANSPARENT.into();
    if !matches!(status, text_input::Status::Focused { .. }) {
        style.border.width = 0.0;
    }
    style.placeholder = muted_color(theme);
    style
}

fn segments(controls: iced::widget::Row<'_, Message>) -> Element<'_, Message> {
    container(controls.align_y(Vertical::Center))
        .padding(2)
        .style(control_surface)
        .into()
}

fn pick<'a>(label: impl Into<String>, selected: bool, message: Message) -> Element<'a, Message> {
    button(
        text(label.into())
            .size(12)
            .font(if selected { semibold() } else { Font::DEFAULT }),
    )
    .padding([5, 9])
    .style(move |theme, status| segment_button(theme, status, selected))
    .on_press(message)
    .into()
}

fn empty(label: impl Into<String>) -> Element<'static, Message> {
    container(text(label.into()).size(13).style(muted))
        .center(Fill)
        .padding(15)
        .into()
}

fn zero_findings_card() -> Element<'static, Message> {
    let center = iced::alignment::Horizontal::Center;
    container(
        column![
            row![
                text("✦").size(23).color(PURPLE),
                emblem(c"party.popper", "🎉", TEAL, 72, 38),
                text("✦").size(23).color(BLUE),
            ]
            .spacing(17)
            .align_y(Vertical::Center),
            text("Hoera, goed gedaan!")
                .size(32)
                .font(semibold())
                .align_x(center),
            text("0 open kwetsbaarheden in jouw overzicht.")
                .size(16)
                .align_x(center)
                .style(muted),
        ]
        .spacing(15)
        .align_x(center),
    )
    .center(Fill)
    .padding(24)
    .style(|theme| {
        list_surface(theme).background(subtle_fill(
            theme,
            TEAL,
            if is_dark(theme) { 0.13 } else { 0.075 },
        ))
    })
    .into()
}

fn render_markdown(document: &screenshots::Document, dark: bool) -> Element<'_, Message> {
    let mut settings = markdown::Settings::with_text_size(14, theme(dark));
    settings.h1_size = 21.into();
    settings.h2_size = 17.into();
    settings.h3_size = 15.into();
    markdown::view_with(&document.items, settings, document)
}

fn theme(dark: bool) -> Theme {
    use iced::theme::Palette;
    let (background, text, primary) = if dark {
        (
            Color::from_rgb8(27, 28, 32),
            Color::from_rgb8(241, 241, 243),
            Color::from_rgb8(126, 184, 255),
        )
    } else {
        (
            Color::from_rgb8(247, 248, 251),
            Color::from_rgb8(29, 29, 32),
            Color::from_rgb8(0, 94, 194),
        )
    };
    Theme::custom(
        "Kwetsbaarheden",
        Palette {
            background,
            text,
            primary,
            ..if dark {
                Theme::Dark.palette()
            } else {
                Theme::Light.palette()
            }
        },
    )
}

fn is_dark(theme: &Theme) -> bool {
    theme.palette().background.r < 0.5
}

fn muted_color(theme: &Theme) -> Color {
    if is_dark(theme) {
        Color::from_rgb8(195, 195, 205)
    } else {
        Color::from_rgb8(98, 98, 108)
    }
}

fn muted(theme: &Theme) -> text::Style {
    text::Style {
        color: Some(muted_color(theme)),
    }
}
fn subtle_fill(theme: &Theme, ink: Color, opacity: f32) -> Color {
    let base = theme.palette().background;
    Color::from_rgb(
        base.r + (ink.r - base.r) * opacity,
        base.g + (ink.g - base.g) * opacity,
        base.b + (ink.b - base.b) * opacity,
    )
}

fn surface(theme: &Theme, strength: f32) -> container::Style {
    let ink = if is_dark(theme) {
        Color::WHITE
    } else {
        Color::from_rgb8(104, 104, 121)
    };
    container::Style::default().background(subtle_fill(theme, ink, strength))
}

fn sidebar_surface(theme: &Theme) -> container::Style {
    rounded_surface(theme, if is_dark(theme) { 0.045 } else { 0.085 })
}

fn list_surface(theme: &Theme) -> container::Style {
    let panel = if is_dark(theme) {
        subtle_fill(theme, Color::WHITE, 0.03)
    } else {
        Color::WHITE
    };
    rounded_surface(theme, 0.0).background(panel)
}

fn rounded_surface(theme: &Theme, strength: f32) -> container::Style {
    surface(theme, strength).border(iced::Border {
        color: subtle_fill(theme, theme.palette().text, 0.105),
        width: 1.0,
        radius: 11.0.into(),
    })
}

fn inset_surface(theme: &Theme) -> container::Style {
    let mut style = surface(theme, if is_dark(theme) { 0.07 } else { 0.045 });
    style.border.radius = 7.0.into();
    style
}

fn control_surface(theme: &Theme) -> container::Style {
    let mut style = surface(theme, 0.10);
    style.border.radius = 7.0.into();
    style
}

fn hairline() -> Element<'static, Message> {
    rule::horizontal(1)
        .style(|theme: &Theme| rule::Style {
            color: subtle_fill(
                theme,
                theme.palette().text,
                if is_dark(theme) { 0.18 } else { 0.14 },
            ),
            radius: 0.0.into(),
            fill_mode: rule::FillMode::Full,
            snap: true,
        })
        .into()
}

fn zone_heading(label: &str) -> iced::widget::Text<'_> {
    text(label).size(12).font(semibold()).style(muted)
}

fn list_button(theme: &Theme, status: button::Status) -> button::Style {
    let active = matches!(status, button::Status::Hovered | button::Status::Pressed);
    let mut style = button::text(theme, status);
    style.background = active.then(|| subtle_fill(theme, theme.palette().text, 0.08).into());
    style.text_color = theme.palette().text;
    style.border.radius = 7.0.into();
    style
}

fn table_row(theme: &Theme, status: button::Status, selected: bool) -> button::Style {
    let mut style = list_button(theme, status);
    if selected {
        style.background = Some(
            subtle_fill(
                theme,
                theme.palette().primary,
                if is_dark(theme) { 0.22 } else { 0.12 },
            )
            .into(),
        );
    }
    style
}

fn filter_style(theme: &Theme, status: pick_list::Status) -> pick_list::Style {
    let active = status != pick_list::Status::Active;
    let mut style = pick_list::default(theme, status);
    style.background = subtle_fill(
        theme,
        theme.palette().text,
        if active { 0.13 } else { 0.065 },
    )
    .into();
    style.text_color = theme.palette().text;
    style.handle_color = muted_color(theme);
    style.border.radius = 8.0.into();
    style.border.width = 0.0;
    style
}

fn segment_button(theme: &Theme, status: button::Status, selected: bool) -> button::Style {
    let mut style = list_button(theme, status);
    style.border.radius = 5.0.into();
    if selected {
        style.background = Some(
            if is_dark(theme) {
                Color::from_rgb8(77, 77, 82)
            } else {
                Color::WHITE
            }
            .into(),
        );
        style.shadow = iced::Shadow {
            color: Color::from_rgba(0.0, 0.0, 0.0, if is_dark(theme) { 0.25 } else { 0.13 }),
            offset: iced::Vector::new(0.0, 1.0),
            blur_radius: 2.0,
        };
    }
    style
}

fn copy_icon_button(theme: &Theme, status: button::Status) -> button::Style {
    let mut style = button::text(theme, status);
    style.background = Some(
        subtle_fill(
            theme,
            theme.palette().text,
            if matches!(status, button::Status::Hovered | button::Status::Pressed) {
                0.13
            } else {
                0.06
            },
        )
        .into(),
    );
    style.border.radius = 4.0.into();
    style
}

fn subtle_button(theme: &Theme, status: button::Status) -> button::Style {
    let active = matches!(status, button::Status::Hovered | button::Status::Pressed);
    let mut style = button::secondary(theme, status).with_background(subtle_fill(
        theme,
        theme.palette().text,
        if active { 0.13 } else { 0.065 },
    ));
    style.text_color = if status == button::Status::Disabled {
        muted_color(theme)
    } else {
        theme.palette().text
    };
    style.border.radius = 8.0.into();
    style
}

fn accent_button(theme: &Theme, status: button::Status) -> button::Style {
    let mut style = button::primary(theme, status);
    style.border.radius = 8.0.into();
    style
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Owner(Responsibility);
impl std::fmt::Display for Owner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0.label())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SolutionChoice {
    id: Option<i64>,
    title: String,
}
impl std::fmt::Display for SolutionChoice {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.title)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macbook_search_matches_detail_values_and_displayed_dates() {
        let (state, _) = State::start(true, true);
        let mut host = state.hosts[0].clone();
        host.last_scan = Some("2026-01-03T08:30:00Z".into());
        for query in [
            "macbook 0001",
            "demo000001",
            "demo-user",
            "macbook air",
            "3 dagen",
            "sam voorbeeld",
            "sam.voorbeeld@example.com",
            "voorbeeld (it)",
            "svoorbeeld",
            "demo-1234",
            "03-01-2026, 09:30",
            "05-01-2026",
        ] {
            assert!(host_matches(&host, query), "{query}");
        }
        host.activity.as_mut().unwrap().last_inventory = Some("2025-02-01T10:00:00Z".into());
        assert!(!host_matches(&host, "01-02-2025"));
        assert!(!host_matches(&host, "onbekend"));
    }

    #[test]
    fn minimum_severity_includes_higher_known_severities() {
        let (mut state, _) = State::start(true, true);
        let _ = state.update(Message::Severity(Severity::High));
        assert_eq!(state.admin_findings().len(), 3);
        let _ = state.update(Message::MinimumSeverity(true));
        assert_eq!(state.admin_findings().len(), 6);
        assert!(Severity::Low.includes(Some(1), true));
        assert!(!Severity::High.includes(None, true));
        assert!(!Severity::Unknown.includes(Some(5), true));
        assert!(Severity::Unknown.includes(None, true));
    }

    #[test]
    fn zero_findings_card_requires_a_current_scanned_device_without_open_findings() {
        let today = "2026-01-05";
        let mut state = State::default();
        assert!(!state.show_zero_findings(today));

        let (mut state, _) = State::start(false, true);
        state.device.as_mut().unwrap().version.day = today.into();
        let _ = state.update(Message::Search("geen zoekresultaten".into()));
        assert!(state.filtered(&state.findings).is_empty());
        assert!(!state.show_zero_findings(today));

        let _ = state.update(Message::Search(String::new()));
        let _ = state.update(Message::ToggleFilter(true));
        let list = state.device.as_mut().unwrap();
        list.findings
            .retain(|finding| finding.responsibility == Responsibility::Management);
        assert!(!state.show_zero_findings(today));

        state.device.as_mut().unwrap().findings.clear();
        assert!(state.show_zero_findings(today));
        assert!(!state.show_zero_findings("2026-01-06"));
        state.notice = Some("Verbinding mislukt".into());
        assert!(!state.show_zero_findings(today));
        state.notice = None;
        state.device.as_mut().unwrap().host.last_scan = None;
        assert!(!state.show_zero_findings(today));
    }

    #[test]
    fn help_opens_before_acknowledgement_and_remains_available_afterward() {
        let (mut state, _) = State::start(false, true);
        assert!(state.help_open);
        assert!(!state.help_read);
        assert!(!state.help_document.items.is_empty());

        let _ = state.update(Message::ReadHelp);
        assert!(state.help_read);
        assert!(!state.help_open);

        let _ = state.update(Message::ShowHelp);
        assert!(state.help_open);
        let _ = state.update(Message::ToggleFilter(true));
        assert!(!state.help_open);
        assert!(state.own);
        assert!(state.help_read);
    }

    #[test]
    fn device_detection_selection_preserves_text_and_resets_when_finding_changes() {
        let (mut state, _) = State::start(false, true);
        let source = "Runtime\t1.2.3\t/Applications/Voorbeeld.app\nTweede regel";
        let _ = state.update(Message::FindingTab(FindingTab::Detection));
        let _ = state.update(Message::ShowDetectionText(Some(source.into())));
        let _ = state.update(Message::SelectDetectionText(text_editor::Action::SelectAll));
        let _ = state.update(Message::SelectDetectionText(text_editor::Action::Edit(
            text_editor::Edit::Insert('x'),
        )));
        assert_eq!(
            state
                .detection_text
                .as_ref()
                .unwrap()
                .selection()
                .as_deref(),
            Some(source)
        );

        let _ = state.update(Message::Select(Selection::Finding(3002)));
        assert!(state.detection_text.is_none());
        assert_eq!(state.finding_tab, None);
    }

    #[test]
    fn solution_text_selection_preserves_commands_and_rejects_edits() {
        let command = r#"brew update && brew list --formula | grep -E '^voorbeeld(@[0-9.]+)?$' | while read -r formula; do brew upgrade "$formula"; done"#;
        for admin in [false, true] {
            let (mut state, _) = State::start(admin, true);
            state.findings[0].solution = Some(command.into());
            state.render_solutions();
            let qid = state.findings[0].qid;
            let _ = state.update(Message::ToggleSolutionText(qid));
            let _ = state.update(Message::SelectSolutionText(text_editor::Action::SelectAll));
            let _ = state.update(Message::SelectSolutionText(text_editor::Action::Edit(
                text_editor::Edit::Insert('x'),
            )));
            state.render_solutions();
            let (selected_qid, content) = state.solution_text.as_ref().unwrap();
            assert_eq!(*selected_qid, qid);
            assert_eq!(content.selection().as_deref(), Some(command));

            let _ = state.update(Message::ToggleSolutionText(qid));
            assert!(state.solution_text.is_none());
        }
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn admin_can_save_and_reopen_a_solution_with_four_screenshots() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        use rand::{RngExt, SeedableRng};

        let (mut state, _) = State::start(true, true);
        let _ = state.update(Message::Tab(Tab::Solutions));
        let _ = state.update(Message::NewSolution);
        let _ = state.update(Message::Title("Voorbeeld met vier screenshots".into()));

        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        for _ in 0..4 {
            let mut image = image::RgbImage::new(300, 250);
            rng.fill(image.as_mut());
            let mut bytes = Vec::new();
            image::codecs::jpeg::JpegEncoder::new_with_quality(&mut bytes, 90)
                .encode_image(&image)
                .unwrap();
            let url = format!("data:image/jpeg;base64,{}", STANDARD.encode(bytes));
            let _ = state.update(Message::ImagePicked(state.editor_id, Ok(Some(url))));
            assert!(state.notice.is_none(), "{:?}", state.notice);
        }

        let _ = state.update(Message::Save);
        assert!(state.notice.is_none(), "{:?}", state.notice);
        let saved = state.editing.as_ref().unwrap();
        assert!(saved.markdown.len() > 256 * 1024);
        assert_eq!(saved.markdown.matches("data:image/jpeg;base64,").count(), 4);
        let id = saved.id;
        let _ = state.update(Message::NewSolution);
        let _ = state.update(Message::EditSolution(id));
        assert_eq!(state.editor_images.len(), 4);
        assert_eq!(state.preview.items.len(), 4);
    }

    #[test]
    fn admin_sorts_filtered_findings_by_dates_before_paging() {
        let (mut state, _) = State::start(true, true);
        let _ = state.update(Message::Tab(Tab::Findings));
        let _ = state.update(Message::WithoutSolution(true));
        state.findings[2].first_detected_at = None;
        state.findings[2].due_at = None;
        let qids = |state: &State| {
            state
                .admin_findings()
                .iter()
                .map(|finding| finding.qid)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            qids(&state),
            [3002, 3003, 3004, 3005, 3006, 3007, 3008, 3009]
        );

        state.page = 1;
        let _ = state.update(Message::SortFindings(FindingSort::FirstDetected));
        assert_eq!(state.page, 0);
        assert_eq!(
            qids(&state),
            [3009, 3008, 3007, 3006, 3005, 3004, 3003, 3002]
        );

        let _ = state.update(Message::SortFindings(FindingSort::Due));
        assert_eq!(
            qids(&state),
            [3003, 3004, 3005, 3006, 3007, 3008, 3009, 3002]
        );
    }

    #[test]
    fn admin_filters_unlinked_findings_and_updates_after_linking() {
        let (mut state, _) = State::start(true, true);
        let _ = state.update(Message::Tab(Tab::Findings));
        assert_eq!(state.admin_findings().len(), 10);
        let _ = state.update(Message::Select(Selection::Finding(3000)));
        state.page = 1;

        let _ = state.update(Message::WithoutSolution(true));
        assert_eq!(state.page, 0);
        assert!(matches!(state.selection, Selection::None));
        assert_eq!(state.admin_findings().len(), 8);
        assert!(
            state
                .admin_findings()
                .iter()
                .all(|finding| finding.solution_id.is_none())
        );

        let _ = state.update(Message::Severity(Severity::High));
        assert_eq!(state.admin_findings().len(), 3);
        let _ = state.update(Message::Search("python".into()));
        assert_eq!(state.admin_findings()[0].qid, 3005);
        assert_eq!(state.admin_findings().len(), 1);

        let _ = state.update(Message::Select(Selection::Finding(3005)));
        let _ = state.update(Message::Link(Some(1)));
        assert!(state.admin_findings().is_empty());
        assert_eq!(state.detail_qid, None);

        let _ = state.update(Message::WithoutSolution(false));
        assert_eq!(state.admin_findings()[0].solution_id, Some(1));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn opening_user_actions_from_a_notification_replaces_the_previous_view() {
        let (mut state, _) = State::start(false, true);
        let _ = state.update(Message::Search("Safari".into()));
        let _ = state.update(Message::Select(Selection::Finding(3002)));
        let _ = state.update(Message::FindingTab(FindingTab::Description));
        state.page = 3;

        let _ = state.update(Message::OpenDevice(true));
        assert!(state.own);
        assert!(state.query.is_empty());
        assert!(state.agent_window.is_some());
        assert_eq!(state.page, 0);
        assert_eq!(state.finding_tab, None);
        assert_eq!(state.detail_qid, Some(3000));
        assert_eq!(
            state
                .filtered(&state.findings)
                .iter()
                .map(|item| item.qid)
                .collect::<Vec<_>>(),
            [3000, 3001]
        );

        let _ = state.update(Message::OpenDevice(false));
        let mut updated = state.device.clone().unwrap();
        updated.findings[0].responsibility = Responsibility::Management;
        let _ = state.update(Message::Device {
            result: Ok(Box::new(access::DeviceSnapshot {
                list: updated,
                last_automatic_day: None,
            })),
            automatic: false,
            after_wake: false,
        });
        assert!(state.own);
        assert_eq!(state.detail_qid, Some(3001));
    }

    #[test]
    fn solution_toolbar_inserts_a_table_and_updates_the_preview() {
        let mut state = State {
            admin: true,
            tab: Some(Tab::Solutions),
            ..State::default()
        };
        let _ = state.update(Message::FormatSolution(solution_toolbar::Format::Table));
        assert!(state.editor.text().starts_with("| Kolom 1 | Kolom 2 |"));
        assert_eq!(state.editor.selection().as_deref(), Some("Kolom 1"));
        assert!(matches!(
            state.preview.items.as_slice(),
            [markdown::Item::Table { .. }]
        ));
    }

    #[test]
    fn software_detection_tables_keep_app_names_versions_and_paths() {
        let expected = [
            vec!["Voorbeeld App", "1.2.3", "/Applications/Voorbeeld App.app"],
            vec!["Voorbeeld App", "1.1.0", "/Volumes/Test/Voorbeeld App.app"],
        ];
        let tabular = "#table cols=\"3\"\nApplication Name\tVersion\tLocation\nVoorbeeld App\t1.2.3\t/Applications/Voorbeeld App.app\nVoorbeeld App\t1.1.0\t/Volumes/Test/Voorbeeld App.app";
        assert_eq!(software_detection_table(tabular).unwrap().rows, expected);
        assert_eq!(
            software_detection_table(&tabular.replace('\t', "  "))
                .unwrap()
                .rows,
            expected
        );
        assert!(software_detection_table("Aanvullende scaninformatie.").is_none());
        assert!(software_detection_table(&format!("{tabular}\nAfwijkende regel")).is_none());
    }

    #[test]
    fn package_detection_tables_keep_installed_and_required_versions() {
        let data = "PACKAGE\tPATH\tINSTALLED_VERSION\tREQUIRED_VERSION\r\nvoorbeeld@3\t/opt/homebrew/Cellar/voorbeeld@3/3.1.0_1\t3.1.0_1\t3.1.2\r\nvoorbeeld@4\t/opt/homebrew/Cellar/voorbeeld@4/4.0.0\t4.0.0\t4.0.1";
        let table = software_detection_table(data).unwrap();
        assert_eq!(table.columns[2].0, "Huidig");
        assert_eq!(table.columns[3].0, "Vereist");
        assert_eq!(
            table.rows,
            [
                vec![
                    "voorbeeld@3",
                    "/opt/homebrew/Cellar/voorbeeld@3/3.1.0_1",
                    "3.1.0_1",
                    "3.1.2"
                ],
                vec![
                    "voorbeeld@4",
                    "/opt/homebrew/Cellar/voorbeeld@4/4.0.0",
                    "4.0.0",
                    "4.0.1"
                ],
            ]
        );
        assert_eq!(
            detection_display_text("resultaat\t2\r\nvolgende\u{0007} regel"),
            "resultaat    2\nvolgende regel"
        );
    }

    #[test]
    fn automatic_device_reads_schedule_refresh_and_retry() {
        let mut state = State::default();
        let at = |stamp| {
            chrono::DateTime::parse_from_rfc3339(stamp)
                .unwrap()
                .to_utc()
        };
        let first = at("2026-03-29T04:00:00Z");
        let same_day = at("2026-03-29T21:59:59Z");
        let next_day = at("2026-03-29T22:00:00Z");
        let list = DeviceList {
            findings: vec![Finding {
                qid: 3001,
                responsibility: Responsibility::User,
                ..Finding::default()
            }],
            ..DeviceList::default()
        };
        assert!(state.device_check_due(first));
        let day = device_day(first);
        let snapshot = |list| {
            Box::new(access::DeviceSnapshot {
                list,
                last_automatic_day: Some(day),
            })
        };
        let _ = state.update(Message::Device {
            result: Ok(snapshot(list.clone())),
            automatic: true,
            after_wake: false,
        });
        assert!(!state.device_check_due(same_day));
        assert!(state.device_check_due(next_day));

        let _ = state.update(Message::Device {
            result: Ok(snapshot(list)),
            automatic: false,
            after_wake: false,
        });
        assert_eq!(state.last_automatic_day, Some(day));
        assert!(state.device_check_due(next_day));

        state.last_automatic_day = None;
        let before = chrono::Utc::now();
        let _ = state.update(Message::Device {
            result: Err("Offline".into()),
            automatic: true,
            after_wake: false,
        });
        let retry = state.next_device_retry.unwrap();
        assert!(retry >= before + DEVICE_RETRY_INTERVAL);
        assert!(retry <= chrono::Utc::now() + DEVICE_RETRY_INTERVAL);
        assert!(!state.device_check_due(retry - chrono::TimeDelta::seconds(1)));
        assert!(state.device_check_due(retry));
        assert_eq!(state.findings[0].qid, 3001);
        assert!(state.device.is_some());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn waking_reconnects_on_the_same_day_and_queues_a_retry_if_offline() {
        let today = device_day(chrono::Utc::now());
        let list = DeviceList {
            host: HostSummary {
                id: 1,
                ..HostSummary::default()
            },
            ..DeviceList::default()
        };
        let mut state = State {
            busy: true,
            last_automatic_day: Some(today),
            device: Some(list.clone()),
            ..State::default()
        };
        let snapshot = |list| {
            Box::new(access::DeviceSnapshot {
                list,
                last_automatic_day: Some(today),
            })
        };
        assert!(!state.device_check_due(chrono::Utc::now()));
        let _ = state.update(Message::Wake);
        assert!(state.wake_pending);

        let _ = state.update(Message::Device {
            result: Ok(snapshot(list.clone())),
            automatic: false,
            after_wake: false,
        });
        assert!(state.busy);
        assert!(!state.wake_pending);

        let _ = state.update(Message::Device {
            result: Err("Netwerk nog niet beschikbaar".into()),
            automatic: false,
            after_wake: true,
        });
        assert!(!state.busy);
        assert!(state.wake_pending);
        assert_eq!(state.device.as_ref().unwrap().host.id, 1);
        let _ = state.update(Message::Tick);
        assert!(state.busy);
        assert!(!state.wake_pending);

        let _ = state.update(Message::Device {
            result: Ok(snapshot(list)),
            automatic: false,
            after_wake: true,
        });
        assert!(state.notice.is_none());
        let _ = state.update(Message::Tick);
        assert!(!state.busy);
        assert_eq!(state.last_automatic_day, Some(today));
    }
}

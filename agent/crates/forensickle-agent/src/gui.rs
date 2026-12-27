//! The window: what the agent shows when it is started with no command.
//!
//! Five screens, one after another, as in the original collector:
//! a start screen with tabs (Collector, Install, Config, About), a choice
//! of profile, the list of artifacts with a Parse and a Retain box each,
//! progress while the collection runs, and a summary when it is done.
//!
//! The window only arranges things. A collection started here is the same
//! `package::collect_watched` the command line runs, on its own thread, and
//! what it produces is the same package.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontFamily, FontId, Layout, Margin, RichText, Stroke,
    TextureHandle, Vec2,
};
use forensickle_core::plan::{ArtifactSetting, Collect, Profile, BUILTIN_PROFILES};
use forensickle_core::{History, Identity, Platform, Registry};

use crate::package::{self, Progress};

const VERSION: &str = forensickle_core::build::VERSION;
const WINDOW: [f32; 2] = [940.0, 680.0];
/// The smallest the window is let go.
const SMALLEST: [f32; 2] = [376.0, 272.0];
/// How much of the screen, each way, the window may take when it opens.
const OF_SCREEN: f32 = 0.5;
/// Room left for the window's own title bar within that.
const TITLE_BAR: f32 = 32.0;
/// How small and how large everything may be drawn as the window is made
/// smaller and larger.
const SCALES: [f32; 2] = [0.4, 3.0];
/// The steps the scale moves in.
const SCALE_STEP: f32 = 0.05;

/// The size the window opens at on a screen of `screen` points: its usual
/// shape, as large as fits in half the screen each way and no larger than
/// it is drawn for. Its usual size where the screen is not known.
fn opening_size(screen: Option<[f32; 2]>) -> [f32; 2] {
    let Some(screen) = screen else {
        return WINDOW;
    };
    let across = screen[0] * OF_SCREEN / WINDOW[0];
    let down = (screen[1] * OF_SCREEN - TITLE_BAR) / WINDOW[1];
    let scale = across.min(down).clamp(SMALLEST[0] / WINDOW[0], 1.0);
    [WINDOW[0] * scale, WINDOW[1] * scale]
}

/// Draws everything at the size the window now is: smaller in a small
/// window and larger in a large one, so the whole of it always shows.
///
/// The window is measured in pixels, which do not depend on what
/// everything is drawn at; measured in points it would change with every
/// change made here, and the two would chase each other. The scale moves
/// in steps, so that dragging an edge does not redraw the text at a new
/// size on every frame.
fn follow_window(ctx: &egui::Context) {
    let per_point = ctx.pixels_per_point();
    let zoom = ctx.zoom_factor();
    // What a point is in pixels before any scaling of ours.
    let native = ctx
        .native_pixels_per_point()
        .filter(|n| *n > 0.0)
        .unwrap_or(per_point / zoom);
    let shown = ctx.content_rect();
    let window = [
        shown.width() * per_point / native,
        shown.height() * per_point / native,
    ];
    if !(window[0] > 1.0 && window[1] > 1.0) {
        return;
    }
    // It has to be out by more than half a step before anything moves:
    // a size that sits between two steps then stays at whichever it has.
    let exact = scale_in(window);
    if (exact - zoom).abs() > SCALE_STEP * 0.6 {
        ctx.set_zoom_factor((exact / SCALE_STEP).round() * SCALE_STEP);
    }
}

/// How much smaller or larger than usual everything is drawn in a window
/// of `window` points: the window always shows what it shows at its usual
/// size, so making it larger makes everything in it larger.
fn scale_in(window: [f32; 2]) -> f32 {
    let across = window[0] / WINDOW[0];
    let down = window[1] / WINDOW[1];
    across.min(down).clamp(SCALES[0], SCALES[1])
}
const PAD_OUTER: f32 = 24.0;
const PAD_INNER: f32 = 12.0;
const PAD_SMALL: f32 = 6.0;

const GREEN: Color32 = Color32::from_rgb(0x00, 0x88, 0x44);
const GREEN_HOVER: Color32 = Color32::from_rgb(0x00, 0x6e, 0x37);
const SUCCESS: Color32 = Color32::from_rgb(0x00, 0xcc, 0x66);
const ERROR: Color32 = Color32::from_rgb(0xd9, 0x4f, 0x4f);
const ERROR_HOVER: Color32 = Color32::from_rgb(0xb3, 0x3a, 0x3a);
const WARNING: Color32 = Color32::from_rgb(0xd9, 0xa2, 0x4f);

/// The colours of one appearance.
#[derive(Clone, Copy)]
struct Palette {
    window: Color32,
    frame: Color32,
    surface: Color32,
    field: Color32,
    log: Color32,
    text: Color32,
    muted: Color32,
    border: Color32,
    hover: Color32,
}

const DARK: Palette = Palette {
    window: Color32::from_rgb(0x1e, 0x1e, 0x1e),
    frame: Color32::from_rgb(0x26, 0x26, 0x26),
    surface: Color32::from_rgb(0x2e, 0x2e, 0x2e),
    field: Color32::from_rgb(0x2e, 0x2e, 0x2e),
    log: Color32::from_rgb(0x22, 0x22, 0x22),
    text: Color32::from_rgb(0xe0, 0xe0, 0xe0),
    muted: Color32::from_rgb(0x9c, 0xa3, 0xaf),
    border: Color32::from_rgb(0x93, 0x9d, 0xac),
    hover: Color32::from_rgb(0x3a, 0x3a, 0x3a),
};

const LIGHT: Palette = Palette {
    window: Color32::from_rgb(0xf7, 0xf7, 0xf7),
    frame: Color32::from_rgb(0xed, 0xed, 0xed),
    surface: Color32::from_rgb(0xd9, 0xd9, 0xd9),
    field: Color32::WHITE,
    log: Color32::WHITE,
    text: Color32::from_rgb(0x1a, 0x1a, 0x1a),
    muted: Color32::from_rgb(0x6b, 0x72, 0x80),
    border: Color32::from_rgb(0x66, 0x66, 0x66),
    hover: Color32::from_rgb(0xc7, 0xc7, 0xc7),
};

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Light,
    Dark,
    System,
}

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Start,
    Profile,
    Artifacts,
    Progress,
    Complete,
    Report,
}

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Collector,
    Install,
    Config,
    About,
}

/// One line of the artifact list.
struct Row {
    id: String,
    name: String,
    /// What it is one part of, where others in its group are parts too.
    family: Option<String>,
    /// Read from the running system, not from files.
    live: bool,
    can_parse: bool,
    can_retain: bool,
}

/// What the collection thread sends back.
enum Event {
    Starting(String, usize, usize),
    Finished(Done, usize, usize),
    Ended(Result<Ended, String>),
}

/// One finished artifact, as the screens show it.
struct Done {
    id: String,
    status: &'static str,
    entries: Option<usize>,
    duration_ms: i64,
    /// How many things went wrong or were left out, as its outcome says.
    problems: usize,
    /// Some of its work was stopped because it had got no further.
    incomplete: bool,
}

struct Ended {
    package: PathBuf,
    cancelled: bool,
}

/// What the thread serving a report sends back.
enum Shown {
    Said(String),
    Ready(String),
    Ended(Result<(), String>),
}

/// A report being served from this window to a browser on this machine.
struct Viewing {
    package: PathBuf,
    events: Receiver<Shown>,
    /// Set to stop the serving, which then removes the index it made.
    stop: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<()>,
    /// What has been said of the work so far.
    lines: Vec<String>,
    /// Where the report is, once it can be opened.
    address: Option<String>,
    ended: Option<Result<(), String>>,
    /// The page to go back to when the report is closed.
    back: Page,
}

struct Running {
    events: Receiver<Event>,
    cancel: Arc<AtomicBool>,
    /// What is being worked on now: its id, its name and when it was begun.
    /// More than one, when the file tables are read beside the rest.
    active: Vec<(String, String, Instant)>,
    done: usize,
    total: usize,
    /// When the collection began, UTC epoch milliseconds, and on the clock
    /// elapsed time is measured by.
    started_ms: i64,
    began: Instant,
}

/// A length of time as a person says it: `45 s`, `3 min 05 s`, `1 h 12 min`.
fn span(time: Duration) -> String {
    let seconds = time.as_secs();
    match seconds {
        0..=59 => format!("{seconds} s"),
        60..=3599 => format!("{} min {:02} s", seconds / 60, seconds % 60),
        _ => format!("{} h {:02} min", seconds / 3600, seconds % 3600 / 60),
    }
}

/// How much longer a collection may take, from how long the artifacts
/// finished so far took: the time each has cost, for each that has not been
/// started. Artifacts differ widely (a file table against a hosts file),
/// so it is a rough figure, and none is given until a few are done. None is
/// given either once everything left is already being worked on: how long
/// those will take cannot be told from the ones that are done, and the
/// last of them is as a rule the longest.
fn remaining(elapsed: Duration, done: usize, total: usize, active: usize) -> Option<Duration> {
    let waiting = total.saturating_sub(done + active);
    (done >= 3 && waiting > 0).then(|| elapsed.mul_f64(waiting as f64 / done as f64))
}

struct Images {
    logo_on_dark: TextureHandle,
    logo_on_light: TextureHandle,
    icon: TextureHandle,
    /// Light, dark and system toggles, each drawn for a dark and a light window.
    toggles: [[TextureHandle; 2]; 3],
}

struct App {
    registry: Arc<Registry>,
    platform: Platform,
    images: Images,
    mode: Mode,
    page: Page,
    tab: Tab,
    elevated: Option<bool>,
    /// On macOS, whether the system has given Full Disk Access.
    disk_access: Option<bool>,
    output_dir: String,
    choice: Option<&'static str>,
    profile_name: String,
    /// The files the loaded profile asked for by pattern, kept as they
    /// were: the window has no boxes for them.
    asked: Vec<forensickle_core::plan::AskedFile>,
    categories: Vec<(String, Vec<Row>)>,
    /// Parse and Retain, for every artifact listed.
    boxes: BTreeMap<String, (bool, bool)>,
    machine: Option<(Identity, History)>,
    machine_events: Receiver<(Identity, History)>,
    running: Option<Running>,
    finished: Vec<Done>,
    outcome: Option<Result<Ended, String>>,
    /// How long the last collection took.
    took: Option<Duration>,
    /// The report being shown, if one is.
    viewing: Option<Viewing>,
    /// Reports that were closed and are still putting their index away.
    closing: Vec<std::thread::JoinHandle<()>>,
}

/// Opens the window and stays until it is closed.
pub fn run(registry: Registry) -> Result<(), String> {
    let elevated = forensickle_core::privilege::is_elevated();
    if elevated == Some(false) {
        // The window that collects must be elevated, so ask now, once, and
        // let the elevated copy be the one the person sees.
        match forensickle_core::elevate::start_elevated(
            &std::env::args_os().skip(1).collect::<Vec<_>>(),
        ) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {}
            // Asked and refused: the window still opens, to view a package
            // that was collected elsewhere. It says it cannot collect.
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {}
            Err(e) => return Err(format!("{e}. Forensickle needs them to collect")),
        }
    }
    forensickle_core::elevate::close_own_console();

    let icon = decode(include_bytes!("../../../../images/png/icon_256.png"));
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!("Forensickle v{VERSION}"))
            .with_inner_size(opening_size(forensickle_core::screen::points()))
            .with_min_inner_size(SMALLEST)
            // What a Linux desktop knows the window by, which is how it
            // finds the launcher's name and icon for it.
            .with_app_id("forensickle")
            .with_icon(egui::IconData {
                rgba: icon.1,
                width: icon.0[0] as u32,
                height: icon.0[1] as u32,
            }),
        centered: true,
        ..Default::default()
    };
    eframe::run_native(
        "Forensickle",
        options,
        Box::new(move |cc| Ok(Box::new(App::new(&cc.egui_ctx, registry, elevated)))),
    )
    .map_err(|e| format!("the window could not be opened: {e}"))
}

/// A PNG as its size and RGBA bytes.
fn decode(png: &[u8]) -> ([usize; 2], Vec<u8>) {
    let image = image::load_from_memory_with_format(png, image::ImageFormat::Png)
        .expect("the images built into the program are valid")
        .to_rgba8();
    (
        [image.width() as usize, image.height() as usize],
        image.into_raw(),
    )
}

fn texture(ctx: &egui::Context, name: &str, png: &[u8]) -> TextureHandle {
    let (size, rgba) = decode(png);
    ctx.load_texture(
        name,
        egui::ColorImage::from_rgba_unmultiplied(size, &rgba),
        egui::TextureOptions::LINEAR,
    )
}

/// Uses the system's own typeface where there is one, so the window looks
/// at home, and keeps egui's built-in fonts behind it for anything missing.
fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let candidates: [(&str, FontFamily, &[&str]); 3] = [
        (
            "ui",
            FontFamily::Proportional,
            &[
                r"C:\Windows\Fonts\segoeui.ttf",
                "/System/Library/Fonts/SFNS.ttf",
                "/usr/share/fonts/truetype/roboto/unhinted/RobotoTTF/Roboto-Regular.ttf",
            ],
        ),
        (
            "ui-bold",
            FontFamily::Name("bold".into()),
            &[
                r"C:\Windows\Fonts\segoeuib.ttf",
                "/usr/share/fonts/truetype/roboto/unhinted/RobotoTTF/Roboto-Bold.ttf",
            ],
        ),
        (
            "mono",
            FontFamily::Monospace,
            &[r"C:\Windows\Fonts\consola.ttf"],
        ),
    ];
    // Bold falls back to the ordinary face if no bold file is found.
    let regular = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    fonts
        .families
        .insert(FontFamily::Name("bold".into()), regular);
    for (name, family, paths) in candidates {
        if let Some(bytes) = paths.iter().find_map(|path| std::fs::read(path).ok()) {
            fonts.font_data.insert(
                name.to_string(),
                Arc::new(egui::FontData::from_owned(bytes)),
            );
            fonts
                .families
                .entry(family)
                .or_default()
                .insert(0, name.to_string());
        }
    }
    // The built-in monospace face has the arrows and symbols the text faces
    // may lack, so it stands behind them.
    for family in [FontFamily::Proportional, FontFamily::Name("bold".into())] {
        fonts
            .families
            .entry(family)
            .or_default()
            .push("Hack".to_string());
    }
    ctx.set_fonts(fonts);
}

fn visuals(base: egui::Visuals, p: Palette) -> egui::Visuals {
    let mut v = base;
    v.panel_fill = p.window;
    v.window_fill = p.frame;
    v.extreme_bg_color = p.field;
    v.override_text_color = Some(p.text);
    v.selection.bg_fill = GREEN;
    v.selection.stroke = Stroke::new(1.0, Color32::WHITE);
    v.hyperlink_color = SUCCESS;
    let radius = CornerRadius::same(6);
    for (widget, fill) in [
        (&mut v.widgets.inactive, p.surface),
        (&mut v.widgets.hovered, p.hover),
        (&mut v.widgets.active, p.hover),
        (&mut v.widgets.open, p.surface),
        (&mut v.widgets.noninteractive, p.frame),
    ] {
        widget.bg_fill = fill;
        widget.weak_bg_fill = fill;
        widget.corner_radius = radius;
        widget.fg_stroke = Stroke::new(1.0, p.text);
        widget.bg_stroke = Stroke::new(1.0, p.border);
    }
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.surface);
    v
}

impl App {
    fn new(ctx: &egui::Context, registry: Registry, elevated: Option<bool>) -> Self {
        install_fonts(ctx);
        ctx.set_visuals_of(egui::Theme::Dark, visuals(egui::Visuals::dark(), DARK));
        ctx.set_visuals_of(egui::Theme::Light, visuals(egui::Visuals::light(), LIGHT));
        ctx.set_theme(egui::ThemePreference::Dark);
        ctx.all_styles_mut(|style| {
            use egui::TextStyle::*;
            style.text_styles = [
                (Heading, FontId::new(18.0, FontFamily::Name("bold".into()))),
                (Body, FontId::new(13.0, FontFamily::Proportional)),
                (Button, FontId::new(13.0, FontFamily::Proportional)),
                (Small, FontId::new(11.0, FontFamily::Proportional)),
                (Monospace, FontId::new(12.0, FontFamily::Monospace)),
            ]
            .into();
            style.spacing.item_spacing = Vec2::new(8.0, 6.0);
            style.spacing.button_padding = Vec2::new(14.0, 7.0);
            style.spacing.interact_size.y = 28.0;
        });

        let toggle = |name: &str, png: &[u8]| texture(ctx, name, png);
        let images = Images {
            logo_on_dark: texture(
                ctx,
                "logo-dark",
                include_bytes!("../../../../images/logo_white.png"),
            ),
            logo_on_light: texture(
                ctx,
                "logo-light",
                include_bytes!("../../../../images/logo_black.png"),
            ),
            icon: texture(
                ctx,
                "icon",
                include_bytes!("../../../../images/png/icon_128.png"),
            ),
            // For each mode: the drawing for a dark window, then for a light one.
            toggles: [
                [
                    toggle(
                        "t-light-d",
                        include_bytes!("../../../../images/png/toggle-light_light.png"),
                    ),
                    toggle(
                        "t-light-l",
                        include_bytes!("../../../../images/png/toggle-light_dark.png"),
                    ),
                ],
                [
                    toggle(
                        "t-dark-d",
                        include_bytes!("../../../../images/png/toggle-dark_light.png"),
                    ),
                    toggle(
                        "t-dark-l",
                        include_bytes!("../../../../images/png/toggle-dark_dark.png"),
                    ),
                ],
                [
                    toggle(
                        "t-auto-d",
                        include_bytes!("../../../../images/png/toggle-auto_light.png"),
                    ),
                    toggle(
                        "t-auto-l",
                        include_bytes!("../../../../images/png/toggle-auto_dark.png"),
                    ),
                ],
            ],
        };

        let platform = Platform::current();
        let mut categories: BTreeMap<String, Vec<Row>> = BTreeMap::new();
        let mut boxes = BTreeMap::new();
        for def in registry.for_platform(platform) {
            boxes.insert(def.artifact_id.clone(), (false, false));
            categories
                .entry(def.category.clone())
                .or_default()
                .push(Row {
                    id: def.artifact_id.clone(),
                    name: def.display_name.clone(),
                    family: def.family.clone(),
                    live: def.is_live(platform),
                    can_parse: def.can_parse,
                    can_retain: def.can_retain,
                });
        }
        let mut categories: Vec<(String, Vec<Row>)> = categories.into_iter().collect();
        categories.sort_by_key(|(name, _)| forensickle_core::group_order(name));
        for (_, rows) in &mut categories {
            // A family of one is no family.
            let families: Vec<Option<String>> = rows.iter().map(|r| r.family.clone()).collect();
            for row in rows.iter_mut() {
                if families.iter().filter(|f| **f == row.family).count() < 2 {
                    row.family = None;
                }
            }
            // The parts of a family are kept together, under its name.
            rows.sort_by_cached_key(|row| {
                (
                    row.family.clone().unwrap_or_else(|| row.name.clone()),
                    row.name.clone(),
                )
            });
        }

        // Identifying the machine takes a moment, so it is done off to the
        // side and is ready by the time anyone looks at About or collects.
        let (send, machine_events) = mpsc::channel();
        let repaint = ctx.clone();
        std::thread::spawn(move || {
            let _ = send.send(Identity::detect_with_history(""));
            repaint.request_repaint();
        });

        let output_dir = default_output_dir().display().to_string();

        App {
            registry: Arc::new(registry),
            platform,
            images,
            mode: Mode::Dark,
            page: Page::Start,
            tab: Tab::Collector,
            elevated,
            disk_access: forensickle_core::privilege::full_disk_access(),
            output_dir,
            choice: None,
            profile_name: "custom".to_string(),
            asked: Vec::new(),
            categories,
            boxes,
            machine: None,
            machine_events,
            running: None,
            finished: Vec::new(),
            outcome: None,
            took: None,
            viewing: None,
            closing: Vec::new(),
        }
    }

    fn palette(&self, ui: &egui::Ui) -> Palette {
        if ui.visuals().dark_mode {
            DARK
        } else {
            LIGHT
        }
    }

    /// The profile the boxes describe.
    fn profile(&self) -> Profile {
        let artifacts = self
            .boxes
            .iter()
            .filter(|(_, (parse, retain))| *parse || *retain)
            .map(|(id, (parse, retain))| {
                let setting = ArtifactSetting {
                    parse: *parse,
                    collect: if *retain {
                        Collect::Upload
                    } else {
                        Collect::None
                    },
                    parse_location: None,
                };
                (id.clone(), setting)
            })
            .collect();
        Profile {
            name: self.profile_name.clone(),
            artifacts,
            files: self.asked.clone(),
        }
    }

    /// Sets the boxes from a profile.
    fn load(&mut self, profile: &Profile) {
        for (id, boxes) in self.boxes.iter_mut() {
            *boxes = profile
                .artifacts
                .get(id)
                .map(|s| (s.parse, s.collect == Collect::Upload))
                .unwrap_or((false, false));
        }
        self.profile_name = profile.name.clone();
        self.asked = profile.files.clone();
    }

    fn start_collection(&mut self, ctx: &egui::Context) {
        let (send, events) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let (registry, profile) = (self.registry.clone(), self.profile());
        let output_dir = PathBuf::from(self.output_dir.trim());
        let machine = self.machine.clone();
        let (stop, repaint) = (cancel.clone(), ctx.clone());
        std::thread::spawn(move || {
            let (registry, profile) =
                match profile.with_asked(&registry, forensickle_core::Platform::current()) {
                    Ok(settled) => settled,
                    Err(why) => {
                        let _ = send.send(Event::Ended(Err(why.to_string())));
                        repaint.request_repaint();
                        return;
                    }
                };
            let (identity, history) = machine.unwrap_or_else(|| Identity::detect_with_history(""));
            let mut watch = |progress: Progress| {
                let event = match progress {
                    Progress::Starting {
                        artifact,
                        index,
                        total,
                    } => Event::Starting(artifact.to_string(), index, total),
                    Progress::Finished {
                        artifact,
                        outcome,
                        index,
                        total,
                    } => Event::Finished(
                        Done {
                            id: artifact.to_string(),
                            status: outcome.status,
                            entries: outcome.entries,
                            duration_ms: outcome.duration_ms,
                            problems: outcome.messages.len(),
                            incomplete: outcome.incomplete,
                        },
                        index,
                        total,
                    ),
                };
                let _ = send.send(event);
                repaint.request_repaint();
            };
            let result = package::collect_watched(
                &registry,
                &profile,
                &identity,
                history,
                &output_dir,
                &mut watch,
                &stop,
            )
            .map(|run| Ended {
                package: run.package_path,
                cancelled: run.manifest.cancelled,
            })
            .map_err(|e| e.to_string());
            let _ = send.send(Event::Ended(result));
            repaint.request_repaint();
        });
        self.finished.clear();
        self.outcome = None;
        self.running = Some(Running {
            events,
            cancel,
            active: Vec::new(),
            done: 0,
            total: 0,
            started_ms: forensickle_core::time::epoch_ms_now(),
            began: Instant::now(),
        });
        self.took = None;
        self.page = Page::Progress;
    }

    /// Serves the report of `package` from this window and opens it in the
    /// browser once it is ready. The page shown meanwhile says how far the
    /// work has got.
    fn start_viewing(&mut self, ctx: &egui::Context, package: PathBuf) {
        self.stop_viewing();
        // A report just closed may still be putting its index away, and
        // the same package would be given the same index.
        self.closing.retain(|thread| !thread.is_finished());
        if !self.closing.is_empty() {
            message(
                "Report",
                "The last report is still being closed. Try again in a moment.",
                false,
            );
            return;
        }
        let (send, events) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let (registry, path) = (self.registry.clone(), package.clone());
        let (stopped, repaint) = (stop.clone(), ctx.clone());
        let thread = std::thread::spawn(move || {
            let tell = |shown: Shown| {
                let _ = send.send(shown);
                repaint.request_repaint();
            };
            let served = crate::serve::serve(
                &path,
                &registry,
                false,
                &stopped,
                &mut |progress| tell(Shown::Said(progress.to_string())),
                &mut |address| {
                    // Closed while it was being made ready: nothing is opened.
                    if stopped.load(Ordering::Relaxed) {
                        return;
                    }
                    tell(Shown::Ready(address.to_string()));
                    if let Err(e) = crate::view::open_in_browser(address) {
                        tell(Shown::Said(format!(
                            "it could not be opened for you ({e}); open that address in a browser"
                        )));
                    }
                },
            );
            tell(Shown::Ended(served));
        });
        self.viewing = Some(Viewing {
            package,
            events,
            stop,
            thread,
            lines: Vec::new(),
            address: None,
            ended: None,
            back: self.page,
        });
        self.page = Page::Report;
    }

    /// Stops serving the report, if one is served. The index it made is
    /// removed by the thread that made it, which is kept until it has.
    fn stop_viewing(&mut self) {
        if let Some(viewing) = self.viewing.take() {
            viewing.stop.store(true, Ordering::Relaxed);
            self.closing.push(viewing.thread);
        }
    }

    /// Takes in whatever the background threads have sent.
    fn receive(&mut self) {
        if let Ok(machine) = self.machine_events.try_recv() {
            self.machine = Some(machine);
        }
        if let Some(viewing) = &mut self.viewing {
            while let Ok(shown) = viewing.events.try_recv() {
                match shown {
                    Shown::Said(line) => viewing.lines.push(line),
                    Shown::Ready(address) => viewing.address = Some(address),
                    Shown::Ended(result) => viewing.ended = Some(result),
                }
            }
        }
        let Some(running) = &mut self.running else {
            return;
        };
        while let Ok(event) = running.events.try_recv() {
            match event {
                Event::Starting(id, index, total) => {
                    let name = self
                        .registry
                        .get(&id)
                        .map_or(id.clone(), |def| def.display_name.clone());
                    running.active.push((id, name, Instant::now()));
                    running.done = index.saturating_sub(1).max(running.done);
                    running.total = total;
                }
                Event::Finished(done, index, total) => {
                    running.done = index;
                    running.total = total;
                    running.active.retain(|(id, ..)| *id != done.id);
                    self.finished.push(done);
                }
                Event::Ended(result) => {
                    self.took = Some(running.began.elapsed());
                    self.outcome = Some(result);
                    self.running = None;
                    self.page = Page::Complete;
                    return;
                }
            }
        }
    }
}

/// How an outcome is shown: its colour, and whether it counts as done.
fn status_colour(status: &str, p: Palette) -> Color32 {
    match status {
        "parsed" | "collected" | "parsed_and_collected" => SUCCESS,
        "error" => ERROR,
        "no_sources" => p.muted,
        // Not an error, and not nothing: it is there and macOS keeps it.
        "kept_by_macos" => WARNING,
        _ => WARNING,
    }
}

/// What a status means, in words for the person reading the summary.
fn status_text(status: &str) -> &'static str {
    match status {
        "parsed" => "parsed",
        "collected" => "collected",
        "parsed_and_collected" => "parsed and collected",
        "no_sources" => "nothing found on this machine",
        "parser_not_ported" => "collected only: no parser yet",
        "collector_not_ported" => "not collected: not supported yet",
        "kept_by_macos" => "kept by macOS: only an image of the disk has it",
        "error" => "error",
        _ => "unknown",
    }
}

fn bold(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).font(FontId::new(size, FontFamily::Name("bold".into())))
}

/// The filled green button.
fn primary(
    ui: &mut egui::Ui,
    text: impl Into<egui::WidgetText>,
    size: Vec2,
    enabled: bool,
) -> bool {
    ui.scope(|ui| {
        let v = ui.visuals_mut();
        v.override_text_color = Some(Color32::WHITE);
        v.widgets.inactive.weak_bg_fill = GREEN;
        v.widgets.hovered.weak_bg_fill = GREEN_HOVER;
        v.widgets.active.weak_bg_fill = GREEN_HOVER;
        for w in [
            &mut v.widgets.inactive,
            &mut v.widgets.hovered,
            &mut v.widgets.active,
        ] {
            w.bg_stroke = Stroke::NONE;
        }
        ui.add_enabled(enabled, egui::Button::new(text).min_size(size))
            .clicked()
    })
    .inner
}

/// The outlined button: no fill, a thin border.
fn outline(ui: &mut egui::Ui, text: impl Into<egui::WidgetText>, size: Vec2) -> bool {
    ui.scope(|ui| {
        let border = ui.visuals().widgets.inactive.bg_stroke.color;
        let v = ui.visuals_mut();
        v.widgets.inactive.weak_bg_fill = Color32::TRANSPARENT;
        for w in [
            &mut v.widgets.inactive,
            &mut v.widgets.hovered,
            &mut v.widgets.active,
        ] {
            w.bg_stroke = Stroke::new(1.0, border);
        }
        ui.add(egui::Button::new(text).min_size(size)).clicked()
    })
    .inner
}

/// Where packages go unless the person chooses elsewhere: the folder the
/// agent was started from. It is usually run from removable media brought
/// to the machine, and writing there keeps the collection off the drives
/// being examined. For a macOS application it is the folder the
/// application is in. Where that folder cannot be found, a Forensickle folder
/// in the person's Documents, wherever Windows has it.
fn default_output_dir() -> PathBuf {
    let program = beside(std::env::current_exe().ok()).filter(|folder| !put_in_place(folder));
    capital_drive(program.unwrap_or_else(|| {
        #[cfg(target_os = "linux")]
        if let Some(home) = askers_home() {
            return home.join("Forensickle");
        }
        forensickle_core::profiles::documents()
            .unwrap_or_else(|| {
                std::env::var_os("USERPROFILE")
                    .or_else(|| std::env::var_os("HOME"))
                    .map(PathBuf::from)
                    .unwrap_or_default()
                    .join("Documents")
            })
            .join("Forensickle")
    }))
}

/// `path` with its drive letter as a capital, as Windows itself shows it:
/// a program started as `d:\tools\agent.exe` is in `D:\tools`.
fn capital_drive(path: PathBuf) -> PathBuf {
    let Some(text) = path.to_str() else {
        return path;
    };
    let bytes = text.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_lowercase() && bytes[1] == b':' {
        let mut fixed = text.to_string();
        fixed[..1].make_ascii_uppercase();
        return PathBuf::from(fixed);
    }
    path
}

/// Whether a program in `folder` was put in place on this machine by an
/// installer and not brought to it: on Linux, one under `/opt` or `/usr`
/// or in a person's `.local`. Nothing is collected into such a folder.
fn put_in_place(folder: &std::path::Path) -> bool {
    cfg!(target_os = "linux")
        && (folder.starts_with("/opt")
            || folder.starts_with("/usr")
            || folder.components().any(|part| part.as_os_str() == ".local"))
}

/// The home folder of the person who asked for root rights, through the
/// desktop's dialog or `sudo`: root's own home is not where they would
/// look for a collection. Their own, where no one asked.
#[cfg(target_os = "linux")]
fn askers_home() -> Option<PathBuf> {
    let uid = ["PKEXEC_UID", "SUDO_UID"]
        .iter()
        .find_map(|name| std::env::var(name).ok());
    match uid {
        Some(uid) => home_of(&uid, &std::fs::read_to_string("/etc/passwd").ok()?),
        None => std::env::var_os("HOME").map(PathBuf::from),
    }
}

/// The home folder `/etc/passwd` gives the account with this number.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn home_of(uid: &str, passwd: &str) -> Option<PathBuf> {
    passwd.lines().find_map(|line| {
        let mut parts = line.split(':');
        if parts.nth(2)? != uid {
            return None;
        }
        parts.nth(2).map(PathBuf::from)
    })
}

/// The folder a program at `program` is in, if it is in one. A program
/// inside a macOS application (`Forensickle.app/Contents/MacOS/...`) is
/// in the folder the application is in: that is what was brought to the
/// machine, and nothing is to be written inside the application.
fn beside(program: Option<PathBuf>) -> Option<PathBuf> {
    let mut folder = program?.parent()?.to_path_buf();
    let in_application = folder.ends_with("Contents/MacOS")
        && folder
            .ancestors()
            .nth(2)
            .and_then(|app| app.extension())
            .is_some_and(|extension| extension == "app");
    if in_application {
        folder = folder.ancestors().nth(3)?.to_path_buf();
    }
    (!folder.as_os_str().is_empty()).then_some(folder)
}

/// A tick box that is plainly on or off: filled green with a white tick
/// when on, an empty outline when off, and faint when it cannot be used.
fn tick_box(ui: &mut egui::Ui, p: Palette, value: &mut bool, allowed: bool) {
    let sense = if allowed {
        egui::Sense::click()
    } else {
        egui::Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(18.0), sense);
    if response.clicked() {
        *value = !*value;
    }
    let painter = ui.painter();
    let radius = CornerRadius::same(4);
    if !allowed {
        painter.rect_filled(rect, radius, p.frame);
        return;
    }
    if *value {
        let fill = if response.hovered() {
            GREEN_HOVER
        } else {
            GREEN
        };
        painter.rect_filled(rect, radius, fill);
        let at = |x: f32, y: f32| rect.min + Vec2::new(x, y) * rect.width();
        painter.line(
            vec![at(0.24, 0.52), at(0.43, 0.70), at(0.77, 0.32)],
            Stroke::new(2.0, Color32::WHITE),
        );
    } else {
        let edge = if response.hovered() { GREEN } else { p.border };
        painter.rect_filled(rect, radius, p.field);
        painter.rect_stroke(
            rect,
            radius,
            Stroke::new(1.5, edge),
            egui::StrokeKind::Inside,
        );
    }
}

fn card(fill: Color32) -> egui::Frame {
    egui::Frame::new()
        .fill(fill)
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(PAD_INNER as i8))
}

/// A read-only block of lines, each with a coloured dot.
fn log_box(ui: &mut egui::Ui, p: Palette, id: &str, lines: &[(Color32, String)], stick: bool) {
    egui::Frame::new()
        .fill(p.log)
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.set_min_size(ui.available_size());
            egui::ScrollArea::vertical()
                .id_salt(id)
                .auto_shrink([false, false])
                .stick_to_bottom(stick)
                .show(ui, |ui| {
                    for (colour, text) in lines {
                        ui.horizontal(|ui| {
                            let (rect, _) =
                                ui.allocate_exact_size(Vec2::splat(12.0), egui::Sense::hover());
                            ui.painter().circle_filled(rect.center(), 4.0, *colour);
                            ui.label(RichText::new(text).monospace());
                        });
                    }
                });
        });
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        forensickle_core::elevate::window_is_open();
        follow_window(ui.ctx());
        self.receive();
        let p = self.palette(ui);
        egui::Frame::new().fill(p.window).show(ui, |ui| {
            ui.set_min_size(ui.available_size());
            match self.page {
                Page::Start => self.start_page(ui, p),
                Page::Profile => self.profile_page(ui, p),
                Page::Artifacts => self.artifact_page(ui, p),
                Page::Progress => self.progress_page(ui, p),
                Page::Complete => self.complete_page(ui, p),
                Page::Report => self.report_page(ui, p),
            }
        });
    }

    /// The window is closing. A report still served is stopped, and the
    /// program waits for each index to be removed: an index holds a
    /// package's entries and is not to be left behind.
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.stop_viewing();
        for thread in self.closing.drain(..) {
            let _ = thread.join();
        }
        // Quitting from the menu ends the program here, and not where
        // `main` returns.
        forensickle_core::elevate::end_own_job();
    }
}

impl App {
    // ------------------------------------------------------------------
    // Start: logo, then the four tabs
    // ------------------------------------------------------------------
    fn start_page(&mut self, ui: &mut egui::Ui, p: Palette) {
        egui::Frame::new()
            .inner_margin(Margin {
                left: PAD_OUTER as i8,
                right: PAD_OUTER as i8,
                top: PAD_OUTER as i8,
                bottom: 0,
            })
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let logo = if ui.visuals().dark_mode {
                        &self.images.logo_on_dark
                    } else {
                        &self.images.logo_on_light
                    };
                    let size = logo.size_vec2() * (80.0 / logo.size_vec2().y);
                    ui.image((logo.id(), size));
                    ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                        ui.add_space(8.0);
                        ui.label(RichText::new(format!("v{VERSION}")).small().color(p.muted));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                        let index = match self.mode {
                            Mode::Light => 0,
                            Mode::Dark => 1,
                            Mode::System => 2,
                        };
                        let image =
                            &self.images.toggles[index][usize::from(!ui.visuals().dark_mode)];
                        let button = egui::Button::image((image.id(), Vec2::splat(22.0)))
                            .frame(false)
                            .min_size(Vec2::splat(36.0));
                        let hint = match self.mode {
                            Mode::Light => "Light. Click for dark.",
                            Mode::Dark => "Dark. Click to follow the system.",
                            Mode::System => "Following the system. Click for light.",
                        };
                        if ui.add(button).on_hover_text(hint).clicked() {
                            self.mode = match self.mode {
                                Mode::Light => Mode::Dark,
                                Mode::Dark => Mode::System,
                                Mode::System => Mode::Light,
                            };
                            ui.ctx().set_theme(match self.mode {
                                Mode::Light => egui::ThemePreference::Light,
                                Mode::Dark => egui::ThemePreference::Dark,
                                Mode::System => egui::ThemePreference::System,
                            });
                        }
                    });
                });
            });

        egui::Frame::new()
            .inner_margin(Margin {
                left: PAD_OUTER as i8,
                right: PAD_OUTER as i8,
                top: PAD_INNER as i8,
                bottom: PAD_OUTER as i8,
            })
            .show(ui, |ui| {
                card(p.frame).show(ui, |ui| {
                    ui.set_min_size(ui.available_size());
                    // The tab buttons, as one centred strip.
                    ui.horizontal(|ui| {
                        let strip = 4.0 * 84.0 + 3.0 * 2.0 + 6.0;
                        ui.add_space(((ui.available_width() - strip) / 2.0).max(0.0));
                        egui::Frame::new()
                            .fill(p.surface)
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(Margin::same(3))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 2.0;
                                    for (tab, name) in [
                                        (Tab::Collector, "Collector"),
                                        (Tab::Install, "Install"),
                                        (Tab::Config, "Config"),
                                        (Tab::About, "About"),
                                    ] {
                                        let chosen = self.tab == tab;
                                        let text = RichText::new(name).color(if chosen {
                                            Color32::WHITE
                                        } else {
                                            p.text
                                        });
                                        let button = egui::Button::new(text)
                                            .fill(if chosen { GREEN } else { Color32::TRANSPARENT })
                                            .stroke(Stroke::NONE)
                                            .min_size(Vec2::new(84.0, 26.0));
                                        if ui.add(button).clicked() {
                                            self.tab = tab;
                                        }
                                    }
                                });
                            });
                    });
                    ui.add_space(PAD_INNER);
                    match self.tab {
                        Tab::Collector => self.collector_tab(ui, p),
                        Tab::Install => self.install_tab(ui, p),
                        Tab::Config => self.config_tab(ui, p),
                        Tab::About => self.about_tab(ui, p),
                    }
                });
            });
    }

    fn collector_tab(&mut self, ui: &mut egui::Ui, p: Palette) {
        egui::Frame::new()
            .inner_margin(Margin::same(PAD_INNER as i8))
            .show(ui, |ui| {
                ui.label(
                    RichText::new("Run a forensic collection on this machine.").color(p.muted),
                );
                ui.add_space(PAD_INNER);
                ui.label("Output Directory:");
                ui.add_space(-2.0);
                ui.horizontal(|ui| {
                    let browse = Vec2::new(100.0, 30.0);
                    let width = ui.available_width() - browse.x - 8.0;
                    ui.add_sized(
                        [width, 30.0],
                        egui::TextEdit::singleline(&mut self.output_dir)
                            .margin(Margin::symmetric(8, 6)),
                    );
                    if primary(ui, "Browse...", browse, true) {
                        if let Some(dir) = rfd::FileDialog::new()
                            .set_title("Select Output Directory")
                            .pick_folder()
                        {
                            self.output_dir = dir.display().to_string();
                        }
                    }
                });
                ui.add_space(PAD_OUTER);
                let can_run = self.elevated != Some(false) && !self.output_dir.trim().is_empty();
                ui.vertical_centered(|ui| {
                    if primary(
                        ui,
                        bold("Run Collector", 15.0),
                        Vec2::new(240.0, 48.0),
                        can_run,
                    ) {
                        self.page = Page::Profile;
                    }
                    if self.elevated == Some(false) {
                        ui.add_space(PAD_SMALL);
                        ui.label(
                            RichText::new(
                                "Collecting needs administrator or root rights. Start \
                                 Forensickle with them to run a collection.",
                            )
                            .small()
                            .color(WARNING),
                        );
                    }
                    if self.disk_access == Some(false) {
                        ui.add_space(PAD_SMALL);
                        ui.label(
                            RichText::new(forensickle_core::privilege::NEEDS_DISK_ACCESS)
                                .small()
                                .color(WARNING),
                        );
                        ui.add_space(PAD_SMALL);
                        if outline(
                            ui,
                            "Open Full Disk Access Settings...",
                            Vec2::new(240.0, 30.0),
                        ) {
                            if let Err(e) = forensickle_core::privilege::open_disk_access_settings()
                            {
                                message("Forensickle", &e.to_string(), true);
                            }
                        }
                        ui.add_space(4.0);
                        if outline(ui, "Check Again", Vec2::new(240.0, 30.0)) {
                            self.disk_access = forensickle_core::privilege::full_disk_access();
                        }
                    }
                    ui.add_space(PAD_OUTER);
                    ui.label(
                        RichText::new("Or read the report of a collection already made.")
                            .color(p.muted),
                    );
                    ui.add_space(PAD_SMALL);
                    if outline(ui, "View a Package...", Vec2::new(240.0, 36.0)) {
                        let mut dialog = rfd::FileDialog::new()
                            .set_title("Select a Forensickle Package")
                            .add_filter("Forensickle package", &["zip"]);
                        let folder = PathBuf::from(self.output_dir.trim());
                        if folder.is_dir() {
                            dialog = dialog.set_directory(folder);
                        }
                        if let Some(package) = dialog.pick_file() {
                            self.start_viewing(ui.ctx(), package);
                        }
                    }
                });
            });
    }

    fn install_tab(&mut self, ui: &mut egui::Ui, p: Palette) {
        ui.vertical_centered(|ui| {
            ui.add_space(ui.available_height() * 0.28);
            ui.label(bold("Install Forensickle Agent", 18.0));
            ui.add_space(PAD_INNER);
            ui.label(
                RichText::new(
                    "Install the Forensickle agent on this machine for scheduled\n\
                     collection and server-managed operation.",
                )
                .color(p.muted),
            );
            ui.add_space(PAD_OUTER);
            primary(ui, "Install Agent", Vec2::new(200.0, 40.0), false);
            ui.add_space(2.0);
            ui.label(RichText::new("Coming soon").small().color(p.muted));
        });
    }

    fn config_tab(&mut self, ui: &mut egui::Ui, p: Palette) {
        ui.vertical_centered(|ui| {
            ui.add_space(ui.available_height() * 0.25);
            ui.label(bold("Configuration", 18.0));
            ui.add_space(PAD_INNER);
            ui.label(
                RichText::new(
                    "Manage collection profiles, tenant settings,\nand agent configuration.",
                )
                .color(p.muted),
            );
            ui.add_space(PAD_OUTER);
            ui.allocate_ui(Vec2::new(360.0, 60.0), |ui| {
                card(p.surface).show(ui, |ui| {
                    ui.set_min_width(336.0);
                    ui.with_layout(Layout::top_down(Align::Min), |ui| {
                        ui.label(RichText::new("Tenant ID:").small());
                        ui.label(RichText::new("Not configured").monospace().color(p.muted));
                    });
                });
            });
        });
    }

    fn about_tab(&mut self, ui: &mut egui::Ui, p: Palette) {
        ui.vertical_centered(|ui| {
            ui.add_space(PAD_INNER);
            ui.image((self.images.icon.id(), Vec2::splat(96.0)));
            ui.add_space(PAD_SMALL);
            ui.label(bold("Forensickle", 22.0));
            ui.label(
                RichText::new(format!("Version {}", forensickle_core::build::describe()))
                    .color(p.muted),
            );
            ui.add_space(PAD_INNER);
            ui.label(
                RichText::new(
                    "An endpoint forensics data harvester\n\
                     for Windows, macOS and Linux.",
                )
                .color(p.muted),
            );
            ui.add_space(PAD_OUTER);
            let text = match &self.machine {
                None => "Reading this machine's details...".to_string(),
                Some((identity, _)) => {
                    let id = identity.instance_id.as_deref().unwrap_or("not available");
                    let kind = match (identity.instance_grade.as_str(), identity.virtual_machine) {
                        ("strong", _) => "verified by this machine's hardware",
                        ("weak", _) => "not verified by hardware",
                        _ => "could not be calculated",
                    };
                    format!(
                        "Instance ID:  {id}\n              ({kind})\n\
                         Hostname:     {}\n\
                         OS:           {} {}\n\
                         Architecture: {}",
                        identity.hostname, identity.os, identity.os_version, identity.architecture
                    )
                }
            };
            // The box is as wide as its text and sits in the middle; the
            // text inside it stays left-aligned so the columns line up.
            let font = FontId::new(11.0, FontFamily::Monospace);
            let width = ui
                .painter()
                .layout_no_wrap(text.clone(), font.clone(), p.text)
                .size()
                .x
                + 2.0 * PAD_INNER;
            ui.horizontal(|ui| {
                ui.add_space(((ui.available_width() - width) / 2.0).max(0.0));
                card(p.surface).show(ui, |ui| {
                    ui.label(RichText::new(text).font(font));
                });
            });
        });
    }

    // ------------------------------------------------------------------
    // Profile
    // ------------------------------------------------------------------
    fn profile_page(&mut self, ui: &mut egui::Ui, p: Palette) {
        let mut go = None;
        egui::Panel::bottom("profile-nav")
            .frame(egui::Frame::new().inner_margin(Margin::same(PAD_OUTER as i8)))
            .show_separator_line(false)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if outline(ui, "\u{2190} Back", Vec2::new(100.0, 32.0)) {
                        go = Some(Page::Start);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if primary(
                            ui,
                            "Next \u{2192}",
                            Vec2::new(100.0, 32.0),
                            self.choice.is_some(),
                        ) {
                            go = Some(Page::Artifacts);
                        }
                    });
                });
            });
        egui::CentralPanel::default()
            .frame(egui::Frame::new())
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(PAD_OUTER);
                    ui.heading("Select Collection Profile");
                    ui.add_space(PAD_INNER);
                    ui.allocate_ui(Vec2::new(220.0, 140.0), |ui| {
                        ui.with_layout(Layout::top_down(Align::Min), |ui| {
                            ui.spacing_mut().item_spacing.y = 12.0;
                            for (name, label) in [
                                ("triage", "Triage"),
                                ("standard", "Standard"),
                                ("full", "Full Collection"),
                                ("custom", "Custom"),
                            ] {
                                ui.radio_value(&mut self.choice, Some(name), label);
                            }
                        });
                    });
                    ui.add_space(PAD_INNER);
                    let description = match self.choice {
                        Some("triage") if cfg!(target_os = "linux") => "Quick snapshot: processes, connections, accounts, sign-ins and what starts by itself. Parse only.",
                        Some("standard") if cfg!(target_os = "linux") => "General investigation: Triage plus the journal and logs, packages, browser history and Docker.",
                        Some("triage") if cfg!(target_os = "macos") => "Quick snapshot: processes, connections, accounts, sign-ins, what starts by itself and what programs were let do. Parse only.",
                        Some("standard") if cfg!(target_os = "macos") => "General investigation: Triage plus browser history, applications, text logs, recent items and devices. Not the unified log.",
                        Some("triage") => "Quick snapshot: processes, connections, persistence and the hosts file. Parse only.",
                        Some("standard") => "General investigation: Triage plus browser history, execution artifacts and SRUM.",
                        Some("full") => "Complete collection: every artifact, keeping the source files.",
                        Some("custom") => "Build your own: select individual artifacts on the next screen.",
                        _ => "",
                    };
                    ui.label(RichText::new(description).small().color(p.muted));
                    ui.add_space(PAD_INNER);
                    if outline(ui, RichText::new("Load Config File...").small(), Vec2::new(180.0, 32.0)) {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_title("Load Forensickle Config")
                            .add_filter("JSON files", &["json"])
                            .add_filter("All files", &["*"])
                            .pick_file()
                        {
                            match Profile::from_file(&path) {
                                Ok(profile) => {
                                    self.load(&profile);
                                    self.choice = None;
                                    self.page = Page::Artifacts;
                                }
                                Err(e) => message("Invalid Config", &e.to_string(), true),
                            }
                        }
                    }
                });
            });
        if let Some(page) = go {
            if page == Page::Artifacts {
                match self.choice {
                    Some(name) if BUILTIN_PROFILES.contains(&name) => {
                        match Profile::builtin(name, &self.registry, self.platform) {
                            Ok(profile) => self.load(&profile),
                            Err(e) => {
                                message("Profile", &e.to_string(), true);
                                return;
                            }
                        }
                    }
                    _ => self.load(&Profile {
                        name: "custom".to_string(),
                        artifacts: BTreeMap::new(),
                        files: Vec::new(),
                    }),
                }
            }
            self.page = page;
        }
    }

    // ------------------------------------------------------------------
    // Artifacts
    // ------------------------------------------------------------------
    fn artifact_page(&mut self, ui: &mut egui::Ui, p: Palette) {
        let mut run = false;
        egui::Panel::top("artifact-head")
            .frame(egui::Frame::new().inner_margin(Margin {
                left: PAD_OUTER as i8,
                right: PAD_OUTER as i8,
                top: PAD_OUTER as i8,
                bottom: PAD_INNER as i8,
            }))
            .show_separator_line(false)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.heading("Configure Artifacts");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if outline(
                            ui,
                            RichText::new("Save Config...").small(),
                            Vec2::new(120.0, 28.0),
                        ) {
                            if let Some(path) = rfd::FileDialog::new()
                                .set_title("Save Forensickle Config")
                                .add_filter("JSON files", &["json"])
                                .set_file_name("forensickle-config.json")
                                .save_file()
                            {
                                if let Err(e) = std::fs::write(&path, self.profile().to_json()) {
                                    message(
                                        "Save Config",
                                        &format!("{}: {e}", path.display()),
                                        true,
                                    );
                                }
                            }
                        }
                    });
                });
            });
        egui::Panel::bottom("artifact-nav")
            .frame(egui::Frame::new().inner_margin(Margin {
                left: PAD_OUTER as i8,
                right: PAD_OUTER as i8,
                top: PAD_INNER as i8,
                bottom: PAD_OUTER as i8,
            }))
            .show_separator_line(false)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if outline(ui, "\u{2190} Back", Vec2::new(100.0, 32.0)) {
                        self.page = Page::Profile;
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if primary(ui, "Run Collection", Vec2::new(160.0, 32.0), true) {
                            run = true;
                        }
                    });
                });
            });
        egui::CentralPanel::default()
            .frame(egui::Frame::new().inner_margin(Margin::symmetric(PAD_OUTER as i8, 0)))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for (category, rows) in &self.categories {
                            card(p.surface).show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.label(bold(category, 14.0));
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.spacing_mut().item_spacing.x = PAD_SMALL;
                                        for title in ["Retain", "Parse"] {
                                            ui.add_sized(
                                                [50.0, 16.0],
                                                egui::Label::new(RichText::new(title).size(10.0)),
                                            );
                                        }
                                    });
                                });
                                let mut shown: Option<&str> = None;
                                for row in rows {
                                    let family = row.family.as_deref();
                                    if let Some(name) = family.filter(|_| family != shown) {
                                        ui.horizontal(|ui| {
                                            ui.add_space(PAD_SMALL);
                                            ui.label(RichText::new(name).color(p.muted));
                                        });
                                    }
                                    shown = family;
                                    let boxes = self.boxes.entry(row.id.clone()).or_default();
                                    ui.horizontal(|ui| {
                                        ui.add_space(PAD_SMALL);
                                        // Inside a family its name is not said again.
                                        let name = match family {
                                            Some(of) => {
                                                ui.add_space(PAD_SMALL * 2.0);
                                                row.name
                                                    .strip_prefix(of)
                                                    .map_or(row.name.as_str(), str::trim_start)
                                            }
                                            None => row.name.as_str(),
                                        };
                                        ui.label(name);
                                        if row.live {
                                            ui.label(RichText::new("live").small().color(p.muted))
                                                .on_hover_text(
                                                    "Read from the running system at the moment of collection",
                                                );
                                        }
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                ui.spacing_mut().item_spacing.x = PAD_SMALL;
                                                for (value, allowed) in [
                                                    (&mut boxes.1, row.can_retain),
                                                    (&mut boxes.0, row.can_parse),
                                                ] {
                                                    ui.allocate_ui_with_layout(
                                                        Vec2::new(50.0, 22.0),
                                                        Layout::centered_and_justified(
                                                            egui::Direction::LeftToRight,
                                                        ),
                                                        |ui| {
                                                            tick_box(ui, p, value, allowed);
                                                        },
                                                    );
                                                }
                                            },
                                        );
                                    });
                                }
                            });
                            ui.add_space(PAD_INNER);
                        }
                    });
            });
        if run {
            if self.profile().artifacts.is_empty() {
                message(
                    "No Artifacts",
                    "Select at least one artifact to collect or parse.",
                    false,
                );
            } else {
                self.start_collection(ui.ctx());
            }
        }
    }

    // ------------------------------------------------------------------
    // Progress
    // ------------------------------------------------------------------
    fn progress_page(&mut self, ui: &mut egui::Ui, p: Palette) {
        let Some(running) = &self.running else {
            return;
        };
        let cancelling = running.cancel.load(Ordering::Relaxed);
        let fraction = if running.total == 0 {
            0.0
        } else {
            running.done as f32 / running.total as f32
        };
        let mut cancel = false;
        egui::Panel::bottom("progress-nav")
            .frame(egui::Frame::new().inner_margin(Margin {
                left: PAD_OUTER as i8,
                right: PAD_OUTER as i8,
                top: 0,
                bottom: PAD_OUTER as i8,
            }))
            .show_separator_line(false)
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.scope(|ui| {
                        let v = ui.visuals_mut();
                        v.override_text_color = Some(Color32::WHITE);
                        v.widgets.inactive.weak_bg_fill = ERROR;
                        v.widgets.hovered.weak_bg_fill = ERROR_HOVER;
                        v.widgets.active.weak_bg_fill = ERROR_HOVER;
                        let button = egui::Button::new("Cancel")
                            .stroke(Stroke::NONE)
                            .min_size(Vec2::new(120.0, 32.0));
                        cancel = ui.add_enabled(!cancelling, button).clicked();
                    });
                });
            });
        egui::CentralPanel::default()
            .frame(egui::Frame::new().inner_margin(Margin::symmetric(PAD_OUTER as i8, 0)))
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(PAD_OUTER);
                    ui.heading("Collecting...");
                    ui.add_space(PAD_INNER);
                    let current = if cancelling {
                        "Cancelling after the current artifact...".to_string()
                    } else if running.active.is_empty() {
                        "Preparing...".to_string()
                    } else {
                        // Each with how long it has taken, once that is
                        // long enough to wonder.
                        let each: Vec<String> = running
                            .active
                            .iter()
                            .map(|(_, name, began)| match began.elapsed() {
                                time if time.as_secs() >= 5 => format!("{name} ({})", span(time)),
                                _ => name.clone(),
                            })
                            .collect();
                        format!("Processing: {}", each.join(", "))
                    };
                    ui.label(RichText::new(current).color(p.muted));
                    ui.add_space(PAD_INNER);
                    ui.add(
                        egui::ProgressBar::new(fraction)
                            .desired_width(500.0)
                            .desired_height(16.0)
                            .fill(GREEN)
                            .corner_radius(CornerRadius::same(8)),
                    );
                    ui.add_space(PAD_SMALL);
                    ui.label(
                        RichText::new(format!("{} / {}", running.done, running.total)).small(),
                    );
                    ui.add_space(PAD_SMALL);
                    let elapsed = running.began.elapsed();
                    let started = forensickle_core::time::utc_iso(running.started_ms);
                    let mut timer = format!(
                        "Started {} UTC  |  Elapsed {}",
                        started.get(11..19).unwrap_or(&started),
                        span(elapsed)
                    );
                    let active = running.active.len();
                    if let Some(left) = remaining(elapsed, running.done, running.total, active) {
                        timer.push_str(&format!("  |  About {} left", span(left)));
                    } else if running.done >= 3 && active > 0 {
                        timer.push_str(&format!("  |  Finishing the last {active}"));
                    }
                    ui.label(RichText::new(timer).small().color(p.muted));
                    ui.add_space(PAD_INNER);
                });
                let lines: Vec<(Color32, String)> = self
                    .finished
                    .iter()
                    .map(|done| {
                        (
                            status_colour(done.status, p),
                            format!("{}: {}", done.id, status_text(done.status)),
                        )
                    })
                    .collect();
                egui::Frame::new()
                    .inner_margin(Margin {
                        bottom: PAD_INNER as i8,
                        ..Margin::ZERO
                    })
                    .show(ui, |ui| log_box(ui, p, "progress-log", &lines, true));
            });
        if cancel {
            if let Some(running) = &self.running {
                running.cancel.store(true, Ordering::Relaxed);
            }
        }
        // The bar moves when an artifact finishes; keep looking meanwhile.
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(250));
    }

    // ------------------------------------------------------------------
    // Complete
    // ------------------------------------------------------------------
    fn complete_page(&mut self, ui: &mut egui::Ui, p: Palette) {
        let (package, cancelled, failure) = match &self.outcome {
            Some(Ok(ended)) => (Some(ended.package.clone()), ended.cancelled, None),
            Some(Err(e)) => (None, false, Some(e.clone())),
            None => (None, false, None),
        };
        let mut next = None;
        egui::Panel::bottom("complete-nav")
            .frame(egui::Frame::new().inner_margin(Margin {
                left: PAD_OUTER as i8,
                right: PAD_OUTER as i8,
                top: 0,
                bottom: PAD_OUTER as i8,
            }))
            .show_separator_line(false)
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    let width = 140.0 + 180.0 + 140.0 + 80.0 + 3.0 * 16.0;
                    ui.allocate_ui(Vec2::new(width, 34.0), |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 16.0;
                            if primary(ui, "View Report", Vec2::new(140.0, 32.0), package.is_some())
                            {
                                next = Some(0);
                            }
                            if primary(ui, "Open Output Folder", Vec2::new(180.0, 32.0), true) {
                                next = Some(1);
                            }
                            if outline(ui, "New Collection", Vec2::new(140.0, 32.0)) {
                                next = Some(2);
                            }
                            if outline(ui, "Exit", Vec2::new(80.0, 32.0)) {
                                next = Some(3);
                            }
                        });
                    });
                });
            });
        egui::CentralPanel::default()
            .frame(egui::Frame::new().inner_margin(Margin::symmetric(PAD_OUTER as i8, 0)))
            .show(ui, |ui| {
                let count = |wanted: &[&str]| {
                    self.finished
                        .iter()
                        .filter(|d| wanted.contains(&d.status))
                        .count()
                };
                let entries: usize = self.finished.iter().filter_map(|d| d.entries).sum();
                ui.vertical_centered(|ui| {
                    ui.add_space(PAD_OUTER);
                    let incomplete = self.finished.iter().filter(|d| d.incomplete).count();
                    let (title, colour) = match (&failure, cancelled, incomplete) {
                        (Some(_), _, _) => ("Collection Failed", ERROR),
                        (None, true, _) => ("Collection Cancelled", ERROR),
                        (None, false, 0) => ("Collection Complete", SUCCESS),
                        (None, false, _) => {
                            ("Collection Finished, Some Artifacts Incomplete", WARNING)
                        }
                    };
                    ui.label(bold(title, 18.0).color(colour));
                    ui.add_space(PAD_INNER);
                    let kept = count(&["kept_by_macos"]);
                    ui.label(format!(
                        "Artifacts: {}  |  Parsed: {}  |  Collected: {}  |  Errors: {}{}",
                        self.finished.len(),
                        count(&["parsed", "parsed_and_collected"]),
                        count(&["collected", "parsed_and_collected"]),
                        count(&["error"]),
                        // Said only where there is one: most machines have none.
                        if kept > 0 {
                            format!("  |  Kept by macOS: {kept}")
                        } else {
                            String::new()
                        },
                    ));
                    if incomplete > 0 {
                        ui.label(
                            RichText::new(format!(
                                "{incomplete} artifact{} stopped before finishing: part of the \
                                 work got no further for {} minutes. What they gathered is kept; \
                                 the report says what was stopped.",
                                if incomplete == 1 { " was" } else { "s were" },
                                crate::package::STALL_LIMIT.as_secs() / 60
                            ))
                            .color(WARNING),
                        );
                    }
                    ui.label(format!("Total entries: {}", thousands(entries)));
                    if let Some(took) = self.took {
                        ui.label(format!("Time taken: {}", span(took)));
                    }
                    if let Some(package) = &package {
                        ui.label(
                            RichText::new(format!("Package: {}", package.display()))
                                .small()
                                .color(p.muted),
                        );
                    }
                    if let Some(failure) = &failure {
                        ui.label(RichText::new(failure).color(ERROR));
                    }
                    ui.add_space(PAD_INNER);
                });
                let lines: Vec<(Color32, String)> = self
                    .finished
                    .iter()
                    .map(|done| {
                        let mut line = format!("{}: {}", done.id, status_text(done.status));
                        if done.incomplete {
                            line.push_str(", stopped before finishing");
                        }
                        if let Some(entries) = done.entries {
                            line.push_str(&format!(" ({} entries)", thousands(entries)));
                        }
                        line.push_str(&format!(
                            " [{} ms]",
                            thousands(done.duration_ms.max(0) as usize)
                        ));
                        if done.problems > 0 {
                            line.push_str(&format!(
                                ", {} problem(s) noted in the report",
                                done.problems
                            ));
                        }
                        let colour = if done.incomplete {
                            ERROR
                        } else {
                            status_colour(done.status, p)
                        };
                        (colour, line)
                    })
                    .collect();
                egui::Frame::new()
                    .inner_margin(Margin {
                        bottom: PAD_INNER as i8,
                        ..Margin::ZERO
                    })
                    .show(ui, |ui| log_box(ui, p, "complete-log", &lines, false));
            });
        match next {
            Some(0) => {
                if let Some(package) = package {
                    self.start_viewing(ui.ctx(), package);
                }
            }
            Some(1) => {
                let folder = PathBuf::from(self.output_dir.trim());
                if folder.is_dir() {
                    let _ = crate::view::open_in_browser(&folder);
                }
            }
            Some(2) => {
                self.finished.clear();
                self.outcome = None;
                self.choice = None;
                self.page = Page::Start;
            }
            Some(3) => ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close),
            _ => {}
        }
    }

    // ------------------------------------------------------------------
    // Report: a package's report, served from this window to the browser
    // ------------------------------------------------------------------
    fn report_page(&mut self, ui: &mut egui::Ui, p: Palette) {
        let Some(viewing) = &self.viewing else {
            self.page = Page::Start;
            return;
        };
        let failure = match &viewing.ended {
            Some(Err(e)) => Some(e.clone()),
            _ => None,
        };
        let served = viewing.ended.is_none() && viewing.address.is_some();
        let mut next = None;
        egui::Panel::bottom("report-nav")
            .frame(egui::Frame::new().inner_margin(Margin {
                left: PAD_OUTER as i8,
                right: PAD_OUTER as i8,
                top: 0,
                bottom: PAD_OUTER as i8,
            }))
            .show_separator_line(false)
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    let width = 180.0 + 140.0 + 16.0;
                    ui.allocate_ui(Vec2::new(width, 34.0), |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 16.0;
                            if primary(ui, "Open in Browser", Vec2::new(180.0, 32.0), served) {
                                next = Some(0);
                            }
                            if outline(ui, "Close Report", Vec2::new(140.0, 32.0)) {
                                next = Some(1);
                            }
                        });
                    });
                });
            });
        egui::CentralPanel::default()
            .frame(egui::Frame::new().inner_margin(Margin::symmetric(PAD_OUTER as i8, 0)))
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(PAD_OUTER);
                    match (&failure, served) {
                        (Some(_), _) => {
                            ui.label(bold("The Report Could Not Be Shown", 18.0).color(ERROR));
                        }
                        (None, true) => {
                            ui.label(
                                bold("The Report Is Open in Your Browser", 18.0).color(SUCCESS),
                            );
                            ui.add_space(PAD_INNER);
                            ui.label(
                                "It is served from this window. Keep Forensickle open while \
                                 you read it, and close the report here when you are done.",
                            );
                        }
                        (None, false) => {
                            ui.label(bold("Preparing the Report...", 18.0));
                            ui.add_space(PAD_INNER);
                            ui.spinner();
                            ui.add_space(PAD_SMALL);
                            ui.label(
                                RichText::new(
                                    "Every entry is indexed first, so that the report can \
                                     search and sort them. A large package takes a few minutes.",
                                )
                                .color(p.muted),
                            );
                        }
                    }
                    ui.label(
                        RichText::new(format!("Package: {}", viewing.package.display()))
                            .small()
                            .color(p.muted),
                    );
                    if let Some(failure) = &failure {
                        ui.label(RichText::new(failure).color(ERROR));
                    }
                    ui.add_space(PAD_INNER);
                });
                let lines: Vec<(Color32, String)> = viewing
                    .lines
                    .iter()
                    .map(|line| (p.muted, line.clone()))
                    .collect();
                egui::Frame::new()
                    .inner_margin(Margin {
                        bottom: PAD_INNER as i8,
                        ..Margin::ZERO
                    })
                    .show(ui, |ui| log_box(ui, p, "report-log", &lines, true));
            });
        match next {
            Some(0) => {
                if let Some(address) = &viewing.address {
                    let _ = crate::view::open_in_browser(address);
                }
            }
            Some(1) => {
                let back = viewing.back;
                self.stop_viewing();
                self.page = back;
            }
            _ => {}
        }
    }
}

fn message(title: &str, text: &str, error: bool) {
    rfd::MessageDialog::new()
        .set_title(title)
        .set_description(text)
        .set_level(if error {
            rfd::MessageLevel::Error
        } else {
            rfd::MessageLevel::Warning
        })
        .show();
}

/// 1234567 as 1,234,567.
fn thousands(number: usize) -> String {
    let digits = number.to_string();
    let mut out = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_askers_home_and_a_program_put_in_place() {
        use std::path::{Path, PathBuf};
        let passwd = "root:x:0:0:root:/root:/bin/bash\nada:x:1000:1000:Ada:/home/ada:/bin/bash\n";
        assert_eq!(
            super::home_of("1000", passwd),
            Some(PathBuf::from("/home/ada"))
        );
        assert_eq!(super::home_of("0", passwd), Some(PathBuf::from("/root")));
        assert_eq!(super::home_of("1001", passwd), None);
        let on_linux = cfg!(target_os = "linux");
        for folder in [
            "/opt/forensickle",
            "/home/ada/.local/lib/forensickle",
            "/usr/bin",
        ] {
            assert_eq!(super::put_in_place(Path::new(folder)), on_linux, "{folder}");
        }
        assert!(!super::put_in_place(Path::new("/media/ada/CASE")));
    }

    #[test]
    fn a_program_inside_an_application_is_beside_the_application() {
        use std::path::PathBuf;
        let beside = |path: &str| super::beside(Some(PathBuf::from(path)));
        assert_eq!(
            beside("/Volumes/CASE/Forensickle.app/Contents/MacOS/forensickle-agent"),
            Some(PathBuf::from("/Volumes/CASE"))
        );
        assert_eq!(
            beside("/Volumes/CASE/tools/forensickle-agent"),
            Some(PathBuf::from("/Volumes/CASE/tools"))
        );
        // A folder that only looks like the inside of one is itself.
        assert_eq!(
            beside("/data/Contents/MacOS/forensickle-agent"),
            Some(PathBuf::from("/data/Contents/MacOS"))
        );
    }

    use super::*;

    #[test]
    fn times_are_said_as_a_person_would_and_an_estimate_waits_for_evidence() {
        assert_eq!(span(Duration::from_secs(45)), "45 s");
        assert_eq!(span(Duration::from_secs(185)), "3 min 05 s");
        assert_eq!(span(Duration::from_secs(4320)), "1 h 12 min");
        let minute = Duration::from_secs(60);
        // Too few finished to go by, and nothing left to wait for.
        assert_eq!(remaining(minute, 2, 10, 1), None);
        assert_eq!(remaining(minute, 10, 10, 0), None);
        // Three done in a minute, two being worked on, seven not begun.
        assert_eq!(remaining(minute, 3, 12, 2), Some(Duration::from_secs(140)));
        // Everything left is already being worked on: nothing to go by.
        assert_eq!(remaining(minute, 86, 87, 1), None);
    }

    /// Runs the window's sizing for some frames in a window of `pixels`
    /// on a screen scaled by `native`, as the toolkit would: each frame it
    /// is told the window's size in points at the scale then in force.
    /// Gives the scale after each frame.
    fn frames(ctx: &egui::Context, pixels: [f32; 2], native: f32, count: usize) -> Vec<f32> {
        let mut scales = Vec::new();
        for _ in 0..count {
            let per_point = native * ctx.zoom_factor();
            let mut input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(pixels[0] / per_point, pixels[1] / per_point),
                )),
                ..Default::default()
            };
            input
                .viewports
                .entry(egui::ViewportId::ROOT)
                .or_default()
                .native_pixels_per_point = Some(native);
            let mut output = ctx.run_ui(input, |ui| follow_window(ui.ctx()));
            // Nothing draws these frames.
            output.textures_delta.clear();
            scales.push(ctx.zoom_factor());
        }
        scales
    }

    #[test]
    fn the_scale_settles_at_once_and_stays_while_the_window_is_dragged() {
        // Half a laptop's screen, at 200%.
        let ctx = egui::Context::default();
        let scales = frames(&ctx, [994.0, 720.0], 2.0, 8);
        let settled = *scales.last().unwrap();
        assert!((settled - 0.55).abs() < 0.03, "{scales:?}");
        assert!(
            scales[2..].iter().all(|s| *s == settled),
            "it did not settle: {scales:?}"
        );

        // Dragged a pixel at a time across a wide range, it never goes
        // back and forth: each size settles, and stays settled.
        for native in [1.0, 1.25, 1.5, 1.75, 2.0, 2.5] {
            let mut width = 380.0 * native;
            while width < 1400.0 * native {
                let scales = frames(&ctx, [width, width * 680.0 / 940.0], native, 5);
                let settled = *scales.last().unwrap();
                assert!(
                    scales[2..].iter().all(|s| *s == settled),
                    "at {width} on a screen scaled by {native}: {scales:?}"
                );
                width += 1.0;
            }
        }
        // At its usual size it is drawn as usual.
        let scales = frames(&ctx, [1880.0, 1360.0], 2.0, 5);
        assert_eq!(*scales.last().unwrap(), 1.0);
    }

    #[test]
    fn the_window_opens_in_half_the_screen_and_is_drawn_to_its_size() {
        // A laptop at 1280 by 720 points: no more than half each way,
        // title bar included, and in its usual shape.
        let small = opening_size(Some([1280.0, 720.0]));
        assert!(
            small[0] <= 640.0 && small[1] + TITLE_BAR <= 360.0,
            "{small:?}"
        );
        assert!((small[0] / small[1] - WINDOW[0] / WINDOW[1]).abs() < 0.001);
        // A screen with room for it: as it is, and never larger.
        assert_eq!(opening_size(Some([2560.0, 1440.0])), WINDOW);
        assert_eq!(opening_size(Some([5120.0, 2880.0])), WINDOW);
        // A narrow one is fitted by its width.
        assert!(opening_size(Some([800.0, 1280.0]))[0] <= 400.0);
        // Never smaller than the window is let go, and its usual size
        // where the screen is not known.
        assert_eq!(opening_size(Some([320.0, 240.0]))[0], SMALLEST[0]);
        assert_eq!(opening_size(None), WINDOW);

        // Everything is drawn to the window: the same at its usual size,
        // smaller in a smaller one, larger in a larger one, by whichever
        // way has less room.
        assert_eq!(scale_in(WINDOW), 1.0);
        assert!((scale_in(small) - small[0] / WINDOW[0]).abs() < 0.001);
        assert_eq!(scale_in([1880.0, 1360.0]), 2.0);
        assert_eq!(scale_in([1880.0, 680.0]), 1.0);
        assert_eq!(scale_in([10.0, 10.0]), SCALES[0]);
    }

    #[test]
    fn packages_go_beside_the_agent_unless_it_cannot_be_said_where_that_is() {
        let folder = std::env::temp_dir().join("carried");
        assert_eq!(
            beside(Some(folder.join("forensickle-agent.exe"))),
            Some(folder)
        );
        assert_eq!(beside(Some(PathBuf::from("forensickle-agent.exe"))), None);
        assert_eq!(beside(None), None);
        assert_eq!(
            capital_drive(PathBuf::from(r"d:\dev\tools")),
            PathBuf::from(r"D:\dev\tools")
        );
        assert_eq!(
            capital_drive(PathBuf::from(r"D:\dev\tools")),
            PathBuf::from(r"D:\dev\tools")
        );
        assert_eq!(
            capital_drive(PathBuf::from("/media/usb")),
            PathBuf::from("/media/usb")
        );
        // The running test is a program in a folder.
        assert!(default_output_dir().is_absolute());
    }

    #[test]
    fn numbers_are_grouped_in_threes() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(1_000), "1,000");
        assert_eq!(thousands(1_234_567), "1,234,567");
    }

    #[test]
    fn every_status_the_agent_reports_has_words_for_it() {
        for status in [
            "parsed",
            "collected",
            "parsed_and_collected",
            "no_sources",
            "parser_not_ported",
            "collector_not_ported",
            "kept_by_macos",
            "error",
        ] {
            assert_ne!(status_text(status), "unknown", "{status}");
        }
    }

    #[test]
    fn the_built_in_images_decode() {
        for png in [
            &include_bytes!("../../../../images/logo_white.png")[..],
            &include_bytes!("../../../../images/logo_black.png")[..],
            &include_bytes!("../../../../images/png/icon_256.png")[..],
            &include_bytes!("../../../../images/png/icon_128.png")[..],
            &include_bytes!("../../../../images/png/toggle-auto_dark.png")[..],
        ] {
            let (size, rgba) = decode(png);
            assert_eq!(rgba.len(), size[0] * size[1] * 4);
        }
    }
}

// Universal Clipboard desktop shell: watches the system clipboard, writes picked items back,
// owns the tray and global hotkeys. All sync and encryption live in the shared web UI (../../web).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Serialize;
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, PhysicalPosition, State, WebviewWindow};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;
#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(windows)]
use windows as platform;

/// What the watcher found on the clipboard.
pub enum Captured {
    Text(String),
    Png(Vec<u8>),
    Files(Vec<PathBuf>),
}

#[derive(Clone, Serialize, Default)]
pub struct SessionInfo {
    pub os: &'static str,
    pub session: String, // windows | x11 | wayland | gnome-wayland
    pub watcher: String, // win32 | xfixes | data-control | gnome-extension | none
    pub hotkeys: String, // native | portal | command
    pub hostname: String,
    pub version: String,
}

#[derive(Default)]
pub struct AppState {
    blobs: Mutex<HashMap<u64, Vec<u8>>>,
    next_blob: AtomicU64,
    suppress_until: Mutex<Option<Instant>>,
    /// set by Ctrl+Alt+C: the next clipboard change is sent even in "only Ctrl+Alt+C" mode
    force_until: Mutex<Option<Instant>>,
    pub clipboard: Mutex<Option<arboard::Clipboard>>,
    pub session: Mutex<SessionInfo>,
    update: Mutex<Option<tauri_plugin_updater::Update>>,
}

impl AppState {
    /// Our own writes trigger a clipboard change too; ignore those for a moment.
    fn mark_own_write(&self) {
        *self.suppress_until.lock().unwrap() = Some(Instant::now() + Duration::from_millis(1200));
    }
    fn suppressed(&self) -> bool {
        matches!(*self.suppress_until.lock().unwrap(), Some(t) if Instant::now() < t)
    }
    pub fn with_clipboard<T>(&self, f: impl FnOnce(&mut arboard::Clipboard) -> Result<T, String>) -> Result<T, String> {
        let mut g = self.clipboard.lock().unwrap();
        if g.is_none() {
            *g = Some(arboard::Clipboard::new().map_err(|e| e.to_string())?);
        }
        f(g.as_mut().unwrap())
    }
}

#[derive(Serialize, Clone)]
struct Clip {
    #[serde(flatten)]
    ev: ClipEvent,
    forced: bool,
}

#[derive(Serialize, Clone)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum ClipEvent {
    Text { text: String, source: Option<String> },
    Image { blob: u64, source: Option<String> },
    Files { files: Vec<FileEntry>, source: Option<String> },
}
#[derive(Serialize, Clone)]
struct FileEntry {
    path: String,
    name: String,
    size: u64,
    dir: bool,
}

/// Called by the platform watcher on every clipboard change.
pub fn on_clipboard_change(app: &AppHandle, captured: Option<Captured>, source: Option<String>) {
    let st = app.state::<AppState>();
    if st.suppressed() {
        return;
    }
    let ev = match captured {
        Some(Captured::Text(t)) if !t.trim().is_empty() => ClipEvent::Text { text: t, source },
        Some(Captured::Png(png)) => {
            let id = st.next_blob.fetch_add(1, Ordering::Relaxed);
            let mut blobs = st.blobs.lock().unwrap();
            blobs.retain(|k, _| id.saturating_sub(*k) < 8); // never hoard old screenshots
            blobs.insert(id, png);
            ClipEvent::Image { blob: id, source }
        }
        Some(Captured::Files(paths)) if !paths.is_empty() => ClipEvent::Files {
            files: paths
                .iter()
                .map(|p| {
                    let md = std::fs::metadata(p).ok();
                    FileEntry {
                        path: p.to_string_lossy().into(),
                        name: p.file_name().map(|n| n.to_string_lossy().into()).unwrap_or_default(),
                        size: md.as_ref().map(|m| m.len()).unwrap_or(0),
                        dir: md.map(|m| m.is_dir()).unwrap_or(false),
                    }
                })
                .collect(),
            source,
        },
        _ => return,
    };
    let forced = st.force_until.lock().unwrap().take().is_some_and(|t| Instant::now() < t);
    let _ = app.emit("clip", Clip { ev, forced });
}

pub fn rgba_to_png(w: usize, h: usize, rgba: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, w as u32, h as u32);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    enc.write_header().ok()?.write_image_data(rgba).ok()?;
    Some(out)
}

fn png_to_rgba(data: &[u8]) -> Result<arboard::ImageData<'static>, String> {
    let mut dec = png::Decoder::new(data);
    dec.set_transformations(png::Transformations::normalize_to_color8() | png::Transformations::ALPHA);
    let mut r = dec.read_info().map_err(|e| e.to_string())?;
    let mut buf = vec![0; r.output_buffer_size()];
    let info = r.next_frame(&mut buf).map_err(|e| e.to_string())?;
    buf.truncate(info.buffer_size());
    let (w, h) = (info.width as usize, info.height as usize);
    let rgba = match info.color_type {
        png::ColorType::Rgba => buf,
        png::ColorType::GrayscaleAlpha => buf.chunks(2).flat_map(|p| [p[0], p[0], p[0], p[1]]).collect(),
        other => return Err(format!("unsupported png color type {other:?}")),
    };
    Ok(arboard::ImageData { width: w, height: h, bytes: rgba.into() })
}

// ---------------- commands ----------------

#[tauri::command]
fn session_info(st: State<AppState>) -> SessionInfo {
    st.session.lock().unwrap().clone()
}

#[tauri::command]
fn take_blob(id: u64, st: State<AppState>) -> Result<tauri::ipc::Response, String> {
    st.blobs.lock().unwrap().remove(&id).map(tauri::ipc::Response::new).ok_or_else(|| "blob expired".into())
}

#[tauri::command]
fn read_file(path: String, offset: u64, len: u64) -> Result<tauri::ipc::Response, String> {
    let mut f = std::fs::File::open(&path).map_err(|e| e.to_string())?;
    f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    let mut buf = Vec::with_capacity(len.min(8 << 20) as usize);
    f.take(len).read_to_end(&mut buf).map_err(|e| e.to_string())?;
    Ok(tauri::ipc::Response::new(buf))
}

#[tauri::command]
fn write_text(text: String, app: AppHandle, st: State<AppState>) -> Result<(), String> {
    st.mark_own_write();
    platform::write_text(&app, &st, &text)
}

#[tauri::command]
fn write_image(request: tauri::ipc::Request, app: AppHandle, st: State<AppState>) -> Result<(), String> {
    let tauri::ipc::InvokeBody::Raw(png) = request.body() else { return Err("expected raw png body".into()) };
    st.mark_own_write();
    platform::write_png(&app, &st, png, png_to_rgba(png)?)
}

#[tauri::command]
fn write_files(paths: Vec<String>, app: AppHandle, st: State<AppState>) -> Result<(), String> {
    st.mark_own_write();
    platform::write_files(&app, &st, paths.iter().map(PathBuf::from).collect())
}

fn received_dir(app: &AppHandle, id: &str) -> Result<PathBuf, String> {
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("bad id".into());
    }
    Ok(app.path().app_cache_dir().map_err(|e| e.to_string())?.join("received").join(id))
}

/// Only the final path component of a name coming from another device is used.
fn safe_name(name: &str) -> Result<String, String> {
    let n = Path::new(name).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let n: String = n.chars().map(|c| if r#"<>:"/\|?*"#.contains(c) || c.is_control() { '_' } else { c }).collect();
    if n.trim_matches('.').is_empty() { Ok("file".into()) } else { Ok(n) }
}

#[tauri::command]
fn received_path(id: String, name: String, size: u64, app: AppHandle) -> Result<Option<String>, String> {
    let p = received_dir(&app, &id)?.join(safe_name(&name)?);
    Ok(match std::fs::metadata(&p) {
        Ok(m) if m.len() == size => Some(p.to_string_lossy().into()),
        _ => None,
    })
}

/// Raw body = one decrypted chunk; headers carry item id, file name and whether to append.
#[tauri::command]
fn save_chunk(request: tauri::ipc::Request, app: AppHandle) -> Result<String, String> {
    let h = |k: &str| request.headers().get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let tauri::ipc::InvokeBody::Raw(data) = request.body() else { return Err("expected raw body".into()) };
    let name = safe_name(&percent_decode(&h("x-name")))?;
    let dir = received_dir(&app, &h("x-id"))?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let p = dir.join(name);
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .append(h("x-append") == "1")
        .truncate(h("x-append") != "1")
        .open(&p)
        .map_err(|e| e.to_string())?;
    f.write_all(data).map_err(|e| e.to_string())?;
    Ok(p.to_string_lossy().into())
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into()
}

#[tauri::command]
fn save_to_downloads(path: String, app: AppHandle) -> Result<String, String> {
    let src = PathBuf::from(&path);
    let cache = app.path().app_cache_dir().map_err(|e| e.to_string())?;
    if !src.starts_with(&cache) {
        return Err("only received files can be saved".into());
    }
    let dir = app.path().download_dir().map_err(|e| e.to_string())?;
    let name = src.file_name().ok_or("bad path")?.to_string_lossy().to_string();
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (name[..i].to_string(), name[i..].to_string()),
        _ => (name.clone(), String::new()),
    };
    let mut dest = dir.join(&name);
    let mut n = 1;
    while dest.exists() {
        dest = dir.join(format!("{stem} ({n}){ext}"));
        n += 1;
    }
    std::fs::copy(&src, &dest).map_err(|e| e.to_string())?;
    Ok(dest.to_string_lossy().into())
}

#[derive(Serialize)]
struct UpdateInfo {
    version: String,
    notes: Option<String>,
}

/// Updates come from the user's own server (`<server>/download/latest.json`) and must be
/// signed with the key whose public half is baked into tauri.conf.json.
#[tauri::command]
async fn check_update(server: String, app: AppHandle) -> Result<Option<UpdateInfo>, String> {
    use tauri_plugin_updater::UpdaterExt;
    let url: tauri::Url = format!("{}/download/latest.json", server.trim_end_matches('/')).parse().map_err(|e| format!("{e}"))?;
    let found = app.updater_builder().endpoints(vec![url]).map_err(|e| e.to_string())?.build().map_err(|e| e.to_string())?.check().await.map_err(|e| e.to_string())?;
    let info = found.as_ref().map(|u| UpdateInfo { version: u.version.clone(), notes: u.body.clone() });
    *app.state::<AppState>().update.lock().unwrap() = found;
    Ok(info)
}

/// Windows: the NSIS installer runs in passive mode; Linux (.deb): dpkg via pkexec asks for a password.
#[tauri::command]
async fn install_update(app: AppHandle) -> Result<(), String> {
    let upd = app.state::<AppState>().update.lock().unwrap().take().ok_or("no update to install")?;
    upd.download_and_install(|_, _| {}, || {}).await.map_err(|e| e.to_string())?;
    app.restart();
}

/// Presses Ctrl+V in the focused window once the user has let go of the hotkey's modifiers.
#[tauri::command]
async fn simulate_paste() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(|| platform::send_ctrl('v')).await.map_err(|e| e.to_string())?
}

#[tauri::command]
fn hide_popup(app: AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.hide();
    }
}

#[derive(Serialize)]
struct HotkeyResult {
    keys: String,
    ok: bool,
    error: Option<String>,
}
#[derive(Serialize)]
struct HotkeysOut {
    mode: String,
    results: Vec<HotkeyResult>,
}

#[derive(serde::Deserialize, Serialize, Clone)]
pub struct Hotkey {
    pub keys: String,
    pub action: String, // "paste" = paste the newest item right away, "copy" = send the selection, "open" = history
}

/// What a hotkey does when pressed.
pub fn run_action(app: &AppHandle, action: &str) {
    match action {
        "paste" => {
            let _ = app.emit("paste-latest", ());
        }
        // Ctrl+Alt+C: copy the selection (we press Ctrl+C) and send it to the shared buffer
        "copy" => {
            *app.state::<AppState>().force_until.lock().unwrap() = Some(Instant::now() + Duration::from_millis(2500));
            tauri::async_runtime::spawn_blocking(|| {
                if let Err(e) = platform::send_ctrl('c') {
                    eprintln!("copy: {e}");
                }
            });
        }
        _ => show_popup(app),
    }
}

fn hotkeys_file(app: &AppHandle) -> Option<PathBuf> {
    app.path().app_config_dir().ok().map(|d| d.join("hotkeys.json"))
}

/// Hotkeys saved by the UI last time (or the defaults). Registered at startup so they work right
/// after login, long before the webview has loaded on a slow machine.
fn saved_hotkeys(app: &AppHandle) -> Vec<Hotkey> {
    hotkeys_file(app)
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_else(|| {
            [("Ctrl+Alt+V", "paste"), ("Ctrl+Alt+C", "copy"), ("Super+Alt+V", "open")]
                .map(|(k, a)| Hotkey { keys: k.into(), action: a.into() })
                .to_vec()
        })
}

#[tauri::command]
async fn set_hotkeys(hotkeys: Vec<Hotkey>, app: AppHandle) -> HotkeysOut {
    if let Some(p) = hotkeys_file(&app) {
        let _ = std::fs::create_dir_all(p.parent().unwrap());
        let _ = std::fs::write(p, serde_json::to_vec(&hotkeys).unwrap_or_default());
    }
    register_hotkeys(hotkeys, app).await
}

async fn register_hotkeys(hotkeys: Vec<Hotkey>, app: AppHandle) -> HotkeysOut {
    let mode = app.state::<AppState>().session.lock().unwrap().hotkeys.clone();
    if mode != "native" {
        #[cfg(target_os = "linux")]
        if mode == "portal" {
            return HotkeysOut { mode, results: linux::portal_hotkeys(&app, &hotkeys).await };
        }
        return HotkeysOut { mode, results: vec![] };
    }
    use tauri_plugin_global_shortcut::GlobalShortcutExt;
    let gs = app.global_shortcut();
    let _ = gs.unregister_all();
    let results = hotkeys
        .into_iter()
        .map(|hk| {
            let norm = normalize_hotkey(&hk.keys);
            let action = hk.action.clone();
            let r = gs.on_shortcut(norm.as_str(), move |app, _, ev| {
                if ev.state == tauri_plugin_global_shortcut::ShortcutState::Pressed {
                    run_action(app, &action);
                }
            });
            HotkeyResult { keys: hk.keys, ok: r.is_ok(), error: r.err().map(|e| e.to_string()) }
        })
        .collect();
    HotkeysOut { mode, results }
}

/// "Win+Alt+V" → "Super+Alt+V" (the parser knows Super, not Win).
fn normalize_hotkey(k: &str) -> String {
    k.split('+')
        .map(|p| match p.trim().to_ascii_lowercase().as_str() {
            "win" | "windows" | "meta" | "logo" => "Super".to_string(),
            "control" => "Ctrl".into(),
            _ => p.trim().to_string(),
        })
        .collect::<Vec<_>>()
        .join("+")
}

#[derive(serde::Deserialize)]
struct TrayState {
    connected: bool,
    paused: bool,
    server: String,
    recent: Vec<Recent>,
}
#[derive(serde::Deserialize)]
struct Recent {
    id: String,
    label: String,
}

#[tauri::command]
fn set_tray(state: TrayState, app: AppHandle) -> Result<(), String> {
    let menu = build_menu(&app, &state).map_err(|e| e.to_string())?;
    if let Some(tray) = app.tray_by_id("main") {
        tray.set_menu(Some(menu)).map_err(|e| e.to_string())?;
        let status = if state.server.is_empty() {
            "не підключено".to_string()
        } else if state.paused {
            format!("призупинено · {}", state.server)
        } else if state.connected {
            format!("синхронізовано · {}", state.server)
        } else {
            format!("немає з'єднання · {}", state.server)
        };
        let _ = tray.set_tooltip(Some(format!("Universal Clipboard — {status}")));
    }
    Ok(())
}

fn build_menu(app: &AppHandle, s: &TrayState) -> tauri::Result<Menu<tauri::Wry>> {
    let recent = Submenu::with_id(app, "recent", "Останні елементи", !s.recent.is_empty())?;
    for r in &s.recent {
        recent.append(&MenuItem::with_id(app, format!("recent:{}", r.id), &r.label, true, None::<&str>)?)?;
    }
    let server = if s.server.is_empty() { "Сервер: не вказано".to_string() } else { format!("Сервер: {}", s.server) };
    Menu::with_items(
        app,
        &[
            &MenuItem::with_id(app, "open", "Відкрити буфер", true, None::<&str>)?,
            &recent,
            &CheckMenuItem::with_id(app, "toggle-sync", "Синхронізація", !s.server.is_empty(), !s.paused, None::<&str>)?,
            &MenuItem::with_id(app, "server", server, true, None::<&str>)?,
            &PredefinedMenuItem::separator(app)?,
            &MenuItem::with_id(app, "settings", "Налаштування", true, None::<&str>)?,
            &MenuItem::with_id(app, "devices", "Пристрої", true, None::<&str>)?,
            &PredefinedMenuItem::separator(app)?,
            &MenuItem::with_id(app, "quit", "Вийти", true, None::<&str>)?,
        ],
    )
}

// ---------------- window ----------------

pub fn show_popup(app: &AppHandle) {
    let Some(w) = app.get_webview_window("main") else { return };
    let wayland = app.state::<AppState>().session.lock().unwrap().session.contains("wayland");
    if !wayland {
        place_near_cursor(app, &w);
    }
    let _ = w.unminimize();
    let _ = w.show();
    let _ = w.set_focus();
    let _ = app.emit("shown", ());
}

/// Like Win+V: open next to the mouse pointer, kept inside the monitor.
fn place_near_cursor(app: &AppHandle, w: &WebviewWindow) {
    let Ok(c) = app.cursor_position() else { return };
    let Ok(Some(mon)) = w.monitor_from_point(c.x, c.y).or_else(|_| w.current_monitor()) else { return };
    let size = w.outer_size().unwrap_or_default();
    let (mp, ms) = (mon.position(), mon.size());
    let x = (c.x as i32 + 12).min(mp.x + ms.width as i32 - size.width as i32 - 8).max(mp.x + 8);
    let y = (c.y as i32 + 12).min(mp.y + ms.height as i32 - size.height as i32 - 8).max(mp.y + 8);
    let _ = w.set_position(PhysicalPosition::new(x, y));
}

fn main() {
    let start_hidden = std::env::args().any(|a| a == "--hidden");
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, argv, _| {
            // `ucb-desktop --open` from a desktop-environment shortcut opens the popup
            if argv.iter().any(|a| a == "--paste") {
                run_action(app, "paste");
            } else if argv.iter().any(|a| a == "--copy") {
                run_action(app, "copy");
            } else if argv.iter().any(|a| a == "--open") {
                show_popup(app);
            } else if let Some(w) = app.get_webview_window("main") {
                let _ = w.show();
                let _ = w.set_focus();
            }
        }))
        .plugin(tauri_plugin_global_shortcut::Builder::new().build())
        .plugin(tauri_plugin_autostart::init(tauri_plugin_autostart::MacosLauncher::LaunchAgent, Some(vec!["--hidden"])))
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            session_info, take_blob, read_file, write_text, write_image, write_files,
            received_path, save_chunk, save_to_downloads, hide_popup, set_hotkeys, set_tray,
            check_update, install_update, simulate_paste
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            let mut info = SessionInfo { hostname: hostname(), version: app.package_info().version.to_string(), ..Default::default() };
            platform::detect(&mut info);
            *app.state::<AppState>().session.lock().unwrap() = info;
            platform::start_watcher(handle.clone());
            let h2 = handle.clone();
            tauri::async_runtime::spawn(async move {
                let saved = saved_hotkeys(&h2);
                register_hotkeys(saved, h2).await;
            });

            let menu = build_menu(&handle, &TrayState { connected: false, paused: false, server: String::new(), recent: vec![] })?;
            TrayIconBuilder::with_id("main")
                .icon(app.default_window_icon().unwrap().clone())
                .tooltip("Universal Clipboard")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, ev| match ev.id().as_ref() {
                    "quit" => app.exit(0),
                    "open" | "server" => show_popup(app),
                    id => {
                        if id == "settings" || id == "devices" {
                            show_popup(app);
                        }
                        let _ = app.emit("tray", id.to_string());
                    }
                })
                .on_tray_icon_event(|tray, ev| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
                        show_popup(tray.app_handle());
                    }
                })
                .build(app)?;

            let w = app.get_webview_window("main").unwrap();
            let w2 = w.clone();
            w.on_window_event(move |e| {
                if let tauri::WindowEvent::CloseRequested { api, .. } = e {
                    api.prevent_close();
                    let _ = w2.hide();
                }
            });
            if std::env::args().any(|a| a == "--open") {
                show_popup(&handle);
            } else if !start_hidden {
                let _ = w.center();
                let _ = w.show();
            }
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running Universal Clipboard");
}

fn hostname() -> String {
    #[cfg(windows)]
    {
        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows PC".into())
    }
    #[cfg(not(windows))]
    {
        std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()).unwrap_or_else(|_| "Linux".into())
    }
}

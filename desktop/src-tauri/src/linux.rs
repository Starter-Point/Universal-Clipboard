// Linux: X11 (XFixes), Wayland with data-control (wl-paste --watch) and GNOME on Wayland
// (our GNOME Shell extension over a unix socket). Hotkeys: X11 grabs, the GlobalShortcuts
// portal on Wayland, or a desktop shortcut running `ucb-desktop --open`.
use crate::{on_clipboard_change, rgba_to_png, run_action, AppState, Captured, Hotkey, HotkeyResult, SessionInfo};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager};

static GNOME: Mutex<Option<UnixStream>> = Mutex::new(None);

fn wayland() -> bool {
    std::env::var("WAYLAND_DISPLAY").map(|v| !v.is_empty()).unwrap_or(false)
}

pub fn detect(info: &mut SessionInfo) {
    info.os = "linux";
    let gnome = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default().to_uppercase().contains("GNOME");
    if wayland() {
        info.session = if gnome { "gnome-wayland" } else { "wayland" }.into();
        info.watcher = "none".into(); // set by start_watcher once something works
        info.hotkeys = "portal".into();
    } else {
        info.session = "x11".into();
        info.watcher = "xfixes".into();
        info.hotkeys = "native".into();
    }
}

fn set_watcher(app: &AppHandle, w: &str) {
    app.state::<AppState>().session.lock().unwrap().watcher = w.into();
    let _ = app.emit("watcher", w.to_string());
}

pub fn start_watcher(app: AppHandle) {
    if !wayland() {
        let a = app.clone();
        std::thread::spawn(move || {
            if let Err(e) = x11_watch(&a) {
                eprintln!("x11 clipboard watcher stopped: {e}");
                set_watcher(&a, "none");
            }
        });
        return;
    }
    let a = app.clone();
    std::thread::spawn(move || gnome_socket(a));
    std::thread::spawn(move || data_control_watch(app));
}

// ---------- reading ----------

/// Password managers mark secrets with this target (KeePassXC, KDE, Bitwarden, 1Password on Linux).
const SECRET_HINTS: &[&str] = &["x-kde-passwordManagerHint"];

fn handle_change(app: &AppHandle) {
    let st = app.state::<AppState>();
    if st.suppressed() {
        return;
    }
    let targets = if wayland() { wl_targets() } else { x11_targets() };
    if let Some(t) = &targets {
        if t.iter().any(|x| SECRET_HINTS.contains(&x.as_str())) {
            return;
        }
    }
    let has = |pred: &dyn Fn(&str) -> bool| targets.as_ref().map(|t| t.iter().any(|x| pred(x))).unwrap_or(true);
    let files = has(&|m| m == "text/uri-list" || m == "x-special/gnome-copied-files");
    let image = has(&|m| m.starts_with("image/"));
    let cap = st
        .with_clipboard(|cb| {
            if files {
                if let Ok(f) = cb.get().file_list() {
                    if !f.is_empty() {
                        return Ok(Some(Captured::Files(f)));
                    }
                }
            }
            if image {
                if let Ok(img) = cb.get_image() {
                    return Ok(rgba_to_png(img.width, img.height, &img.bytes).map(Captured::Png));
                }
            }
            Ok(cb.get_text().ok().map(Captured::Text))
        })
        .ok()
        .flatten();
    on_clipboard_change(app, cap, None);
}

fn wl_targets() -> Option<Vec<String>> {
    let out = Command::new("wl-paste").arg("--list-types").output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect())
}

// ---------- X11 ----------

use x11rb::connection::Connection;
use x11rb::protocol::xfixes::{ConnectionExt as _, SelectionEventMask};
use x11rb::protocol::xproto::{AtomEnum, ConnectionExt as _, CreateWindowAux, WindowClass};
use x11rb::protocol::Event;

fn x11_window(conn: &impl Connection, screen: usize) -> Result<u32, Box<dyn std::error::Error>> {
    let root = conn.setup().roots[screen].root;
    let win = conn.generate_id()?;
    conn.create_window(0, win, root, 0, 0, 1, 1, 0, WindowClass::INPUT_ONLY, 0, &CreateWindowAux::new())?;
    Ok(win)
}

fn atom(conn: &impl Connection, name: &str) -> Result<u32, Box<dyn std::error::Error>> {
    Ok(conn.intern_atom(false, name.as_bytes())?.reply()?.atom)
}

fn x11_watch(app: &AppHandle) -> Result<(), Box<dyn std::error::Error>> {
    let (conn, screen) = x11rb::connect(None)?;
    let win = x11_window(&conn, screen)?;
    conn.xfixes_query_version(5, 0)?.reply()?;
    let clip = atom(&conn, "CLIPBOARD")?;
    conn.xfixes_select_selection_input(win, clip, SelectionEventMask::SET_SELECTION_OWNER)?;
    conn.flush()?;
    loop {
        if let Event::XfixesSelectionNotify(_) = conn.wait_for_event()? {
            std::thread::sleep(Duration::from_millis(60)); // let the new owner settle
            handle_change(app);
        }
    }
}

/// Ask the clipboard owner which formats (TARGETS) it offers.
fn x11_targets() -> Option<Vec<String>> {
    let (conn, screen) = x11rb::connect(None).ok()?;
    let win = x11_window(&conn, screen).ok()?;
    let (clip, targets, prop) = (atom(&conn, "CLIPBOARD").ok()?, atom(&conn, "TARGETS").ok()?, atom(&conn, "UCB_TARGETS").ok()?);
    conn.convert_selection(win, clip, targets, prop, x11rb::CURRENT_TIME).ok()?;
    conn.flush().ok()?;
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        match conn.poll_for_event().ok()? {
            Some(Event::SelectionNotify(e)) => {
                if e.property == x11rb::NONE {
                    return Some(vec![]);
                }
                break;
            }
            Some(_) => {}
            None if Instant::now() > deadline => return None,
            None => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    let reply = conn.get_property(true, win, prop, AtomEnum::ATOM, 0, 4096).ok()?.reply().ok()?;
    let cookies: Vec<_> = reply.value32()?.filter_map(|a| conn.get_atom_name(a).ok()).collect();
    Some(cookies.into_iter().filter_map(|c| c.reply().ok()).map(|r| String::from_utf8_lossy(&r.name).into_owned()).collect())
}

// ---------- Wayland data-control ----------

/// `wl-paste --watch` runs a command on every selection change; we only need the tick.
fn data_control_watch(app: AppHandle) {
    let started = Instant::now();
    let child = Command::new("wl-paste").args(["--watch", "echo", "x"]).stdout(Stdio::piped()).stderr(Stdio::null()).spawn();
    let Ok(mut child) = child else {
        eprintln!("wl-paste not found: install wl-clipboard");
        return;
    };
    let out = child.stdout.take().unwrap();
    let mut announced = false;
    for line in BufReader::new(out).lines() {
        if line.is_err() {
            break;
        }
        if !announced {
            announced = true;
            set_watcher(&app, "data-control");
        }
        if started.elapsed() < Duration::from_millis(700) {
            continue; // wl-paste fires once for the current content on start
        }
        handle_change(&app);
    }
    let _ = child.wait();
    // exits immediately on compositors without data-control (GNOME): the extension takes over
}

// ---------- GNOME Shell extension bridge ----------

fn socket_path() -> PathBuf {
    let dir = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(dir).join("ucb-desktop.sock")
}

fn gnome_socket(app: AppHandle) {
    let p = socket_path();
    let _ = std::fs::remove_file(&p);
    let Ok(listener) = UnixListener::bind(&p) else { return };
    for conn in listener.incoming().flatten() {
        let Ok(w) = conn.try_clone() else { continue };
        *GNOME.lock().unwrap() = Some(w);
        set_watcher(&app, "gnome-extension");
        for line in BufReader::new(conn).lines() {
            let Ok(line) = line else { break };
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
            if v["type"] != "clip" {
                continue;
            }
            if app.state::<AppState>().suppressed() {
                continue;
            }
            let mime = v["mime"].as_str().unwrap_or("");
            let Ok(data) = B64.decode(v["data"].as_str().unwrap_or("")) else { continue };
            let cap = if mime.starts_with("text/plain") {
                Some(Captured::Text(String::from_utf8_lossy(&data).into()))
            } else if mime == "image/png" {
                Some(Captured::Png(data))
            } else if mime == "x-special/gnome-copied-files" || mime == "text/uri-list" {
                Some(Captured::Files(String::from_utf8_lossy(&data).lines().filter_map(file_uri_to_path).collect()))
            } else {
                None
            };
            on_clipboard_change(&app, cap, None);
        }
        *GNOME.lock().unwrap() = None;
        set_watcher(&app, "none");
    }
}

fn file_uri_to_path(l: &str) -> Option<PathBuf> {
    let rest = l.trim().strip_prefix("file://")?;
    let rest = rest.find('/').map(|i| &rest[i..])?; // drop an optional host
    Some(PathBuf::from(crate::percent_decode(rest)))
}

fn path_to_uri(p: &PathBuf) -> String {
    let mut s = String::from("file://");
    for b in p.to_string_lossy().bytes() {
        if b.is_ascii_alphanumeric() || b"/-_.~".contains(&b) {
            s.push(b as char);
        } else {
            s.push_str(&format!("%{b:02X}"));
        }
    }
    s
}

/// On GNOME Wayland writes go through the extension, which owns the selection inside the shell.
fn gnome_set(mime: &str, data: &[u8]) -> Option<Result<(), String>> {
    gnome_message(serde_json::json!({"type": "set", "mime": mime, "data": B64.encode(data)}))
}

fn gnome_message(v: serde_json::Value) -> Option<Result<(), String>> {
    let mut g = GNOME.lock().unwrap();
    let s = g.as_mut()?;
    Some(s.write_all((v.to_string() + "\n").as_bytes()).map_err(|e| e.to_string()))
}

// ---------- writing ----------

pub fn write_text(_app: &AppHandle, st: &AppState, text: &str) -> Result<(), String> {
    if let Some(r) = gnome_set("text/plain;charset=utf-8", text.as_bytes()) {
        return r;
    }
    st.with_clipboard(|cb| cb.set_text(text).map_err(|e| e.to_string()))
}

pub fn write_png(_app: &AppHandle, st: &AppState, png: &[u8], rgba: arboard::ImageData<'static>) -> Result<(), String> {
    if let Some(r) = gnome_set("image/png", png) {
        return r;
    }
    st.with_clipboard(|cb| cb.set_image(rgba).map_err(|e| e.to_string()))
}

pub fn write_files(_app: &AppHandle, st: &AppState, paths: Vec<PathBuf>) -> Result<(), String> {
    let uris: Vec<String> = paths.iter().map(path_to_uri).collect();
    if let Some(r) = gnome_set("x-special/gnome-copied-files", format!("copy\n{}", uris.join("\n")).as_bytes()) {
        return r;
    }
    st.with_clipboard(|cb| cb.set().file_list(&paths).map_err(|e| e.to_string()))
}

// ---------- Wayland hotkeys via xdg-desktop-portal ----------

static PORTAL_TASK: Mutex<Option<tauri::async_runtime::JoinHandle<()>>> = Mutex::new(None);

/// "Ctrl+Alt+V" → "CTRL+ALT+v" (XDG shortcut trigger syntax).
fn xdg_trigger(k: &str) -> String {
    let parts: Vec<&str> = k.split('+').map(str::trim).collect();
    let (key, mods) = parts.split_last().unwrap_or((&"v", &[]));
    let mut out: Vec<String> = mods
        .iter()
        .map(|m| match m.to_ascii_lowercase().as_str() {
            "ctrl" | "control" => "CTRL".into(),
            "alt" => "ALT".into(),
            "shift" => "SHIFT".into(),
            "super" | "win" | "meta" | "logo" => "LOGO".into(),
            o => o.to_uppercase(),
        })
        .collect();
    out.push(key.to_lowercase());
    out.join("+")
}

pub async fn portal_hotkeys(app: &AppHandle, hotkeys: &[Hotkey]) -> Vec<HotkeyResult> {
    if let Some(t) = PORTAL_TASK.lock().unwrap().take() {
        t.abort();
    }
    match bind_portal(app.clone(), hotkeys).await {
        Ok(()) => hotkeys.iter().map(|k| HotkeyResult { keys: k.keys.clone(), ok: true, error: None }).collect(),
        Err(e) => {
            // no GlobalShortcuts portal here (Debian 12 GNOME, wlroots): fall back to a DE shortcut
            app.state::<AppState>().session.lock().unwrap().hotkeys = "command".into();
            hotkeys.iter().map(|k| HotkeyResult { keys: k.keys.clone(), ok: false, error: Some(e.clone()) }).collect()
        }
    }
}

async fn bind_portal(app: AppHandle, hotkeys: &[Hotkey]) -> Result<(), String> {
    use ashpd::desktop::global_shortcuts::{GlobalShortcuts, NewShortcut};
    use futures_util::StreamExt;
    let gs = GlobalShortcuts::new().await.map_err(|e| e.to_string())?;
    let session = gs.create_session().await.map_err(|e| e.to_string())?;
    let shortcuts: Vec<NewShortcut> = hotkeys
        .iter()
        .enumerate()
        .map(|(i, k)| {
            let what = match k.action.as_str() {
                "paste" => "Вставити останнє зі спільного буфера",
                "copy" => "Скопіювати виділене у спільний буфер",
                _ => "Відкрити Universal Clipboard",
            };
            NewShortcut::new(format!("{}-{i}", k.action), what).preferred_trigger(xdg_trigger(&k.keys).as_str())
        })
        .collect();
    gs.bind_shortcuts(&session, &shortcuts, None).await.map_err(|e| e.to_string())?.response().map_err(|e| e.to_string())?;
    let mut stream = gs.receive_activated().await.map_err(|e| e.to_string())?;
    let task = tauri::async_runtime::spawn(async move {
        let _keep = (&gs, &session);
        while let Some(ev) = stream.next().await {
            let action = ev.shortcut_id().split('-').next().unwrap_or("open").to_string();
            let action = action.as_str();
            run_action(&app, action);
        }
    });
    *PORTAL_TASK.lock().unwrap() = Some(task);
    Ok(())
}

// ---------- pressing Ctrl+V for "paste right away" ----------

/// Press Ctrl+<key> (v = paste, c = copy) in the focused window.
pub fn send_ctrl(key: char) -> Result<(), String> {
    // GNOME (Wayland): the extension presses the keys through Clutter's virtual keyboard
    if let Some(r) = gnome_message(serde_json::json!({"type": "keys", "key": key.to_string()})) {
        return r;
    }
    if wayland() {
        // wlroots/KDE: wtype (virtual-keyboard protocol). We cannot see the modifiers here,
        // so give the user a moment to release the hotkey.
        std::thread::sleep(Duration::from_millis(350));
        return match Command::new("wtype").args(["-M", "ctrl", &key.to_string(), "-m", "ctrl"]).status() {
            Ok(s) if s.success() => Ok(()),
            _ => Err("no-input-injection".into()), // the item is in the clipboard; the user presses Ctrl+V
        };
    }
    x11_send_ctrl(key).map_err(|e| e.to_string())
}

/// X11: wait for the hotkey's modifiers to be released, then fake Ctrl+<key> with XTest.
fn x11_send_ctrl(key: char) -> Result<(), Box<dyn std::error::Error>> {
    use x11rb::protocol::xproto::KeyButMask;
    use x11rb::protocol::xtest::ConnectionExt as _;
    use x11rb::wrapper::ConnectionExt as _;
    let (conn, screen) = x11rb::connect(None)?;
    let root = conn.setup().roots[screen].root;
    let mods = KeyButMask::CONTROL | KeyButMask::MOD1 | KeyButMask::MOD4 | KeyButMask::SHIFT;
    let start = Instant::now();
    while u16::from(conn.query_pointer(root)?.reply()?.mask) & u16::from(mods) != 0 && start.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(15));
    }
    let (min, max) = (conn.setup().min_keycode, conn.setup().max_keycode);
    let map = conn.get_keyboard_mapping(min, max - min + 1)?.reply()?;
    let per = map.keysyms_per_keycode as usize;
    let code = |sym: u32| map.keysyms.chunks(per).position(|c| c.contains(&sym)).map(|i| min + i as u8);
    let (ctrl, v) = (code(0xffe3).ok_or("no Control_L")?, code(key as u32).ok_or("no such key")?);
    for (kind, key) in [(2u8, ctrl), (2, v), (3, v), (3, ctrl)] {
        conn.xtest_fake_input(kind, key, x11rb::CURRENT_TIME, root, 0, 0, 0)?;
    }
    conn.flush()?;
    conn.sync()?;
    Ok(())
}

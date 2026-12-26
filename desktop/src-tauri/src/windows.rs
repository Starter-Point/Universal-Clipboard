// Windows: AddClipboardFormatListener (clipboard-win Monitor), CF_HDROP / images / text via arboard.
use crate::{on_clipboard_change, rgba_to_png, AppState, Captured, SessionInfo};
use std::path::PathBuf;
use tauri::{AppHandle, Manager};

pub fn detect(info: &mut SessionInfo) {
    info.os = "windows";
    info.session = "windows".into();
    info.watcher = "win32".into();
    info.hotkeys = "native".into();
}

/// Formats password managers (KeePass, 1Password, Bitwarden…) put next to secrets so that
/// clipboard history and sync tools skip them.
const SECRET_FORMATS: &[&str] = &["ExcludeClipboardContentFromMonitorProcessing", "Clipboard Viewer Ignore"];

fn is_secret() -> bool {
    SECRET_FORMATS
        .iter()
        .any(|f| clipboard_win::register_format(f).map(|id| clipboard_win::is_format_avail(id.get())).unwrap_or(false))
}

/// Executable name of the window that owns the clipboard, e.g. "keepass.exe".
fn source_app() -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::DataExchange::GetClipboardOwner;
    use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};
    use windows_sys::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId;
    unsafe {
        let hwnd = GetClipboardOwner();
        if hwnd.is_null() {
            return None;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(h);
        if ok == 0 {
            return None;
        }
        let path = String::from_utf16_lossy(&buf[..len as usize]);
        path.rsplit('\\').next().map(|s| s.to_string())
    }
}

pub fn start_watcher(app: AppHandle) {
    std::thread::spawn(move || {
        let Ok(mut monitor) = clipboard_win::Monitor::new() else {
            eprintln!("clipboard monitor unavailable");
            return;
        };
        while let Ok(changed) = monitor.recv() {
            if !changed {
                continue;
            }
            let st = app.state::<AppState>();
            if st.suppressed() || is_secret() {
                continue;
            }
            let source = source_app();
            std::thread::sleep(std::time::Duration::from_millis(50));
            let cap = st
                .with_clipboard(|cb| {
                    if let Ok(f) = cb.get().file_list() {
                        if !f.is_empty() {
                            return Ok(Some(Captured::Files(f)));
                        }
                    }
                    if let Ok(t) = cb.get_text() {
                        return Ok(Some(Captured::Text(t)));
                    }
                    if let Ok(img) = cb.get_image() {
                        return Ok(rgba_to_png(img.width, img.height, &img.bytes).map(Captured::Png));
                    }
                    Ok(None)
                })
                .ok()
                .flatten();
            on_clipboard_change(&app, cap, source);
        }
    });
}

pub fn write_text(_app: &AppHandle, st: &AppState, text: &str) -> Result<(), String> {
    st.with_clipboard(|cb| cb.set_text(text).map_err(|e| e.to_string()))
}

pub fn write_png(_app: &AppHandle, st: &AppState, _png: &[u8], rgba: arboard::ImageData<'static>) -> Result<(), String> {
    st.with_clipboard(|cb| cb.set_image(rgba).map_err(|e| e.to_string()))
}

pub fn write_files(_app: &AppHandle, st: &AppState, paths: Vec<PathBuf>) -> Result<(), String> {
    st.with_clipboard(|cb| cb.set().file_list(&paths).map_err(|e| e.to_string()))
}

/// Wait until the hotkey's modifiers are released (otherwise Ctrl+V would arrive as Ctrl+Alt+V),
/// then press Ctrl+<key> (V to paste, C to copy) with SendInput.
pub fn send_ctrl(key: char) -> Result<(), String> {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;
    let held = || unsafe { [VK_MENU, VK_CONTROL, VK_SHIFT, VK_LWIN, VK_RWIN].iter().any(|&k| GetAsyncKeyState(k as i32) as u16 & 0x8000 != 0) };
    let start = std::time::Instant::now();
    while held() && start.elapsed() < std::time::Duration::from_secs(2) {
        std::thread::sleep(std::time::Duration::from_millis(15));
    }
    std::thread::sleep(std::time::Duration::from_millis(30));
    let input = |vk: VIRTUAL_KEY, up: bool| INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 { ki: KEYBDINPUT { wVk: vk, wScan: 0, dwFlags: if up { KEYEVENTF_KEYUP } else { 0 }, time: 0, dwExtraInfo: 0 } },
    };
    let vk = if key == 'c' { VK_C } else { VK_V };
    let inputs = [input(VK_CONTROL, false), input(vk, false), input(vk, true), input(VK_CONTROL, true)];
    let sent = unsafe { SendInput(inputs.len() as u32, inputs.as_ptr(), std::mem::size_of::<INPUT>() as i32) };
    if sent as usize == inputs.len() { Ok(()) } else { Err("SendInput was blocked".into()) }
}

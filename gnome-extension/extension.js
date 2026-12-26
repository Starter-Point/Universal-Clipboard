// Universal Clipboard bridge for GNOME on Wayland.
// Mutter has no data-control protocol, so the app can't see clipboard changes in the background.
// This extension watches the clipboard inside the shell and talks to the app over a unix socket
// ($XDG_RUNTIME_DIR/ucb-desktop.sock): it sends {"type":"clip"} lines, receives {"type":"set"} lines.
import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Meta from 'gi://Meta';
import St from 'gi://St';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';

// first match wins: files, then images, then text
const PREFERRED = ['x-special/gnome-copied-files', 'text/uri-list', 'image/png', 'text/plain;charset=utf-8', 'text/plain', 'UTF8_STRING'];
const SECRET_HINT = 'x-kde-passwordManagerHint'; // password managers mark secrets with it

export default class UniversalClipboardExtension extends Extension {
    enable() {
        this._clip = St.Clipboard.get_default();
        this._selection = global.display.get_selection();
        this._ownerId = this._selection.connect('owner-changed', (_sel, type) => {
            if (type === Meta.SelectionType.SELECTION_CLIPBOARD)
                this._onChange();
        });
        this._connect();
    }

    disable() {
        if (this._ownerId)
            this._selection.disconnect(this._ownerId);
        if (this._timer)
            GLib.source_remove(this._timer);
        if (this._pasteTimer)
            GLib.source_remove(this._pasteTimer);
        this._pasteTimer = 0;
        this._vkbd = null;
        try { this._conn?.close(null); } catch {}
        this._ownerId = this._timer = 0;
        this._conn = this._in = this._out = this._clip = this._selection = null;
    }

    _connect() {
        if (this._conn || !this._clip)
            return;
        const path = GLib.build_filenamev([GLib.get_user_runtime_dir(), 'ucb-desktop.sock']);
        new Gio.SocketClient().connect_async(Gio.UnixSocketAddress.new(path), null, (client, res) => {
            try {
                this._conn = client.connect_finish(res);
            } catch {
                this._retry(); // app not running yet
                return;
            }
            this._out = this._conn.get_output_stream();
            this._in = new Gio.DataInputStream({base_stream: this._conn.get_input_stream()});
            this._readLine();
        });
    }

    _retry() {
        if (this._timer || !this._clip)
            return;
        this._timer = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 5, () => {
            this._timer = 0;
            this._connect();
            return GLib.SOURCE_REMOVE;
        });
    }

    _drop() {
        try { this._conn?.close(null); } catch {}
        this._conn = this._in = this._out = null;
        this._retry();
    }

    _readLine() {
        this._in.read_line_async(GLib.PRIORITY_DEFAULT, null, (stream, res) => {
            let line;
            try {
                [line] = stream.read_line_finish_utf8(res);
            } catch {
                this._drop();
                return;
            }
            if (line === null) {
                this._drop();
                return;
            }
            try {
                const msg = JSON.parse(line);
                if (msg.type === 'set')
                    this._clip.set_content(St.ClipboardType.CLIPBOARD, msg.mime, new GLib.Bytes(GLib.base64_decode(msg.data)));
                else if (msg.type === 'keys')
                    this._pressCtrl(msg.key === 'c' ? Clutter.KEY_c : Clutter.KEY_v);
            } catch (e) {
                console.warn(`universal-clipboard: bad message: ${e}`);
            }
            this._readLine();
        });
    }

    // Ctrl+Alt+V / Ctrl+Alt+C hotkeys: wait until the user lets go of Ctrl/Alt/Super, then press Ctrl+V / Ctrl+C.
    _pressCtrl(keyval) {
        const mods = Clutter.ModifierType.CONTROL_MASK | Clutter.ModifierType.MOD1_MASK |
            Clutter.ModifierType.SUPER_MASK | Clutter.ModifierType.MOD4_MASK | Clutter.ModifierType.SHIFT_MASK;
        const started = GLib.get_monotonic_time();
        if (this._pasteTimer)
            GLib.source_remove(this._pasteTimer);
        this._pasteTimer = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 20, () => {
            const [, , state] = global.get_pointer();
            if ((state & mods) && GLib.get_monotonic_time() - started < 2_000_000)
                return GLib.SOURCE_CONTINUE;
            this._pasteTimer = 0;
            this._vkbd ??= Clutter.get_default_backend().get_default_seat()
                .create_virtual_device(Clutter.InputDeviceType.KEYBOARD_DEVICE);
            const t = GLib.get_monotonic_time();
            this._vkbd.notify_keyval(t, Clutter.KEY_Control_L, Clutter.KeyState.PRESSED);
            this._vkbd.notify_keyval(t + 1, keyval, Clutter.KeyState.PRESSED);
            this._vkbd.notify_keyval(t + 2, keyval, Clutter.KeyState.RELEASED);
            this._vkbd.notify_keyval(t + 3, Clutter.KEY_Control_L, Clutter.KeyState.RELEASED);
            return GLib.SOURCE_REMOVE;
        });
    }

    _onChange() {
        if (!this._out)
            return;
        const mimes = this._clip.get_mimetypes(St.ClipboardType.CLIPBOARD);
        if (mimes.includes(SECRET_HINT))
            return;
        const mime = PREFERRED.find(m => mimes.includes(m));
        if (!mime)
            return;
        this._clip.get_content(St.ClipboardType.CLIPBOARD, mime, (_c, bytes) => {
            const data = bytes?.get_data();
            if (!data?.length || !this._out)
                return;
            const msg = JSON.stringify({
                type: 'clip',
                mime: mime === 'UTF8_STRING' ? 'text/plain' : mime,
                data: GLib.base64_encode(data),
            });
            this._out.write_all_async(new TextEncoder().encode(`${msg}\n`), GLib.PRIORITY_DEFAULT, null, (s, r) => {
                try { s.write_all_finish(r); } catch { this._drop(); }
            });
        });
    }
}

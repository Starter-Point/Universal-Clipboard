#!/bin/sh
# Desktop client on X11 (Xvfb) against a fresh server: pairing, capture of text/image/file,
# Ctrl+Alt+V paste-latest, Super+Alt+V popup + pick, echo suppression, autostart entry.
# Needs a release build in the ucb-target volume (tools/build-desktop.sh linux). Screenshots → $1.
set -e
OUT=$(realpath "${1:-./shots}"); mkdir -p "$OUT"
cd "$(dirname "$0")/.."
docker build -q -t ucb-server:dev . >/dev/null
docker rm -f ucb-dx-srv ucb-dx >/dev/null 2>&1 || true
docker run -d --name ucb-dx-srv ucb-server:dev >/dev/null
trap 'docker rm -f ucb-dx ucb-dx-srv >/dev/null' EXIT
docker run -d --name ucb-dx --network container:ucb-dx-srv -v ucb-target:/target:ro -v "$PWD/tests":/t:ro -v "$OUT":/out \
  -e HOME=/home/u -e DISPLAY=:99 ucb-desktop-build sleep infinity >/dev/null
docker exec ucb-dx sh -ec '
  mkdir -p /home/u; F="node /t/fake-device.mjs http://localhost:8080"
  $F register >/dev/null; $F add "Привіт з пристрою A" >/dev/null; CODE=$($F pair)
  (Xvfb :99 -screen 0 1280x800x24 >/dev/null 2>&1 &); sleep 2
  (dbus-launch --exit-with-session /target/release/ucb-desktop >/tmp/app.log 2>&1 &); sleep 8
  W=$(xdotool search --name "Universal Clipboard" | head -1); xdotool windowmove $W 430 110; sleep 0.5
  xdotool mousemove 570 280 click 1 type --delay 15 "http://localhost:8080"
  xdotool mousemove 640 328 click 1; sleep 0.3
  xdotool mousemove 640 402 click 1 type --delay 15 "$CODE"
  xdotool mousemove 640 470 click 1 key ctrl+a type --delay 15 "Debian X11"
  xdotool mousemove 640 571 click 1; sleep 5
  import -window root /out/desktop-x11-main.png
  printf "X11 text" | xclip -selection clipboard; sleep 3
  convert -size 90x60 gradient:orange-purple /tmp/p.png; xclip -selection clipboard -t image/png -i /tmp/p.png; sleep 3
  head -c 150000 /dev/urandom > /tmp/f.bin; printf "file:///tmp/f.bin\n" | xclip -selection clipboard -t text/uri-list; sleep 4
  $F list > /tmp/l1
  grep -q "^text	Debian X11	X11 text" /tmp/l1 && grep -q "^image	Debian X11	(image) .*png=true" /tmp/l1 && grep -q "^file	Debian X11	f.bin \[150000 bytes\]" /tmp/l1 || { cat /tmp/l1; echo "FAIL capture"; exit 1; }
  # Ctrl+Alt+V: the newest item is pasted straight into the focused field
  $F add "Вставлено одразу" >/dev/null; sleep 2
  xdotool key Escape; sleep 0.5
  printf "%s\n" "import tkinter as tk" "r = tk.Tk(); r.title(\"Target\"); r.geometry(\"500x80+700+600\")" \
    "e = tk.Entry(r, width=50); e.pack(pady=20); e.focus_force()" \
    "def d(): open(\"/tmp/entry.txt\", \"w\").write(e.get()); r.after(300, d)" "d(); r.mainloop()" > /tmp/entry.py
  if python3 -c "import tkinter" 2>/dev/null; then
    (python3 /tmp/entry.py &); sleep 2; xdotool mousemove 900 640 click 1; sleep 0.5
    xdotool key ctrl+alt+v; sleep 3
    [ "$(cat /tmp/entry.txt)" = "Вставлено одразу" ] || { import -window root /out/fail-paste.png; echo "FAIL ctrl+alt+v paste: [$(cat /tmp/entry.txt)] clipboard=[$(xclip -selection clipboard -o)]"; exit 1; }
    pkill -x python3 || true
  else
    xdotool key ctrl+alt+v; sleep 3
  fi
  [ "$(xclip -selection clipboard -o)" = "Вставлено одразу" ] || { echo "FAIL ctrl+alt+v clipboard"; exit 1; }
  # Super+Alt+V: the history window; Enter puts the selected item into the clipboard
  $F add "Пункт для вставки" >/dev/null; sleep 2
  xdotool mousemove 200 150 key super+alt+v; sleep 2
  # Xvfb has no window manager to hand focus back after the Tk window closed
  xdotool search --onlyvisible --name "Universal Clipboard" windowfocus; sleep 0.3
  import -window root /out/desktop-x11-popup.png
  xdotool key Return; sleep 2
  [ "$(xclip -selection clipboard -o)" = "Пункт для вставки" ] || { echo "FAIL pick"; exit 1; }
  sleep 2; $F list | head -1 | grep -q "Device A" || { echo "FAIL echo was re-uploaded"; exit 1; }
  ls ~/.config/autostart/*.desktop >/dev/null || { echo "FAIL autostart entry"; exit 1; }
  echo "DESKTOP X11 OK"'

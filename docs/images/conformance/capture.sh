#!/usr/bin/env bash
# Copyright 2026 Known Systems AI, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Regenerate run.png, report.png and tui.gif beside this script from a live
# run against the compose stack, which make up must already have started.
#
# Usage: docs/images/conformance/capture.sh, from the repository root, with
# the DNSID_PORT and DNSID_DNS_PORT make up was given.
#
# It opens a kitty window on the X display, types into it through kitty's
# remote control and captures it with ImageMagick; report.png is the
# dnsid-markdown report rendered by gh api markdown and google-chrome. Needs
# kitty, ImageMagick, google-chrome and an authenticated gh.

set -euo pipefail

DNSID_PORT="${DNSID_PORT:-8080}"
DNSID_DNS_PORT="${DNSID_DNS_PORT:-15353}"
BASE_URL="http://localhost:$DNSID_PORT"
RESOLVER="127.0.0.1:$DNSID_DNS_PORT"
OUT="$(cd "$(dirname "$0")" && pwd)"
COLS=150
ROWS=40
SOCK="unix:@dnsid-conformance-capture-$$"
WORK="$(mktemp -d)"
trap 'kitty @ --to "$SOCK" close-window >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT

go build -o "$WORK/dnsid-conformance" ./cmd/dnsid-conformance

KITTY_DISABLE_WAYLAND=1 kitty --listen-on "$SOCK" -o allow_remote_control=yes \
  -o font_size=9 -o window_padding_width=0 -o cursor_blink_interval=0 \
  -o confirm_os_window_close=0 bash --norc --noprofile >/dev/null 2>&1 &
for _ in $(seq 1 50); do kitty @ --to "$SOCK" ls >/dev/null 2>&1 && break; sleep 0.2; done

k() { kitty @ --to "$SOCK" "$@"; }
type_line() { k send-text -- "$1"$'\r'; }
wait_for() {
  for _ in $(seq 1 300); do k get-text | grep -q -- "$1" && return; sleep 0.2; done
  echo "timed out waiting for: $1" >&2
  exit 1
}

# The window manager decides the window's size, so the pty is set to
# COLS x ROWS and each capture is cropped to that many cells.
read -r WID WCOLS WROWS < <(k ls | python3 -c 'import json,sys; o=json.load(sys.stdin)[0]; w=o["tabs"][0]["windows"][0]; print(o["platform_window_id"], w["columns"], w["lines"])')
if [ "$WCOLS" -lt "$COLS" ] || [ "$WROWS" -lt "$ROWS" ]; then
  echo "the kitty window is ${WCOLS}x${WROWS} cells, want at least ${COLS}x${ROWS}" >&2
  exit 1
fi
import -window "$WID" "$WORK/probe.png"
read -r WPX HPX < <(identify -format '%w %h\n' "$WORK/probe.png")
CROP="$((COLS * WPX / WCOLS))x$((ROWS * HPX / WROWS))+0+0"
shot() { import -window "$WID" -crop "$CROP" +repage "$1"; }

type_line "stty rows $ROWS cols $COLS; export PATH=$WORK:\$PATH PS1='\$ '; cd $WORK; clear"
sleep 0.5

# run.png: the default report of the spec and tlog-write suites.
type_line "dnsid-conformance --base-url $BASE_URL --resolver $RESOLVER --format dnsid-pretty,dnsid-markdown:report.md spec tlog-write"
wait_for ' passed, '
sleep 0.3
shot "$WORK/run.png"
convert "$WORK/run.png" -trim -bordercolor black -border 8 "$OUT/run.png"

# report.png: the same run's dnsid-markdown report, rendered by GitHub's Markdown API.
{
  echo '<!doctype html><meta charset="utf-8"><style>'
  echo 'body{font:14px -apple-system,"Segoe UI",Helvetica,Arial,sans-serif;color:#1f2328;margin:16px;width:880px}'
  echo 'table{border-collapse:collapse;margin:0 0 16px}th,td{border:1px solid #d1d9e0;padding:4px 10px;text-align:left}'
  echo 'tr:nth-child(2n){background:#f6f8fa}h1{font-size:22px;border-bottom:1px solid #d1d9e0;padding-bottom:6px}h2{font-size:18px}'
  echo '</style>'
  gh api markdown -f mode=gfm -f text="$(cat "$WORK/report.md")"
} >"$WORK/report.html"
google-chrome --headless=new --hide-scrollbars --window-size=912,2000 \
  --screenshot="$WORK/report-full.png" "file://$WORK/report.html" >/dev/null 2>&1
convert "$WORK/report-full.png" -trim -bordercolor white -border 16 "$OUT/report.png"

# tui.gif: one scenario stepped through, each frame held for its delay in hundredths of a second.
frames=()
frame() {
  sleep "${2:-1}"
  local f="$WORK/frame-${#frames[@]}.png"
  shot "$f"
  frames+=(-delay "$1" "$f")
}
type_line 'clear'
k send-text -- "dnsid-conformance --base-url $BASE_URL --resolver $RESOLVER --tags=@sign-record --tui core"
frame 150 0.5
k send-key enter
wait_for 'paused before'
frame 200
k send-key n
frame 100
k send-key n
frame 150
k send-key k
frame 300 0.5
k send-key f
k send-key n
frame 150
k send-key n
frame 150
k send-key right
frame 350 0.5
k send-key right
frame 200 0.5
k send-key R
frame 300
k send-key n
frame 200
k send-key n
frame 400
k send-key q
convert -loop 0 "${frames[@]}" -layers Optimize "$OUT/tui.gif"

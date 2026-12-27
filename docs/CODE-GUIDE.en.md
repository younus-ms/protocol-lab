# Code guide — Protocol Lab

This guide walks the files in the order they are actually read. The goal: you can change any station,
or add a new one, without touching the rest.

## The idea in two lines

Each station is its own file that calls `LAB.define({...})` to register itself. The engine
(`core-01-base.js`) builds the page, hands the station an `api` object for the message, the stage and
the controls, then calls `init(api)`. No framework, no libraries: plain JavaScript plus Canvas 2D.

## File order

| File | Role |
|---|---|
| `template.html` | Page skeleton with three build placeholders |
| `styles.css` | All styling: dark theme, grid, RTL/LTR, field table, log |
| `core-01-base.js` | Language, routing, chrome, controls, metrics, the `api` object |
| `core-02-wire.js` | The message view: hex, bit rows, field table, and text messages |
| `core-03-stage.js` | State machine, sequence diagram, log, chart, table |
| `core-04-fields.js` | Shared field templates (TCP, IPv4, UDP, IPv6, Ethernet) |
| `core-05-build.js` | Byte-level message builders with real checksums |
| `core-06-fieldmap.js` | Header map (a bar proportional to each field) and flag chips |
| `stations/station-NNN-*.js` | One file per station |
| `build.mjs` | Concatenates everything into `Protocol-Lab.html` and regenerates `README.md` |

## 1) template.html

One page with `<style>/*{{STYLES}}*/</style>`, `<script>/*{{CORE}}*/</script>` and
`<script>/*{{STATIONS}}*/</script>`. The build replaces all three. There are no external links at
all — no web fonts, no libraries — which is why the file opens offline from a USB stick.

## 2) core-01-base.js — the base

- **`LAB.define(s)`** appends a station. Screen order comes from `s.num`, not load order.
- **Language**: `LAB.lang` comes from `?lang=ar|en`, then `localStorage`, then Arabic.
  `LAB.pick({ar,en})` selects text, `LAB.t(ar,en)` picks inline, `LAB.fmt(v,d)` formats numbers.
- **`render()`** reads `#/s7`, builds either the home page or the station, sets `dir`, and wires the
  language and navigation buttons. Any hash change re-runs it.
- **`stationHTML(num)`** is the fixed skeleton: eyebrow, title, fact, the message column (wire, stage,
  extra, log), the controls column, the takeaway, the source line and the nav row.
- **`initStation(num)`** builds `api` and calls `s.init(api)`. An error inside one station is shown in
  place (with the message) and does not take down the app.
- **`api`**: `card(slot, title, tag)` returns a card body, `metric({label,unit})`,
  `ui.slider/segmented/toggle/button/actions/kv`, `setTakeaway(html)`, `anim(fn)`, `stopAnim()`,
  `onCleanup(fn)`, plus `t/pick/fmt/hx/bin/bytes` helpers.
- **`?play=N`** runs the first N scenario steps automatically — for screenshots and review.

## 3) core-02-wire.js — the message view

- **`LAB.wire(host, spec)`**: `spec` carries `bytes` (array or hex string), `fields` and `bitWords`.
  Each field is `{key, name:{ar,en}, bit, bits, meaning:{ar,en}, rfc}`. Bit 0 is the most significant
  bit of the first byte, as in RFC diagrams. The widget draws a colour-coded hex dump, bit rows for
  the first `bitWords` words, a field table, and a detail panel for the selected field. It returns
  `{set(spec), select(key), fields}`.
- **`LAB.textmsg(host, spec)`**: for text protocols (HTTP, SMTP, SIP…): lines, and any line with a
  colon is coloured as name/value.

## 4) core-03-stage.js — the stages

- **`LAB.stage(host, {height, onDraw})`**: a canvas sized to devicePixelRatio and watched by a
  ResizeObserver. Returns `{ctx, w, h, redraw}`.
- **`LAB.fsm(host, {states, edges, current, height})`**: a state machine. Each state is
  `{id, label, x, y, note}` (x and y are fractions), each edge `{from, to, label, dashed}`.
  `set(stateId, from)` moves the state and animates a dot along the edge.
- **`LAB.seq(host, {peers, rows})`**: a sequence diagram; `add(row)` appends a message, `clear()` empties.
- **`LAB.log(host)`**: `add(text, tone, time)` with tones send/recv/state/timer/warn.
- **`LAB.chart(host, {series, yMax, yMin, xLabel})`**: a line chart; `set({series, yMax})`.
- **`LAB.table(host, {cols, rows})`**: a table; `set(rows)`.

## 5) core-04 / core-05 — fields and builders

- **`LAB.f.tcp()` / `ipv4()` / `udp()` / `ipv6()` / `eth()`** are field templates with bit positions,
  meanings and RFC sections. A station calls them and supplies the bytes.
- **`LAB.buildTcp(o)` / `buildUdp` / `buildIpv4` / `buildEth`** assemble the header byte by byte,
  set the data offset, pad the options, and compute the checksum over the pseudo-header.
  **`LAB.onesSum`** is the real algorithm.
- **`LAB.tcpOpts`**: `mss`, `sackPermitted`, `windowScale`, `timestamp`, `sack`, each in its RFC layout.

## 6) Adding a station

1. Create `stations/station-011-udp.js` in this shape:
   ```js
   LAB.define({
     num: 11, id: 'udp', category: 'transport',
     title: { ar: '...', en: '...' }, subtitle: { ar: '...', en: '...' },
     card: { ar: '...', en: '...' }, fact: { ar: '...', en: '...' },
     tryThis: { ar: '...', en: '...' },
     rfcLabel: 'RFC 768', sourceLabel: 'RFC 768', sourceUrl: 'https://www.rfc-editor.org/rfc/rfc768.html',
     init: function (api) {
       var body = api.card('wire', { ar: 'الرسالة', en: 'The message' }, 'RFC 768');
       var wire = LAB.wire(body, { bytes: [], fields: [], bitWords: 1 });
       // ... controls, model, update
     }
   });
   ```
2. `node build.mjs` — it merges the station into the single file and refreshes the README table.
3. Add a section to `SOURCES.md`: RFC number, section, and anything simplified.
4. Check it at `Protocol-Lab.html?lang=ar#/s11` and exercise every button and every state.

## 7) Rules to keep

- **No network, no libraries.** Everything stays plain JavaScript.
- **Every number from the RFC.** Any field, timer or transition is written with its section number,
  and every simplification is recorded in `SOURCES.md`.
- **LTR for numbers.** Bytes, values and hex are always `direction:ltr` with
  `unicode-bidi:isolate`, even inside the Arabic interface.
- **Clean up.** Any timer or observer is registered with `api.onCleanup` or stopped by
  `api.stopAnim`, otherwise it keeps running in the background after you leave the station.

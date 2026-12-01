# Tessera console

The front-end for Tessera: a landing page, a console built for a 320x568
iPhone 5, and the installer and probe pages it hands off to. No build step, no
external assets, no telemetry.

## Files

- `landing.html`: the public entry point with the 32-hex access key.
- `index.html`: the console. Self-contained: styles inline, no `app.js`.
- `app.js`: used by `landing.html` only.
- `style.css`, `logo.svg`: shared, relative paths so both `/` and `/b/<token>/`
  work and local previews do too.

## Console

- Terminal with a command line: `help`, `status`, `plan`, `run`, `check`,
  `clear`, `retry`.
- The hold button: a hold-to-confirm sheet, then a handoff to `run.html`.
- Device gate: anything that is not an iPhone on exactly iOS 10.3.3 gets an
  "Unsupported device" label and nothing runs.
- State: `check` opens `probe.html` in a new tab, which reports through the
  Worker; the console shows `Jailbroken` when the report says so, and remembers
  it in `localStorage`. The probe is a separate tab on purpose: Safari runs
  same-origin iframes on the page's own JS thread, so an in-page probe freezes
  the console while the exploit spins.
- Options: scanlines, sound (off by default), verbose boot, plan-only. Stored
  in `localStorage`; they do not change the payload.

## Routes

`bootstrap/worker/index.js`:

- `/` and `/index.html` to `file:index.html`
- `/<asset>` and `/assets/<asset>` to `file:<asset>` (style.css, app.js, logo.svg)
- any other root-level name to `file:<name>` or `deb:<name>`, without the key
- `/b/<token>/` to the console, and `/b/<token>/beacon/<id>`, `/b/<token>/status/<id>`
  for the probe (token-gated)
- `/log?d=...` and `/marks` for the public state channel used by the console

KV keys to upload: the site files, `file:run.html`, `file:probe.html`,
`file:probe.dylib`, `file:probe.js`, `file:v0rtex.dylib`, `file:v0map.js`,
`file:__stage0.tar`, `file:__procyon.tar`, and `deb:*` for the seven debs.

## Preview

`python3 -m http.server` in this folder, then open `/index.html` and
`/landing.html`. The phone fit was checked at 320x568, 375x667 and 1440x900:
no horizontal overflow, no scroll at 320, no console errors.

# Tessera console

Static front-end for the private Tessera bootstrap. No build step, no external
assets, no telemetry. Built to fit a 320x568 iPhone 5 without scrolling; the
same files form a wider instrument at >= 900px.

- `landing.html` — public gate at `/`. 32-hex access key, no token in source.
- `index.html` — private console at `/b/<token>/`.
- `style.css`, `app.js`, `logo.svg` — shared, relative paths so both `/` and
  `/b/<token>/` work and local previews do too.

## Console

- Terminal: boot readout, a real command line (`help`, `status`, `plan`,
  `run`, `clear`, `retry`), and a desktop-only install/payload/notes/device readout.
- Jailbreak key: opens a hold-to-confirm sheet, then hands off to `run.html`
  in the same directory.
- Options: scanlines, sound (off by default, opt-in), verbose boot, plan-only.
  Stored in `localStorage`; they never change the payload.
- Plan sheet: the six packages, stage0, Cydia removal, procyon, SHA-256.
- Recovery: retry, copy `retry.sh` command, Esc closes sheets.

## Serving

Worker routes (`bootstrap/worker/index.js`):

- `/` → `file:landing.html`
- `/<asset>` and `/assets/<asset>` → `file:<asset>` (style.css, app.js, logo.svg only)
- `/b/<token>/` → `file:index.html`
- `/b/<token>/<name>` → `file:<name>` or `deb:<name>` (token-gated)
- `/b/<token>/beacon|status/...` → existing KV status endpoints

KV keys to upload: `file:landing.html`, `file:index.html`, `file:style.css`,
`file:app.js`, `file:logo.svg`, plus the existing `file:run.html`,
`file:cve7117.js`, `file:v0rtex.dylib`, `file:__stage0.tar`, `deb:*`.

Deploy: `bootstrap/worker/deploy-worker.sh` (wrangler logged in, token in
`bootstrap/.token`).

## Preview

`python3 -m http.server` in this folder; open `/index.html` and
`/landing.html`. The phone fit was checked in Chromium at 320x568, 375x667,
and 1440x900: no horizontal overflow, no scroll at 320, no console errors.

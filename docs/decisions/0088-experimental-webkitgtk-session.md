---
status: proposed
date: 2026-12-11
---

# ADR 0088 — Experimental WebKitGTK session on Linux

## Context

A WebKitGTK view offers another way to run the signed-in page. Its memory and Teams compatibility need testing with a work account. The managed browser has its own idle shutdown policy (ADR 0059).

## Decision

Build the host with the optional `webkitgtk` feature. `TEAMS_WEBKITGTK=1` selects it for a work account in its home organization. The app launches GTK in a child process with private pipes, so GTK has its own main loop. The existing session transport drives the host. A failure to start the host uses the configured browser.

The host runs session scripts only on the exact Teams work origins. It keeps a private, persistent profile under the account data directory. Sign-out removes that profile. The cookie adapter can extend the lifetime of the existing MSAL cache key. The sign-in window hides when Microsoft returns it to Teams. The page keeps running in the background while Rusty Teams finishes signing in.

Once the native session is online, the hidden view parks on `robots.txt` on its current Teams origin after at least 60 seconds. The back-forward cache is disabled so parking can discard the web app while keeping its session storage reachable. In-flight page commands and tab holds delay parking. If a token needs the full page, the session wakes the view on the same origin. The page-based realtime fallback (`TEAMS_PAGE_TROUTER`) keeps its page loaded.

## Try it

Install GTK 4.10 or later and the development files for WebKitGTK 6.0 (on Arch, `gtk4` and `webkitgtk-6.0`). Close other instances of Rusty Teams before starting the feature build.

```sh
cargo build --release -p app --features webkitgtk
TEAMS_WEBKITGTK=1 ./target/release/teams
```

Sign in to this profile on first use. Launch without `TEAMS_WEBKITGTK` to return to the configured browser and its profile. Personal accounts, sessions that start on a guest organization, and explicit `--endpoint` and `--database` sessions follow the existing browser selection. To sign in to a guest organization, use the configured browser.

This experiment does not implement Chromium's Linux identity-broker integration or automatic recovery after a WebKit renderer crash. Use the configured browser for device-bound sign-in or if a tenant rejects the WebKit user agent. Evaluate resource usage with the same account, browser state, chat and idle interval. Live token renewal needs separate verification.

Run the local test for JavaScript, page events and persistence with `xvfb-run -a cargo t --features app/webkitgtk local_webkit_session -- --ignored`.

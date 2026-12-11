use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::future::Future;
use std::io::{BufRead, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

use futures_util::future::{Either, select};
use gtk::glib;
use serde_json::{Value, json};
use session::msal_key::MSAL_KEY_COOKIE as MSAL_KEY;
use session::{App, is_login_url};
use url::Url;
use webkit6::prelude::*;
use webkit6::{
    CookiePersistentStorage, LoadEvent, NavigationPolicyDecision, NetworkSession,
    PolicyDecisionType, UserContentInjectedFrames::TopFrame, UserContentManager, UserScript,
    UserScriptInjectionTime::Start, WebView, soup,
};

use crate::{Reply, Request, SignInPhase};

const WORLD: &str = "rusty-teams";
const MESSAGE: &str = "rustyTeamsBinding";
const PARK_PATH: &str = "/robots.txt";
const PARK_DELAY: Duration = Duration::from_secs(60);
const PARK_POLL: Duration = Duration::from_secs(15);
const RELAY: &str = r#"
    window.addEventListener('rustyTeamsBinding', event => {
        if (typeof event.detail === 'string') {
            window.webkit.messageHandlers.rustyTeamsBinding.postMessage(event.detail);
        }
    });
"#;

type HostResult<T> = Result<T, String>;

struct Host {
    view: WebView,
    window: gtk::Window,
    manager: UserContentManager,
    network: NetworkSession,
    main_loop: glib::MainLoop,
    sites: Sites,
    committed: Cell<bool>,
    signing_in: Cell<bool>,
    parking_since: Cell<Option<Instant>>,
    park_origin: RefCell<Option<String>>,
    holds: Cell<u64>,
    in_flight: Cell<usize>,
    next_script: Cell<u64>,
    scripts: RefCell<HashMap<String, UserScript>>,
    bindings: RefCell<HashMap<String, UserScript>>,
}

#[derive(Clone, Copy)]
struct Sites {
    start: &'static str,
    origins: &'static [&'static str],
    is_login: fn(&str) -> bool,
}

impl Sites {
    fn allows(self, uri: &str) -> bool {
        self.trusted_origin(uri).is_some()
    }

    fn trusted_origin(self, uri: &str) -> Option<String> {
        let url = Url::parse(uri).ok()?;
        if !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return None;
        }
        let origin = url.origin().ascii_serialization();
        self.origins.contains(&origin.as_str()).then_some(origin)
    }

    fn patterns(self) -> Vec<String> {
        self.origins
            .iter()
            .filter_map(|origin| Url::parse(origin).ok())
            .filter_map(|url| Some(format!("{}://{}/*", url.scheme(), url.host_str()?)))
            .collect()
    }

    fn guard(self) -> String {
        let outside = self
            .origins
            .iter()
            .map(|origin| format!("window.location.origin !== {}", json!(origin)))
            .collect::<Vec<_>>()
            .join(" && ");
        format!("if ({outside}) throw new Error('Teams page is unavailable');")
    }
}

/// Runs in the application's child process so GTK owns its own main loop.
pub fn run_host(profile: &Path) -> HostResult<()> {
    run(
        profile,
        Sites {
            start: App::Teams.start_url(false),
            origins: App::Teams.origins(),
            is_login: is_login_url,
        },
    )
}

fn run(profile: &Path, sites: Sites) -> HostResult<()> {
    let host = Host::new(profile, sites)?;
    let main_loop = host.main_loop.clone();
    let (sender, mut requests) = tokio::sync::mpsc::channel::<Request>(32);
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            let Ok(request) = serde_json::from_str(&line) else {
                break;
            };
            if sender.blocking_send(request).is_err() {
                break;
            }
        }
    });
    glib::MainContext::default().spawn_local(async move {
        while let Some(request) = requests.recv().await {
            let host = host.clone();
            if request.method == "Host.stop" {
                answer(request.id, Ok(Value::Null));
                break;
            }
            if request.method == "Host.holds" {
                host.update_holds(request.params.as_u64().unwrap_or_default());
                continue;
            }
            let page_command = !request.method.starts_with("Host.");
            if page_command {
                host.in_flight.set(host.in_flight.get() + 1);
            }
            glib::spawn_future_local(async move {
                let result = host.handle(&request.method, &request.params).await;
                if page_command {
                    host.in_flight.set(host.in_flight.get() - 1);
                }
                answer(request.id, result);
            });
        }
        host.window.destroy();
        host.main_loop.quit();
    });
    main_loop.run();
    Ok(())
}

impl Host {
    fn new(profile: &Path, sites: Sites) -> HostResult<Rc<Self>> {
        gtk::init().map_err(|error| error.to_string())?;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(profile)
            .map_err(|error| error.to_string())?;
        let data = profile.join("data");
        let cache = profile.join("cache");
        for directory in [&data, &cache] {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(directory)
                .map_err(|error| error.to_string())?;
        }
        let cookie_path = data.join("cookies.sqlite");
        let data = data.to_str().ok_or("Profile path is not UTF-8")?;
        let cache = cache.to_str().ok_or("Profile path is not UTF-8")?;
        let network = NetworkSession::new(Some(data), Some(cache));
        let cookies = network
            .cookie_manager()
            .ok_or("WebKitGTK cookie store unavailable")?;
        cookies.set_persistent_storage(
            cookie_path.to_str().ok_or("Profile path is not UTF-8")?,
            CookiePersistentStorage::Sqlite,
        );
        let manager = UserContentManager::new();
        if !manager.register_script_message_handler(MESSAGE, Some(WORLD)) {
            return Err("Could not register the WebKitGTK page bridge".into());
        }
        let patterns = sites.patterns();
        let allowed: Vec<&str> = patterns.iter().map(String::as_str).collect();
        let relay = format!("{}\n{RELAY}", sites.guard());
        manager.add_script(&UserScript::for_world(
            &relay,
            TopFrame,
            Start,
            WORLD,
            &allowed,
            &[],
        ));
        let view = WebView::builder()
            .network_session(&network)
            .user_content_manager(&manager)
            .build();
        if let Some(settings) = webkit6::prelude::WebViewExt::settings(&view) {
            // A parked document must not keep the previous Teams app alive in the back-forward cache.
            settings.set_enable_page_cache(false);
        }
        let window = gtk::Window::builder()
            .title("Rusty Teams sign-in")
            .default_width(960)
            .default_height(720)
            .child(&view)
            .build();
        let main_loop = glib::MainLoop::new(None, false);
        let host = Rc::new(Host {
            view,
            window,
            manager,
            network,
            main_loop: main_loop.clone(),
            sites,
            committed: Cell::new(false),
            signing_in: Cell::new(false),
            parking_since: Cell::new(None),
            park_origin: RefCell::default(),
            holds: Cell::new(0),
            in_flight: Cell::new(0),
            next_script: Cell::new(0),
            scripts: RefCell::default(),
            bindings: RefCell::default(),
        });
        host.connect();
        host.view.load_uri(sites.start);
        Ok(host)
    }

    fn connect(self: &Rc<Self>) {
        self.window.connect_close_request(|window| {
            window.set_visible(false);
            glib::Propagation::Stop
        });
        let host = Rc::downgrade(self);
        self.view.connect_uri_notify(move |view| {
            let Some(host) = host.upgrade() else { return };
            let Some(uri) = view.uri() else { return };
            let hostname = Url::parse(&uri)
                .ok()
                .and_then(|url| url.host_str().map(str::to_owned));
            if let Some(hostname) = hostname {
                host.window
                    .set_title(Some(&format!("Rusty Teams sign-in — {hostname}")));
            }
            if (host.sites.is_login)(&uri) {
                host.window.present();
                if !host.signing_in.replace(true) {
                    host.parking_since.set(None);
                    write(&Reply::SignIn {
                        phase: SignInPhase::AwaitingSignIn,
                    });
                }
            } else if host.sites.allows(&uri) {
                // Keep the page running for the native client, but hide it before it can paint.
                host.window.set_visible(false);
                if host.signing_in.replace(false) {
                    write(&Reply::SignIn {
                        phase: SignInPhase::ReturnedToTeams,
                    });
                }
            }
        });
        let sites = self.sites;
        self.view
            .connect_decide_policy(move |view, decision, kind| {
                let Some(navigation) = decision.downcast_ref::<NavigationPolicyDecision>() else {
                    return false;
                };
                let Some(uri) = navigation
                    .navigation_action()
                    .and_then(|action| action.request())
                    .and_then(|request| request.uri())
                else {
                    return false;
                };
                if !uri.starts_with("https://")
                    && uri != "about:blank"
                    && !sites.allows(&uri)
                    && !(sites.is_login)(&uri)
                {
                    decision.ignore();
                    return true;
                }
                if kind == PolicyDecisionType::NewWindowAction {
                    decision.ignore();
                    view.load_uri(&uri);
                    return true;
                }
                false
            });
        let host = Rc::downgrade(self);
        self.view.connect_load_changed(move |_, event| {
            let Some(host) = host.upgrade() else { return };
            match event {
                LoadEvent::Started => host.committed.set(false),
                LoadEvent::Committed => {
                    host.committed.set(true);
                    emit("Page.frameNavigated", json!({"frame": {}}));
                }
                LoadEvent::Finished => host.on_load_finished(),
                _ => {}
            }
        });
        let host = Rc::downgrade(self);
        self.view.connect_load_failed(move |_, _, uri, _| {
            let Some(host) = host.upgrade() else {
                return false;
            };
            host.is_park_uri(uri) && host.wake_parked()
        });
        let host = Rc::downgrade(self);
        glib::timeout_add_local(PARK_POLL, move || {
            let Some(host) = host.upgrade() else {
                return glib::ControlFlow::Break;
            };
            host.park_if_due(Instant::now());
            glib::ControlFlow::Continue
        });
        let main_loop = self.main_loop.clone();
        self.view
            .connect_web_process_terminated(move |_, _| main_loop.quit());
        let host = Rc::downgrade(self);
        self.manager
            .connect_script_message_received(Some(MESSAGE), move |_, value| {
                let Some(host) = host.upgrade() else { return };
                if !host.on_teams() || !value.is_string() {
                    return;
                }
                let Ok(event) = serde_json::from_str::<Value>(&value.to_str()) else {
                    return;
                };
                if let Some(name) = event["name"].as_str()
                    && host.bindings.borrow().contains_key(name)
                    && event["payload"].is_string()
                {
                    emit("Runtime.bindingCalled", event);
                }
            });
    }

    fn on_teams(&self) -> bool {
        self.committed.get() && self.view.uri().is_some_and(|uri| self.sites.allows(&uri))
    }

    fn delay_parking(&self) {
        if self.parking_since.get().is_some() {
            self.parking_since.set(Some(Instant::now()));
        }
    }

    fn is_park_uri(&self, uri: &str) -> bool {
        self.park_origin
            .borrow()
            .as_ref()
            .is_some_and(|origin| uri.strip_suffix(PARK_PATH) == Some(origin.as_str()))
    }

    fn on_load_finished(&self) {
        if self.committed.get() && self.view.uri().is_some_and(|uri| self.is_park_uri(&uri)) {
            eprintln!("WebKitGTK: Teams tab parked");
        } else {
            self.park_origin.take();
            self.delay_parking();
        }
    }

    fn park_if_due(&self, now: Instant) {
        let due = self
            .parking_since
            .get()
            .is_some_and(|since| now.saturating_duration_since(since) >= PARK_DELAY);
        if !due
            || self.holds.get() != 0
            || self.in_flight.get() != 0
            || self.signing_in.get()
            || self.window.is_visible()
            || self.view.is_loading()
            || !self.committed.get()
            || self.park_origin.borrow().is_some()
        {
            return;
        }
        let Some(origin) = self
            .view
            .uri()
            .and_then(|uri| self.sites.trusted_origin(&uri))
        else {
            return;
        };
        let park_url = format!("{origin}{PARK_PATH}");
        self.park_origin.replace(Some(origin));
        self.committed.set(false);
        self.view.load_uri(&park_url);
    }

    fn wake_parked(&self) -> bool {
        let Some(origin) = self.park_origin.take() else {
            return false;
        };
        eprintln!("WebKitGTK: Teams tab waking");
        self.delay_parking();
        self.committed.set(false);
        self.view.load_uri(&format!("{origin}/"));
        true
    }

    fn update_holds(&self, holds: u64) {
        if self.holds.replace(holds) != holds {
            self.delay_parking();
            if holds > 0 {
                self.wake_parked();
            }
        }
    }

    fn wake(&self) {
        if !self.wake_parked() && self.on_teams() && !self.view.is_loading() {
            self.delay_parking();
            self.view.reload();
        }
    }

    fn script(&self, source: &str) -> UserScript {
        let patterns = self.sites.patterns();
        let allowed: Vec<&str> = patterns.iter().map(String::as_str).collect();
        let guarded = format!("{}\n{source}", self.sites.guard());
        UserScript::new(&guarded, TopFrame, Start, &allowed, &[])
    }

    async fn handle(&self, method: &str, params: &Value) -> HostResult<Value> {
        match method {
            "Host.status" => {
                return Ok(json!({
                    "login_pending": self.signing_in.get(),
                    "app_tab_open": self.on_teams(),
                }));
            }
            "Host.show" => {
                let visible = params["visible"] == true
                    && self
                        .view
                        .uri()
                        .is_some_and(|uri| uri != "about:blank" && !self.sites.allows(&uri));
                if visible {
                    self.window.present();
                } else {
                    self.window.set_visible(false);
                }
                return Ok(json!(visible));
            }
            "Host.allowParking" => {
                if self.parking_since.get().is_none() && !self.signing_in.get() {
                    self.parking_since.set(Some(Instant::now()));
                }
                return Ok(Value::Null);
            }
            "Host.wake" => {
                self.wake();
                return Ok(Value::Null);
            }
            "Page.removeScriptToEvaluateOnNewDocument" => {
                if let Some(script) = self
                    .scripts
                    .borrow_mut()
                    .remove(string(params, "identifier")?)
                {
                    self.manager.remove_script(&script);
                }
                return Ok(json!({}));
            }
            _ => {}
        }
        if !self.on_teams() {
            return Err("Teams page is unavailable".into());
        }
        match method {
            "Runtime.enable" | "Page.enable" => Ok(json!({})),
            "Runtime.evaluate" => self.evaluate(string(params, "expression")?).await,
            "Runtime.addBinding" => self.add_binding(string(params, "name")?).await,
            "Page.addScriptToEvaluateOnNewDocument" => {
                let id = self.next_script.get() + 1;
                self.next_script.set(id);
                let script = self.script(string(params, "source")?);
                self.manager.add_script(&script);
                self.scripts.borrow_mut().insert(id.to_string(), script);
                Ok(json!({"identifier":id.to_string()}))
            }
            "Page.reload" => {
                self.wake();
                Ok(json!({}))
            }
            "Storage.getCookies" => self.get_cookies().await,
            "Storage.setCookies" => self.persist_cookies(params).await,
            _ => Err(format!("WebKitGTK does not implement {method}")),
        }
    }

    async fn evaluate(&self, expression: &str) -> HostResult<Value> {
        // The session sends expressions, including a worker IIFE with a trailing semicolon.
        let expression = expression.trim_end().trim_end_matches(';');
        let body = format!(
            "{}\nreturn JSON.stringify(await (\n{expression}\n) ?? null);",
            self.sites.guard()
        );
        let result = self
            .view
            .call_async_javascript_function_future(&body, None, None, None)
            .await
            .map_err(|error| error.to_string())?;
        let value: Value =
            serde_json::from_str(&result.to_str()).map_err(|error| error.to_string())?;
        Ok(json!({"result": {"value": value}}))
    }

    async fn add_binding(&self, name: &str) -> HostResult<Value> {
        let encoded = json!(name);
        let source = format!(
            "{}\nwindow[{encoded}] = payload => {{\
                window.dispatchEvent(new CustomEvent('rustyTeamsBinding', {{\
                    detail: JSON.stringify({{name:{encoded}, payload}})\
                }}));\
            }};\nnull;",
            self.sites.guard()
        );
        self.view
            .evaluate_javascript_future(&source, None, None)
            .await
            .map_err(|error| error.to_string())?;
        if !self.bindings.borrow().contains_key(name) {
            let script = self.script(&source);
            self.manager.add_script(&script);
            self.bindings.borrow_mut().insert(name.to_owned(), script);
        }
        Ok(json!({}))
    }

    async fn current_key_cookies(&self) -> HostResult<Vec<soup::Cookie>> {
        let uri = self
            .view
            .uri()
            .filter(|uri| self.sites.allows(uri))
            .ok_or("Teams page is unavailable")?;
        let manager = self
            .network
            .cookie_manager()
            .ok_or("WebKitGTK cookie store unavailable")?;
        let mut cookies = cookie_operation(manager.cookies_future(&uri)).await?;
        cookies.retain_mut(|cookie| cookie.name().as_deref() == Some(MSAL_KEY));
        Ok(cookies)
    }

    async fn get_cookies(&self) -> HostResult<Value> {
        let cookies: Vec<Value> = self
            .current_key_cookies()
            .await?
            .into_iter()
            .map(|mut cookie| {
                json!({
                    "name": MSAL_KEY,
                    "value": cookie.value().as_deref(),
                    "domain": cookie.domain().as_deref(),
                    "path": cookie.path().as_deref(),
                })
            })
            .collect();
        Ok(json!({"cookies":cookies}))
    }

    async fn persist_cookies(&self, params: &Value) -> HostResult<Value> {
        let requested = params["cookies"]
            .as_array()
            .ok_or("Missing MSAL cookie parameters")?;
        let manager = self
            .network
            .cookie_manager()
            .ok_or("WebKitGTK cookie store unavailable")?;
        let mut saved = false;
        for mut cookie in self.current_key_cookies().await? {
            let Some(update) = requested
                .iter()
                .find(|update| matches_cookie(update, &mut cookie))
            else {
                continue;
            };
            let seconds = update["expires"]
                .as_i64()
                .ok_or("Missing MSAL cookie expiry")?;
            let expiry =
                glib::DateTime::from_unix_utc(seconds).map_err(|error| error.to_string())?;
            cookie.set_expires(&expiry);
            cookie_operation(manager.add_cookie_future(&cookie)).await?;
            saved = true;
        }
        if saved {
            Ok(json!({}))
        } else {
            Err("MSAL cache key changed before it could be saved".into())
        }
    }
}

async fn cookie_operation<T>(
    operation: impl Future<Output = Result<T, glib::Error>>,
) -> HostResult<T> {
    match select(
        std::pin::pin!(operation),
        glib::timeout_future(Duration::from_secs(8)),
    )
    .await
    {
        Either::Left((result, _)) => result.map_err(|error| error.to_string()),
        Either::Right(_) => Err("WebKitGTK cookie store did not respond".into()),
    }
}

fn matches_cookie(update: &Value, cookie: &mut soup::Cookie) -> bool {
    let path = cookie.path().unwrap_or_else(|| "/".into());
    let Some(domain) = cookie.domain() else {
        return false;
    };
    update["name"] == MSAL_KEY
        && update["path"].as_str().unwrap_or("/") == path.as_str()
        && update["value"].as_str() == cookie.value().as_deref()
        && (update["domain"] == domain.as_str()
            || update["url"] == format!("https://{domain}{path}"))
}

fn string<'a>(params: &'a Value, field: &str) -> HostResult<&'a str> {
    params[field]
        .as_str()
        .ok_or_else(|| format!("Missing {field}"))
}

fn answer(id: u64, result: HostResult<Value>) {
    write(&Reply::Answer { id, result });
}

fn emit(method: &str, params: Value) {
    write(&Reply::Event {
        method: method.into(),
        params,
    });
}

fn write(reply: &Reply) {
    let mut output = std::io::stdout().lock();
    if serde_json::to_writer(&mut output, reply).is_ok() {
        let _ = writeln!(output);
        let _ = output.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;

    #[test]
    fn only_exact_teams_origins_can_run_session_commands() {
        let sites = Sites {
            start: App::Teams.start_url(false),
            origins: App::Teams.origins(),
            is_login: is_login_url,
        };
        assert!(sites.allows("https://teams.cloud.microsoft/v2/"));
        assert!(sites.allows("https://teams.microsoft.com/"));
        for uri in [
            "http://teams.cloud.microsoft/",
            "https://teams.cloud.microsoft:444/",
            "https://teams.cloud.microsoft.example.org/",
            "https://login.microsoftonline.com/",
            "https://other.example@teams.cloud.microsoft/",
            "blob:https://teams.cloud.microsoft/page",
        ] {
            assert!(!sites.allows(uri), "{uri}");
        }
    }

    #[test]
    #[ignore = "requires GTK display and loopback HTTP, run with xvfb-run"]
    fn local_webkit_session() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let origin: &'static str = format!("http://{address}").leak();
        let login = format!("http://localhost:{}/sign-in", address.port());
        let start = format!("{origin}/").leak();
        let sites = Sites {
            start,
            origins: Box::leak(Box::new([origin])),
            is_login: |uri| uri.starts_with("http://localhost:"),
        };
        listener.set_nonblocking(true).unwrap();
        let (stop, closed) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            const HTML: &str = "<!doctype html><title>Local test</title><p>WebKitGTK test</p>";
            loop {
                match closed.try_recv() {
                    Err(std::sync::mpsc::TryRecvError::Empty) => {}
                    _ => return,
                }
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let _ = stream.read(&mut [0; 4096]);
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: script-src 'self'\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{HTML}",
                    HTML.len()
                );
            }
        });
        let temporary = tempfile::tempdir().unwrap();
        let profile = temporary.path().join("profile");
        let host = Host::new(&profile, sites).unwrap();
        glib::MainContext::default().block_on(async {
            loaded(&host).await;
            assert!(!host.window.is_visible());
            host.view.load_uri(&login);
            for _ in 0..100 {
                if host.signing_in.get() && !host.view.is_loading() {
                    break;
                }
                glib::timeout_future(Duration::from_millis(50)).await;
            }
            assert!(host.signing_in.get());
            assert!(host.window.is_visible());
            host.view.load_uri(sites.start);
            loaded(&host).await;
            assert!(!host.signing_in.get());
            assert!(!host.window.is_visible());
            assert_eq!(
                host.handle("Host.show", &json!({"visible": true})).await,
                Ok(json!(false))
            );
            assert!(!host.window.is_visible());
            let value = host
                .evaluate("Promise.resolve({value: 42});")
                .await
                .unwrap();
            assert_eq!(value["result"]["value"]["value"], 42);
            host.evaluate("localStorage.setItem('test-saved', 'yes')")
                .await
                .unwrap();

            let seen = Rc::new(Cell::new(false));
            let received = seen.clone();
            host.manager
                .connect_script_message_received(Some(MESSAGE), move |_, value| {
                    let event: Value = serde_json::from_str(&value.to_str()).unwrap();
                    received
                        .set(event["name"] == "rustyTest" && event["payload"] == "test message");
                });
            host.add_binding("rustyTest").await.unwrap();
            host.evaluate("window.rustyTest('test message')")
                .await
                .unwrap();
            for _ in 0..50 {
                if seen.get() {
                    break;
                }
                glib::timeout_future(Duration::from_millis(20)).await;
            }
            assert!(
                seen.get(),
                "binding event did not reach the isolated WebKitGTK world"
            );

            host.evaluate("document.cookie = 'msal.cache.encryption=test-key; Path=/'")
                .await
                .unwrap();
            assert_eq!(
                host.get_cookies().await.unwrap()["cookies"][0]["value"],
                "test-key"
            );
            let current = host.get_cookies().await.unwrap();
            let params = session::msal_key::persisted_key_cookies(&current, 2_000_000_000).unwrap();
            host.persist_cookies(&params).await.unwrap();
            let cookies = host.current_key_cookies().await.unwrap();
            assert_eq!(cookies.len(), 1);

            host.handle("Host.show", &json!({"visible": false}))
                .await
                .unwrap();
            let now = Instant::now();
            host.park_if_due(now + PARK_DELAY);
            assert!(host.park_origin.borrow().is_none());
            host.handle("Host.allowParking", &Value::Null)
                .await
                .unwrap();
            host.park_if_due(now);
            assert!(host.park_origin.borrow().is_none());

            host.update_holds(1);
            host.park_if_due(Instant::now() + PARK_DELAY);
            assert!(host.park_origin.borrow().is_none());
            host.update_holds(0);
            host.in_flight.set(1);
            host.park_if_due(Instant::now() + PARK_DELAY);
            assert!(host.park_origin.borrow().is_none());
            host.in_flight.set(0);
            host.park_if_due(Instant::now() + PARK_DELAY);
            loaded(&host).await;
            assert!(host.view.uri().is_some_and(|uri| host.is_park_uri(&uri)));
            assert_eq!(
                host.evaluate("localStorage.getItem('test-saved')")
                    .await
                    .unwrap()["result"]["value"],
                "yes"
            );
            assert_eq!(
                host.get_cookies().await.unwrap()["cookies"][0]["value"],
                "test-key"
            );
            host.handle("Host.wake", &Value::Null).await.unwrap();
            loaded(&host).await;
            assert_eq!(host.view.uri().as_deref(), Some(sites.start));
            host.window.destroy();
        });
        drop(host);
        let host = Host::new(&profile, sites).unwrap();
        glib::MainContext::default().block_on(async {
            loaded(&host).await;
            assert_eq!(
                host.evaluate("localStorage.getItem('test-saved')")
                    .await
                    .unwrap()["result"]["value"],
                "yes"
            );
            assert_eq!(
                host.get_cookies().await.unwrap()["cookies"][0]["value"],
                "test-key"
            );
            host.window.destroy();
        });
        let _ = stop.send(());
        server.join().unwrap();
    }

    async fn loaded(host: &Host) {
        for _ in 0..100 {
            if host.on_teams() && !host.view.is_loading() {
                return;
            }
            glib::timeout_future(Duration::from_millis(50)).await;
        }
        panic!("the local WebKitGTK page did not load");
    }
}

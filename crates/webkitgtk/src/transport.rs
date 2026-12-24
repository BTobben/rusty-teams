use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use session::{
    App, BoxFuture, Diagnosis, Error, OpenedTab, Result, TabChannel, TabEvent, Transport,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{broadcast, mpsc, oneshot, watch};

use crate::{HOST_ARGUMENT, Reply, Request, SignInPhase};

const STARTUP: Duration = Duration::from_secs(8);
const GRACEFUL_STOP: Duration = Duration::from_secs(2);
const HOST_EXIT: Duration = Duration::from_secs(2);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(180);

struct Pending {
    method: String,
    params: Value,
    answer: oneshot::Sender<Result<Value>>,
}

#[derive(Clone)]
pub struct WebKitTransport {
    requests: mpsc::Sender<Pending>,
    events: broadcast::Sender<TabEvent>,
    sign_in: watch::Receiver<Option<SignInPhase>>,
    holds: watch::Sender<u64>,
    shutdown: watch::Sender<bool>,
    stopped: watch::Receiver<bool>,
}

impl WebKitTransport {
    pub async fn start(executable: &Path, profile: &Path) -> Result<Self> {
        let process = Command::new(executable)
            .arg(HOST_ARGUMENT)
            .arg(profile)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| unavailable(error.to_string()))?;
        let (requests, receiver) = mpsc::channel(32);
        let (events, _) = broadcast::channel(128);
        let (sign_in_updates, sign_in) = watch::channel(None);
        let (holds, hold_updates) = watch::channel(0);
        let (shutdown, stopping) = watch::channel(false);
        let (finished, stopped) = watch::channel(false);
        let task = tokio::spawn(drive(
            process,
            receiver,
            events.clone(),
            sign_in_updates,
            hold_updates,
            stopping,
            finished,
        ));
        let transport = Self {
            requests,
            events,
            sign_in,
            holds,
            shutdown,
            stopped,
        };
        match tokio::time::timeout(STARTUP, transport.check()).await {
            Ok(Ok(())) => Ok(transport),
            outcome => {
                task.abort();
                let _ = task.await;
                Err(match outcome {
                    Ok(Err(error)) => error,
                    _ => unavailable("startup timed out"),
                })
            }
        }
    }

    pub fn sign_in(&self) -> watch::Receiver<Option<SignInPhase>> {
        self.sign_in.clone()
    }

    pub async fn show_login(&self, visible: bool) -> Result<bool> {
        self.request("Host.show", json!({"visible": visible}))
            .await
            .map(|value| value == true)
    }

    pub async fn stop(&self) {
        let mut stopped = self.stopped.clone();
        let _ = tokio::time::timeout(GRACEFUL_STOP, self.request("Host.stop", Value::Null)).await;
        let _ = self.shutdown.send(true);
        let _ = stopped.wait_for(|done| *done).await;
    }

    pub async fn allow_parking(&self) -> Result<()> {
        self.request("Host.allowParking", Value::Null)
            .await
            .map(drop)
    }

    async fn request(&self, method: &str, params: Value) -> Result<Value> {
        self.request_with_dispatch(method, params, || true).await
    }

    async fn request_with_dispatch(
        &self,
        method: &str,
        params: Value,
        begin_dispatch: impl FnOnce() -> bool,
    ) -> Result<Value> {
        let (answer, response) = oneshot::channel();
        let pending = Pending {
            method: method.into(),
            params,
            answer,
        };
        tokio::time::timeout(REQUEST_TIMEOUT, async {
            let permit = self
                .requests
                .reserve()
                .await
                .map_err(|_| unavailable("host closed"))?;
            if !begin_dispatch() {
                return Err(Error::Cdp(
                    "WebKitGTK command expired before dispatch".into(),
                ));
            }
            permit.send(pending);
            response.await.map_err(|_| unavailable("host closed"))?
        })
        .await
        .map_err(|_| Error::Cdp(format!("WebKitGTK {method} timed out")))?
    }

    async fn status(&self) -> Result<Diagnosis> {
        let value = self.request("Host.status", Value::Null).await?;
        Ok(Diagnosis {
            login_pending: value["login_pending"] == true,
            app_tab_open: value["app_tab_open"] == true,
        })
    }
}

impl Transport for WebKitTransport {
    fn check(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move { self.status().await.map(drop) })
    }

    fn open(&self, app: App, with_events: bool) -> BoxFuture<'_, Result<Option<OpenedTab>>> {
        Box::pin(async move {
            if app != App::Teams || !self.status().await?.app_tab_open {
                return Ok(None);
            }
            let channel = TabChannel::new(with_events);
            let mut commands = channel.commands;
            let transport = self.clone();
            let forwarding = channel.event_sink.map(|sink| {
                let mut updates = self.events.subscribe();
                let requests = self.requests.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            update = updates.recv() => {
                                let Ok(event) = update else { break };
                                if sink.send(event).is_err() { break; }
                            }
                            _ = sink.closed() => break,
                            _ = requests.closed() => break,
                        }
                    }
                })
            });
            tokio::spawn(async move {
                let mut scripts = Vec::new();
                loop {
                    tokio::select! {
                        command = commands.recv() => {
                            let Some(mut command) = command else { break };
                            let method = std::mem::take(&mut command.method);
                            let params = std::mem::take(&mut command.params);
                            let result = transport
                                .request_with_dispatch(&method, params, || command.begin_dispatch())
                                .await;
                            if method == "Page.addScriptToEvaluateOnNewDocument"
                                && let Some(id) = result.as_ref().ok().and_then(|value| value["identifier"].as_str())
                            {
                                scripts.push(id.to_owned());
                            }
                            command.respond(result);
                        }
                        _ = transport.requests.closed() => break,
                    }
                }
                if let Some(task) = forwarding {
                    task.abort();
                }
                for id in scripts {
                    let _ = transport
                        .request(
                            "Page.removeScriptToEvaluateOnNewDocument",
                            json!({"identifier":id}),
                        )
                        .await;
                }
            });
            Ok(Some((channel.control, channel.events)))
        })
    }

    fn wake(&self, app: App) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            if app == App::Teams {
                self.request("Host.wake", Value::Null).await?;
            }
            Ok(())
        })
    }

    fn diagnose(&self, apps: &'static [App]) -> BoxFuture<'_, Result<Diagnosis>> {
        Box::pin(async move {
            if apps.contains(&App::Teams) {
                self.status().await
            } else {
                Ok(Diagnosis::default())
            }
        })
    }

    fn supports_cdp(&self) -> bool {
        false
    }

    fn supports_cookie_storage(&self) -> bool {
        true
    }

    fn hold(&self, app: App, held: bool) {
        if app == App::Teams {
            self.holds.send_modify(|count| {
                *count = if held {
                    count.saturating_add(1)
                } else {
                    count.saturating_sub(1)
                };
            });
        }
    }
}

fn unavailable(reason: impl Into<String>) -> Error {
    Error::NoBrowser {
        endpoint: "WebKitGTK".into(),
        reason: reason.into(),
    }
}

async fn drive(
    mut child: Child,
    mut requests: mpsc::Receiver<Pending>,
    events: broadcast::Sender<TabEvent>,
    sign_in: watch::Sender<Option<SignInPhase>>,
    mut holds: watch::Receiver<u64>,
    mut stopping: watch::Receiver<bool>,
    finished: watch::Sender<bool>,
) {
    let mut input = child.stdin.take().expect("piped stdin");
    let mut lines = BufReader::new(child.stdout.take().expect("piped stdout")).lines();
    let (writer, mut outgoing) = mpsc::channel::<Vec<u8>>(32);
    // A reply can be larger than the pipe buffer while a request is still being written.
    let mut write_task = tokio::spawn(async move {
        loop {
            let line = tokio::select! {
                biased;
                updated = holds.changed() => {
                    if updated.is_err() { break; }
                    let mut line = serde_json::to_vec(&Request {
                        id: 0,
                        method: "Host.holds".into(),
                        params: json!(*holds.borrow_and_update()),
                    }).expect("serialize WebKitGTK hold count");
                    line.push(b'\n');
                    line
                }
                line = outgoing.recv() => {
                    let Some(line) = line else { break; };
                    line
                }
            };
            if input.write_all(&line).await.is_err() {
                break;
            }
        }
    });
    let mut answers: HashMap<u64, oneshot::Sender<Result<Value>>> = HashMap::new();
    let mut next_id = 0;
    loop {
        tokio::select! {
            request = requests.recv() => {
                let Some(Pending { method, params, answer }) = request else { break };
                if answer.is_closed() {
                    continue;
                }
                next_id += 1;
                let request = Request { id: next_id, method, params };
                let Ok(mut line) = serde_json::to_vec(&request) else { break };
                line.push(b'\n');
                if writer.try_send(line).is_ok() {
                    answers.retain(|_, answer| !answer.is_closed());
                    answers.insert(next_id, answer);
                } else {
                    let _ = answer.send(Err(Error::Cdp("WebKitGTK command queue is full or closed".into())));
                }
            }
            line = lines.next_line() => {
                let Ok(Some(line)) = line else { break };
                match serde_json::from_str::<Reply>(&line) {
                    Ok(Reply::Answer { id, result }) => {
                        if let Some(answer) = answers.remove(&id) {
                            let _ = answer.send(result.map_err(Error::Cdp));
                        }
                    }
                    Ok(Reply::Event { method, params }) => {
                        let _ = events.send(TabEvent { method, params });
                    }
                    Ok(Reply::SignIn { phase }) => {
                        sign_in.send_replace(Some(phase));
                    }
                    Err(_) => break,
                }
            }
            _ = &mut write_task => break,
            _ = stopping.wait_for(|stopping| *stopping) => break,
        }
    }
    drop(requests);
    drop(answers);
    drop(lines);
    write_task.abort();
    if tokio::time::timeout(HOST_EXIT, child.wait()).await.is_err() {
        let _ = child.kill().await;
    }
    let _ = finished.send(true);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shutdown_reaps_an_unresponsive_host() {
        let process = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = process.id().unwrap();
        let (_requests, receiver) = mpsc::channel(1);
        let (events, _) = broadcast::channel(1);
        let (sign_in, _) = watch::channel(None);
        let (_holds, hold_updates) = watch::channel(0);
        let (stop, stopping) = watch::channel(false);
        let (finished, mut stopped) = watch::channel(false);
        let task = tokio::spawn(drive(
            process,
            receiver,
            events,
            sign_in,
            hold_updates,
            stopping,
            finished,
        ));

        stop.send(true).unwrap();
        tokio::time::timeout(
            HOST_EXIT + Duration::from_secs(2),
            stopped.wait_for(|done| *done),
        )
        .await
        .unwrap()
        .unwrap();
        task.await.unwrap();
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }
}

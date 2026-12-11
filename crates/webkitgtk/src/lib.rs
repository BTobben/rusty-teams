#![cfg(all(target_os = "linux", feature = "host"))]

mod host;
mod transport;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use host::run_host;
pub use transport::WebKitTransport;

pub const HOST_ARGUMENT: &str = "--internal-webkitgtk-host";
pub const PROFILE_FOLDER: &str = "WebKitGTK";

#[derive(Clone, Copy, Deserialize, Serialize)]
pub enum SignInPhase {
    AwaitingSignIn,
    ReturnedToTeams,
}

#[derive(Serialize, Deserialize)]
struct Request {
    id: u64,
    method: String,
    params: Value,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type")]
enum Reply {
    Answer {
        id: u64,
        result: Result<Value, String>,
    },
    Event {
        method: String,
        params: Value,
    },
    SignIn {
        phase: SignInPhase,
    },
}

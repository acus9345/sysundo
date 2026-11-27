//! Client for the elevated broker named pipe (`\\.\pipe\sysundo-broker`).
//!
//! Framing (`u32` LE length <= 16 MiB + JSON) is `sysundo-broker`'s own client, so the CLI and
//! the service cannot drift apart.

use sysundo_core::protocol::{PIPE_NAME, PROTOCOL_VERSION, Request, Response};

/// Abstract broker RPC seam so CLI/doctor/tests can run with or without a live broker service.
pub trait BrokerClient {
    fn request(&self, req: &Request) -> Result<Response, String>;

    fn hello(&self) -> Result<(u32, String), String> {
        match self.request(&Request::Hello {
            version: PROTOCOL_VERSION,
        })? {
            Response::Hello {
                version,
                broker_version,
            } => Ok((version, broker_version)),
            Response::Error(msg) => Err(msg),
            other => Err(format!("unexpected hello response: {other:?}")),
        }
    }

    fn is_reachable(&self) -> bool {
        self.hello().is_ok()
    }
}

/// Production Windows named-pipe client connecting to `\\.\pipe\sysundo-broker`.
#[derive(Debug, Clone)]
pub struct NamedPipeBrokerClient {
    pipe: String,
}

impl Default for NamedPipeBrokerClient {
    fn default() -> Self {
        Self {
            pipe: PIPE_NAME.to_string(),
        }
    }
}

impl BrokerClient for NamedPipeBrokerClient {
    fn request(&self, req: &Request) -> Result<Response, String> {
        sysundo_broker::BrokerClient::connect(&self.pipe)
            .map_err(|e| format!("broker pipe {} unreachable: {e}", self.pipe))?
            .request(req)
    }
}

//! The SSH session of a connection: the channels opened on it, with what each is for, and the russh
//! client handler, which verifies the host key during key exchange and learns the login banner, the
//! server's version string and which connections the server forwards back.

use std::{
    collections::HashMap,
    ops::{Deref, DerefMut},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use russh::{
    Channel,
    client::{self, ChannelOpenHandle, Msg, Session},
    keys::{PublicKeyOrCertificate, ssh_key::PublicKey},
};
use tokio_util::sync::CancellationToken;

use crate::{
    host_key::{HostKeyPolicy, HostKeyReport, Verdict},
    output::{ToolError, format_duration, lock},
};

/// An authenticated or authenticating SSH session, with a record of the session channels open on
/// it.
pub(crate) struct SshHandle {
    handle: client::Handle<ClientHandler>,
    channels: Arc<Mutex<ChannelTable>>,
}

impl SshHandle {
    /// A session with no channel open on it yet.
    pub(crate) fn new(handle: client::Handle<ClientHandler>) -> Self {
        Self {
            handle,
            channels: Arc::default(),
        }
    }

    /// What holds the session channels open now, such as `2 shells, 1 command`.
    pub(crate) fn describe_channels(&self) -> String {
        lock(&self.channels).describe()
    }
}

impl Deref for SshHandle {
    type Target = client::Handle<ClientHandler>;

    fn deref(&self) -> &Self::Target {
        &self.handle
    }
}

impl DerefMut for SshHandle {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.handle
    }
}

/// What a session channel is for.
#[derive(Clone, Copy)]
pub(crate) enum ChannelPurpose {
    Shell,
    Command,
    Sftp,
}

/// The session channels open on one connection. Servers limit how many there may be.
#[derive(Default)]
struct ChannelTable {
    shells: usize,
    commands: usize,
    sftp_sessions: usize,
    /// When a channel was last closed here. The server takes a moment to notice.
    last_closed: Option<Instant>,
}

impl ChannelTable {
    fn count(&mut self, purpose: ChannelPurpose) -> &mut usize {
        match purpose {
            ChannelPurpose::Shell => &mut self.shells,
            ChannelPurpose::Command => &mut self.commands,
            ChannelPurpose::Sftp => &mut self.sftp_sessions,
        }
    }

    fn is_empty(&self) -> bool {
        self.shells + self.commands + self.sftp_sessions == 0
    }

    fn describe(&self) -> String {
        let parts: Vec<String> = [
            (self.shells, "shell"),
            (self.commands, "command"),
            (self.sftp_sessions, "SFTP session"),
        ]
        .into_iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, what)| format!("{count} {what}{}", if count == 1 { "" } else { "s" }))
        .collect();
        if parts.is_empty() {
            "none".to_owned()
        } else {
            parts.join(", ")
        }
    }
}

/// Counts a session channel as open for as long as it lives.
pub(crate) struct ChannelUse {
    channels: Arc<Mutex<ChannelTable>>,
    purpose: ChannelPurpose,
}

impl Drop for ChannelUse {
    fn drop(&mut self) {
        let mut channels = lock(&self.channels);
        *channels.count(self.purpose) -= 1;
        channels.last_closed = Some(Instant::now());
    }
}

/// How long a request to the server may take: to be sent, and to be answered when it waits for an
/// answer. russh queues a request behind the connection's outgoing data and waits for answers
/// without limit, so a server or network that stops would otherwise hold a call forever.
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// How long closing something may take before it is given up on. Closing is best effort, and the
/// idle cleanup closes connections one after another, so it must not wait long.
pub(crate) const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// How long after a channel was closed here a refused one is tried again: the server may still be
/// ending what ran on the closed one, which counts until then.
const CLOSED_CHANNEL_WAIT: Duration = Duration::from_secs(3);

/// How long to wait before trying a refused channel again.
const CHANNEL_RETRY_DELAY: Duration = Duration::from_millis(100);

/// Await `request` for at most `limit`, describing a failure as being unable to `action`, such as
/// "start the shell".
pub(crate) async fn bounded<T>(
    limit: Duration,
    action: &str,
    request: impl Future<Output = Result<T, russh::Error>>,
) -> Result<T, ToolError> {
    match tokio::time::timeout(limit, request).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(ToolError::new(format!("Could not {action}: {error}"))),
        Err(_) => Err(no_response(action, limit)),
    }
}

fn no_response(action: &str, limit: Duration) -> ToolError {
    ToolError::new(format!(
        "Could not {action}: the server did not respond within {}.",
        format_duration(limit)
    ))
}

/// Await `request`, whose failure needs only logging (closing something, say), for at most
/// `limit`. Returns whether it completed.
pub(crate) async fn best_effort(
    limit: Duration,
    action: &str,
    request: impl Future<Output = Result<(), russh::Error>>,
) -> bool {
    match tokio::time::timeout(limit, request).await {
        Ok(Ok(())) => true,
        Ok(Err(error)) => {
            tracing::debug!("{action} failed: {error}");
            false
        }
        Err(_) => {
            tracing::debug!("{action} got no response within {}", format_duration(limit));
            false
        }
    }
}

/// Open a session channel for `purpose`, giving up when the server does not answer within
/// [`REQUEST_TIMEOUT`] or `cancel` fires. The channel counts as open until the [`ChannelUse`] is
/// dropped.
pub(crate) async fn open_session_channel(
    handle: &SshHandle,
    purpose: ChannelPurpose,
    cancel: &CancellationToken,
) -> Result<(Channel<Msg>, ChannelUse), ToolError> {
    let open = async {
        loop {
            let opened = tokio::time::timeout(REQUEST_TIMEOUT, handle.channel_open_session()).await;
            return match opened {
                Ok(Ok(channel)) => Ok(channel),
                Ok(Err(russh::Error::ChannelOpenFailure(reason))) => {
                    let just_closed = lock(&handle.channels)
                        .last_closed
                        .is_some_and(|closed| closed.elapsed() < CLOSED_CHANNEL_WAIT);
                    if just_closed {
                        tokio::time::sleep(CHANNEL_RETRY_DELAY).await;
                        continue;
                    }
                    Err(channel_refused(handle, &reason))
                }
                Ok(Err(error)) => Err(ToolError::new(format!("Could not open a channel: {error}"))),
                Err(_) => Err(no_response("open a channel", REQUEST_TIMEOUT)),
            };
        }
    };
    let channel = tokio::select! {
        opened = open => opened?,
        () = cancel.cancelled() => {
            return Err(ToolError::new(
                "The call was canceled before the server opened a channel.",
            ));
        }
    };
    *lock(&handle.channels).count(purpose) += 1;
    Ok((channel, ChannelUse {
        channels: Arc::clone(&handle.channels),
        purpose,
    }))
}

/// Why the server refused a session channel. With others open it has most likely reached the most
/// it allows, though it does not say so.
fn channel_refused(handle: &SshHandle, reason: &russh::ChannelOpenFailure) -> ToolError {
    let channels = lock(&handle.channels);
    if channels.is_empty() {
        return ToolError::new(format!(
            "The server refused to open a channel on this connection ({reason:?}), which has no shell, command or SFTP session open."
        ));
    }
    ToolError::new(format!(
        "The server refused to open another channel on this connection ({reason:?}). Open now: {}. Servers limit how many a connection may have (OpenSSH's MaxSessions): close a shell with shell_close, wait for a command to end, or open another connection.",
        channels.describe()
    ))
}

/// Takes over one connection the server forwards back.
pub(crate) type ServeForwarded = Arc<dyn Fn(Channel<Msg>) + Send + Sync>;

/// The remote forwards of one connection, keyed by the port the server listens on.
pub(crate) type RemoteForwardTargets = Arc<Mutex<HashMap<u32, ServeForwarded>>>;

/// What the handler learned during the handshake, read by the connect that started it.
#[derive(Default)]
pub(crate) struct HandshakeFacts {
    /// The host key the server presented and the verdict on it.
    pub(crate) host_key: Option<(HostKeyReport, Verdict)>,
    /// The banner the server sent before authentication.
    pub(crate) banner: Option<String>,
    /// The server's identification string, such as `SSH-2.0-OpenSSH_9.6`.
    pub(crate) server_version: Option<String>,
}

/// Handles the server's side of one connection.
pub(crate) struct ClientHandler {
    host: String,
    port: u16,
    policy: Arc<HostKeyPolicy>,
    facts: Arc<Mutex<HandshakeFacts>>,
    remote_forward_targets: RemoteForwardTargets,
}

impl ClientHandler {
    /// A handler for a connection to `host:port` that checks the host key with `policy` and
    /// records what it learns in `facts`.
    pub(crate) fn new(
        host: String,
        port: u16,
        policy: Arc<HostKeyPolicy>,
        facts: Arc<Mutex<HandshakeFacts>>,
        remote_forward_targets: RemoteForwardTargets,
    ) -> Self {
        Self {
            host,
            port,
            policy,
            facts,
            remote_forward_targets,
        }
    }

    fn record<F: FnOnce(&mut HandshakeFacts)>(&self, update: F) {
        update(&mut lock(&self.facts));
    }
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let key = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(certificate) => {
                PublicKey::from(certificate.public_key().clone())
            }
        };
        let report = HostKeyReport::new(&self.host, self.port, &key);
        let verdict = self.policy.verify(&self.host, self.port, &key);
        let accepted = matches!(verdict, Verdict::Accepted(_));
        self.record(|facts| facts.host_key = Some((report, verdict)));
        Ok(accepted)
    }

    async fn auth_banner(
        &mut self,
        banner: &str,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let banner = banner.trim_end().to_owned();
        self.record(|facts| facts.banner = Some(banner));
        Ok(())
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        _names: &russh::Names,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let version = String::from_utf8_lossy(session.remote_sshid())
            .trim_end()
            .to_owned();
        self.record(|facts| {
            facts.server_version.get_or_insert(version);
        });
        Ok(())
    }

    // The server may only open channels this client asked for: forwarded connections for a
    // remote forward it requested. Dropping a `ChannelOpenHandle` rejects the channel.

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        _connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let serve = lock(&self.remote_forward_targets)
            .get(&connected_port)
            .cloned();
        let Some(serve) = serve else {
            drop(reply);
            return Ok(());
        };
        reply.accept().await;
        serve(channel);
        Ok(())
    }

    async fn server_channel_open_forwarded_streamlocal(
        &mut self,
        _channel: Channel<Msg>,
        _socket_path: &str,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        drop(reply);
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        drop(reply);
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        _channel: Channel<Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        drop(reply);
        Ok(())
    }

    async fn server_channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        drop(reply);
        Ok(())
    }

    async fn server_channel_open_direct_tcpip(
        &mut self,
        _channel: Channel<Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        drop(reply);
        Ok(())
    }

    async fn server_channel_open_direct_streamlocal(
        &mut self,
        _channel: Channel<Msg>,
        _socket_path: &str,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        drop(reply);
        Ok(())
    }
}

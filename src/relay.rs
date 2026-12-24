//! Carries one forwarded connection between an SSH channel and a local socket.
//!
//! russh lets the server send more as soon as data arrives, whether or not anyone has read it, and
//! stops reading the whole SSH connection while one channel's queue is full. So what the server
//! sends is taken off the channel at once and kept in memory until the local end reads it: a local
//! end that is slow, or has stopped, then does not hold up everything else on the connection.

use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf, client::Msg};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};

use crate::client::{CLOSE_TIMEOUT, best_effort};

/// How much the forwarded connections of one SSH connection may hold in memory together before
/// those that hold more than an even share of it are cut off.
const MAX_BACKLOG_BYTES: usize = 128 * 1024 * 1024;

/// How far behind a local end may be before its data is taken more slowly, which slows the server
/// down so that a large transfer to a slow reader gets through.
const PACED_BACKLOG_BYTES: usize = 32 * 1024 * 1024;

/// How long each packet waits then. The server sends at most 64 packets ahead, so what it sends to
/// others after them waits half a second at most.
const PACE: Duration = Duration::from_millis(8);

/// The size of one read from the local socket; the channel splits it into packets.
const READ_BYTES: usize = 32 * 1024;

/// What the forwarded connections of one SSH connection hold in memory.
#[derive(Default)]
pub(crate) struct Backlog {
    bytes: AtomicUsize,
    connections: AtomicUsize,
}

/// One connection's part of a [`Backlog`].
struct Share<'a> {
    backlog: &'a Backlog,
    bytes: AtomicUsize,
}

impl<'a> Share<'a> {
    fn new(backlog: &'a Backlog) -> Self {
        backlog.connections.fetch_add(1, Ordering::Relaxed);
        Self {
            backlog,
            bytes: AtomicUsize::new(0),
        }
    }

    /// Hold `added` more bytes. Returns whether there is room for them: a connection that holds
    /// less than an even share always has it, so one that reads is not cut off for one that does
    /// not.
    fn hold(&self, added: usize) -> bool {
        let own = self.bytes.fetch_add(added, Ordering::Relaxed) + added;
        let all = self.backlog.bytes.fetch_add(added, Ordering::Relaxed) + added;
        let connections = self.backlog.connections.load(Ordering::Relaxed).max(1);
        all <= MAX_BACKLOG_BYTES || own <= MAX_BACKLOG_BYTES / connections
    }

    fn release(&self, read: usize) {
        self.bytes.fetch_sub(read, Ordering::Relaxed);
        self.backlog.bytes.fetch_sub(read, Ordering::Relaxed);
    }

    fn is_far_behind(&self) -> bool {
        self.bytes.load(Ordering::Relaxed) > PACED_BACKLOG_BYTES
    }
}

impl Drop for Share<'_> {
    fn drop(&mut self) {
        self.backlog
            .bytes
            .fetch_sub(*self.bytes.get_mut(), Ordering::Relaxed);
        self.backlog.connections.fetch_sub(1, Ordering::Relaxed);
    }
}

/// How the server's side of a channel ended.
enum Ended {
    /// The server closed the channel.
    Closed,
    /// The SSH connection ended, or the local end fell too far behind, so data is missing.
    CutShort,
}

/// Takes what the server sends off the channel.
struct Incoming<'a> {
    reader: ChannelReadHalf,
    /// Where the data goes; `None` once the server has said there is no more.
    queue: Option<mpsc::UnboundedSender<Vec<u8>>>,
    share: &'a Share<'a>,
}

impl Incoming<'_> {
    /// Queue data until the channel ends. Can be dropped and called again.
    async fn receive(&mut self) -> Ended {
        loop {
            if self.share.is_far_behind() {
                tokio::time::sleep(PACE).await;
            }
            match self.reader.wait().await {
                Some(ChannelMsg::Data { data }) => {
                    let Some(queue) = &self.queue else {
                        continue;
                    };
                    if !self.share.hold(data.len()) {
                        tracing::warn!(
                            "a forwarded connection was reset: its local end does not read what the server sends"
                        );
                        return Ended::CutShort;
                    }
                    if queue.send(data.to_vec()).is_err() {
                        tracing::trace!("the local end of a forwarded connection is gone");
                    }
                }
                Some(ChannelMsg::Eof) => self.queue = None,
                Some(ChannelMsg::Close) => {
                    self.queue = None;
                    return Ended::Closed;
                }
                None => return Ended::CutShort,
                Some(_) => {}
            }
        }
    }
}

/// Carry a forwarded connection until both sides are done with it. `connect` gives the local
/// socket; what the server sends before it does is kept. The error is why it did not, or why
/// carrying failed.
pub(crate) async fn carry(
    channel: Channel<Msg>,
    connect: impl Future<Output = std::io::Result<TcpStream>>,
    backlog: &Backlog,
) -> std::io::Result<()> {
    let share = Share::new(backlog);
    let (reader, writer) = channel.split();
    let (queue, queued) = mpsc::unbounded_channel();
    let mut incoming = Incoming {
        reader,
        queue: Some(queue),
        share: &share,
    };
    let mut ended = None;
    let mut connect = std::pin::pin!(connect);
    let connected = loop {
        tokio::select! {
            connected = &mut connect => break connected,
            how = incoming.receive(), if ended.is_none() => ended = Some(how),
        }
    };
    let result = match connected {
        Ok(socket) => exchange(socket, &writer, incoming, queued, ended).await,
        Err(error) => Err(error),
    };
    best_effort(CLOSE_TIMEOUT, "closing a forwarded channel", writer.close()).await;
    result
}

/// Copy both ways between the socket and the channel until both are done.
async fn exchange(
    mut socket: TcpStream,
    writer: &ChannelWriteHalf<Msg>,
    mut incoming: Incoming<'_>,
    mut queued: mpsc::UnboundedReceiver<Vec<u8>>,
    mut ended: Option<Ended>,
) -> std::io::Result<()> {
    let share = incoming.share;
    let mut delivered = false;
    let result = {
        let (mut from_local, mut to_local) = socket.split();
        let deliver = async {
            while let Some(data) = queued.recv().await {
                to_local.write_all(&data).await?;
                share.release(data.len());
            }
            to_local.shutdown().await
        };
        let send = async {
            let mut buffer = vec![0u8; READ_BYTES];
            loop {
                let read = from_local.read(&mut buffer).await?;
                let data = buffer.get(..read).unwrap_or_default();
                if data.is_empty() {
                    return writer.eof().await.map_err(std::io::Error::other);
                }
                writer.data(data).await.map_err(std::io::Error::other)?;
            }
        };
        tokio::pin!(deliver, send);
        let mut sent = false;
        loop {
            // Once the server has closed the channel, it takes nothing more from the local end.
            if matches!(ended, Some(Ended::CutShort)) || delivered && (sent || ended.is_some()) {
                break Ok(());
            }
            tokio::select! {
                how = incoming.receive(), if ended.is_none() => ended = Some(how),
                done = &mut deliver, if !delivered => match done {
                    Ok(()) => delivered = true,
                    Err(error) => break Err(error),
                },
                done = &mut send, if !sent && ended.is_none() => match done {
                    Ok(()) => sent = true,
                    Err(error) => break Err(error),
                },
            }
        }
    };
    if !delivered {
        // An orderly close would make a transfer that was cut short look complete.
        socket.set_zero_linger()?;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connection_that_reads_is_not_cut_off_for_one_that_does_not() {
        let backlog = Backlog::default();
        let stopped = Share::new(&backlog);
        let reading = Share::new(&backlog);
        assert!(stopped.hold(MAX_BACKLOG_BYTES), "alone it may hold it all");
        for _ in 0..1000 {
            assert!(reading.hold(1024 * 1024));
            reading.release(1024 * 1024);
        }
        assert!(!stopped.hold(1));
        assert!(stopped.is_far_behind() && !reading.is_far_behind());
        drop(stopped);
        assert!(reading.hold(MAX_BACKLOG_BYTES));
        drop(reading);
        assert_eq!(backlog.bytes.load(Ordering::Relaxed), 0);
        assert_eq!(backlog.connections.load(Ordering::Relaxed), 0);
    }
}

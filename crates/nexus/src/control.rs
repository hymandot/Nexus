use std::{
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use nexus_core::{ContactCard, Id, Node, Prekey};
use nexus_net::Mesh;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::{self, MissedTickBehavior},
};

use crate::{card_value, now_ms};

const MAX_LOCAL_REQUEST: usize = 128 * 1024;
const MAX_LOCAL_RESPONSE: usize = 8 * 1024 * 1024;
const SOCKET: &str = "control.sock";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Request {
    Status,
    Stop,
    Card,
    Pin {
        card: ContactCard,
        fingerprint: Id,
        alias: String,
    },
    Unpin {
        id: Id,
    },
    Approve {
        id: Id,
        address: Option<String>,
    },
    RemovePeer {
        id: Id,
    },
    Contacts,
    Topology,
    ExportPrekey {
        peer: Id,
    },
    ImportPrekey(Box<Prekey>),
    Send {
        target: Id,
        group: bool,
        text: String,
    },
    Messages {
        conversation: Option<Id>,
        before: Option<i64>,
        limit: u16,
    },
    GroupCreate {
        title: String,
    },
    Invite {
        group: Id,
        peer: Id,
    },
    AcceptInvite {
        token: Id,
    },
    RemoveMember {
        group: Id,
        peer: Id,
    },
    Reinvite {
        group: Id,
        peer: Id,
    },
    Groups,
    Invitations,
    Offer {
        target: Id,
        group: bool,
        path: PathBuf,
    },
    AcceptFile {
        id: Id,
    },
    CancelFile {
        id: Id,
    },
    ExportFile {
        id: Id,
        path: PathBuf,
    },
    Transfers,
    Diagnostics,
    Dashboard {
        conversation: Option<Id>,
    },
}

#[derive(Serialize, Deserialize)]
enum Reply {
    Ok(Value),
    Error(String),
}

struct Work {
    request: Request,
    reply: oneshot::Sender<Reply>,
}

struct Socket(PathBuf);

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn read_frame(stream: &mut UnixStream, max: usize) -> Result<Vec<u8>> {
    let length = stream.read_u32().await? as usize;
    ensure!((1..=max).contains(&length), "invalid control frame size");
    let mut frame = vec![0; length];
    stream.read_exact(&mut frame).await?;
    Ok(frame)
}

async fn write_frame(stream: &mut UnixStream, data: &[u8], max: usize) -> Result<()> {
    ensure!(
        (1..=max).contains(&data.len()),
        "control frame exceeds limit"
    );
    stream.write_u32(data.len().try_into()?).await?;
    stream.write_all(data).await?;
    Ok(())
}

pub async fn call(profile: &Path, request: Request) -> Result<Value> {
    let mut stream = UnixStream::connect(profile.join(SOCKET))
        .await
        .context("connect to Nexus daemon")?;
    ensure!(
        stream.peer_cred()?.uid() == rustix::process::geteuid().as_raw(),
        "untrusted daemon owner"
    );
    let reply = time::timeout(Duration::from_secs(120), async {
        write_frame(
            &mut stream,
            &serde_json::to_vec(&request)?,
            MAX_LOCAL_REQUEST,
        )
        .await?;
        let data = read_frame(&mut stream, MAX_LOCAL_RESPONSE).await?;
        Ok::<Reply, anyhow::Error>(serde_json::from_slice(&data)?)
    })
    .await
    .context("daemon response timed out")??;
    match reply {
        Reply::Ok(value) => Ok(value),
        Reply::Error(error) => anyhow::bail!("{error}"),
    }
}

async fn serve_client(mut stream: UnixStream, sender: mpsc::Sender<Work>) -> Result<()> {
    ensure!(
        stream.peer_cred()?.uid() == rustix::process::geteuid().as_raw(),
        "untrusted local client"
    );
    let data = time::timeout(
        Duration::from_secs(5),
        read_frame(&mut stream, MAX_LOCAL_REQUEST),
    )
    .await??;
    let request = serde_json::from_slice(&data)?;
    let (tx, rx) = oneshot::channel();
    let reply = if sender.try_send(Work { request, reply: tx }).is_ok() {
        time::timeout(Duration::from_secs(115), rx).await??
    } else {
        Reply::Error("daemon command queue is full".into())
    };
    let data = serde_json::to_vec(&reply)?;
    time::timeout(
        Duration::from_secs(5),
        write_frame(&mut stream, &data, MAX_LOCAL_RESPONSE),
    )
    .await??;
    Ok(())
}

pub async fn serve(mut node: Node, profile: &Path, tcp: &str, quic: &str, lan: bool) -> Result<()> {
    let path = profile.join(SOCKET);
    match path.symlink_metadata() {
        Ok(metadata) => {
            ensure!(
                metadata.file_type().is_socket(),
                "control path exists and is not a socket"
            );
            std::fs::remove_file(&path)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let listener = UnixListener::bind(&path)?;
    let _socket = Socket(path.clone());
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    let mut mesh = Mesh::open(&node, tcp, quic, lan)?;
    let (sender, mut work) = mpsc::channel::<Work>(8);
    let mut clients = JoinSet::new();
    let mut platform_term =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut timer = time::interval(Duration::from_millis(250));
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let interrupt = tokio::signal::ctrl_c();
    tokio::pin!(interrupt);
    loop {
        tokio::select! {
            signal = &mut interrupt => { signal?; break; }
            _ = platform_term.recv() => break,
            _ = timer.tick() => {
                let now = now_ms();
                node.tick(now)?;
                mesh.pump(&mut node, now)?;
            }
            event = mesh.step(&mut node, now_ms) => event?,
            incoming = listener.accept(), if clients.len() < 8 => {
                let (stream, _) = incoming?;
                let sender = sender.clone();
                clients.spawn(async move { let _ = serve_client(stream, sender).await; });
            }
            Some(_) = clients.join_next(), if !clients.is_empty() => {}
            Some(job) = work.recv() => {
                let stop = matches!(job.request, Request::Stop);
                let reply = match dispatch(&mut node, &mut mesh, job.request) {
                    Ok(data) => Reply::Ok(data),
                    Err(error) => Reply::Error(error.to_string()),
                };
                let _ = job.reply.send(reply);
                if stop {
                    let _ = time::timeout(Duration::from_millis(500), async {
                        while clients.join_next().await.is_some() {}
                    }).await;
                    break;
                }
            }
        }
    }
    clients.shutdown().await;
    Ok(())
}

fn dispatch(node: &mut Node, mesh: &mut Mesh, request: Request) -> Result<Value> {
    let now = now_ms();
    let ok = || Ok(json!({"ok": true}));
    match request {
        Request::Status => Ok(json!({
            "profile": card_value(&node.card())?,
            "listeners": mesh.listeners(),
            "mesh": mesh.topology(),
        })),
        Request::Stop => ok(),
        Request::Card => card_value(&node.card()),
        Request::Pin {
            card,
            fingerprint,
            alias,
        } => {
            node.pin_contact(card, fingerprint, &alias)?;
            ok()
        }
        Request::Unpin { id } => {
            node.unpin_contact(id, now)?;
            ok()
        }
        Request::Approve { id, address } => {
            if let Some(value) = &address {
                nexus_net::address_for(id, value)?;
            }
            node.approve_neighbor(id, address.as_deref())?;
            mesh.refresh(node)?;
            ok()
        }
        Request::RemovePeer { id } => {
            node.remove_neighbor(id)?;
            mesh.refresh(node)?;
            ok()
        }
        Request::Contacts => Ok(serde_json::to_value(node.contacts()?)?),
        Request::Topology => Ok(serde_json::to_value(mesh.topology())?),
        Request::ExportPrekey { peer } => Ok(serde_json::to_value(node.export_prekey(peer, now)?)?),
        Request::ImportPrekey(prekey) => {
            node.import_prekey(&prekey, now)?;
            ok()
        }
        Request::Send {
            target,
            group,
            text,
        } => Ok(json!({"id": hex::encode(node.send_text(target, group, &text, now)?)})),
        Request::Messages {
            conversation,
            before,
            limit,
        } => Ok(serde_json::to_value(node.messages(
            conversation,
            before,
            limit.min(64),
            now,
        )?)?),
        Request::GroupCreate { title } => {
            Ok(json!({"id": hex::encode(node.create_group(&title, now)?)}))
        }
        Request::Invite { group, peer } => {
            Ok(json!({"token": hex::encode(node.invite(group, peer, now)?)}))
        }
        Request::AcceptInvite { token } => {
            node.accept_invite(token, now)?;
            ok()
        }
        Request::RemoveMember { group, peer } => {
            node.remove_member(group, peer, now)?;
            ok()
        }
        Request::Reinvite { group, peer } => {
            Ok(json!({"token": hex::encode(node.reinvite(group, peer, now)?)}))
        }
        Request::Groups => Ok(serde_json::to_value(node.groups()?)?),
        Request::Invitations => Ok(serde_json::to_value(node.invitations(now)?)?),
        Request::Offer {
            target,
            group,
            path,
        } => Ok(json!({"id": hex::encode(node.offer_file(target, group, &path, now)?)})),
        Request::AcceptFile { id } => {
            node.accept_file(id, now)?;
            ok()
        }
        Request::CancelFile { id } => {
            node.cancel_file(id, now)?;
            ok()
        }
        Request::ExportFile { id, path } => {
            node.export_file(id, &path)?;
            ok()
        }
        Request::Transfers => Ok(serde_json::to_value(node.transfers()?)?),
        Request::Diagnostics => Ok(serde_json::to_value(node.diagnostics()?)?),
        Request::Dashboard { conversation } => Ok(json!({
            "messages": node.messages(conversation, None, 24, now)?,
            "contacts": node.contacts()?,
            "groups": node.groups()?,
            "invitations": node.invitations(now)?,
            "transfers": node.transfers()?,
            "topology": mesh.topology(),
        })),
    }
}

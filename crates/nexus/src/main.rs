mod control;
mod ui;

use std::{
    io::{IsTerminal, Read},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use nexus_core::{ContactCard, Id, Limits, Node, Prekey, parse_id, peer_id};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use control::Request;

#[derive(Parser)]
#[command(version, about = "Encrypted delay-tolerant mesh messaging")]
struct Cli {
    #[arg(long, global = true, default_value = ".nexus")]
    profile: PathBuf,
    #[arg(long, global = true)]
    passphrase_fd: Option<u32>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(subcommand)]
    Node(NodeCommand),
    #[command(subcommand)]
    Peer(PeerCommand),
    #[command(subcommand)]
    Contact(ContactCommand),
    #[command(subcommand)]
    Message(MessageCommand),
    #[command(subcommand)]
    Group(GroupCommand),
    #[command(subcommand)]
    File(FileCommand),
    Diagnostics,
    Tui,
    #[command(subcommand)]
    Sim(SimCommand),
    #[command(subcommand)]
    Bench(BenchCommand),
}

#[derive(Subcommand)]
enum NodeCommand {
    Init,
    Start {
        #[arg(long)]
        tcp: Option<String>,
        #[arg(long)]
        quic: Option<String>,
        #[arg(long)]
        lan: bool,
        #[arg(long)]
        limits: Option<PathBuf>,
    },
    Status,
    Stop,
}

#[derive(Subcommand)]
enum PeerCommand {
    Approve {
        id: String,
        #[arg(long)]
        address: Option<String>,
    },
    Remove {
        id: String,
    },
    List,
}

#[derive(Subcommand)]
enum ContactCommand {
    Card,
    Inspect {
        path: PathBuf,
    },
    Pin {
        path: PathBuf,
        #[arg(long)]
        fingerprint: String,
        #[arg(long, default_value = "")]
        alias: String,
    },
    Unpin {
        id: String,
    },
    List,
    ExportPrekey {
        #[arg(long = "for")]
        peer: String,
    },
    ImportPrekey {
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum MessageCommand {
    Send {
        target: String,
        #[arg(long)]
        group: bool,
    },
    List {
        #[arg(long)]
        conversation: Option<String>,
        #[arg(long)]
        before: Option<i64>,
        #[arg(long, default_value_t = 30)]
        limit: u16,
    },
}

#[derive(Subcommand)]
enum GroupCommand {
    Create { title: String },
    Invite { group: String, peer: String },
    Accept { token: String },
    Remove { group: String, peer: String },
    Reinvite { group: String, peer: String },
    List,
    Invitations,
}

#[derive(Subcommand)]
enum FileCommand {
    Offer {
        target: String,
        path: PathBuf,
        #[arg(long)]
        group: bool,
    },
    Accept {
        id: String,
    },
    Cancel {
        id: String,
    },
    Export {
        id: String,
        path: PathBuf,
    },
    List,
}

#[derive(Subcommand)]
enum SimCommand {
    Run {
        #[arg(long, default_value = "five-node-partition")]
        scenario: String,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum BenchCommand {
    Run {
        #[arg(long, default_value_t = 42)]
        seed: u64,
        #[arg(long, default_value_t = 100)]
        messages: usize,
    },
}

pub fn now_ms() -> u64 {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn read_text(input: impl Read, limit: usize) -> Result<String> {
    let mut data = String::new();
    input.take((limit + 1) as u64).read_to_string(&mut data)?;
    ensure!(data.len() <= limit, "input exceeds {limit} bytes");
    Ok(data)
}

fn password(fd: Option<u32>) -> Result<Zeroizing<String>> {
    let password = match fd {
        Some(fd) => {
            let file = std::fs::File::open(format!("/proc/self/fd/{fd}"))
                .context("open inherited passphrase descriptor")?;
            let mut value = read_text(file, 1026)?;
            if value.ends_with('\n') {
                value.pop();
                if value.ends_with('\r') {
                    value.pop();
                }
            }
            value
        }
        None => {
            ensure!(
                std::io::stdin().is_terminal(),
                "supply --passphrase-fd in noninteractive sessions"
            );
            rpassword::prompt_password("Nexus passphrase: ")?
        }
    };
    Ok(Zeroizing::new(password))
}

fn read_card(path: &std::path::Path) -> Result<ContactCard> {
    ContactCard::decode(&read_text(std::fs::File::open(path)?, 2048)?)
}

fn output(value: &impl serde::Serialize) -> Result<()> {
    serde_json::to_writer_pretty(std::io::stdout().lock(), value)?;
    println!();
    Ok(())
}

pub(crate) fn card_value(card: &ContactCard) -> Result<Value> {
    Ok(json!({
        "id": hex::encode(card.root),
        "peer_id": peer_id(card.root)?.to_string(),
        "fingerprint": hex::encode(card.fingerprint()),
        "card": card.encode()
    }))
}

fn id_opt(value: Option<String>) -> Result<Option<Id>> {
    value.map(|id| parse_id(&id)).transpose()
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let request = match cli.command {
        Command::Node(NodeCommand::Init) => {
            let node = Node::open(
                &cli.profile,
                &password(cli.passphrase_fd)?,
                Limits::default(),
            )?;
            return output(&card_value(&node.card())?);
        }
        Command::Node(NodeCommand::Start {
            tcp,
            quic,
            lan,
            limits,
        }) => {
            let limits = limits
                .map(|path| -> Result<Limits> {
                    Ok(serde_json::from_str(&read_text(
                        std::fs::File::open(path)?,
                        4096,
                    )?)?)
                })
                .transpose()?
                .unwrap_or_default();
            let host = if lan { "0.0.0.0" } else { "127.0.0.1" };
            let tcp = tcp.unwrap_or_else(|| format!("/ip4/{host}/tcp/17830"));
            let quic = quic.unwrap_or_else(|| format!("/ip4/{host}/udp/17831/quic-v1"));
            let node = Node::open(&cli.profile, &password(cli.passphrase_fd)?, limits)?;
            return control::serve(node, &cli.profile, &tcp, &quic, lan).await;
        }
        Command::Node(NodeCommand::Status) => Request::Status,
        Command::Node(NodeCommand::Stop) => Request::Stop,
        Command::Peer(PeerCommand::Approve { id, address }) => Request::Approve {
            id: parse_id(&id)?,
            address,
        },
        Command::Peer(PeerCommand::Remove { id }) => Request::RemovePeer { id: parse_id(&id)? },
        Command::Peer(PeerCommand::List) => Request::Topology,
        Command::Contact(ContactCommand::Card) => Request::Card,
        Command::Contact(ContactCommand::Inspect { path }) => {
            return output(&card_value(&read_card(&path)?)?);
        }
        Command::Contact(ContactCommand::Pin {
            path,
            fingerprint,
            alias,
        }) => Request::Pin {
            card: read_card(&path)?,
            fingerprint: parse_id(&fingerprint)?,
            alias,
        },
        Command::Contact(ContactCommand::Unpin { id }) => Request::Unpin { id: parse_id(&id)? },
        Command::Contact(ContactCommand::List) => Request::Contacts,
        Command::Contact(ContactCommand::ExportPrekey { peer }) => Request::ExportPrekey {
            peer: parse_id(&peer)?,
        },
        Command::Contact(ContactCommand::ImportPrekey { path }) => {
            let key: Prekey = serde_json::from_str(&read_text(std::fs::File::open(path)?, 8192)?)?;
            Request::ImportPrekey(Box::new(key))
        }
        Command::Message(MessageCommand::Send { target, group }) => Request::Send {
            target: parse_id(&target)?,
            group,
            text: read_text(std::io::stdin().lock(), 16 * 1024)?,
        },
        Command::Message(MessageCommand::List {
            conversation,
            before,
            limit,
        }) => Request::Messages {
            conversation: id_opt(conversation)?,
            before,
            limit,
        },
        Command::Group(GroupCommand::Create { title }) => Request::GroupCreate { title },
        Command::Group(GroupCommand::Invite { group, peer }) => Request::Invite {
            group: parse_id(&group)?,
            peer: parse_id(&peer)?,
        },
        Command::Group(GroupCommand::Accept { token }) => Request::AcceptInvite {
            token: parse_id(&token)?,
        },
        Command::Group(GroupCommand::Remove { group, peer }) => Request::RemoveMember {
            group: parse_id(&group)?,
            peer: parse_id(&peer)?,
        },
        Command::Group(GroupCommand::Reinvite { group, peer }) => Request::Reinvite {
            group: parse_id(&group)?,
            peer: parse_id(&peer)?,
        },
        Command::Group(GroupCommand::List) => Request::Groups,
        Command::Group(GroupCommand::Invitations) => Request::Invitations,
        Command::File(FileCommand::Offer {
            target,
            group,
            path,
        }) => Request::Offer {
            target: parse_id(&target)?,
            group,
            path: path.canonicalize()?,
        },
        Command::File(FileCommand::Accept { id }) => Request::AcceptFile { id: parse_id(&id)? },
        Command::File(FileCommand::Cancel { id }) => Request::CancelFile { id: parse_id(&id)? },
        Command::File(FileCommand::Export { id, path }) => {
            let path = std::path::absolute(path)?;
            Request::ExportFile {
                id: parse_id(&id)?,
                path,
            }
        }
        Command::File(FileCommand::List) => Request::Transfers,
        Command::Diagnostics => Request::Diagnostics,
        Command::Tui => return ui::run(&cli.profile).await,
        Command::Sim(SimCommand::Run {
            scenario,
            seed,
            json,
        }) => {
            ensure!(
                scenario == "five-node-partition",
                "unknown scenario: {scenario}"
            );
            let trace = nexus_sim::five_node_partition(seed)?;
            if json {
                return output(&trace);
            }
            for event in trace.milestones {
                println!("{:>6} ms  {}", event.elapsed_ms, event.event);
            }
            println!(
                "{} recipient copy, {} packets dropped",
                trace.recipient_copies, trace.dropped_packets
            );
            return Ok(());
        }
        Command::Bench(BenchCommand::Run { seed, messages }) => {
            let result = nexus_sim::benchmark(seed, messages, env!("NEXUS_RUSTC"))?;
            return output(&result);
        }
    };
    output(&control::call(&cli.profile, request).await?)
}

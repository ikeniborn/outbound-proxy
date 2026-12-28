//! Shared action validation and a private, line-oriented operator protocol.

use crate::{
    bootstrap,
    catalog::Entry,
    network::Inventory,
    operations::{Action, Owner, View},
    strict_json, Error,
};
use clap::{error::ErrorKind, ArgAction, Parser};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs::File,
    io::{self, IsTerminal, Read, Write},
    os::{fd::AsFd, unix::fs::MetadataExt},
    path::Path,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    time::timeout,
};
use zeroize::Zeroizing;

const INVALID: &str = "Invalid proxy command";
const FAILED: &str = "Container command failed. Check the local supervisor and input.";
const ACTIONS: &str =
    "{status,list,enable,disable,recover,tick,ui,add,update,priority,use,remove,check,port,docker,failover}";

fn toggle(raw: &str) -> Result<bool, &'static str> {
    match raw {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err("Invalid option"),
    }
}

// Credentials are accepted over the private protocol, never in argv.
// Empty struct variants retain strict field checking for no-argument actions.
#[derive(Parser, Serialize, Deserialize)]
#[command(name = "outbound-proxy", disable_help_subcommand = true)]
#[serde(tag = "action", rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) enum Command {
    Status {},
    List {},
    Enable {},
    Disable {},
    Recover {},
    Tick {},
    #[serde(skip)]
    Ui {},
    Add {
        name: String,
        #[arg(skip)]
        uri: String,
        #[arg(long)]
        #[serde(skip_serializing_if = "Option::is_none")]
        profile: Option<String>,
    },
    Priority {
        name: String,
        position: usize,
    },
    Update {
        name: String,
        #[arg(long)]
        #[serde(skip_serializing_if = "Option::is_none")]
        new_name: Option<String>,
        #[arg(skip)]
        #[serde(skip_serializing_if = "Option::is_none")]
        uri: Option<String>,
    },
    Use {
        name: String,
    },
    Remove {
        name: String,
        #[arg(skip)]
        #[serde(skip_serializing_if = "Option::is_none")]
        generation: Option<String>,
    },
    Check {
        name: String,
    },
    #[command(skip)]
    CheckAll {},
    Port {
        #[arg(allow_negative_numbers = true)]
        value: i64,
    },
    Docker {
        #[arg(value_parser = toggle, action = ArgAction::Set)]
        value: bool,
    },
    Failover {
        #[arg(value_parser = toggle, action = ArgAction::Set)]
        value: bool,
    },
}

impl Command {
    pub(crate) fn parse_json(raw: &[u8], panel: bool) -> Option<Self> {
        let data = strict_json::<Self>(raw)?;
        let valid = match &data {
            Self::Status {} | Self::List {} | Self::Recover {} | Self::Tick {} => !panel,
            Self::CheckAll {} => panel,
            Self::Ui {} => false,
            Self::Add { name, uri, .. } => !name.is_empty() && !uri.is_empty(),
            Self::Update { name, uri, .. } => {
                !name.is_empty() && uri.as_ref().is_none_or(|s| !s.is_empty())
            }
            Self::Use { name } | Self::Remove { name, .. } | Self::Check { name } => {
                !name.is_empty()
            }
            Self::Port { value } => (1024..=65535).contains(value),
            _ => true,
        };
        valid.then_some(data)
    }

    pub(crate) fn operation(self) -> Action {
        match self {
            Self::Status {} => Action::Status,
            Self::List {} => Action::List,
            Self::Enable {} => Action::Enable,
            Self::Disable {} => Action::Disable,
            Self::Recover {} => Action::Recover,
            Self::Tick {} => Action::Tick,
            Self::Add { name, uri, profile } => {
                let entry = Entry {
                    name,
                    uri,
                    dns: Default::default(),
                };
                match profile {
                    Some(name) => Action::AddToProfile(entry, name),
                    None => Action::Add(entry),
                }
            }
            Self::Update {
                name,
                new_name,
                uri,
            } => Action::Update {
                name,
                new_name,
                uri,
            },
            Self::Priority { name, position } => Action::Priority { name, position },
            Self::Use { name } => Action::Use(name),
            Self::Remove { name, generation } => match generation {
                Some(generation) => Action::RemoveAt { name, generation },
                None => Action::Remove(name),
            },
            Self::Check { name } => Action::Check(name),
            Self::Port { .. } => Action::Port,
            Self::Docker { value } => Action::Docker(value),
            Self::Failover { value } => Action::Failover(value),
            Self::CheckAll {} | Self::Ui {} => unreachable!("Handled by the local interface"),
        }
    }
}

#[derive(Clone)]
pub struct Service {
    pub(crate) owner: Owner,
    pub(crate) inventory: Option<Inventory>,
}

impl Service {
    pub fn new(owner: Owner, inventory: Option<Inventory>) -> Self {
        Self { owner, inventory }
    }

    pub(crate) async fn run(&self, action: Action) -> Result<View, Error> {
        let mut view = self.owner.run(action).await?;
        if let (Some(inventory), Some(name)) = (&self.inventory, view.bridge["name"].as_str()) {
            if let Some(bridge) = inventory.status(name).await {
                view.bridge = json!(bridge);
            }
        }
        Ok(view)
    }

    pub async fn serve(&self, mut stream: UnixStream) {
        let mut raw = Zeroizing::new(Vec::new());
        let mut input = BufReader::new(&mut stream).take(131072);
        let read = timeout(Duration::from_secs(15), input.read_until(b'\n', &mut raw)).await;
        if !matches!(read, Ok(Ok(_))) {
            return;
        }
        let reply = if !raw.ends_with(b"\n") || serde_json::from_slice::<Value>(&raw).is_err() {
            json!({"error":"Proxy operation failed"})
        } else if let Some(command) = Command::parse_json(&raw, false) {
            match self.run(command.operation()).await {
                Ok(view) => json!(view),
                Err(error) => json!({"error":error.to_string()}),
            }
        } else {
            json!({"error":INVALID})
        };
        let _ = timeout(
            Duration::from_secs(15),
            stream.write_all(format!("{reply}\n").as_bytes()),
        )
        .await;
    }
}

fn credential(input: impl Read + AsFd + IsTerminal) -> io::Result<String> {
    if input.is_terminal() {
        return rpassword::prompt_password("HTTPS or VLESS URI: ");
    }
    let file = File::from(input.as_fd().try_clone_to_owned()?).metadata()?;
    if file.is_file() {
        let sudo_uid = std::env::var("SUDO_UID")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if file.mode() & 0o077 != 0 || ![0, sudo_uid].contains(&file.uid()) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    let mut value = Zeroizing::new(String::new());
    if input.take(65537).read_to_string(&mut value)? > 65536 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    Ok(std::mem::take(&mut value))
}

fn invoke(
    mut command: Command,
    path: &Path,
    input: impl Read + AsFd + IsTerminal,
) -> io::Result<Value> {
    bootstrap::check_control(path)?;
    match &mut command {
        Command::Add { uri, .. } => *uri = credential(input)?,
        Command::Update { uri, .. } => {
            let value = credential(input)?;
            *uri = (!value.is_empty()).then_some(value);
        }
        _ => {}
    }
    let mut socket = std::os::unix::net::UnixStream::connect(path)?;
    socket.set_read_timeout(Some(Duration::from_secs(120)))?;
    socket.set_write_timeout(Some(Duration::from_secs(120)))?;
    serde_json::to_writer(&mut socket, &command)?;
    socket.write_all(b"\n")?;
    let result: Value = serde_json::from_reader(io::BufReader::new(socket))?;
    if !result.is_object() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(result)
}

// Keep the original argument parser's output. Never print parser diagnostics,
// since an unrecognized argument can contain a credential.
fn usage(action: &str, help: bool) -> String {
    let field = match action {
        "docker" | "failover" => "{on,off}",
        "port" => "value",
        "priority" => "name position",
        "update" => "name [--new-name NEW_NAME]",
        "add" | "use" | "remove" | "check" => "name",
        "status" | "list" | "enable" | "disable" | "recover" | "tick" | "ui" => "",
        _ => ACTIONS,
    };
    let mut text = match field {
        ACTIONS => format!("usage: outbound-proxy [-h]\n                      {ACTIONS}\n                      ...\n"),
        "" => format!("usage: outbound-proxy {action} [-h]\n"),
        _ => format!("usage: outbound-proxy {action} [-h] {field}\n"),
    };
    if help {
        if !field.is_empty() {
            text.push_str(&format!("\npositional arguments:\n  {field}\n"));
        }
        let spaces = if field == ACTIONS { 12 } else { 2 };
        text.push_str(&format!(
            "\noptions:\n  -h, --help{}show this help message and exit\n",
            " ".repeat(spaces)
        ));
    } else {
        text.push_str("Invalid arguments. See --help. Supply credentials on standard input.\n");
    }
    text
}

pub fn cli(
    args: Vec<String>,
    path: &Path,
    input: impl Read + AsFd + IsTerminal,
    out: &mut impl Write,
    err: &mut impl Write,
) -> i32 {
    let command = match Command::try_parse_from(
        std::iter::once("outbound-proxy").chain(args.iter().map(String::as_str)),
    ) {
        Ok(Command::Ui {}) => {
            let _ = writeln!(out, "http://127.0.0.1:18890/");
            return 0;
        }
        Ok(command) => command,
        Err(error) => {
            let action = args.first().map_or("", String::as_str);
            if error.kind() == ErrorKind::DisplayHelp {
                let _ = write!(out, "{}", usage(action, true));
                return 0;
            }
            let subcommand = matches!(
                error.kind(),
                ErrorKind::MissingRequiredArgument | ErrorKind::ValueValidation
            );
            let _ = write!(
                err,
                "{}",
                usage(if subcommand { action } else { "" }, false)
            );
            return 2;
        }
    };
    match invoke(command, path, input) {
        Ok(value) if value.get("error").is_none() => {
            let _ = writeln!(out, "{value:#}");
            0
        }
        Ok(value) => {
            let _ = writeln!(err, "{}", value["error"].as_str().unwrap_or(FAILED));
            1
        }
        Err(_) => {
            let _ = writeln!(err, "{FAILED}");
            1
        }
    }
}

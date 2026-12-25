//! Translate both wrapper syntaxes. Registry selection is a bootstrap operation.
use crate::{gateway::GatewayRequest, preflight, Config, DeployError, Result};
use clap::{Parser, ValueEnum};
use std::path::PathBuf;

pub const REPOSITORY: &str = "ghcr.io/ikeniborn/outbound-proxy";

pub fn local_id(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

pub fn digest(value: &str) -> bool {
    value
        .split_once('@')
        .is_some_and(|(repo, hash)| repo == REPOSITORY && local_id(hash))
}

pub fn immutable(value: &str) -> bool {
    local_id(value) || digest(value)
}

fn tag(value: &str) -> bool {
    value.split_once(':').is_some_and(|(repo, tag)| {
        repo == REPOSITORY
            && (1..=128).contains(&tag.len())
            && !tag.starts_with(['-', '.'])
            && tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Action {
    Install,
    Reconfigure,
    Rollback,
    Status,
    Remove,
    RestoreLan,
}

#[derive(Debug, Parser)]
#[command(name = "docker-proxy", disable_help_flag = true)]
pub struct Options {
    #[arg(ignore_case = true)]
    pub action: Action,
    #[arg(long)]
    pub image: Option<String>,
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    #[arg(long)]
    port: Option<u16>,
    #[arg(long, requires = "subnet", conflicts_with = "local_only")]
    pub(crate) lan: Option<String>,
    #[arg(long, requires = "lan", conflicts_with = "local_only")]
    subnet: Option<String>,
    #[arg(long)]
    local_only: bool,
    #[arg(long, conflicts_with = "no_clients")]
    clients: bool,
    #[arg(long)]
    no_clients: bool,
    #[arg(long, conflicts_with = "no_inventory")]
    inventory: bool,
    #[arg(long)]
    no_inventory: bool,
    #[arg(long, value_parser=crate::https::read_config, conflicts_with = "no_https")]
    https_config: Option<crate::https::HttpsConfig>,
    #[arg(long)]
    no_https: bool,
    #[command(flatten)]
    pub(crate) gateway: GatewayRequest,
}

impl Options {
    pub fn process() -> Result<Self> {
        let args = std::env::args_os()
            .skip(1)
            .map(|s| {
                s.into_string()
                    .map_err(|_| DeployError("Invalid installer argument."))
            })
            .collect::<Result<Vec<_>>>()?;
        let options = Self::parse(&args.iter().map(String::as_str).collect::<Vec<_>>())?;
        if !cfg!(windows) && options.state_dir.is_some() {
            return Err(DeployError("StateDir applies only to Windows."));
        }
        Ok(options)
    }

    pub fn parse(args: &[&str]) -> Result<Self> {
        if args
            .windows(2)
            .any(|pair| pair[0].eq_ignore_ascii_case("-Action") && pair[1].starts_with('-'))
            || args
                .last()
                .is_some_and(|s| s.eq_ignore_ascii_case("-Action"))
        {
            return Err(DeployError("Missing PowerShell action."));
        }
        let normalized = args
            .iter()
            .filter(|s| !s.eq_ignore_ascii_case("-Action"))
            .map(|arg| match arg.to_ascii_lowercase().as_str() {
                "-image" => "--image",
                "-port" => "--port",
                "-lan" => "--lan",
                "-subnet" => "--subnet",
                "-localonly" => "--local-only",
                "-clients" => "--clients",
                "-noclients" => "--no-clients",
                "-inventory" => "--inventory",
                "-noinventory" => "--no-inventory",
                "-statedir" => "--state-dir",
                _ => arg,
            });
        let result = Self::try_parse_from(std::iter::once("docker-proxy").chain(normalized))
            .map_err(|_| DeployError("Invalid installer action or options."))?;
        let modifies = result.image.is_some()
            || result.port.is_some()
            || result.lan.is_some()
            || result.local_only
            || result.clients
            || result.no_clients
            || result.inventory
            || result.no_inventory
            || result.https_config.is_some()
            || result.no_https
            || result.gateway.requested();
        result.gateway.validate()?;
        if modifies && !matches!(result.action, Action::Install | Action::Reconfigure) {
            return Err(DeployError(
                "Deployment options apply only to install and reconfigure.",
            ));
        }
        if result.port.is_some_and(|p| !valid_port(p)) {
            return Err(DeployError(
                "Select port 1024 through 65535, excluding 18889 and 18890.",
            ));
        }
        if result
            .image
            .as_deref()
            .is_some_and(|id| !immutable(id) && !tag(id))
        {
            return Err(DeployError(
                "Select a reviewed tag, digest or full local image ID.",
            ));
        }
        if (result.action == Action::RestoreLan && result.state_dir.is_some())
            || result
                .state_dir
                .as_ref()
                .is_some_and(|p| p.as_os_str().is_empty())
        {
            return Err(DeployError("Select a private state directory."));
        }
        Ok(result)
    }

    pub fn candidate(&self, active: Option<&Config>, selected: Option<&str>) -> Result<Config> {
        if self.action != Action::Install
            && (self.action != Action::Reconfigure || active.is_none())
        {
            return Err(DeployError("Install the service before reconfiguration."));
        }
        self.validate_selection(selected)?;
        let image = selected
            .or_else(|| active.map(|c| c.image.as_str()))
            .ok_or(DeployError("Installation requires an image."))?;
        let keep_lan = !self.local_only && self.lan.is_none();
        let inherited = active.filter(|_| keep_lan);
        let config = Config {
            image: image.into(),
            port: self.port.or(active.map(|c| c.port)).unwrap_or(18888),
            clients: self.clients || (!self.no_clients && active.is_some_and(|c| c.clients)),
            inventory: self.inventory
                || (!self.no_inventory && active.is_some_and(|c| c.inventory)),
            lan: self
                .lan
                .clone()
                .or_else(|| inherited.and_then(|c| c.lan.clone())),
            subnet: self
                .subnet
                .clone()
                .or_else(|| inherited.and_then(|c| c.subnet.clone())),
            interface: inherited.and_then(|c| c.interface.clone()),
            https: if self.no_https {
                None
            } else {
                self.https_config
                    .clone()
                    .or_else(|| active.and_then(|c| c.https.clone()))
            },
            gateway: self
                .gateway
                .select(active.and_then(|c| c.gateway.as_ref()))?,
        };
        preflight::proxy_settings(&config)?;
        Ok(config)
    }
}

pub(crate) fn valid_port(port: u16) -> bool {
    !matches!(port, 0..=1023 | 18889 | 18890)
}

pub struct Images {
    pub selected: Option<String>,
    pub utility: String,
    pub from_tag: bool,
}
impl Options {
    fn validate_selection(&self, selected: Option<&str>) -> Result<()> {
        match (self.image.as_deref(), selected) {
            (Some(reference), Some(id))
                if (tag(reference) && digest(id)) || (immutable(reference) && reference == id) =>
            {
                Ok(())
            }
            (None, None) => Ok(()),
            _ => Err(DeployError(
                "The verified image does not match the requested reference.",
            )),
        }
    }

    pub fn images(&self, runner: &dyn crate::Runner) -> Result<Images> {
        let selected = runner.var("OP_SELECTED_IMAGE");
        self.validate_selection(selected.as_deref())?;
        let utility = runner
            .var("OP_UTILITY_IMAGE")
            .filter(|s| immutable(s))
            .ok_or(DeployError("Missing or invalid trusted utility image."))?;
        Ok(Images {
            selected,
            utility,
            from_tag: self.image.as_deref().is_some_and(tag),
        })
    }
}

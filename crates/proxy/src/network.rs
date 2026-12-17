//! Inventory policy and the service end of the private helper channel.

use crate::{runtime::Network, strict_json, Error};
use inventory::{network_name, Bridge, REQUEST, RESPONSE_LIMIT};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::Mutex,
    time::timeout,
};

pub struct Configuration {
    pub network: Network,
    pub inventory: bool,
}

pub fn configured(env: &HashMap<String, String>) -> Result<Configuration, Error> {
    let network = Network::configured(env)?;
    network_name(&network.inventory_network).ok_or(Error::Network)?;
    let inventory = env.get("OP_INVENTORY").is_some_and(|v| v == "1");
    if inventory && !network.docker_supported() {
        return Err(Error::Network);
    }
    Ok(Configuration { network, inventory })
}

#[derive(Clone)]
pub struct Inventory(Arc<Mutex<Option<UnixStream>>>);

impl Inventory {
    pub fn new(channel: UnixStream) -> Self {
        Self(Arc::new(Mutex::new(Some(channel))))
    }

    pub(crate) async fn status(&self, name: &str) -> Option<Bridge> {
        // Time spent waiting for an earlier inspection must not consume
        // the deadline of the next exchange or invalidate its channel.
        let limit = Duration::from_secs(3);
        let mut slot = timeout(limit, self.0.lock()).await.ok()?;
        timeout(limit, async {
            // Do not reuse the stream if cancellation interrupts a request.
            let mut channel = slot.take()?;
            channel.write_all(REQUEST).await.ok()?;
            let mut data = Vec::new();
            BufReader::new(&mut channel)
                .take(RESPONSE_LIMIT as u64)
                .read_until(b'\n', &mut data)
                .await
                .ok()?;
            let bridge: Bridge = strict_json(data.strip_suffix(b"\n")?)?;
            if !bridge.matches(name) {
                return None;
            }
            *slot = Some(channel);
            Some(bridge)
        })
        .await
        .ok()
        .flatten()
    }
}

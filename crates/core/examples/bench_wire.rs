use qp2p_core::{
    route,
    wire::{
        pump::{self, PumpRoutes},
        StaticKeys, WireConfig, WirePeer,
    },
};
use std::{
    sync::{Arc, RwLock},
    time::Duration,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let a: Vec<String> = std::env::args().collect();
    let (me, other) = (a[1].parse::<u8>()?, 3 - a[1].parse::<u8>()?);
    let keys = |n: u8| StaticKeys::from_secret([n * 7; 32]);
    let peer_pub = *keys(other).public();
    let peer = WirePeer::bind(
        WireConfig {
            keys: keys(me),
            network_id: "bench".into(),
            psk: None,
            ipv6: false,
        },
        "0.0.0.0:7000".parse()?,
    )
    .await?;
    let dev = route::open(&route::TunConfig {
        name: "qb0".into(),
        address: format!("10.64.0.{me}").parse()?,
        prefix: 16,
        mtu: 1420,
    })?;
    let link = route::spawn_io(dev, 1420);
    let mut r = PumpRoutes::new();
    r.add(
        format!("10.64.0.{other}").parse()?,
        peer_pub,
        vec![format!("192.168.99.{other}:7000").parse()?],
    );
    pump::run(
        peer,
        Some(link),
        Arc::new(RwLock::new(r)),
        Duration::from_secs(600),
        None,
    )
    .await
}

//! M1 的端到端验证：两个端点在同一台机器上跑真实 UDP + Noise 握手。
//!
//! 不碰 TUN、不碰信令，只验「握手能成、数据能过、漫游能认、垃圾包不回响」。

use std::net::SocketAddr;
use std::time::Duration;

use qp2p_core::wire::{Incoming, StaticKeys, WireConfig, WirePeer};
use tokio::time::timeout;

fn config(keys: StaticKeys) -> WireConfig {
    WireConfig {
        keys,
        network_id: "home".to_string(),
        psk: None,
    }
}

fn addr(peer: &WirePeer) -> SocketAddr {
    peer.local_addr
}

#[tokio::test]
async fn handshake_then_exchange() {
    let a_keys = StaticKeys::generate();
    let b_keys = StaticKeys::generate();
    let a_pub = *a_keys.public();
    let b_pub = *b_keys.public();

    let a = WirePeer::bind(config(a_keys), "127.0.0.1:0".parse().unwrap())
        .await
        .expect("bind a");
    let b = WirePeer::bind(config(b_keys), "127.0.0.1:0".parse().unwrap())
        .await
        .expect("bind b");

    // 握手前发数据：进持有队列，返回 false
    assert!(
        !a.send_or_hold(&b_pub, b"early").await.expect("hold"),
        "没有会话时应当只缓存"
    );

    a.connect(b_pub, &[addr(&b)]).await.expect("connect");

    let mut pkt = [0u8; 1600];
    let mut out = [0u8; 1600];

    // B 收到 init，回 resp
    let r = timeout(Duration::from_secs(5), b.recv(&mut pkt, &mut out))
        .await
        .expect("b 等 init 超时")
        .expect("b recv");
    match r {
        Incoming::Handshake { remote, .. } => assert_eq!(remote, a_pub, "B 应认出 A 的公钥"),
        _ => panic!("B 期待握手，收到别的"),
    }

    // A 收到 resp
    let r = timeout(Duration::from_secs(5), a.recv(&mut pkt, &mut out))
        .await
        .expect("a 等 resp 超时")
        .expect("a recv");
    match r {
        Incoming::Handshake { remote, .. } => assert_eq!(remote, b_pub),
        _ => panic!("A 期待握手"),
    }

    // 握手完成时会把持有队列冲刷出去：B 应该先收到 "early"
    let r = timeout(Duration::from_secs(5), b.recv(&mut pkt, &mut out))
        .await
        .expect("b 等持有包超时")
        .expect("b recv");
    match r {
        Incoming::Data { remote, len, .. } => {
            assert_eq!(remote, a_pub);
            assert_eq!(&out[..len], b"early", "持有队列应按序冲刷");
        }
        other => panic!("B 期待数据包，收到 {}", describe(&other)),
    }

    // 正常双向
    assert!(a.send(&b_pub, b"hello").await.expect("send"), "会话已建立");
    let r = timeout(Duration::from_secs(5), b.recv(&mut pkt, &mut out))
        .await
        .expect("b 等数据超时")
        .expect("b recv");
    match r {
        Incoming::Data { len, .. } => assert_eq!(&out[..len], b"hello"),
        other => panic!("B 期待数据包，收到 {}", describe(&other)),
    }

    assert!(b.send(&a_pub, b"pong").await.expect("send"), "B 也应能发");
    let r = timeout(Duration::from_secs(5), a.recv(&mut pkt, &mut out))
        .await
        .expect("a 等数据超时")
        .expect("a recv");
    match r {
        Incoming::Data { len, .. } => assert_eq!(&out[..len], b"pong"),
        other => panic!("A 期待数据包，收到 {}", describe(&other)),
    }

    assert_eq!(a.session_count().await, 1);
    assert_eq!(b.session_count().await, 1);
}

#[tokio::test]
async fn garbage_packets_get_no_reply() {
    let b_keys = StaticKeys::generate();
    let b = WirePeer::bind(config(b_keys), "127.0.0.1:0".parse().unwrap())
        .await
        .expect("bind b");

    // 直接往 B 的端口灌随机垃圾（不是本网络的类型掩码解不出合法类型）
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for _ in 0..8 {
        let junk = [0xAAu8; 120];
        sock.send_to(&junk, addr(&b)).await.unwrap();
    }

    let mut pkt = [0u8; 1600];
    let mut out = [0u8; 1600];
    let mut ignored = 0;
    for _ in 0..8 {
        let r = timeout(Duration::from_secs(2), b.recv(&mut pkt, &mut out))
            .await
            .expect("b 等垃圾包超时")
            .expect("b recv");
        match r {
            Incoming::Ignored(_) => ignored += 1,
            Incoming::Handshake { .. } => panic!("垃圾包不该触发握手"),
            Incoming::Data { .. } => panic!("垃圾包不该解出数据"),
        }
    }
    assert_eq!(ignored, 8);

    // B 一个包都没回（发了 0 个；除了启动时可能没有任何包）
    assert_eq!(b.packets_sent(), 0, "非法包零回应");
}

#[tokio::test]
async fn wrong_network_is_not_recognised() {
    let a_keys = StaticKeys::generate();
    let b_keys = StaticKeys::generate();
    let b_pub = *b_keys.public();

    let a = WirePeer::bind(
        WireConfig {
            keys: a_keys,
            network_id: "other-net".to_string(),
            psk: None,
        },
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .unwrap();
    let b = WirePeer::bind(config(b_keys), "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    a.connect(b_pub, &[addr(&b)]).await.unwrap();

    let mut pkt = [0u8; 1600];
    let mut out = [0u8; 1600];
    let r = timeout(Duration::from_secs(3), b.recv(&mut pkt, &mut out))
        .await
        .expect("b 超时")
        .expect("b recv");
    assert!(
        matches!(r, Incoming::Ignored(_)),
        "别的网络的 init 连类型都解不出（掩码不同）"
    );
}

fn describe(i: &Incoming) -> &'static str {
    match i {
        Incoming::Data { .. } => "Data",
        Incoming::Handshake { .. } => "Handshake",
        Incoming::Ignored(reason) => *reason,
    }
}

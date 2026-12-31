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
        ipv6: false,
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

    // B 收到 init，回 resp。init 前面有几个随机垃圾包，跳过
    let r = loop {
        let r = timeout(Duration::from_secs(5), b.recv(&mut pkt, &mut out))
            .await
            .expect("b 等 init 超时")
            .expect("b recv");
        if !matches!(r, Incoming::Ignored(_)) {
            break r;
        }
    };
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
            ipv6: false,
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
        Incoming::Ignored(reason) => reason,
    }
}

/// STUN 必须跑在隧道这个 socket 上：这里用一个假 STUN 服务器验证
/// `WirePeer::stun_probe` 拿到的映射，并确认响应不会污染会话收包路径。
#[tokio::test]
async fn stun_probe_reports_mapping_on_the_same_socket() {
    const COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

    /// 按 RFC 5389 拼一个带 XOR-MAPPED-ADDRESS 的绑定响应。
    fn binding_response(txid: [u8; 12], mapped: [u8; 4], port: u16) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0x0101u16.to_be_bytes());
        buf.extend_from_slice(&12u16.to_be_bytes());
        buf.extend_from_slice(&COOKIE);
        buf.extend_from_slice(&txid);
        buf.extend_from_slice(&0x0020u16.to_be_bytes());
        buf.extend_from_slice(&8u16.to_be_bytes());
        buf.extend_from_slice(&[0x00, 0x01]);
        buf.extend_from_slice(&(port ^ 0x2112).to_be_bytes());
        for (i, b) in mapped.iter().enumerate() {
            buf.push(b ^ COOKIE[i]);
        }
        buf
    }

    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 128];
        while let Ok((n, from)) = server.recv_from(&mut buf).await {
            // 响应里的 txid 必须回显请求里的，否则客户端对不上
            let txid: [u8; 12] = buf[8..20].try_into().unwrap();
            let resp = binding_response(txid, [198, 51, 100, 7], 40000);
            let _ = server.send_to(&resp, from).await;
            let _ = n;
        }
    });

    let peer = WirePeer::bind(
        config(StaticKeys::generate()),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .unwrap();
    // 响应由收包循环按 txid 回填，所以得有人一直在 recv（生产里是 pump 的收包任务）
    let reader = peer.clone();
    let pump = tokio::spawn(async move {
        let mut pkt = vec![0u8; 2048];
        let mut out = vec![0u8; 2048];
        while reader.recv(&mut pkt, &mut out).await.is_ok() {}
    });

    let observations = peer
        .stun_probe(&[server_addr.to_string()], Duration::from_secs(2))
        .await;
    pump.abort();
    assert_eq!(observations.len(), 1, "应当收到一条观测");
    assert_eq!(
        observations[0].1,
        "198.51.100.7:40000".parse::<SocketAddr>().unwrap()
    );
}

/// 黑洞检测：发了数据、对端一直不回，就到点摘掉会话（下个包重新握手）。
#[tokio::test]
async fn silent_peer_is_dropped_then_rehandshakes() {
    let a = WirePeer::bind(
        config(StaticKeys::generate()),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .unwrap();
    let b = WirePeer::bind(
        config(StaticKeys::generate()),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .unwrap();
    let b_pub = b.public_key();

    let a_pub = a.public_key();

    // 先把握手做成：两端都要有人驱动 recv，resp 才会被 A 收下并装进会话表
    a.connect(b_pub, &[b.local_addr]).await.unwrap();
    let mut pkt_a = vec![0u8; 2048];
    let mut out_a = vec![0u8; 2048];
    let mut pkt_b = vec![0u8; 2048];
    let mut out_b = vec![0u8; 2048];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if a.has_session(&b_pub).await && b.has_session(&a_pub).await {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "握手没在 3 秒内完成"
        );
        tokio::select! {
            _ = a.recv(&mut pkt_a, &mut out_a) => {}
            _ = b.recv(&mut pkt_b, &mut out_b) => {}
        }
    }

    // A 发数据，B 收下但**不回**（模拟黑洞的接收侧没了）
    assert!(a.send(&b_pub, b"hello").await.unwrap());
    // 握手后 A 会先发一个空的确认包，跳过它
    let mut got = b.recv(&mut pkt_b, &mut out_b).await;
    if matches!(got, Ok(Incoming::Data { len: 0, .. })) {
        got = b.recv(&mut pkt_b, &mut out_b).await;
    }
    match got {
        Ok(Incoming::Data { len, .. }) => assert_eq!(&out_b[..len], b"hello"),
        Ok(other) => panic!("B 收到的是 {}，不是数据", describe(&other)),
        Err(e) => panic!("B 收包失败：{e:#}"),
    }

    // 过了可疑阈值（3 秒，覆盖保活上限 + 高 RTT）A 应当把它摘掉
    tokio::time::sleep(Duration::from_millis(3300)).await;
    a.tick(Duration::from_secs(120)).await.unwrap();
    assert_eq!(a.session_count().await, 0, "发了没回应就该摘掉会话");
}

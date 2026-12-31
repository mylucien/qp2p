use qp2p_core::wire::{Incoming, StaticKeys, WireConfig, WirePeer};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::UdpSocket, time::timeout};

async fn peer() -> (Arc<WirePeer>, [u8; 32]) {
    let keys = StaticKeys::generate();
    let public = *keys.public();
    let cfg = WireConfig {
        keys,
        network_id: "home".into(),
        psk: None,
        ipv6: false,
    };
    (
        WirePeer::bind(cfg, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap(),
        public,
    )
}
/// 处理所有在途包，返回收到的非空数据
async fn drain(p: &WirePeer) -> Vec<Vec<u8>> {
    let (mut pkt, mut out, mut got) = (vec![0u8; 70000], vec![0u8; 70000], vec![]);
    while let Ok(r) = timeout(Duration::from_millis(150), p.recv(&mut pkt, &mut out)).await {
        if let Ok(Incoming::Data { len, .. }) = r {
            if len > 0 {
                got.push(out[..len].to_vec())
            }
        }
    }
    got
}
async fn establish(a: &WirePeer, b: &WirePeer, ap: [u8; 32], bp: [u8; 32]) {
    a.connect(bp, &[b.local_addr]).await.unwrap();
    drain(b).await;
    drain(a).await;
    a.send(&bp, b"ping").await.unwrap();
    drain(b).await;
    b.send(&ap, b"pong").await.unwrap();
    drain(a).await;
}

#[tokio::test]
async fn replayed_init_must_not_break_session() {
    let ((a, ap), (b, bp)) = (peer().await, peer().await);
    let sniffer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    a.connect(bp, &[b.local_addr, sniffer.local_addr().unwrap()])
        .await
        .unwrap();
    let mut init = [0u8; 2048];
    let n = sniffer.recv(&mut init).await.unwrap();
    drain(&b).await;
    drain(&a).await;
    a.send(&bp, b"before").await.unwrap();
    assert_eq!(drain(&b).await, vec![b"before".to_vec()]);
    let _ = ap;
    tokio::time::sleep(Duration::from_millis(10_500)).await;
    sniffer.send_to(&init[..n], b.local_addr).await.unwrap();
    drain(&b).await;
    a.send(&bp, b"after").await.unwrap();
    assert_eq!(
        drain(&b).await,
        vec![b"after".to_vec()],
        "重放旧 init 后真会话断了"
    );
}

#[tokio::test]
async fn first_packet_after_pause_must_survive_tick() {
    let ((a, ap), (b, bp)) = (peer().await, peer().await);
    establish(&a, &b, ap, bp).await;
    tokio::time::sleep(Duration::from_millis(3200)).await;
    a.send(&bp, b"x").await.unwrap();
    a.tick(Duration::from_secs(120)).await.unwrap(); // 回包还在路上时节拍到了
    assert_eq!(a.session_count().await, 1, "刚发一个包会话就被摘了");
}

#[tokio::test]
async fn simultaneous_handshake_must_converge() {
    let ((a, ap), (b, bp)) = (peer().await, peer().await);
    a.connect(bp, &[b.local_addr]).await.unwrap();
    b.connect(ap, &[a.local_addr]).await.unwrap();
    for _ in 0..2 {
        drain(&a).await;
        drain(&b).await;
    }
    a.send(&bp, b"a2b").await.unwrap();
    b.send(&ap, b"b2a").await.unwrap();
    let (at_b, at_a) = (drain(&b).await, drain(&a).await);
    assert_eq!((at_b.len(), at_a.len()), (1, 1), "(B 收到, A 收到)");
}

#[tokio::test]
async fn send_error_during_flush_must_not_surface_from_recv() {
    let ((a, _), (b, bp)) = (peer().await, peer().await);
    a.send_or_hold(&bp, &vec![0u8; 65500]).await.unwrap(); // 让冲刷时的 send 必然失败
    a.connect(bp, &[b.local_addr]).await.unwrap();
    drain(&b).await;
    let (mut pkt, mut out) = (vec![0u8; 70000], vec![0u8; 70000]);
    let r = timeout(Duration::from_secs(2), a.recv(&mut pkt, &mut out))
        .await
        .unwrap();
    assert!(
        r.is_ok(),
        "recv 返回 Err → pump 的收包任务会 break：{:#}",
        r.err().unwrap()
    );
}

#[tokio::test]
async fn keepalives_must_not_ping_pong() {
    let ((a, ap), (b, bp)) = (peer().await, peer().await);
    establish(&a, &b, ap, bp).await;
    let before = a.packets_sent() + b.packets_sent();
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(700)).await;
        a.tick(Duration::from_secs(120)).await.unwrap();
        b.tick(Duration::from_secs(120)).await.unwrap();
        drain(&a).await;
        drain(&b).await;
    }
    let extra = a.packets_sent() + b.packets_sent() - before;
    assert!(extra <= 1, "7 秒空闲里多发了 {extra} 个保活");
}

#[tokio::test]
async fn triggers_close_together_share_one_handshake() {
    let ((a, ap), (b, bp)) = (peer().await, peer().await);
    establish(&a, &b, ap, bp).await;
    // 静默恢复时会连着触发好几次；握手次数超过会话槽会挤掉对端还在用的旧会话
    for _ in 0..4 {
        a.connect(bp, &[b.local_addr]).await.unwrap();
    }
    drain(&b).await;
    drain(&a).await;
    b.send(&ap, b"on-old-or-new").await.unwrap();
    assert_eq!(drain(&a).await, vec![b"on-old-or-new".to_vec()]);
}

#[test]
fn every_packet_header_looks_different() {
    use qp2p_core::wire::header::{Cloak, DataHeader, DATA_HEADER_LEN};
    let cloak = Cloak::new("home", None);
    let mut seen = std::collections::HashSet::new();
    for counter in 0..200u64 {
        let mut pkt = [0u8; 48];
        DataHeader {
            receiver: 7,
            counter,
        }
        .write(&mut pkt, [1, 2, 3, 4]);
        pkt[32..40].copy_from_slice(&counter.wrapping_mul(0x9e3779b97f4a7c15).to_le_bytes()); // 充当标签
        let plain = pkt;
        cloak.apply(&mut pkt);
        assert!(seen.insert(pkt[..4].to_vec()), "前 4 字节重复");
        cloak.apply(&mut pkt);
        assert_eq!(&pkt[..DATA_HEADER_LEN], &plain[..DATA_HEADER_LEN]);
    }
}

#[tokio::test]
async fn passphrase_must_match() {
    use qp2p_core::wire::keys::psk_from_passphrase;
    async fn with(pass: &str) -> (Arc<WirePeer>, [u8; 32]) {
        let keys = StaticKeys::generate();
        let public = *keys.public();
        let psk = Some(psk_from_passphrase(pass, "home").unwrap());
        let cfg = WireConfig {
            keys,
            network_id: "home".into(),
            psk,
            ipv6: false,
        };
        (
            WirePeer::bind(cfg, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap(),
            public,
        )
    }
    for (other, ok) in [("correct horse", true), ("wrong passphrase", false)] {
        let ((a, _), (b, bp)) = (with("correct horse").await, with(other).await);
        a.connect(bp, &[b.local_addr]).await.unwrap();
        drain(&b).await;
        drain(&a).await;
        assert_eq!(a.has_session(&bp).await, ok, "对端口令 {other:?}");
    }
    assert!(psk_from_passphrase("short", "home").is_err());
}

/// 和产品里一样装上成员解析器：`member` 返回 false 的公钥视为不在目录里。
fn members(p: &WirePeer, allowed: Arc<std::sync::atomic::AtomicBool>) {
    p.set_ip_resolver(Arc::new(move |_| {
        allowed
            .load(std::sync::atomic::Ordering::Relaxed)
            .then_some(std::net::Ipv4Addr::new(10, 0, 0, 1))
    }));
}

fn ip_packet() -> Vec<u8> {
    let mut ip = vec![0u8; 28];
    (ip[0], ip[3], ip[9]) = (0x45, 28, 17);
    ip[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
    ip
}

#[tokio::test]
async fn non_member_cannot_connect_or_keep_sending() {
    let ((victim, vp), (other, _)) = (peer().await, peer().await);
    let allowed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    members(&victim, allowed.clone());

    other.connect(vp, &[victim.local_addr]).await.unwrap();
    drain(&victim).await;
    drain(&other).await;
    assert_eq!(victim.session_count().await, 0, "非成员握手成功了");

    // 成为成员后，重发的 init 能通过
    allowed.store(true, std::sync::atomic::Ordering::Relaxed);
    other.connect(vp, &[victim.local_addr]).await.unwrap();
    drain(&victim).await;
    drain(&other).await;
    other.send(&vp, &ip_packet()).await.unwrap();
    assert_eq!(drain(&victim).await, vec![ip_packet()]);

    // 被移出网络：已有会话也要断
    allowed.store(false, std::sync::atomic::Ordering::Relaxed);
    other.send(&vp, &ip_packet()).await.unwrap();
    assert!(drain(&victim).await.is_empty(), "移除后还能送包");
    assert_eq!(victim.session_count().await, 0);
}

#[tokio::test]
async fn traffic_on_old_session_must_not_cancel_rekey() {
    let ((a, ap), (b, bp)) = (peer().await, peer().await);
    establish(&a, &b, ap, bp).await;
    drain(&b).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    a.connect(bp, &[b.local_addr]).await.unwrap();
    b.send(&ap, b"old session traffic").await.unwrap(); // B 还没看到新 init
    drain(&a).await;
    drain(&b).await; // B 回 resp
    let (mut pkt, mut out) = (vec![0u8; 70000], vec![0u8; 70000]);
    let mut completed = false;
    while let Ok(r) = timeout(Duration::from_millis(150), a.recv(&mut pkt, &mut out)).await {
        completed |= matches!(r, Ok(Incoming::Handshake { .. }));
    }
    assert!(completed, "重协商被旧会话上的包取消了");
}

/// 关掉 IPv6 时：不建 v6 socket，对端即使报了 v6 地址也不会去试。
#[tokio::test]
async fn ipv6_disabled_never_uses_v6() {
    let keys = StaticKeys::generate();
    let peer = WirePeer::bind(
        WireConfig {
            keys,
            network_id: "home".into(),
            psk: None,
            ipv6: false,
        },
        "0.0.0.0:0".parse().unwrap(),
    )
    .await
    .unwrap();
    assert!(peer.local_addr6.is_none(), "关闭 IPv6 不应建 v6 socket");

    let other = StaticKeys::generate();
    let v6_only: SocketAddr = "[::1]:51820".parse().unwrap();
    let err = peer.connect(*other.public(), &[v6_only]).await;
    assert!(err.is_err(), "关闭 IPv6 时不应向 v6 候选发起握手");
}

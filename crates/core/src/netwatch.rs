//! 网卡地址 / 路由变化通知。Linux 用 netlink 订阅（事件驱动，不定时查询）；
//! Windows / Android 没有 netlink，按固定间隔比对地址集合。

use tokio::sync::mpsc;

pub struct NetWatch {
    rx: mpsc::Receiver<()>,
    _keep: mpsc::Sender<()>,
}

impl NetWatch {
    pub async fn changed(&mut self) {
        let _ = self.rx.recv().await;
    }

    pub fn start() -> Self {
        let (tx, rx) = mpsc::channel(1);
        #[cfg(target_os = "linux")]
        if let Err(e) = linux::spawn(tx.clone()) {
            tracing::info!("[net] 订阅不到网络变化事件：{e}");
        }
        #[cfg(not(target_os = "linux"))]
        watch::spawn(tx.clone());
        NetWatch { rx, _keep: tx }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use tokio::sync::mpsc;

    pub fn spawn(tx: mpsc::Sender<()>) -> std::io::Result<()> {
        // RTMGRP_LINK | IPV4_IFADDR | IPV4_ROUTE | IPV6_IFADDR
        const GROUPS: u32 = 0x1 | 0x10 | 0x40 | 0x100;
        // SAFETY: 全零是合法的 sockaddr_nl；fd 只在本函数和它起的线程里用
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let bound = unsafe {
            let mut addr: libc::sockaddr_nl = std::mem::zeroed();
            addr.nl_family = libc::AF_NETLINK as _;
            addr.nl_groups = GROUPS;
            libc::bind(
                fd,
                (&addr as *const libc::sockaddr_nl).cast(),
                std::mem::size_of_val(&addr) as _,
            )
        };
        if bound < 0 {
            let e = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
        std::thread::Builder::new()
            .name("netwatch".into())
            .spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    // 内容不解析：只要有变化，上层自己重新比对地址
                    let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
                    if n <= 0 {
                        let e = std::io::Error::last_os_error();
                        // ENOBUFS 表示丢了通知，当作有变化
                        if e.raw_os_error() != Some(libc::ENOBUFS)
                            && e.kind() != std::io::ErrorKind::Interrupted
                        {
                            break;
                        }
                    }
                    if let Err(mpsc::error::TrySendError::Closed(())) = tx.try_send(()) {
                        break;
                    }
                }
                unsafe { libc::close(fd) };
            })?;
        Ok(())
    }
}

/// 没有 netlink 的平台（Windows / Android）：定时比对地址集合。
/// 只在真的变了才通知，轮询本身很便宜（每 3 秒一次接口枚举）。
#[cfg(not(target_os = "linux"))]
mod watch {
    use std::time::Duration;
    use tokio::sync::mpsc;

    const EVERY: Duration = Duration::from_secs(3);

    pub fn spawn(tx: mpsc::Sender<()>) {
        let built = std::thread::Builder::new()
            .name("netwatch".into())
            .spawn(move || {
                let mut last = snapshot();
                loop {
                    std::thread::sleep(EVERY);
                    let now = snapshot();
                    if now == last {
                        continue;
                    }
                    last = now;
                    if let Err(mpsc::error::TrySendError::Closed(())) = tx.try_send(()) {
                        break;
                    }
                }
            });
        if let Err(e) = built {
            tracing::info!("[net] 网络变化轮询线程起不来：{e}");
        }
    }

    #[cfg(target_os = "android")]
    fn snapshot() -> Vec<String> {
        // Android 6 没有 getifaddrs（API 24 才有），整个 so 不能引用它。
        // 用出口地址近似：WiFi ↔ 移动网络切换一定能看出来。
        crate::socket::primary_ipv4()
            .map(|ip| vec![ip.to_string()])
            .unwrap_or_default()
    }

    #[cfg(not(target_os = "android"))]
    fn snapshot() -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(ifaces) = if_addrs::get_if_addrs() {
            for iface in ifaces {
                if iface.is_loopback() {
                    continue;
                }
                out.push(format!("{}={}", iface.name, iface.ip()));
            }
        }
        out.sort();
        out
    }
}

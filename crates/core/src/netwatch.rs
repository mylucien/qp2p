//! 网卡地址 / 路由变化通知。Linux 用 netlink 订阅（事件驱动，不定时查询）。
//! 其他平台返回一个永远不触发的通道，由各平台的外壳自己接系统回调。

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
            libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE)
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let bound = unsafe {
            let mut addr: libc::sockaddr_nl = std::mem::zeroed();
            addr.nl_family = libc::AF_NETLINK as _;
            addr.nl_groups = GROUPS;
            libc::bind(fd, (&addr as *const libc::sockaddr_nl).cast(), std::mem::size_of_val(&addr) as _)
        };
        if bound < 0 {
            let e = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
        std::thread::Builder::new().name("netwatch".into()).spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                // 内容不解析：只要有变化，上层自己重新比对地址
                let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
                if n <= 0 {
                    let e = std::io::Error::last_os_error();
                    // ENOBUFS 表示丢了通知，当作有变化
                    if e.raw_os_error() != Some(libc::ENOBUFS) && e.kind() != std::io::ErrorKind::Interrupted {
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

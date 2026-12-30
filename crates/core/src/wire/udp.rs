//! Linux 的 UDP GSO / GRO。其他平台退回逐包收发。

use std::io;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;

use socket2::{SockAddr, SockRef};
use tokio::io::Interest;
use tokio::net::UdpSocket;

const BUF: usize = 8 * 1024 * 1024;

/// 放大缓冲区并打开 GRO。失败都可以忽略（老内核 / 无权限）。
pub fn tune(sock: &UdpSocket) {
    let fd = sock.as_raw_fd();
    let set = |level, name, value: libc::c_int| unsafe {
        libc::setsockopt(fd, level, name, (&value as *const libc::c_int).cast(), 4)
    };
    // FORCE 版本能越过 rmem_max，需要 CAP_NET_ADMIN
    if set(libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, BUF as libc::c_int) != 0 {
        let _ = SockRef::from(sock).set_recv_buffer_size(BUF);
    }
    if set(libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, BUF as libc::c_int) != 0 {
        let _ = SockRef::from(sock).set_send_buffer_size(BUF);
    }
    set(libc::SOL_UDP, libc::UDP_GRO, 1);
}

/// 一次 sendmsg 发多个 `segment` 字节的数据报（最后一个可以短）。
pub async fn send_gso(
    sock: &UdpSocket,
    buf: &[u8],
    segment: usize,
    dst: SocketAddr,
) -> io::Result<()> {
    let addr = SockAddr::from(dst);
    sock.async_io(Interest::WRITABLE, || {
        let mut iov = libc::iovec {
            iov_base: buf.as_ptr() as *mut _,
            iov_len: buf.len(),
        };
        let mut control = [0u64; 8];
        // SAFETY: msghdr 引用的缓冲区都活到 sendmsg 返回
        unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_name = addr.as_ptr() as *mut _;
            msg.msg_namelen = addr.len();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            if buf.len() > segment {
                msg.msg_control = control.as_mut_ptr().cast();
                msg.msg_controllen = libc::CMSG_SPACE(2) as _;
                let c = libc::CMSG_FIRSTHDR(&msg);
                (*c).cmsg_level = libc::SOL_UDP;
                (*c).cmsg_type = libc::UDP_SEGMENT;
                (*c).cmsg_len = libc::CMSG_LEN(2) as _;
                std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<u16>(), segment as u16);
            }
            if libc::sendmsg(sock.as_raw_fd(), &msg, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    })
    .await
}

/// 非阻塞收一次。返回 `(总长度, 单个数据报长度, 来源)`。
pub fn try_recv_gro(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, usize, SocketAddr)> {
    sock.try_io(Interest::READABLE, || {
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut control = [0u64; 8];
        // SAFETY: storage 由 try_init 提供，recvmsg 只在给定长度内写
        let (n_seg, addr) = unsafe {
            SockAddr::try_init(|storage, len| {
                let mut msg: libc::msghdr = std::mem::zeroed();
                msg.msg_name = storage.cast();
                msg.msg_namelen = *len;
                msg.msg_iov = &mut iov;
                msg.msg_iovlen = 1;
                msg.msg_control = control.as_mut_ptr().cast();
                msg.msg_controllen = std::mem::size_of_val(&control) as _;
                let n = libc::recvmsg(sock.as_raw_fd(), &mut msg, 0);
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                *len = msg.msg_namelen;
                let mut seg = n as usize;
                let mut c = libc::CMSG_FIRSTHDR(&msg);
                while !c.is_null() {
                    if (*c).cmsg_level == libc::SOL_UDP && (*c).cmsg_type == libc::UDP_GRO {
                        seg = std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<libc::c_int>())
                            as usize;
                    }
                    c = libc::CMSG_NXTHDR(&msg, c);
                }
                Ok((n as usize, seg))
            })?
        };
        let src = addr
            .as_socket()
            .ok_or_else(|| io::Error::other("未知地址族"))?;
        Ok((n_seg.0, n_seg.1.max(1), src))
    })
}

//! virtio-net 头、TCP 分段（读方向）与合并（写方向）。只处理 IPv4。

pub const HDR: usize = 10;
const NEEDS_CSUM: u8 = 1;
const GSO_TCPV4: u8 = 1;
const ACK: u8 = 0x10;
const PSH: u8 = 0x08;

fn sum(mut acc: u64, data: &[u8]) -> u64 {
    let mut it = data.chunks_exact(8);
    for c in &mut it {
        let v = u64::from_be_bytes(c.try_into().unwrap());
        acc += (v >> 32) + (v & 0xffff_ffff);
    }
    let mut tail = [0u8; 8];
    tail[..it.remainder().len()].copy_from_slice(it.remainder());
    let v = u64::from_be_bytes(tail);
    acc + (v >> 32) + (v & 0xffff_ffff)
}

fn fold(mut acc: u64) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
}

fn ip_checksum(ip: &mut [u8], ihl: usize) {
    put16(ip, 10, 0);
    let c = !fold(sum(0, &ip[..ihl]));
    put16(ip, 10, c);
}

fn pseudo(pkt: &[u8], l4_len: usize) -> u64 {
    sum(6 + l4_len as u64, &pkt[12..20])
}

/// 把从 TUN 读到的（vnet 头 + 包）切成普通 IP 包，依次交给 `emit`。
pub fn split(frame: &mut [u8], mut emit: impl FnMut(Vec<u8>)) {
    if frame.len() <= HDR {
        return;
    }
    let (h, pkt) = frame.split_at_mut(HDR);
    let flags = h[0];
    let gso_type = h[1] & 0x7f;
    let gso_size = usize::from(u16::from_ne_bytes([h[4], h[5]]));
    let csum_start = usize::from(u16::from_ne_bytes([h[6], h[7]]));
    let csum_off = usize::from(u16::from_ne_bytes([h[8], h[9]]));

    if gso_type != GSO_TCPV4 {
        let at = csum_start + csum_off;
        if flags & NEEDS_CSUM != 0 && at + 2 <= pkt.len() {
            let mut c = !fold(sum(0, &pkt[csum_start..]));
            if c == 0 {
                c = 0xffff;
            }
            put16(pkt, at, c);
        }
        emit(pkt.to_vec());
        return;
    }
    if pkt.len() < 40 || gso_size == 0 {
        return;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < ihl + 20 {
        return;
    }
    let hlen = ihl + usize::from(pkt[ihl + 12] >> 4) * 4;
    if pkt.len() <= hlen {
        emit(pkt.to_vec());
        return;
    }
    let id = u16::from_be_bytes([pkt[4], pkt[5]]);
    let seq = u32::from_be_bytes(pkt[ihl + 4..ihl + 8].try_into().unwrap());
    let tcp_flags = pkt[ihl + 13];
    let chunks = (pkt.len() - hlen).div_ceil(gso_size);
    for (i, data) in pkt[hlen..].chunks(gso_size).enumerate() {
        let mut seg = Vec::with_capacity(hlen + data.len());
        seg.extend_from_slice(&pkt[..hlen]);
        seg.extend_from_slice(data);
        let total = seg.len();
        put16(&mut seg, 2, total as u16);
        put16(&mut seg, 4, id.wrapping_add(i as u16));
        ip_checksum(&mut seg, ihl);
        seg[ihl + 4..ihl + 8]
            .copy_from_slice(&seq.wrapping_add((i * gso_size) as u32).to_be_bytes());
        let mut f = tcp_flags;
        if i + 1 != chunks {
            f &= !(PSH | 0x01);
        }
        if i != 0 {
            f &= !0x80;
        }
        seg[ihl + 13] = f;
        put16(&mut seg, ihl + 16, 0);
        let c = !fold(sum(pseudo(&seg, total - ihl), &seg[ihl..]));
        put16(&mut seg, ihl + 16, c);
        emit(seg);
    }
}

/// 可合并的数据段返回头长度。校验和不对的不合并：合并会重算校验和，掩盖损坏。
fn mergeable(p: &[u8]) -> Option<usize> {
    if p.len() < 40 || p[0] != 0x45 || p[9] != 6 || u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0 {
        return None;
    }
    if usize::from(u16::from_be_bytes([p[2], p[3]])) != p.len() || p[33] & !PSH != ACK {
        return None;
    }
    let hlen = 20 + usize::from(p[32] >> 4) * 4;
    if hlen < 40 || p.len() <= hlen {
        return None;
    }
    let ok =
        fold(sum(0, &p[..20])) == 0xffff && fold(sum(pseudo(p, p.len() - 20), &p[20..])) == 0xffff;
    ok.then_some(hlen)
}

fn follows(first: &[u8], hlen: usize, next_seq: u32, p: &[u8]) -> bool {
    mergeable(p) == Some(hlen)
        && p[1] == first[1]
        && p[8] == first[8]
        && p[12..24] == first[12..24]
        && p[28..32] == first[28..32]
        && p[34..36] == first[34..36]
        && p[40..hlen] == first[40..hlen]
        && u32::from_be_bytes(p[24..28].try_into().unwrap()) == next_seq
}

/// 从 `packets` 开头取尽量长的一串可合并段，写成一帧（vnet 头 + 包）放进 `out`。
/// 返回用掉了几个包。
pub fn coalesce<P: AsRef<[u8]>>(packets: &[P], out: &mut Vec<u8>) -> usize {
    let first = packets[0].as_ref();
    out.clear();
    out.resize(HDR, 0);
    out.extend_from_slice(first);
    let Some(hlen) = (packets.len() > 1).then(|| mergeable(first)).flatten() else {
        return 1;
    };
    let mss = first.len() - hlen;
    let mut next = u32::from_be_bytes(first[24..28].try_into().unwrap()).wrapping_add(mss as u32);
    let (mut used, mut psh) = (1, first[33] & PSH);
    while used < packets.len() && psh == 0 {
        let p = packets[used].as_ref();
        if p.len() - hlen.min(p.len()) > mss
            || out.len() - HDR + p.len() - hlen.min(p.len()) > 65535
        {
            break;
        }
        if !follows(first, hlen, next, p) {
            break;
        }
        out.extend_from_slice(&p[hlen..]);
        next = next.wrapping_add((p.len() - hlen) as u32);
        psh = p[33] & PSH;
        used += 1;
        if p.len() - hlen < mss {
            break;
        }
    }
    if used > 1 {
        let total = out.len() - HDR;
        let (h, pkt) = out.split_at_mut(HDR);
        h[0] = NEEDS_CSUM;
        h[1] = GSO_TCPV4;
        h[2..4].copy_from_slice(&(hlen as u16).to_ne_bytes());
        h[4..6].copy_from_slice(&(mss as u16).to_ne_bytes());
        h[6..8].copy_from_slice(&20u16.to_ne_bytes());
        h[8..10].copy_from_slice(&16u16.to_ne_bytes());
        put16(pkt, 2, total as u16);
        pkt[33] |= psh;
        ip_checksum(pkt, 20);
        // 部分校验和：只含伪首部，内核补完
        let partial = fold(pseudo(pkt, total - 20));
        put16(pkt, 36, partial);
    }
    used
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_then_coalesce_keeps_the_stream() {
        let payload: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let mut frame = vec![0u8; HDR + 40];
        frame[0] = NEEDS_CSUM;
        frame[1] = GSO_TCPV4;
        frame[4..6].copy_from_slice(&1380u16.to_ne_bytes());
        let p = &mut frame[HDR..];
        p[0] = 0x45;
        p[8] = 64;
        p[9] = 6;
        p[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        p[32] = 0x50;
        p[33] = ACK | PSH;
        frame.extend_from_slice(&payload);
        let mut segs = Vec::new();
        split(&mut frame, |s| segs.push(s));
        assert_eq!(segs.len(), 4);
        assert!(
            segs.iter().all(|s| mergeable(s).is_some()),
            "每段校验和都要正确"
        );
        let mut out = Vec::new();
        assert_eq!(coalesce(&segs, &mut out), 4);
        assert_eq!(&out[HDR + 40..], &payload[..]);

        segs[1][100] ^= 1; // 损坏的段不能被合并（合并会重算校验和）
        assert_eq!(coalesce(&segs, &mut out), 1);
    }
}

//! 2048 位滑动窗口重放防护。
//!
//! 位图按「距离最大值多少」编号：第 0 位是最新收到的 `max`，第 N 位是 `max - N`。
//! 收到比 `max` 小的包时只看对应位有没有置位；收到更大的包就整体左移。
//!
//! 窗口宽度按设计稿固定 2048 位（32 个 u64）。UDP 乱序在这个范围内足够，
//! 超出窗口的老包一律视为重放——它们本来也早该被上层丢弃了。

/// 窗口位数。
pub const WINDOW_BITS: u64 = 2048;
const WORDS: usize = (WINDOW_BITS / 64) as usize;

#[derive(Debug, Clone)]
pub struct ReplayWindow {
    /// 迄今见过的最大计数。
    max: u64,
    /// 是否收到过任何包。没有这个标记时，`max` 的初值 0 会把「第一个包是 0」
    /// 误判成「已经收过 0」。
    seen: bool,
    bits: [u64; WORDS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self {
            max: 0,
            seen: false,
            bits: [0u64; WORDS],
        }
    }

    /// 这个计数还能不能收；能收就顺手记下。
    pub fn check_and_update(&mut self, counter: u64) -> bool {
        if !self.seen {
            self.seen = true;
            self.max = counter;
            self.bits = [0u64; WORDS];
            self.bits[0] = 1;
            return true;
        }

        if counter > self.max {
            let shift = counter - self.max;
            if shift >= WINDOW_BITS {
                self.bits = [0u64; WORDS];
            } else {
                shift_left(&mut self.bits, shift as usize);
            }
            self.bits[0] |= 1;
            self.max = counter;
            return true;
        }

        let diff = self.max - counter;
        if diff >= WINDOW_BITS {
            return false;
        }
        let (word, bit) = ((diff / 64) as usize, (diff % 64) as u32);
        if self.bits[word] & (1u64 << bit) != 0 {
            return false;
        }
        self.bits[word] |= 1u64 << bit;
        true
    }

    /// 已经见过的最大计数（用于诊断）。
    pub fn max_seen(&self) -> Option<u64> {
        self.seen.then_some(self.max)
    }
}

/// 整块位图左移 `n` 位（等价于「所有位代表的时间点各减 n」）。
fn shift_left(bits: &mut [u64; WORDS], n: usize) {
    let words = n / 64;
    let bits_in_word = n % 64;

    if words >= WORDS {
        bits.fill(0);
        return;
    }
    if words > 0 {
        // 按整字搬移：低位补 0
        bits.copy_within(words..WORDS, 0);
        for slot in bits[WORDS - words..].iter_mut() {
            *slot = 0;
        }
    }
    if bits_in_word > 0 {
        for i in (1..WORDS).rev() {
            bits[i] = (bits[i] << bits_in_word) | (bits[i - 1] >> (64 - bits_in_word));
        }
        bits[0] <<= bits_in_word;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_packet_is_accepted_once() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_update(0));
        assert!(!w.check_and_update(0));
    }

    #[test]
    fn in_order_and_reordered_both_work() {
        let mut w = ReplayWindow::new();
        for c in 1..=100 {
            assert!(w.check_and_update(c), "{c} 应被接受");
        }
        for c in (1..=100).rev() {
            assert!(!w.check_and_update(c), "{c} 重放应被拒");
        }
    }

    #[test]
    fn out_of_order_within_window_is_accepted_once() {
        let mut w = ReplayWindow::new();
        // 起点必须比 WINDOW_BITS 大，否则 base - (WINDOW_BITS - 1) 会下溢
        let base = WINDOW_BITS + 100;
        assert!(w.check_and_update(base));
        // 窗口内的旧包可以收（乱序），但只收一次
        assert!(w.check_and_update(base - 1));
        assert!(!w.check_and_update(base - 1));
        let oldest_still_in_window = base - (WINDOW_BITS - 1);
        assert!(w.check_and_update(oldest_still_in_window));
        assert!(!w.check_and_update(oldest_still_in_window));
    }

    #[test]
    fn too_old_is_rejected() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_update(5000));
        assert!(!w.check_and_update(5000 - WINDOW_BITS));
        assert!(!w.check_and_update(10));
    }

    #[test]
    fn big_jump_resets_window() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_update(1));
        let far = 1 + WINDOW_BITS + 100;
        assert!(w.check_and_update(far));
        // 跳变之后，紧挨着的新包正常收
        assert!(w.check_and_update(far + 1));
        // 跳变之前的老包全过期
        assert!(!w.check_and_update(2));
    }

    #[test]
    fn shift_boundary_cases() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_update(63));
        assert!(w.check_and_update(64));
        assert!(w.check_and_update(65));
        assert!(!w.check_and_update(63));
        assert!(!w.check_and_update(64));
        assert!(w.check_and_update(64 + WINDOW_BITS - 1));
        assert!(!w.check_and_update(64 + WINDOW_BITS - 1));
    }
}

//! A small LZMA decoder for the raw LZMA1 streams in `data/providers.bin`: the range decoder, literal and match
//! coders of the LZMA specification (Igor Pavlov's public-domain reference), with the whole output as the dictionary.
//! No crate: the embedded schema data costs its compressed size plus this file.
//!
//! Streams are raw (no 13-byte header): the packer fixes lc=3, lp=0, pb=0 and the caller knows the decoded size, so
//! decoding stops there and ignores the end marker that follows. One output buffer is allocated once, at its final size.

const LC: usize = 3;
const INIT: u16 = 1024;

struct Rc<'a> {
    data: &'a [u8],
    at: usize,
    range: u32,
    code: u32,
}

impl Rc<'_> {
    #[inline(always)]
    fn normalize(&mut self) {
        if self.range < 1 << 24 {
            self.range <<= 8;
            self.code = (self.code << 8) | u32::from(self.data.get(self.at).copied().unwrap_or(0));
            self.at += 1;
        }
    }

    #[inline(always)]
    fn bit(&mut self, p: &mut u16) -> u32 {
        let bound = (self.range >> 11) * u32::from(*p);
        let b = if self.code < bound {
            self.range = bound;
            *p += (2048 - *p) >> 5;
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            *p -= *p >> 5;
            1
        };
        self.normalize();
        b
    }

    fn direct(&mut self, n: u32) -> u32 {
        let mut r = 0;
        for _ in 0..n {
            self.range >>= 1;
            let bit = u32::from(self.code >= self.range);
            if bit == 1 {
                self.code -= self.range;
            }
            r = (r << 1) | bit;
            self.normalize();
        }
        r
    }

    #[inline(always)]
    fn tree(&mut self, probs: &mut [u16], bits: u32) -> u32 {
        let mut m = 1;
        for _ in 0..bits {
            m = (m << 1) | self.bit(&mut probs[m as usize]);
        }
        m - (1 << bits)
    }

    fn reverse(&mut self, probs: &mut [u16], bits: u32) -> u32 {
        let (mut m, mut sym) = (1, 0);
        for i in 0..bits {
            let b = self.bit(&mut probs[m as usize]);
            m = (m << 1) | b;
            sym |= b << i;
        }
        sym
    }
}

struct Len {
    choice: [u16; 2],
    low: [u16; 8],
    mid: [u16; 8],
    high: [u16; 256],
}

impl Len {
    fn new() -> Self {
        Len { choice: [INIT; 2], low: [INIT; 8], mid: [INIT; 8], high: [INIT; 256] }
    }

    #[inline(always)]
    fn decode(&mut self, rc: &mut Rc) -> usize {
        if rc.bit(&mut self.choice[0]) == 0 {
            rc.tree(&mut self.low, 3) as usize
        } else if rc.bit(&mut self.choice[1]) == 0 {
            8 + rc.tree(&mut self.mid, 3) as usize
        } else {
            16 + rc.tree(&mut self.high, 8) as usize
        }
    }
}

/// Decode a raw LZMA1 stream (lc=3, lp=0, pb=0) whose output is exactly `size` bytes.
pub fn decode_raw(data: &[u8], size: usize) -> Result<Vec<u8>, &'static str> {
    if data.len() < 5 || data[0] != 0 {
        return Err("bad range coder start");
    }
    let mut rc = Rc { data, at: 5, range: u32::MAX, code: u32::from_be_bytes([data[1], data[2], data[3], data[4]]) };
    let mut out = vec![0u8; size];
    let mut pos = 0usize;
    let mut literal = [[INIT; 0x300]; 1 << LC];
    let mut is_match = [INIT; 12];
    let mut is_rep0_long = [INIT; 12];
    let (mut is_rep, mut g0, mut g1, mut g2) = ([INIT; 12], [INIT; 12], [INIT; 12], [INIT; 12]);
    let mut slot = [[INIT; 64]; 4];
    let mut special = [INIT; 115];
    let mut align = [INIT; 16];
    let (mut len_dec, mut rep_len) = (Len::new(), Len::new());
    let (mut state, mut reps) = (0usize, [0usize; 4]);
    while pos < size {
        if rc.at > data.len() + 4 {
            return Err("truncated data");
        }
        if rc.bit(&mut is_match[state]) == 0 {
            let prev = if pos > 0 { out[pos - 1] as usize } else { 0 };
            let lit_state = prev >> (8 - LC);
            let probs = &mut literal[lit_state];
            let mut sym = 1usize;
            if state >= 7 {
                let mut m = *pos.checked_sub(reps[0] + 1).map(|i| &out[i]).ok_or("bad distance")? as usize;
                while sym < 0x100 {
                    let mb = (m >> 7) & 1;
                    m <<= 1;
                    let b = rc.bit(&mut probs[((1 + mb) << 8) + sym]) as usize;
                    sym = (sym << 1) | b;
                    if mb != b {
                        break;
                    }
                }
            }
            while sym < 0x100 {
                sym = (sym << 1) | rc.bit(&mut probs[sym]) as usize;
            }
            out[pos] = sym as u8;
            pos += 1;
            state = if state < 4 { 0 } else if state < 10 { state - 3 } else { state - 6 };
            continue;
        }
        let len;
        if rc.bit(&mut is_rep[state]) == 0 {
            reps = [0, reps[0], reps[1], reps[2]];
            len = len_dec.decode(&mut rc);
            state = if state < 7 { 7 } else { 10 };
            let s = rc.tree(&mut slot[len.min(3)], 6) as usize;
            reps[0] = if s < 4 {
                s
            } else {
                let n = (s >> 1) as u32 - 1;
                let base = (2 | (s & 1)) << n;
                if s < 14 {
                    base + rc.reverse(&mut special[base - s..], n) as usize
                } else {
                    base + ((rc.direct(n - 4) as usize) << 4) + rc.reverse(&mut align, 4) as usize
                }
            };
            if reps[0] == u32::MAX as usize {
                return Err("unexpected end marker");
            }
        } else {
            if rc.bit(&mut g0[state]) == 0 {
                if rc.bit(&mut is_rep0_long[state]) == 0 {
                    state = if state < 7 { 9 } else { 11 };
                    let from = pos.checked_sub(reps[0] + 1).ok_or("bad distance")?;
                    out[pos] = out[from];
                    pos += 1;
                    continue;
                }
            } else {
                let dist;
                if rc.bit(&mut g1[state]) == 0 {
                    dist = reps[1];
                } else {
                    if rc.bit(&mut g2[state]) == 0 {
                        dist = reps[2];
                    } else {
                        dist = reps[3];
                        reps[3] = reps[2];
                    }
                    reps[2] = reps[1];
                }
                reps[1] = reps[0];
                reps[0] = dist;
            }
            len = rep_len.decode(&mut rc);
            state = if state < 7 { 8 } else { 11 };
        }
        let from = pos.checked_sub(reps[0] + 1).ok_or("bad distance")?;
        let n = (len + 2).min(size - pos);
        if reps[0] + 1 >= n {
            out.copy_within(from..from + n, pos);
        } else {
            for i in 0..n {
                out[pos + i] = out[from + i];
            }
        }
        pos += n;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_garbage_without_panicking() {
        assert!(decode_raw(&[], 4).is_err());
        assert!(decode_raw(&[1, 0, 0, 0, 0], 4).is_err());
        // Random-looking bytes decode to something or an error, never a panic or an overrun.
        let junk: Vec<u8> = (0..64u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        let mut d = vec![0];
        d.extend(junk);
        if let Ok(out) = decode_raw(&d, 200) {
            assert_eq!(out.len(), 200);
        }
    }
}

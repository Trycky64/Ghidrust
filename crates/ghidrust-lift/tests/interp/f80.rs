//! Software x87 80-bit extended float (round-to-nearest-even, 64-bit precision).
//! Denormal results are not produced (tests avoid that range).
use std::cmp::Ordering;

#[derive(Clone, Copy, Debug)]
pub enum K {
    Zero,
    Fin,
    Inf,
    Nan,
}

#[derive(Clone, Copy, Debug)]
pub struct F80 {
    pub sign: bool,
    pub k: K,
    pub e: i32,
    pub m: u64,
}

const QNAN: F80 = F80 {
    sign: true,
    k: K::Nan,
    e: 0,
    m: 0xC000_0000_0000_0000,
};

fn bitlen(v: u128) -> u32 {
    128 - v.leading_zeros()
}

/// value = mag * 2^e (+ sticky fraction); returns (mantissa with `prec` bits, exponent) rounded to nearest even.
fn round(mag: u128, e: i32, sticky: bool, prec: u32) -> (u64, i32) {
    let l = bitlen(mag);
    if l <= prec {
        return ((mag << (prec - l)) as u64, e - (prec - l) as i32);
    }
    let sh = l - prec;
    let guard = (mag >> (sh - 1)) & 1 == 1;
    let rest = (mag & ((1u128 << (sh - 1)) - 1)) != 0 || sticky;
    let mut m = mag >> sh;
    if guard && (rest || m & 1 == 1) {
        m += 1;
    }
    let mut ee = e + sh as i32;
    if bitlen(m) > prec {
        m >>= 1;
        ee += 1;
    }
    (m as u64, ee)
}

fn pack(sign: bool, mag: u128, e: i32, sticky: bool) -> F80 {
    if mag == 0 && !sticky {
        return F80 {
            sign,
            k: K::Zero,
            e: 0,
            m: 0,
        };
    }
    let (m, ee) = round(mag, e, sticky, 64);
    F80 {
        sign,
        k: K::Fin,
        e: ee,
        m,
    }
}

impl F80 {
    pub fn zero(sign: bool) -> F80 {
        F80 {
            sign,
            k: K::Zero,
            e: 0,
            m: 0,
        }
    }
    pub fn decode(b: &[u8]) -> F80 {
        let m = u64::from_le_bytes(b[..8].try_into().unwrap());
        let se = u16::from_le_bytes(b[8..10].try_into().unwrap());
        let sign = se >> 15 == 1;
        let ex = (se & 0x7FFF) as i32;
        if ex == 0x7FFF {
            return F80 {
                sign,
                k: if m << 1 == 0 { K::Inf } else { K::Nan },
                e: 0,
                m,
            };
        }
        if m == 0 {
            return F80::zero(sign);
        }
        let mut mm = m;
        let mut e = if ex == 0 { 1 } else { ex } - 16383 - 63;
        while mm >> 63 == 0 {
            mm <<= 1;
            e -= 1;
        }
        F80 {
            sign,
            k: K::Fin,
            e,
            m: mm,
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        let s = (self.sign as u16) << 15;
        let (m, ex) = match self.k {
            K::Zero => (0u64, 0u16),
            K::Inf => (1 << 63, 0x7FFF),
            K::Nan => (self.m, 0x7FFF),
            K::Fin => {
                let b = self.e + 63 + 16383;
                assert!(b > 0, "x87 reference: denormal result");
                if b >= 0x7FFF {
                    (1 << 63, 0x7FFF)
                } else {
                    (self.m, b as u16)
                }
            }
        };
        let mut v = m.to_le_bytes().to_vec();
        v.extend((s | ex).to_le_bytes());
        v
    }
    pub fn is_nan(&self) -> bool {
        matches!(self.k, K::Nan)
    }
    pub fn from_f64(x: f64) -> F80 {
        let b = x.to_bits();
        let sign = b >> 63 == 1;
        let ex = ((b >> 52) & 0x7FF) as i32;
        let fr = b & ((1 << 52) - 1);
        if ex == 0x7FF {
            return if fr == 0 {
                F80 {
                    sign,
                    k: K::Inf,
                    e: 0,
                    m: 0,
                }
            } else {
                QNAN
            };
        }
        if ex == 0 {
            assert!(fr == 0, "f64 denormal input");
            return F80::zero(sign);
        }
        F80 {
            sign,
            k: K::Fin,
            e: ex - 1075 - 11,
            m: ((1u64 << 52) | fr) << 11,
        }
    }
    pub fn as_f64(&self) -> f64 {
        match self.k {
            K::Zero => {
                if self.sign {
                    -0.0
                } else {
                    0.0
                }
            }
            K::Inf => {
                if self.sign {
                    f64::NEG_INFINITY
                } else {
                    f64::INFINITY
                }
            }
            K::Nan => f64::NAN,
            K::Fin => {
                let (m, e) = round(self.m as u128, self.e, false, 53);
                let v = (m as f64) * 2f64.powi(e.clamp(-1000, 1000));
                if self.sign {
                    -v
                } else {
                    v
                }
            }
        }
    }
    pub fn as_f32(&self) -> f32 {
        match self.k {
            K::Fin => {
                let (m, e) = round(self.m as u128, self.e, false, 24);
                let v = (m as f64) * 2f64.powi(e.clamp(-1000, 1000));
                (if self.sign { -v } else { v }) as f32
            }
            _ => self.as_f64() as f32,
        }
    }
    pub fn from_int(v: i64) -> F80 {
        if v == 0 {
            return F80::zero(false);
        }
        pack(v < 0, v.unsigned_abs() as u128, 0, false)
    }
    pub fn neg(&self) -> F80 {
        F80 {
            sign: !self.sign,
            ..*self
        }
    }
    pub fn abs(&self) -> F80 {
        F80 {
            sign: false,
            ..*self
        }
    }
    pub fn add(&self, o: &F80) -> F80 {
        use K::*;
        match (self.k, o.k) {
            (Nan, _) | (_, Nan) => return QNAN,
            (Inf, Inf) => return if self.sign == o.sign { *self } else { QNAN },
            (Inf, _) => return *self,
            (_, Inf) => return *o,
            (Zero, Zero) => return F80::zero(self.sign && o.sign),
            (Zero, _) => return *o,
            (_, Zero) => return *self,
            _ => {}
        }
        let (a, b) = if (self.e, self.m) >= (o.e, o.m) {
            (self, o)
        } else {
            (o, self)
        };
        let ma = (a.m as u128) << 62;
        let mb = (b.m as u128) << 62;
        let ea = a.e - 62;
        let diff = (a.e - b.e) as u32;
        let (sh, sticky) = if diff >= 127 {
            (0, true)
        } else {
            (mb >> diff, mb & ((1u128 << diff) - 1) != 0)
        };
        if a.sign == b.sign {
            pack(a.sign, ma + sh, ea, sticky)
        } else {
            let r = ma - sh - sticky as u128;
            if r == 0 && !sticky {
                F80::zero(false)
            } else {
                pack(a.sign, r, ea, sticky)
            }
        }
    }
    pub fn sub(&self, o: &F80) -> F80 {
        self.add(&o.neg())
    }
    pub fn mul(&self, o: &F80) -> F80 {
        use K::*;
        let sign = self.sign ^ o.sign;
        match (self.k, o.k) {
            (Nan, _) | (_, Nan) => QNAN,
            (Inf, Zero) | (Zero, Inf) => QNAN,
            (Inf, _) | (_, Inf) => F80 {
                sign,
                k: Inf,
                e: 0,
                m: 0,
            },
            (Zero, _) | (_, Zero) => F80::zero(sign),
            _ => pack(sign, self.m as u128 * o.m as u128, self.e + o.e, false),
        }
    }
    pub fn div(&self, o: &F80) -> F80 {
        use K::*;
        let sign = self.sign ^ o.sign;
        match (self.k, o.k) {
            (Nan, _) | (_, Nan) | (Zero, Zero) | (Inf, Inf) => QNAN,
            (Inf, _) | (_, Zero) => F80 {
                sign,
                k: Inf,
                e: 0,
                m: 0,
            },
            (Zero, _) | (_, Inf) => F80::zero(sign),
            _ => {
                let bm = o.m as u128;
                let mut rem = self.m as u128;
                let mut q = 0u128;
                for _ in 0..68 {
                    q <<= 1;
                    if rem >= bm {
                        rem -= bm;
                        q |= 1;
                    }
                    rem <<= 1;
                }
                pack(sign, q, self.e - o.e - 67, rem != 0)
            }
        }
    }
    pub fn sqrt(&self) -> F80 {
        use K::*;
        match self.k {
            Nan => QNAN,
            Zero => *self,
            Inf => {
                if self.sign {
                    QNAN
                } else {
                    *self
                }
            }
            Fin => {
                if self.sign {
                    return QNAN;
                }
                let (m, e) = if self.e % 2 == 0 {
                    ((self.m as u128) << 1, self.e - 1)
                } else {
                    (self.m as u128, self.e)
                };
                let big = m << 63;
                let mut res = 0u128;
                let mut bit = 1u128 << 126;
                let mut n = big;
                while bit > n {
                    bit >>= 2;
                }
                while bit != 0 {
                    if n >= res + bit {
                        n -= res + bit;
                        res = (res >> 1) + bit;
                    } else {
                        res >>= 1;
                    }
                    bit >>= 2;
                }
                let r = big - res * res;
                let up = (r > res) as u128;
                pack(false, res + up, (e - 63) / 2, false)
            }
        }
    }
    fn int_part(&self, rne: bool) -> Option<(u128, bool)> {
        match self.k {
            K::Zero => Some((0, false)),
            K::Fin => {
                if self.e >= 1 {
                    return None;
                }
                if self.e >= 0 {
                    return Some((self.m as u128, false));
                }
                let sh = (-self.e) as u32;
                if sh > 64 {
                    return Some((0, true));
                }
                let m = self.m as u128;
                let mut i = m >> sh;
                let rem = m & ((1u128 << sh) - 1);
                if rne {
                    let half = 1u128 << (sh - 1);
                    if rem > half || (rem == half && i & 1 == 1) {
                        i += 1;
                    }
                }
                Some((i, rem != 0))
            }
            _ => None,
        }
    }
    pub fn round_int(&self) -> F80 {
        match self.k {
            K::Fin => match self.int_part(true) {
                Some((0, _)) => F80::zero(self.sign),
                Some((i, _)) => pack(self.sign, i, 0, false),
                None => *self,
            },
            _ => *self,
        }
    }
    pub fn trunc_int(&self, bytes: usize) -> Vec<u8> {
        let bits = bytes * 8;
        let indef = 1u128 << (bits - 1);
        let v = match self.int_part(false) {
            Some((i, _)) => {
                if self.sign {
                    if i <= indef {
                        (i as i128).wrapping_neg() as u128
                    } else {
                        indef
                    }
                } else if i < indef {
                    i
                } else {
                    indef
                }
            }
            None => indef,
        };
        v.to_le_bytes()[..bytes].to_vec()
    }
    pub fn cmp(&self, o: &F80) -> Option<Ordering> {
        use K::*;
        if self.is_nan() || o.is_nan() {
            return None;
        }
        let key = |x: &F80| -> (i32, i32, u64) {
            match x.k {
                Zero => (0, 0, 0),
                Fin => (1, x.e, x.m),
                _ => (2, 0, 0),
            }
        };
        let (ka, kb) = (key(self), key(o));
        let sa = if matches!(self.k, Zero) {
            0
        } else if self.sign {
            -1
        } else {
            1
        };
        let sb = if matches!(o.k, Zero) {
            0
        } else if o.sign {
            -1
        } else {
            1
        };
        if sa != sb {
            return Some(sa.cmp(&sb));
        }
        let mag = ka.cmp(&kb);
        Some(if sa < 0 { mag.reverse() } else { mag })
    }
}

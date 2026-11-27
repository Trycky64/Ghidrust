//! Independent software references for AES-NI and SHA extensions (Intel SDM definitions).

fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 == 1 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn sbox_tables() -> ([u8; 256], [u8; 256]) {
    let mut s = [0u8; 256];
    let mut inv = [0u8; 256];
    for (x, slot) in s.iter_mut().enumerate() {
        let mut y = 0u8;
        if x != 0 {
            for c in 1..=255u8 {
                if gmul(x as u8, c) == 1 {
                    y = c;
                    break;
                }
            }
        }
        let r = |v: u8, n: u32| v.rotate_left(n);
        let t = y ^ r(y, 1) ^ r(y, 2) ^ r(y, 3) ^ r(y, 4) ^ 0x63;
        *slot = t;
        inv[t as usize] = x as u8;
    }
    (s, inv)
}

fn mix(st: &[u8; 16], m: [u8; 4]) -> [u8; 16] {
    let mut o = [0u8; 16];
    for c in 0..4 {
        for r in 0..4 {
            let mut v = 0;
            for k in 0..4 {
                v ^= gmul(m[(k + 4 - r) % 4], st[4 * c + k]);
            }
            o[4 * c + r] = v;
        }
    }
    o
}

fn shift_rows(st: &[u8; 16], inv: bool) -> [u8; 16] {
    let mut o = [0u8; 16];
    for c in 0..4 {
        for r in 0..4 {
            let src = if inv { (c + 4 - r) % 4 } else { (c + r) % 4 };
            o[4 * c + r] = st[4 * src + r];
        }
    }
    o
}

fn arr(b: &[u8]) -> [u8; 16] {
    b[..16].try_into().unwrap()
}

pub fn aes_round(kind: &str, state: &[u8], key: &[u8]) -> Vec<u8> {
    let (s, inv) = sbox_tables();
    let st = arr(state);
    let k = arr(key);
    let mut o = match kind {
        "enc" | "enclast" => {
            let mut t = shift_rows(&st, false);
            for b in t.iter_mut() {
                *b = s[*b as usize];
            }
            if kind == "enc" {
                t = mix(&t, [2, 3, 1, 1]);
            }
            t
        }
        _ => {
            let mut t = shift_rows(&st, true);
            for b in t.iter_mut() {
                *b = inv[*b as usize];
            }
            if kind == "dec" {
                t = mix(&t, [14, 11, 13, 9]);
            }
            t
        }
    };
    for i in 0..16 {
        o[i] ^= k[i];
    }
    o.to_vec()
}

pub fn aes_imc(state: &[u8]) -> Vec<u8> {
    mix(&arr(state), [14, 11, 13, 9]).to_vec()
}

pub fn aes_keygen(src: &[u8], rcon: u8) -> Vec<u8> {
    let (s, _) = sbox_tables();
    let w = |i: usize| u32::from_le_bytes(src[4 * i..4 * i + 4].try_into().unwrap());
    let sub = |x: u32| {
        let b = x.to_le_bytes();
        u32::from_le_bytes([
            s[b[0] as usize],
            s[b[1] as usize],
            s[b[2] as usize],
            s[b[3] as usize],
        ])
    };
    let rot = |x: u32| x.rotate_right(8);
    let r = rcon as u32;
    let out = [sub(w(1)), rot(sub(w(1))) ^ r, sub(w(3)), rot(sub(w(3))) ^ r];
    out.iter().flat_map(|x| x.to_le_bytes()).collect()
}

fn w32(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap())
}
fn pack(w: [u32; 4]) -> Vec<u8> {
    w.iter().flat_map(|x| x.to_le_bytes()).collect()
}

pub fn sha1nexte(a: &[u8], b: &[u8]) -> Vec<u8> {
    pack([
        w32(b, 0),
        w32(b, 1),
        w32(b, 2),
        w32(b, 3).wrapping_add(w32(a, 3).rotate_left(30)),
    ])
}
pub fn sha1msg1(a: &[u8], b: &[u8]) -> Vec<u8> {
    let (w0, w1, w2, w3) = (w32(a, 3), w32(a, 2), w32(a, 1), w32(a, 0));
    let (w4, w5) = (w32(b, 3), w32(b, 2));
    pack([w3 ^ w5, w2 ^ w4, w1 ^ w3, w0 ^ w2])
}
pub fn sha1msg2(a: &[u8], b: &[u8]) -> Vec<u8> {
    let (w13, w14, w15) = (w32(b, 2), w32(b, 1), w32(b, 0));
    let w16 = (w32(a, 3) ^ w13).rotate_left(1);
    let w17 = (w32(a, 2) ^ w14).rotate_left(1);
    let w18 = (w32(a, 1) ^ w15).rotate_left(1);
    let w19 = (w32(a, 0) ^ w16).rotate_left(1);
    pack([w19, w18, w17, w16])
}
pub fn sha1rnds4(a: &[u8], b: &[u8], f: u8) -> Vec<u8> {
    let f = f & 3;
    let k = [0x5A82_7999u32, 0x6ED9_EBA1, 0x8F1B_BCDC, 0xCA62_C1D6][f as usize];
    let (mut aa, mut bb, mut cc, mut dd) = (w32(a, 3), w32(a, 2), w32(a, 1), w32(a, 0));
    let w = [w32(b, 3), w32(b, 2), w32(b, 1), w32(b, 0)];
    let mut e = 0u32;
    for (i, wi) in w.iter().enumerate() {
        let fv = match f {
            0 => (bb & cc) | (!bb & dd),
            2 => (bb & cc) | (bb & dd) | (cc & dd),
            _ => bb ^ cc ^ dd,
        };
        let t = fv
            .wrapping_add(aa.rotate_left(5))
            .wrapping_add(*wi)
            .wrapping_add(if i == 0 { 0 } else { e })
            .wrapping_add(k);
        e = dd;
        dd = cc;
        cc = bb.rotate_left(30);
        bb = aa;
        aa = t;
    }
    pack([dd, cc, bb, aa])
}
pub fn sha256msg1(a: &[u8], b: &[u8]) -> Vec<u8> {
    let s0 = |x: u32| x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
    let (w0, w1, w2, w3, w4) = (w32(a, 0), w32(a, 1), w32(a, 2), w32(a, 3), w32(b, 0));
    pack([
        w0.wrapping_add(s0(w1)),
        w1.wrapping_add(s0(w2)),
        w2.wrapping_add(s0(w3)),
        w3.wrapping_add(s0(w4)),
    ])
}
pub fn sha256msg2(a: &[u8], b: &[u8]) -> Vec<u8> {
    let s1 = |x: u32| x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10);
    let (w14, w15) = (w32(b, 2), w32(b, 3));
    let w16 = w32(a, 0).wrapping_add(s1(w14));
    let w17 = w32(a, 1).wrapping_add(s1(w15));
    let w18 = w32(a, 2).wrapping_add(s1(w16));
    let w19 = w32(a, 3).wrapping_add(s1(w17));
    pack([w16, w17, w18, w19])
}
pub fn sha256rnds2(cdgh: &[u8], abef: &[u8], wk: &[u8]) -> Vec<u8> {
    let (mut a, mut b, mut c, mut d) = (w32(abef, 3), w32(abef, 2), w32(cdgh, 3), w32(cdgh, 2));
    let (mut e, mut f, mut g, mut h) = (w32(abef, 1), w32(abef, 0), w32(cdgh, 1), w32(cdgh, 0));
    for i in 0..2 {
        let ch = (e & f) ^ (!e & g);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(w32(wk, i));
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    pack([f, e, b, a])
}

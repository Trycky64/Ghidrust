use super::regs::{gpr, neon_d};
use super::util::cond_suffix;
use crate::error::Result;
use crate::insn::Instruction;

pub fn try_decode(word: u32, address: u64, raw: &[u8]) -> Option<Result<Instruction>> {
    let top = (word >> 24) & 0xf;
    // VFP / NEON data processing in A32: cond 111x ..
    if top == 0b1110 || top == 0b1101 {
        return try_neon_vfp(word, address, raw);
    }
    None
}

fn try_neon_vfp(word: u32, address: u64, raw: &[u8]) -> Option<Result<Instruction>> {
    // VADD (floating-point) A1: cond 1110 0D11 Vn Vd 101 sz N 0 M 0 Vm (ARM ARM F6.1.222).
    // sz=0: Sd,Sn,Sm (reg = Vx:bit); sz=1: Dd,Dn,Dm (reg = bit:Vx).
    if (word & 0x0fb0_0e50) == 0x0e30_0a00 && (word >> 28) != 0xf {
        let cond = (word >> 28) & 0xf;
        let dbit = (word >> 22) & 1;
        let nbit = (word >> 7) & 1;
        let mbit = (word >> 5) & 1;
        let (vd, vn, vm) = ((word >> 12) & 0xf, (word >> 16) & 0xf, word & 0xf);
        let suffix = cond_suffix(cond);
        let (ty, ops) = if (word >> 8) & 1 == 1 {
            (
                "f64",
                format!(
                    "{}, {}, {}",
                    neon_d(dbit << 4 | vd),
                    neon_d(nbit << 4 | vn),
                    neon_d(mbit << 4 | vm)
                ),
            )
        } else {
            (
                "f32",
                format!("s{}, s{}, s{}", vd << 1 | dbit, vn << 1 | nbit, vm << 1 | mbit),
            )
        };
        return Some(Ok(Instruction::with_text(
            address,
            raw.to_vec(),
            format!("vadd.{ty}{suffix}"),
            ops,
            4,
        )));
    }
    // VLD1 / VST1 multiple
    if (word & 0xff20_0f00) == 0xec00_0a00 {
        let cond = (word >> 28) & 0xf;
        let l = ((word >> 20) & 1) != 0;
        let rn = (word >> 16) & 0xf;
        let d = ((word >> 22) & 1) << 4 | ((word >> 12) & 0xf);
        let suffix = cond_suffix(cond);
        let base = if l {
            format!("vld1.32{suffix}")
        } else {
            format!("vst1.32{suffix}")
        };
        return Some(Ok(Instruction::with_text(
            address,
            raw.to_vec(),
            base,
            format!("{{{}}}, [{}]", neon_d(d), gpr(rn)),
            4,
        )));
    }
    // VMOV (general): ARM to scalar
    if (word & 0x0fe0_0fff) == 0x0e00_0b10 {
        let cond = (word >> 28) & 0xf;
        let rd = (word >> 12) & 0xf;
        let vn = (((word >> 16) & 0xf) << 1) | ((word >> 7) & 1);
        let suffix = cond_suffix(cond);
        let mnemonic = if suffix.is_empty() {
            "vmov".into()
        } else {
            format!("vmov{suffix}")
        };
        return Some(Ok(Instruction::with_text(
            address,
            raw.to_vec(),
            mnemonic,
            format!("{}, {}", gpr(rd), neon_d(vn)),
            4,
        )));
    }
    None
}

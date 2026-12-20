use zeroize::{Zeroize, ZeroizeOnDrop};

const SIGMA1: u64 = 0xa09e_667f_3bcc_908b;
const SIGMA2: u64 = 0xb67a_e858_4caa_73b2;
const SIGMA3: u64 = 0xc6ef_372f_e94f_82be;
const SIGMA4: u64 = 0x54ff_53a5_f1d3_6f1c;

// ISO/IEC 18033-3 および RFC 3713 規定の Camellia S-box s1
const SBOX1: [u8; 256] = [
    112, 130, 44, 236, 179, 39, 192, 229, 228, 133, 87, 53, 234, 12, 174, 65, 35, 239, 107, 147,
    69, 25, 165, 33, 237, 14, 79, 78, 29, 101, 146, 189, 134, 184, 175, 143, 124, 235, 31, 206, 62,
    48, 220, 95, 94, 197, 11, 26, 166, 225, 57, 202, 213, 71, 93, 61, 217, 1, 90, 214, 81, 86, 108,
    77, 139, 13, 154, 102, 251, 204, 176, 45, 116, 18, 43, 32, 240, 177, 132, 153, 223, 76, 203,
    194, 52, 126, 118, 5, 109, 183, 169, 49, 209, 23, 4, 215, 20, 88, 58, 97, 222, 27, 17, 28, 50,
    15, 156, 22, 83, 24, 242, 34, 254, 68, 207, 178, 195, 181, 122, 145, 36, 8, 232, 168, 96, 252,
    105, 80, 170, 208, 160, 125, 161, 137, 98, 151, 84, 91, 30, 149, 224, 255, 100, 210, 16, 196,
    0, 72, 163, 247, 117, 219, 138, 3, 230, 218, 9, 63, 221, 148, 135, 92, 131, 2, 205, 74, 144,
    51, 115, 103, 246, 243, 157, 127, 191, 226, 82, 155, 216, 38, 200, 55, 198, 59, 129, 150, 111,
    75, 19, 190, 99, 46, 233, 121, 167, 140, 159, 110, 188, 142, 41, 245, 249, 182, 47, 253, 180,
    89, 120, 152, 6, 106, 231, 70, 113, 186, 212, 37, 171, 66, 136, 162, 141, 250, 114, 7, 185, 85,
    248, 238, 172, 10, 54, 73, 42, 104, 60, 56, 241, 164, 64, 40, 211, 123, 187, 201, 67, 193, 21,
    227, 173, 244, 119, 199, 128, 158,
];

#[inline]
fn s1(x: u8) -> u8 {
    SBOX1[x as usize]
}

#[inline]
fn s2(x: u8) -> u8 {
    SBOX1[x as usize].rotate_left(1)
}

#[inline]
fn s3(x: u8) -> u8 {
    SBOX1[x as usize].rotate_left(7)
}

#[inline]
fn s4(x: u8) -> u8 {
    SBOX1[x.rotate_left(1) as usize]
}

#[inline]
fn split128(v: u128) -> (u64, u64) {
    ((v >> 64) as u64, v as u64)
}

#[inline]
fn join128(left: u64, right: u64) -> u128 {
    ((left as u128) << 64) | (right as u128)
}

// Camellia の F 関数に用いる S 変換と P 変換を実行する
#[inline]
fn f_function(input: u64, subkey: u64) -> u64 {
    let x = input ^ subkey;
    let t1 = s1((x >> 56) as u8);
    let t2 = s2((x >> 48) as u8);
    let t3 = s3((x >> 40) as u8);
    let t4 = s4((x >> 32) as u8);
    let t5 = s2((x >> 24) as u8);
    let t6 = s3((x >> 16) as u8);
    let t7 = s4((x >> 8) as u8);
    let t8 = s1(x as u8);

    let y1 = t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8;
    let y2 = t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8;
    let y3 = t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8;
    let y4 = t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7;
    let y5 = t1 ^ t2 ^ t6 ^ t7 ^ t8;
    let y6 = t2 ^ t3 ^ t5 ^ t7 ^ t8;
    let y7 = t3 ^ t4 ^ t5 ^ t6 ^ t8;
    let y8 = t1 ^ t4 ^ t5 ^ t6 ^ t7;

    u64::from_be_bytes([y1, y2, y3, y4, y5, y6, y7, y8])
}

#[inline]
fn feistel_round(state: u128, subkey: u64) -> u128 {
    let (left, right) = split128(state);
    join128(right ^ f_function(left, subkey), left)
}

#[inline]
fn fl_layer(u: u64, kl: u64) -> u64 {
    let x = (kl >> 32) as u32;
    let y = kl as u32;
    let left = (u >> 32) as u32;
    let right = u as u32;
    let b = right ^ (left & x).rotate_left(1);
    let a = left ^ (b | y);
    ((a as u64) << 32) | (b as u64)
}

#[inline]
fn fl_inv_layer(u: u64, kl: u64) -> u64 {
    let x = (kl >> 32) as u32;
    let y = kl as u32;
    let left = (u >> 32) as u32;
    let right = u as u32;
    let b = left ^ (right | y);
    let a = right ^ (b & x).rotate_left(1);
    ((b as u64) << 32) | (a as u64)
}

// Camellia-128 の展開鍵を保持し破棄時にゼロ消去する構造体
#[derive(Zeroize, ZeroizeOnDrop)]
struct Camellia128KeySchedule {
    kw: [u64; 4],
    k: [u64; 18],
    kl: [u64; 4],
}

impl Camellia128KeySchedule {
    fn new(key: &[u8; 16]) -> Self {
        let mut kl_128 = u128::from_be_bytes(*key);
        let mut a1 = feistel_round(kl_128, SIGMA1);
        let mut a2_mix = feistel_round(a1, SIGMA2) ^ kl_128;
        let mut a3_mix = feistel_round(a2_mix, SIGMA3);
        let mut ka_128 = feistel_round(a3_mix, SIGMA4);

        let (kw1, kw2) = split128(kl_128);
        let (k1, k2) = split128(ka_128);

        let a2 = kl_128.rotate_left(15);
        let b2 = ka_128.rotate_left(15);
        let (k3, k4) = split128(a2);
        let (k5, k6) = split128(b2);

        let a3 = a2.rotate_left(15);
        let b3 = b2.rotate_left(15);
        let (kl1, kl2) = split128(b3);

        let a4 = a3.rotate_left(15);
        let b4 = b3.rotate_left(15);
        let (k7, k8) = split128(a4);
        let (k9, _) = split128(b4);

        let a5 = a4.rotate_left(15);
        let b5 = b4.rotate_left(15);
        let (_, k10) = split128(a5);
        let (k11, k12) = split128(b5);

        let a6 = a5.rotate_left(17);
        let b6 = b5.rotate_left(17);
        let (kl3, kl4) = split128(a6);

        let a7 = a6.rotate_left(17);
        let b7 = b6.rotate_left(17);
        let (k13, k14) = split128(a7);
        let (k15, k16) = split128(b7);

        let a8 = a7.rotate_left(17);
        let b8 = b7.rotate_left(17);
        let (k17, k18) = split128(a8);
        let (kw3, kw4) = split128(b8);

        kl_128.zeroize();
        a1.zeroize();
        a2_mix.zeroize();
        a3_mix.zeroize();
        ka_128.zeroize();

        Self {
            kw: [kw1, kw2, kw3, kw4],
            k: [
                k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, k16, k17, k18,
            ],
            kl: [kl1, kl2, kl3, kl4],
        }
    }

    fn encrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        let mut state = u128::from_be_bytes(block) ^ join128(self.kw[0], self.kw[1]);
        for round in 1..=18 {
            state = feistel_round(state, self.k[round - 1]);
            if round == 6 || round == 12 {
                let (left, right) = split128(state);
                let kl_idx = (round / 3) - 2;
                state = join128(
                    fl_layer(left, self.kl[kl_idx]),
                    fl_inv_layer(right, self.kl[kl_idx + 1]),
                );
            }
        }
        let (left, right) = split128(state);
        let out = join128(right, left) ^ join128(self.kw[2], self.kw[3]);
        out.to_be_bytes()
    }
}

/// Camellia-128-CTR モードでバッファをインプレース暗号化または復号する
pub fn camellia128_ctr_apply(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) {
    if data.is_empty() {
        return;
    }
    let schedule = Camellia128KeySchedule::new(key);
    let mut counter = u128::from_be_bytes(*iv);

    for chunk in data.chunks_mut(16) {
        let mut keystream = schedule.encrypt_block(counter.to_be_bytes());
        for (dst, ks) in chunk.iter_mut().zip(keystream.iter()) {
            *dst ^= *ks;
        }
        keystream.zeroize();
        counter = counter.wrapping_add(1);
    }

    counter.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::parse_hex_exact;

    #[test]
    fn camellia128_rfc3713_and_nessie_vectors() {
        let key1 = parse_hex_exact::<16>("0123456789abcdeffedcba9876543210").unwrap();
        let pt1 = parse_hex_exact::<16>("0123456789abcdeffedcba9876543210").unwrap();
        let ct1 = parse_hex_exact::<16>("67673138549669730857065648eabe43").unwrap();
        assert_eq!(Camellia128KeySchedule::new(&key1).encrypt_block(pt1), ct1);

        let key2 = parse_hex_exact::<16>("80000000000000000000000000000000").unwrap();
        let pt2 = parse_hex_exact::<16>("00000000000000000000000000000000").unwrap();
        let ct2 = parse_hex_exact::<16>("6c227f749319a3aa7da235a9bba05a2c").unwrap();
        assert_eq!(Camellia128KeySchedule::new(&key2).encrypt_block(pt2), ct2);
    }

    #[test]
    fn camellia128_ctr_roundtrip_and_block_boundaries() {
        let key = parse_hex_exact::<16>("0123456789abcdeffedcba9876543210").unwrap();
        let iv = parse_hex_exact::<16>("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff").unwrap();

        for len in [0usize, 1, 7, 15, 16, 17, 32, 33, 1000] {
            let plain: Vec<u8> = (0..len).map(|i| ((i * 53 + 7) & 0xFF) as u8).collect();
            let mut buf = plain.clone();
            camellia128_ctr_apply(&key, &iv, &mut buf);
            if len > 0 {
                assert_ne!(buf, plain);
            }
            camellia128_ctr_apply(&key, &iv, &mut buf);
            assert_eq!(buf, plain);
        }
    }

    #[test]
    fn camellia128_ctr_carries_across_64bit_and_128bit_boundaries() {
        let key = parse_hex_exact::<16>("0123456789abcdeffedcba9876543210").unwrap();
        let schedule = Camellia128KeySchedule::new(&key);

        let iv_64 = parse_hex_exact::<16>("0000000000000001ffffffffffffffff").unwrap();
        let mut out_64 = [0u8; 32];
        camellia128_ctr_apply(&key, &iv_64, &mut out_64);
        assert_eq!(&out_64[0..16], &schedule.encrypt_block(iv_64));
        let next_64 = parse_hex_exact::<16>("00000000000000020000000000000000").unwrap();
        assert_eq!(&out_64[16..32], &schedule.encrypt_block(next_64));

        let iv_128 = [0xFFu8; 16];
        let mut out_128 = [0u8; 32];
        camellia128_ctr_apply(&key, &iv_128, &mut out_128);
        assert_eq!(&out_128[0..16], &schedule.encrypt_block(iv_128));
        assert_eq!(&out_128[16..32], &schedule.encrypt_block([0x00u8; 16]));
    }
}

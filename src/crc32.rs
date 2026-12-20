// MPEG-2 CRC-32 多項式
const CRC32_MPEG2_POLY: u32 = 0x04C1_1DB7;

// コンパイル時に MSB-first ルックアップテーブルを生成する
const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = (i as u32) << 24;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ CRC32_MPEG2_POLY;
            } else {
                crc <<= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = build_crc32_table();

/// MPEG-2 CRC-32 を算出する
pub fn crc32_mpeg2(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        let idx = ((crc >> 24) as u8 ^ byte) as usize;
        crc = (crc << 8) ^ CRC32_TABLE[idx];
    }
    crc
}

/// 末尾 4 バイトの CRC-32 を含むセクションを検証する
pub fn verify_crc32_mpeg2(section_with_crc: &[u8]) -> bool {
    if section_with_crc.len() < 4 {
        return false;
    }
    crc32_mpeg2(section_with_crc) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_check_value_standard_vector() {
        assert_eq!(crc32_mpeg2(b"123456789"), 0x0376_E6E7);
    }

    #[test]
    fn crc32_empty_input() {
        assert_eq!(crc32_mpeg2(&[]), 0xFFFF_FFFF);
    }

    #[test]
    fn verify_valid_and_corrupted_sections() {
        let payload = b"123456789";
        let crc = crc32_mpeg2(payload);
        let mut section = payload.to_vec();
        section.extend_from_slice(&crc.to_be_bytes());

        assert!(verify_crc32_mpeg2(&section));

        section[0] ^= 0x01;
        assert!(!verify_crc32_mpeg2(&section));
    }

    #[test]
    fn verify_rejects_short_inputs() {
        assert!(!verify_crc32_mpeg2(&[]));
        assert!(!verify_crc32_mpeg2(&[0x00, 0x00, 0x00]));
    }

    #[test]
    fn verify_four_byte_zero_payload_section() {
        let crc = crc32_mpeg2(&[]);
        assert!(verify_crc32_mpeg2(&crc.to_be_bytes()));
    }
}

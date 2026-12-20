use std::fmt;

use aes::Aes128;
use ctr::cipher::{KeyIvInit, StreamCipher};
use rand::rngs::OsRng;
use rand::RngCore;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

type Aes128Ctr = ctr::Ctr128BE<Aes128>;

/// スクランブルに利用する暗号方式識別子
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize,
)]
pub enum ScrambleCipher {
    /// AES-128-CTR 暗号方式
    #[default]
    #[serde(rename = "aes")]
    Aes128,
    /// Camellia-128-CTR 暗号方式
    #[serde(rename = "camellia")]
    Camellia128,
}

impl ScrambleCipher {
    /// AES-128-CTR のスクランブル方式識別子
    pub const AES128_ID: u8 = 0x01;
    /// Camellia-128-CTR のスクランブル方式識別子
    pub const CAMELLIA128_ID: u8 = 0x02;

    /// スクランブル方式識別子から暗号方式へ変換する
    pub fn from_scheme_id(id: u8) -> Option<Self> {
        match id {
            Self::AES128_ID => Some(Self::Aes128),
            Self::CAMELLIA128_ID => Some(Self::Camellia128),
            _ => None,
        }
    }

    /// 暗号方式に対応するスクランブル方式識別子を返す
    pub fn scheme_id(self) -> u8 {
        match self {
            Self::Aes128 => Self::AES128_ID,
            Self::Camellia128 => Self::CAMELLIA128_ID,
        }
    }

    /// CLI の暗号方式指定文字列を大文字小文字を区別せず解析する
    pub fn from_cli_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "aes" | "aes-128" | "aes128" => Some(Self::Aes128),
            "camellia" | "camellia-128" | "camellia128" => Some(Self::Camellia128),
            _ => None,
        }
    }

    /// 暗号方式の短い文字列表現を返す
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aes128 => "aes",
            Self::Camellia128 => "camellia",
        }
    }
}

/// 128ビット秘密鍵を保持し破棄時にメモリをゼロ消去する型
#[derive(Clone, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey128([u8; 16]);

impl PartialEq for SecretKey128 {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl fmt::Debug for SecretKey128 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey128(<redacted>)")
    }
}

impl SecretKey128 {
    /// 16バイト配列から秘密鍵を構築する
    pub fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// 秘密鍵のバイト参照を返す
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// 16進文字列から秘密鍵を解析する
    pub fn from_hex(s: &str) -> Result<Self, CryptoError> {
        let bytes = parse_hex_exact::<16>(s)?;
        Ok(Self(bytes))
    }

    /// OSのCSPRNGで新しい秘密鍵を生成する
    pub fn random_csprng() -> Self {
        let mut bytes = [0u8; 16];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }
}

/// 暗号および鍵解析時のエラー種別
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// 16進文字列の長さが期待値と一致しない
    InvalidHexLength {
        /// 期待されるバイト長
        expected_bytes: usize,
        /// 実際に観測された文字数
        actual_chars: usize,
    },
    /// 16進文字列に不正な文字が含まれている
    InvalidHexChar,
    /// 整数文字列の解析に失敗した
    InvalidInteger(String),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHexLength {
                expected_bytes,
                actual_chars,
            } => write!(
                f,
                "16進文字列の長さが不正です: 期待バイト数 {}, 実際の文字数 {}",
                expected_bytes, actual_chars
            ),
            Self::InvalidHexChar => write!(f, "16進文字列に不正な文字が含まれています"),
            Self::InvalidInteger(val) => write!(f, "整数値の解析に失敗しました: {}", val),
        }
    }
}

impl std::error::Error for CryptoError {}

// 16進文字1バイトを4ビット値へ変換する
fn decode_hex_nibble(b: u8) -> Result<u8, CryptoError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CryptoError::InvalidHexChar),
    }
}

/// 前後空白と任意0xプレフィックスを許容し厳密長で16進文字列を解析する
pub fn parse_hex_exact<const N: usize>(s: &str) -> Result<[u8; N], CryptoError> {
    let trimmed = s.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let actual_chars = hex.chars().count();
    if actual_chars != N * 2 {
        return Err(CryptoError::InvalidHexLength {
            expected_bytes: N,
            actual_chars,
        });
    }
    if !hex.is_ascii() {
        return Err(CryptoError::InvalidHexChar);
    }
    let raw = hex.as_bytes();
    let mut out = [0u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(raw[idx * 2])?;
        let lo = decode_hex_nibble(raw[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

/// 16進表記または10進表記の文字列をu16へ解析する
pub fn parse_u16_hex_or_dec(s: &str) -> Result<u16, CryptoError> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(CryptoError::InvalidInteger(trimmed.to_string()));
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        if hex.is_empty() || hex.starts_with('+') {
            return Err(CryptoError::InvalidInteger(trimmed.to_string()));
        }
        u16::from_str_radix(hex, 16).map_err(|_| CryptoError::InvalidInteger(trimmed.to_string()))
    } else {
        if trimmed.starts_with('+') {
            return Err(CryptoError::InvalidInteger(trimmed.to_string()));
        }
        trimmed
            .parse::<u16>()
            .map_err(|_| CryptoError::InvalidInteger(trimmed.to_string()))
    }
}

/// packet_idとpacket_sequence_numberからARIB STD-B61暗黙IVを構築する
pub fn build_implicit_iv(packet_id: u16, packet_sequence_number: u32) -> [u8; 16] {
    let mut iv = [0u8; 16];
    iv[0..2].copy_from_slice(&packet_id.to_be_bytes());
    iv[2..6].copy_from_slice(&packet_sequence_number.to_be_bytes());
    iv
}

/// OSのCSPRNGで16バイトのランダムIVを生成する
pub fn random_iv() -> [u8; 16] {
    let mut iv = [0u8; 16];
    OsRng.fill_bytes(&mut iv);
    iv
}

/// AES-128-CTRモードでバッファをインプレース暗号化または復号する
pub fn apply_aes_128_ctr_in_place(key: &SecretKey128, iv: &[u8; 16], data: &mut [u8]) {
    apply_ctr_in_place(ScrambleCipher::Aes128, key.as_bytes(), iv, data);
}

/// 指定した暗号方式の CTR モードでバッファをインプレース暗号化または復号する
pub fn apply_ctr_in_place(cipher: ScrambleCipher, key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) {
    match cipher {
        ScrambleCipher::Aes128 => {
            let mut ctr = Aes128Ctr::new(key.into(), iv.into());
            ctr.apply_keystream(data);
        }
        ScrambleCipher::Camellia128 => {
            crate::camellia::camellia128_ctr_apply(key, iv, data);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_key_debug_is_redacted() {
        let key = SecretKey128::from_hex("0123456789abcdef0123456789abcdef").unwrap();
        let dbg = format!("{:?}", key);
        assert_eq!(dbg, "SecretKey128(<redacted>)");
        assert!(!dbg.contains("0123"));
        assert!(!dbg.contains("cdef"));
    }

    #[test]
    fn parse_hex_exact_accepts_whitespace_and_prefix() {
        let parsed = parse_hex_exact::<6>("  0x000102030405 \n").unwrap();
        assert_eq!(parsed, [0x00, 0x01, 0x02, 0x03, 0x04, 0x05]);

        let upper = parse_hex_exact::<4>("0XDEADBEEF").unwrap();
        assert_eq!(upper, [0xDE, 0xAD, 0xBE, 0xEF]);
    }

    #[test]
    fn parse_hex_exact_rejects_bad_length_and_chars() {
        assert_eq!(
            parse_hex_exact::<16>("001122"),
            Err(CryptoError::InvalidHexLength {
                expected_bytes: 16,
                actual_chars: 6,
            })
        );
        assert_eq!(
            parse_hex_exact::<2>("00zz"),
            Err(CryptoError::InvalidHexChar)
        );
        assert_eq!(
            parse_hex_exact::<2>("00あいう"),
            Err(CryptoError::InvalidHexLength {
                expected_bytes: 2,
                actual_chars: 5,
            })
        );
        assert_eq!(
            parse_hex_exact::<2>("00あい"),
            Err(CryptoError::InvalidHexChar)
        );
    }

    #[test]
    fn parse_u16_hex_or_dec_variants() {
        assert_eq!(parse_u16_hex_or_dec("0x0110").unwrap(), 0x0110);
        assert_eq!(parse_u16_hex_or_dec(" 0XFFFF ").unwrap(), 0xFFFF);
        assert_eq!(parse_u16_hex_or_dec("272").unwrap(), 272);
        assert_eq!(parse_u16_hex_or_dec("0").unwrap(), 0);
        assert!(parse_u16_hex_or_dec("").is_err());
        assert!(parse_u16_hex_or_dec("0x").is_err());
        assert!(parse_u16_hex_or_dec("0x10000").is_err());
        assert!(parse_u16_hex_or_dec("70000").is_err());
        assert!(parse_u16_hex_or_dec("-1").is_err());
        assert!(parse_u16_hex_or_dec("+5").is_err());
    }

    #[test]
    fn build_implicit_iv_exact_layout() {
        let iv = build_implicit_iv(0x1234, 0x89AB_CDEF);
        assert_eq!(
            iv,
            [
                0x12, 0x34, 0x89, 0xAB, 0xCD, 0xEF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00
            ]
        );
    }

    #[test]
    fn aes_128_ctr_roundtrip_various_lengths() {
        let key = SecretKey128::from_hex("2b7e151628aed2a6abf7158809cf4f3c").unwrap();
        let iv = build_implicit_iv(0x0100, 0x0000_0042);

        for len in [0usize, 1, 7, 15, 16, 17, 1000] {
            let plain: Vec<u8> = (0..len).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect();
            let mut buf = plain.clone();
            apply_aes_128_ctr_in_place(&key, &iv, &mut buf);
            if len > 0 {
                assert_ne!(buf, plain, "暗号化結果が平文と一致してはならない");
            }
            apply_aes_128_ctr_in_place(&key, &iv, &mut buf);
            assert_eq!(buf, plain, "復号結果が元の平文と一致すべき");
        }
    }

    #[test]
    fn aes_128_ctr_nist_sp800_38a_vector() {
        let key = SecretKey128::from_hex("2b7e151628aed2a6abf7158809cf4f3c").unwrap();
        let iv = parse_hex_exact::<16>("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff").unwrap();
        let mut data = parse_hex_exact::<16>("6bc1bee22e409f96e93d7e117393172a").unwrap();
        let expected = parse_hex_exact::<16>("874d6191b620e3261bef6864990db6ce").unwrap();
        apply_aes_128_ctr_in_place(&key, &iv, &mut data);
        assert_eq!(data, expected);
    }

    #[test]
    fn random_key_and_iv_are_distinct() {
        let k1 = SecretKey128::random_csprng();
        let k2 = SecretKey128::random_csprng();
        assert_ne!(k1, k2);
        let iv1 = random_iv();
        let iv2 = random_iv();
        assert_ne!(iv1, iv2);
    }

    #[test]
    fn secret_key_constant_time_eq_and_ne() {
        let k1 = SecretKey128::from_hex("00112233445566778899aabbccddeeff").unwrap();
        let k1_dup = SecretKey128::new(*k1.as_bytes());
        let k2 = SecretKey128::from_hex("00112233445566778899aabbccddeefe").unwrap();
        assert_eq!(k1, k1_dup);
        assert_ne!(k1, k2);
    }

    #[test]
    fn scramble_cipher_conversions_and_serde() {
        assert_eq!(
            ScrambleCipher::from_scheme_id(0x01),
            Some(ScrambleCipher::Aes128)
        );
        assert_eq!(
            ScrambleCipher::from_scheme_id(0x02),
            Some(ScrambleCipher::Camellia128)
        );
        assert_eq!(ScrambleCipher::from_scheme_id(0x00), None);
        assert_eq!(ScrambleCipher::from_scheme_id(0x03), None);
        assert_eq!(ScrambleCipher::Aes128.scheme_id(), 0x01);
        assert_eq!(ScrambleCipher::Camellia128.scheme_id(), 0x02);

        for name in ["aes", "AES", "aes-128", "AES128", " aes-128 "] {
            assert_eq!(
                ScrambleCipher::from_cli_str(name),
                Some(ScrambleCipher::Aes128)
            );
        }
        for name in [
            "camellia",
            "CAMELLIA",
            "camellia-128",
            "Camellia128",
            " camellia128 ",
        ] {
            assert_eq!(
                ScrambleCipher::from_cli_str(name),
                Some(ScrambleCipher::Camellia128)
            );
        }
        assert_eq!(ScrambleCipher::from_cli_str("unknown"), None);
        assert_eq!(ScrambleCipher::Aes128.as_str(), "aes");
        assert_eq!(ScrambleCipher::Camellia128.as_str(), "camellia");
        assert_eq!(ScrambleCipher::default(), ScrambleCipher::Aes128);

        assert_eq!(
            serde_json::to_string(&ScrambleCipher::Aes128).unwrap(),
            "\"aes\""
        );
        assert_eq!(
            serde_json::to_string(&ScrambleCipher::Camellia128).unwrap(),
            "\"camellia\""
        );
        assert_eq!(
            serde_json::from_str::<ScrambleCipher>("\"camellia\"").unwrap(),
            ScrambleCipher::Camellia128
        );
    }

    #[test]
    fn apply_ctr_in_place_supports_aes_and_camellia() {
        let key = parse_hex_exact::<16>("0123456789abcdeffedcba9876543210").unwrap();
        let iv = build_implicit_iv(0x0100, 7);
        let plain = b"ARIB STD-B61 scramble cipher test".to_vec();

        let mut aes_buf = plain.clone();
        apply_ctr_in_place(ScrambleCipher::Aes128, &key, &iv, &mut aes_buf);
        let mut cam_buf = plain.clone();
        apply_ctr_in_place(ScrambleCipher::Camellia128, &key, &iv, &mut cam_buf);
        assert_ne!(aes_buf, plain);
        assert_ne!(cam_buf, plain);
        assert_ne!(aes_buf, cam_buf);

        apply_ctr_in_place(ScrambleCipher::Aes128, &key, &iv, &mut aes_buf);
        apply_ctr_in_place(ScrambleCipher::Camellia128, &key, &iv, &mut cam_buf);
        assert_eq!(aes_buf, plain);
        assert_eq!(cam_buf, plain);
    }
}

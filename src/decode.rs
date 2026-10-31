//! Decoder kecil untuk encoding yang sering dipakai menyembunyikan isi di soal CTF.

use crate::scan::is_printable;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decoder {
    None,
    Base64,
    /// Base64 biner: hanya melaporkan jenis file kalau header-nya dikenali.
    Base64Magic,
    Hex,
    HexEscape,
    Url,
    Jwt,
    BasicAuth,
}

impl Decoder {
    pub fn name(self) -> &'static str {
        match self {
            Decoder::None => "",
            Decoder::Base64 | Decoder::Base64Magic => "base64",
            Decoder::Hex => "hex",
            Decoder::HexEscape => "hex-escape",
            Decoder::Url => "url",
            Decoder::Jwt => "jwt",
            Decoder::BasicAuth => "basic-auth",
        }
    }
}

const fn b64_table() -> [u8; 256] {
    let mut t = [0xffu8; 256];
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut i = 0;
    while i < 64 {
        t[alphabet[i] as usize] = i as u8;
        i += 1;
    }
    t[b'-' as usize] = 62;
    t[b'_' as usize] = 63;
    t
}
static B64: [u8; 256] = b64_table();

#[inline]
pub fn is_b64_char(b: u8) -> bool {
    B64[b as usize] != 0xff
}

/// Decode base64 standar maupun url-safe, padding boleh ada atau tidak.
pub fn b64_decode(s: &[u8]) -> Option<Vec<u8>> {
    let s = match s.iter().position(|&b| b == b'=') {
        Some(p) => &s[..p],
        None => s,
    };
    if s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 4 * 3 + 3);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in s {
        let v = B64[b as usize];
        if v == 0xff {
            return None;
        }
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

pub fn b64_encode(data: &[u8]) -> Vec<u8> {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..c.len() + 1 {
            out.push(A[(n >> (18 - 6 * i) & 63) as usize]);
        }
    }
    out
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn hex_decode(s: &[u8]) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_chunks::<2>().0.iter().map(|p| Some(hex_val(p[0])? << 4 | hex_val(p[1])?)).collect()
}

fn hex_escape_decode(s: &[u8]) -> Option<Vec<u8>> {
    s.as_chunks::<4>().0.iter().map(|p| Some(hex_val(p[2])? << 4 | hex_val(p[3])?)).collect()
}

fn url_decode(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%' && i + 2 < s.len() {
            if let (Some(a), Some(b)) = (hex_val(s[i + 1]), hex_val(s[i + 2])) {
                out.push(a << 4 | b);
                i += 3;
                continue;
            }
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

pub fn is_text(b: &[u8]) -> bool {
    if b.len() < 4 {
        return false;
    }
    let good = b.iter().filter(|&&c| is_printable(c) || c == b'\n' || c == b'\r').count();
    good * 100 >= b.len() * 95
}

pub fn narrow_utf16(b: &[u8], high_first: bool) -> Option<Vec<u8>> {
    let (hi, lo) = if high_first { (0, 1) } else { (1, 0) };
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.as_chunks::<2>().0 {
        if pair[hi] != 0 {
            return None;
        }
        out.push(pair[lo]);
    }
    Some(out)
}

/// Hasil decode kalau berupa teks; UTF-16 (mis. `powershell -enc`) ikut dikenali.
pub fn text_of(b: &[u8]) -> Option<Vec<u8>> {
    if b.len() >= 8 {
        let body = b.strip_prefix(&[0xff, 0xfe]).unwrap_or(b);
        for high_first in [false, true] {
            if let Some(n) = narrow_utf16(body, high_first) {
                if is_text(&n) {
                    return Some(n);
                }
            }
        }
    }
    is_text(b).then(|| b.to_vec())
}

pub fn magic_name(b: &[u8]) -> Option<&'static str> {
    const MAGIC: &[(&[u8], &str)] = &[
        (b"\x89PNG\r\n\x1a\n", "PNG image"),
        (b"\xff\xd8\xff", "JPEG image"),
        (b"GIF8", "GIF image"),
        (b"PK\x03\x04", "ZIP archive"),
        (b"%PDF-", "PDF document"),
        (b"\x7fELF", "ELF binary"),
        (b"MZ", "PE binary"),
        (b"\x1f\x8b", "gzip data"),
        (b"BZh", "bzip2 data"),
        (b"7z\xbc\xaf", "7-Zip archive"),
        (b"Rar!", "RAR archive"),
        (b"SQLite format 3", "SQLite database"),
    ];
    MAGIC.iter().find(|(m, _)| b.starts_with(m)).map(|x| x.1)
}

/// Mengembalikan teks hasil decode, atau `None` kalau hasilnya bukan teks.
pub fn decode(d: Decoder, v: &[u8]) -> Option<Vec<u8>> {
    match d {
        Decoder::None => None,
        Decoder::Base64 => text_of(&b64_decode(v)?),
        Decoder::Base64Magic => magic_name(&b64_decode(v)?).map(|n| format!("[{n}]").into_bytes()),
        Decoder::Hex => text_of(&hex_decode(v)?),
        Decoder::HexEscape => text_of(&hex_escape_decode(v)?),
        Decoder::Url => {
            let out = url_decode(v);
            (out.len() < v.len() && is_text(&out)).then_some(out)
        }
        Decoder::Jwt => {
            let mut parts = v.split(|&b| b == b'.');
            let head = b64_decode(parts.next()?)?;
            let body = b64_decode(parts.next()?)?;
            let mut out = head;
            out.extend_from_slice(b" . ");
            out.extend_from_slice(&body);
            is_text(&out).then_some(out)
        }
        Decoder::BasicAuth => {
            let token = v.rsplit(|&b| b == b' ').next()?;
            let out = b64_decode(token)?;
            is_text(&out).then_some(out)
        }
    }
}

/// Karakter yang cukup acak untuk dianggap ciphertext/key, bukan kata biasa.
pub fn looks_random(s: &[u8]) -> bool {
    let mut counts = [0u32; 256];
    let (mut upper, mut lower, mut digit) = (false, false, false);
    for &b in s {
        counts[b as usize] += 1;
        upper |= b.is_ascii_uppercase();
        lower |= b.is_ascii_lowercase();
        digit |= b.is_ascii_digit();
    }
    if !(upper && lower && digit) {
        return false;
    }
    let n = s.len() as f64;
    let entropy: f64 = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum();
    entropy >= 4.0_f64.min((s.len() as f64).log2() - 0.6)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip() {
        for s in [&b"a"[..], b"ab", b"abc", b"abcd", b"hello world"] {
            assert_eq!(b64_decode(&b64_encode(s)).unwrap(), s);
        }
        assert_eq!(b64_decode(b"aGVsbG8=").unwrap(), b"hello");
        assert_eq!(b64_decode(b"!!!!"), None);
    }

    #[test]
    fn utf16_text_is_narrowed() {
        let wide: Vec<u8> = "whoami /all".bytes().flat_map(|b| [b, 0]).collect();
        assert_eq!(text_of(&wide).unwrap(), b"whoami /all");
    }

    #[test]
    fn binary_is_not_text() {
        assert_eq!(text_of(&[0x90, 0xff, 0x12, 0x80, 0x01, 0x99, 0xaa, 0xbb]), None);
    }

    #[test]
    fn url_and_hex_decode() {
        assert_eq!(decode(Decoder::Url, b"%66%6c%61%67").unwrap(), b"flag");
        assert_eq!(decode(Decoder::Hex, b"666c61677b787d").unwrap(), b"flag{x}");
        assert_eq!(decode(Decoder::HexEscape, br"\x66\x6c\x61\x67").unwrap(), b"flag");
    }
}

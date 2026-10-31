//! Ekstraksi string level byte.
//!
//! Tiap chunk diubah dulu jadi bitmap (1 bit per byte) memakai AVX2 kalau ada,
//! lalu run string dicari lewat operasi bit. Blok yang tidak punya kandidat
//! dilewati tanpa menyentuh datanya lagi, jadi area nol dan data biner yang
//! mendominasi memory dump hampir gratis.

pub const CHUNK_SIZE: usize = 8 << 20;
/// Panjang maksimum satu run. Run yang lebih panjang dipotong jadi beberapa potong.
pub const MAX_RUN: usize = 512 << 10;
/// Byte ekstra setelah chunk supaya string yang melewati batas chunk tetap utuh.
pub const OVERLAP: usize = MAX_RUN + 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Enc {
    Ascii = 1,
    Utf16Le = 2,
    Utf16Be = 4,
}

#[derive(Clone, Copy)]
pub struct ScanCfg {
    pub min_len: usize,
    pub ascii: bool,
    pub utf16le: bool,
    pub utf16be: bool,
}

pub trait Sink {
    /// `s` selalu byte ASCII printable. `raw` adalah sisa window mulai dari
    /// awal string, hanya ada untuk ASCII (dipakai menangkap blok multi-baris).
    fn on_string(&mut self, s: &[u8], offset: u64, enc: Enc, raw: Option<&[u8]>);
}

#[inline(always)]
pub const fn is_printable(b: u8) -> bool {
    (b >= 0x20 && b <= 0x7e) || b == b'\t'
}

#[derive(Default)]
pub struct Masks {
    printable: Vec<u64>,
    zero: Vec<u64>,
    wide: Vec<u64>,
}

impl Masks {
    pub fn build(&mut self, window: &[u8]) {
        let words = window.len().div_ceil(64);
        self.printable.clear();
        self.printable.resize(words, 0);
        self.zero.clear();
        self.zero.resize(words, 0);

        let full = window.len() / 64;
        let done = fill_blocks(window, &mut self.printable, &mut self.zero);
        for i in done..full {
            let b: &[u8; 64] = window[i * 64..i * 64 + 64].try_into().unwrap();
            let (p, z) = block_scalar(b);
            self.printable[i] = p;
            self.zero[i] = z;
        }
        if words > full {
            let mut tail = [1u8; 64]; // byte kontrol: bukan printable, bukan nol
            let rest = &window[full * 64..];
            tail[..rest.len()].copy_from_slice(rest);
            let (p, z) = block_scalar(&tail);
            self.printable[full] = p;
            self.zero[full] = z;
        }
    }

    /// Bit i menyala kalau posisi i adalah satu karakter UTF-16 di rentang ASCII.
    fn build_wide(&mut self, enc: Enc) {
        let n = self.printable.len();
        self.wide.clear();
        self.wide.resize(n, 0);
        for w in 0..n {
            self.wide[w] = match enc {
                Enc::Utf16Be => self.zero[w] & shr(&self.printable, w, 1),
                _ => self.printable[w] & shr(&self.zero, w, 1),
            };
        }
    }
}

#[inline(always)]
fn block_scalar(block: &[u8; 64]) -> (u64, u64) {
    let (mut p, mut z) = (0u64, 0u64);
    for (i, &b) in block.iter().enumerate() {
        p |= (is_printable(b) as u64) << i;
        z |= ((b == 0) as u64) << i;
    }
    (p, z)
}

/// Mengisi sebanyak mungkin blok penuh, mengembalikan jumlah blok yang selesai.
fn fill_blocks(window: &[u8], p: &mut [u64], z: &mut [u64]) -> usize {
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx2") {
        // SAFETY: fitur AVX2 sudah dicek saat runtime.
        return unsafe { fill_blocks_avx2(window, p, z) };
    }
    let _ = (window, p, z);
    0
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn fill_blocks_avx2(window: &[u8], p: &mut [u64], z: &mut [u64]) -> usize {
    use std::arch::x86_64::*;
    // Geser 0x20..=0x7e ke -128..=-34 supaya cukup satu compare signed.
    let shift = _mm256_set1_epi8((0x80u8 - 0x20) as i8);
    let limit = _mm256_set1_epi8(-33);
    let tab = _mm256_set1_epi8(b'\t' as i8);
    let nul = _mm256_setzero_si256();

    let printable = |x: __m256i| -> u64 {
        let shifted = _mm256_add_epi8(x, shift);
        let in_range = _mm256_cmpgt_epi8(limit, shifted);
        let is_tab = _mm256_cmpeq_epi8(x, tab);
        _mm256_movemask_epi8(_mm256_or_si256(in_range, is_tab)) as u32 as u64
    };
    let zero = |x: __m256i| -> u64 { _mm256_movemask_epi8(_mm256_cmpeq_epi8(x, nul)) as u32 as u64 };

    let mut blocks = 0;
    for (i, block) in window.as_chunks::<64>().0.iter().enumerate() {
        let lo = _mm256_loadu_si256(block.as_ptr() as *const __m256i);
        let hi = _mm256_loadu_si256(block.as_ptr().add(32) as *const __m256i);
        p[i] = printable(lo) | (printable(hi) << 32);
        z[i] = zero(lo) | (zero(hi) << 32);
        blocks = i + 1;
    }
    blocks
}

/// Geser kanan seluruh bitmap sebanyak `n` bit, dilihat dari word `w`. `n` harus 1..=63.
#[inline(always)]
fn shr(bits: &[u64], w: usize, n: usize) -> u64 {
    let next = bits.get(w + 1).copied().unwrap_or(0);
    (bits[w] >> n) | (next << (64 - n))
}

/// Posisi tempat `grams` elemen berurutan (jarak `step`) semuanya menyala.
#[inline(always)]
fn candidates(bits: &[u64], w: usize, step: usize, grams: usize) -> u64 {
    let mut c = bits[w];
    let mut i = 1;
    while i < grams && c != 0 {
        c &= shr(bits, w, step * i);
        i += 1;
    }
    c
}

/// Mengunjungi tiap awal run sebelum `hi`. `visit` mengembalikan posisi lanjutan.
#[inline(always)]
fn walk(bits: &[u64], step: usize, grams: usize, hi: usize, mut visit: impl FnMut(usize) -> usize) {
    let words = hi.div_ceil(64).min(bits.len());
    let mut w = 0;
    let mut next = 0usize;
    while w < words {
        let mut c = candidates(bits, w, step, grams);
        if next > w * 64 {
            c &= !0u64 << (next - w * 64);
        }
        while c != 0 {
            let s = w * 64 + c.trailing_zeros() as usize;
            if s >= hi {
                return;
            }
            next = visit(s);
            if next >= (w + 1) * 64 {
                break;
            }
            c &= !0u64 << (next - w * 64);
        }
        w = if next >= (w + 1) * 64 { next / 64 } else { w + 1 };
    }
}

#[inline(always)]
fn ascii_end(bits: &[u64], s: usize, limit: usize) -> usize {
    let mut w = s / 64;
    let mut clear = !bits[w] & (!0u64 << (s % 64));
    loop {
        if clear != 0 {
            return (w * 64 + clear.trailing_zeros() as usize).min(limit);
        }
        w += 1;
        if w >= bits.len() || w * 64 >= limit {
            return limit;
        }
        clear = !bits[w];
    }
}

#[inline(always)]
fn wide_end(bits: &[u64], s: usize, limit: usize) -> usize {
    let mut i = s;
    while i < limit && (bits[i / 64] >> (i % 64)) & 1 == 1 {
        i += 2;
    }
    i
}

/// Teks UTF-16 yang dibaca geser satu byte terlihat sebagai endian kebalikannya.
/// Kalau dua endian aktif, hanya pembacaan yang lebih panjang yang dipertahankan;
/// kalau sama panjang, LE menang karena jauh lebih umum di memory dump.
fn shadowed(data: &[u8], a: usize, e: usize, enc: Enc, cfg: &ScanCfg) -> bool {
    match enc {
        Enc::Utf16Be if cfg.utf16le => (a > 0 && is_printable(data[a - 1])) || data.get(e) == Some(&0),
        Enc::Utf16Le if cfg.utf16be => a > 0 && data[a - 1] == 0 && data.get(e).is_some_and(|&b| is_printable(b)),
        _ => false,
    }
}

/// Scratch per-worker, supaya tidak alokasi ulang tiap chunk.
#[derive(Default)]
pub struct Scratch {
    masks: Masks,
    narrow: Vec<u8>,
}

/// Mengekstrak semua string yang berawal di chunk `[start, start + CHUNK_SIZE)`.
pub fn extract_chunk<S: Sink>(data: &[u8], start: usize, cfg: &ScanCfg, scratch: &mut Scratch, sink: &mut S) {
    let hi = CHUNK_SIZE.min(data.len() - start);
    let window = &data[start..(start + hi + OVERLAP).min(data.len())];
    let min_len = cfg.min_len.max(1);
    let Scratch { masks, narrow } = scratch;
    masks.build(window);

    if cfg.ascii {
        // Run yang sudah dimulai di chunk sebelumnya adalah milik chunk itu.
        let continues = start > 0 && is_printable(data[start - 1]);
        let bits = &masks.printable;
        walk(bits, 1, min_len.min(8), hi, |s| {
            let e = ascii_end(bits, s, (s + MAX_RUN).min(window.len()));
            if !(s == 0 && continues) && e - s >= min_len {
                sink.on_string(&window[s..e], (start + s) as u64, Enc::Ascii, Some(&window[s..]));
            }
            e.max(s + 1)
        });
    }

    for (on, enc) in [(cfg.utf16le, Enc::Utf16Le), (cfg.utf16be, Enc::Utf16Be)] {
        if !on {
            continue;
        }
        masks.build_wide(enc);
        let bits = &masks.wide;
        let is_wide = |p: usize| match enc {
            Enc::Utf16Be => data[p] == 0 && is_printable(data[p + 1]),
            _ => is_printable(data[p]) && data[p + 1] == 0,
        };
        let char_at = if enc == Enc::Utf16Be { 1 } else { 0 };
        walk(bits, 2, min_len.min(8), hi, |s| {
            let e = wide_end(bits, s, (s + MAX_RUN).min(window.len()));
            let chars = (e - s) / 2;
            let continues = s < 2 && start + s >= 2 && is_wide(start + s - 2);
            if !continues && chars >= min_len && !shadowed(data, start + s, start + e, enc, cfg) {
                narrow.clear();
                narrow.extend((s..e).step_by(2).map(|i| window[i + char_at]));
                sink.on_string(narrow, (start + s) as u64, enc, None);
            }
            e.max(s + 1)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Collect(Vec<(u64, Vec<u8>, Enc)>);
    impl Sink for Collect {
        fn on_string(&mut self, s: &[u8], offset: u64, enc: Enc, _: Option<&[u8]>) {
            self.0.push((offset, s.to_vec(), enc));
        }
    }

    fn run(data: &[u8], min_len: usize) -> Vec<(u64, Vec<u8>, Enc)> {
        let cfg = ScanCfg { min_len, ascii: true, utf16le: true, utf16be: true };
        let mut scratch = Scratch::default();
        let mut sink = Collect::default();
        let mut start = 0;
        while start < data.len() {
            extract_chunk(data, start, &cfg, &mut scratch, &mut sink);
            start += CHUNK_SIZE;
        }
        sink.0.sort_by_key(|x| x.0);
        sink.0
    }

    /// Implementasi naif sebagai pembanding hasil versi bitmap.
    fn naive_ascii(data: &[u8], min_len: usize) -> Vec<(u64, Vec<u8>)> {
        let mut out = vec![];
        let mut i = 0;
        while i < data.len() {
            if is_printable(data[i]) {
                let s = i;
                while i < data.len() && is_printable(data[i]) {
                    i += 1;
                }
                if i - s >= min_len {
                    out.push((s as u64, data[s..i].to_vec()));
                }
            } else {
                i += 1;
            }
        }
        out
    }

    fn prng(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    #[test]
    fn simd_masks_match_scalar() {
        let mut seed = 0x9e3779b97f4a7c15;
        let data: Vec<u8> = (0..4096 + 17).map(|_| prng(&mut seed) as u8).collect();
        let mut m = Masks::default();
        m.build(&data);
        for (i, &b) in data.iter().enumerate() {
            assert_eq!((m.printable[i / 64] >> (i % 64)) & 1 == 1, is_printable(b), "printable @{i}");
            assert_eq!((m.zero[i / 64] >> (i % 64)) & 1 == 1, b == 0, "zero @{i}");
        }
    }

    #[test]
    fn ascii_matches_naive_on_random_data() {
        for min_len in [1, 2, 3, 4, 5, 8, 12] {
            let mut seed = 0xdeadbeefcafe + min_len as u64;
            // Data dibias ke printable supaya run panjang sering muncul.
            let data: Vec<u8> = (0..200_000)
                .map(|_| {
                    let r = prng(&mut seed);
                    if r.is_multiple_of(7) { (r >> 8) as u8 } else { 0x41 + (r >> 8) as u8 % 26 }
                })
                .collect();
            let got: Vec<_> = run(&data, min_len)
                .into_iter()
                .filter(|x| x.2 == Enc::Ascii)
                .map(|x| (x.0, x.1))
                .collect();
            assert_eq!(got, naive_ascii(&data, min_len), "min_len={min_len}");
        }
    }

    #[test]
    fn utf16_both_alignments_and_endianness() {
        let mut data = vec![0xffu8; 301];
        let text: Vec<u8> = "secret!".bytes().flat_map(|b| [b, 0]).collect();
        data[100..100 + text.len()].copy_from_slice(&text);
        data[251..251 + text.len()].copy_from_slice(&text); // ganjil
        let be: Vec<u8> = "BEstring".bytes().flat_map(|b| [0, b]).collect();
        data.extend_from_slice(&be);
        data.extend_from_slice(&[0xff; 9]);
        let got = run(&data, 4);
        let le: Vec<_> = got.iter().filter(|x| x.2 == Enc::Utf16Le).collect();
        assert_eq!(le.len(), 2);
        assert_eq!((le[0].0, &le[0].1[..]), (100, &b"secret!"[..]));
        assert_eq!((le[1].0, &le[1].1[..]), (251, &b"secret!"[..]));
        let be: Vec<_> = got.iter().filter(|x| x.2 == Enc::Utf16Be).collect();
        assert_eq!(be.len(), 1);
        assert_eq!(&be[0].1[..], b"BEstring");
    }

    #[test]
    fn string_across_chunk_boundary_is_reported_once() {
        let mut data = vec![0u8; CHUNK_SIZE * 2 + 1000];
        let flag = b"picoCTF{across_the_boundary}";
        let at = CHUNK_SIZE - 10;
        data[at..at + flag.len()].copy_from_slice(flag);
        let wide: Vec<u8> = "wide_across_boundary".bytes().flat_map(|b| [b, 0]).collect();
        let at2 = CHUNK_SIZE * 2 - 8;
        data[at2..at2 + wide.len()].copy_from_slice(&wide);
        let got = run(&data, 4);
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!((got[0].0, &got[0].1[..]), (at as u64, &flag[..]));
        assert_eq!((got[1].0, &got[1].1[..]), (at2 as u64, &b"wide_across_boundary"[..]));
    }
}

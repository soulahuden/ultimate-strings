//! `--format-flag`: parser format flag dan pemburu flag yang tersembunyi di
//! encoding lain (UTF-16, base64, hex, ROT13, dibalik, dan XOR satu byte).

use crate::decode::{self, b64_encode, is_b64_char};
use crate::engine::{Extra, Rule, Worker};
use crate::scan::{is_printable, Enc};
use aho_corasick::{AhoCorasick, AhoCorasickKind, Input, MatchKind};
use regex::bytes::Regex;

const MAX_BODY: usize = 256;
const EXPAND_LIMIT: usize = 64 << 10;
const XOR_WINDOW: usize = 512;

#[derive(Debug, PartialEq, Eq)]
pub struct FlagFormat {
    pub spec: String,
    pub pattern: String,
    /// Bagian literal di awal flag; pemburu encoding hanya aktif kalau ini ada.
    pub prefix: Option<String>,
}

fn closer(open: char) -> Option<char> {
    match open {
        '{' => Some('}'),
        '[' => Some(']'),
        '(' => Some(')'),
        '<' => Some('>'),
        _ => None,
    }
}

fn escape(s: &str) -> String {
    regex::escape(s)
}

/// Bentuk yang diterima:
/// `picoCTF`, `picoCTF{`, `picoCTF{}`, `picoCTF{...}`, `flag[...]`, `FLAG-...`,
/// `CTF_...-END`, serta regex penuh `re:HTB\{[a-f0-9]{32}\}`.
pub fn parse(spec: &str) -> Result<FlagFormat, String> {
    let s = spec.trim();
    if s.is_empty() {
        return Err("format flag kosong".into());
    }
    if let Some(re) = s.strip_prefix("re:") {
        return Ok(FlagFormat { spec: s.into(), pattern: re.into(), prefix: literal_prefix(re) });
    }
    if s.contains('\\') {
        return Ok(FlagFormat { spec: s.into(), pattern: s.into(), prefix: literal_prefix(s) });
    }

    let (mut pre, post): (String, Option<String>) = match s.split_once("...") {
        Some((a, b)) => (a.to_string(), Some(b.to_string())),
        None => (s.to_string(), None),
    };
    if post.is_none() {
        for pair in ["{}", "[]", "()", "<>"] {
            if let Some(p) = pre.strip_suffix(pair) {
                pre = format!("{p}{}", &pair[..1]);
            }
        }
        if !pre.ends_with(|c| closer(c).is_some()) {
            pre.push('{');
        }
    }
    if pre.is_empty() {
        return Err(format!("format flag `{spec}` tidak punya prefix; pakai `re:` untuk regex"));
    }

    let close = match &post {
        Some(p) if !p.is_empty() => Some(p.clone()),
        Some(_) => None,
        None => pre.chars().last().and_then(closer).map(String::from),
    };
    let body = match &close {
        Some(c) if c.len() == 1 => format!("[^{}]{{1,{MAX_BODY}}}{}", escape(c), escape(c)),
        Some(c) => format!(".{{1,{MAX_BODY}}}?{}", escape(c)),
        None => format!(r"[A-Za-z0-9_\-]{{1,{MAX_BODY}}}"),
    };
    Ok(FlagFormat { spec: s.into(), pattern: format!("(?i){}{body}", escape(&pre)), prefix: Some(pre) })
}

/// Awalan literal sebuah regex, kalau ada dan cukup panjang untuk dicari.
fn literal_prefix(re: &str) -> Option<String> {
    let mut out = String::new();
    let mut it = re.strip_prefix('^').unwrap_or(re).chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\\' => match it.next() {
                Some(n) if !n.is_ascii_alphanumeric() => out.push(n),
                _ => break,
            },
            '*' | '?' | '{' => {
                out.pop();
                break;
            }
            '.' | '[' | '(' | ')' | '|' | '^' | '$' | '+' => break,
            c => out.push(c),
        }
    }
    (out.len() >= 3).then_some(out)
}

/// Rule classifier untuk tiap format: flag utuh dan fragmen tanpa penutup.
pub fn rules_for(formats: &[FlagFormat]) -> Result<Vec<Extra>, String> {
    let mut out = vec![];
    for f in formats {
        let lits: Vec<String> = f.prefix.iter().filter(|p| p.len() >= 3).cloned().collect();
        out.push(Extra { rule: Rule::custom("flag", &f.spec, &f.pattern)?, lits: lits.clone() });
        if let Some(p) = &f.prefix {
            let close = p.chars().last().and_then(closer).unwrap_or('}');
            let fragment = format!("(?i){}[^{}]{{0,{MAX_BODY}}}$", escape(p), escape(&close.to_string()));
            out.push(Extra { rule: Rule::custom("flag-fragment", &f.spec, &fragment)?, lits });
        }
    }
    Ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Hide {
    Utf16Le,
    Utf16Be,
    Base64,
    Base64Wide,
    Hex,
    Rot13,
    Reversed,
    Xor(u8),
}

struct Target {
    regex: Regex,
    rule: usize,
}

pub struct Hunter {
    ac: AhoCorasick,
    meta: Vec<(Hide, usize)>,
    targets: Vec<Target>,
}

fn rot13(b: u8) -> u8 {
    match b {
        b'a'..=b'z' => (b - b'a' + 13) % 26 + b'a',
        b'A'..=b'Z' => (b - b'A' + 13) % 26 + b'A',
        _ => b,
    }
}

/// Inti base64 sebuah prefix di tiga kemungkinan alignment.
fn b64_cores(p: &[u8]) -> Vec<Vec<u8>> {
    (0..3)
        .map(|align| {
            let mut buf = vec![0u8; align];
            buf.extend_from_slice(p);
            let enc = b64_encode(&buf);
            let skip = [0, 2, 3][align];
            let stable = (align + p.len()) * 8 / 6;
            enc[skip..stable].to_vec()
        })
        .collect()
}

fn widen(p: &[u8], high_first: bool) -> Vec<u8> {
    p.iter().flat_map(|&b| if high_first { [0, b] } else { [b, 0] }).collect()
}

impl Hunter {
    /// `rule_of(i)` adalah indeks rule Engine untuk format ke-i.
    pub fn new(formats: &[FlagFormat], rule_of: impl Fn(usize) -> usize, xor: bool, skip_le: bool, skip_be: bool) -> Option<Self> {
        let mut entries: Vec<(Vec<u8>, Hide, usize)> = vec![];
        let mut targets = vec![];

        for (i, f) in formats.iter().enumerate() {
            let re = regex::bytes::RegexBuilder::new(&f.pattern).unicode(false).build().ok()?;
            targets.push(Target { regex: re, rule: rule_of(i) });
            let Some(prefix) = &f.prefix else { continue };

            let mut variants = vec![prefix.clone(), prefix.to_ascii_lowercase(), prefix.to_ascii_uppercase()];
            variants.sort();
            variants.dedup();
            for v in &variants {
                let p = v.as_bytes();
                if !skip_le {
                    entries.push((widen(p, false), Hide::Utf16Le, i));
                }
                if !skip_be {
                    entries.push((widen(p, true), Hide::Utf16Be, i));
                }
                for core in b64_cores(p) {
                    entries.push((core, Hide::Base64, i));
                }
                for core in b64_cores(&widen(p, false)) {
                    entries.push((core, Hide::Base64Wide, i));
                }
                let hex: String = p.iter().map(|b| format!("{b:02x}")).collect();
                entries.push((hex.clone().into_bytes(), Hide::Hex, i));
                entries.push((hex.to_ascii_uppercase().into_bytes(), Hide::Hex, i));
                entries.push((p.iter().map(|&b| rot13(b)).collect(), Hide::Rot13, i));
                entries.push((p.iter().rev().copied().collect(), Hide::Reversed, i));
                if xor {
                    for key in 1..=255u8 {
                        entries.push((p.iter().map(|&b| b ^ key).collect(), Hide::Xor(key), i));
                    }
                }
            }
        }
        entries.retain(|e| e.0.len() >= 4);
        entries.sort();
        entries.dedup();
        if entries.is_empty() {
            return None;
        }
        let meta = entries.iter().map(|e| (e.1, e.2)).collect();
        // DFA jauh lebih cepat untuk ribuan pola --xor; batas memorinya tetap wajar.
        let mut builder = AhoCorasick::builder();
        builder.match_kind(MatchKind::Standard);
        let ac = builder
            .clone()
            .kind(Some(AhoCorasickKind::DFA))
            .build(entries.iter().map(|e| &e.0))
            .or_else(|_| builder.build(entries.iter().map(|e| &e.0)))
            .ok()?;
        Some(Hunter { ac, meta, targets })
    }

    /// Memburu di `data[start..start + len]`. Match boleh melewati batas lewat `data`.
    pub fn hunt(&self, data: &[u8], start: usize, len: usize, overlap: usize, w: &mut Worker) {
        let window = &data[start..(start + len + overlap).min(data.len())];
        // Bukan find_overlapping_iter: yang itu tidak bisa memakai prefilter SIMD.
        // Lanjut dari start + 1 supaya match yang tumpang tindih tetap terlihat.
        let mut pos = 0;
        while let Some(m) = self.ac.find(Input::new(window).span(pos..window.len())) {
            if m.start() >= len {
                break;
            }
            let (hide, fmt) = self.meta[m.pattern().as_usize()];
            self.resolve(data, start + m.start(), hide, &self.targets[fmt], w);
            pos = m.start() + 1;
        }
    }

    fn resolve(&self, data: &[u8], p: usize, hide: Hide, t: &Target, w: &mut Worker) {
        let run = |pred: fn(u8) -> bool| expand(data, p, pred);
        match hide {
            Hide::Utf16Le | Hide::Utf16Be => {
                let high_first = hide == Hide::Utf16Be;
                let end = (p + MAX_BODY * 2 + 64).min(data.len());
                let body = &data[p..p + (end - p) / 2 * 2];
                let chars: Vec<u8> = body
                    .as_chunks::<2>().0.iter()
                    .map(|c| if high_first { (c[0], c[1]) } else { (c[1], c[0]) })
                    .take_while(|&(hi, lo)| hi == 0 && is_printable(lo))
                    .map(|x| x.1)
                    .collect();
                let enc = if high_first { Enc::Utf16Be } else { Enc::Utf16Le };
                report(t, &chars, p, enc, "utf-16", w);
            }
            Hide::Base64 | Hide::Base64Wide => {
                let (a, b) = run(is_b64_char);
                for shift in 0..4 {
                    let Some(bytes) = data.get(a + shift..b).and_then(decode::b64_decode) else { continue };
                    let text = if hide == Hide::Base64Wide { decode::narrow_utf16(&bytes, false) } else { Some(bytes) };
                    if text.is_some_and(|t2| report(t, &t2, a, Enc::Ascii, "base64", w)) {
                        break;
                    }
                }
            }
            Hide::Hex => {
                let (a, b) = run(|c| c.is_ascii_hexdigit());
                for shift in 0..2 {
                    let end = b - (b - a - shift) % 2;
                    if let Some(bytes) = decode::hex_decode(&data[a + shift..end]) {
                        if report(t, &bytes, a, Enc::Ascii, "hex", w) {
                            break;
                        }
                    }
                }
            }
            Hide::Rot13 => {
                let (a, b) = run(is_printable);
                let text: Vec<u8> = data[a..b].iter().map(|&c| rot13(c)).collect();
                report(t, &text, a, Enc::Ascii, "rot13", w);
            }
            Hide::Reversed => {
                let (a, b) = run(is_printable);
                let text: Vec<u8> = data[a..b].iter().rev().copied().collect();
                report(t, &text, a, Enc::Ascii, "reversed", w);
            }
            Hide::Xor(key) => {
                let end = (p + XOR_WINDOW).min(data.len());
                let text: Vec<u8> = data[p..end].iter().map(|&c| c ^ key).collect();
                report(t, &text, p, Enc::Ascii, &format!("xor 0x{key:02x}"), w);
            }
        }
    }
}

fn report(t: &Target, text: &[u8], offset: usize, enc: Enc, via: &str, w: &mut Worker) -> bool {
    let mut found = false;
    for m in t.regex.find_iter(text) {
        w.agg.add_once(t.rule, m.as_bytes(), offset as u64, enc, via);
        found = true;
    }
    found
}

fn expand(data: &[u8], p: usize, pred: fn(u8) -> bool) -> (usize, usize) {
    let lo = p.saturating_sub(EXPAND_LIMIT);
    let hi = (p + EXPAND_LIMIT).min(data.len());
    let a = data[lo..p].iter().rposition(|&c| !pred(c)).map_or(lo, |i| lo + i + 1);
    let b = data[p..hi].iter().position(|&c| !pred(c)).map_or(hi, |i| p + i);
    (a, b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::b64_decode;

    fn fmt(s: &str) -> FlagFormat {
        parse(s).unwrap()
    }

    fn check(spec: &str, hit: &str, miss: &str) {
        let f = fmt(spec);
        let re = regex::bytes::RegexBuilder::new(&f.pattern).unicode(false).build().unwrap();
        assert!(re.is_match(hit.as_bytes()), "{spec} harus cocok dengan {hit} ({})", f.pattern);
        assert!(!re.is_match(miss.as_bytes()), "{spec} tidak boleh cocok dengan {miss} ({})", f.pattern);
    }

    #[test]
    fn format_shapes() {
        for spec in ["picoCTF", "picoCTF{", "picoCTF{}", "picoCTF{...}"] {
            assert_eq!(fmt(spec).prefix.as_deref(), Some("picoCTF{"), "{spec}");
            check(spec, "picoCTF{abc_123}", "picoCTF abc");
        }
        check("flag[...]", "flag[abc]", "flag{abc}");
        check("CTF(...)", "ctf(abc)", "ctf[abc]");
        check("FLAG-...", "FLAG-abc_1", "FLAG");
        check("X-...-END", "X-abc def-END", "X-abc");
        assert!(parse("").is_err());
        assert!(parse("...").is_err());
    }

    #[test]
    fn regex_formats() {
        let f = fmt(r"re:HTB\{[a-f0-9]{4}\}");
        assert_eq!(f.prefix.as_deref(), Some("HTB{"));
        let g = fmt(r"HTB\{.*\}");
        assert_eq!(g.prefix.as_deref(), Some("HTB{"));
        assert_eq!(fmt("re:[a-z]+").prefix, None);
        assert_eq!(fmt("re:abcd*").prefix.as_deref(), Some("abc"));
    }

    #[test]
    fn base64_core_found_at_every_alignment() {
        let prefix = b"picoCTF{";
        let cores = b64_cores(prefix);
        for pad in 0..3 {
            let mut plain = vec![b'x'; pad];
            plain.extend_from_slice(b"picoCTF{some_secret}");
            let enc = b64_encode(&plain);
            assert!(
                cores.iter().any(|c| memchr::memmem::find(&enc, c).is_some()),
                "pad {pad}: {:?}",
                String::from_utf8_lossy(&enc)
            );
            assert_eq!(b64_decode(&enc).unwrap(), plain);
        }
    }

    fn hunt_all(data: &[u8], spec: &str, xor: bool) -> Vec<(String, String)> {
        let formats = vec![fmt(spec)];
        let extras = rules_for(&formats).unwrap();
        let engine = crate::engine::Engine::new(extras, |_| false, false);
        let hunter = Hunter::new(&formats, |_| 0, xor, false, false).unwrap();
        let mut w = Worker::new(engine.rules.len());
        hunter.hunt(data, 0, data.len(), 0, &mut w);
        w.agg.maps[0]
            .iter()
            .map(|(k, e)| (String::from_utf8_lossy(k).into_owned(), e.via.as_deref().unwrap_or("").to_string()))
            .collect()
    }

    #[test]
    fn hidden_encodings() {
        let flag = "ARA{h1dd3n_fl4g}";
        let wrap = |mid: Vec<u8>| {
            let mut d = vec![0x8fu8; 40];
            d.extend(mid);
            d.extend([0x8fu8; 40]);
            d
        };
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("base64", b64_encode(format!("xx{flag}yy").as_bytes())),
            ("hex", flag.bytes().flat_map(|b| format!("{b:02x}").into_bytes()).collect()),
            ("rot13", flag.bytes().map(rot13).collect()),
            ("reversed", flag.bytes().rev().collect()),
            ("utf-16", widen(flag.as_bytes(), false)),
        ];
        for (via, enc) in cases {
            let got = hunt_all(&wrap(enc), "ARA", false);
            assert_eq!(got, vec![(flag.to_string(), via.to_string())], "{via}");
        }

        let xored: Vec<u8> = flag.bytes().map(|b| b ^ 0x5a).collect();
        let got = hunt_all(&wrap(xored), "ARA", true);
        assert!(got.contains(&(flag.to_string(), "xor 0x5a".to_string())), "{got:?}");
    }

    #[test]
    fn base64_of_utf16() {
        // Pola powershell -enc: base64 dari UTF-16LE.
        let enc = b64_encode(&widen(b"ARA{wide_b64}", false));
        let mut data = vec![b' '; 8];
        data.extend(enc);
        data.extend([b' '; 8]);
        assert_eq!(hunt_all(&data, "ARA", false), vec![("ARA{wide_b64}".to_string(), "base64".to_string())]);
    }
}

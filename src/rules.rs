//! Daftar section dan rule deteksi bawaan.
//!
//! Sebuah rule dijalankan kalau salah satu `lits` ditemukan di string, atau,
//! untuk rule tanpa literal, kalau `gate` lolos. Regex tidak pernah dijalankan
//! tanpa pemicu ini; itulah yang menjaga kecepatan di dump berukuran GB.

use crate::decode::{self, Decoder};
use sha2::{Digest, Sha256};

pub struct SectionDef {
    pub id: &'static str,
    pub title: &'static str,
    pub category: &'static str,
}

const fn sec(id: &'static str, category: &'static str, title: &'static str) -> SectionDef {
    SectionDef { id, title, category }
}

/// Urutan di sini adalah urutan tampil di laporan.
pub static SECTIONS: &[SectionDef] = &[
    sec("flag", "FLAGS", "Flags"),
    sec("flag-fragment", "FLAGS", "Flag Fragments (kurung tutup hilang)"),
    sec("flag-like", "FLAGS", "Flag-like (confidence rendah)"),
    sec("keyword", "CUSTOM", "Keyword (--keyword)"),
    sec("custom", "CUSTOM", "Custom Regex (--regex)"),
    sec("password", "SECRETS", "Passwords"),
    sec("secret", "SECRETS", "Secrets & Keys"),
    sec("api-token", "SECRETS", "API Tokens"),
    sec("jwt", "SECRETS", "JSON Web Tokens"),
    sec("private-key", "SECRETS", "Private Keys & Certificates"),
    sec("pw-hash", "SECRETS", "Password Hashes (crackable)"),
    sec("auth-header", "SECRETS", "HTTP Auth Headers"),
    sec("cookie", "SECRETS", "Cookies & Sessions"),
    sec("username", "SECRETS", "Usernames"),
    sec("disk-wifi", "SECRETS", "Disk Encryption & Wi-Fi Keys"),
    sec("wallet", "SECRETS", "Crypto Wallets"),
    sec("url", "NETWORK", "URLs"),
    sec("ip", "NETWORK", "IPv4 Addresses"),
    sec("ip-weak", "NETWORK", "IPv4-like (mungkin versi / OID)"),
    sec("ipv6", "NETWORK", "IPv6 Addresses"),
    sec("mac", "NETWORK", "MAC Addresses"),
    sec("email", "NETWORK", "Email Addresses"),
    sec("domain", "NETWORK", "Domains"),
    sec("onion", "NETWORK", "Onion Services"),
    sec("unc", "NETWORK", "UNC Paths (SMB shares)"),
    sec("http", "NETWORK", "HTTP Traffic"),
    sec("user-agent", "NETWORK", "User Agents"),
    sec("os", "SYSTEM", "OS & Kernel Info"),
    sec("account", "SYSTEM", "Accounts & SIDs"),
    sec("env", "SYSTEM", "Environment Variables"),
    sec("user-path", "SYSTEM", "User File Paths (Windows)"),
    sec("win-path", "SYSTEM", "Windows Paths"),
    sec("unix-path", "SYSTEM", "Unix Paths"),
    sec("registry", "SYSTEM", "Registry Keys"),
    sec("file", "SYSTEM", "Interesting Files"),
    sec("exe", "SYSTEM", "Executables & Scripts"),
    sec("shell", "ACTIVITY", "Shell Commands"),
    sec("win-cmd", "ACTIVITY", "Windows Commands"),
    sec("powershell", "ACTIVITY", "PowerShell"),
    sec("revshell", "ACTIVITY", "Reverse Shells"),
    sec("webshell", "ACTIVITY", "Web Shells"),
    sec("malware", "ACTIVITY", "Malware & Offensive Tools"),
    sec("sql", "ACTIVITY", "SQL Queries"),
    sec("db-conn", "ACTIVITY", "Database Connections"),
    sec("base64", "ENCODED", "Base64 (decoded ke teks)"),
    sec("base64-bin", "ENCODED", "Base64 (biner / ciphertext)"),
    sec("hex", "ENCODED", "Hex (decoded ke teks)"),
    sec("url-enc", "ENCODED", "URL-encoded"),
    sec("hash", "ENCODED", "Hash Values"),
    sec("uuid", "ENCODED", "UUID / GUID"),
    sec("embedded", "FILES", "Embedded Files (--carve)"),
];

pub fn section_index(id: &str) -> usize {
    SECTIONS.iter().position(|s| s.id == id).unwrap_or_else(|| panic!("section tidak dikenal: {id}"))
}

/// Statistik murah per string, dipakai oleh gate.
#[derive(Default, Clone, Copy, Debug)]
pub struct Features {
    pub len: u32,
    pub dots: u32,
    pub colons: u32,
    pub dashes: u32,
    pub at: u32,
    pub eq: u32,
    pub pct: u32,
    pub spaces: u32,
    pub braces: u32,
    pub hex_run: u32,
    pub b64_run: u32,
}

const fn class_table() -> [u8; 256] {
    let mut t = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        let mut c = 0u8;
        if b.is_ascii_hexdigit() {
            c |= HEX;
        }
        if b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'-' || b == b'_' {
            c |= B64;
        }
        if matches!(b, b'.' | b':' | b'-' | b'@' | b'=' | b'%' | b' ' | b'{') {
            c |= PUNCT;
        }
        t[i] = c;
        i += 1;
    }
    t
}
const HEX: u8 = 1;
const B64: u8 = 2;
const PUNCT: u8 = 4;
static CLASS: [u8; 256] = class_table();

impl Features {
    #[inline]
    pub fn of(s: &[u8]) -> Self {
        let mut f = Features { len: s.len() as u32, ..Default::default() };
        let (mut hex, mut b64) = (0u32, 0u32);
        for &b in s {
            let c = CLASS[b as usize];
            hex = (hex + 1) * (c & HEX != 0) as u32;
            b64 = (b64 + 1) * (c & B64 != 0) as u32;
            f.hex_run = f.hex_run.max(hex);
            f.b64_run = f.b64_run.max(b64);
            if c & PUNCT != 0 {
                match b {
                    b'.' => f.dots += 1,
                    b':' => f.colons += 1,
                    b'-' => f.dashes += 1,
                    b'@' => f.at += 1,
                    b'=' => f.eq += 1,
                    b'%' => f.pct += 1,
                    b' ' => f.spaces += 1,
                    _ => f.braces += 1,
                }
            }
        }
        f
    }
}

pub type Gate = fn(&Features) -> bool;
/// `(string, awal match, akhir match)`, `false` berarti match dibuang.
pub type Check = fn(&[u8], usize, usize) -> bool;

pub struct RuleDef {
    pub section: &'static str,
    pub label: &'static str,
    pub lits: &'static [&'static str],
    pub gate: Option<Gate>,
    pub re: &'static str,
    pub check: Option<Check>,
    pub decoder: Decoder,
    /// Match dibuang kalau decoder tidak menghasilkan teks.
    pub need_decoded: bool,
    /// Substring (lowercase) yang disembunyikan dari laporan; lihat `--no-filter`.
    pub noise: &'static [&'static str],
    pub trim: bool,
    /// Penanda akhir blok; match diperluas lintas baris dari data mentah.
    pub block_end: Option<&'static str>,
}

fn r(section: &'static str, label: &'static str, lits: &'static [&'static str], re: &'static str) -> RuleDef {
    RuleDef {
        section,
        label,
        lits,
        gate: None,
        re,
        check: None,
        decoder: Decoder::None,
        need_decoded: false,
        noise: &[],
        trim: false,
        block_end: None,
    }
}

impl RuleDef {
    fn gate(mut self, g: Gate) -> Self {
        self.gate = Some(g);
        self
    }
    fn check(mut self, c: Check) -> Self {
        self.check = Some(c);
        self
    }
    fn decode(mut self, d: Decoder) -> Self {
        self.decoder = d;
        self
    }
    fn need_decoded(mut self) -> Self {
        self.need_decoded = true;
        self
    }
    fn noise(mut self, n: &'static [&'static str]) -> Self {
        self.noise = n;
        self
    }
    fn trim(mut self) -> Self {
        self.trim = true;
        self
    }
    fn block_end(mut self, e: &'static str) -> Self {
        self.block_end = Some(e);
        self
    }
}

fn prev_byte(s: &[u8], a: usize) -> u8 {
    if a == 0 { b' ' } else { s[a - 1] }
}

fn next_byte(s: &[u8], b: usize) -> u8 {
    s.get(b).copied().unwrap_or(b' ')
}

fn value_part(m: &[u8]) -> &[u8] {
    let p = m.iter().position(|&b| b == b'=' || b == b':').map_or(0, |p| p + 1);
    let v = &m[p..];
    let start = v.iter().position(|b| !matches!(b, b' ' | b'\t' | b'"' | b'\'')).unwrap_or(v.len());
    &v[start..]
}

/// Membuang nilai contoh/format seperti `password=%s` atau `token: null`,
/// serta teks biasa seperti `password: Invalid length` dan `Foo::token::bar`.
fn real_value(s: &[u8], a: usize, b: usize) -> bool {
    let m = &s[a..b];
    if memchr::memmem::find(m, b"::").is_some() {
        return false;
    }
    let v = value_part(m);
    if v.is_empty() || matches!(v[0], b'%' | b'$' | b'{' | b'<' | b'[' | b'(' | b'*') {
        return false;
    }
    let plain: Vec<u8> = v
        .to_ascii_lowercase()
        .into_iter()
        .filter(|c| !matches!(c, b'.' | b',' | b']' | b')' | b'"' | b'\''))
        .collect();
    const FAKE: &[&[u8]] = &[
        b"null", b"none", b"nil", b"true", b"false", b"undefined", b"string", b"str", b"bool", b"int",
        b"unknown", b"password", b"passwd", b"secret", b"token", b"value", b"default", b"void", b"self",
        b"this", b"yes", b"no", b"name", b"role", b"id", b"function", b"invalid", b"enter",
    ];
    if FAKE.contains(&&plain[..]) {
        return false;
    }
    // Nama key terulang di nilai: `user-password=user-password`.
    if m[..m.len() - v.len()].to_ascii_lowercase().windows(plain.len().max(1)).any(|w| w == plain) {
        return false;
    }
    // Kata biasa yang masih disambung kata lain berarti kalimat, bukan nilai.
    let alpha = v.iter().all(|c| c.is_ascii_alphabetic() || matches!(c, b'.' | b','));
    !(alpha && (next_byte(s, b) == b' ' && b < s.len() || v.ends_with(b".")))
}

/// Untuk `--password nilai`, yang separatornya spasi.
fn cli_value(s: &[u8], a: usize, b: usize) -> bool {
    let m = &s[a..b];
    let p = m.iter().rposition(|&c| c == b' ' || c == b'=').map_or(0, |p| p + 1);
    let v = &m[p..];
    real_value(s, b - v.len(), b) && !(v.iter().all(u8::is_ascii_alphabetic) && next_byte(s, b) == b' ')
}

fn flag_text(s: &[u8], a: usize, b: usize) -> bool {
    let v = value_part(&s[a..b]);
    real_value(s, a, b) && (v.contains(&b'{') || (v.iter().any(u8::is_ascii_digit) && v.iter().any(u8::is_ascii_alphabetic)))
}

fn flagish(s: &[u8], a: usize, b: usize) -> bool {
    let m = &s[a..b];
    let open = m.iter().position(|&c| c == b'{').unwrap_or(0);
    let inner = &m[open + 1..m.len() - 1];
    inner.contains(&b'_') && inner.iter().any(u8::is_ascii_digit) && inner.iter().any(u8::is_ascii_alphabetic)
}

fn octets(m: &[u8]) -> Option<[u8; 4]> {
    let host = m.split(|&b| b == b':').next()?;
    let mut o = [0u8; 4];
    let mut parts = host.split(|&b| b == b'.');
    for slot in &mut o {
        *slot = std::str::from_utf8(parts.next()?).ok()?.parse().ok()?;
    }
    Some(o)
}

/// Banyak angka bertitik sebenarnya nomor versi atau OID (`2.5.29.14`, `3.1.0.0`).
fn version_like(o: [u8; 4], has_port: bool) -> bool {
    !has_port
        && ((o[0] < 3 && !matches!(o, [1, 1, 1, 1] | [1, 0, 0, 1] | [2, 2, 2, 2])) || (o[0] < 10 && (o[3] == 0 || o[2] == 0)))
}

fn is_private(o: [u8; 4]) -> bool {
    o[0] == 10
        || o[0] == 127
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 172 && (16..32).contains(&o[1]))
        || (o[0] == 169 && o[1] == 254)
}

/// Membedakan IP dari nomor versi seperti `2.1.0.0` atau `1.2.3.4.5`.
fn plausible_ip(s: &[u8], a: usize, b: usize) -> Option<[u8; 4]> {
    let prev = prev_byte(s, a);
    let next = next_byte(s, b);
    if prev == b'.' || prev.is_ascii_alphanumeric() || prev == b'-' {
        return None;
    }
    if (next == b'.' && s.get(b + 1).is_some_and(u8::is_ascii_digit)) || next == b'-' {
        return None;
    }
    let o = octets(&s[a..b])?;
    (o[0] != 0 && o[0] < 224).then_some(o)
}

fn weak_ip_context(s: &[u8], a: usize, b: usize, o: [u8; 4]) -> bool {
    let lead = s[..a].to_ascii_lowercase();
    version_like(o, s[a..b].contains(&b':')) || lead.ends_with(b"version ") || lead.ends_with(b"version=") || lead.ends_with(b"ver ")
}

fn public_ip(s: &[u8], a: usize, b: usize) -> bool {
    plausible_ip(s, a, b).is_some_and(|o| !is_private(o) && !weak_ip_context(s, a, b, o))
}

fn private_ip(s: &[u8], a: usize, b: usize) -> bool {
    plausible_ip(s, a, b).is_some_and(|o| is_private(o) && !weak_ip_context(s, a, b, o))
}

fn weak_ip(s: &[u8], a: usize, b: usize) -> bool {
    plausible_ip(s, a, b).is_some_and(|o| weak_ip_context(s, a, b, o))
}

fn valid_ipv6(s: &[u8], a: usize, b: usize) -> bool {
    let m = &s[a..b];
    let Ok(t) = std::str::from_utf8(m) else { return false };
    let Ok(ip) = t.parse::<std::net::Ipv6Addr>() else { return false };
    let groups = m.split(|&c| c == b':').filter(|g| !g.is_empty()).count();
    // Delapan grup dua digit adalah fingerprint, bukan alamat.
    let byte_pairs = m.split(|&c| c == b':').all(|g| g.len() == 2);
    let prev = prev_byte(s, a);
    !ip.is_unspecified()
        && !byte_pairs
        && groups >= 3
        && m.iter().any(u8::is_ascii_digit)
        && !prev.is_ascii_alphanumeric()
        && prev != b':'
}

fn valid_mac(s: &[u8], a: usize, b: usize) -> bool {
    let m = &s[a..b];
    let uniform = m.iter().filter(|c| c.is_ascii_hexdigit()).all(|&c| c == m[0]);
    let (prev, next) = (prev_byte(s, a), next_byte(s, b));
    !uniform && !prev.is_ascii_alphanumeric() && !matches!(prev, b':' | b'-') && !matches!(next, b':' | b'-')
}

fn valid_email(s: &[u8], a: usize, b: usize) -> bool {
    let m = &s[a..b];
    let at = m.iter().position(|&c| c == b'@').unwrap_or(0);
    let tld = m.rsplit(|&c| c == b'.').next().unwrap_or(m);
    let lower = m.to_ascii_lowercase();
    at >= 2
        && !tld.iter().any(u8::is_ascii_uppercase)
        && !(lower.ends_with(b".png") || lower.ends_with(b".js") || lower.ends_with(b".css") || m.contains(&b'%'))
}

fn valid_domain(s: &[u8], a: usize, b: usize) -> bool {
    let prev = prev_byte(s, a);
    let next = next_byte(s, b);
    !matches!(prev, b'@' | b'/' | b'.' | b'-' | b'_' | b'\\')
        && !matches!(next, b'.' | b'-' | b'_' | b'(' | b'@')
        && s[a..b].iter().position(|&c| c == b'.').is_some_and(|p| p >= 2)
}

fn no_format(s: &[u8], a: usize, b: usize) -> bool {
    memchr::memmem::find(&s[a..b], b"%s").is_none()
}

fn valid_path(s: &[u8], a: usize, _b: usize) -> bool {
    let p = prev_byte(s, a);
    !(p.is_ascii_alphanumeric() || matches!(p, b'.' | b'_' | b'-' | b'/' | b'~'))
}

fn valid_win_path(s: &[u8], a: usize, b: usize) -> bool {
    let m = &s[a..b];
    let segs = m.split(|&c| c == b'\\').filter(|p| !p.is_empty()).count();
    segs > 2 || m.len() >= 7
}

fn dotted(s: &[u8], a: usize, b: usize, max: usize) -> bool {
    s[a..b].iter().filter(|&&c| c == b'.').count() <= max
}

fn file_name(s: &[u8], a: usize, b: usize) -> bool {
    dotted(s, a, b, 2)
}

fn exe_name(s: &[u8], a: usize, b: usize) -> bool {
    dotted(s, a, b, 1)
}

fn distinct(m: &[u8]) -> usize {
    let mut seen = [false; 256];
    m.iter().for_each(|&c| seen[c as usize] = true);
    seen.iter().filter(|&&x| x).count()
}

fn valid_hash(s: &[u8], a: usize, b: usize) -> bool {
    let m = &s[a..b];
    let digits = m.iter().filter(|c| c.is_ascii_digit()).count();
    digits >= m.len() / 8 && digits * 8 <= m.len() * 7 && m.iter().any(|&c| c != m[0])
}

fn hex_text(s: &[u8], a: usize, b: usize) -> bool {
    (b - a).is_multiple_of(2)
        && !prev_byte(s, a).is_ascii_alphanumeric()
        && !next_byte(s, b).is_ascii_alphanumeric()
        && distinct(&s[a..b]) >= 5
}

fn b64_text(s: &[u8], a: usize, b: usize) -> bool {
    distinct(&s[a..b]) >= 10
}

/// Identifier (simbol C++ dll) punya kata utuh; base64 acak jarang begitu.
fn has_word(m: &[u8]) -> bool {
    let mut run = 0;
    for c in m {
        run = if c.is_ascii_lowercase() { run + 1 } else { 0 };
        if run >= 7 {
            return true;
        }
    }
    false
}

fn b64_binary(s: &[u8], a: usize, b: usize) -> bool {
    let m = &s[a..b];
    let body = m.iter().position(|&c| c == b'=').map_or(m, |p| &m[..p]);
    !prev_byte(s, a).is_ascii_alphanumeric()
        && !next_byte(s, b).is_ascii_alphanumeric()
        && m.len().is_multiple_of(4)
        && decode::b64_decode(body).is_some_and(|d| decode::text_of(&d).is_none())
        && decode::looks_random(body)
        && (m.len() >= 200 || !has_word(m))
}

fn base58_decode(s: &[u8]) -> Option<Vec<u8>> {
    const A: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut out = vec![0u8; s.len() * 733 / 1000 + 1];
    for &c in s {
        let mut carry = A.iter().position(|&x| x == c)? as u32;
        for byte in out.iter_mut().rev() {
            carry += *byte as u32 * 58;
            *byte = carry as u8;
            carry >>= 8;
        }
    }
    let leading = s.iter().take_while(|&&c| c == b'1').count();
    let first = out.iter().position(|&b| b != 0).unwrap_or(out.len());
    let mut res = vec![0u8; leading];
    res.extend_from_slice(&out[first..]);
    Some(res)
}

fn base58check(s: &[u8], a: usize, b: usize) -> bool {
    let Some(raw) = base58_decode(&s[a..b]) else { return false };
    if raw.len() < 5 {
        return false;
    }
    let (body, sum) = raw.split_at(raw.len() - 4);
    Sha256::digest(Sha256::digest(body))[..4] == *sum
}

const URL_NOISE: &[&str] = &[
    "schemas.microsoft.com",
    "schemas.openxmlformats.org",
    "schemas.xmlsoap.org",
    "schemas.android.com",
    "www.w3.org",
    "purl.org",
    "ns.adobe.com",
    "crl.",
    "ocsp.",
    "cacerts.",
    "pki.",
    ".digicert.com",
    ".verisign.com",
    ".symauth.com",
    ".symcb.com",
    ".thawte.com",
    ".godaddy.com",
    ".globalsign.com",
    ".sectigo.com",
    ".usertrust.com",
    ".comodoca.com",
    "www.apache.org/licenses",
    "www.gnu.org/licenses",
    "gnu.org/software",
    "bugs.launchpad.net",
    "www.microsoft.com/pki",
    "www.microsoft.com/pkiops",
    "microsoft.com/windows/",
    "www.iana.org",
    "www.ietf.org",
    "xml.org",
];

const DOMAIN_NOISE: &[&str] = &[
    "java.net", "system.net", "microsoft.net", "asp.net", "ado.net", "vb.net", "java.io", "std.io", "os.io", "sun.net",
    "android.net", "javax.net", "gnu.org", "w3.org", "xml.org", "digicert.com", "verisign.com", "symantec.com",
    "microsoft.com", "windows.com", "windowsupdate.com", "gstatic.com", "ubuntu.com", "debian.org", "python.org",
    "apache.org", "mozilla.org", "oracle.com",
];

const WIN_NOISE: &[&str] = &[
    "\\users\\",
    "\\windows\\",
    "\\program files",
    "\\programdata\\microsoft",
    "\\$windows.~",
    "\\system volume information",
    "\\$recycle.bin\\s-1-5-18",
];

const UNIX_NOISE: &[&str] = &[
    "/usr/",
    "/etc/ssl/",
    "/etc/alternatives",
    "/etc/ld.so",
    "/var/lib/dpkg",
    "/var/lib/apt",
    "/var/cache/",
    "/var/lib/rpm",
    "/opt/rh/",
    "%s",
    "%d",
    "%02x",
];

/// Template format string dari kode program, bukan data asli.
const FORMAT_NOISE: &[&str] = &["%s", "%d", "%.*s", "%i", "%u", "%lu", "%x", "%02x", "{lenstr}"];

const EMAIL_NOISE: &[&str] = &["@openssh.com", "@libssh.org", "@packages.debian.org", "@lists.debian.org"];

const WEAK_SECRET_VALUES: &[&str] = &["example", "changeme", "your_", "your-", "xxxxxx", "placeholder", "<your"];

/// Daftar prefix flag kompetisi. Sengaja hanya yang berkurung kurawal.
const KNOWN_FLAG_RE: &str = r"(?i)\b(?:[a-z0-9_\-]{0,20}(?:flag|ctf)|htb|chtb|thm|csaw|sekai|idek|hitcon|seccon|dice|hxp|asis|wmctf|nite|gigem|utflag|sun|crypto|see|dh|bhflagy|cddc|hack|shell|pwn|tcp1p|compfest|cj|ara|ncw|hology|gemastik|kksi|ifest|techcomfest|lks|lksn|findit|slashroot|cyberjawara|cyber)\d{0,4}\{[^{}]{1,256}\}";

pub fn builtin_rules() -> Vec<RuleDef> {
    use Decoder as D;
    let has_braces: Gate = |f| f.braces >= 1 && f.len >= 6;
    let b64_16: Gate = |f| f.b64_run >= 16;
    vec![
        // ── FLAGS ─────────────────────────────────────────────────────────
        r("flag", "Known format", &[], KNOWN_FLAG_RE).gate(has_braces),
        r("flag-like", "word{...}", &[], r"\b[A-Za-z][A-Za-z0-9_\-]{1,24}\{[A-Za-z0-9_\-!@#$%&?.+=:]{5,200}\}")
            .gate(has_braces)
            .check(flagish),
        r("flag-like", "flag is ...", &["flag"], r#"(?i)\bflag\s*(?:is|=|:)\s*["']?[A-Za-z0-9_{}\-!]{6,128}"#).check(flag_text),
        // ── SECRETS ───────────────────────────────────────────────────────
        r("password", "Assignment", &["pass", "pwd"],
          r#"(?i)\b(?:[\w\-.]{0,32}(?:password|passwd|passphrase|passcode|passkey|pwd)|(?:[\w\-.]{0,32}[_\-.])?pass)["']?\s*[:=]\s*["']?[^\s"'&;,<>{}()]{3,128}"#)
            .check(real_value).noise(WEAK_SECRET_VALUES),
        r("password", "URL credentials", &["://"], r"(?i)\b[a-z][a-z0-9+.\-]{1,16}://[^\s/:@]{1,64}:[^\s/@]{1,128}@[^\s/\x22'<>]{1,128}")
            .gate(|f| f.at >= 1 && f.colons >= 2),
        r("password", "CLI argument", &["--pass", "sshpass"], r"(?i)(?:--pass(?:word|wd)?[= ]|\bsshpass\s+-p\s*)\S{3,128}").check(cli_value),
        r("password", "net user /add", &["net user"], r"(?i)\bnet\s+user\s+\S+\s+\S+\s+/add\b"),
        r("password", "Autologon", &["defaultpassword"], r"(?i)\bDefaultPassword\b.{0,120}"),
        r("username", "Assignment", &["user", "login", "uname"],
          r#"(?i)\b(?:user(?:[_\-]?name|[_\-]?id)?|login|uname)["']?\s*[:=]\s*["']?[A-Za-z0-9._\\@\-]{2,64}"#)
            .check(real_value),
        r("secret", "Generic secret",
          &["secret", "api_key", "api-key", "apikey", "token", "access_key", "access-key", "private_key", "private-key", "client_secret"],
          r#"(?i)\b[\w\-.]{0,32}(?:secret|api[_\-]?key|token|access[_\-]?key|private[_\-]?key)[\w\-]{0,16}["']?\s*[:=]\s*["']?[A-Za-z0-9_\-+/=.:]{6,256}"#)
            .check(real_value).noise(WEAK_SECRET_VALUES),
        r("secret", "Crypto key", &["key"],
          r#"(?i)\b[\w\-.]{0,32}(?:aes|xor|rc4|des|enc|encryption|decryption|master|session|hmac|signing|crypt)[_\-]?key["']?\s*[:=]\s*["']?[^\s"'&;,<>]{4,256}"#)
            .check(real_value),
        r("secret", "Key assignment", &["key"], r#"(?i)\bkey["']?\s*[:=]\s*["']?[A-Za-z0-9_\-+/=.{}]{8,256}"#).check(real_value),
        r("secret", "IV / nonce / salt", &["iv=", "iv:", "iv\"", "iv'", "iv =", "nonce", "salt"], r#"(?i)\b(?:iv|nonce|salt)["']?\s*[:=]\s*["']?[A-Za-z0-9+/=]{8,128}"#).check(real_value),
        r("api-token", "AWS Access Key", &["akia", "asia", "agpa", "aida", "aroa"], r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b"),
        r("api-token", "AWS Secret Key", &["aws_secret", "aws-secret", "secret_access", "secretaccess"],
          r#"(?i)(?:aws.?secret|secret.?access).{0,20}[:=]\s*["']?[A-Za-z0-9/+=]{40}"#),
        r("api-token", "GitHub Token", &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"], r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"),
        r("api-token", "GitLab Token", &["glpat-"], r"\bglpat-[A-Za-z0-9_\-]{20,}\b"),
        r("api-token", "Slack Token", &["xox"], r"\bxox[abeoprs]-[A-Za-z0-9\-]{10,}\b"),
        r("api-token", "Slack Webhook", &["hooks.slack.com"], r"https://hooks\.slack\.com/services/[A-Za-z0-9/_\-]+"),
        r("api-token", "Discord Webhook", &["/api/webhooks/"], r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w\-]+"),
        r("api-token", "Discord Bot Token", &[], r"\b[MNO][A-Za-z0-9_\-]{23,25}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,}\b")
            .gate(|f| f.dots >= 2 && f.b64_run >= 27),
        r("api-token", "Telegram Bot Token", &[":aa"], r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b"),
        r("api-token", "Stripe Key", &["sk_live_", "sk_test_", "rk_live_", "rk_test_"], r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b"),
        r("api-token", "Google API Key", &["aiza"], r"\bAIza[0-9A-Za-z_\-]{35}\b"),
        r("api-token", "Google OAuth Client", &[".apps.googleusercontent.com"], r"\b\d{8,14}-[a-z0-9]{32}\.apps\.googleusercontent\.com\b"),
        r("api-token", "SendGrid Key", &["sg."], r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"),
        r("api-token", "Twilio SID", &[], r"\b(?:AC|SK)[0-9a-f]{32}\b").gate(|f| f.hex_run >= 32),
        r("api-token", "npm Token", &["npm_"], r"\bnpm_[A-Za-z0-9]{36}\b"),
        r("api-token", "PyPI Token", &["pypi-"], r"\bpypi-[A-Za-z0-9_\-]{50,}\b"),
        r("api-token", "OpenAI / Anthropic Key", &["sk-"], r"\bsk-(?:(?:ant|proj|svcacct)-[A-Za-z0-9_\-]{20,}|[A-Za-z0-9]{32,})\b"),
        r("api-token", "Hugging Face Token", &["hf_"], r"\bhf_[A-Za-z]{34}\b"),
        r("api-token", "Mailgun Key", &["key-"], r"\bkey-[0-9a-f]{32}\b"),
        r("api-token", "Azure Storage Key", &["accountkey="], r"AccountKey=[A-Za-z0-9+/=]{40,}"),
        r("api-token", "Shopify Token", &["shpat_", "shpca_", "shppa_", "shpss_"], r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b"),
        r("api-token", "DigitalOcean Token", &["dop_v1_"], r"\bdop_v1_[a-f0-9]{64}\b"),
        r("jwt", "JWT", &["eyj"], r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]*").decode(D::Jwt),
        r("private-key", "Private key", &["private key"], r"-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY(?: BLOCK)?-----").block_end("-----END"),
        r("private-key", "Certificate", &["begin certificate"], r"-----BEGIN CERTIFICATE-----").block_end("-----END"),
        r("private-key", "SSH public key", &["ssh-rsa", "ssh-ed25519", "ssh-dss", "ecdsa-sha2-"], r"\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d+) AAAA[0-9A-Za-z+/=]{16,}(?: \S{1,64})?"),
        r("pw-hash", "Unix crypt", &["$1$", "$2a$", "$2b$", "$2y$", "$5$", "$6$", "$y$", "$apr1$", "$argon2"],
          r"(?:[\w.\-]{1,32}:)?(?:\$(?:1|apr1|5|6)\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{16,}|\$2[aby]\$\d\d\$[./A-Za-z0-9]{40,}|\$y\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+\$[./A-Za-z0-9]{16,}|\$argon2(?:id|i|d)\$[^\s:]{16,})"),
        r("pw-hash", "NTLM (pwdump)", &[":::"], r"[\w.\-$]{1,64}:\d{1,10}:[0-9a-fA-F]{32}:[0-9a-fA-F]{32}:::").gate(|f| f.hex_run >= 32),
        r("pw-hash", "NetNTLMv2", &["::"], r"[\w.$\-]{1,64}::[\w.\-]{0,64}:[0-9a-fA-F]{16}:[0-9a-fA-F]{32}:[0-9a-fA-F]{32,}").gate(|f| f.hex_run >= 32),
        r("pw-hash", "Kerberos", &["$krb5"], r"\$krb5(?:tgs|asrep|pa)\$\S{16,}"),
        r("pw-hash", "MySQL", &[], r"\*[0-9A-F]{40}\b").gate(|f| f.hex_run >= 40),
        r("pw-hash", "Hashcat / John format", &["$dcc2$", "$office$", "$pdf$", "$zip2$", "$pkzip", "$rar5$", "$7z$", "$keepass$", "$bitlocker$", "$sshng$", "$nt$"],
          r"(?i)\$(?:DCC2|office|pdf|zip2|pkzip2?|rar5|7z|keepass|bitlocker|sshng|NT)\$\S{8,}"),
        r("auth-header", "Authorization", &["authorization:"], r"(?i)\b(?:Proxy-)?Authorization:\s*(?:Basic|Bearer|Digest|NTLM|Negotiate|Token)\s+\S.{0,512}").decode(D::BasicAuth).noise(FORMAT_NOISE),
        r("auth-header", "API key header", &["x-api-key", "x-auth-token", "x-amz-security-token"], r"(?i)\b(?:X-Api-Key|X-Auth-Token|X-Amz-Security-Token):\s*\S{6,}"),
        r("cookie", "Cookie header", &["cookie:"], r"(?i)\b(?:Set-)?Cookie:\s*\S.{3,1024}").noise(FORMAT_NOISE),
        r("cookie", "Session ID", &["phpsessid", "jsessionid", "asp.net_sessionid", "connect.sid", "laravel_session", "csrftoken", "sessionid", "session_id"],
          r"(?i)\b(?:PHPSESSID|JSESSIONID|ASP\.NET_SessionId|connect\.sid|laravel_session|csrftoken|sessionid|session_id)=[\w\-.%]{8,}"),
        r("disk-wifi", "BitLocker recovery key", &[], r"\b\d{6}(?:-\d{6}){7}\b").gate(|f| f.dashes >= 7),
        r("disk-wifi", "Wi-Fi key (Windows XML)", &["<keymaterial>"], r"(?i)<keyMaterial>[^<]+</keyMaterial>"),
        r("disk-wifi", "Wi-Fi key (wpa_supplicant)", &["psk=", "wpa_passphrase"], r#"(?i)\b(?:psk|wpa_passphrase)\s*=\s*"?[^\s"]{8,64}"#),
        r("disk-wifi", "VeraCrypt / LUKS", &["veracrypt", "truecrypt", "cryptsetup"], r"(?i)\b(?:veracrypt|truecrypt)\s+\S.{0,200}|\bcryptsetup\s+(?:luksOpen|open|luksFormat|luksDump)\b.{0,200}"),
        r("wallet", "Bitcoin (legacy)", &[], r"\b[13][1-9A-HJ-NP-Za-km-z]{25,34}\b").gate(|f| f.b64_run >= 26).check(base58check),
        r("wallet", "Bitcoin (bech32)", &["bc1"], r"\bbc1[ac-hj-np-z02-9]{11,71}\b"),
        r("wallet", "Ethereum", &["0x"], r"\b0x[a-fA-F0-9]{40}\b").gate(|f| f.hex_run >= 40),
        r("wallet", "Extended key", &["xprv", "xpub", "yprv", "zprv"], r"\b[xyz](?:prv|pub)[1-9A-HJ-NP-Za-km-z]{79,108}\b"),
        r("wallet", "WIF private key", &[], r"\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b").gate(|f| f.b64_run >= 51).check(base58check),
        // ── NETWORK ───────────────────────────────────────────────────────
        r("url", "URL", &["://"], r"(?i)\b(?:https?|ftps?|sftp|ssh|smb|tftp|file|wss?|ldaps?|rdp|vnc|telnet|gopher|irc|s3|git|svn|tcp|udp|rtsp|mqtt)://[^\s\x22'<>\\^`{|}]{2,2048}")
            .trim().noise(URL_NOISE).check(no_format),
        r("ip", "Public", &[], r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b").gate(|f| f.dots >= 3).check(public_ip),
        r("ip", "Private", &[], r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b").gate(|f| f.dots >= 3).check(private_ip),
        r("ip-weak", "Version-like", &[], r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b").gate(|f| f.dots >= 3).check(weak_ip),
        r("ipv6", "IPv6", &[], r"\b(?:[0-9a-fA-F]{1,4}:){1,7}:?(?:[0-9a-fA-F]{1,4}:?){1,7}").gate(|f| f.colons >= 2 && f.len >= 6).check(valid_ipv6),
        r("mac", "MAC", &[], r"\b[0-9a-fA-F]{2}(?:[:\-][0-9a-fA-F]{2}){5}\b").gate(|f| f.colons >= 5 || f.dashes >= 5).check(valid_mac),
        r("email", "Email", &[], r"\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}\b").gate(|f| f.at >= 1 && f.dots >= 1).check(valid_email).noise(EMAIL_NOISE),
        r("domain", "Domain",
          &[".com", ".net", ".org", ".io", ".edu", ".gov", ".mil", ".info", ".biz", ".xyz", ".ru", ".cn", ".uk", ".jp", ".ir", ".su", ".tk", ".pw",
            ".ac.id", ".co.id", ".go.id", ".or.id", ".sch.id", ".web.id", ".my.id", ".net.id"],
          r"(?i)\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|edu|gov|mil|info|biz|xyz|ru|cn|uk|jp|ir|su|tk|pw|(?:ac|co|go|or|sch|web|my|net)\.id)\b")
            .check(valid_domain).noise(DOMAIN_NOISE),
        r("onion", "Onion", &[".onion"], r"\b[a-z2-7]{16,56}\.onion\b"),
        r("unc", "UNC path", &[r"\\"], r"\\\\[A-Za-z0-9][A-Za-z0-9._\-]{1,62}\\[A-Za-z0-9$._\-]{2,80}(?:\\[^\\\s\x22<>|*?]{1,100})*"),
        r("http", "Request", &[" http/1", " http/2"], r"\b(?:(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) (?:/|https?://|\*)\S{0,2000}|CONNECT \S{1,256}:\d+) HTTP/[0-9.]+").noise(FORMAT_NOISE),
        r("http", "Response", &["http/1.", "http/2 "], r"\bHTTP/[0-9.]+ [1-5]\d\d\b.{0,64}").noise(FORMAT_NOISE),
        r("http", "Header", &["host:", "referer:", "origin:", "x-forwarded-for:", "location:"], r"(?i)^\s*(?:Host:\s*[\w.\-:\[\]]{3,}|(?:Referer|Origin|Location):\s*https?://\S+|X-Forwarded-For:\s*[0-9a-f.:, ]+)\s*$").noise(FORMAT_NOISE),
        r("user-agent", "Mozilla", &["mozilla/"], r"Mozilla/\d\.\d \([^)]{4,}\).{0,200}"),
        r("user-agent", "Header", &["user-agent:"], r"(?i)\bUser-Agent:\s*\S.{0,300}").noise(FORMAT_NOISE),
        r("user-agent", "Tool", &["curl/", "wget/", "python-requests/", "go-http-client/", "sqlmap/", "nikto", "gobuster/"],
          r"(?i)\b(?:curl|wget|python-requests|Go-http-client|sqlmap|Nikto|gobuster)/\d[\w.\-]*"),
        // ── SYSTEM ────────────────────────────────────────────────────────
        r("os", "Linux kernel", &["linux version "], r"Linux version \d\S*.{0,200}"),
        r("os", "Boot cmdline", &["boot_image="], r"BOOT_IMAGE=.{4,256}"),
        r("os", "Kernel release", &["-generic", "-amd64", "-aws", "-azure", "-kali", "-arch"], r"\b\d\.\d{1,2}\.\d{1,3}[\-.][\w.\-]{0,32}(?:generic|amd64|aws|azure|kali\d*|arch\d*)\b"),
        r("os", "Windows version", &["microsoft windows [version", "windows xp", "windows 7", "windows 8", "windows 10", "windows 11", "windows server 20"],
          r"(?i)\b(?:Microsoft Windows \[Version [\d.]+\]|Windows (?:XP|7|8(?:\.1)?|10|11|Server 20\d\d)\b.{0,40})"),
        r("os", "Distro", &["pretty_name=", "distrib_description="], r#"(?:PRETTY_NAME|DISTRIB_DESCRIPTION)="[^"]{2,80}""#),
        r("os", "macOS kernel", &["darwin kernel version"], r"Darwin Kernel Version [\d.]+.{0,120}"),
        r("account", "Windows SID", &["s-1-5-21"], r"\bS-1-5-21(?:-\d{5,10}){3}(?:-\d{3,6})?\b"),
        r("account", "/etc/passwd entry", &[], r"^[a-z_][\w\-]{0,31}:[x*!]?:\d+:\d+:[^:]{0,64}:/[^:]{0,64}:/\S*$").gate(|f| f.colons == 6),
        r("env", "Env var", &[], r"^(?:[A-Z_][A-Z0-9_]{3,40}|Path|ComSpec|windir|SystemRoot|SystemDrive|ProgramData|ProgramFiles|LocalAppData|AppData)=[^=(@%].{0,512}$").gate(|f| f.eq >= 1).noise(FORMAT_NOISE),
        r("user-path", "User file", &[r":\users\", r"\device\harddiskvolume"], r"(?i)(?:\b[A-Za-z]:|\\Device\\HarddiskVolume\d+)\\Users\\[^*?\x22<>|\t]{2,300}"),
        r("win-path", "Windows path", &[r":\", r"\device\harddiskvolume"], r#"(?:\b[A-Za-z]:|\\Device\\HarddiskVolume\d+)\\[A-Za-z0-9_$.~ ()\-]{3,}(?:\\[^*?"<>|\t\\:]{1,128})*\\?"#)
            .check(valid_win_path).noise(WIN_NOISE),
        r("unix-path", "Unix path", &["/home/", "/root/", "/etc/", "/tmp/", "/var/", "/opt/", "/srv/", "/mnt/", "/media/", "/dev/shm", "/usr/local/"],
          r"/(?:home|root|etc|tmp|var|opt|srv|mnt|media|dev/shm|usr/local)(?:/[A-Za-z0-9._+\-@%~]+)+/?")
            .check(valid_path).noise(UNIX_NOISE),
        r("registry", "Registry key", &[r"hkey_", r"hklm\", r"hkcu\", r"hkcr\", r"hku\", r"\registry\"],
          r"(?i)(?:\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HKLM|HKCU|HKCR|HKU)|\\REGISTRY\\(?:MACHINE|USER))\\[^\x22<>|\t]{2,256}"),
        r("registry", "Autorun key", &[r"\currentversion\run"], r"(?i)\bSOFTWARE\\(?:WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\Run(?:Once)?\b.{0,128}"),
        r("file", "Interesting file",
          &[".kdbx", ".kdb", ".pcap", ".ovpn", ".rdp", ".ppk", ".pem", ".pfx", ".p12", ".key", ".gpg", ".asc", ".enc", ".wallet", ".sql", ".sqlite", ".db", ".bak", ".dmp", ".vmem", ".raw", ".zip", ".rar", ".7z", ".tar", ".docx", ".xlsx", ".pptx", ".pdf", ".txt", ".csv", ".png", ".jpg", ".jpeg", ".pdb", ".log", ".conf", ".env", ".flag"],
          r"(?i)\b[\w\-.]{1,128}\.(?:kdbx?|pcapng|pcap|ovpn|rdp|ppk|pem|pfx|p12|key|gpg|asc|enc|wallet|sql|sqlite3?|db|bak|dmp|vmem|raw|zip|rar|7z|tar\.gz|tar|docx?|xlsx?|pptx?|pdf|txt|csv|png|jpe?g|pdb|log|conf|env|flag)\b").check(file_name),
        r("exe", "Program / script", &[".exe", ".ps1", ".bat", ".vbs", ".hta", ".scr", ".sh", ".py", ".msi", ".jar", ".elf", ".cmd"],
          r"(?i)\b[\w\-.]{1,128}\.(?:exe|ps1|bat|cmd|vbs|hta|scr|sh|py|msi|jar|elf)\b").check(exe_name),
        // ── ACTIVITY ──────────────────────────────────────────────────────
        r("shell", "Shell history", &[], concat!(
            r#"^\s*(?:sudo\s+\S|su\s+(?:-|root\b)|curl\s+\S*(?:-\w|https?://)|wget\s+\S|(?:nc|ncat|netcat)\s+(?:-\w|\d+\.\d+|\S+\s+\d+\s*$)|ssh\s+(?:-\w|\S+@)|scp\s+\S|rsync\s+-|"#,
            r#"chmod\s+(?:[0-7]{3,4}|[ugoa]*[+=\-][rwxs]+)\s+[/.\w]+\s*$|chown\s+\S+\s+[/.]|gpg\s+-|openssl\s+(?:enc|aes|rsa|genrsa|dgst|req|x509|s_client|base64)\b|"#,
            r#"python[23]?\s+(?:-c\b|\S+\.py)|perl\s+-e\b|ruby\s+-e\b|php\s+(?:-r\b|\S+\.php)|base64\s+(?:-d\b|--decode|-w\s|\S+\.\w+)|xxd\s+-|tar\s+-?[xczvfj]{2,}\s|"#,
            r#"zip\s+-|unzip\s+\S|7z\s+[axe]\s|mysql\s+-|psql\s+-|(?:vim?|nano)\s+\S*[./]\S*\s*$|cat\s+\S*[/.]\S*|echo\s+.*[|>]|echo\s+[\x22'$]|export\s+\w+=|crontab\s+-|"#,
            r#"useradd\s+\S|usermod\s+-|passwd\s+\w+\s*$|steghide\s+(?:extract|embed)\b|binwalk\s+\S|exiftool\s+\S|docker\s+(?:run|exec|build|pull)\b|kubectl\s+\w|aws\s+\w+\s+\w|"#,
            r#"nmap\s+-|sqlmap\s+-|hydra\s+-|john\s+(?:-|\S+\.\w+)|hashcat\s+-|tcpdump\s+-|tshark\s+-|dd\s+if=|mount\s+-|cryptsetup\s+(?:luksOpen|open|close|luksFormat|luksDump)\b).{0,400}$"#))
            .gate(|f| f.spaces >= 1 && f.len >= 6).noise(FORMAT_NOISE),
        r("win-cmd", "Windows command",
          &["cmd /", "cmd.exe /", "net user", "net localgroup", "net use", "schtasks", "reg add", "reg save", "reg query", "certutil", "bitsadmin", "wmic ", "vssadmin", "wevtutil", "mshta", "rundll32", "regsvr32", "sc create", "netsh ", "taskkill", "attrib +", "icacls", "takeown"],
          r"(?i)\b(?:cmd(?:\.exe)?\s+/[ck]|net\s+(?:user|localgroup|use)\b|schtasks|reg\s+(?:add|save|query)|certutil|bitsadmin|wmic\s|vssadmin|wevtutil|mshta|rundll32|regsvr32|sc\s+create|netsh\s|taskkill|attrib\s+\+|icacls|takeown)(?:\.exe)?\s.{0,400}"),
        r("powershell", "PowerShell command", &["powershell", "pwsh"], r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\s+\S.{0,800}"),
        r("powershell", "Cmdlet",
          &["invoke-", "iex ", "iex(", "downloadstring", "downloadfile", "frombase64string", "net.webclient", "set-mppreference", "add-mppreference", "start-bitstransfer"],
          r#"(?i)\b(?:IEX\s*[\x22'($]|\|\s*IEX\b|Invoke-(?:Expression|WebRequest|RestMethod|Mimikatz|Shellcode|Command)|DownloadString|DownloadFile|FromBase64String|Net\.WebClient|Set-MpPreference|Add-MpPreference|Start-BitsTransfer).{0,400}"#),
        r("revshell", "Reverse shell",
          &["/dev/tcp/", "/dev/udp/", "nc -e", "ncat -e", "nc -c", "mkfifo", "exec:", "pty.spawn", "tcpclient(", "socket.socket", "fsockopen", "msfvenom"],
          r"(?i)(?:\bbash\s+-i\b|/dev/(?:tcp|udp)/\S|\bn(?:c|cat)\s+(?:-\w+\s+)*-[ec]\b|\bmkfifo\s+/|\bsocat\b.{0,60}\bexec:|pty\.spawn|TCPClient\(|socket\.socket\(|fsockopen\(|\bmsfvenom\b).{0,400}"),
        r("webshell", "Web shell", &["$_post", "$_get", "$_request", "base64_decode(", "shell_exec(", "passthru(", "<?php system"],
          r"(?i)(?:eval|assert|system|exec|shell_exec|passthru|popen)\s*\(\s*(?:base64_decode\s*\(|gzinflate\s*\(|\$_(?:GET|POST|REQUEST|COOKIE)).{0,300}"),
        r("malware", "Offensive tool",
          &["mimikatz", "sekurlsa::", "lsadump::", "kerberos::", "meterpreter", "metasploit", "cobaltstrike", "cobalt strike", "reflectiveloader", "rubeus", "bloodhound", "sharphound", "psexec", "lazagne", "procdump", "nanodump", "ngrok", "beacon.dll", "beacon.x64", "havoc", "sliver", "empire"],
          r"(?i)\b(?:mimikatz|sekurlsa::\w+|lsadump::\w+|kerberos::\w+|meterpreter|metasploit|cobalt\s?strike|ReflectiveLoader|rubeus|bloodhound|sharphound|psexec(?:svc)?|lazagne|procdump|nanodump|ngrok|beacon(?:\.x64)?\.dll|havoc\s+c2|sliver-client)\b.{0,160}"),
        r("malware", "Injection API",
          &["virtualallocex", "writeprocessmemory", "createremotethread", "ntunmapviewofsection", "queueuserapc", "setwindowshookex", "amsiscanbuffer", "etweventwrite"],
          r"(?i)\b(?:VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|QueueUserAPC|SetWindowsHookEx[AW]?|AmsiScanBuffer|EtwEventWrite)\b"),
        r("malware", "Ransom note", &["files are encrypted", "files have been encrypted", "decrypt your files", "ransom"],
          r"(?i)\b(?:(?:your|all)\s+files\s+(?:are|have\s+been)\s+encrypted|decrypt\s+your\s+files|ransom(?:ware|\s+note))\b.{0,200}"),
        r("malware", "Exfil / C2 host", &["pastebin.com/", "transfer.sh", "api.telegram.org/bot", "webhook.site", "requestbin", "ngrok.io", "ngrok-free.app", "anonfiles", "gofile.io", "temp.sh"],
          r"(?i)\b(?:pastebin\.com/\S+|transfer\.sh\S*|api\.telegram\.org/bot\S+|webhook\.site\S*|requestbin\S*|\S+\.ngrok(?:-free)?\.(?:io|app)\S*|anonfiles\S*|gofile\.io\S*|temp\.sh\S*)"),
        r("sql", "SQL", &["select ", "insert into", "update ", "delete from", "create table", "create database", "create user", "drop table", "drop database", "union select", "union all select"],
          r"\b(?:SELECT\s.{1,200}?\sFROM\s|INSERT\s+INTO\s|UPDATE\s+\S+\s+SET\s|DELETE\s+FROM\s|CREATE\s+(?:TABLE|DATABASE|USER)\s|DROP\s+(?:TABLE|DATABASE)\s|UNION\s+(?:ALL\s+)?SELECT\s|select\s.{1,200}?\sfrom\s|insert\s+into\s|update\s+\S+\s+set\s|delete\s+from\s|create\s+(?:table|database)\s|drop\s+(?:table|database)\s|union\s+(?:all\s+)?select\s).{0,400}").noise(FORMAT_NOISE),
        r("db-conn", "Connection URI", &["://"], r"(?i)\b(?:mysql|mariadb|postgres(?:ql)?|mongodb(?:\+srv)?|redis|amqp|mssql|oracle|cassandra|elasticsearch)://[^\s\x22'<>]{3,512}").trim(),
        r("db-conn", "JDBC", &["jdbc:"], r"\bjdbc:[a-z0-9]+:[^\s\x22'<>]{3,512}").trim(),
        r("db-conn", "Connection string", &["data source=", "server="], r"(?i)\b(?:Data Source|Server)=[^;]{1,128};.{0,256}(?:Password|Pwd)=[^;]{1,128}"),
        // ── ENCODED ───────────────────────────────────────────────────────
        r("base64", "Base64", &[], r"[A-Za-z0-9+/\-_]{16,}={0,2}").gate(b64_16).check(b64_text).decode(D::Base64).need_decoded(),
        r("base64-bin", "Base64", &[], r"[A-Za-z0-9+/]{24,}={0,2}").gate(|f| f.b64_run >= 24).check(b64_binary).decode(D::Base64Magic),
        r("hex", "Hex text", &[], r"[0-9a-fA-F]{12,}").gate(|f| f.hex_run >= 12).check(hex_text).decode(D::Hex).need_decoded(),
        r("hex", "Hex escape", &[r"\x"], r"(?:\\x[0-9a-fA-F]{2}){4,}").decode(D::HexEscape).need_decoded(),
        r("url-enc", "URL-encoded", &[], r"(?:%[0-9a-fA-F]{2}[^\s%]{0,3}){4,}").gate(|f| f.pct >= 4).decode(D::Url).need_decoded(),
        r("hash", "MD5 / NTLM", &[], r"\b[a-fA-F0-9]{32}\b").gate(|f| f.hex_run >= 32).check(valid_hash),
        r("hash", "SHA-1", &[], r"\b[a-fA-F0-9]{40}\b").gate(|f| f.hex_run >= 40).check(valid_hash),
        r("hash", "SHA-256", &[], r"\b[a-fA-F0-9]{64}\b").gate(|f| f.hex_run >= 64).check(valid_hash),
        r("hash", "SHA-512", &[], r"\b[a-fA-F0-9]{128}\b").gate(|f| f.hex_run >= 128).check(valid_hash),
        r("uuid", "UUID", &[], r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b").gate(|f| f.dashes >= 4 && f.len >= 36),
    ]
}

/// Tanda tangan file untuk `--carve`.
pub static SIGNATURES: &[(&[u8], &str)] = &[
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff\xe0", "JPEG image (JFIF)"),
    (b"\xff\xd8\xff\xe1", "JPEG image (Exif)"),
    (b"GIF89a", "GIF image"),
    (b"GIF87a", "GIF image"),
    (b"PK\x03\x04", "ZIP / DOCX / JAR"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"%PDF-1.", "PDF document"),
    (b"\x7fELF\x02\x01\x01", "ELF 64-bit"),
    (b"\x7fELF\x01\x01\x01", "ELF 32-bit"),
    (b"MZ\x90\x00\x03\x00\x00\x00", "PE executable"),
    (b"SQLite format 3\x00", "SQLite database"),
    (b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5", "KeePass database"),
    (b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00", "PCAP capture"),
    (b"ElfFile\x00", "Windows EVTX log"),
    (b"regf", "Registry hive"),
    (b"LUKS\xba\xbe", "LUKS volume"),
    (b"BZh91AY&SY", "bzip2 data"),
    (b"MSCF\x00\x00\x00\x00", "CAB archive"),
    (b"MDMP\x93\xa7", "Windows minidump"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_rule_points_to_a_section_and_compiles() {
        for rule in builtin_rules() {
            section_index(rule.section);
            regex::bytes::RegexBuilder::new(rule.re)
                .unicode(false)
                .build()
                .unwrap_or_else(|e| panic!("{}: {e}", rule.label));
            assert!(!rule.lits.is_empty() || rule.gate.is_some(), "{} tanpa pemicu", rule.label);
            for lit in rule.lits {
                assert_eq!(*lit, lit.to_ascii_lowercase(), "literal harus lowercase: {lit}");
            }
        }
    }
}

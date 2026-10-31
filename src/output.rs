//! Laporan: menyusun hasil scan dan merendernya ke terminal, file, atau JSON.

use crate::engine::{Aggregate, Engine, Stats};
use crate::rules::{SectionDef, SECTIONS};
use serde_json::json;
use std::io::{self, Write};

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum SortBy {
    /// Yang paling jarang muncul lebih dulu (default, sampah berulang turun ke bawah)
    Rare,
    /// Yang paling sering muncul lebih dulu
    Count,
    /// Urut posisi di file
    Offset,
    /// Yang terpanjang lebih dulu
    Len,
}

pub struct Finding {
    pub label: String,
    pub value: Vec<u8>,
    pub offset: u64,
    pub count: u64,
    pub encs: u8,
    pub via: Option<String>,
    pub decoded: Option<Vec<u8>>,
}

pub struct Section {
    pub def: &'static SectionDef,
    pub findings: Vec<Finding>,
    pub total: u64,
    /// Dibuang saat scan karena melewati batas nilai unik.
    pub dropped: u64,
    /// Disembunyikan oleh filter noise.
    pub filtered: u64,
    pub show_all: bool,
}

pub struct Report {
    pub file: String,
    pub size: u64,
    pub elapsed: f64,
    pub threads: usize,
    pub encodings: String,
    pub stats: Stats,
    pub sections: Vec<Section>,
}

pub fn build(agg: Aggregate, engine: &Engine, sort: SortBy, keep_noise: bool) -> Vec<Section> {
    let mut sections: Vec<Section> = SECTIONS
        .iter()
        .map(|def| Section { def, findings: vec![], total: 0, dropped: 0, filtered: 0, show_all: def.id == "flag" })
        .collect();

    for (i, map) in agg.maps.into_iter().enumerate() {
        let rule = &engine.rules[i];
        let sec = &mut sections[rule.section];
        sec.dropped += agg.dropped[i];
        for (value, e) in map {
            if !keep_noise && !rule.noise.is_empty() {
                let lower = value.to_ascii_lowercase();
                if rule.noise.iter().any(|n| memchr::memmem::find(&lower, n.as_bytes()).is_some()) {
                    sec.filtered += e.count;
                    continue;
                }
            }
            sec.findings.push(Finding {
                label: rule.label.clone(),
                value: value.into_vec(),
                offset: e.first,
                count: e.count,
                encs: e.encs,
                via: e.via.map(String::from),
                decoded: e.decoded.map(|d| d.into_vec()),
            });
        }
    }

    for s in &mut sections {
        // Nilai yang sama bisa tertangkap dua rule; tampilkan sekali saja,
        // dan format dari pengguna lebih diutamakan daripada daftar bawaan.
        s.findings.sort_by(|a, b| a.value.cmp(&b.value).then((a.label == "Known format").cmp(&(b.label == "Known format"))));
        s.findings.dedup_by(|a, b| a.value == b.value);
        s.total = s.findings.iter().map(|f| f.count).sum();
        match sort {
            SortBy::Rare => s.findings.sort_by_key(|f| (f.count, f.offset)),
            SortBy::Count => s.findings.sort_by_key(|f| (std::cmp::Reverse(f.count), f.offset)),
            SortBy::Offset => s.findings.sort_by_key(|f| f.offset),
            SortBy::Len => s.findings.sort_by_key(|f| (std::cmp::Reverse(f.value.len()), f.offset)),
        }
    }

    // Flag yang sudah pasti tidak perlu muncul lagi di daftar confidence rendah.
    let (confirmed, rest) = sections.split_at_mut(2);
    let flag_like = rest.iter_mut().find(|s| s.def.id == "flag-like").expect("section flag-like");
    flag_like.findings.retain(|f| !confirmed[0].findings.iter().any(|c| c.value == f.value));
    flag_like.total = flag_like.findings.iter().map(|f| f.count).sum();
    sections
}

pub fn human_size(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u + 1 < UNITS.len() {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 { format!("{n} B") } else { format!("{v:.2} {}", UNITS[u]) }
}

fn group(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Selalu aman untuk terminal: isi dump tidak bisa menyisipkan escape sequence.
fn clean(b: &[u8]) -> String {
    b.iter()
        .map(|&c| match c {
            b'\n' => '⏎',
            b'\r' => '↵',
            b'\t' => ' ',
            0x20..=0x7e => c as char,
            _ => '·',
        })
        .collect()
}

fn cut(s: &str, width: usize) -> String {
    let n = s.chars().count();
    if n <= width {
        return s.to_string();
    }
    let keep = width.saturating_sub(1);
    let mut out: String = s.chars().take(keep).collect();
    out.push('…');
    out
}

fn enc_name(e: u8) -> &'static str {
    match e {
        1 => "ascii",
        2 => "u16le",
        4 => "u16be",
        _ => "mixed",
    }
}

pub struct Style {
    pub color: bool,
    pub width: usize,
    pub limit: usize,
    pub full: bool,
}

impl Style {
    fn paint(&self, code: &str, s: &str) -> String {
        if self.color { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
    }
}

fn category_color(cat: &str) -> &'static str {
    match cat {
        "FLAGS" => "1;92",
        "CUSTOM" => "1;96",
        "SECRETS" => "1;91",
        "NETWORK" => "1;94",
        "SYSTEM" => "1;93",
        "ACTIVITY" => "1;95",
        "ENCODED" => "1;36",
        _ => "1;37",
    }
}

fn rule_line(st: &Style, width: usize) -> String {
    st.paint("90", &"─".repeat(width))
}

pub fn render(out: &mut impl Write, rep: &Report, st: &Style) -> io::Result<()> {
    let width = st.width.clamp(60, 240);
    let active: Vec<&Section> = rep.sections.iter().filter(|s| !s.findings.is_empty()).collect();
    let unique: usize = active.iter().map(|s| s.findings.len()).sum();
    let filtered: u64 = rep.sections.iter().map(|s| s.filtered).sum();

    writeln!(out)?;
    writeln!(out, " {}  {}", st.paint("1;92", "ULTIMATE STRINGS"), st.paint("90", concat!("v", env!("CARGO_PKG_VERSION"))))?;
    writeln!(out, " {}", rule_line(st, width - 2))?;
    let speed = rep.size as f64 / rep.elapsed.max(1e-6);
    let meta = [
        ("Target", format!("{} ({})", rep.file, human_size(rep.size))),
        ("Scan", format!("{} | {} thread | {:.2} s | {}/s", rep.encodings, rep.threads, rep.elapsed, human_size(speed as u64))),
        ("Strings", format!("{} ascii + {} utf-16", group(rep.stats.ascii), group(rep.stats.utf16))),
        ("Temuan", format!("{} nilai unik di {} section", group(unique as u64), active.len())),
    ];
    for (k, v) in meta {
        writeln!(out, " {} {}", st.paint("90", &format!("{k:<8}")), v)?;
    }
    if filtered > 0 {
        writeln!(out, " {} {} hit noise disembunyikan (--no-filter untuk melihat)", st.paint("90", "Filter  "), group(filtered))?;
    }

    if active.is_empty() {
        writeln!(out, "\n Tidak ada temuan.")?;
        return Ok(());
    }

    // Ringkasan dua kolom per kategori.
    writeln!(out)?;
    let mut last_cat = "";
    for s in &active {
        if s.def.category != last_cat {
            last_cat = s.def.category;
            writeln!(out, " {}", st.paint(category_color(last_cat), last_cat))?;
        }
        let dots = ".".repeat(46usize.saturating_sub(s.def.title.chars().count()));
        writeln!(out, "   {} {} {}", s.def.title, st.paint("90", &dots), group(s.findings.len() as u64))?;
    }

    last_cat = "";
    for s in &active {
        if s.def.category != last_cat {
            last_cat = s.def.category;
            writeln!(out)?;
            let bar = "━".repeat(width.saturating_sub(last_cat.len() + 5));
            writeln!(out, " {} {}", st.paint(category_color(last_cat), &format!("━━ {last_cat}")), st.paint(category_color(last_cat), &bar))?;
        }
        render_section(out, s, st, width)?;
    }
    writeln!(out)?;
    Ok(())
}

fn render_section(out: &mut impl Write, s: &Section, st: &Style, width: usize) -> io::Result<()> {
    writeln!(out)?;
    let color = category_color(s.def.category);
    writeln!(
        out,
        " {} {}  {}",
        st.paint(color, "▌"),
        st.paint("1", s.def.title),
        st.paint("90", &format!("{} unik, {} hit [{}]", group(s.findings.len() as u64), group(s.total), s.def.id)),
    )?;

    let multi_label = s.findings.iter().any(|f| f.label != s.findings[0].label);
    let shown = if s.show_all || st.limit == 0 { s.findings.len() } else { st.limit.min(s.findings.len()) };

    for f in &s.findings[..shown] {
        let head = format!("{:#012x} {:<5} {:>6}", f.offset, enc_name(f.encs), format!("×{}", f.count));
        let mut prefix = String::new();
        if multi_label {
            prefix.push_str(&format!("[{}] ", f.label));
        }
        if let Some(v) = &f.via {
            prefix.push_str(&format!("({v}) "));
        }
        let room = width.saturating_sub(29 + prefix.chars().count()).max(20);
        let value = clean(&f.value);
        let value = if st.full { value } else { cut(&value, room) };
        let tag = if prefix.is_empty() { String::new() } else { st.paint("36", &prefix) };
        let shown_value = if s.def.category == "FLAGS" { st.paint("1;92", &value) } else { value };
        writeln!(out, "   {} {}{}", st.paint("90", &head), tag, shown_value)?;
        if let Some(d) = &f.decoded {
            let text = clean(d);
            let text = if st.full { text } else { cut(&text, width.saturating_sub(10).max(20)) };
            writeln!(out, "     {} {}", st.paint("33", "↳"), st.paint("33", &text))?;
        }
    }
    if shown < s.findings.len() {
        let more = format!("... {} lagi (--limit 0 atau -s {} --limit N untuk melihat)", group((s.findings.len() - shown) as u64), s.def.id);
        writeln!(out, "   {}", st.paint("90", &more))?;
    }
    if s.dropped > 0 {
        writeln!(out, "   {}", st.paint("33", &format!("! {} hit tidak dicatat: batas nilai unik tercapai", group(s.dropped))))?;
    }
    Ok(())
}

pub fn to_json(rep: &Report) -> serde_json::Value {
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let sections: Vec<_> = rep
        .sections
        .iter()
        .filter(|s| !s.findings.is_empty())
        .map(|s| {
            let findings: Vec<_> = s
                .findings
                .iter()
                .map(|f| {
                    json!({
                        "label": f.label,
                        "value": text(&f.value),
                        "offset": f.offset,
                        "count": f.count,
                        "encoding": enc_name(f.encs),
                        "via": f.via,
                        "decoded": f.decoded.as_deref().map(text),
                    })
                })
                .collect();
            json!({
                "id": s.def.id,
                "title": s.def.title,
                "category": s.def.category,
                "unique": s.findings.len(),
                "hits": s.total,
                "dropped": s.dropped,
                "filtered": s.filtered,
                "findings": findings,
            })
        })
        .collect();
    json!({
        "file": rep.file,
        "size": rep.size,
        "elapsed_seconds": rep.elapsed,
        "strings": { "ascii": rep.stats.ascii, "utf16": rep.stats.utf16 },
        "sections": sections,
    })
}

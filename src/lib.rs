//! Mesin pencarian `ustrings` sebagai library, dipakai CLI dan tool lain.

pub mod decode;
pub mod engine;
pub mod flag;
pub mod output;
pub mod rules;
pub mod scan;

use aho_corasick::AhoCorasick;
use engine::{Aggregate, Classifier, Engine, Extra, Rule, Stats, Worker};
use rules::{SECTIONS, SIGNATURES};
use scan::{extract_chunk, Enc, ScanCfg, Scratch, CHUNK_SIZE};
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Apa yang dicari. Field-nya sama dengan opsi CLI bernama serupa.
pub struct Query {
    pub format_flag: Vec<String>,
    pub xor: bool,
    pub keyword: Vec<String>,
    pub regex: Vec<String>,
    pub section: Vec<String>,
    pub carve: bool,
    pub no_decode: bool,
    pub cfg: ScanCfg,
}

pub struct Plan {
    pub cfg: ScanCfg,
    pub threads: usize,
    pub engine: Engine,
    pub hunter: Option<flag::Hunter>,
    pub carver: Option<(AhoCorasick, Vec<usize>)>,
}

fn spawn_progress<'s>(scope: &'s std::thread::Scope<'s, '_>, total: u64, done: &'s AtomicU64, stop: &'s AtomicBool) {
    scope.spawn(move || {
        let t0 = Instant::now();
        let mut err = io::stderr();
        while !stop.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(150));
            let d = done.load(Ordering::Relaxed).min(total);
            let speed = d as f64 / t0.elapsed().as_secs_f64().max(1e-6);
            let _ = write!(err, "\r\x1b[2K scan {:5.1}%  {} / {}  {}/s", d as f64 * 100.0 / total as f64,
                output::human_size(d), output::human_size(total), output::human_size(speed as u64));
        }
        let _ = write!(err, "\r\x1b[2K");
    });
}

pub fn scan_bytes(data: &[u8], plan: &Plan, show_progress: bool) -> (Aggregate, Stats) {
    let rules = plan.engine.rules.len();
    let chunks = data.len().div_ceil(CHUNK_SIZE);
    let next = AtomicUsize::new(0);
    let done = AtomicU64::new(0);
    let stop = AtomicBool::new(false);

    let run = || {
        let mut worker = Worker::new(rules);
        let mut scratch = Scratch::default();
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            if i >= chunks {
                return worker;
            }
            let start = i * CHUNK_SIZE;
            let mut sink = Classifier { engine: &plan.engine, worker: &mut worker };
            extract_chunk(data, start, &plan.cfg, &mut scratch, &mut sink);
            let len = CHUNK_SIZE.min(data.len() - start);
            if let Some(h) = &plan.hunter {
                h.hunt(data, start, len, 4096, &mut worker);
            }
            if let Some((ac, ids)) = &plan.carver {
                carve(ac, ids, data, start, len, &mut worker);
            }
            done.fetch_add(len as u64, Ordering::Relaxed);
        }
    };

    std::thread::scope(|sc| {
        if show_progress && data.len() > 64 << 20 {
            spawn_progress(sc, data.len() as u64, &done, &stop);
        }
        let handles: Vec<_> = (0..plan.threads.min(chunks.max(1))).map(|_| sc.spawn(run)).collect();
        let mut merged = Aggregate::new(rules);
        let mut stats = Stats::default();
        for h in handles {
            let w = h.join().expect("worker panic");
            stats.ascii += w.stats.ascii;
            stats.utf16 += w.stats.utf16;
            merged.merge(w.agg, &plan.engine.rules);
        }
        stop.store(true, Ordering::Relaxed);
        (merged, stats)
    })
}

fn carve(ac: &AhoCorasick, ids: &[usize], data: &[u8], start: usize, len: usize, w: &mut Worker) {
    let window = &data[start..(start + len + 32).min(data.len())];
    for m in ac.find_iter(window) {
        if m.start() >= len {
            continue;
        }
        let offset = (start + m.start()) as u64;
        let value = format!("dd skip={offset} (bs=1)");
        w.agg.add(ids[m.pattern().as_usize()], value.as_bytes(), offset, Enc::Ascii, None, None, false);
    }
}

fn section_filter(list: &[String]) -> Result<impl Fn(&str) -> bool + use<>, String> {
    let wanted: Vec<String> = list.iter().map(|s| s.to_ascii_lowercase()).collect();
    for w in &wanted {
        if !SECTIONS.iter().any(|s| s.id == w || s.category.eq_ignore_ascii_case(w)) {
            return Err(format!("section tidak dikenal: {w} (lihat --list-sections)"));
        }
    }
    Ok(move |id: &str| {
        wanted.is_empty()
            || wanted.iter().any(|w| {
                w == id || SECTIONS.iter().any(|s| s.id == id && s.category.eq_ignore_ascii_case(w))
            })
    })
}

impl Plan {
    pub fn build(cli: &Query, threads: usize) -> Result<Plan, String> {
        let cfg = cli.cfg;
    // Pengguna yang menyebut apa yang dicari hanya ingin melihat itu. Section
    // bawaan baru ikut kalau diminta eksplisit lewat -s.
    let focused = cli.section.is_empty()
        && (!cli.format_flag.is_empty() || !cli.keyword.is_empty() || !cli.regex.is_empty() || cli.carve);
    let filter = section_filter(&cli.section)?;
    let enabled = move |id: &str| !focused && filter(id);

    // Tanpa --format-flag, pemburu encoding tetap jalan untuk bentuk paling umum.
    let specs: Vec<&str> = if cli.format_flag.is_empty() {
        if enabled("flag") { vec!["flag", "CTF"] } else { vec![] }
    } else {
        cli.format_flag.iter().map(String::as_str).collect()
    };
    let formats = specs.iter().map(|f| flag::parse(f)).collect::<Result<Vec<_>, _>>()?;
    let mut extras: Vec<Extra> = flag::rules_for(&formats)?;
    for word in &cli.keyword {
        extras.push(Extra { rule: Rule::keyword(word), lits: vec![word.clone()] });
    }
    for spec in &cli.regex {
        let (name, pattern) = spec.split_once('=').ok_or_else(|| format!("--regex harus NAMA=REGEX: {spec}"))?;
        extras.push(Extra { rule: Rule::custom("custom", name, pattern)?, lits: vec![] });
    }
    let n_extras = extras.len();

    let mut sigs = None;
    if cli.carve {
        sigs = Some(AhoCorasick::new(SIGNATURES.iter().map(|s| s.0)).map_err(|e| e.to_string())?);
    }
    let mut engine = Engine::new(extras, enabled, !cli.no_decode);

    // Rule --carve hanya penampung hasil, tidak pernah dipicu classifier.
    let carver = sigs.map(|ac| {
        let ids: Vec<usize> = SIGNATURES
            .iter()
            .map(|s| {
                engine.rules.push(Rule::custom("embedded", s.1, "a^").expect("regex tetap"));
                engine.rules.len() - 1
            })
            .collect();
        (ac, ids)
    });

    let first_extra = engine.rules.len() - n_extras - carver.as_ref().map_or(0, |c| c.1.len());
    let mut flag_rules = vec![];
    let mut idx = first_extra;
    for f in &formats {
        flag_rules.push(idx);
        idx += if f.prefix.is_some() { 2 } else { 1 };
    }
    let hunter = flag::Hunter::new(&formats, |i| flag_rules[i], cli.xor, cfg.utf16le, cfg.utf16be);
    Ok(Plan { cfg, threads, engine, hunter, carver })
}
}

use clap::Parser;
use regex::bytes::Regex;
use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Instant;
use ultimate_strings::output::{self, Report, SortBy, Style};
use ultimate_strings::rules::SECTIONS;
use ultimate_strings::scan::{extract_chunk, Enc, ScanCfg, Scratch, Sink, CHUNK_SIZE};
use ultimate_strings::{scan_bytes, Plan, Query};

#[derive(Parser)]
#[command(name = "ustrings", version, about = "strings super cepat untuk CTF & memory forensics, hasil dikelompokkan per section")]
struct Cli {
    /// File target (memory dump, disk image, binary). `-` untuk stdin.
    #[arg(required_unless_present = "list_sections")]
    files: Vec<PathBuf>,

    /// Hanya cari flag format ini, bisa diulang: picoCTF, ARA{...}, flag[...], FLAG-..., re:HTB\{[a-f0-9]{32}\}
    #[arg(short = 'f', long = "format-flag", value_name = "FORMAT")]
    format_flag: Vec<String>,

    /// Bruteforce XOR satu byte (1-255) saat memburu flag
    #[arg(long)]
    xor: bool,

    /// Hanya tampilkan string yang mengandung kata ini (bisa diulang)
    #[arg(short = 'k', long = "keyword", value_name = "KATA")]
    keyword: Vec<String>,

    /// Hanya tampilkan hasil regex sendiri: NAMA=REGEX (bisa diulang)
    #[arg(short = 'r', long = "regex", value_name = "NAMA=REGEX")]
    regex: Vec<String>,

    /// Hanya scan section/kategori ini, dipisah koma. Bisa digabung dengan -f, -k, -r, --carve
    #[arg(short = 's', long = "section", value_delimiter = ',', value_name = "NAMA")]
    section: Vec<String>,

    /// Daftar semua section lalu keluar
    #[arg(long)]
    list_sections: bool,

    /// Panjang minimum string
    #[arg(short = 'n', long = "min-len", default_value_t = 4, value_name = "N")]
    min_len: usize,

    /// Encoding yang dicari: ascii, utf16le, utf16be, all (dipisah koma)
    #[arg(short = 'e', long = "encoding", value_delimiter = ',', default_value = "ascii,utf16le", value_name = "ENC")]
    encoding: Vec<String>,

    /// Maksimal baris per section (0 = semua). Section Flags selalu ditampilkan semua.
    #[arg(short = 'l', long = "limit", default_value_t = 25, value_name = "N")]
    limit: usize,

    /// Urutan hasil dalam section
    #[arg(long, value_enum, default_value = "rare")]
    sort: SortBy,

    /// Jangan potong nilai panjang
    #[arg(long)]
    full: bool,

    /// Tampilkan juga noise yang biasanya disembunyikan (URL schema, path Windows bawaan, dll)
    #[arg(long)]
    no_filter: bool,

    /// Jangan decode base64/hex/url secara otomatis
    #[arg(long)]
    no_decode: bool,

    /// Hanya cari file tertanam (PNG, ZIP, PDF, KDBX, ...)
    #[arg(long)]
    carve: bool,

    /// Mode strings biasa: cetak semua string, urut offset, tanpa section
    #[arg(long)]
    raw: bool,

    /// Dengan --raw: hanya string yang cocok dengan regex ini
    #[arg(short = 'g', long = "grep", value_name = "REGEX", requires = "raw")]
    grep: Option<String>,

    /// Dengan --raw: cetak offset di depan string
    #[arg(short = 't', long = "offsets", requires = "raw")]
    offsets: bool,

    /// Simpan laporan lengkap (tanpa batas baris dan warna) ke file
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    output: Option<PathBuf>,

    /// Simpan hasil lengkap sebagai JSON (`-` untuk stdout)
    #[arg(long, value_name = "FILE")]
    json: Option<PathBuf>,

    /// Jumlah thread (default: semua core)
    #[arg(short = 'j', long = "threads", value_name = "N")]
    threads: Option<usize>,

    /// Matikan warna
    #[arg(long)]
    no_color: bool,

    /// Jangan tampilkan progress
    #[arg(short = 'q', long)]
    quiet: bool,
}

/// Isi file: mmap untuk file biasa, buffer untuk stdin.
enum Input {
    Map(memmap2::Mmap),
    Buf(Vec<u8>),
}

impl Input {
    fn open(path: &Path) -> io::Result<Self> {
        if path.as_os_str() == "-" {
            let mut buf = Vec::new();
            io::stdin().lock().read_to_end(&mut buf)?;
            return Ok(Input::Buf(buf));
        }
        let file = File::open(path)?;
        let meta = file.metadata()?;
        if meta.is_dir() {
            return Err(io::Error::other("target adalah direktori"));
        }
        if meta.len() == 0 {
            return Ok(Input::Buf(Vec::new()));
        }
        // SAFETY: file dibaca saja selama proses; mengubahnya bersamaan di luar
        // kendali tool ini, sama seperti pada tool mmap lain.
        let map = unsafe { memmap2::Mmap::map(&file)? };
        #[cfg(unix)]
        let _ = map.advise(memmap2::Advice::Sequential);
        Ok(Input::Map(map))
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Input::Map(m) => m,
            Input::Buf(b) => b,
        }
    }
}

/// Sink untuk mode `--raw`: tiap chunk diformat ke buffer sendiri.
struct RawSink<'a> {
    buf: Vec<u8>,
    grep: Option<&'a Regex>,
    offsets: bool,
}

impl Sink for RawSink<'_> {
    #[inline]
    fn on_string(&mut self, s: &[u8], offset: u64, _: Enc, _: Option<&[u8]>) {
        if self.grep.is_some_and(|re| !re.is_match(s)) {
            return;
        }
        if self.offsets {
            let _ = write!(self.buf, "{offset:#012x} ");
        }
        self.buf.extend_from_slice(s);
        self.buf.push(b'\n');
    }
}

/// Paralel tetapi output tetap berurutan: worker menunggu giliran chunk-nya.
fn run_raw(data: &[u8], cfg: &ScanCfg, threads: usize, grep: Option<&Regex>, offsets: bool) -> io::Result<()> {
    let chunks = data.len().div_ceil(CHUNK_SIZE);
    let next = AtomicUsize::new(0);
    let turn = (Mutex::new(0usize), Condvar::new());
    let failure: Mutex<Option<io::Error>> = Mutex::new(None);
    let stop = AtomicBool::new(false);

    let run = || {
        let mut scratch = Scratch::default();
        let mut sink = RawSink { buf: Vec::with_capacity(1 << 20), grep, offsets };
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            if i >= chunks {
                return;
            }
            sink.buf.clear();
            if !stop.load(Ordering::Relaxed) {
                extract_chunk(data, i * CHUNK_SIZE, cfg, &mut scratch, &mut sink);
            }
            let mut current = turn.0.lock().unwrap();
            while *current != i {
                current = turn.1.wait(current).unwrap();
            }
            if !stop.load(Ordering::Relaxed) {
                if let Err(e) = io::stdout().lock().write_all(&sink.buf) {
                    stop.store(true, Ordering::Relaxed);
                    *failure.lock().unwrap() = Some(e);
                }
            }
            *current += 1;
            turn.1.notify_all();
        }
    };
    std::thread::scope(|sc| {
        for _ in 0..threads.min(chunks.max(1)) {
            sc.spawn(run);
        }
    });
    match failure.into_inner().unwrap() {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn parse_encodings(list: &[String]) -> Result<(bool, bool, bool), String> {
    let (mut a, mut le, mut be) = (false, false, false);
    for e in list {
        match e.to_ascii_lowercase().replace('-', "").as_str() {
            "ascii" => a = true,
            "utf16le" | "utf16" | "wide" => le = true,
            "utf16be" => be = true,
            "all" => (a, le, be) = (true, true, true),
            other => return Err(format!("encoding tidak dikenal: {other}")),
        }
    }
    Ok((a, le, be))
}

fn list_sections() {
    let mut last = "";
    for s in SECTIONS {
        if s.category != last {
            last = s.category;
            println!("\n{last}");
        }
        println!("  {:<15} {}", s.id, s.title);
    }
}

fn write_outputs(cli: &Cli, rep: &Report, st: &Style, stdout_json: bool) -> io::Result<()> {
    if let Some(path) = &cli.output {
        let mut f = io::BufWriter::new(File::create(path)?);
        let plain = Style { color: false, width: 240, limit: 0, full: true };
        output::render(&mut f, rep, &plain)?;
        f.flush()?;
    }
    if let Some(path) = &cli.json {
        let v = output::to_json(rep);
        if stdout_json {
            serde_json::to_writer_pretty(io::stdout().lock(), &v)?;
            println!();
        } else {
            let f = io::BufWriter::new(File::create(path)?);
            serde_json::to_writer_pretty(f, &v)?;
        }
    }
    if !stdout_json {
        let mut out = io::BufWriter::new(io::stdout().lock());
        output::render(&mut out, rep, st)?;
        out.flush()?;
    }
    Ok(())
}

fn run(cli: &Cli) -> Result<(), String> {
    let (ascii, utf16le, utf16be) = parse_encodings(&cli.encoding)?;
    let cfg = ScanCfg { min_len: cli.min_len.max(1), ascii, utf16le, utf16be };
    let threads = cli.threads.unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get())).max(1);
    let encodings = cli.encoding.join(",");

    if cli.raw {
        let grep = match &cli.grep {
            Some(p) => Some(regex::bytes::RegexBuilder::new(p).unicode(false).build().map_err(|e| e.to_string())?),
            None => None,
        };
        for path in &cli.files {
            let input = Input::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
            if let Err(e) = run_raw(input.bytes(), &cfg, threads, grep.as_ref(), cli.offsets) {
                if e.kind() == io::ErrorKind::BrokenPipe {
                    return Ok(());
                }
                return Err(e.to_string());
            }
        }
        return Ok(());
    }

    let query = Query {
        format_flag: cli.format_flag.clone(),
        xor: cli.xor,
        keyword: cli.keyword.clone(),
        regex: cli.regex.clone(),
        section: cli.section.clone(),
        carve: cli.carve,
        no_decode: cli.no_decode,
        cfg,
    };
    let plan = Plan::build(&query, threads)?;
    let is_tty = io::stdout().is_terminal();
    let color = is_tty && !cli.no_color && std::env::var_os("NO_COLOR").is_none();
    let width = terminal_size::terminal_size().map_or(if is_tty { 120 } else { 200 }, |(w, _)| w.0 as usize);
    let st = Style { color, width, limit: cli.limit, full: cli.full };
    let stdout_json = cli.json.as_deref().is_some_and(|p| p.as_os_str() == "-");
    let show_progress = !cli.quiet && io::stderr().is_terminal();

    let mut failed = false;
    for path in &cli.files {
        let input = match Input::open(path) {
            Ok(i) => i,
            Err(e) => {
                eprintln!("ustrings: {}: {e}", path.display());
                failed = true;
                continue;
            }
        };
        let data = input.bytes();
        let t0 = Instant::now();
        let (agg, stats) = scan_bytes(data, &plan, show_progress);
        let elapsed = t0.elapsed().as_secs_f64();
        let sections = output::build(agg, &plan.engine, cli.sort, cli.no_filter);
        let rep = Report {
            file: path.display().to_string(),
            size: data.len() as u64,
            elapsed,
            threads,
            encodings: encodings.clone(),
            stats,
            sections,
        };
        if let Err(e) = write_outputs(cli, &rep, &st, stdout_json) {
            if e.kind() == io::ErrorKind::BrokenPipe {
                return Ok(());
            }
            return Err(e.to_string());
        }
    }
    if failed {
        return Err("sebagian file gagal dibaca".into());
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.list_sections {
        list_sections();
        return ExitCode::SUCCESS;
    }
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ustrings: {e}");
            ExitCode::FAILURE
        }
    }
}

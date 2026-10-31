# ultimate-strings (`ustrings`)

A fast `strings` for CTF and memory forensics, written in Rust. Results are not piled into one long
list: each finding goes into a section such as Flags, Passwords, URLs, Registry Keys, Reverse Shells,
and more. There are 51 sections.

## Build and install

```sh
cargo install --path .     # binary goes to ~/.cargo/bin/ustrings
```

Or run `cargo build --release`; the binary is at `target/release/ustrings`.

## Usage

```sh
ustrings memdump.raw                         # full scan, all sections
ustrings memdump.raw -f 'FLAG{...}'          # only the competition's flag format
ustrings memdump.raw -f FLAG --xor           # + single-byte XOR bruteforce
ustrings memdump.raw -s flag,secrets         # only specific sections (faster)
ustrings memdump.raw -s url -l 0 --sort count  # all URLs, most frequent first
ustrings memdump.raw -k keyword              # only strings containing a keyword
ustrings memdump.raw -r 'NIM=\b1[0-9]{9}\b'  # only results from your own regex
ustrings memdump.raw --carve                 # only embedded files (PNG, ZIP, KDBX, ...)
ustrings memdump.raw -o report.txt           # full report to a file
ustrings memdump.raw --json results.json     # full results as JSON
ustrings memdump.raw --raw -t | grep admin   # plain strings mode, sorted by offset
ustrings --list-sections                     # list all sections
cat dump | ustrings -                        # read from stdin
```

Search parameters (`-f`, `-k`, `-r`, `--carve`) narrow the results: only what you asked for is shown,
although base64/hex content is still decoded behind the scenes. A full scan runs only when there are
no search parameters. Add `-s` to combine them, for example
`ustrings memdump.raw -f FLAG -s secrets` shows FLAG flags and the whole Secrets section.

`-l` limits the lines per section on screen (default 25), except for the Flags section, which is
always shown in full. `-o` and `--json` always contain the full results.

## `--format-flag` / `-f`

Can be repeated for multiple formats. Matching is case-insensitive, except for regex formats.

| Write | Finds |
|---|---|
| `picoCTF`, `picoCTF{`, `picoCTF{}`, `picoCTF{...}` | `picoCTF{content}` |
| `flag[...]`, `CTF(...)`, `key<...>` | other brackets |
| `FLAG-...` | `FLAG-content_without_spaces` |
| `CTF_...-END` | arbitrary prefix and suffix |
| `re:HTB\{[a-f0-9]{32}\}` | full regex (`re:` can be omitted if the pattern contains `\`) |

Besides plain text, the flag prefix is also hunted in the raw data as UTF-16 LE/BE, base64 (including
base64 of UTF-16, as in `powershell -enc`), hex, ROT13, and reversed. `--xor` adds single-byte XOR
(keys 1-255). The value column shows how it was hidden, for example `(xor 0x37)`.

On a full scan (without `-f`), this hunt still runs for `flag{` and `CTF{`, and common competition
prefixes (picoCTF, HTB, COMPFEST, etc.) are recognized in plain text. With `-f`, only the formats you
name are searched. Flags missing their closing bracket go into *Flag Fragments*.

Regex patterns that do not start with a literal (`re:[a-z]+\{...`) are matched only against plain text
and auto-decoded output, because the encoding hunt needs a literal prefix of at least 3 characters.

## Reading the results

```
 ▌ Flags  3 unik, 7 hit [flag]
   0x0000bc9e86 ascii     ×3 [ARA6] ARA6{pl41n_4sc11_fl4g}
   0x000af84cc7 ascii     ×3 [ARA6] (xor 0x37) ARA6{x0r_0x37_k3y}
   ^offset      ^encoding ^count     ^how it was hidden
```

- Base64, hex, URL encoding, JWT, and `Authorization: Basic` are decoded automatically (the `↳` lines).
  The output is rescanned up to two layers deep, so a flag inside base64 lands in the Flags section.
- PEM blocks are captured whole across lines.
- The default order is `rare`: the least frequent values come first, because the interesting things
  in a dump are usually few while junk repeats. Change it with `--sort count|offset|len`.
- Common noise is hidden: schema and certificate URLs, default Windows paths, format strings such as
  `Host: %s`. `--no-filter` shows everything; the number hidden is written in the header.
- *Low confidence* sections (Flag-like, IPv4-like) are kept separate on purpose. Pattern-based rules
  can still produce false positives, especially Domains, Interesting Files, and Secrets & Keys.

## Limitations

- ASCII and the ASCII range of UTF-16 only. Non-Latin UTF-8 strings are not extracted.
- A single string is cut at 512 KiB. Per-string scanning breaks at newlines, so a secret spread across
  several lines or memory pages is not joined (except for PEM blocks).
- Memory fragmentation still applies: a flag split across two physical pages cannot be found by a
  string-based tool.
- Each rule stores at most 1.2 million unique values. When that is reached, the report states the
  number of unrecorded hits. The Flags section has no limit.
- UTF-16BE is off by default because it is rare; use `-e all` if you need it.

## Development

```sh
cargo test
```

Rules live in `src/rules.rs`. Each rule needs a trigger (a literal or a gate) so the regex does not
run on every string; together with the AVX2 bitmap extraction in `src/scan.rs`, that is the main
source of its speed.

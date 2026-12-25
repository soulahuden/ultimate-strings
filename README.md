# ultimate-strings (`ustrings`)

**`strings` for CTF forensics, with the results already sorted.** Give it any file from a forensics
challenge (disk image, memory dump, packet capture, log, document, picture, executable, or something
unknown) and it groups what it finds into 51 sections: Flags, Passwords, URLs, Shell Commands,
Registry Keys, and more. Written in Rust.

<p align="center">
  <img src="docs/screenshots/full-scan.png" alt="Summary of a full ustrings scan of a 2 GiB file, with the number of findings per section" width="620">
</p>

- **Finds hidden flags**: plain text, UTF-16, base64, hex, ROT13, reversed, and single-byte XOR.
- **Decodes automatically**: base64, hex, URL encoding, JWT, and `Authorization: Basic`.
- **Takes any file format**: it reads raw bytes, so it needs no profile, parser, or file extension.
- **Fast**: the 2 GiB scan above took 4.6 seconds on 12 threads, with the file on a local Linux disk.
- **Works with other tools**: JSON output, plain `strings` output, and stdin.

## Contents

- [Install on Linux](#install-on-linux)
- [Quick start](#quick-start)
- [Which command for which challenge](#which-command-for-which-challenge)
- [Screenshots](#screenshots)
- [Searching for flags](#searching-for-flags)
- [Reading the results](#reading-the-results)
- [Options](#options)
- [Limitations](#limitations)
- [Development](#development)

## Install on Linux

You need Rust 1.87 or newer (check with `rustc --version`). The version packaged by your distribution
may be older; if so, install Rust from [rustup.rs](https://rustup.rs).

First, get the source:

```sh
git clone https://github.com/soulahuden/ultimate-strings.git
cd ultimate-strings
```

Then choose **one** of these ways to turn it into a `ustrings` command.

### Option 1: for your user only, no root needed

```sh
cargo install --path .
```

The command is placed in `~/.cargo/bin`. If your shell answers `command not found`, add that folder to
your `PATH`:

```sh
echo 'export PATH="$HOME/.cargo/bin:$PATH"' >> ~/.bashrc   # zsh (Kali default): use ~/.zshrc
source ~/.bashrc                                           # zsh: source ~/.zshrc
```

### Option 2: for all users, also works with `sudo`

```sh
cargo build --release
sudo install -m 755 target/release/ustrings /usr/local/bin/ustrings
```

### Option 3: symlink, handy while changing the code

```sh
cargo build --release
sudo ln -s "$PWD/target/release/ustrings" /usr/local/bin/ustrings
```

Each new `cargo build --release` then updates the command. Do not move or delete the source folder.

### Check, update, uninstall

```sh
ustrings --version        # works from any folder

git pull                  # update: pull, then repeat the option you chose
                          # (option 3 only needs cargo build --release)

cargo uninstall ultimate-strings      # uninstall option 1
sudo rm /usr/local/bin/ustrings       # uninstall option 2 or 3
```

## Quick start

```sh
ustrings chall.bin                       # full scan, all sections
ustrings chall.bin -f 'picoCTF{...}'     # only the competition's flag format
ustrings chall.bin -s secrets,url        # only certain sections or categories
ustrings chall.bin -k admin              # only strings containing a keyword
ustrings chall.bin -r 'ID=\b1[0-9]{9}\b' # only results from your own regex
ustrings chall.bin --carve               # only the locations of embedded files
ustrings chall.bin -o report.txt         # also save the full report
ustrings --list-sections                 # list all sections
```

`-f`, `-k`, `-r`, and `--carve` narrow the results: only what you asked for is shown. Add `-s` to show
sections alongside them, for example `ustrings chall.bin -f FLAG -s secrets`.

## Which command for which challenge

| Challenge | Try | Looks for |
|---|---|---|
| Unknown file | `ustrings chall` | an overview, to decide where to dig |
| Disk or USB image | `ustrings disk.img -s file,user-path,shell,secrets` | file names, user activity, credentials |
| Memory dump | `ustrings mem.raw -s secrets,activity` | passwords, tokens, commands that were run |
| Packet capture | `ustrings traffic.pcap -s http,url,auth-header,cookie` | unencrypted HTTP traffic and logins |
| Logs | `ustrings access.log -s ip,url,webshell,sql` | attacker addresses, web shells, SQL queries |
| Picture or audio | `ustrings image.png -f 'flag{...}' --carve` | flags in metadata or after the end of the file, embedded files |
| Document or script | `ustrings macro.vbs -s powershell,url,encoded` | malicious commands, addresses, encoded payloads |
| Executable or malware | `ustrings sample.exe -s network,malware,registry` | C2 addresses, tools, persistence keys |
| Browser data or registry hive | `ustrings History -s url,email,cookie` | visited sites, accounts, sessions |

Contents that are compressed or encrypted are not visible as strings. Extract ZIP, DOCX, `.gz`, E01, or
AD1 files first, then scan the result. See [Limitations](#limitations).

## Screenshots

All of them show real output from the same 2 GiB memory dump. The tool's messages are in Indonesian
(`Temuan` = findings, `unik` = unique, `lagi` = more).

### Only the sections you need

`-s` accepts section names or whole categories, and is faster than a full scan.

![Reverse Shells and Web Shells sections](docs/screenshots/section-filter.png)

### Automatic decoding

The `↳` line shows the decoded content.

![Hex strings with the decoded text below each one](docs/screenshots/auto-decode.png)

### Embedded files

`--carve` looks for the signatures of PNG, JPEG, GIF, ZIP, RAR, 7-Zip, PDF, ELF, PE, SQLite, KeePass,
PCAP, EVTX, registry hives, LUKS, and others.

![List of embedded files and their offsets](docs/screenshots/carve.png)

It reports the location but does not extract the file. To cut out the data starting at an offset:

```sh
dd if=chall.bin of=out.bin bs=1M iflag=skip_bytes skip=OFFSET count=20   # at most 20 MiB
file out.bin
```

Only the signature is checked, so some matches are not real files, especially in memory dumps. Without
`count`, the output runs to the end of the source file.

## Searching for flags

`-f` (`--format-flag`) can be repeated. Matching is case-insensitive, except for regex formats.

| Write | Finds |
|---|---|
| `picoCTF`, `picoCTF{`, `picoCTF{}`, `picoCTF{...}` | `picoCTF{content}` |
| `flag[...]`, `CTF(...)`, `key<...>` | other brackets |
| `FLAG-...` | `FLAG-content_without_spaces` |
| `CTF_...-END` | arbitrary prefix and suffix |
| `re:HTB\{[a-f0-9]{32}\}` | full regex (`re:` can be omitted if the pattern contains `\`) |

The flag prefix is also searched for as UTF-16 LE, base64 (including base64 of UTF-16, as used by
`powershell -enc`), hex, ROT13, and reversed text. The result shows how it was hidden, for example
`(base64)`.

- **Without `-f`**, a full scan still searches this way for `flag{` and `CTF{`, and recognizes common
  competition prefixes (picoCTF, HTB, COMPFEST, and others) in plain text.
- **`--xor`** also tries all single-byte XOR keys (1-255). Use the longest prefix you know: a short one
  such as `CTF` produces many random matches in large files.
- **Flags without a closing bracket** go into *Flag Fragments*.
- **Regex formats that do not start with fixed text** (`re:[a-z]+\{...`) are matched only against plain
  and automatically decoded text. Searching the other encodings needs a fixed prefix of at least
  3 characters.

## Reading the results

```
 ▌ Flags  3 unik, 7 hit [flag]
   0x0000bc9e86 ascii     ×3 [ARA6] ARA6{pl41n_4sc11_fl4g}
   0x000af84cc7 ascii     ×3 [ARA6] (xor 0x37) ARA6{x0r_0x37_k3y}
   ^offset      ^encoding ^count     ^how it was hidden
```

- **Order**: the rarest values come first, because interesting data usually appears only a few times
  while junk repeats. Change it with `--sort count|offset|len`.
- **Limit**: 25 lines per section on screen, except Flags, which is always shown in full. Change it with
  `-l N` (`-l 0` for everything). `-o` and `--json` always contain the full results.
- **Decoding**: decoded content is scanned again, up to two layers deep, so a flag inside base64 still
  ends up in the Flags section.
- **Hidden noise**: schema and certificate URLs, default Windows paths, and format strings are left out.
  The header shows how many; `--no-filter` brings them back.
- **False positives** are normal, especially in Domains, Interesting Files, and Secrets & Keys. Uncertain
  matches have their own sections (Flag-like, IPv4-like).

## Options

| Option | Purpose |
|---|---|
| `-f`, `--format-flag FORMAT` | search for this flag format (repeatable) |
| `--xor` | also try single-byte XOR when searching for flags |
| `-k`, `--keyword WORD` | search for a keyword (repeatable) |
| `-r`, `--regex NAME=REGEX` | search with your own regex (repeatable) |
| `-s`, `--section NAME,...` | show only these sections or categories |
| `--carve` | search for embedded files |
| `-n`, `--min-len N` | minimum string length (default 4) |
| `-e`, `--encoding ENC,...` | `ascii`, `utf16le`, `utf16be`, or `all` (default `ascii,utf16le`) |
| `-l`, `--limit N` | lines per section on screen, `0` for all (default 25) |
| `--sort ORDER` | `rare` (default), `count`, `offset`, or `len` |
| `--full` | do not cut long values |
| `--no-filter` | also show hidden noise |
| `--no-decode` | turn off automatic decoding |
| `-o`, `--output FILE` | save the full report as text |
| `--json FILE` | save the full results as JSON (`-` for stdout) |
| `--raw` | plain `strings` mode, in file order, without sections |
| `-g`, `--grep REGEX` | with `--raw`: only matching strings |
| `-t`, `--offsets` | with `--raw`: print offsets |
| `-j`, `--threads N` | number of threads (default: all cores) |
| `-q`, `--quiet` / `--no-color` | turn off progress / color |

Combining it with other tools:

```sh
ustrings chall.bin --raw -t | grep -i admin              # plain strings with offsets
zcat dump.gz | ustrings -                                # read from stdin
ustrings chall.bin --json - | jq '.sections[].title'     # process the results
```

## Limitations

- Only ASCII characters are extracted, from ASCII or UTF-16 text. Non-Latin text is skipped.
- Compressed or encrypted data must be unpacked first, including data inside ZIP, DOCX, and PNG files.
- A secret split over several lines or separate parts of a file is not joined, except for PEM blocks.
  In memory dumps and fragmented disk images, a flag can be split this way.
- UTF-16BE is off by default because it is rare. Use `-e all` to include it.
- One string is cut at 512 KiB, and each rule stores up to 1.2 million unique values. The report says so
  when that number is exceeded. The Flags section has no limit.

## Development

```sh
cargo test
```

The rules are in `src/rules.rs`. Each one needs a trigger (fixed text or a cheap check) so that its regex
does not run on every string. Together with the AVX2 string extraction in `src/scan.rs`, this is where
most of the speed comes from.

//! Tes ujung-ke-ujung terhadap binary asli.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_ustrings"))
}

fn sample(name: &str, data: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ustrings-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, data).unwrap();
    path
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn custom_flag_format_reports_plain_and_hidden_flags() {
    let mut data = vec![0u8; 256];
    data.extend_from_slice(b"\x00ARA7{plain_one}\x00");
    data.extend("ARA7{wide_one}".bytes().flat_map(|b| [b, 0]));
    data.extend_from_slice(b"\xff\xff}0wt_d3sr3v3r{7ARA\xff");
    let path = sample("flags.bin", &data);
    let out = bin().arg(&path).args(["-f", "ARA7{...}", "--no-color"]).output().unwrap();
    let text = stdout(&out);
    assert!(out.status.success());
    for want in ["ARA7{plain_one}", "ARA7{wide_one}", "ARA7{r3v3rs3d_tw0}", "(reversed)"] {
        assert!(text.contains(want), "{want} tidak ada di:\n{text}");
    }
}

#[test]
fn hidden_flag_is_found_without_any_option() {
    let path = sample("rot.bin", b"\xff\xffsynt{e0g13_q3snhyg}\xff\xff");
    let out = bin().arg(&path).arg("--no-color").output().unwrap();
    assert!(stdout(&out).contains("flag{r0t13_d3fault}"), "{}", stdout(&out));
}

#[test]
fn json_output_is_valid_and_complete() {
    let path = sample("json.bin", b"\x00password=hunter2\x00http://evil.example.xyz/a\x00");
    let out = bin().arg(&path).args(["--json", "-"]).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let ids: Vec<&str> = v["sections"].as_array().unwrap().iter().map(|s| s["id"].as_str().unwrap()).collect();
    assert!(ids.contains(&"password") && ids.contains(&"url"), "{ids:?}");
}

#[test]
fn section_filter_restricts_output() {
    let path = sample("filter.bin", b"\x00password=hunter2\x00http://evil.example.xyz/a\x00");
    let out = bin().arg(&path).args(["-s", "url", "--no-color"]).output().unwrap();
    let text = stdout(&out);
    assert!(text.contains("evil.example.xyz") && !text.contains("hunter2"), "{text}");
}

#[test]
fn keyword_and_custom_regex_sections() {
    let path = sample("custom.bin", b"\x00my SpecialThing here\x00TICKET-12345\x00");
    let out = bin().arg(&path).args(["-k", "specialthing", "-r", r"Tiket=TICKET-\d+", "--no-color"]).output().unwrap();
    let text = stdout(&out);
    assert!(text.contains("my SpecialThing here") && text.contains("TICKET-12345"), "{text}");
}

#[test]
fn raw_mode_is_ordered_and_greppable() {
    let path = sample("raw.bin", b"first\x00\xffneedle one\x00second\x00needle two\x00");
    let out = bin().arg(&path).arg("--raw").output().unwrap();
    assert_eq!(stdout(&out), "first\nneedle one\nsecond\nneedle two\n");
    let out = bin().arg(&path).args(["--raw", "-g", "needle", "-t"]).output().unwrap();
    let lines: Vec<String> = stdout(&out).lines().map(String::from).collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("0x") && lines[0].ends_with("needle one"), "{lines:?}");
}

#[test]
fn stdin_and_empty_input() {
    let mut child = bin().args(["-", "--no-color"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"\x00picoCTF{from_stdin}\x00").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(stdout(&out).contains("picoCTF{from_stdin}"));

    let path = sample("empty.bin", b"");
    let out = bin().arg(&path).arg("--no-color").output().unwrap();
    assert!(out.status.success());
    assert!(stdout(&out).contains("Tidak ada temuan"));
}

#[test]
fn bad_input_fails_cleanly() {
    let out = bin().arg("/tidak/ada/file.bin").output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("ustrings:"));

    let path = sample("x.bin", b"abcd");
    for args in [&["-s", "tidakada"][..], &["-r", "tanpa-sama-dengan"], &["-r", "x=("], &["-e", "utf32"], &["-f", "..."]] {
        let out = bin().arg(&path).args(args).output().unwrap();
        assert!(!out.status.success(), "{args:?} seharusnya gagal");
    }
}

#[test]
fn hostile_escape_sequences_cannot_reach_the_terminal() {
    let b64 = b"\x00G11ZZWE6IHlvdSBhcmUgcHduZWQbWzJK\x00"; // base64 berisi ESC
    let path = sample("esc.bin", b64);
    let out = bin().arg(&path).arg("--no-color").output().unwrap();
    assert!(!out.stdout.contains(&0x1b), "{}", stdout(&out));
}

const MIXED: &[u8] = b"\x00password=hunter2\x00http://evil.example.xyz/a\x00picoCTF{other_event}\x00ARA7{target_flag}\x00CTF{default_hunt}\x00";

fn report(args: &[&str]) -> String {
    // Nama per thread: tes paralel tidak boleh menimpa file yang sedang dibaca tes lain.
    let path = sample(&format!("mixed-{:?}.bin", std::thread::current().id()), MIXED);
    let out = bin().arg(&path).arg("--no-color").args(args).output().unwrap();
    assert!(out.status.success());
    stdout(&out)
}

#[test]
fn default_run_shows_everything() {
    let text = report(&[]);
    for want in ["hunter2", "evil.example.xyz", "picoCTF{other_event}"] {
        assert!(text.contains(want), "{want}:\n{text}");
    }
}

#[test]
fn format_flag_alone_shows_only_that_flag() {
    let text = report(&["-f", "ARA7"]);
    assert!(text.contains("ARA7{target_flag}"), "{text}");
    for unwanted in ["hunter2", "evil.example.xyz", "picoCTF{other_event}", "CTF{default_hunt}"] {
        assert!(!text.contains(unwanted), "{unwanted} seharusnya tidak tampil:\n{text}");
    }
}

#[test]
fn keyword_regex_and_carve_alone_are_focused_too() {
    for args in [&["-k", "hunter2"][..], &["-r", "Sandi=password=[a-z0-9]+"]] {
        let text = report(args);
        assert!(text.contains("hunter2"), "{text}");
        assert!(!text.contains("evil.example.xyz") && !text.contains("default_hunt"), "{args:?}:\n{text}");
    }
    assert!(!report(&["--carve"]).contains("hunter2"));
}

#[test]
fn explicit_section_is_combined_with_format_flag() {
    let text = report(&["-f", "ARA7", "-s", "url"]);
    assert!(text.contains("ARA7{target_flag}") && text.contains("evil.example.xyz"), "{text}");
    assert!(!text.contains("hunter2"), "{text}");
}

#[test]
fn focused_run_still_decodes_fragments_and_flags() {
    // base64("part1 = 'ARA7{split_flag") dan base64("ARA7{decoded_full}")
    let mut data = b"\x00cGFydDEgPSAnQVJBN3tzcGxpdF9mbGFn\x00".to_vec();
    data.extend_from_slice(b"QVJBN3tkZWNvZGVkX2Z1bGx9\x00");
    let path = sample("frag.bin", &data);
    let out = bin().arg(&path).args(["-f", "ARA7", "--no-color"]).output().unwrap();
    let text = stdout(&out);
    assert!(text.contains("ARA7{split_flag") && text.contains("(base64)"), "{text}");
    assert!(text.contains("ARA7{decoded_full}"), "{text}");
    assert!(!text.contains("Base64 (decoded"), "section decoder harus tersembunyi:\n{text}");
}

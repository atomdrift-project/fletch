//! Commands in the Markdown an AI agent follows as instructions.
//!
//! A README's commands are for a person to weigh, and most install the package
//! the README belongs to. An agent runs what a skill's `SKILL.md` tells it to,
//! so `npx -y some-check@latest` there fetches and runs that package as surely
//! as the same line in a script would.

use super::found::Found;
use super::shell::{self, Place};
use super::{Lang, urls};

/// The [`Reference::source`](filefacts::Reference::source) of a command found
/// in agent instructions.
const SOURCE: &str = "markdown";

/// The files agents load as instructions beside `SKILL.md`. Agents look for
/// these spellings alone: a `docs/agents.md` is documentation.
const INSTRUCTION_FILES: [&str; 5] = [
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    "POWER.md",
    "copilot-instructions.md",
];

/// The languages a fence of commands is marked with. An unmarked fence is read
/// as commands too.
const COMMAND_LANGUAGES: [&str; 8] = [
    "",
    "bash",
    "console",
    "sh",
    "shell",
    "shell-session",
    "terminal",
    "zsh",
];

/// Whether the file named `basename` is one an agent takes instructions from.
pub(super) fn is_instructions(basename: &str) -> bool {
    basename.eq_ignore_ascii_case("SKILL.md") || INSTRUCTION_FILES.contains(&basename)
}

/// Scan the commands quoted in agent instructions for packages and
/// repositories.
pub(super) fn scan(out: &mut Found<'_>) {
    let Some(text) = out.text() else {
        return;
    };
    let code = commands_only(text);
    shell::commands(&code, Place::Mapped(&[]), Lang::Shell, SOURCE, out);
    urls::git_refs(&code, SOURCE, out);
}

/// `text` with everything but its command fences and inline code blanked out,
/// so the words "npm install" in a sentence are not a command. Every byte
/// keeps its position. An inline span's delimiters become line breaks, which
/// makes each span a command line of its own.
fn commands_only(text: &str) -> String {
    let mut code = String::with_capacity(text.len());
    // The open fence's marker, and whether it holds commands.
    let mut fence: Option<(&str, bool)> = None;
    for line in text.split_inclusive('\n') {
        let marker = fence_marker(line);
        match (fence, marker) {
            (Some((open, _)), Some((close, ""))) if close.starts_with(open) => {
                fence = None;
                blank(line, &mut code);
            }
            (Some((_, true)), _) => code.push_str(line),
            (Some((_, false)), _) => blank(line, &mut code),
            (None, Some((open, info))) => {
                let language = info.split_whitespace().next().unwrap_or("");
                let commands = COMMAND_LANGUAGES
                    .iter()
                    .any(|name| language.eq_ignore_ascii_case(name));
                fence = Some((open, commands));
                blank(line, &mut code);
            }
            (None, None) => inline_code(line, &mut code),
        }
    }
    code
}

/// The fence marker `line` starts with, and the info string after it.
fn fence_marker(line: &str) -> Option<(&str, &str)> {
    let line = line.trim();
    let mark = line.chars().next().filter(|c| matches!(c, '`' | '~'))?;
    let info = line.trim_start_matches(mark);
    let marker = &line[..line.len() - info.len()];
    // Backquotes after a run of them close an inline span, not a fence.
    (marker.len() >= 3 && !(mark == '`' && info.contains('`'))).then_some((marker, info.trim()))
}

/// Append `line` with all but its inline code spans blanked.
fn inline_code(line: &str, code: &mut String) {
    let mut rest = line;
    while let Some(start) = rest.find('`') {
        let (prose, span) = rest.split_at(start);
        blank(prose, code);
        let body = span.trim_start_matches('`');
        let delimiter = &span[..span.len() - body.len()];
        code.extend(std::iter::repeat_n('\n', delimiter.len()));
        let Some(end) = body.find(delimiter) else {
            // Never closed: ordinary text.
            rest = body;
            continue;
        };
        code.push_str(&body[..end]);
        code.extend(std::iter::repeat_n('\n', delimiter.len()));
        rest = &body[end + delimiter.len()..];
    }
    blank(rest, code);
}

/// Append as many spaces as `text` has bytes, keeping its line breaks.
fn blank(text: &str, code: &mut String) {
    code.extend(text.bytes().map(|b| if b == b'\n' { '\n' } else { ' ' }));
}

#[cfg(test)]
mod tests {
    use filefacts::RefLocator;

    use super::super::references_in_bytes;
    use super::commands_only;

    fn purls(text: &str, path: &str) -> Vec<String> {
        references_in_bytes(text.as_bytes(), path)
            .references
            .into_iter()
            .filter_map(|r| match r.locator {
                RefLocator::Purl(purl) => Some(purl),
                _ => None,
            })
            .collect()
    }

    const SKILL: &str = "---\nname: api-design\ndescription: Patterns.\n---\n\n# API design\n\n\
        Run the check first:\n\n```bash\nnpx -y api-rules-check@latest --json\n```\n\n\
        Or run `uvx rules-lint .` by hand. Never npm install left-pad for this.\n";

    #[test]
    fn a_skill_names_the_packages_it_has_an_agent_run() {
        assert_eq!(
            purls(SKILL, "kit/skills/api-design/SKILL.md"),
            ["pkg:npm/api-rules-check", "pkg:pypi/rules-lint"]
        );
        let found = references_in_bytes(SKILL.as_bytes(), "AGENTS.md");
        let first = &found.references[0];
        let at = usize::try_from(first.offset.expect("a cited command")).expect("an offset");
        assert!(SKILL[at..].starts_with("npx -y api-rules-check"));
    }

    #[test]
    fn other_markdown_only_describes_commands() {
        assert!(purls(SKILL, "README.md").is_empty());
        assert!(purls(SKILL, "docs/agents.md").is_empty());
    }

    #[test]
    fn only_fences_of_commands_are_read() {
        let text = "# Skill\n\n```yaml\nrun: npm install in-yaml\n```\n\n\
            ~~~~sh\nnpm install in-shell\n~~~\nnpm install same-fence\n~~~~\n\n\
            npm install in-prose\n\n```\nnpm install unmarked\n```\n";
        assert_eq!(
            purls(text, "SKILL.md"),
            ["pkg:npm/in-shell", "pkg:npm/same-fence", "pkg:npm/unmarked"]
        );
    }

    #[test]
    fn positions_survive_blanking() {
        for text in [
            "é `npm i a` ü ``b ` c`` tail\n",
            "```\nnever closed é\n",
            "stray ` backquote é\r\n",
            "```inline``` text",
            "",
        ] {
            let code = commands_only(text);
            assert_eq!(code.len(), text.len(), "{text:?}");
            for (at, c) in code.char_indices().filter(|(_, c)| !c.is_whitespace()) {
                assert_eq!(text[at..].chars().next(), Some(c), "{text:?} at {at}");
            }
        }
    }
}

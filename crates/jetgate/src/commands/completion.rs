//! The scripts with which the Tab key of a shell finishes what somebody types. All they offer comes from the table of the commands.
use super::{Asked, COMMANDS, NAMED, OPTIONS, SIGNALS, refuse, tell};
use std::fmt::Write;

pub fn completion(asked: &mut Asked) -> bool {
    let shell = asked.word().unwrap_or_default();
    tell(&match &*shell {
        "bash" => filled(BASH, &table(['\'', '\''], &names().join(" "))),
        "zsh" => filled(ZSH, &table(['(', ')'], "$names")).replace("NAMES", &described()),
        "fish" => filled(FISH, &fish()),
        "" => refuse("This needs the name of your shell: jetgate completion bash, zsh or fish"),
        _ => refuse(format_args!("There is a script for bash, zsh and fish, and none for \"{shell}\".")),
    })
}

/// What may stand behind a command, as its line in the table says.
struct Takes {
    /// The options, and whether a value has to follow.
    options: Vec<(&'static str, bool)>,
    /// Those that are written as they are.
    words: Vec<&'static str>,
    has_command: bool,
    has_path: bool,
}

impl Takes {
    fn of(name: &str, takes: &'static str) -> Self {
        let options =
            takes.match_indices('-').filter(|&(at, _)| at == 0 || matches!(takes.as_bytes()[at - 1], b'[' | b' ')).map(|(at, _)| {
                let end = takes[at..].find([' ', ']']).map_or(takes.len(), |end| at + end);
                // A value in brackets may be left out.
                (&takes[at..end], takes[end..].starts_with(' ') && !takes[end..].starts_with(" ["))
            });
        let words = takes.split([' ', '[', ']', '|']).filter(|word| !word.is_empty() && *word != name);
        Self {
            options: options.collect(),
            words: words.filter(|word| word.bytes().all(|c| c.is_ascii_lowercase())).collect(),
            has_command: takes.contains("COMMAND"),
            // WHAT may be a folder, or the configuration of another server.
            has_path: takes.contains("PATH") || takes.contains("FILE") || takes.contains("WHAT"),
        }
    }

    /// The options to offer. Each command explains itself with `--help`.
    fn flags(&self) -> Vec<&'static str> {
        self.options.iter().map(|(option, _)| *option).chain(["--help"]).collect()
    }
}

fn names() -> Vec<&'static str> {
    COMMANDS.iter().map(|(name, ..)| *name).collect()
}

/// The options that belong to no command.
fn alone() -> Vec<&'static str> {
    let mut all: Vec<_> = NAMED.into_iter().filter(|option| !COMMANDS.iter().any(|(_, takes, ..)| takes.contains(option))).collect();
    for word in OPTIONS.split([' ', '\n', ',', '.']) {
        if word.len() == 2 && word.starts_with('-') && !all.contains(&word) {
            all.push(word);
        }
    }
    all
}

/// The options that a value follows, which is no command then.
fn valued() -> Vec<&'static str> {
    let named =
        COMMANDS.iter().flat_map(|(name, takes, ..)| Takes::of(name, takes).options).filter(|(_, needs)| *needs).map(|(option, _)| option);
    ["-c", "-p", "-g", "-s"].into_iter().chain(named).collect()
}

/// The first line about a command, between two quotes.
fn short(about: &str) -> String {
    about.lines().next().unwrap_or_default().trim_end_matches('.').replace('\'', "'\\''")
}

fn filled(script: &str, table: &str) -> String {
    script.replace("VALUED", &valued().join(" | ")).replace("SPACED", &valued().join(" ")).replace("TABLE", table.trim_end())
}

/// What bash and zsh offer behind each command. They write a list in different ways.
fn table([open, close]: [char; 2], all: &str) -> String {
    let list = |words: &[&str]| format!("{open}{}{close}", words.join(" "));
    let mut out = format!("        '') answers={} flags={} files=yes ;;\n", list(&[all]), list(&alone()));
    for (name, takes, ..) in COMMANDS {
        let takes = Takes::of(name, takes);
        _ = write!(out, "        {name}) flags={}", list(&takes.flags()));
        if takes.has_command || !takes.words.is_empty() {
            _ = write!(out, " answers={}", if takes.has_command { list(&[all]) } else { list(&takes.words) });
        }
        out += if takes.has_path { " files=yes ;;\n" } else { " ;;\n" };
    }
    out + &format!("        -c | -p) files=yes ;;\n        -s) answers={} ;;\n", list(SIGNALS))
}

/// The commands for zsh, each with its explanation.
fn described() -> String {
    COMMANDS.iter().map(|(name, _, about, _)| format!("        '{name}:{}'", short(about))).collect::<Vec<_>>().join("\n")
}

fn fish() -> String {
    let mut out = String::new();
    let mut offer = |command: &str, what: &str| _ = writeln!(out, "complete -c jetgate -n '__jetgate_is \"{command}\"' {what}");
    offer("", "-F");
    for option in alone() {
        let letter = option.trim_start_matches('-');
        offer(
            "",
            &match letter {
                "c" | "p" => format!("-s {letter} -r -F"),
                "g" => "-s g -x".to_owned(),
                "s" => format!("-s s -x -a '{}'", SIGNALS.join(" ")),
                _ if letter.len() == 1 => format!("-s {letter}"),
                _ => format!("-l {letter}"),
            },
        );
    }
    COMMANDS.iter().for_each(|(name, _, about, _)| offer("", &format!("-a {name} -d '{}'", short(about))));
    for (name, takes, ..) in COMMANDS {
        let takes = Takes::of(name, takes);
        for option in takes.flags() {
            let needs = if takes.options.contains(&(option, true)) { " -x" } else { "" };
            let kind = if option.starts_with("--") { "-l" } else { "-s" };
            offer(name, &format!("{kind} {}{needs}", option.trim_start_matches('-')));
        }
        if takes.has_command || !takes.words.is_empty() {
            offer(name, &format!("-a '{}'", if takes.has_command { names() } else { takes.words }.join(" ")));
        }
        if takes.has_path {
            offer(name, "-F");
        }
    }
    out
}

const BASH: &str = r#"# Completion of jetgate for bash, as "jetgate completion bash" prints it.
_jetgate() {
    local cur=${COMP_WORDS[COMP_CWORD]} prev=${COMP_WORDS[COMP_CWORD - 1]} command='' answers='' flags='' files='' at
    for ((at = 1; at < COMP_CWORD; at++)); do
        case ${COMP_WORDS[at]} in
        VALUED) ((++at)) ;;
        -[tT]* | -q[tT]*) command=check && break ;;
        -h | --help) command=help && break ;;
        -*) ;;
        *) command=${COMP_WORDS[at]} && break ;;
        esac
    done
    case $prev in
        VALUED) command=$prev ;;
    esac
    case $command in
TABLE
    esac
    [[ $cur != -* ]] || answers=$flags files=''
    mapfile -t COMPREPLY < <(compgen -W "$answers" -- "$cur")
    # If nothing fits, bash itself looks for files, unless it is told not to.
    [[ $files ]] || compopt +o default
}
complete -o default -F _jetgate jetgate
"#;

const ZSH: &str = r#"#compdef jetgate
# Completion of jetgate for zsh, as "jetgate completion zsh" prints it.
_jetgate() {
    local prev=${words[CURRENT - 1]} command='' files='' at
    local -a names answers flags
    names=(
NAMES
    )
    for ((at = 2; at < CURRENT; at++)); do
        case ${words[at]} in
        VALUED) ((++at)) ;;
        -[tT]* | -q[tT]*) command=check && break ;;
        -h | --help) command=help && break ;;
        -*) ;;
        *) command=${words[at]} && break ;;
        esac
    done
    case $prev in
        VALUED) command=$prev ;;
    esac
    case $command in
TABLE
    esac
    if [[ $PREFIX == -* ]]; then
        compadd -a flags
    elif (($#answers)) && _describe answer answers; then
        return 0
    elif [[ -n $files ]]; then
        _files
    fi
}
# It lies in a folder of zsh, or a person has read it in.
if [[ ${funcstack[1]} == _jetgate ]]; then
    _jetgate "$@"
else
    compdef _jetgate jetgate
fi
"#;

const FISH: &str = r#"# Completion of jetgate for fish, as "jetgate completion fish" prints it.
function __jetgate_is --description 'Whether this command of jetgate stands on the line'
    set -l words (commandline -opc)
    set -e words[1]
    set -l command ''
    set -l is_value no
    for word in $words
        if test $is_value = yes
            set is_value no
        else if contains -- $word SPACED
            set is_value yes
        else if string match -rq -- '^-q*[tT]' $word
            set command check
            break
        else if contains -- $word -h --help
            set command help
            break
        else if not string match -q -- '-*' $word
            set command $word
            break
        end
    end
    test "$command" = "$argv[1]"
end
complete -c jetgate -f
TABLE
"#;

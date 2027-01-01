//! Turns the directives of rule files into rules that are ready to run.
use crate::{
    audit::{self, Audit, Parts},
    bits::Bits,
    body::xml,
    operator::Operator,
    pattern::Pattern,
    seclang::{self, Action, Directive, Error, Key, Place, Selector},
    secret::Secrets,
    source,
    template::{Names, Template, key_of},
    transform::{Transform, UnicodeMap},
    vars::{Var, VarSet},
};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    path::Path,
    sync::Arc,
};

pub const PHASES: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Off,
    /// Rules run and log, and nothing is refused.
    DetectionOnly,
    On,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Processor {
    UrlEncoded,
    Multipart,
    Json,
    Xml,
}

impl Processor {
    pub fn name(self) -> &'static str {
        match self {
            Self::UrlEncoded => "URLENCODED",
            Self::Multipart => "MULTIPART",
            Self::Json => "JSON",
            Self::Xml => "XML",
        }
    }
}

pub struct Settings {
    pub mode: Mode,
    /// A body that is not what its type says is one text, and no mistake. Of a file the rules see the beginning, and the texts in a call of GWT count
    /// one by one.
    pub reads_loosely: bool,
    pub request_body: bool,
    pub response_body: bool,
    /// How much of a body the rules see. 0 is no limit.
    pub request_limit: usize,
    /// The limit for everything in a request body that is not an uploaded file.
    pub request_limit_without_files: usize,
    /// Somebody has chosen the limit: it holds for all of a JSON document, as in ModSecurity, and not only for its texts.
    pub has_own_limit: bool,
    /// The same for a message of a WebSocket connection, which is judged between those of others.
    pub message_limit: usize,
    /// How many seconds a collection stays after its last change.
    pub collection_timeout: u64,
    pub refuse_long_request: bool,
    pub response_limit: usize,
    pub refuse_long_response: bool,
    pub response_types: Vec<String>,
    pub json_depth: usize,
    pub(crate) geo: Option<crate::geo::Geo>,
    limits: crate::pattern::Limits,
    pub(crate) paths: Vec<crate::body::path::Path>,
    pub xml_arguments: xml::Mode,
    pub upload_limit: Option<usize>,
    pub save_uploads: bool,
    pub keep_uploads: bool,
    pub upload_dir: std::path::PathBuf,
    pub upload_mode: u32,
    pub arguments: usize,
    pub separator: u8,
    pub unicode: Option<UnicodeMap>,
    pub web_app_id: String,
    pub audit: Audit,
    /// What no log shows.
    pub secrets: Secrets,
    /// The seconds that local time is ahead of UTC at a given second since 1970. The server knows the time zone.
    pub local_offset: fn(u64) -> i64,
}

impl Settings {
    /// Whether the rules read an answer with these lines `Content-Type`. Of several types a client takes the one it likes, so each one counts. An
    /// answer without a type that means something has the name `null`, and a name such as `+json` stands for all types that end like that.
    pub fn reads_response<'a>(&self, lines: impl Iterator<Item = &'a [u8]>) -> bool {
        const NO_TYPE: [&[u8]; 3] = [b"*/*", b"unknown/unknown", b"application/unknown"];
        let is_read = |kind: &[u8]| {
            self.response_types.iter().map(String::as_bytes).any(|wanted| match kind.len().checked_sub(wanted.len()) {
                Some(start) if start == 0 || wanted.starts_with(b"+") => kind[start..].eq_ignore_ascii_case(wanted),
                _ => false,
            })
        };
        let kinds = lines.flat_map(|line| line.split(|byte| *byte == b',')).map(crate::engine::media_type);
        let mut has_type = false;
        let mut named = kinds.filter(|kind| kind.contains(&b'/') && !NO_TYPE.iter().any(|none| none.eq_ignore_ascii_case(kind)));
        let is_named = named.any(|kind| {
            has_type = true;
            is_read(kind)
        });
        is_named || !has_type && is_read(b"null")
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: Mode::Off,
            reads_loosely: false,
            // Like ModSecurity 3: a rule file that says nothing about bodies must not leave them unread.
            request_body: true,
            response_body: false,
            request_limit: 128 << 20,
            request_limit_without_files: 1 << 20,
            has_own_limit: false,
            message_limit: 1 << 20,
            collection_timeout: 3600,
            refuse_long_request: true,
            response_limit: 512 << 10,
            refuse_long_response: true,
            response_types: vec!["text/plain".into(), "text/html".into()],
            json_depth: 512,
            geo: None,
            limits: Default::default(),
            paths: Vec::new(),
            xml_arguments: xml::Mode::Off,
            upload_limit: None,
            save_uploads: false,
            keep_uploads: false,
            upload_dir: std::env::temp_dir(),
            upload_mode: 0o600,
            arguments: 1000,
            separator: b'&',
            unicode: None,
            web_app_id: String::new(),
            audit: Audit::default(),
            secrets: Secrets::default(),
            local_offset: |_| 0,
        }
    }
}

pub enum Pick {
    /// Compared without regard to case.
    Exact(Box<[u8]>),
    Slot(u16),
    Pattern(Pattern),
    /// A pattern on the names of a store, with the slots it matches.
    Slots(Pattern, Vec<u16>),
}

pub struct Target {
    pub var: Var,
    pub count: bool,
    pub pick: Option<Pick>,
}

pub enum Name {
    Slot(u16),
    Template(Template),
}

pub enum Change {
    Unset,
    Number(i64),
    Set(Template),
    Add(Template),
    Subtract(Template),
}

pub struct SetVar {
    pub store: Var,
    pub name: Name,
    pub change: Change,
}

/// What a rule does with a collection that outlives the request.
pub enum Remember {
    /// `initcol`, `setsid`, `setuid` and `setrsc` take up what is known under a key.
    Open(Var, Template),
    /// `expirevar` lets a variable go after so many seconds.
    Expire(Var, Name, Template),
    /// `deprecatevar` takes something off a number in every period of so many seconds.
    Decay(Var, Name, i64, std::num::NonZeroU64),
}

impl Remember {
    /// The texts that depend on the request.
    pub(crate) fn texts(&self) -> impl Iterator<Item = &Template> {
        let (name, text) = match self {
            Self::Open(_, key) => (None, Some(key)),
            Self::Expire(_, name, seconds) => (Some(name), Some(seconds)),
            Self::Decay(_, name, ..) => (Some(name), None),
        };
        let name = name.and_then(|n| if let Name::Template(t) = n { Some(t) } else { None });
        name.into_iter().chain(text)
    }
}

pub enum Control {
    Mode(Mode),
    Processor(Processor),
    XmlArguments(xml::Mode),
    ForceRequestBody,
    RequestBody(bool),
    ResponseBody(bool),
    Audit(audit::Engine),
    /// The parts of a record that stay, and those that are added.
    AuditParts((Parts, Parts)),
    /// Turns off the rules of a set, given by its index in `Program::sets`.
    Remove(usize),
    /// Hides targets from the rules of a set.
    RemoveTargets(usize, Vec<Target>),
    /// Hides the value that has just matched from the rules of a set, and no other one of the same name.
    RemoveValue(usize),
}

/// One `SecRule`. A chain is several of them.
pub struct Link {
    pub targets: Vec<Target>,
    pub hidden: Vec<Target>,
    pub pipeline: Vec<Transform>,
    /// Run the operator after every transformation, not only after the last.
    pub every_step: bool,
    pub operator: Operator,
    pub negated: bool,
    pub capture: bool,
    pub sets: Vec<SetVar>,
    /// Each with the number of `sets` that come before it.
    pub remembers: Vec<(usize, Remember)>,
    pub controls: Vec<Control>,
    pub(crate) exec: Vec<crate::script::Script>,
    /// The operator and its parameter for the audit log, if there is one.
    pub said: Option<(String, Template)>,
}

pub enum Outcome {
    Pass,
    Deny(u16),
    Drop,
    Redirect(u16, Template),
    /// Skips what is left of this phase, of the request, or of everything but logging.
    AllowPhase,
    AllowRequest,
    Allow,
}

pub struct Rule {
    pub id: u32,
    pub links: Vec<Link>,
    pub outcome: Outcome,
    pub log: bool,
    /// A match goes into the audit log. Never set while nothing turns that log on.
    pub audit: bool,
    pub severity: Option<u8>,
    pub message: Template,
    pub data: Template,
    pub tags: Vec<String>,
    pub version: String,
    pub revision: String,
    pub place: Place,
    /// The rule to go on with after a match.
    pub next: usize,
    /// Whether a link looks at what earlier links matched.
    pub looks_back: bool,
}

pub struct Program {
    /// The rules of phase 1, then those of phase 2, and so on.
    pub rules: Vec<Rule>,
    /// Phase `p` has the rules from `starts[p - 1]` to `starts[p]`.
    pub starts: [usize; PHASES + 1],
    pub sets: Vec<Bits>,
    pub names: Names,
    pub settings: Settings,
    /// Everything a rule or a message reads.
    pub used: VarSet,
    /// Somebody has written rules of their own for what comes in a body, so all of it is shown as it came. For the rules of OWASP it is
    /// enough to see the beginning of a file, and a value once.
    pub reads_all: bool,
    /// What was accepted and has no effect here, with the reason.
    pub notes: Vec<String>,
    /// What lines of the administrator name and nothing here has.
    pub strays: Vec<Stray>,
}

/// Something that lines of the administrator name and no rule of this program has. The lines were probably written for other rules.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stray {
    /// The number of a rule in an exception.
    Rule(u32),
    /// A variable without `tx.` that is set and never read, or read and never set.
    Variable(String),
    Tag(String),
    Message(String),
}

impl fmt::Display for Stray {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Rule(number) => write!(f, "{number}"),
            Self::Variable(name) => write!(f, "tx.{name}"),
            Self::Tag(text) => write!(f, "the tag \"{text}\""),
            Self::Message(text) => write!(f, "the message \"{text}\""),
        }
    }
}

impl Rule {
    /// Whether it comes from us or from OWASP, and not from the administrator.
    fn is_of_owasp(&self) -> bool {
        self.version.starts_with("OWASP_CRS/")
            || source::is_built_in(&self.place.file)
            || source::is_ours(&self.place.file) && (200_000..300_000).contains(&self.id)
    }

    /// Whether it sets a limit for the length or the number of values, which a rule of OWASP then looks after.
    fn sets_limit(&self, names: &Names) -> bool {
        let limits = ["arg_length", "arg_name_length", "total_arg_length", "max_num_args"].map(|name| names.find(Var::Tx, name.as_bytes()));
        let mut sets = self.links.iter().flat_map(|link| &link.sets);
        sets.any(|set| matches!(set.name, Name::Slot(slot) if set.store == Var::Tx && limits.contains(&Some(slot))))
    }
}

impl Program {
    /// Whether rules want to know visitors again. If not, they need no memory.
    pub fn remembers(&self) -> bool {
        let mut links = self.rules.iter().flat_map(|r| &r.links);
        links.any(|l| l.remembers.iter().any(|(_, r)| matches!(r, Remember::Open(..))))
    }
}

/// Reads and compiles a rule file. All errors are returned together.
pub fn load(path: &Path) -> Result<Program, Vec<Error>> {
    let (mut directives, mut errors) = (Vec::new(), Vec::new());
    seclang::read(path, &mut directives, &mut errors);
    let program = compile(directives, &mut errors);
    if errors.is_empty() { Ok(program) } else { Err(errors) }
}

/// The same for rules that come from somebody else, which only judge requests: they start no program, name no file outside of their folder
/// and change no setting of the server. `path` is a file of our own that includes them.
pub fn load_foreign(path: &Path) -> Result<Program, Vec<Error>> {
    let (mut directives, mut errors) = (Vec::new(), Vec::new());
    seclang::read(path, &mut directives, &mut errors);
    let foreign = directives.iter().filter(|directive| *directive.place.file != *path);
    errors.extend(foreign.filter_map(|directive| {
        let message = goes_too_far(directive, path.parent()?)?;
        Some(Error { place: directive.place.clone(), message })
    }));
    // What is not allowed is not compiled either, because that already opens files.
    if !errors.is_empty() {
        return Err(errors);
    }
    let program = compile(directives, &mut errors);
    if errors.is_empty() { Ok(program) } else { Err(errors) }
}

/// What rules of somebody else may not do, if this line does it.
fn goes_too_far(directive: &Directive, folder: &Path) -> Option<String> {
    let name = directive.name.to_ascii_lowercase();
    let is_inside = directive.place.file.parent().is_some_and(|parent| parent == folder || parent == folder.join("rules"));
    let is_rule = matches!(&name[..], "secrule" | "secaction");
    let is_harmless = is_rule
        || matches!(&name[..], "secmarker" | "seccomponentsignature" | "secdefaultaction" | "seccollectiontimeout")
        || name.starts_with("secruleremoveby")
        || name.starts_with("secruleupdate");
    if !is_inside || !is_harmless {
        return Some(format!("{} is not allowed in rules that come from somebody else", directive.name));
    }
    let actions = directive.args.last().map(|text| seclang::actions(text));
    if let Some(Ok(actions)) = actions
        && actions.iter().any(|action| action.name == "exec")
    {
        return Some("exec is an action that is not allowed in rules that come from somebody else".to_owned());
    }
    let operator =
        directive.args.get(1).filter(|_| name == "secrule")?.trim_start().trim_start_matches('!').trim_start().strip_prefix('@')?;
    let (operator, value) = operator.split_once(char::is_whitespace).unwrap_or((operator, ""));
    let is_own_file = || value.split_ascii_whitespace().all(|file| !file.contains('/') && file.ends_with(".data"));
    let is_fine = match &operator.to_ascii_lowercase()[..] {
        "inspectfile" | "fuzzyhash" | "validatedtd" | "validateschema" | "detectattack" => false,
        "pmf" | "pmfromfile" | "ipmatchf" | "ipmatchfromfile" => is_own_file(),
        _ => true,
    };
    (!is_fine).then(|| format!("@{operator} {value} is not allowed in rules that come from somebody else"))
}

/// Compiles rules given as text. `path` names the text in messages and anchors relative paths.
pub fn load_text(text: &str, path: &Path) -> Result<Program, Vec<Error>> {
    let (mut directives, mut errors) = (Vec::new(), Vec::new());
    seclang::parse(text, &path.into(), &mut directives, &mut errors);
    let program = compile(directives, &mut errors);
    if errors.is_empty() { Ok(program) } else { Err(errors) }
}

struct RawLink {
    place: Place,
    /// Targets and operator. A `SecAction` has none.
    test: Option<(Vec<Selector>, String)>,
    actions: Vec<Action>,
    script: Option<String>,
}

impl RawLink {
    fn action(&self, name: &str) -> Option<&str> {
        self.actions.iter().rev().find(|a| a.name == name).map(|a| &a.value[..])
    }
}

struct RawRule {
    links: Vec<RawLink>,
    phase: usize,
    id: u32,
    defaults: Arc<Vec<Action>>,
}

impl RawRule {
    fn tags(&self) -> impl Iterator<Item = &str> {
        self.links[0].actions.iter().filter(|a| a.name == "tag").map(|a| &a.value[..])
    }

    /// The names in `TX` that this rule sets, and those that it reads.
    fn variables(&self) -> [HashSet<String>; 2] {
        let mut names = [HashSet::new(), HashSet::new()];
        for link in &self.links {
            let (targets, operator) = link.test.as_ref().map_or((&[][..], ""), |(targets, operator)| (targets, operator));
            for target in targets.iter().filter(|target| target.name.eq_ignore_ascii_case("tx")) {
                if let Some(Key::Exact(name)) = &target.key {
                    names[1].insert(name.to_ascii_lowercase());
                }
            }
            for action in link.actions.iter().filter(|action| action.name == "setvar") {
                let name = action.value.trim_start_matches('!').split('=').next().unwrap_or_default().trim().to_ascii_lowercase();
                names[0].extend(name.strip_prefix("tx.").filter(|name| !name.contains('%')).map(str::to_owned));
            }
            for text in link.actions.iter().map(|action| &action.value[..]).chain([operator]) {
                let text = text.to_ascii_lowercase();
                names[1].extend(text.split("%{tx.").skip(1).filter_map(|rest| rest.split_once('}')).map(|(name, _)| name.to_owned()));
            }
        }
        // The captures of a pattern have a digit for a name, and the reader of forms sets the other one.
        names.map(|names| names.into_iter().filter(|name| name.len() > 1 && name != "msc_multipart_filename_mismatch").collect())
    }
}

enum Item {
    Rule(RawRule),
    Marker(String),
}

/// Which rules an exclusion is about.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
enum Which {
    Ids(Vec<(u32, u32)>),
    Tag(String),
    Message(String),
}

impl Which {
    /// What of this no rule has, if `hits` is the number of the rules it is about.
    fn strays<'a>(&self, rules: impl Iterator<Item = &'a RawRule> + Clone) -> Vec<Stray> {
        let mut has_rule = false;
        if self.select(rules.clone(), |_| has_rule = true).is_err() {
            return Vec::new();
        }
        match self {
            Self::Ids(ranges) => {
                let is_stray = |range: &&(u32, u32)| !rules.clone().any(|rule| (range.0..=range.1).contains(&rule.id));
                ranges.iter().filter(is_stray).map(|range| Stray::Rule(range.0)).collect()
            }
            _ if has_rule => Vec::new(),
            Self::Tag(text) => vec![Stray::Tag(text.clone())],
            Self::Message(text) => vec![Stray::Message(text.clone())],
        }
    }

    fn ids(text: &str) -> Result<Self, String> {
        let bad = |_| format!("{text:?} is not a rule id or a range");
        text.split([',', ' '])
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (lo, hi) = p.split_once('-').unwrap_or((p, p));
                Ok((lo.trim().parse().map_err(bad)?, hi.trim().parse().map_err(bad)?))
            })
            .collect::<Result<_, _>>()
            .map(Self::Ids)
    }

    /// Calls `each` with the index of every rule this is about.
    fn select<'a>(&self, rules: impl Iterator<Item = &'a RawRule>, mut each: impl FnMut(usize)) -> Result<(), String> {
        let regex = match self {
            Self::Ids(_) => None,
            Self::Tag(p) | Self::Message(p) => Some(Pattern::new(p)?),
        };
        let found = |s: &str| regex.as_ref().is_some_and(|r| r.is_match(s.as_bytes()));
        for (i, r) in rules.enumerate() {
            let hit = match self {
                Self::Ids(ranges) => ranges.iter().any(|(lo, hi)| (*lo..=*hi).contains(&r.id)),
                Self::Tag(_) => r.tags().any(found),
                Self::Message(_) => r.links[0].action("msg").is_some_and(found),
            };
            if hit {
                each(i);
            }
        }
        Ok(())
    }
}

enum Update {
    Remove(Which),
    Targets(Which, Vec<Selector>, Option<Vec<Selector>>),
    Actions(Which, Vec<Action>),
}

#[derive(Default)]
struct Reader {
    items: Vec<Item>,
    updates: Vec<(Place, Update)>,
    defaults: [Arc<Vec<Action>>; PHASES],
    settings: Settings,
    notes: Vec<String>,
    strays: Vec<Stray>,
    /// The last rule ends with `chain` and waits for its next link.
    open: bool,
    warn_remote: bool,
    remote_depth: usize,
}

fn xml_arguments(value: &str) -> Result<xml::Mode, String> {
    match value.to_ascii_lowercase().as_str() {
        "on" => Ok(xml::Mode::On),
        "off" => Ok(xml::Mode::Off),
        "onlyargs" => Ok(xml::Mode::OnlyArgs),
        _ => Err(format!("{value:?} is not On, Off or OnlyArgs")),
    }
}

fn on_off(value: &str) -> Result<bool, String> {
    match &value.to_ascii_lowercase()[..] {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(format!("{value:?} is neither On nor Off")),
    }
}

fn mode(value: &str) -> Result<Mode, String> {
    match &value.to_ascii_lowercase()[..] {
        "on" => Ok(Mode::On),
        "off" => Ok(Mode::Off),
        "detectiononly" => Ok(Mode::DetectionOnly),
        _ => Err(format!("{value:?} is not On, Off or DetectionOnly")),
    }
}

fn size(value: &str) -> Result<usize, String> {
    value.parse().map_err(|_| format!("{value:?} is not a number"))
}

/// Reads the permissions of a file. `None` stands for those that jetgate chooses.
fn permissions(value: &str) -> Result<Option<u32>, String> {
    if value.eq_ignore_ascii_case("default") {
        return Ok(None);
    }
    let mode = u32::from_str_radix(value, 8).ok().filter(|m| *m <= 0o7777);
    mode.map(Some).ok_or_else(|| format!("{value:?} is not a set of permissions, such as 0640"))
}

fn phase(value: &str) -> Result<usize, String> {
    match &value.to_ascii_lowercase()[..] {
        "1" => Ok(1),
        "2" | "request" => Ok(2),
        "3" => Ok(3),
        "4" | "response" => Ok(4),
        "5" | "logging" => Ok(5),
        _ => Err(format!("{value:?} is not a phase")),
    }
}

impl Reader {
    fn directive(&mut self, d: Directive) -> Result<(), String> {
        let name = d.name.to_ascii_lowercase();
        let most = match &name[..] {
            "secrule" | "secruleupdatetargetbyid" | "secruleupdatetargetbytag" | "secruleupdatetargetbymsg" => 3,
            "secremoterules" | "secrulescript" | "secunicodemapfile" | "secruleupdateactionbyid" => 2,
            "secruleremovebyid" | "secresponsebodymimetype" => usize::MAX,
            _ => 1,
        };
        let too_many = (d.args.len() > most).then(|| format!("{} has too many values", d.name));
        let result = self.apply(&name, d);
        match too_many {
            // A quote inside the operator that is not escaped says more than what it leads to.
            Some(message) if result.is_ok() || name == "secrule" => Err(message),
            _ => result,
        }
    }

    fn apply(&mut self, name: &str, d: Directive) -> Result<(), String> {
        let arg = |i: usize| d.args.get(i).map(|s| &s[..]).ok_or_else(|| format!("{} needs more values", d.name));
        if self.open && name != "secrule" {
            return Err("the rule before this one ends with chain, so a SecRule must follow".into());
        }
        let limit_action = |v: &str| match &v.to_ascii_lowercase()[..] {
            "reject" => Ok(true),
            "processpartial" => Ok(false),
            _ => Err(format!("{v:?} is not Reject or ProcessPartial")),
        };
        let update = match name {
            "secrule" => {
                let actions = seclang::actions(d.args.get(2).map_or("", |a| a))?;
                return self.rule(Some((seclang::selectors(arg(0)?)?, arg(1)?.to_owned())), actions, d.place, None);
            }
            "secaction" => return self.rule(None, seclang::actions(arg(0)?)?, d.place, None),
            "secrulescript" => {
                let script = arg(0)?.to_owned();
                return self.rule(None, seclang::actions(arg(1)?)?, d.place, Some(script));
            }
            "secremoterulesfailaction" => {
                self.warn_remote = match &arg(0)?.to_ascii_lowercase()[..] {
                    "warn" => true,
                    "abort" => false,
                    _ => return Err("use SecRemoteRulesFailAction Abort or Warn".into()),
                };
                return Ok(());
            }
            "secremoterules" => {
                if self.remote_depth >= 16 {
                    return Err("remote rules are nested too deep".into());
                }
                let path = source::mirror(&d.place.file, arg(1)?)?;
                let data = match source::read(&path) {
                    Ok(data) => data,
                    Err(e) => {
                        let error = format!("{}: {e}. Place a reviewed copy at this path before loading remote rules", path.display());
                        if !self.warn_remote {
                            return Err(error);
                        }
                        self.notes.push(error);
                        return Ok(());
                    }
                };
                let mut rules = Vec::new();
                let mut errors = Vec::new();
                seclang::parse(
                    std::str::from_utf8(&data).map_err(|_| "store remote rules as UTF-8")?,
                    &path.into(),
                    &mut rules,
                    &mut errors,
                );
                if let Some(e) = errors.first() {
                    return Err(e.to_string());
                }
                self.remote_depth += 1;
                let result = rules.into_iter().try_for_each(|d| self.directive(d));
                self.remote_depth -= 1;
                return result;
            }
            "secmarker" => {
                self.items.push(Item::Marker(arg(0)?.trim_matches('\'').to_owned()));
                return Ok(());
            }
            "secdefaultaction" => {
                let actions = seclang::actions(arg(0)?)?;
                let p = actions.iter().rev().find(|a| a.name == "phase").map_or(Ok(2), |a| phase(&a.value))?;
                if let Some(a) = actions.iter().find(|a| matches!(&a.name[..], "id" | "chain" | "skip" | "skipafter")) {
                    return Err(format!("SecDefaultAction cannot have {}", a.name));
                }
                if !actions.iter().any(|a| matches!(&a.name[..], "pass" | "deny" | "drop" | "redirect" | "allow")) {
                    return Err("SecDefaultAction needs pass, deny, drop, redirect or allow".into());
                }
                if !self.defaults[p - 1].is_empty() {
                    return Err(format!("SecDefaultAction already sets phase {p}. Combine its actions on one line"));
                }
                self.defaults[p - 1] = Arc::new(actions);
                return Ok(());
            }
            "secruleremovebyid" => Update::Remove(Which::ids(&d.args.join(","))?),
            "secruleremovebytag" => Update::Remove(Which::Tag(arg(0)?.into())),
            "secruleremovebymsg" => Update::Remove(Which::Message(arg(0)?.into())),
            "secruleupdatetargetbyid" | "secruleupdatetargetbytag" | "secruleupdatetargetbymsg" => {
                let which = match &name[21..] {
                    "id" => Which::ids(arg(0)?)?,
                    "tag" => Which::Tag(arg(0)?.into()),
                    _ => Which::Message(arg(0)?.into()),
                };
                let replaced = d.args.get(2).map(|t| seclang::selectors(t)).transpose()?;
                Update::Targets(which, seclang::selectors(arg(1)?)?, replaced)
            }
            "secruleupdateactionbyid" => Update::Actions(Which::ids(arg(0)?)?, seclang::actions(arg(1)?)?),
            _ => {
                let s = &mut self.settings;
                match name {
                    "secruleengine" => s.mode = mode(arg(0)?)?,
                    "secreadbodyloosely" => s.reads_loosely = on_off(arg(0)?)?,
                    "secrequestbodyaccess" => s.request_body = on_off(arg(0)?)?,
                    "secresponsebodyaccess" => s.response_body = on_off(arg(0)?)?,
                    "secrequestbodylimit" => s.request_limit = size(arg(0)?)?,
                    "secrequestbodynofileslimit" => {
                        s.request_limit_without_files = size(arg(0)?)?;
                        if !source::is_built_in(&d.place.file) {
                            s.message_limit = s.request_limit_without_files;
                            s.has_own_limit = true;
                        }
                    }
                    "secrequestbodylimitaction" => s.refuse_long_request = limit_action(arg(0)?)?,
                    "secresponsebodylimit" => s.response_limit = size(arg(0)?)?,
                    "secresponsebodylimitaction" => s.refuse_long_response = limit_action(arg(0)?)?,
                    "secresponsebodymimetype" => s.response_types = d.args.iter().map(|t| t.to_ascii_lowercase()).collect(),
                    "secresponsebodymimetypesclear" => s.response_types.clear(),
                    "secrequestbodyjsondepthlimit" => s.json_depth = size(arg(0)?)?,
                    "secparsexmlintoargs" => s.xml_arguments = xml_arguments(arg(0)?)?,
                    "secxmlexternalentity" => {
                        if on_off(arg(0)?)? {
                            self.notes.push(
                                "SecXMLExternalEntity On: external entities stay disabled. Use a local schema or DTD for validation".into(),
                            );
                        }
                    }
                    "secargumentslimit" => s.arguments = size(arg(0)?)?,
                    "secargumentseparator" => match arg(0)?.as_bytes() {
                        [b] => s.separator = *b,
                        _ => return Err("SecArgumentSeparator needs one character".into()),
                    },
                    "secgeolookupdb" => {
                        let path = seclang::resolve(&d.place.file, arg(0)?);
                        let data = source::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                        s.geo = Some(crate::geo::Geo::new(data)?);
                    }
                    "secwebappid" => s.web_app_id = arg(0)?.to_owned(),
                    "secunicodemapfile" => {
                        let path = seclang::resolve(&d.place.file, arg(0)?);
                        let text = source::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                        let map = UnicodeMap::parse(&String::from_utf8_lossy(&text), arg(1)?);
                        s.unicode = Some(map.ok_or_else(|| format!("{} has no code page {}", path.display(), d.args[1]))?);
                    }
                    "seccookieformat" if arg(0)? != "0" => return Err("only SecCookieFormat 0 is supported".into()),
                    "seccookieformat" => {}
                    "secpcrematchlimit" | "secpcrematchlimitrecursion" => {
                        let n = arg(0)?.parse::<u32>().map_err(|_| format!("{} needs a number, such as 10000", d.name))?;
                        if name == "secpcrematchlimit" {
                            s.limits.steps = Some(n);
                        } else {
                            s.limits.depth = Some(n);
                        }
                    }
                    "seccollectiontimeout" => {
                        let seconds = arg(0)?.parse().map_err(|_| "SecCollectionTimeout needs a number of seconds, such as 3600")?;
                        s.collection_timeout = seconds;
                    }
                    "secauditengine" => s.audit.engine = audit::Engine::parse(arg(0)?)?,
                    "secauditlogparts" => s.audit.parts = s.audit.parts.edited(Parts::edit(arg(0)?)?),
                    "secauditlogrelevantstatus" => s.audit.relevant = Some(Pattern::selector(arg(0)?)?),
                    "secauditlogtype" => {
                        s.audit.kind = audit::Kind::parse(arg(0)?)?;
                        if s.audit.kind == audit::Kind::Https {
                            self.notes.push(format!("{} HTTPS: records only go to files, so there is no audit log", d.name));
                        }
                    }
                    "secauditlogformat" => {
                        s.audit.is_json = match &arg(0)?.to_ascii_lowercase()[..] {
                            "json" => true,
                            "native" => false,
                            _ => return Err(format!("{:?} is not JSON or Native", d.args[0])),
                        }
                    }
                    "secauditlog" => s.audit.file = Some(arg(0)?.to_owned()),
                    "secauditlog2" => s.audit.second = Some(arg(0)?.to_owned()),
                    "secauditlogprefix" => {
                        let prefix = arg(0)?;
                        if prefix.len() > 128 || prefix.chars().any(char::is_control) {
                            return Err("Use a SecAuditLogPrefix of up to 128 bytes without control characters".into());
                        }
                        s.audit.prefix = prefix.to_owned();
                    }
                    "secauditlogstoragedir" => s.audit.folder = Some(arg(0)?.to_owned()),
                    "secauditlogfilemode" => s.audit.file_mode = permissions(arg(0)?)?.unwrap_or(Audit::default().file_mode),
                    "secauditlogdirmode" => s.audit.folder_mode = permissions(arg(0)?)?.unwrap_or(Audit::default().folder_mode),
                    "seccomponentsignature" => s.audit.components.push(arg(0)?.to_owned()),
                    "secuploadfilelimit" => s.upload_limit = Some(size(arg(0)?)?),
                    "secuploaddir" => s.upload_dir = arg(0)?.into(),
                    "secuploadkeepfiles" => s.keep_uploads = on_off(arg(0)?)?,
                    "sectmpsaveuploadedfiles" => s.save_uploads = on_off(arg(0)?)?,
                    "secuploadfilemode" => {
                        let mode = permissions(arg(0)?)?.unwrap_or(0o600);
                        if mode & !0o660 != 0 {
                            return Err("Use 0600 or 0640 for uploads. Only the owner and group may read or write them".into());
                        }
                        s.upload_mode = mode;
                    }
                    "secstatusengine"
                    | "sectmpdir"
                    | "secdatadir"
                    | "secrequestbodyinmemorylimit"
                    | "secserversignature"
                    | "secsensorid"
                    | "secdebuglog"
                    | "secdebugloglevel" => {
                        self.notes.push(format!("{}: the server decides this, not the rules", d.name));
                    }
                    _ => return Err(format!("{} is not supported", d.name)),
                }
                return Ok(());
            }
        };
        self.updates.push((d.place, update));
        Ok(())
    }

    fn rule(
        &mut self,
        test: Option<(Vec<Selector>, String)>,
        actions: Vec<Action>,
        place: Place,
        script: Option<String>,
    ) -> Result<(), String> {
        let link = RawLink { place, test, actions, script };
        let continues = std::mem::replace(&mut self.open, link.action("chain").is_some());
        if continues && let Some(Item::Rule(r)) = self.items.last_mut() {
            for a in &link.actions {
                match &a.name[..] {
                    "pass" | "deny" | "block" | "drop" | "redirect" | "allow" | "skip" | "skipafter" => {
                        return Err(format!("{} has to be in the first rule of a chain", a.name));
                    }
                    "phase" if phase(&a.value)? != r.phase => return Err("a chain runs in the phase of its first rule".into()),
                    // Said once more, as some files of the OWASP project do.
                    name if r.links[0].action(name) == Some(&a.value) => {}
                    "msg" | "logdata" | "severity" | "ver" | "tag" | "log" | "nolog" | "auditlog" | "noauditlog" => {
                        self.notes
                            .push(format!("rule {}: {} has no effect here, only the first rule of a chain says what to log", r.id, a.name));
                    }
                    _ => {}
                }
            }
            r.links.push(link);
            return Ok(());
        }
        let phase = link.action("phase").map_or(Ok(2), phase)?;
        let id = match link.action("id") {
            Some(id) => id.parse().map_err(|_| format!("{id:?} is not a rule id"))?,
            None if link.test.is_none() => u32::MAX - self.items.len() as u32,
            None => return Err("a rule needs an id".into()),
        };
        self.items.push(Item::Rule(RawRule { links: vec![link], phase, id, defaults: self.defaults[phase - 1].clone() }));
        Ok(())
    }

    fn rules(&mut self) -> impl Iterator<Item = &mut RawRule> {
        self.items.iter_mut().filter_map(|i| if let Item::Rule(r) = i { Some(r) } else { None })
    }

    fn update(&mut self, place: &Place, update: Update) -> Result<(), String> {
        let (Update::Remove(which) | Update::Targets(which, ..) | Update::Actions(which, _)) = &update;
        let mut hit = Vec::new();
        which.select(self.rules().map(|r| &*r), |i| hit.push(i))?;
        if hit.is_empty() && source::is_of_administrator(&place.file) {
            let rules = self.items.iter().filter_map(|i| if let Item::Rule(r) = i { Some(r) } else { None });
            let strays = which.strays(rules);
            self.strays.extend(strays);
        }
        let mut index = 0..;
        if let Update::Remove(_) = update {
            self.items.retain(|i| matches!(i, Item::Marker(_)) || !index.next().is_some_and(|i| hit.binary_search(&i).is_ok()));
            return Ok(());
        }
        for (_, r) in self.rules().enumerate().filter(|(i, _)| hit.binary_search(i).is_ok()) {
            match &update {
                Update::Targets(_, add, replaced) => {
                    let Some((targets, _)) = &mut r.links[0].test else { continue };
                    if let Some(old) = replaced {
                        targets.retain(|t| !old.contains(t));
                    }
                    targets.extend(add.iter().cloned());
                }
                Update::Actions(_, add) => {
                    r.links[0].actions.extend(add.iter().map(|a| Action { name: a.name.clone(), value: a.value.clone() }))
                }
                Update::Remove(_) => {}
            }
        }
        Ok(())
    }
}

/// Compiles directives. Problems are added to `errors`, and the program is only fit to run when there are none.
pub fn compile(directives: Vec<Directive>, errors: &mut Vec<Error>) -> Program {
    let mut reader = Reader::default();
    for d in directives {
        let place = d.place.clone();
        if let Err(message) = reader.directive(d) {
            errors.push(Error { place, message });
        }
    }
    if reader.open
        && let Some(Item::Rule(r)) = reader.items.last()
    {
        let place = r.links[r.links.len() - 1].place.clone();
        errors.push(Error { place, message: "the rule ends with chain, and no rule follows".into() });
    }
    for (place, update) in std::mem::take(&mut reader.updates) {
        if let Err(message) = reader.update(&place, update) {
            errors.push(Error { place, message });
        }
    }
    let Reader { items, mut settings, mut notes, mut strays, .. } = reader;
    if settings.mode == Mode::Off {
        notes.push("SecRuleEngine is Off or missing, so no rule runs. Write \"SecRuleEngine On\" into the file".into());
    }
    let turns_on = |a: &Action| {
        let value = a.value.split_once('=').filter(|(name, _)| a.name == "ctl" && name.trim().eq_ignore_ascii_case("auditengine"));
        value.is_some_and(|(_, v)| !v.eq_ignore_ascii_case("off"))
    };
    let has_audit = settings.audit.engine != audit::Engine::Off
        || items.iter().any(|i| matches!(i, Item::Rule(r) if r.links.iter().flat_map(|l| &l.actions).any(turns_on)));
    settings.audit.is_possible = has_audit;
    if has_audit {
        notes.extend(settings.audit.trouble());
    }
    let mut b = Builder {
        has_audit,
        names: Names::default(),
        used: VarSet::default(),
        sets: Vec::new(),
        known: HashMap::new(),
        patterns: HashMap::new(),
        paths: Vec::new(),
        namespaces: Vec::new(),
        secrets: Secrets::default(),
        notes,
    };
    b.names.limits = settings.limits;
    let mut starts = [0; PHASES + 1];
    let mut order = Vec::new();
    for (p, start) in starts.iter_mut().enumerate() {
        order.extend(items.iter().enumerate().filter_map(|(at, i)| match i {
            Item::Rule(r) if r.phase == p => Some((at, r)),
            _ => None,
        }));
        *start = order.len();
    }
    let raw: Vec<&RawRule> = order.iter().map(|o| o.1).collect();
    let (own, theirs): (Vec<&RawRule>, Vec<_>) = raw.iter().partition(|r| source::is_of_administrator(&r.links[0].place.file));
    for action in own.iter().flat_map(|r| &r.links).flat_map(|link| &link.actions).filter(|action| action.name == "ctl") {
        let (name, value) = action.value.split_once('=').unwrap_or_default();
        let text = value.split(';').next().unwrap_or_default();
        let which = match &name.trim().to_ascii_lowercase()[..] {
            "ruleremovebyid" | "ruleremovetargetbyid" => Which::ids(text).ok(),
            "ruleremovebytag" | "ruleremovetargetbytag" => Some(Which::Tag(text.into())),
            "ruleremovebymsg" | "ruleremovetargetbymsg" => Some(Which::Message(text.into())),
            _ => None,
        };
        strays.extend(which.into_iter().flat_map(|which| which.strays(raw.iter().copied())));
    }
    if !own.is_empty() {
        let known: HashSet<String> = theirs.iter().flat_map(|rule| rule.variables()).flatten().collect();
        let mut all = [HashSet::new(), HashSet::new()];
        for names in own.iter().map(|rule| rule.variables()) {
            all.iter_mut().zip(names).for_each(|(all, names)| all.extend(names));
        }
        strays.extend(all[0].symmetric_difference(&all[1]).filter(|name| !known.contains(*name)).cloned().map(Stray::Variable));
    }
    strays.sort_unstable();
    strays.dedup();
    let mut seen = HashMap::new();
    let arguments = VarSet::of(&[Var::Args, Var::ArgsNames, Var::ArgsPost, Var::ArgsPostNames, Var::ArgsCombinedSize]);
    let mut reads_all = false;
    let mut rules = Vec::new();
    for (index, (at, r)) in order.iter().enumerate() {
        if let Some(other) = seen.insert(r.id, &r.links[0].place) {
            errors.push(Error { place: r.links[0].place.clone(), message: format!("rule {} is already defined at {other}", r.id) });
        }
        // The first rule of this phase after the marker, or the end of the phase.
        let after = |name: &str| {
            let marker = items[*at..].iter().position(|i| matches!(i, Item::Marker(m) if m == name)).map(|n| at + n);
            let end = starts[r.phase];
            marker.map_or(end, |m| order[index..end].iter().position(|(at, _)| *at > m).map_or(end, |n| index + n))
        };
        let before = (std::mem::take(&mut b.used), std::mem::take(&mut b.names.used));
        let rule = b.rule(r, index, starts[r.phase], &raw, &after);
        let reads = b.used.union(b.names.used);
        (b.used, b.names.used) = (before.0.union(reads), before.1);
        match rule {
            Ok(rule) => {
                reads_all |= reads.meets(arguments) && !rule.is_of_owasp() || rule.sets_limit(&b.names);
                rules.push(rule);
            }
            Err((place, message)) => errors.push(Error { place, message }),
        }
    }
    for t in rules.iter_mut().flat_map(|r: &mut Rule| &mut r.links).flat_map(|l| &mut l.targets) {
        if let Some(Pick::Slots(regex, slots)) = &mut t.pick {
            slots.extend(b.names.iter().filter(|(_, store, name)| *store == t.var && regex.is_match(name)).map(|n| n.0));
        }
    }
    settings.paths = b.paths;
    settings.secrets = b.secrets;
    let mut notes = b.notes;
    notes.sort();
    notes.dedup();
    let used = b.used.union(b.names.used);
    Program { rules, starts, sets: b.sets, names: b.names, settings, used, reads_all, notes, strays }
}

struct Builder {
    names: Names,
    used: VarSet,
    sets: Vec<Bits>,
    known: HashMap<Which, usize>,
    /// The patterns that pick names, by their text.
    patterns: HashMap<String, Pattern>,
    paths: Vec<crate::body::path::Path>,
    namespaces: Vec<(String, String)>,
    /// The audit log is on, or a rule can turn it on.
    has_audit: bool,
    secrets: Secrets,
    notes: Vec<String>,
}

type Placed<T> = Result<T, (Place, String)>;

impl Builder {
    fn rule(&mut self, raw: &RawRule, index: usize, end: usize, all: &[&RawRule], after: &dyn Fn(&str) -> usize) -> Placed<Rule> {
        let first = &raw.links[0];
        let at = |place: &Place| {
            let place = place.clone();
            move |message| (place, message)
        };
        let mut links = Vec::new();
        for link in &raw.links {
            links.push(self.link(link, &raw.defaults, all).map_err(at(&link.place))?);
        }
        let looks_back = links.iter().flat_map(|l| &l.targets).any(|t| matches!(t.var, Var::MatchedVars | Var::MatchedVarsNames));
        let mut rule = Rule {
            id: raw.id,
            links,
            outcome: Outcome::Pass,
            log: true,
            audit: true,
            severity: None,
            message: Template::default(),
            data: Template::default(),
            tags: raw.tags().map(str::to_owned).collect(),
            version: String::new(),
            revision: String::new(),
            place: first.place.clone(),
            next: index + 1,
            looks_back,
        };
        self.outcome(&mut rule, raw, index, end, after).map_err(at(&first.place))?;
        rule.audit &= self.has_audit;
        Ok(rule)
    }

    /// Reads the actions that say what a match leads to.
    fn outcome(&mut self, rule: &mut Rule, raw: &RawRule, index: usize, end: usize, after: &dyn Fn(&str) -> usize) -> Result<(), String> {
        let own = &raw.links[0].actions;
        let (mut chosen, mut fallback, mut status) = (None, None, None);
        for (is_default, a) in raw.defaults.iter().map(|a| (true, a)).chain(own.iter().map(|a| (false, a))) {
            let value = &a.value[..];
            match &a.name[..] {
                "pass" | "deny" | "drop" | "redirect" | "allow" => {
                    chosen = Some(a);
                    if is_default {
                        fallback = Some(a);
                    }
                }
                "block" => chosen = fallback,
                "status" => status = Some(value),
                "log" => (rule.log, rule.audit) = (true, true),
                "nolog" => (rule.log, rule.audit) = (false, false),
                "auditlog" => rule.audit = true,
                "noauditlog" => rule.audit = false,
                "msg" => rule.message = Template::parse(value, &mut self.names)?,
                "logdata" => rule.data = Template::parse(value, &mut self.names)?,
                "severity" => rule.severity = Some(severity(value)?),
                "rev" => rule.revision = value.to_owned(),
                "ver" => rule.version = value.to_owned(),
                "skip" => rule.next = end.min(index + 1 + size(value)?),
                "skipafter" => rule.next = after(value),
                _ => {}
            }
        }
        // The status is the one action that later rules of a chain may have a say in.
        status = raw.links[1..].iter().rev().find_map(|l| l.action("status")).or(status);
        let status = status.map(|s| s.parse::<u16>().map_err(|_| format!("{s:?} is not a status"))).transpose()?;
        rule.outcome = match chosen {
            None => Outcome::Pass,
            Some(a) => match (&a.name[..], &a.value.to_ascii_lowercase()[..]) {
                ("deny", _) => Outcome::Deny(status.unwrap_or(403)),
                ("drop", _) => Outcome::Drop,
                ("redirect", _) => {
                    let status = status.filter(|s| matches!(s, 301 | 302 | 303 | 307 | 308)).unwrap_or(302);
                    Outcome::Redirect(status, Template::parse(&a.value, &mut self.names)?)
                }
                ("allow", "phase") => Outcome::AllowPhase,
                ("allow", "request") => Outcome::AllowRequest,
                ("allow", _) => Outcome::Allow,
                _ => Outcome::Pass,
            },
        };
        Ok(())
    }

    fn link(&mut self, raw: &RawLink, defaults: &[Action], all: &[&RawRule]) -> Result<Link, String> {
        let mut link = Link {
            targets: Vec::new(),
            hidden: Vec::new(),
            pipeline: Vec::new(),
            every_step: false,
            operator: Operator::Always,
            negated: false,
            capture: false,
            sets: Vec::new(),
            remembers: Vec::new(),
            controls: Vec::new(),
            exec: Vec::new(),
            said: None,
        };
        let load_script = |name: &str| {
            let path = seclang::resolve(&raw.place.file, name);
            let bytes = source::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            crate::script::Script::new(&bytes)
        };
        if let Some(script) = &raw.script {
            link.operator = Operator::Script(load_script(script)?);
        }
        self.namespaces.clear();
        for a in raw.actions.iter().filter(|a| a.name == "xmlns") {
            let Some((key, uri)) = a.value.split_once('=').filter(|(key, uri)| !key.is_empty() && uri.contains(':')) else {
                return Err("declare a namespace as xmlns:prefix='urn:example'".into());
            };
            self.namespaces.push((key.into(), uri.into()));
        }
        if let Some((selectors, operator)) = &raw.test {
            for s in selectors {
                let target = self.target(s)?;
                if s.exclude { &mut link.hidden } else { &mut link.targets }.push(target);
            }
            if link.targets.is_empty() {
                return Err("a rule needs a target".into());
            }
            let text = operator.trim_start();
            let (negated, text) = text.strip_prefix('!').map_or((false, text), |t| (true, t.trim_start()));
            if negated && (text.is_empty() || text.starts_with('!')) {
                return Err("an operator has to follow the !".into());
            }
            let (name, param) = match text.strip_prefix('@') {
                Some(t) => t.split_once(char::is_whitespace).map_or((t, ""), |(n, p)| (n, p.trim_start())),
                None => ("rx", text),
            };
            link.negated = negated;
            link.operator = Operator::parse(name, param, &raw.place.file, &mut self.names)?;
            if let Operator::Validate(Err(e)) = &link.operator {
                self.notes.push(format!("{param}: {e}. Every XML document fails validation. Replace this definition and reload"));
            }
            if self.has_audit {
                link.said = Some((name.to_owned(), Template::parse(param, &mut self.names).unwrap_or_default()));
            }
            if let Operator::IpMatch { negated: n, .. } = &mut link.operator {
                *n = negated;
            }
        }
        for a in defaults.iter().filter(|a| a.name == "t").chain(&raw.actions) {
            let value = &a.value[..];
            match &a.name[..] {
                "t" if value.eq_ignore_ascii_case("none") => link.pipeline.clear(),
                "t" => link.pipeline.push(Transform::parse(value).ok_or_else(|| format!("the transformation {value} is not supported"))?),
                "exec" => link.exec.push(load_script(value)?),
                "xmlns" => {}
                "multimatch" => link.every_step = true,
                "capture" => link.capture = true,
                "setvar" => link.sets.push(self.set_var(value)?),
                "setenv" => {
                    let (name, value) = value.split_once('=').unwrap_or((value, "1"));
                    let unset = name.starts_with('!');
                    let key = name.trim_start_matches('!');
                    if key.is_empty() {
                        return Err("setenv needs a name".into());
                    }
                    let name = Name::Slot(self.names.slot(Var::Env, key.as_bytes()));
                    let change = if unset { Change::Unset } else { Change::Set(Template::parse(value, &mut self.names)?) };
                    link.sets.push(SetVar { store: Var::Env, name, change });
                }
                "ctl" => link.controls.extend(self.control(value, all)?),
                "initcol" => {
                    let (var, key) =
                        value.split_once('=').ok_or_else(|| format!("initcol {value:?} needs a key, as in ip=%{{REMOTE_ADDR}}"))?;
                    let var = Var::parse(var.trim())
                        .filter(|v| v.is_persistent())
                        .ok_or_else(|| format!("initcol opens the collections ip, global, session, user and resource, not {var:?}"))?;
                    let key = Template::parse(key.trim(), &mut self.names)?;
                    link.remembers.push((link.sets.len(), Remember::Open(var, key)));
                }
                "setsid" | "setuid" | "setrsc" => {
                    let var = match &a.name[..] {
                        "setsid" => Var::Session,
                        "setuid" => Var::User,
                        _ => Var::Resource,
                    };
                    let key = Template::parse(value, &mut self.names)?;
                    link.remembers.push((link.sets.len(), Remember::Open(var, key)));
                }
                "expirevar" | "deprecatevar" => {
                    let fades = self.fade(&a.name, value)?;
                    link.remembers.extend(fades.map(|r| (link.sets.len(), r)));
                }
                "id" | "phase" | "msg" | "logdata" | "tag" | "severity" | "ver" | "rev" | "maturity" | "accuracy" | "status" | "chain"
                | "skip" | "skipafter" | "log" | "nolog" | "auditlog" | "noauditlog" | "pass" | "deny" | "block" | "drop" | "allow"
                | "redirect" => {}
                "sanitisearg"
                | "sanitisematched"
                | "sanitisematchedbytes"
                | "sanitiserequestheader"
                | "sanitiseresponseheader"
                | "sanitizearg"
                | "sanitizematched"
                | "sanitizematchedbytes"
                | "sanitizerequestheader"
                | "sanitizeresponseheader" => {
                    // Always, and not only when the rule matches: nobody wants to read a password at other times.
                    if !self.secrets.add(&a.name, value) {
                        self.notes
                            .push(format!("{}: only sanitiseArg, sanitiseRequestHeader and sanitiseResponseHeader hide a value", a.name));
                    }
                }
                other => return Err(format!("the action {other} is not supported")),
            }
        }
        if !link.exec.is_empty() || matches!(link.operator, Operator::Script(_)) {
            // Variable names in a script need not occur in the rule text.
            self.used = self.used.union(VarSet::of(Var::ALL));
        }
        Ok(link)
    }

    fn target(&mut self, s: &Selector) -> Result<Target, String> {
        let unknown = || format!("the variable {} is not supported", s.name);
        if s.name == "RULE"
            && let Some(Key::Exact(k)) = &s.key
            && !matches!(&k.to_ascii_lowercase()[..], "id" | "ver" | "rev" | "severity" | "msg" | "logdata")
        {
            return Err(format!("RULE:{k} is unknown. Use id, ver, rev, severity, msg or logdata"));
        }
        if s.name == "XML" {
            let path = s.key.as_ref().and_then(|k| if let Key::Exact(k) = k { Some(&k[..]) } else { None });
            let var = match path {
                None if s.key.is_none() => Var::Xml,
                Some("/*") => Var::XmlText,
                Some("//@*") => Var::XmlAttributes,
                Some(path) => {
                    let path = crate::body::path::Path::new(path, &self.namespaces)?;
                    let i = self.paths.iter().position(|p| p == &path).unwrap_or_else(|| {
                        let i = self.paths.len();
                        self.paths.push(path);
                        i
                    });
                    self.used = self.used.with(Var::XmlPath);
                    return Ok(Target { var: Var::XmlPath, count: s.count, pick: Some(Pick::Exact(i.to_string().into_bytes().into())) });
                }
                None => return Err("write the full path after XML:".into()),
            };
            self.used = self.used.with(var);
            return Ok(Target { var, count: s.count, pick: None });
        }
        if let Some(store) = key_of(&s.name) {
            return self.target(&Selector { name: store.into(), key: Some(Key::Exact("key".into())), ..s.clone() });
        }
        let var = Var::parse(&s.name).ok_or_else(unknown)?;
        self.used = self.used.with(var);
        let pick = match &s.key {
            None => None,
            // What a rule must not see is looked up by name.
            Some(Key::Exact(k)) if var.is_store() && !s.exclude => Some(Pick::Slot(self.names.slot(var, k.as_bytes()))),
            Some(Key::Exact(k)) => Some(Pick::Exact(k.as_bytes().into())),
            Some(Key::Regex(p)) => {
                // The same few appear in most rules.
                let pattern = match self.patterns.get(p) {
                    Some(known) => known.clone(),
                    None => self.patterns.entry(p.clone()).or_insert(Pattern::selector(&format!("(?i){p}"))?).clone(),
                };
                Some(if var.is_store() { Pick::Slots(pattern, Vec::new()) } else { Pick::Pattern(pattern) })
            }
        };
        Ok(Target { var, count: s.count, pick })
    }

    /// The collection and the name of a variable that an action changes, as in `ip.tries`.
    fn variable(&mut self, action: &str, text: &str, name: &str) -> Result<(Var, Name), String> {
        let (store, name) = name.split_once('.').ok_or_else(|| format!("{action} {text:?} needs a collection, as in tx.name"))?;
        let store = Var::parse(store).filter(|v| v.is_store()).ok_or_else(|| format!("{store:?} is not a collection"))?;
        let name = if name.contains("%{") {
            Name::Template(Template::parse(name, &mut self.names)?)
        } else {
            Name::Slot(self.names.slot(store, name.trim().as_bytes()))
        };
        Ok((store, name))
    }

    /// Reads `expirevar` and `deprecatevar`.
    fn fade(&mut self, action: &str, text: &str) -> Result<Option<Remember>, String> {
        let (name, value) = text.split_once('=').map_or((text, ""), |(n, v)| (n, v.trim()));
        let (var, name) = self.variable(action, text, name)?;
        if !var.is_persistent() {
            self.notes.push(format!("{action}: {} lives as long as the request", var.name()));
            return Ok(None);
        }
        if action == "expirevar" {
            if !value.contains("%{") && value.parse::<u64>().is_err() {
                return Err(format!("expirevar {text:?} needs a number of seconds, as in ip.tries=60"));
            }
            return Ok(Some(Remember::Expire(var, name, Template::parse(value, &mut self.names)?)));
        }
        let parts = value.split_once('/').and_then(|(n, period)| Some((n.trim().parse::<u32>().ok()?, period.trim().parse().ok()?)));
        let (n, period) = parts.ok_or_else(|| format!("deprecatevar {text:?} needs an amount and seconds, as in ip.tries=1/60"))?;
        Ok(Some(Remember::Decay(var, name, n.into(), period)))
    }

    fn set_var(&mut self, text: &str) -> Result<SetVar, String> {
        let (unset, text) = text.strip_prefix('!').map_or((false, text), |t| (true, t));
        let (name, value) = text.split_once('=').map_or((text, None), |(n, v)| (n, Some(v)));
        let (store, name) = self.variable("setvar", text, name)?;
        let value = value.map(str::trim).unwrap_or("1");
        let change = if unset {
            Change::Unset
        } else if let Some(v) = value.strip_prefix('+') {
            Change::Add(Template::parse(v, &mut self.names)?)
        } else if let Some(v) = value.strip_prefix('-') {
            Change::Subtract(Template::parse(v, &mut self.names)?)
        } else {
            match value.parse::<i64>() {
                Ok(n) if n.to_string() == value => Change::Number(n),
                _ => Change::Set(Template::parse(value, &mut self.names)?),
            }
        };
        Ok(SetVar { store, name, change })
    }

    fn control(&mut self, text: &str, all: &[&RawRule]) -> Result<Option<Control>, String> {
        let (name, value) = text.split_once('=').ok_or_else(|| format!("ctl:{text} needs a value"))?;
        if value.contains("%{") {
            return Err(format!("ctl:{name} cannot contain %{{...}}"));
        }
        let name = name.trim().to_ascii_lowercase();
        let targets = |b: &mut Self, which: &dyn Fn(&str) -> Result<Which, String>| {
            let (which_text, list) = value.split_once(';').ok_or_else(|| format!("ctl:{text} needs a target"))?;
            let set = b.set(which(which_text)?, all)?;
            if list.trim().eq_ignore_ascii_case("MATCHED_VAR") {
                return Ok(Control::RemoveValue(set));
            }
            let hidden = |s| Selector { exclude: true, ..s };
            let list: Result<Vec<Target>, String> = seclang::selectors(list)?.into_iter().map(|s| b.target(&hidden(s))).collect();
            Ok::<_, String>(Control::RemoveTargets(set, list?))
        };
        Ok(Some(match &name[..] {
            "parsexmlintoargs" => Control::XmlArguments(xml_arguments(value)?),
            "ruleengine" => Control::Mode(mode(value)?),
            "requestbodyprocessor" => Control::Processor(match &value.to_ascii_uppercase()[..] {
                "URLENCODED" => Processor::UrlEncoded,
                "MULTIPART" => Processor::Multipart,
                "JSON" => Processor::Json,
                "XML" => Processor::Xml,
                _ => return Err(format!("there is no body processor {value}")),
            }),
            "forcerequestbodyvariable" if on_off(value)? => Control::ForceRequestBody,
            "forcerequestbodyvariable" => return Ok(None),
            "requestbodyaccess" => Control::RequestBody(on_off(value)?),
            "responsebodyaccess" => Control::ResponseBody(on_off(value)?),
            "ruleremovebyid" => Control::Remove(self.set(Which::ids(value)?, all)?),
            "ruleremovebytag" => Control::Remove(self.set(Which::Tag(value.into()), all)?),
            "ruleremovebymsg" => Control::Remove(self.set(Which::Message(value.into()), all)?),
            "ruleremovetargetbyid" => targets(self, &Which::ids)?,
            "ruleremovetargetbytag" => targets(self, &|t| Ok(Which::Tag(t.into())))?,
            "ruleremovetargetbymsg" => targets(self, &|t| Ok(Which::Message(t.into())))?,
            "auditengine" => Control::Audit(audit::Engine::parse(value)?),
            "auditlogparts" => Control::AuditParts(Parts::edit(value)?),
            _ => return Err(format!("ctl:{name} is not supported")),
        }))
    }

    fn set(&mut self, which: Which, all: &[&RawRule]) -> Result<usize, String> {
        if let Some(i) = self.known.get(&which) {
            return Ok(*i);
        }
        let mut bits = Bits::new(all.len());
        which.select(all.iter().copied(), |i| bits.set(i))?;
        self.sets.push(bits);
        self.known.insert(which, self.sets.len() - 1);
        Ok(self.sets.len() - 1)
    }
}

fn severity(value: &str) -> Result<u8, String> {
    const NAMES: [&str; 8] = ["EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG"];
    let value = value.trim_matches('\'');
    let found = NAMES.iter().position(|n| n.eq_ignore_ascii_case(value)).or_else(|| value.parse().ok().filter(|n| *n < 8));
    found.map(|n| n as u8).ok_or_else(|| format!("{value:?} is not a severity"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(text: &str) -> Result<Program, Vec<String>> {
        load_text(text, Path::new("t.conf")).map_err(|e| e.iter().map(ToString::to_string).collect())
    }

    #[test]
    fn answers_are_read_by_each_type_that_a_client_may_take() {
        let settings = |types: &str| load(&format!("SecResponseBodyMimeType {types}\n")).unwrap().settings;
        let (one, all) = (settings("text/html"), settings("text/html +json null"));
        let reads = |settings: &Settings, lines: &[&str]| settings.reads_response(lines.iter().map(|line| line.as_bytes()));
        for lines in [&["text/html"][..], &["TEXT/HTML ; charset=utf-8"], &["image/png", "text/html"], &["text/html, image/png"]] {
            assert!(reads(&one, lines) && reads(&all, lines), "{lines:?}");
        }
        for lines in [&["application/problem+json"][..], &[], &[""], &["*/*"], &["html"], &["application/unknown;a=b"]] {
            assert!(!reads(&one, lines) && reads(&all, lines), "{lines:?}");
        }
        for lines in [&["image/png"][..], &["application/json"], &["text/htm"], &["text/html2"], &["a/b", "x"]] {
            assert!(!reads(&one, lines) && !reads(&all, lines), "{lines:?}");
        }
    }

    #[test]
    fn default_rules_use_only_the_linear_engine() {
        let p = super::load(&source::owasp()).unwrap();
        assert!(!p.rules.is_empty());
        for rule in &p.rules {
            for link in &rule.links {
                assert!(!matches!(link.operator, Operator::Bounded(_) | Operator::Script(_) | Operator::Inspect(_)), "rule {}", rule.id);
                for target in link.targets.iter().chain(&link.hidden) {
                    if let Some(Pick::Pattern(rx) | Pick::Slots(rx, _)) = &target.pick {
                        assert!(!rx.extended(), "selector of rule {}", rule.id);
                    }
                }
            }
        }
    }

    #[test]
    fn rules_of_somebody_else_only_judge_requests() {
        let folder = tempfile::tempdir().unwrap();
        let path = |name: &str| folder.path().join(name);
        std::fs::create_dir(path("rules")).unwrap();
        std::fs::write(path("start.conf"), "SecRuleEngine On\nInclude rules/*.conf\n").unwrap();
        std::fs::write(path("rules/own.data"), "one\n").unwrap();
        std::fs::write(path("other.conf"), "SecAction \"id:7,phase:1,pass\"\n").unwrap();
        let load = |text: &str| {
            std::fs::write(path("rules/a.conf"), text).unwrap();
            super::load_foreign(&path("start.conf")).map_err(|errors| errors[0].message.clone())
        };
        for text in [
            "SecRule ARGS \"@pmFromFile own.data\" \"id:1,phase:2,deny,chain\"\nSecRule ARGS \"!@rx ^a/b exec:\" \"t:none\"",
            "SecRuleUpdateTargetById 1 !ARGS:a\nSecRuleRemoveById 2\nSecMarker END\nSecAction \"id:3,pass,setvar:tx.a=1\"",
        ] {
            assert!(load(text).is_ok(), "{text}: {:?}", load(text).err());
        }
        for (text, why) in [
            ("SecRule ARGS \"@inspectFile /bin/true\" \"id:1,deny\"", "@inspectFile"),
            ("SecRule ARGS \"! @InspectFile own.lua\" \"id:1,deny\"", "@InspectFile"),
            ("SecRule ARGS a \"id:1,deny,chain\"\nSecRule ARGS \"@inspectFile x\" \"t:none\"", "@inspectFile"),
            ("SecRule ARGS \"@pmFromFile ../own.data\" \"id:1,deny\"", "@pmFromFile"),
            ("SecRule ARGS \"@ipMatchFromFile /etc/hosts\" \"id:1,deny\"", "@ipMatchFromFile"),
            ("SecRule ARGS \"@pmf own.data /etc/passwd\" \"id:1,deny\"", "@pmf"),
            ("SecAction \"id:1,phase:1,pass,exec:/tmp/a.lua\"", "exec"),
            ("SecAction \"id:1,phase:1,pass\"\nSecRuleUpdateActionById 1 \"exec:/tmp/a.lua\"", "exec"),
            ("SecRuleScript a.lua \"id:1,pass\"", "SecRuleScript"),
            ("SecRuleEngine Off", "SecRuleEngine"),
            ("SecAuditLog /etc/passwd", "SecAuditLog"),
            ("SecUploadDir /", "SecUploadDir"),
            ("Include ../other.conf", "SecAction"),
        ] {
            let said = load(text).err();
            assert!(said.as_ref().is_some_and(|said| said.starts_with(why)), "{text}: {said:?}");
        }
    }

    #[test]
    fn orders_rules_by_phase_and_resolves_jumps() {
        let p = load(
            "SecDefaultAction \"phase:2,log,deny,status:409\"\n\
             SecRule ARGS a \"id:1,phase:2,block,skipAfter:END\"\n\
             SecRule ARGS b \"id:2,phase:1,pass,skip:1\"\n\
             SecRule ARGS c \"id:3,phase:2,pass\"\n\
             SecMarker END\n\
             SecRule ARGS d \"id:4,phase:2,deny\"\n\
             SecAction \"id:5,phase:1,pass,nolog,setvar:tx.a=+%{tx.b},ctl:ruleRemoveById=3-4\"",
        )
        .unwrap();
        assert_eq!(p.rules.iter().map(|r| r.id).collect::<Vec<_>>(), [2, 5, 1, 3, 4]);
        assert_eq!(p.starts, [0, 2, 5, 5, 5, 5]);
        assert_eq!(p.rules.iter().map(|r| r.next).collect::<Vec<_>>(), [2, 2, 4, 4, 5]);
        assert!(matches!(p.rules[2].outcome, Outcome::Deny(409)) && matches!(p.rules[4].outcome, Outcome::Deny(409)));
        assert_eq!(p.sets[0].iter().collect::<Vec<_>>(), [3, 4]);
        assert!(!p.rules[1].log && !p.rules[1].audit);
    }

    #[test]
    fn says_what_a_later_rule_of_a_chain_cannot_do() {
        let notes = |later: &str| {
            let first = "SecRuleEngine On\nSecRule ARGS a \"id:7,phase:2,pass,nolog,tag:x,chain\"";
            load(&format!("{first}\nSecRule ARGS b \"{later}\"")).unwrap().notes
        };
        assert!(notes("t:none,nolog,tag:x").is_empty());
        assert_eq!(notes("tag:y").len(), 1);
        assert_eq!(notes("log"), ["rule 7: log has no effect here, only the first rule of a chain says what to log"]);
    }

    #[test]
    fn applies_exclusions_in_any_order() {
        let p = load(
            "SecRuleRemoveById 1\nSecRuleUpdateTargetByTag \"^x$\" \"!ARGS:q\"\n\
             SecRule ARGS a \"id:1\"\nSecRule ARGS a \"id:2,tag:x\"\nSecRule ARGS a \"id:3,tag:xy\"",
        )
        .unwrap();
        assert_eq!(p.rules.iter().map(|r| (r.id, r.links[0].hidden.len())).collect::<Vec<_>>(), [(2, 1), (3, 0)]);
    }

    #[test]
    fn refuses_what_it_does_not_know() {
        for bad in [
            "SecRule ARGS \"@nope\" \"id:1\"",
            "SecRule NOPE \"a\" \"id:1\"",
            "SecRule ARGS \"a\" \"id:1,nope\"",
            "SecRule ARGS \"a\" \"id:1,t:nope\"",
            "SecRule ARGS \"a\" \"phase:1\"",
            "SecRule ARGS \"a(?!b\" \"id:1\"",
            "SecRule XML:/a/b[ \"a\" \"id:1\"",
            "SecRule ARGS a \"id:1\"\nSecRule ARGS a \"id:1\"",
            "SecRule ARGS a \"id:1,chain\"\nSecAction \"id:2\"",
            "SecRule ARGS a \"id:1,chain\"",
            "SecRule ARGS a \"id:1,chain\"\nSecRule ARGS b \"deny\"",
            "SecRule ARGS a \"id:1,chain\"\nSecRule ARGS b \"phase:4\"",
            "SecRule ARGS a \"id:1,msg:'%{TX:/a}'\"",
            "SecRule RULE:unknown 1 \"id:1\"",
            "SecRule ARGS ! \"id:1\"",
            "SecDefaultAction \"phase:1,log\"",
            "SecRuleEngine On Off",
            "SecNope On",
            "SecRule ARGS \"@pmFromFile missing.data\" \"id:1\"",
        ] {
            assert!(load(bad).is_err(), "{bad}");
        }
    }
}

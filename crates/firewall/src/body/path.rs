//! The child and descendant selectors of XML rules. Never resolve an external entity.
use roxmltree::{Document, Node, ParsingOptions};

#[derive(PartialEq)]
pub(crate) struct Path {
    pub key: String,
    anywhere: bool,
    steps: Vec<Step>,
}

#[derive(PartialEq)]
struct Step {
    namespace: Option<String>,
    name: String,
    test: Test,
}

#[derive(PartialEq)]
enum Test {
    Any,
    Text,
    Local(String),
    Attribute(String, String),
}

fn name(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

impl Path {
    pub fn new(key: &str, namespaces: &[(String, String)]) -> Result<Self, String> {
        let bad = || format!("unsupported XML path {key:?}. Use /catalog/item, //item, [text()] or [@name='value']");
        let anywhere = key.starts_with("//");
        let body = key.strip_prefix(if anywhere { "//" } else { "/" }).ok_or_else(bad)?;
        let mut steps = Vec::new();
        for part in body.split('/') {
            let (node, test) = match part.split_once('[') {
                None => (part, Test::Any),
                Some((node, "text()]")) => (node, Test::Text),
                Some((node, test)) => {
                    let (field, value) = test.strip_suffix(']').and_then(|s| s.split_once('=')).ok_or_else(bad)?;
                    let value = value.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')).ok_or_else(bad)?.to_owned();
                    let filter = match field {
                        "local-name()" => Test::Local(value),
                        _ => Test::Attribute(field.strip_prefix('@').filter(|s| name(s)).ok_or_else(bad)?.to_owned(), value),
                    };
                    (node, filter)
                }
            };
            let (namespace, local) = if let Some((prefix, local)) = node.split_once(':') {
                let uri = namespaces
                    .iter()
                    .find(|(key, _)| key == prefix)
                    .ok_or_else(|| format!("use xmlns:{prefix}='uri' to declare the XML namespace"))?;
                (Some(uri.1.clone()), local)
            } else {
                (None, node)
            };
            if local != "*" && !name(local) {
                return Err(bad());
            }
            steps.push(Step { namespace, name: local.to_owned(), test });
        }
        Ok(Self { key: key.into(), anywhere, steps })
    }

    fn matches(&self, node: Node) -> bool {
        let mut parents = node.ancestors();
        for step in self.steps.iter().rev() {
            let Some(n) = parents.next().filter(Node::is_element) else { return false };
            let tag = n.tag_name();
            if step.name != "*" && tag.name() != step.name
                || (step.name != "*" || step.namespace.is_some()) && tag.namespace() != step.namespace.as_deref()
            {
                return false;
            }
            let pass = match &step.test {
                Test::Any => true,
                Test::Text => n.children().any(|c| c.is_text()),
                Test::Local(s) => s == tag.name(),
                Test::Attribute(key, value) => n.attribute(&key[..]) == Some(&value[..]),
            };
            if !pass {
                return false;
            }
        }
        self.anywhere || parents.next().is_some_and(|n| n.is_root())
    }
}

pub(crate) fn select(paths: &[Path], bytes: &[u8], mut emit: impl FnMut(&[u8], &[u8])) -> super::Result {
    if paths.is_empty() {
        return Ok(());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "Use UTF-8 for XML path matching")?;
    // Accept the document type declaration alone, without any entity declarations.
    let options = ParsingOptions { nodes_limit: 100_000, allow_dtd: !text.contains("<!ENTITY"), ..Default::default() };
    let doc = Document::parse_with_options(text, options).map_err(|_| "XML path matching needs well-formed XML without a DTD")?;
    let mut remaining = 4 << 20;
    for (i, path) in paths.iter().enumerate() {
        let mut value = String::new();
        let key = i.to_string();
        for node in doc.descendants().filter(|n| n.is_element() && path.matches(*n)) {
            value.clear();
            for part in node.descendants().filter(Node::is_text).filter_map(|n| n.text()) {
                if part.len() > remaining {
                    return Err(super::TOO_BIG);
                }
                remaining -= part.len();
                value.push_str(part);
            }
            emit(key.as_bytes(), value.as_bytes());
        }
    }
    Ok(())
}

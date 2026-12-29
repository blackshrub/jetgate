//! Local XML definitions for @validateDTD and @validateSchema. The document cannot supply a schema or an entity.
use roxmltree::{Document, Node, ParsingOptions};
use std::collections::HashMap;

const XS: &str = "http://www.w3.org/2001/XMLSchema";

#[derive(Default)]
pub struct Schema {
    namespace: Option<String>,
    elements: HashMap<String, String>,
    types: HashMap<String, Shape>,
    attributes: HashMap<String, Scalar>,
}

#[derive(Default)]
struct Shape {
    text: Option<Scalar>,
    empty: bool,
    sequence: Vec<Part>,
    attributes: HashMap<String, bool>,
    other_attributes: Option<Wildcard>,
}

struct Part {
    item: Item,
    min: usize,
    max: usize,
}

enum Item {
    Reference(String),
    Local(String, String),
    Any(Wildcard),
}

#[derive(Clone, Copy)]
enum Wildcard {
    Any,
    Other,
}

impl Wildcard {
    fn read(node: Node) -> Option<Self> {
        if node.attribute("processContents") != Some("lax") {
            return None;
        }
        match node.attribute("namespace").unwrap_or("##any") {
            "##any" => Some(Self::Any),
            "##other" => Some(Self::Other),
            _ => None,
        }
    }

    fn accepts(self, namespace: Option<&str>, local: Option<&str>) -> bool {
        matches!(self, Self::Any) || namespace.is_some() && namespace != local
    }
}

#[derive(Clone, Copy)]
enum Scalar {
    String,
    QName,
    Boolean,
    Bit,
}

impl Scalar {
    fn matches(self, node: Node, value: &str) -> bool {
        match self {
            Self::String => true,
            Self::Boolean => matches!(value.trim(), "0" | "1" | "false" | "true"),
            Self::Bit => matches!(value.trim(), "0" | "1"),
            Self::QName => {
                let (prefix, word) = qualified(value.trim());
                name(word) && prefix.is_none_or(|p| name(p) && node.lookup_namespace_uri(Some(p)).is_some())
            }
        }
    }
}

fn qualified(value: &str) -> (Option<&str>, &str) {
    value.split_once(':').map_or((None, value), |(p, v)| (Some(p), v))
}

fn name(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_alphabetic() || c == '_') && chars.all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn insert<T>(table: &mut HashMap<String, T>, key: &str, value: T) -> Option<()> {
    (name(key) && table.insert(key.to_owned(), value).is_none()).then_some(())
}

fn children<'a, 'b>(node: Node<'a, 'b>) -> impl Iterator<Item = Node<'a, 'b>> {
    node.children().filter(|n| n.is_element() && !n.has_tag_name((XS, "annotation")))
}

fn only(node: Node, attrs: &[&str]) -> Option<()> {
    node.attributes().all(|a| a.namespace().is_none() && attrs.contains(&a.name())).then_some(())
}

fn single<'a, 'b>(node: Node<'a, 'b>, tag: &str) -> Option<Node<'a, 'b>> {
    let mut list = children(node);
    let first = list.next()?;
    (first.has_tag_name((XS, tag)) && list.next().is_none()).then_some(first)
}

fn simple(node: Node) -> Option<Scalar> {
    only(node, &["name"])?;
    if let Some(list) = single(node, "list") {
        only(list, &["itemType"])?;
        return (builtin(list, list.attribute("itemType")?) == Some("anyURI") && children(list).next().is_none()).then_some(Scalar::String);
    }
    let restriction = single(node, "restriction")?;
    only(restriction, &["base"])?;
    let pattern = single(restriction, "pattern")?;
    only(pattern, &["value"])?;
    (builtin(restriction, restriction.attribute("base")?) == Some("boolean")
        && pattern.attribute("value") == Some("0|1")
        && children(pattern).next().is_none())
    .then_some(Scalar::Bit)
}

fn builtin<'a>(node: Node, spelling: &'a str) -> Option<&'a str> {
    let (prefix, local) = qualified(spelling);
    (node.lookup_namespace_uri(prefix) == Some(XS)).then_some(local)
}

impl Schema {
    pub fn new(bytes: &[u8], dtd: bool) -> Result<Self, String> {
        let text = std::str::from_utf8(bytes).map_err(|_| "Save the XML definition as UTF-8")?;
        if dtd {
            Self::dtd(text).ok_or_else(|| "Invalid or unsupported DTD. Use local ELEMENT sequences and CDATA attributes".into())
        } else {
            Self::xsd(text).ok_or_else(|| "Invalid or unsupported XML schema. Use local element declarations and sequences".into())
        }
    }

    fn dtd(mut text: &str) -> Option<Self> {
        let mut schema = Self::default();
        let mut attributes = Vec::new();
        while !text.trim_start().is_empty() {
            text = text.trim_start();
            if let Some(t) = text.strip_prefix("<!--") {
                text = t.split_once("-->")?.1;
                continue;
            }
            let (decl, rest) = text.strip_prefix("<!")?.split_once('>')?;
            text = rest;
            let (keyword, parts) = decl.split_once(char::is_whitespace)?;
            if keyword == "ATTLIST" {
                let [element, attr, "CDATA", presence] = parts.split_whitespace().collect::<Vec<_>>()[..] else { return None };
                attributes.push((
                    element,
                    attr,
                    match presence {
                        "#REQUIRED" => true,
                        "#IMPLIED" => false,
                        _ => return None,
                    },
                ));
                continue;
            }
            if keyword != "ELEMENT" {
                return None;
            }
            let (element, model) = parts.trim().split_once(char::is_whitespace)?;
            let mut shape = Shape::default();
            match model.trim() {
                "EMPTY" => shape.empty = true,
                "(#PCDATA)" => shape.text = Some(Scalar::String),
                contents => {
                    for part in contents.strip_prefix('(')?.strip_suffix(')')?.split(',').map(str::trim) {
                        let (word, min, max) = match part.as_bytes().last()? {
                            b'?' => (&part[..part.len() - 1], 0, 1),
                            b'*' => (&part[..part.len() - 1], 0, usize::MAX),
                            b'+' => (&part[..part.len() - 1], 1, usize::MAX),
                            _ => (part, 1, 1),
                        };
                        shape.sequence.push(Part { item: Item::Reference(word.into()), min, max });
                    }
                }
            }
            insert(&mut schema.elements, element, element.to_owned())?;
            insert(&mut schema.types, element, shape)?;
        }
        for (element, key, required) in attributes {
            insert(&mut schema.types.get_mut(element)?.attributes, key, required)?;
        }
        schema.complete()
    }

    fn reference(&self, node: Node, spelling: &str) -> Option<String> {
        let (prefix, local) = qualified(spelling);
        let ns = node.lookup_namespace_uri(prefix);
        (name(local) && ns == self.namespace.as_deref() && (prefix.is_none() || ns.is_some())).then(|| local.to_owned())
    }

    fn type_of(&self, node: Node) -> Option<String> {
        let spelling = node.attribute("type")?;
        if let Some(local) = builtin(node, spelling) { Some(format!("xs:{local}")) } else { self.reference(node, spelling) }
    }

    fn sequence(&self, node: Node) -> Option<Vec<Part>> {
        only(node, &[])?;
        children(node)
            .map(|part| {
                if children(part).next().is_some() {
                    return None;
                }
                let min = part.attribute("minOccurs").unwrap_or("1").parse().ok()?;
                let max = match part.attribute("maxOccurs").unwrap_or("1") {
                    "unbounded" => usize::MAX,
                    count => count.parse().ok()?,
                };
                let item = match part.tag_name().name() {
                    "element" if part.has_attribute("ref") => {
                        only(part, &["ref", "minOccurs", "maxOccurs"])?;
                        Item::Reference(self.reference(part, part.attribute("ref")?)?)
                    }
                    "element" => {
                        only(part, &["type", "name", "minOccurs", "maxOccurs"])?;
                        let key = part.attribute("name")?;
                        if !name(key) {
                            return None;
                        }
                        Item::Local(key.into(), self.type_of(part)?)
                    }
                    "any" => {
                        only(part, &["namespace", "processContents", "minOccurs", "maxOccurs"])?;
                        Item::Any(Wildcard::read(part)?)
                    }
                    _ => return None,
                };
                (max >= min).then_some(Part { item, min, max })
            })
            .collect()
    }

    fn complex(&self, node: Node) -> Option<Shape> {
        only(node, &["name", "final"])?;
        let mut shape = Shape::default();
        let mut parts = children(node).peekable();
        if let Some(sequence) = parts.next_if(|n| n.has_tag_name((XS, "sequence"))) {
            shape.sequence = self.sequence(sequence)?;
        }
        if let Some(attrs) = parts.next_if(|n| n.has_tag_name((XS, "anyAttribute"))) {
            only(attrs, &["namespace", "processContents"])?;
            if children(attrs).next().is_some() {
                return None;
            }
            shape.other_attributes = Some(Wildcard::read(attrs)?);
        }
        parts.next().is_none().then_some(shape)
    }

    fn xsd(text: &str) -> Option<Self> {
        let doc = Document::parse_with_options(text, ParsingOptions { nodes_limit: 32768, ..Default::default() }).ok()?;
        let root = doc.root_element();
        if !root.has_tag_name((XS, "schema")) || doc.descendants().any(|n| n.is_element() && n.tag_name().namespace() != Some(XS)) {
            return None;
        }
        only(root, &["targetNamespace"])?;
        let mut schema = Self { namespace: root.attribute("targetNamespace").map(String::from), ..Self::default() };
        for (kind, scalar) in
            [("xs:string", Scalar::String), ("xs:anyURI", Scalar::String), ("xs:QName", Scalar::QName), ("xs:boolean", Scalar::Boolean)]
        {
            schema.types.insert(kind.to_owned(), Shape { text: Some(scalar), ..Default::default() });
        }
        for node in children(root) {
            let key = node.attribute("name")?;
            match node.tag_name().name() {
                "element" => {
                    only(node, &["name", "type"])?;
                    if children(node).next().is_some() {
                        return None;
                    }
                    let ty = schema.type_of(node)?;
                    insert(&mut schema.elements, key, ty)?;
                }
                "complexType" => {
                    let ty = schema.complex(node)?;
                    insert(&mut schema.types, key, ty)?;
                }
                "simpleType" => insert(&mut schema.types, key, Shape { text: Some(simple(node)?), ..Default::default() })?,
                "attribute" | "attributeGroup" => {}
                _ => return None,
            }
        }
        for attr in children(root).filter(|n| n.has_tag_name((XS, "attribute"))) {
            only(attr, &["name", "type"])?;
            let scalar = if attr.has_attribute("type") {
                if children(attr).next().is_some() {
                    return None;
                }
                schema.types.get(&schema.type_of(attr)?)?.text?
            } else {
                simple(single(attr, "simpleType")?)?
            };
            insert(&mut schema.attributes, attr.attribute("name")?, scalar)?;
        }
        for group in children(root).filter(|n| n.has_tag_name((XS, "attributeGroup"))) {
            only(group, &["name"])?;
            for attr in children(group) {
                only(attr, &["ref"])?;
                if !attr.has_tag_name((XS, "attribute")) || children(attr).next().is_some() {
                    return None;
                }
                schema.attributes.get(&schema.reference(attr, attr.attribute("ref")?)?)?;
            }
        }
        schema.complete()
    }

    fn complete(self) -> Option<Self> {
        for ty in self.elements.values() {
            self.types.get(ty)?;
        }
        for part in self.types.values().flat_map(|s| &s.sequence) {
            match &part.item {
                Item::Reference(key) => {
                    self.elements.get(key)?;
                }
                Item::Local(_, ty) => {
                    self.types.get(ty)?;
                }
                _ => {}
            }
        }
        (!self.elements.is_empty()).then_some(self)
    }

    pub fn valid(&self, body: &[u8]) -> bool {
        let Ok(text) = std::str::from_utf8(body) else { return false };
        let text = text.trim_start_matches('\u{feff}');
        if let Some(prolog) = text.strip_prefix("<?xml").and_then(|s| s.split_once("?>")) {
            let Some((_, version)) = prolog.0.split_once('=') else { return false };
            if !["'1.0'", "\"1.0\""].iter().any(|v| version.trim_start().starts_with(v)) {
                return false;
            }
        }
        // Accept a DOCTYPE that names an external file. Only the operator's own local schema can be used.
        if text.contains("<!ENTITY") {
            return false;
        }
        let mut declarations = text.split("<!DOCTYPE").skip(1);
        let mut declared = None;
        if let Some(decl) = declarations.next() {
            let Some((header, _)) = decl.split_once('>') else { return false };
            if declarations.next().is_some() || header.contains('[') {
                return false;
            }
            declared = header.split_whitespace().next();
        }
        let options = ParsingOptions { allow_dtd: true, nodes_limit: 65536, entity_resolver: None };
        let Ok(doc) = Document::parse_with_options(text, options) else {
            return false;
        };
        let root = doc.root_element();
        if declared.is_some_and(|key| qualified(key).1 != root.tag_name().name()) {
            return false;
        }
        let Some(kind) = self.global(root) else { return false };
        let mut pending = vec![(root, kind)];
        while let Some((node, kind)) = pending.pop() {
            let ty = &self.types[kind];
            if !self.attributes_valid(node, ty) {
                return false;
            }
            if ty.empty && node.children().any(|n| n.is_text() || n.is_element()) {
                return false;
            }
            if let Some(scalar) = ty.text {
                if node.children().any(|n| n.is_element()) {
                    return false;
                }
                if matches!(scalar, Scalar::String) {
                    continue;
                }
                let value: String = node.children().filter(Node::is_text).filter_map(|n| n.text()).collect();
                if !scalar.matches(node, &value) {
                    return false;
                }
                continue;
            }
            if node.children().any(|n| n.is_text() && n.text().is_some_and(|s| !s.trim().is_empty())) {
                return false;
            }
            let mut input = node.children().filter(Node::is_element).peekable();
            for part in &ty.sequence {
                let mut count = 0;
                while count < part.max {
                    let Some(child) = input.peek().copied() else { break };
                    let tag = child.tag_name();
                    let next = match &part.item {
                        Item::Reference(key) if tag.name() == key && tag.namespace() == self.namespace.as_deref() => self.global(child),
                        Item::Local(key, kind) if tag.name() == key && tag.namespace().is_none() => Some(kind.as_str()),
                        Item::Any(wildcard) if wildcard.accepts(tag.namespace(), self.namespace.as_deref()) => self.global(child),
                        _ => break,
                    };
                    if let Some(next) = next {
                        pending.push((child, next));
                    }
                    input.next();
                    count += 1;
                }
                if count < part.min {
                    return false;
                }
            }
            if input.next().is_some() {
                return false;
            }
        }
        true
    }

    fn global(&self, node: Node) -> Option<&str> {
        let tag = node.tag_name();
        (tag.namespace() == self.namespace.as_deref()).then(|| self.elements.get(tag.name()).map(String::as_str)).flatten()
    }

    fn attributes_valid(&self, node: Node, ty: &Shape) -> bool {
        let mut present = 0;
        for a in node.attributes() {
            if a.namespace().is_none()
                && let Some(required) = ty.attributes.get(a.name())
            {
                present += usize::from(*required);
                continue;
            }
            if !ty.other_attributes.is_some_and(|wildcard| wildcard.accepts(a.namespace(), self.namespace.as_deref())) {
                return false;
            }
            if a.namespace() == self.namespace.as_deref() && self.attributes.get(a.name()).is_some_and(|s| !s.matches(node, a.value())) {
                return false;
            }
        }
        present == ty.attributes.values().filter(|required| **required).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_dtd_controls_order_and_required_attributes() {
        let dtd = b"<!ELEMENT page (title?,body+)><!ELEMENT title (#PCDATA)><!ELEMENT body EMPTY><!ATTLIST body id CDATA #REQUIRED>";
        let schema = Schema::new(dtd, true).unwrap();
        assert!(schema.valid(b"<!DOCTYPE page SYSTEM 'unused.dtd'><page><title>Text</title><body id='1'/></page>"));
        assert!(schema.valid(b"<page><body id='1'/><body id='2'/></page>"));
        assert!(!schema.valid(b"<page><body/></page>"));
        assert!(!schema.valid(b"<page><body id='1'/><title/></page>"));
        assert!(!schema.valid(b"<page><body id='1'> </body></page>"));
        assert!(!schema.valid(b"<!DOCTYPE page [<!ELEMENT page ANY>]><page/>"));
        assert!(!schema.valid(b"<!DOCTYPE title><page><body id='1'/></page>"));
        assert!(Schema::new(b"<!ELEMENT page (missing)>", true).is_err());
        assert!(Schema::new(b"<!ENTITY sample 'text'>", true).is_err());
    }

    #[test]
    fn schema_uses_namespace_uris_and_checks_declared_attributes() {
        let xsd = br###"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:t="urn:test" targetNamespace="urn:test">
            <xs:element name="note" type="t:note"/>
            <xs:complexType name="note">
              <xs:sequence><xs:element name="title" type="xs:string"/></xs:sequence>
              <xs:anyAttribute namespace="##any" processContents="lax"/>
            </xs:complexType>
            <xs:attribute name="read" type="xs:boolean"/>
          </xs:schema>"###;
        let schema = Schema::new(xsd, false).unwrap();
        assert!(schema.valid(b"<n:note xmlns:n='urn:test' n:read='1'><title>Hello</title></n:note>"));
        assert!(!schema.valid(b"<n:note xmlns:n='urn:test' n:read='9'><title/></n:note>"));
        assert!(!schema.valid(b"<n:note xmlns:n='urn:test'><n:title/></n:note>"));
        assert!(!schema.valid(b"<note><title/></note>"));
        assert!(
            Schema::new(br#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:import namespace="urn:ext"/></xs:schema>"#, false)
                .is_err()
        );
    }
}

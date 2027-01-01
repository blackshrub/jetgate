//! Local rule scripts. Each call has fresh globals and access to one transaction.
use crate::transform::Transform;
use mlua::{ChunkMode, Error, Function, HookTriggers, Lua, StdLib, Table, Value};
use std::cell::{Cell, RefCell};

type Variables = Vec<(String, Vec<u8>)>;
const MIB: usize = 1 << 20;

pub struct Script(Box<[u8]>);

impl Script {
    pub fn new(text: &[u8]) -> Result<Self, String> {
        if text.len() > 64 << 10 {
            return Err("split the Lua rule into scripts of at most 64 KiB".into());
        }
        let text = if text.starts_with(b"#!") { text.splitn(2, |b| *b == b'\n').nth(1).unwrap_or_default() } else { text };
        let lua = environment().map_err(|e| e.to_string())?;
        lua.load(text).set_mode(ChunkMode::Text).set_name("rule").into_function().map_err(|e| e.to_string())?;
        Ok(Self(text.into()))
    }

    pub fn run(&self, arg: &[u8], content: Option<&[u8]>, vars: Variables) -> Result<(bool, Variables), String> {
        self.execute(arg, content, vars).map_err(|_| "the Lua rule failed, check its main function and resource limits".to_owned())
    }

    fn execute(&self, arg: &[u8], content: Option<&[u8]>, vars: Variables) -> mlua::Result<(bool, Variables)> {
        if self.0.trim_ascii().is_empty() {
            return Ok((false, Vec::new()));
        }
        let lua = environment()?;
        let vars = RefCell::new(vars);
        let changes = RefCell::new(Vec::new());
        let remaining = Cell::new(4 * MIB);
        // Native operations and results kept on the host also have a budget.
        let charge = |bytes| {
            remaining.set(remaining.get().checked_sub(bytes).ok_or_else(|| Error::runtime("Lua rule exceeded its data limit"))?);
            Ok::<_, Error>(())
        };
        let position = Cell::new(None::<usize>);
        let file = lua.create_table()?;
        let matched = lua.scope(|scope| {
            let api = lua.create_table()?;
            for (method, all) in [("getvar", false), ("getvars", true)] {
                let (changes, charge) = (&changes, &charge);
                let vars = &vars;
                let get = scope.create_function(move |lua, (name, transforms): (String, Value)| {
                    let mut steps = Vec::new();
                    let mut add = |s: String| {
                        if !s.eq_ignore_ascii_case("none") {
                            let step = Transform::parse(&s).ok_or_else(|| Error::runtime("unknown transformation"))?;
                            steps.push(step);
                        }
                        Ok::<_, Error>(())
                    };
                    match transforms {
                        Value::String(s) => add(s.to_str()?.to_string())?,
                        Value::Table(t) if t.raw_len() <= 16 => {
                            for s in t.sequence_values::<String>() {
                                add(s?)?;
                            }
                        }
                        Value::Nil => (),
                        _ => return Err(Error::runtime("use at most 16 transformations")),
                    }
                    let changes = changes.borrow();
                    let vars = vars.borrow();
                    charge((changes.len() + vars.len()) * 16 + name.len())?;
                    let list = lua.create_table()?;
                    let selects = |key: &str| {
                        let base = key.split_once('.').map_or(key, |(base, _)| base);
                        !base.eq_ignore_ascii_case("RULE") && (name.eq_ignore_ascii_case(base) || name.eq_ignore_ascii_case(key))
                    };
                    for (key, value) in changes.iter().chain(vars.iter()).filter(|(k, _)| selects(k)) {
                        charge(value.len())?;
                        let mut data = value.clone();
                        let mut out = Vec::new();
                        for step in &steps {
                            if data.len() > MIB {
                                return Err(Error::runtime("Lua transformation input exceeds 1 MiB"));
                            }
                            step.apply(&data, &mut out, None);
                            charge(out.len())?;
                            std::mem::swap(&mut out, &mut data);
                        }
                        if !all {
                            return if data.is_empty() { Ok(Value::Nil) } else { Ok(Value::String(lua.create_string(data)?)) };
                        }
                        let entry = lua.create_table()?;
                        entry.set("name", key.replacen('.', ":", 1))?;
                        entry.set("value", lua.create_string(data)?)?;
                        list.raw_push(entry)?;
                    }
                    Ok(if all { Value::Table(list) } else { Value::Nil })
                })?;
                api.set(method, get)?;
            }
            let set = scope.create_function(|lua, mut args: mlua::MultiValue| {
                if args.len() != 2 {
                    return Ok(Value::Nil);
                }
                let (Some(key), Some(value)) = (
                    lua.coerce_string(args.pop_front().expect("there are two"))?,
                    lua.coerce_string(args.pop_front().expect("there are two"))?,
                ) else {
                    return Ok(Value::Nil);
                };
                let key = key.to_str()?;
                let Some((collection, field)) = key.split_once('.') else { return Ok(Value::Nil) };
                if field.is_empty()
                    || key.contains('\0')
                    || !["tx", "ip", "global", "resource", "session", "user"].iter().any(|n| collection.eq_ignore_ascii_case(n))
                {
                    return Ok(Value::Nil);
                }
                let mut vars = vars.borrow_mut();
                charge(key.len() + value.as_bytes().len() + vars.len() * 16)?;
                vars.retain(|(name, _)| !key.eq_ignore_ascii_case(name));
                let mut changes = changes.borrow_mut();
                changes.retain(|(name, _)| !key.eq_ignore_ascii_case(name));
                if changes.len() >= 256 {
                    return Err(Error::runtime("Lua rule changed more than 256 variables"));
                }
                changes.push((key.to_string(), value.as_bytes().to_vec()));
                Ok(Value::Nil)
            })?;
            api.set("setvar", set)?;
            // A rule's debug messages may contain secrets. Keep them out of server logs.
            api.set("log", lua.create_function(|_, (): ()| Ok(()))?)?;
            lua.globals().set("m", api)?;
            if let Some(content) = content {
                let io = lua.create_table()?;
                let read = scope.create_function(|lua, (_, n): (Table, usize)| {
                    let start = position.get().ok_or_else(|| Error::runtime("closed upload"))?;
                    if start == content.len() {
                        return Ok(None);
                    }
                    let end = start.saturating_add(n).min(content.len());
                    charge(end - start)?;
                    position.set(Some(end));
                    lua.create_string(&content[start..end]).map(Some)
                })?;
                file.set("read", read)?;
                let close = scope.create_function(|_, ()| {
                    position.set(None);
                    Ok(true)
                })?;
                file.set("close", close.clone())?;
                io.set("close", close)?;
                io.set(
                    "open",
                    scope.create_function(|_, (name, mode): (mlua::String, Option<String>)| {
                        if name.as_bytes().as_ref() != arg || !matches!(mode.as_deref(), None | Some("r" | "rb")) {
                            return Ok(None);
                        }
                        position.set(Some(0usize));
                        Ok(Some(file.clone()))
                    })?,
                )?;
                lua.globals().set("io", io)?;
            }
            lua.load(&*self.0).set_mode(ChunkMode::Text).set_name("rule").exec()?;
            let main: Function = lua.globals().get("main")?;
            let result = if arg.is_empty() { main.call(())? } else { main.call(lua.create_string(arg)?)? };
            Ok(lua.coerce_string(result)?.is_some_and(|s| !s.as_bytes().is_empty()))
        })?;
        Ok((matched, changes.into_inner()))
    }
}

fn environment() -> mlua::Result<Lua> {
    let lua = Lua::new_with(StdLib::STRING | StdLib::MATH | StdLib::TABLE, Default::default())?;
    lua.set_memory_limit(4 * MIB)?;
    let globals = lua.globals();
    let env = lua.create_table()?;
    for key in ["assert", "error", "ipairs", "next", "pairs", "select", "tonumber", "tostring", "type", "math", "string", "table"] {
        env.set(key, globals.get::<Value>(key)?)?;
    }
    // The instruction hook cannot interrupt the native backtracking matcher. Permit literal searches only.
    env.get::<Table>("table")?.set("move", Value::Nil)?;
    let strings: Table = env.get("string")?;
    for key in ["dump", "gmatch", "gsub"] {
        strings.set(key, Value::Nil)?;
    }
    for (name, matched) in [("match", true), ("find", false)] {
        let remaining = Cell::new(4 * MIB);
        let find = lua.create_function(move |_, args: (mlua::String, mlua::String, Option<i64>, Option<bool>)| {
            let (subject, needle, from, plain) = args;
            let (s, n) = (subject.as_bytes(), needle.as_bytes());
            remaining
                .set(remaining.get().checked_sub(s.len() + n.len()).ok_or_else(|| Error::runtime("Lua search exceeded its data limit"))?);
            if (matched || plain != Some(true)) && n.iter().any(|b| b"^$()%.[]*+-?".contains(b)) {
                return Err(Error::runtime("use a literal search in a Lua rule"));
            }
            let start = match from.unwrap_or(1) {
                p if p < 0 => s.len().saturating_sub(p.unsigned_abs() as usize),
                p => (p as usize).saturating_sub(1),
            };
            let Some(offset) = s.get(start..).and_then(|tail| memchr::memmem::find(tail, &n)) else {
                return Ok(mlua::MultiValue::from_vec(vec![Value::Nil]));
            };
            let at = (offset + start) as i64;
            Ok(mlua::MultiValue::from_vec(if matched {
                vec![Value::String(needle)]
            } else {
                vec![Value::Integer(at + 1), Value::Integer(at + n.len() as i64)]
            }))
        })?;
        strings.set(name, find)?;
    }
    lua.set_globals(env)?;
    lua.set_hook(HookTriggers::new().every_nth_instruction(50_000), |_, _| Err(Error::runtime("Lua rule exceeded its instruction limit")))?;
    Ok(lua)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(body: &str) -> Script {
        Script::new(format!("function main(arg) {body} end").as_bytes()).unwrap()
    }

    #[test]
    fn reads_and_writes_literals_in_one_transaction() {
        let rule = load(
            r##"
            assert(m.getvar("ARGS.absent") == nil)
            assert(select("#", m.getvar("ARGS.empty")) == 1)
            assert(m.getvar("args.empty") == nil)
            assert(#m.getvars("ARGS") == 2)
            assert(m.getvar("ARGS.x",{"trim","uppercase"}) == "A")
            m.setvar("tx.result", arg)
            m.setvar("tx.invalid\0name", "x")
            m.setvar("tx.array", {})
            m.setvar("other.x", "y")
            assert(#m.getvars("TX") == 1)
            return m.getvar("TX.result")
        "##,
        );
        let vars = vec![("TX.result".into(), b"old".to_vec()), ("ARGS.empty".into(), vec![]), ("ARGS.x".into(), b" a ".to_vec())];
        assert_eq!(rule.run(b"\0value", None, vars).unwrap(), (true, vec![("tx.result".into(), b"\0value".to_vec())]));
    }

    #[test]
    fn reads_only_the_supplied_upload() {
        let rule = load(
            r#"
            assert(io.open("another", "r") == nil)
            assert(io.open(arg,"w") == nil)
            local file=io.open(arg,"rb")
            assert(file:read(3) == "abc")
            local chunk=file:read(64)
            io.close(file)
            return string.match(chunk,"def")
        "#,
        );
        assert!(rule.run(b"upload", Some(b"abcdef"), vec![]).unwrap().0);
        assert!(!rule.run(b"upload", Some(b"abcxyz"), vec![]).unwrap().0);
    }

    #[test]
    fn denies_unavailable_libraries_and_limits_work() {
        let rule = load(
            r#"
            assert(io == nil and os == nil and package == nil and require == nil)
            assert(debug == nil and string.dump == nil and load == nil and dofile == nil and loadfile == nil)
            assert(coroutine == nil and pcall == nil and xpcall == nil)
            assert(remember == nil)
            remember = true
        "#,
        );
        for _ in 0..2 {
            assert!(!rule.run(b"", None, vec![]).unwrap().0);
        }
        for code in ["while true do end", "return string.rep('x', 5000000)"] {
            assert!(load(code).run(b"", None, vec![]).is_err());
        }
        assert!(Script::new(b"\x1bLua").is_err());
        assert!(Script::new(b"function main(").is_err());
    }
}

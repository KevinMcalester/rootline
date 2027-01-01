// Copyright (C) 2026 KevinMcalester
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Optional fast reader of Windows event logs. It does what evtx.py does and must give the same answers.
//!
//! rootline-fast FILE   reads the wanted providers from standard input, one per line: name TAB id,id,id
//! Output: one JSON array per record, then one JSON object with notes about the file.
//! Offsets and sizes in the file are never trusted. There is no unsafe code and no outside package.
#![forbid(unsafe_code)]
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{BufWriter, Read, Write};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

const PROTOCOL: &str = "rootline-fast 1";
const CHUNK: usize = 65536;
const DEPTH: usize = 48;
const NODES: i64 = 50_000;
const LETTERS: i64 = 4_000_000;

/// The record contradicts itself or points outside its block.
struct Damaged;
type Res<T> = Result<T, Damaged>;
type Wanted = HashMap<String, HashSet<i64>>;

enum Item {
    Text(String),
    Sub(usize, bool),
    El(Rc<str>, Vec<(Rc<str>, Vec<Item>)>, Vec<Item>),
    Tpl(Rc<Vec<Item>>, Vec<Val>),
}
enum Val {
    Xml(Vec<Item>),
    One(u8, String),
    Many(Vec<String>),
}
#[derive(Default)]
struct Node {
    name: String,
    attrs: Vec<(Rc<str>, String)>,
    text: String,
    children: Vec<Node>,
}

fn bytes(b: &[u8], p: usize, n: usize) -> Res<&[u8]> {
    b.get(p..p.checked_add(n).ok_or(Damaged)?).ok_or(Damaged)
}
fn byte(b: &[u8], p: usize) -> Res<u8> {
    b.get(p).copied().ok_or(Damaged)
}
fn u16at(b: &[u8], p: usize) -> Res<usize> {
    Ok(u16::from_le_bytes(bytes(b, p, 2)?.try_into().map_err(|_| Damaged)?) as usize)
}
fn u32at(b: &[u8], p: usize) -> Res<usize> {
    Ok(u32::from_le_bytes(bytes(b, p, 4)?.try_into().map_err(|_| Damaged)?) as usize)
}
fn u64at(b: &[u8], p: usize) -> Res<u64> {
    Ok(u64::from_le_bytes(bytes(b, p, 8)?.try_into().map_err(|_| Damaged)?))
}

/// Characters that XML cannot hold become a question mark.
fn clean(c: char) -> char {
    match c {
        '\0'..='\x08' | '\x0b' | '\x0c' | '\x0e'..='\x1f' | '\u{fffe}' | '\u{ffff}' => '?',
        _ => c,
    }
}
fn wide(b: &[u8]) -> String {
    let units = b.chunks_exact(2).map(|x| u16::from_le_bytes([x[0], x[1]]));
    let mut s: String = char::decode_utf16(units).map(|r| r.unwrap_or('\u{fffd}')).collect();
    if b.len() % 2 == 1 {
        // A lone last byte, or a half pair followed by one, is a single bad character.
        let half = b.len() >= 3 && (0xd8..0xdc).contains(&b[b.len() - 2]);
        if !half {
            s.push('\u{fffd}');
        }
    }
    s
}
fn text(b: &[u8]) -> String {
    wide(b).chars().map(clean).collect()
}
const CP1252: [u16; 32] = [
    0x20ac, 0xfffd, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021, 0x02c6, 0x2030, 0x0160, 0x2039, 0x0152, 0xfffd, 0x017d, 0xfffd,
    0xfffd, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014, 0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0xfffd, 0x017e, 0x0178,
];
fn hex(b: &[u8]) -> String {
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02X}");
        s
    })
}
/// Days since 1970 to year, month, day.
fn civil(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, doy - (153 * mp + 2) / 5 + 1)
}
fn filetime(n: u64) -> Res<String> {
    let s = (n / 10_000_000) as i64;
    let (y, m, d) = civil(s / 86_400 - 134_774);
    if y > 9999 {
        return Err(Damaged);
    }
    Ok(format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:07}Z", s / 3600 % 24, s / 60 % 60, s % 60, n % 10_000_000))
}
/// Same text as repr() of a Python float.
fn float(x: f64) -> String {
    if x.is_nan() {
        return "nan".into();
    }
    if x.is_infinite() {
        return if x > 0.0 { "inf" } else { "-inf" }.into();
    }
    if x == 0.0 || (1e-4..1e16).contains(&x.abs()) {
        return format!("{x:?}");
    }
    let s = format!("{x:e}");
    let (a, e) = s.split_once('e').unwrap_or((&s, "0"));
    let e: i32 = e.parse().unwrap_or(0);
    format!("{a}e{}{:02}", if e < 0 { '-' } else { '+' }, e.abs())
}
fn width(kind: u8) -> usize {
    match kind {
        3 | 4 => 1,
        5 | 6 => 2,
        7 | 8 | 11 => 4,
        9 | 10 | 12 => 8,
        _ => 0,
    }
}
fn number(kind: u8, b: &[u8]) -> Res<String> {
    let b = bytes(b, 0, width(kind))?;
    let mut w = [0u8; 8];
    w[..b.len()].copy_from_slice(b);
    let n = u64::from_le_bytes(w);
    Ok(match kind {
        3 => (n as u8 as i8).to_string(),
        5 => (n as u16 as i16).to_string(),
        7 => (n as u32 as i32).to_string(),
        9 => (n as i64).to_string(),
        11 => float(f32::from_bits(n as u32) as f64),
        12 => float(f64::from_bits(n)),
        _ => n.to_string(),
    })
}
fn value(kind: u8, b: &[u8]) -> Res<Val> {
    if kind == 0 || b.is_empty() {
        return Ok(if kind & 0x80 != 0 { Val::Many(vec![]) } else { Val::One(kind, String::new()) });
    }
    Ok(Val::One(kind, match kind {
        1 => wide(b).trim_end_matches('\0').chars().map(clean).collect(),
        2 => {
            let end = b.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
            b[..end].iter().map(|&x| clean(if (0x80..0xa0).contains(&x) { char::from_u32(CP1252[x as usize - 0x80] as u32).unwrap_or('\u{fffd}') } else { x as char })).collect()
        }
        3..=12 => number(kind, b)?,
        13 => if b.iter().take(4).any(|&x| x != 0) { "true" } else { "false" }.into(),
        14 => hex(b),
        15 => {
            if b.len() < 16 {
                return Err(Damaged);
            }
            let le = [b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6]];
            format!("{{{}-{}-{}-{}-{}}}", hex(&le[..4]), hex(&le[4..6]), hex(&le[6..]), hex(&b[8..10]), hex(&b[10..16]))
        }
        16 | 20 | 21 => {
            let mut w = [0u8; 8];
            let n = b.len().min(8);
            w[..n].copy_from_slice(&b[..n]);
            format!("{:#x}", u64::from_le_bytes(w))
        }
        17 => filetime(u64at(b, 0)?)?,
        18 => {
            let mut f = [0usize; 8];
            for (i, x) in f.iter_mut().enumerate() {
                *x = u16at(b, i * 2)?;
            }
            format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z", f[0], f[1], f[3], f[4], f[5], f[6], f[7])
        }
        19 => {
            if b.len() < 8 || b.len() < 8 + 4 * b[1] as usize {
                return Err(Damaged);
            }
            let top = b[2..8].iter().fold(0u64, |n, &x| n << 8 | x as u64);
            let mut s = format!("S-{}-{top}", b[0]);
            for i in 0..b[1] as usize {
                let _ = write!(s, "-{}", u32at(b, 8 + 4 * i)?);
            }
            s
        }
        0x81 => {
            let s = wide(b);
            return Ok(Val::Many(s.strip_suffix('\0').unwrap_or(&s).split('\0').map(|x| x.chars().map(clean).collect()).collect()));
        }
        _ if kind & 0x80 != 0 && width(kind & 0x7f) > 0 => {
            return Ok(Val::Many(b.chunks_exact(width(kind & 0x7f)).map(|x| number(kind & 0x7f, x)).collect::<Res<_>>()?));
        }
        _ => hex(b),
    }))
}

#[derive(Clone)]
enum Ident {
    Fixed(i64),
    Sub(usize),
    Broken,
}
struct Chunk<'a> {
    b: &'a [u8],
    names: HashMap<usize, (Rc<str>, usize)>,
    templates: HashMap<usize, Option<Rc<Vec<Item>>>>,
    labels: HashMap<usize, Option<(String, Ident)>>,
}
impl<'a> Chunk<'a> {
    fn name(&mut self, p: usize) -> Res<(Rc<str>, usize)> {
        if let Some((n, e)) = self.names.get(&p) {
            return Ok((n.clone(), *e));
        }
        let count = u16at(self.b, p + 6)?;
        let end = p + 8 + 2 * count;
        if end + 2 > self.b.len() {
            return Err(Damaged);
        }
        let name: Rc<str> = text(&self.b[p + 8..end]).into();
        self.names.insert(p, (name.clone(), end + 2));
        Ok((name, end + 2))
    }
    fn named(&mut self, p: usize) -> Res<(Rc<str>, usize)> {
        let at = u32at(self.b, p)?;
        let (name, end) = self.name(at)?;
        Ok((name, if at == p + 4 { end } else { p + 4 }))
    }
    /// Provider and event number of a record without decoding it, when its template was seen before.
    fn label(&mut self, p: usize, end: usize) -> Res<Option<(String, i64)>> {
        let b = self.b;
        if b.get(p) != Some(&0x0f) || b.get(p + 4) != Some(&0x0c) {
            return Ok(None);
        }
        let at = u32at(b, p + 10)?;
        let Some(tpl) = self.templates.get(&at) else { return Ok(None) };
        if !self.labels.contains_key(&at) {
            let (mut provider, mut ident) = (None, None);
            for event in tpl.iter().flat_map(|t| t.iter()) {
                let Item::El(_, _, parts) = event else { continue };
                for part in parts {
                    let Item::El(name, _, inner) = part else { continue };
                    if &**name != "System" {
                        continue;
                    }
                    for el in inner {
                        let Item::El(n, attrs, items) = el else { continue };
                        if &**n == "Provider" {
                            provider = attrs.iter().find_map(|(k, v)| match v.as_slice() {
                                [Item::Text(s)] if &**k == "Name" => Some(s.clone()),
                                _ => None,
                            });
                        } else if &**n == "EventID" {
                            if let [one] = items.as_slice() {
                                ident = match one {
                                    Item::Text(s) => Some(s.trim().parse().map_or(Ident::Broken, Ident::Fixed)),
                                    Item::Sub(i, _) => Some(Ident::Sub(*i)),
                                    _ => None,
                                };
                            }
                        }
                    }
                }
            }
            self.labels.insert(at, provider.zip(ident));
        }
        let Some(Some((provider, ident))) = self.labels.get(&at) else { return Ok(None) };
        let i = match ident {
            Ident::Fixed(n) => return Ok(Some((provider.clone(), *n))),
            Ident::Broken => return Err(Damaged),
            Ident::Sub(i) => *i,
        };
        let mut q = p + 14;
        if at == q {
            q = at + 24 + u32at(b, at + 20)?;
        }
        let count = u32at(b, q)?;
        if i >= count || q + 4 + 4 * count > end {
            return Ok(None);
        }
        let mut start = q + 4 + 4 * count;
        for k in 0..i {
            start += u16at(b, q + 4 + 4 * k)?;
        }
        if u16at(b, q + 4 + 4 * i)? != 2 || byte(b, q + 6 + 4 * i)? != 6 {
            return Ok(None);
        }
        Ok(Some((provider.clone(), u16at(b, start)? as i64)))
    }
    fn tree(&mut self, mut p: usize, end: usize, depth: usize, nested: bool) -> Res<Vec<Item>> {
        if depth > DEPTH {
            return Err(Damaged);
        }
        let b = self.b;
        let mut root: Vec<Item> = vec![];
        // Elements that are still open.
        let mut open: Vec<(Rc<str>, Vec<(Rc<str>, Vec<Item>)>, Vec<Item>)> = vec![];
        let mut balanced = true;
        while p < end {
            let token = byte(b, p)?;
            let kind = token & 0x3f;
            let item = match kind {
                0 => break,
                0x0f => {
                    p += 4;
                    continue;
                }
                1 => {
                    p += if nested { 5 } else { 7 };
                    let (name, next) = self.named(p)?;
                    p = next;
                    let mut attrs = vec![];
                    if token & 0x40 != 0 {
                        let stop = p + 4 + u32at(b, p)?;
                        p += 4;
                        if stop > end {
                            return Err(Damaged);
                        }
                        while p < stop && byte(b, p)? & 0x3f == 6 {
                            let (key, next) = self.named(p + 1)?;
                            p = next;
                            let mut val = vec![];
                            while p < stop && matches!(byte(b, p)? & 0x3f, 5 | 8 | 9 | 13 | 14) {
                                let (item, next) = self.leaf(p)?;
                                p = next;
                                val.push(item);
                            }
                            attrs.push((key, val));
                        }
                    }
                    open.push((name, attrs, vec![]));
                    if open.len() + 1 > DEPTH {
                        return Err(Damaged);
                    }
                    continue;
                }
                2 => {
                    p += 1;
                    continue;
                }
                3 | 4 => {
                    p += 1;
                    match open.pop() {
                        Some((n, a, i)) => Item::El(n, a, i),
                        None => {
                            balanced = false;
                            break;
                        }
                    }
                }
                12 => {
                    let (item, next) = self.template(p, end, depth)?;
                    p = next;
                    item
                }
                10 => {
                    p = self.named(p + 1)?.1;
                    continue;
                }
                11 => {
                    p += 3 + 2 * u16at(b, p + 1)?;
                    continue;
                }
                _ => {
                    let (item, next) = self.leaf(p)?;
                    p = next;
                    item
                }
            };
            open.last_mut().map_or(&mut root, |o| &mut o.2).push(item);
        }
        if !balanced {
            return Err(Damaged);
        }
        // An element that was never closed still counts, with what it holds so far.
        while let Some((n, a, i)) = open.pop() {
            open.last_mut().map_or(&mut root, |o| &mut o.2).push(Item::El(n, a, i));
        }
        Ok(root)
    }
    fn leaf(&mut self, mut p: usize) -> Res<(Item, usize)> {
        let b = self.b;
        let kind = byte(b, p)? & 0x3f;
        Ok(match kind {
            5 | 7 => {
                p += if kind == 5 { 2 } else { 1 };
                let end = p + 2 + 2 * u16at(b, p)?;
                (Item::Text(text(b.get(p + 2..end).ok_or(Damaged)?)), end)
            }
            8 => {
                let n = u16at(b, p + 1)?;
                (Item::Text(clean(char::from_u32(n as u32).unwrap_or('\u{fffd}')).to_string()), p + 3)
            }
            9 => {
                let (name, next) = self.named(p + 1)?;
                let s = match &*name {
                    "amp" => "&".into(),
                    "lt" => "<".into(),
                    "gt" => ">".into(),
                    "quot" => "\"".into(),
                    "apos" => "'".into(),
                    _ => format!("&{name};"),
                };
                (Item::Text(s), next)
            }
            13 | 14 => (Item::Sub(u16at(b, p + 1)?, kind == 14), p + 4),
            _ => return Err(Damaged),
        })
    }
    fn template(&mut self, mut p: usize, end: usize, depth: usize) -> Res<(Item, usize)> {
        let b = self.b;
        let at = u32at(b, p + 6)?;
        p += 10;
        let size = u32at(b, at + 20)?;
        let body = at + 24;
        if body + size > b.len() {
            return Err(Damaged);
        }
        if !self.templates.contains_key(&at) {
            self.templates.insert(at, None);
            let made = self.tree(body, body + size, depth + 1, false)?;
            self.templates.insert(at, Some(Rc::new(made)));
        }
        let Some(Some(items)) = self.templates.get(&at).cloned() else { return Err(Damaged) };
        if at == p {
            p = body + size;
        }
        let count = u32at(b, p)?;
        p += 4;
        let mut start = p + 4 * count;
        if start > end {
            return Err(Damaged);
        }
        let mut values = Vec::with_capacity(count);
        for i in 0..count {
            let (length, kind) = (u16at(b, p + 4 * i)?, byte(b, p + 4 * i + 2)?);
            if start + length > end {
                return Err(Damaged);
            }
            values.push(if kind == 0x21 && length > 0 {
                // Fragments normally hold a template. Bare elements omit two header bytes.
                Val::Xml(match self.tree(start, start + length, depth + 1, false) {
                    Ok(t) => t,
                    Err(_) => self.tree(start, start + length, depth + 1, true)?,
                })
            } else {
                value(kind, bytes(b, start, length)?)?
            });
            start += length;
        }
        Ok((Item::Tpl(items, values), start))
    }
}

/// How much one record may still unfold.
struct Left(i64, i64);
impl Left {
    fn spend(&mut self, letters: usize) -> Res<()> {
        self.0 -= 1;
        self.1 -= letters as i64;
        if self.0 < 0 || self.1 < 0 { Err(Damaged) } else { Ok(()) }
    }
}
fn letters(s: &str) -> usize {
    s.chars().count()
}
fn plain(values: &[Val], i: usize) -> String {
    match values.get(i) {
        Some(Val::One(_, s)) => s.clone(),
        Some(Val::Many(v)) => v.join("\n"),
        _ => String::new(),
    }
}
fn add(el: &mut Node, s: &str, left: &mut Left) -> Res<()> {
    if !s.is_empty() {
        left.spend(letters(s))?;
        // Text after a child is never looked at.
        if el.children.is_empty() {
            el.text.push_str(s);
        }
    }
    Ok(())
}
fn empty(values: &[Val], i: usize) -> bool {
    match values.get(i) {
        None | Some(Val::One(0, _)) => true,
        Some(Val::One(_, s)) => s.is_empty(),
        _ => false,
    }
}
fn build(items: &[Item], values: &[Val], parent: &mut Node, left: &mut Left) -> Res<()> {
    for item in items {
        left.spend(0)?;
        match item {
            Item::Text(s) => add(parent, s, left)?,
            Item::Sub(i, _) => match values.get(*i) {
                Some(Val::Xml(v)) => build(v, &[], parent, left)?,
                Some(_) => add(parent, &plain(values, *i), left)?,
                None => {}
            },
            Item::Tpl(t, v) => build(t, v, parent, left)?,
            Item::El(name, attrs, inner) => {
                let mut many: Option<&Vec<String>> = None;
                if let [Item::Sub(i, optional)] = inner.as_slice() {
                    match values.get(*i) {
                        Some(Val::One(0, _)) if *optional => continue,
                        Some(Val::Many(v)) => many = Some(v),
                        _ => {}
                    }
                }
                for k in 0..many.map_or(1, |v| v.len()) {
                    left.spend(letters(name))?;
                    let mut el = Node { name: name.rsplit(':').next().unwrap_or("").to_string(), ..Node::default() };
                    for (key, val) in attrs {
                        if let [Item::Sub(i, true)] = val.as_slice() {
                            if empty(values, *i) {
                                continue;
                            }
                        }
                        let whole: String = val.iter().take(100).map(|v| match v {
                            Item::Text(s) => s.clone(),
                            Item::Sub(i, _) => plain(values, *i),
                            _ => String::new(),
                        }).collect();
                        left.spend(letters(key) + letters(&whole))?;
                        el.attrs.retain(|(k, _)| k != key);
                        el.attrs.push((key.clone(), whole));
                    }
                    match many {
                        None => build(inner, values, &mut el, left)?,
                        Some(v) => {
                            left.spend(letters(&v[k]))?;
                            el.text.clone_from(&v[k]);
                        }
                    }
                    parent.children.push(el);
                }
            }
        }
    }
    Ok(())
}

fn quote(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
fn pairs(out: &mut String, rows: &[(&str, &str)]) {
    out.push('[');
    for (i, (k, v)) in rows.iter().enumerate() {
        out.push_str(if i > 0 { ",[" } else { "[" });
        quote(out, k);
        out.push(',');
        quote(out, v);
        out.push(']');
    }
    out.push(']');
}
impl Node {
    fn attr(&self, key: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| &**k == key).map(|(_, v)| v.as_str())
    }
    fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }
    fn leaves<'n>(&'n self, out: &mut Vec<(&'n str, &'n str)>) {
        for c in &self.children {
            if c.children.is_empty() {
                out.push((&c.name, &c.text));
            }
            c.leaves(out);
        }
    }
}
/// The parts of an event that evidence.py uses. Everything after the record number.
fn parts(el: &Node) -> String {
    let mut s = String::with_capacity(600);
    let Some(system) = el.child("System") else { return ",null]".into() };
    s.push(',');
    match system.child("Provider") {
        None => s.push_str("null"),
        Some(p) => pairs(&mut s, &p.attrs.iter().map(|(k, v)| (&**k, v.as_str())).collect::<Vec<_>>()),
    }
    for key in ["EventID", "Computer", "EventRecordID"] {
        s.push(',');
        quote(&mut s, system.child(key).map_or("", |c| &c.text));
    }
    s.push_str(",[");
    for (i, t) in system.children.iter().filter(|c| c.name == "TimeCreated").enumerate() {
        if i > 0 {
            s.push(',');
        }
        quote(&mut s, t.attr("SystemTime").unwrap_or(""));
    }
    s.push_str("],");
    let data: Vec<(&str, &str)> = el.children.iter().filter(|c| c.name == "EventData").flat_map(|d| &d.children).filter(|c| c.name == "Data")
        .map(|d| (d.attr("Name").unwrap_or(""), d.text.as_str())).collect();
    pairs(&mut s, &data);
    s.push(',');
    let mut user = vec![];
    for c in el.children.iter().filter(|c| c.name == "UserData").flat_map(|u| &u.children) {
        c.leaves(&mut user);
    }
    pairs(&mut s, &user);
    s.push(']');
    s
}

#[derive(Default)]
struct Part {
    rows: Vec<(usize, String)>,
    total: usize,
    skipped: usize,
    damaged: usize,
    changed: bool,
    first: Option<u64>,
    last: Option<u64>,
    gaps: Vec<(u64, u64)>,
}
fn crc(table: &[u32; 256], seed: u32, b: &[u8]) -> u32 {
    !b.iter().fold(!seed, |c, &x| table[((c ^ x as u32) & 0xff) as usize] ^ (c >> 8))
}
fn section(b: &[u8], wanted: &Wanted, table: &[u32; 256]) -> Part {
    let mut out = Part::default();
    let free = u32at(b, 48).unwrap_or(0).min(b.len());
    let head = crc(table, crc(table, 0, &b[..120]), &b[128..512]);
    out.changed = crc(table, 0, b.get(512..free).unwrap_or(&[])) as usize != u32at(b, 52).unwrap_or(0) || head as usize != u32at(b, 124).unwrap_or(0);
    let mut chunk = Chunk { b, names: HashMap::new(), templates: HashMap::new(), labels: HashMap::new() };
    let mut p = 512;
    while p + 28 <= free {
        let (magic, size, stored) = (u32at(b, p).unwrap_or(0), u32at(b, p + 4).unwrap_or(0), u64at(b, p + 8).unwrap_or(0));
        if magic != 0x2a2a || size < 28 || p + size > b.len() {
            out.damaged += 1;
            break;
        }
        let mut one = || -> Res<Option<String>> {
            if let Some((provider, id)) = chunk.label(p + 24, p + size - 4)? {
                let name = provider.to_lowercase();
                let name = if name.starts_with("mssql$") { "mssqlserver" } else { &name };
                if !wanted.get(name).is_some_and(|w| w.contains(&id)) {
                    return Ok(None);
                }
            }
            // Some exports write records without a template. Those omit two header bytes, and read the
            // usual way they give nonsense, with or without an error.
            let usual = |i: &Item| matches!(i, Item::Tpl(..)) || matches!(i, Item::El(name, ..) if &**name == "Event");
            let items = match chunk.tree(p + 24, p + size - 4, 0, false) {
                Ok(items) if items.iter().any(usual) => items,
                _ => chunk.tree(p + 24, p + size - 4, 0, true)?,
            };
            let mut top = Node::default();
            build(&items, &[], &mut top, &mut Left(NODES, LETTERS))?;
            Ok(Some(parts(top.children.first().ok_or(Damaged)?)))
        };
        match one() {
            Err(Damaged) => out.damaged += 1,
            Ok(row) => {
                out.total += 1;
                match row {
                    Some(s) => out.rows.push((out.total, s)),
                    None => out.skipped += 1,
                }
            }
        }
        match out.last {
            None => out.first = Some(stored),
            Some(l) if l.checked_add(1) != Some(stored) => out.gaps.push((l, stored)),
            _ => {}
        }
        out.last = Some(stored);
        p += size;
    }
    out
}

fn run() -> Result<(), String> {
    let path = std::env::args_os().nth(1).ok_or("usage: rootline-fast FILE")?;
    if path == "--version" {
        println!("{PROTOCOL}");
        return Ok(());
    }
    let mut list = String::new();
    std::io::stdin().read_to_string(&mut list).map_err(|e| e.to_string())?;
    let wanted: Wanted = list.lines().filter_map(|l| l.split_once('\t')).map(|(k, v)| (k.to_string(), v.split(',').filter_map(|x| x.parse().ok()).collect())).collect();
    let raw = std::fs::read(path).map_err(|e| e.to_string())?;
    if !raw.starts_with(b"ElfFile\0") {
        return Err("Not a Windows event log file".into());
    }
    let begin = if raw.len() >= 42 { u16at(&raw, 40).unwrap_or(0) } else { 4096 };
    let (mut found, mut damaged) = (vec![], 0);
    let mut at = if begin == 0 { 4096 } else { begin };
    while at + 511 < raw.len() {
        if raw[at..].starts_with(b"ElfChnk\0") {
            found.push((u64at(&raw, at + 24).unwrap_or(0), at));
        } else if raw[at..at + 512].iter().any(|&x| x != 0) {
            damaged += 1;
        }
        at += CHUNK;
    }
    found.sort_unstable();
    let mut table = [0u32; 256];
    for (i, t) in table.iter_mut().enumerate() {
        *t = (0..8).fold(i as u32, |c, _| if c & 1 != 0 { 0xedb8_8320 ^ (c >> 1) } else { c >> 1 });
    }
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get()).min(8);
    let mut out = BufWriter::with_capacity(1 << 20, std::io::stdout().lock());
    let fail = |e: std::io::Error| e.to_string();
    writeln!(out, "{PROTOCOL}").map_err(fail)?;
    let (mut total, mut skipped, mut changed, mut last) = (0usize, 0usize, 0usize, None::<u64>);
    let mut gaps: Vec<(u64, u64)> = vec![];
    // A few blocks per worker at a time keeps memory small for very large logs.
    for batch in found.chunks(workers * 16) {
        let next = AtomicUsize::new(0);
        let done: Mutex<Vec<(usize, Part)>> = Mutex::new(vec![]);
        std::thread::scope(|s| {
            for _ in 0..workers.min(batch.len()) {
                s.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&(_, at)) = batch.get(i) else { break };
                    let part = section(&raw[at..raw.len().min(at + CHUNK)], &wanted, &table);
                    if let Ok(mut d) = done.lock() {
                        d.push((i, part));
                    }
                });
            }
        });
        let mut done = done.into_inner().map_err(|_| "a worker failed")?;
        done.sort_unstable_by_key(|d| d.0);
        for (_, part) in done {
            for (n, row) in &part.rows {
                writeln!(out, "[{}{row}", total + n).map_err(fail)?;
            }
            if let (Some(l), Some(f)) = (last, part.first) {
                if l.checked_add(1) != Some(f) {
                    gaps.push((l, f));
                }
            }
            last = part.last.or(last);
            gaps.extend(part.gaps);
            total += part.total;
            skipped += part.skipped;
            damaged += part.damaged;
            changed += usize::from(part.changed);
        }
    }
    let gaps: Vec<String> = gaps.iter().map(|(a, b)| format!("[{a},{b}]")).collect();
    writeln!(out, "{{\"total\":{total},\"skipped\":{skipped},\"damaged\":{damaged},\"chunks_changed\":{changed},\"gaps\":[{}]}}", gaps.join(",")).map_err(fail)?;
    out.flush().map_err(fail)
}

fn main() {
    if let Err(e) = run() {
        eprintln!("rootline-fast: {e}");
        std::process::exit(1);
    }
}

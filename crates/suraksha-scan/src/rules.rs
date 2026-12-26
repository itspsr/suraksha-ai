//! YARA-*style* rule engine — a documented SUBSET, not YARA.
//!
//! Supported:
//!   rule Name {
//!     meta:            (optional; `key = "value"` lines, description/severity used)
//!     strings:
//!       $a = "text pattern"        (optional modifiers: nocase, wide)
//!       $b = { 4D 5A 90 ?? 00 }    (hex bytes, ?? = wildcard)
//!     condition:
//!       any of them | all of them | N of them | $a | $a and $b | $a or $b
//!   }
//! NOT supported: regex strings, modules (pe/math/...), offsets/at/in,
//! filesize, loops, external variables, string counts (#a), jumps [n-m].
//! Rules using unsupported syntax fail to parse with a clear error rather
//! than silently mis-matching.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Pattern {
    Text { text: String, nocase: bool, wide: bool },
    Hex { bytes: Vec<Option<u8>> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Condition {
    Any,
    All,
    AtLeast(usize),
    /// Boolean expression over string ids, e.g. `($a or $b) and $c`.
    Expr(Expr),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Expr {
    Id(String),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub name: String,
    pub description: Option<String>,
    /// 0..=100, from meta severity (default 70).
    pub severity: f64,
    pub strings: Vec<(String, Pattern)>,
    pub condition: Condition,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMatch {
    pub rule: String,
    pub description: Option<String>,
    pub severity: f64,
    pub matched_strings: Vec<String>,
}

impl Rule {
    pub fn matches(&self, data: &[u8]) -> Option<RuleMatch> {
        let hits: Vec<String> = self
            .strings
            .iter()
            .filter(|(_, p)| pattern_matches(p, data))
            .map(|(id, _)| id.clone())
            .collect();
        let ok = match &self.condition {
            Condition::Any => !hits.is_empty(),
            Condition::All => hits.len() == self.strings.len() && !self.strings.is_empty(),
            Condition::AtLeast(n) => hits.len() >= *n,
            Condition::Expr(e) => eval_expr(e, &hits),
        };
        ok.then(|| RuleMatch {
            rule: self.name.clone(),
            description: self.description.clone(),
            severity: self.severity,
            matched_strings: hits,
        })
    }
}

fn eval_expr(e: &Expr, hits: &[String]) -> bool {
    match e {
        Expr::Id(id) => hits.iter().any(|h| h == id),
        Expr::And(a, b) => eval_expr(a, hits) && eval_expr(b, hits),
        Expr::Or(a, b) => eval_expr(a, hits) || eval_expr(b, hits),
        Expr::Not(a) => !eval_expr(a, hits),
    }
}

fn pattern_matches(p: &Pattern, data: &[u8]) -> bool {
    match p {
        Pattern::Hex { bytes } => {
            !bytes.is_empty()
                && data.len() >= bytes.len()
                && data.windows(bytes.len()).any(|w| {
                    w.iter()
                        .zip(bytes.iter())
                        .all(|(b, pat)| pat.map_or(true, |pb| pb == *b))
                })
        }
        Pattern::Text { text, nocase, wide } => {
            let mut needles = vec![text.as_bytes().to_vec()];
            if *wide {
                // UTF-16LE encoding, as in YARA's `wide` modifier.
                needles.push(text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect());
            }
            needles.iter().any(|needle| {
                if needle.is_empty() || data.len() < needle.len() {
                    return false;
                }
                if *nocase {
                    let hay: Vec<u8> = data.iter().map(|b| b.to_ascii_lowercase()).collect();
                    let ndl: Vec<u8> = needle.iter().map(|b| b.to_ascii_lowercase()).collect();
                    hay.windows(ndl.len()).any(|w| w == ndl.as_slice())
                } else {
                    data.windows(needle.len()).any(|w| w == needle.as_slice())
                }
            })
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
}

impl RuleSet {
    pub fn bundled() -> Self {
        // Parsed from the same text shipped in rules/bundled.yar-subset;
        // a test asserts both stay in sync and parse cleanly.
        Self::parse(BUNDLED_RULES).expect("bundled rules must parse")
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let mut rules = Vec::new();
        let mut rest = strip_comments(text);
        loop {
            rest = rest.trim_start().to_string();
            if rest.is_empty() {
                break;
            }
            let (rule, remainder) = parse_one_rule(&rest)?;
            rules.push(rule);
            rest = remainder;
        }
        Ok(RuleSet { rules })
    }

    pub fn scan(&self, data: &[u8]) -> Vec<RuleMatch> {
        self.rules.iter().filter_map(|r| r.matches(data)).collect()
    }
}

pub const BUNDLED_RULES: &str = include_str!("../rules/bundled.yar-subset");

fn strip_comments(text: &str) -> String {
    // Remove // line comments outside of quoted strings (subset simplification).
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        let mut in_str = false;
        let mut cut = line.len();
        let bytes = line.as_bytes();
        let mut i = 0;
        while i + 1 < bytes.len() {
            match bytes[i] {
                b'"' => in_str = !in_str,
                b'/' if !in_str && bytes[i + 1] == b'/' => {
                    cut = i;
                    break;
                }
                _ => {}
            }
            i += 1;
        }
        out.push_str(&line[..cut]);
        out.push('\n');
    }
    out
}

fn parse_one_rule(text: &str) -> Result<(Rule, String), String> {
    let text = text.trim_start();
    let after = text
        .strip_prefix("rule")
        .ok_or_else(|| format!("expected `rule`, got: {:.40}", text))?;
    let brace = after.find('{').ok_or("rule missing `{`")?;
    let name = after[..brace].trim().to_string();
    if name.is_empty() || !name.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return Err(format!("invalid rule name: {name:?}"));
    }
    // Find matching close brace, ignoring braces inside quotes / hex blocks
    // are balanced themselves, so plain depth counting works for the subset.
    let body_start = brace + 1;
    let mut depth = 1i32;
    let mut in_str = false;
    let mut end = None;
    for (i, c) in after[body_start..].char_indices() {
        match c {
            '"' => in_str = !in_str,
            '{' if !in_str => depth += 1,
            '}' if !in_str => {
                depth -= 1;
                if depth == 0 {
                    end = Some(body_start + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let end = end.ok_or("rule missing closing `}`")?;
    let body = &after[body_start..end];
    let remainder = after[end + 1..].to_string();

    let (mut description, mut severity) = (None, 70.0f64);
    let mut strings: Vec<(String, Pattern)> = Vec::new();
    let mut condition: Option<Condition> = None;
    let mut section = "";
    for raw in body.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        match line {
            "meta:" => section = "meta",
            "strings:" => section = "strings",
            "condition:" => section = "condition",
            _ => match section {
                "meta" => {
                    if let Some((k, v)) = line.split_once('=') {
                        let v = v.trim().trim_matches('"');
                        match k.trim() {
                            "description" => description = Some(v.to_string()),
                            "severity" => {
                                severity = v.parse().map_err(|_| "bad meta severity")?
                            }
                            _ => {}
                        }
                    }
                }
                "strings" => strings.push(parse_string_def(line)?),
                "condition" => {
                    let prev = condition.take().map(|_| ()).unwrap_or(());
                    let _ = prev;
                    condition = Some(parse_condition(line)?);
                }
                _ => return Err(format!("line outside any section: {line}")),
            },
        }
    }
    if strings.is_empty() {
        return Err(format!("rule {name} has no strings"));
    }
    let condition = condition.ok_or_else(|| format!("rule {name} has no condition"))?;
    Ok((
        Rule { name, description, severity: severity.clamp(0.0, 100.0), strings, condition },
        remainder,
    ))
}

fn parse_string_def(line: &str) -> Result<(String, Pattern), String> {
    let (id, rest) = line
        .split_once('=')
        .ok_or_else(|| format!("bad string definition: {line}"))?;
    let id = id.trim().to_string();
    if !id.starts_with('$') || id.len() < 2 {
        return Err(format!("string id must look like $a: {id}"));
    }
    let rest = rest.trim();
    if let Some(hex) = rest.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
        let mut bytes = Vec::new();
        for tok in hex.split_whitespace() {
            if tok == "??" {
                bytes.push(None);
            } else {
                bytes.push(Some(
                    u8::from_str_radix(tok, 16)
                        .map_err(|_| format!("bad hex byte {tok:?} (jumps/wildcard nibbles unsupported)"))?,
                ));
            }
        }
        if bytes.is_empty() {
            return Err("empty hex pattern".into());
        }
        return Ok((id, Pattern::Hex { bytes }));
    }
    if rest.starts_with('/') {
        return Err("regex strings are not supported in this subset".into());
    }
    let close = rest[1..].find('"').ok_or("unterminated text pattern")? + 1;
    if !rest.starts_with('"') {
        return Err(format!("unsupported string definition: {line}"));
    }
    let text = rest[1..close].to_string();
    let modifiers = &rest[close + 1..];
    let (mut nocase, mut wide) = (false, false);
    for m in modifiers.split_whitespace() {
        match m {
            "nocase" => nocase = true,
            "wide" => wide = true,
            other => return Err(format!("unsupported string modifier: {other}")),
        }
    }
    Ok((id, Pattern::Text { text, nocase, wide }))
}

fn parse_condition(line: &str) -> Result<Condition, String> {
    let lower = line.to_ascii_lowercase();
    let norm = lower.trim().trim_end_matches(';').trim();
    match norm {
        "any of them" => return Ok(Condition::Any),
        "all of them" => return Ok(Condition::All),
        _ => {}
    }
    if let Some(n) = norm.strip_suffix(" of them") {
        if let Ok(n) = n.trim().parse::<usize>() {
            return Ok(Condition::AtLeast(n));
        }
    }
    // Boolean expression over $ids with and/or/not and parentheses.
    let tokens = tokenize_expr(norm)?;
    let mut pos = 0;
    let expr = parse_or(&tokens, &mut pos)?;
    if pos != tokens.len() {
        return Err(format!("unsupported condition: {line}"));
    }
    Ok(Condition::Expr(expr))
}

#[derive(Debug, PartialEq)]
enum Tok {
    Id(String),
    And,
    Or,
    Not,
    LParen,
    RParen,
}

fn tokenize_expr(s: &str) -> Result<Vec<Tok>, String> {
    let mut toks = Vec::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => {}
            '(' => toks.push(Tok::LParen),
            ')' => toks.push(Tok::RParen),
            '$' => {
                let mut id = String::from("$");
                while let Some(&n) = chars.peek() {
                    if n.is_alphanumeric() || n == '_' {
                        id.push(chars.next().unwrap());
                    } else {
                        break;
                    }
                }
                if id.len() < 2 {
                    return Err("bare $ in condition".into());
                }
                toks.push(Tok::Id(id));
            }
            c if c.is_alphabetic() => {
                let mut w = String::from(c);
                while let Some(&n) = chars.peek() {
                    if n.is_alphabetic() {
                        w.push(chars.next().unwrap());
                    } else {
                        break;
                    }
                }
                toks.push(match w.as_str() {
                    "and" => Tok::And,
                    "or" => Tok::Or,
                    "not" => Tok::Not,
                    other => return Err(format!("unsupported condition keyword: {other}")),
                });
            }
            other => return Err(format!("unsupported character in condition: {other}")),
        }
    }
    Ok(toks)
}

fn parse_or(toks: &[Tok], pos: &mut usize) -> Result<Expr, String> {
    let mut lhs = parse_and(toks, pos)?;
    while toks.get(*pos) == Some(&Tok::Or) {
        *pos += 1;
        lhs = Expr::Or(Box::new(lhs), Box::new(parse_and(toks, pos)?));
    }
    Ok(lhs)
}
fn parse_and(toks: &[Tok], pos: &mut usize) -> Result<Expr, String> {
    let mut lhs = parse_atom(toks, pos)?;
    while toks.get(*pos) == Some(&Tok::And) {
        *pos += 1;
        lhs = Expr::And(Box::new(lhs), Box::new(parse_atom(toks, pos)?));
    }
    Ok(lhs)
}
fn parse_atom(toks: &[Tok], pos: &mut usize) -> Result<Expr, String> {
    match toks.get(*pos) {
        Some(Tok::Not) => {
            *pos += 1;
            Ok(Expr::Not(Box::new(parse_atom(toks, pos)?)))
        }
        Some(Tok::LParen) => {
            *pos += 1;
            let e = parse_or(toks, pos)?;
            if toks.get(*pos) != Some(&Tok::RParen) {
                return Err("missing ) in condition".into());
            }
            *pos += 1;
            Ok(e)
        }
        Some(Tok::Id(id)) => {
            *pos += 1;
            Ok(Expr::Id(id.clone()))
        }
        _ => Err("unexpected token in condition".into()),
    }
}

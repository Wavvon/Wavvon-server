//! A fixed code for every refusal (Wavvon-server#633).
//!
//! Handlers refuse with English text. `refusal-codes.json` names each refusal
//! template with a code that never changes, and the response layer
//! (`server::attach_request_id`) sends that code, and the values that filled
//! the template's `{}` holes, in two headers beside the unchanged text. A
//! client translates by code and falls back to the text; a language pack is
//! keyed by the same codes.
//!
//! Changing a refusal's wording means changing its template here and keeping
//! its code; a new refusal needs a new entry. The tests below read the source
//! and fail on a refusal with no entry and on an entry nothing produces.

use std::sync::OnceLock;

use regex::{Regex, RegexSet};
use serde::Deserialize;

/// The code header: one of the registry's codes.
pub const CODE_HEADER: &str = "x-wavvon-error-code";
/// The values of the template's holes, as a JSON array of strings, escaped
/// to ASCII so it fits a header.
pub const ARGS_HEADER: &str = "x-wavvon-error-args";

#[derive(Deserialize)]
struct Entry {
    code: String,
    template: String,
}

struct Registry {
    codes: Vec<String>,
    set: RegexSet,
    each: Vec<Regex>,
    /// The template's length without its holes: the most specific match wins.
    weight: Vec<usize>,
}

fn pattern(template: &str) -> String {
    let parts: Vec<String> = template.split("{}").map(regex::escape).collect();
    format!("(?s)^{}$", parts.join("(.*?)"))
}

fn registry() -> &'static Registry {
    static REG: OnceLock<Registry> = OnceLock::new();
    REG.get_or_init(|| {
        let entries: Vec<Entry> = serde_json::from_str(include_str!("../refusal-codes.json"))
            .expect("refusal-codes.json is valid");
        let patterns: Vec<String> = entries.iter().map(|e| pattern(&e.template)).collect();
        Registry {
            set: RegexSet::new(&patterns).expect("refusal patterns compile"),
            each: patterns
                .iter()
                .map(|p| Regex::new(p).expect("refusal pattern compiles"))
                .collect(),
            weight: entries
                .iter()
                .map(|e| e.template.replace("{}", "").len())
                .collect(),
            codes: entries.into_iter().map(|e| e.code).collect(),
        }
    })
}

fn is_code(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The code and hole values for a refusal body: plain text, or JSON whose
/// `error` is either a code already or text.
pub fn classify(body: &str) -> Option<(String, Vec<String>)> {
    let text = match serde_json::from_str::<serde_json::Value>(body) {
        Ok(serde_json::Value::Object(o)) => match o.get("error") {
            Some(serde_json::Value::String(s)) => s.clone(),
            _ => return None,
        },
        _ => body.to_string(),
    };
    if is_code(&text) {
        return Some((text, Vec::new()));
    }
    let reg = registry();
    let best = reg
        .set
        .matches(&text)
        .into_iter()
        .max_by_key(|&i| reg.weight[i])?;
    let args = reg.each[best]
        .captures(&text)
        .map(|c| {
            c.iter()
                .skip(1)
                .map(|m| m.map_or(String::new(), |m| m.as_str().to_string()))
                .collect()
        })
        .unwrap_or_default();
    Some((reg.codes[best].clone(), args))
}

/// `args` as a JSON array with every non-ASCII character escaped, so the
/// value is a valid header.
pub fn args_header(args: &[String]) -> String {
    let json = serde_json::to_string(args).unwrap_or_else(|_| "[]".into());
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c.is_ascii() && !c.is_ascii_control() {
            out.push(c);
        } else {
            let mut buf = [0u16; 2];
            for unit in c.encode_utf16(&mut buf) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn text_finds_its_code_and_values() {
        let (code, args) = classify("Channel 'general' already exists").unwrap();
        assert_eq!(code, "channel_already_exists");
        assert_eq!(args, vec!["general".to_string()]);
        let (code, _) = classify(r#"{"error":"token_expired"}"#).unwrap();
        assert_eq!(code, "token_expired");
        assert!(classify("nothing the hub says").is_none());
    }

    #[test]
    fn args_are_ascii() {
        assert_eq!(args_header(&["città".into()]), r#"["citt\u00e0"]"#);
    }

    #[test]
    fn codes_are_unique_and_plain() {
        let entries: Vec<Entry> =
            serde_json::from_str(include_str!("../refusal-codes.json")).unwrap();
        let mut seen = HashSet::new();
        for e in &entries {
            assert!(is_code(&e.code), "{} is not a plain code", e.code);
            assert!(seen.insert(e.code.clone()), "{} is listed twice", e.code);
        }
    }

    /// The refusal texts written in the source, as templates with `{}` holes.
    fn source_templates() -> HashSet<String> {
        let stat = Regex::new(
            r#"StatusCode::([A-Z_]+)\s*,\s*"((?:[^"\\]|\\.)*)"\s*(?:\.(?:to_string|to_owned|into)\(\)|,?\s*\))"#,
        )
        .unwrap();
        let fmt =
            Regex::new(r#"StatusCode::([A-Z_]+)\s*,\s*format!\(\s*"((?:[^"\\]|\\.)*)""#).unwrap();
        let helper = Regex::new(
            r#"\b(?:bad|forbidden|not_found|conflict|unauthorized|bad_request|refuse|gone)\(\s*"((?:[^"\\]|\\.)*)""#,
        )
        .unwrap();
        let hole = Regex::new(r"\{[^{}]*\}").unwrap();
        let unescape = |s: &str| {
            s.replace("\\\"", "\"")
                .replace("\\n", "\n")
                .replace("\\\\", "\\")
        };
        let mut out = HashSet::new();
        // The hub's own source, and the rate limiter it shares with the farm.
        let crate_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut stack = vec![crate_dir.join("src"), crate_dir.join("../rate-limit/src")];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if path.extension().is_none_or(|e| e != "rs") || path.ends_with("refusal_codes.rs")
                {
                    continue;
                }
                let src = std::fs::read_to_string(&path).unwrap();
                for c in stat.captures_iter(&src) {
                    if &c[1] != "INTERNAL_SERVER_ERROR" && &c[1] != "OK" {
                        out.insert(unescape(&c[2]));
                    }
                }
                for c in fmt.captures_iter(&src) {
                    if &c[1] != "INTERNAL_SERVER_ERROR" {
                        out.insert(hole.replace_all(&unescape(&c[2]), "{}").into_owned());
                    }
                }
                for c in helper.captures_iter(&src) {
                    out.insert(unescape(&c[1]));
                }
            }
        }
        out.retain(|t| t.replace("{}", "").trim().len() > 3);
        out
    }

    #[test]
    fn every_refusal_in_the_source_has_a_code_and_every_code_a_refusal() {
        let entries: Vec<Entry> =
            serde_json::from_str(include_str!("../refusal-codes.json")).unwrap();
        let listed: HashSet<String> = entries.into_iter().map(|e| e.template).collect();
        let found = source_templates();
        let mut missing: Vec<_> = found.difference(&listed).collect();
        missing.sort();
        assert!(
            missing.is_empty(),
            "refusals with no entry in refusal-codes.json (add one, with a new code): {missing:#?}"
        );
        let mut stale: Vec<_> = listed.difference(&found).collect();
        stale.sort();
        assert!(
            stale.is_empty(),
            "entries in refusal-codes.json no refusal produces (reworded? keep the code, change the template): {stale:#?}"
        );
    }
}

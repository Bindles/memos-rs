use serde_json::{json, Value};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Property {
    pub title: String,
    pub has_link: bool,
    pub has_code: bool,
    pub has_task_list: bool,
    pub has_incomplete_tasks: bool,
    pub has_inline_image: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Extracted {
    pub tags: Vec<String>,
    pub property: Property,
}

pub fn property_json(p: &Property) -> Value {
    json!({
        "title": p.title,
        "hasLink": p.has_link,
        "hasCode": p.has_code,
        "hasTaskList": p.has_task_list,
        "hasIncompleteTasks": p.has_incomplete_tasks,
        "hasInlineImage": p.has_inline_image,
    })
}

pub fn extract(content: &str) -> Extracted {
    let mut tags: Vec<String> = Vec::new();
    let mut prop = Property::default();
    let mut in_fence: Option<String> = None;
    let mut first_block_checked = false;
    let mut first_block_is_h1 = false;

    for line in content.lines() {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if let Some(marker) = &in_fence {
            if trimmed.starts_with(marker.as_str()) {
                in_fence = None;
            }
            prop.has_code = true;
            continue;
        }
        if indent <= 3 && (trimmed.starts_with("```") || trimmed.starts_with("~~~")) {
            in_fence = Some(trimmed[..3].to_string());
            prop.has_code = true;
            first_block_checked = true;
            continue;
        }
        if line.starts_with("    ") || line.starts_with('\t') {
            if !trimmed.is_empty() {
                prop.has_code = true;
                first_block_checked = true;
            }
            continue;
        }
        if trimmed.is_empty() {
            continue;
        }
        if !first_block_checked {
            first_block_checked = true;
            if let Some(rest) = trimmed.strip_prefix("# ") {
                prop.title = decode_inline(rest.trim()).trim().to_string();
                first_block_is_h1 = false;
            }
        }
        let _ = first_block_is_h1;
        // Task list marker
        let mut text_line = trimmed.to_string();
        for marker in [
            "- [ ] ", "- [x] ", "- [X] ", "* [ ] ", "* [x] ", "+ [ ] ", "+ [x] ",
        ] {
            if let Some(rest) = text_line.strip_prefix(marker) {
                prop.has_task_list = true;
                if marker.contains("[ ]") {
                    prop.has_incomplete_tasks = true;
                }
                text_line = rest.to_string();
                break;
            }
        }
        if text_line == "- [ ]" || text_line == "- [x]" {
            prop.has_task_list = true;
            if text_line == "- [ ]" {
                prop.has_incomplete_tasks = true;
            }
            continue;
        }
        scan_inline(&text_line, &mut prop, &mut tags);
    }
    // Deduplicate tags preserving order.
    let mut seen = std::collections::HashSet::new();
    tags.retain(|t| seen.insert(t.clone()));
    Extracted {
        tags,
        property: prop,
    }
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn scan_inline(line: &str, prop: &mut Property, tags: &mut Vec<String>) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &line[i..];
        if rest.starts_with('`') {
            prop.has_code = true;
            let ticks = rest.chars().take_while(|&c| c == '`').count();
            let marker = "`".repeat(ticks);
            if let Some(end) = rest[ticks..].find(&marker) {
                i += ticks + end + ticks;
                continue;
            }
            i += ticks;
            continue;
        }
        if rest.starts_with("![") {
            if let Some((alt, url_end)) = parse_bracket_link(rest, 2) {
                prop.has_inline_image = true;
                let _ = alt;
                i += url_end;
                continue;
            }
        }
        if rest.starts_with('[') {
            if let Some((text, url_end)) = parse_bracket_link(rest, 1) {
                prop.has_link = true;
                let _ = text;
                i += url_end;
                continue;
            }
        }
        if rest.starts_with("http://") || rest.starts_with("https://") || rest.starts_with("www.") {
            prop.has_link = true;
            i += rest
                .find(|c: char| c.is_whitespace() || c == ')' || c == '>' || c == '"' || c == '\'')
                .unwrap_or(rest.len());
            continue;
        }
        if let Some(inner) = rest.strip_prefix('<') {
            if inner.starts_with("http://") || inner.starts_with("https://") {
                prop.has_link = true;
                if let Some(end) = inner.find('>') {
                    i += end + 2;
                    continue;
                }
            }
        }
        let ch = rest.chars().next().unwrap();
        if ch == '#' {
            let prev = line[..i].chars().next_back();
            let prev_ok = prev
                .map(|p| !is_word_char(p) && p != '&' && p != '#')
                .unwrap_or(true);
            if prev_ok {
                let after = &rest[1..];
                if let Some(tag) = scan_tag(after) {
                    let value = tag.trim_end_matches('/');
                    if !value.is_empty() && value.chars().any(is_word_char) {
                        append_tag_hierarchy(tags, value);
                        i += 1 + tag.len();
                        continue;
                    }
                }
            }
        }
        i += ch.len_utf8();
    }
}

fn parse_bracket_link(input: &str, prefix_len: usize) -> Option<(String, usize)> {
    // input starts with "[" or "!["
    let mut depth = 0i32;
    let mut text_end = None;
    for (idx, ch) in input[prefix_len..].char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => {
                if depth == 0 {
                    text_end = Some(prefix_len + idx);
                    break;
                }
                depth -= 1;
            }
            '\n' => return None,
            _ => {}
        }
    }
    let text_end = text_end?;
    let rest = &input[text_end + 1..];
    if !rest.starts_with('(') {
        return None;
    }
    let close = rest.find(')')?;
    let text = input[prefix_len..text_end].to_string();
    Some((text, text_end + 1 + close + 1))
}

fn scan_tag(input: &str) -> Option<String> {
    let mut out = String::new();
    let mut last_slash = false;
    for ch in input.chars() {
        if is_word_char(ch) || ch == '-' || ch == '/' {
            if ch == '/' {
                if out.is_empty() || last_slash {
                    break;
                }
                last_slash = true;
            } else {
                last_slash = false;
            }
            out.push(ch);
        } else if ch.is_alphabetic() || (ch as u32) >= 0x1F000 {
            out.push(ch);
            last_slash = false;
        } else {
            break;
        }
    }
    if out.is_empty() || out.chars().all(|c| c == '/' || c == '-') {
        return None;
    }
    Some(out)
}

fn append_tag_hierarchy(tags: &mut Vec<String>, value: &str) {
    let mut start = 0usize;
    for (idx, ch) in value.char_indices() {
        if ch == '/' {
            tags.push(value[start..idx].to_string());
            start = idx + 1;
        }
    }
    tags.push(value.to_string());
    let _ = start;
}

fn decode_entities(input: &str) -> String {
    input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
}

fn decode_inline(input: &str) -> String {
    let mut out = String::new();
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(ch);
        }
    }
    decode_entities(&out)
}

/// Generate a plain-text snippet of at most 160 runes, ending in "…" when cut.
pub fn snippet(content: &str) -> String {
    let mut buf = String::new();
    let mut in_fence: Option<String> = None;
    for line in content.lines() {
        let trimmed = line.trim_start();
        if let Some(marker) = &in_fence {
            if trimmed.starts_with(marker.as_str()) {
                in_fence = None;
            }
            continue;
        }
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = Some(trimmed[..3].to_string());
            continue;
        }
        if line.starts_with("    ") || line.starts_with('\t') {
            continue;
        }
        let mut text = trimmed.to_string();
        while text.starts_with('>') {
            text = text.trim_start_matches('>').trim_start().to_string();
        }
        if let Some(rest) = text.strip_prefix("# ") {
            text = rest.to_string();
        } else if let Some(rest) = text.strip_prefix("## ") {
            text = rest.to_string();
        } else if let Some(rest) = text.strip_prefix("### ") {
            text = rest.to_string();
        }
        for marker in [
            "- [ ] ", "- [x] ", "- [X] ", "* [ ] ", "* [x] ", "+ [ ] ", "+ [x] ", "- ", "* ", "+ ",
        ] {
            if let Some(rest) = text.strip_prefix(marker) {
                text = rest.to_string();
                break;
            }
        }
        if text.is_empty() {
            continue;
        }
        let plain = inline_plain(&text);
        if !plain.is_empty() {
            if !buf.is_empty() && !buf.ends_with(' ') {
                buf.push(' ');
            }
            buf.push_str(&plain);
        }
    }
    let collapsed: String = buf.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_at_word(&collapsed, 160)
}

fn inline_plain(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut out = String::new();
    while i < bytes.len() {
        let rest = &input[i..];
        if rest.starts_with('`') {
            let ticks = rest.chars().take_while(|&c| c == '`').count();
            let marker = "`".repeat(ticks);
            if let Some(end) = rest[ticks..].find(&marker) {
                out.push_str(&decode_entities(&rest[ticks..ticks + end]));
                i += ticks + end + ticks;
                continue;
            }
        }
        if rest.starts_with("![") {
            if let Some((alt, end)) = parse_bracket_link(rest, 2) {
                out.push_str(&inline_plain(&alt));
                i += end;
                continue;
            }
        }
        if rest.starts_with('[') {
            if let Some((text, end)) = parse_bracket_link(rest, 1) {
                out.push_str(&inline_plain(&text));
                i += end;
                continue;
            }
        }
        if rest.starts_with("**") || rest.starts_with("__") || rest.starts_with("~~") {
            i += 2;
            continue;
        }
        if rest.starts_with('<') {
            if let Some(end) = rest.find('>') {
                let inner = &rest[1..end];
                if inner.starts_with("http://") || inner.starts_with("https://") {
                    out.push_str(inner);
                }
                i += end + 1;
                continue;
            }
        }
        let ch = rest.chars().next().unwrap();
        if ch == '\\' {
            if let Some(next) = rest[1..].chars().next() {
                out.push(next);
                i += 1 + next.len_utf8();
                continue;
            }
        }
        if ch == '*' || ch == '_' || ch == '~' {
            // Strip emphasis markers when they surround text.
            i += ch.len_utf8();
            continue;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    decode_entities(&out).trim().to_string()
}

fn truncate_at_word(text: &str, max: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max {
        return text.to_string();
    }
    let mut cut = max;
    while cut > 0 && !chars[cut].is_whitespace() {
        cut -= 1;
    }
    if cut == 0 {
        cut = max;
    }
    let mut out: String = chars[..cut].iter().collect();
    out = out.trim_end().to_string();
    out.push('…');
    out
}

pub fn payload_for(content: &str, location: Option<&Value>) -> Value {
    let extracted = extract(content);
    let mut payload = serde_json::Map::new();
    let mut prop = serde_json::Map::new();
    let p = &extracted.property;
    if !p.title.is_empty() {
        prop.insert("title".into(), Value::String(p.title.clone()));
    }
    if p.has_link {
        prop.insert("hasLink".into(), Value::Bool(true));
    }
    if p.has_code {
        prop.insert("hasCode".into(), Value::Bool(true));
    }
    if p.has_task_list {
        prop.insert("hasTaskList".into(), Value::Bool(true));
    }
    if p.has_incomplete_tasks {
        prop.insert("hasIncompleteTasks".into(), Value::Bool(true));
    }
    if p.has_inline_image {
        prop.insert("hasInlineImage".into(), Value::Bool(true));
    }
    payload.insert("property".into(), Value::Object(prop));
    payload.insert("tags".into(), json!(extracted.tags));
    if let Some(loc) = location {
        payload.insert("location".into(), loc.clone());
    }
    Value::Object(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_and_property_match_oracle_shape() {
        let ex =
            extract("Hello #world #work/project https://example.com\n\n- [ ] task\n\n# Heading");
        assert_eq!(ex.tags, vec!["world", "work", "work/project"]);
        assert!(ex.property.has_link);
        assert!(ex.property.has_task_list);
        assert!(ex.property.has_incomplete_tasks);
        assert!(!ex.property.has_code);
        assert_eq!(
            snippet("Hello #world #work/project https://example.com\n\n- [ ] task\n\n# Heading"),
            "Hello #world #work/project https://example.com task Heading"
        );
    }

    #[test]
    fn code_and_links_are_not_tags() {
        let ex = extract("`#notatag` [x](#no) ![img](u) #yes");
        assert_eq!(ex.tags, vec!["yes"]);
        assert!(ex.property.has_code);
        assert!(ex.property.has_link);
        assert!(ex.property.has_inline_image);
    }

    #[test]
    fn heading_title_is_first_block() {
        let ex = extract("# Title *here*\nbody #tag");
        assert_eq!(ex.property.title, "Title *here*");
        assert_eq!(ex.tags, vec!["tag"]);
    }
}

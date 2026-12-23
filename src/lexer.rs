use unicode_normalization::UnicodeNormalization;

const MAX_NESTING: u8 = 4;
const MAX_FIELDS: u8 = 12;

#[derive(Debug, Clone, PartialEq)]
pub enum Tok {
    Name(String),
    Str(String),
    Op(char),
    Newline,
    // more f-strings inside each other than anyone writes
    TooDeep,
}

#[derive(Debug, Clone)]
pub struct Token {
    pub tok: Tok,
    pub line: u32,
    // written as pieces, like 'sys' + 'tem'
    pub split: bool,
    pub column: u32,
}

pub fn lex(src: &str) -> Vec<Token> {
    let chars: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut embedded = Vec::new();
    lex_into(&chars, 1, 0, &mut out, &mut embedded);
    out.append(&mut embedded);
    fold_joins(join_strings(out))
}

fn lex_into(c: &[char], mut line: u32, nesting: u8, out: &mut Vec<Token>, embedded: &mut Vec<Token>) {
    let mut i = 0;
    let mut depth = 0u32;
    let mut line_start = 0;
    while i < c.len() {
        let ch = c[i];
        let start_line = line;
        let column = (i - line_start) as u32;
        let mut push = |tok| out.push(Token { tok, line: start_line, split: false, column });
        if ch == '\n' {
            if depth == 0 {
                push(Tok::Newline);
            }
            line += 1;
            i += 1;
            line_start = i;
        } else if ch == '#' {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if ch == '\\' && c.get(i + 1) == Some(&'\n') {
            line += 1;
            i += 2;
        } else if ch == '\\' && c.get(i + 1) == Some(&'\r') && c.get(i + 2) == Some(&'\n') {
            line += 1;
            i += 3;
        } else if ch.is_whitespace() {
            i += 1;
        } else if ch.is_alphabetic() || ch == '_' || is_wide_underscore(ch) || ch == '"' || ch == '\'' {
            let begin = i;
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_' || is_wide_underscore(c[i])) {
                i += 1;
            }
            let word: String = c[begin..i].iter().collect();
            let quoted = matches!(c.get(i), Some('"' | '\''));
            if !(quoted && is_string_prefix(&word)) {
                push(Tok::Name(plain_name(word)));
                continue;
            }
            let prefix = word.to_ascii_lowercase();
            let format = prefix.contains('f') || prefix.contains('t');
            let (value, body, next) = read_string(c, i, prefix.contains('r'), format, 0);
            push(Tok::Str(value));
            line += c[i..next].iter().filter(|c| **c == '\n').count() as u32;
            i = next;
            if format {
                lex_format_fields(&c[body.0..body.1], start_line, nesting, out, embedded);
            }
        } else if ch.is_ascii_digit() {
            while i < c.len() && (c[i].is_ascii_alphanumeric() || c[i] == '_' || c[i] == '.') {
                i += 1;
            }
            push(Tok::Op('0'));
        } else {
            match ch {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth = depth.saturating_sub(1),
                _ => {}
            }
            push(if ch == ';' { Tok::Newline } else { Tok::Op(ch) });
            i += 1;
        }
    }
}

// Python reads these as _ inside a name
fn is_wide_underscore(c: char) -> bool {
    matches!(c, '\u{FE33}' | '\u{FE34}' | '\u{FE4D}'..='\u{FE4F}' | '\u{FF3F}')
}

pub fn is_lookalike(c: char) -> bool {
    matches!(c as u32, 0x1D400..=0x1D7FF | 0xFF01..=0xFF5E) || is_wide_underscore(c)
}

// Python reads names this way too, so a long s still means s
fn plain_name(word: String) -> String {
    if word.is_ascii() || word.contains(is_lookalike) { word } else { word.nfkc().collect() }
}

fn is_string_prefix(word: &str) -> bool {
    word.len() <= 2 && word.chars().all(|c| "rRbBuUfFtT".contains(c))
}

fn read_string(c: &[char], at: usize, raw: bool, format: bool, depth: u8) -> (String, (usize, usize), usize) {
    let quote = c[at];
    let triple = c.get(at + 1) == Some(&quote) && c.get(at + 2) == Some(&quote);
    let begin = at + if triple { 3 } else { 1 };
    let mut value = String::new();
    let mut i = begin;
    while i < c.len() {
        if c[i] == quote && (!triple || (c.get(i + 1) == Some(&quote) && c.get(i + 2) == Some(&quote))) {
            return (value, (begin, i), i + if triple { 3 } else { 1 });
        }
        if c[i] == '\n' && !triple {
            break;
        }
        if format && c[i] == '{' {
            let end = if c.get(i + 1) == Some(&'{') { i + 2 } else { read_field(c, i + 1, depth).1 + 1 }.min(c.len());
            value.extend(&c[i..end]);
            i = end;
            continue;
        }
        if c[i] == '\\' && i + 1 < c.len() && !(format && c[i + 1] == '{') {
            if raw {
                value.push('\\');
                value.push(c[i + 1]);
                i += 2;
            } else {
                i = unescape(c, i + 1, &mut value);
            }
            continue;
        }
        value.push(c[i]);
        i += 1;
    }
    (value, (begin, i), i)
}

fn unescape(c: &[char], i: usize, value: &mut String) -> usize {
    let number = |from: usize, max: usize, radix: u32| {
        let digits: String = c[from.min(c.len())..].iter().take(max).take_while(|d| d.is_digit(radix)).collect();
        let decoded = u32::from_str_radix(&digits, radix).ok().and_then(char::from_u32);
        (decoded, from + digits.len())
    };
    let (decoded, next) = match c[i] {
        // \N{FULL STOP}
        'N' if c.get(i + 1) == Some(&'{') => {
            let end = c[i..].iter().take(60).position(|x| *x == '}').map(|at| i + at);
            let named = end.and_then(|end| named(&c[i + 2..end].iter().collect::<String>().to_ascii_uppercase()).map(|ch| (Some(ch), end + 1)));
            named.unwrap_or((Some('N'), i + 1))
        }
        '\n' => return i + 1,
        '\r' if c.get(i + 1) == Some(&'\n') => return i + 2,
        'n' => (Some('\n'), i + 1),
        't' => (Some('\t'), i + 1),
        'r' => (Some('\r'), i + 1),
        'x' => number(i + 1, 2, 16),
        'u' => number(i + 1, 4, 16),
        'U' => number(i + 1, 8, 16),
        '0'..='7' => number(i, 3, 8),
        other => (Some(other), i + 1),
    };
    value.extend(decoded);
    next
}

// the plain characters Python lets you spell out by name
fn named(name: &str) -> Option<char> {
    let letter = |rest: &str| rest.chars().next().filter(|l| rest.len() == 1 && l.is_ascii_uppercase());
    if let Some(l) = name.strip_prefix("LATIN SMALL LETTER ").and_then(letter) {
        return Some(l.to_ascii_lowercase());
    }
    if let Some(l) = name.strip_prefix("LATIN CAPITAL LETTER ").and_then(letter) {
        return Some(l);
    }
    let others = [
        ("DIGIT ZERO", '0'), ("DIGIT ONE", '1'), ("DIGIT TWO", '2'), ("DIGIT THREE", '3'), ("DIGIT FOUR", '4'), ("DIGIT FIVE", '5'),
        ("DIGIT SIX", '6'), ("DIGIT SEVEN", '7'), ("DIGIT EIGHT", '8'), ("DIGIT NINE", '9'), ("FULL STOP", '.'), ("SOLIDUS", '/'),
        ("REVERSE SOLIDUS", '\\'), ("LOW LINE", '_'), ("HYPHEN-MINUS", '-'), ("COLON", ':'), ("TILDE", '~'), ("SPACE", ' '),
        ("COMMERCIAL AT", '@'), ("LEFT PARENTHESIS", '('), ("RIGHT PARENTHESIS", ')'), ("APOSTROPHE", '\''), ("QUOTATION MARK", '"'),
        ("EQUALS SIGN", '='), ("COMMA", ','), ("SEMICOLON", ';'), ("PERCENT SIGN", '%'), ("DOLLAR SIGN", '$'), ("AMPERSAND", '&'),
        ("PLUS SIGN", '+'), ("ASTERISK", '*'), ("VERTICAL LINE", '|'), ("LESS-THAN SIGN", '<'), ("GREATER-THAN SIGN", '>'),
    ];
    others.iter().find(|(known, _)| *known == name).map(|(_, c)| *c)
}

// ''.join(['sys', 'tem']) is one string written in pieces
fn fold_joins(tokens: Vec<Token>) -> Vec<Token> {
    let is = |i: usize, c: char| tokens.get(i).is_some_and(|t| t.tok == Tok::Op(c));
    let text = |i: usize| match tokens.get(i).map(|t| &t.tok) {
        Some(Tok::Str(s)) => Some(s.as_str()),
        _ => None,
    };
    let mut folds: Vec<(usize, usize, String)> = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let joins = text(i).is_some() && is(i + 1, '.') && tokens[i + 2..].first().is_some_and(|t| t.tok == Tok::Name("join".into()));
        if joins && is(i + 3, '(') && (is(i + 4, '[') || is(i + 4, '(')) {
            let mut parts = Vec::new();
            let mut j = i + 5;
            while let Some(part) = text(j) {
                parts.push(part);
                j += if is(j + 1, ',') { 2 } else { 1 };
            }
            if !parts.is_empty() && (is(j, ']') || is(j, ')')) && is(j + 1, ')') {
                folds.push((i, j + 2, parts.join(text(i).unwrap_or_default())));
                i = j + 2;
                continue;
            }
        }
        i += 1;
    }
    if folds.is_empty() {
        return tokens;
    }
    let mut out = Vec::with_capacity(tokens.len());
    let mut next = 0;
    for (i, mut token) in tokens.into_iter().enumerate() {
        match folds.get_mut(next) {
            Some((start, end, text)) if i >= *start => {
                if i == *start {
                    token.tok = Tok::Str(std::mem::take(text));
                    token.split = true;
                    out.push(token);
                }
                if i + 1 == *end {
                    next += 1;
                }
            }
            _ => out.push(token),
        }
    }
    out
}

// where the code in a {...} field ends, and where the field itself ends
// since Python 3.12 that code can have any quotes, comments and new lines in it
fn read_field(c: &[char], begin: usize, depth: u8) -> (usize, usize) {
    if depth > MAX_FIELDS {
        return (c.len(), c.len());
    }
    let mut open = 0;
    let mut i = begin;
    while i < c.len() {
        match c[i] {
            '#' => {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            '"' | '\'' => {
                let letters = c[begin..i].iter().rev().take_while(|l| l.is_alphanumeric() || **l == '_').take(3).count();
                let prefix: String = c[i - letters..i].iter().collect::<String>().to_ascii_lowercase();
                let has = |l| is_string_prefix(&prefix) && prefix.contains(l);
                i = read_string(c, i, has('r'), has('f') || has('t'), depth + 1).2;
                continue;
            }
            '(' | '[' | '{' => open += 1,
            '}' if open == 0 => return (i, i),
            ')' | ']' | '}' if open > 0 => open -= 1,
            ':' if open == 0 => {
                // the format after the : is plain text, but can have more fields in it
                let code = i;
                i += 1;
                while i < c.len() && c[i] != '}' {
                    i = if c[i] == '{' { read_field(c, i + 1, depth + 1).1 + 1 } else { i + 1 };
                }
                return (code, i.min(c.len()));
            }
            _ => {}
        }
        i += 1;
    }
    (c.len(), c.len())
}

// the code inside f'{...}' goes right after the string, as if it was added with +
fn lex_format_fields(body: &[char], line: u32, nesting: u8, out: &mut Vec<Token>, embedded: &mut Vec<Token>) {
    let extra = |tok| Token { tok, line, split: false, column: 0 };
    if nesting >= MAX_NESTING {
        if body.contains(&'{') {
            embedded.extend([extra(Tok::Newline), extra(Tok::TooDeep)]);
        }
        return;
    }
    let mut i = 0;
    while i < body.len() {
        if body[i] != '{' {
            i += 1;
            continue;
        }
        if body.get(i + 1) == Some(&'{') {
            i += 2;
            continue;
        }
        let begin = i + 1;
        let (code, end) = read_field(body, begin, 0);
        let mut tokens = Vec::new();
        lex_into(&body[begin..code], line, nesting + 1, &mut tokens, embedded);
        tokens.retain(|t| t.tok != Tok::Newline);
        let mut depth = 0;
        let closes_early = tokens.iter().any(|t| {
            match t.tok {
                Tok::Op('(' | '[' | '{') => depth += 1,
                Tok::Op(')' | ']' | '}') => depth -= 1,
                _ => {}
            }
            depth < 0
        });
        if depth == 0 && !closes_early {
            out.extend([extra(Tok::Op('+')), extra(Tok::Op('('))]);
            out.append(&mut tokens);
            out.push(extra(Tok::Op(')')));
        } else {
            embedded.push(extra(Tok::Newline));
            embedded.append(&mut tokens);
        }
        if code < end {
            lex_format_fields(&body[code + 1..end], line, nesting + 1, out, embedded);
        }
        i = end + 1;
    }
}

fn join_strings(tokens: Vec<Token>) -> Vec<Token> {
    let mut out: Vec<Token> = Vec::with_capacity(tokens.len());
    for token in tokens {
        if let Tok::Str(next) = &token.tok {
            let n = out.len();
            let mut added = false;
            if n >= 2 && out[n - 1].tok == Tok::Op('+') && matches!(out[n - 2].tok, Tok::Str(_)) {
                out.pop();
                added = true;
            }
            if let Some(Token { tok: Tok::Str(previous), split, .. }) = out.last_mut() {
                previous.push_str(next);
                *split |= added;
                continue;
            }
        }
        out.push(token);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(src: &str) -> Vec<String> {
        lex(src).into_iter().filter_map(|t| if let Tok::Str(s) = t.tok { Some(s) } else { None }).collect()
    }

    #[test]
    fn decodes_and_joins_strings() {
        assert_eq!(strings(r#"a = "\x2es" + 'sh' "/id""#), [".ssh/id"]);
        assert_eq!(strings(r#"r"\n" "#), ["\\n"]);
        assert_eq!(strings("'''a\n'b'\n'''"), ["a\n'b'\n"]);
    }

    #[test]
    fn ignores_comments_and_tracks_lines() {
        let tokens = lex("# 'no'\n\nx = (1,\n 2)\ny");
        let y = tokens.iter().find(|t| t.tok == Tok::Name("y".into())).unwrap();
        assert_eq!(y.line, 5);
        assert!(strings("# 'no'").is_empty());
    }

    #[test]
    fn finds_code_inside_f_strings() {
        assert!(lex("f'{os.system}'").iter().any(|t| t.tok == Tok::Name("system".into())));
        assert!(!lex("f'{{os}}'").iter().any(|t| t.tok == Tok::Name("os".into())));
    }

    #[test]
    fn f_strings_cannot_hide_the_code_after_them() {
        for line in [
            r#"x = f"{"'''"}""#, r#"x = f"{"" or hello(1)}""#, r#"x = f'{"}"+hello(1)}'"#, r#"x = rf"\{"'''"}""#, r#"x = f"{x:{"'''"}}""#,
            "x = f\"{\n1}\"", "x = f\"{1 # '''\n}\"", "x = f\"{x:'>10}\"", "x = f\"{x:'>{hello(1)}}\"", "x = f\"{x!r:{y}}{{\"", "x = f\"\\{x}\"",
            "x = f'{a[\"b\"]:%H:%M}'", "x = t\"{f\"{\"'''\"}\"}\"",
        ] {
            let names = |src: &str| lex(src).into_iter().filter(|t| t.tok == Tok::Name("hello".into())).count();
            let inside = line.matches("hello").count();
            assert_eq!(names(line), inside, "{line}");
            assert_eq!(names(&format!("{line}\nhello(2)\ny = '''a'''\n")), inside + 1, "{line}");
        }
        let deep = format!("{}1{}", "f'{".repeat(8), "}'".repeat(8));
        assert!(lex(&deep).iter().any(|t| t.tok == Tok::TooDeep));
        assert!(!lex("f'{f\"{x:{y}}\"}'").iter().any(|t| t.tok == Tok::TooDeep));
    }

    #[test]
    fn reads_names_and_text_the_way_python_does() {
        assert_eq!(strings(r"'/\N{FULL STOP}ssh/id\N{low line}rsa' '\N{DEGREE SIGN}\N{'"), ["/.ssh/id_rsaN{DEGREE SIGN}N{"]);
        assert_eq!(strings("x = ''.join(['sys', 'tem'])\ny = '-'.join(('a', 'b',))\nz = ''.join([a, 'b'])"), ["system", "a-b", "", "b"]);
        let names = lex("_\u{FF3F}import_\u{FF3F}('os')");
        assert_eq!(names[0].tok, Tok::Name("_\u{FF3F}import_\u{FF3F}".into()));
    }

    #[test]
    fn survives_broken_input() {
        for src in ["'", "'''", "\\", "f'{", "'\\", "'\\x", "'\\U0011ffff'", ")))", "f'{f\"{f'{x"] {
            lex(src);
        }
    }
}

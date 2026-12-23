// follows data through a file to see if code that gets run was hidden, downloaded or read from a data file

use crate::facts::{called_kind, dotted, name, op, short, string, Fact, Kind, DECODE_CALLS};
use crate::lexer::{Tok, Token};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};

pub const UNPACKS: &str = "New code unpacks hidden code and runs it.";
pub const DOWNLOADS: &str = "New code downloads more code from the internet and runs it.";
pub const DATA_FILE: &str = "New code runs code that is hidden in a data file.";
pub const PIECES: &str = "New code spells out a command in pieces, which hides what it does.";
pub const COMMAND: &str = "New code starts a disguised command.";
pub const PICKLE: &str = "New code comes with a data file that runs commands when it's loaded.";
pub const UNCLEAR: &str = "New code reads a file and runs it as code, and it isn't clear which file.";
pub const LOOKUPS: &str = "New code hides data inside web address lookups.";

const HIDE: u16 = 1;
const NET: u16 = 2;
const RECV: u16 = 4;
const LONG: u16 = 8;
const ENCODE: u16 = 16;
const PIPED: u16 = 32;
const SHELL: u16 = 64;
const NUMBERS: u16 = 128;
// a data file's name, and what was read from it
const DATA: u16 = 256;
const FILE: u16 = 512;
// a Python file's name, and anything read from any file
const PYTHON: u16 = 1024;
const OPENED: u16 = 2048;
// went through base64 or the like, which is a stronger sign than HIDE
const DECODED: u16 = 4096;
// these belong to the place a name was last set
const PLACED: u16 = DATA | FILE | PYTHON | OPENED;

// Python itself refuses more than this
const MAX_BRACKETS: usize = 200;
const MAX_CALLS: u8 = 20;
const MAX_ROUNDS: usize = 100;
// the longest command Linux can start
const MAX_COMMAND: usize = 128 << 10;

const DOWNLOAD_CALLS: &[&str] = &[
    "urllib.request.urlopen", "urllib.request.build_opener", "urllib2.urlopen", "urllib3.request", "urllib3.PoolManager",
    "requests.get", "requests.post", "requests.request", "requests.Session", "requests.session",
    "httpx.get", "httpx.post", "httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession",
];
const LOAD_CALLS: &[&str] = &["marshal.loads", "pickle.loads", "cPickle.loads", "_pickle.loads", "dill.loads", "cloudpickle.loads"];
const LOOKUP_CALLS: &[&str] =
    &["socket.gethostbyname", "socket.gethostbyname_ex", "socket.getaddrinfo", "dns.resolver.resolve", "dns.resolver.query"];
pub const RISKY_MODULES: &[&str] =
    &["os", "sys", "subprocess", "builtins", "importlib", "socket", "ctypes", "marshal", "requests", "urllib", "base64"];
const RISKY_NAMES: &[&str] = &["system", "popen", "Popen", "exec", "eval", "b64decode", "loads", "urlopen"];
const CODE_FILES: &[&str] = &["py", "pyi", "pyw", "pyx", "in", "tmpl", "tpl", "template", "j2", "cfg", "toml", "ipynb"];
const FILE_LOADERS: &[&str] =
    &["runpy.run_path", "imp.load_source", "importlib.machinery.SourceFileLoader", "importlib.machinery.SourcelessFileLoader"];
// names Python decodes text by
const CODECS: &[&str] = &[
    "rot13", "rot_13", "rot-13", "unicode_escape", "unicode-escape", "raw_unicode_escape", "hex", "hex_codec", "base64",
    "base64_codec", "zlib", "zlib_codec", "bz2", "bz2_codec", "uu", "quopri",
];
const BLOCKS: &[&str] = &["if", "elif", "else", "for", "while", "with", "try", "except", "finally", "def", "class"];

#[derive(Default)]
struct Mark {
    all: u16,
    // file marks at each place it was set, because names like f are used again for other files
    files: Vec<(usize, u16)>,
}

struct Function {
    column: u32,
    name: String,
    outermost: usize,
    arguments: Vec<String>,
}

pub fn is_importer(full: &str) -> bool {
    ["__import__", "importlib.import_module", "importlib.__import__"].contains(&full)
}

pub struct Reader<'a> {
    t: &'a [Token],
    aliases: HashMap<String, String>,
    marks: HashMap<String, Mark>,
    // where each opening bracket closes
    close: Vec<usize>,
    // the outermost function each token is in, 0 for none
    scope: Vec<usize>,
    global: HashSet<String>,
    changed: bool,
    work: Cell<usize>,
    // names that were given one plain string
    texts: HashMap<String, String>,
    // it never settled, so something may have been missed
    tangled: bool,
}

fn is_data_file(s: &str) -> bool {
    s.len() < 200 && s.rsplit_once('.').is_some_and(|(_, ext)| {
        (2..=5).contains(&ext.len()) && ext.chars().all(|c| c.is_ascii_alphanumeric()) && !CODE_FILES.contains(&ext.to_ascii_lowercase().as_str())
    })
}

fn command(text: &str, long: bool) -> u16 {
    let has = |list: &[&str]| list.iter().any(|w| text.contains(w));
    if has(&["curl ", "wget "]) && has(&["| sh", "|sh", "| bash", "|bash", "| python", "|python", "| sudo"]) {
        return PIPED;
    }
    if !has(&["powershell", "pwsh"]) {
        return 0;
    }
    let encoded = text.split_whitespace().any(|w| {
        let w = w.replace('/', "-");
        w == "-ec" || (w.len() > 1 && "-encodedcommand".starts_with(&w))
    });
    let long = long || text.split_whitespace().any(|w| w.len() >= 100);
    let runs_text = text.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| w == "iex") || has(&["downloadstring", "invoke-expression"]);
    if runs_text || (encoded && (long || has(&["hidden"]))) { SHELL } else { 0 }
}

// None if the brackets are nested deeper than Python allows
fn brackets(t: &[Token]) -> Option<Vec<usize>> {
    let mut close = vec![t.len(); t.len()];
    let mut open = Vec::new();
    for (i, token) in t.iter().enumerate() {
        match token.tok {
            Tok::Op('(' | '[' | '{') => open.push(i),
            Tok::Op(')' | ']' | '}') => {
                if let Some(at) = open.pop() {
                    close[at] = i;
                }
            }
            Tok::Newline => open.drain(..).for_each(|at| close[at] = i),
            _ => {}
        }
        if open.len() > MAX_BRACKETS {
            return None;
        }
    }
    Some(close)
}

impl<'a> Reader<'a> {
    pub fn new(t: &'a [Token], mut aliases: HashMap<String, String>) -> Option<Reader<'a>> {
        aliases.insert("__builtins__".into(), "builtins".into());
        let mut reader = Reader {
            t, aliases, marks: HashMap::new(), close: brackets(t)?, scope: vec![0; t.len()], global: HashSet::new(), changed: true,
            work: Cell::new(0), texts: HashMap::new(), tangled: false,
        };
        // again until nothing changes, because functions can be used before they're written
        for _ in 0..MAX_ROUNDS {
            if !std::mem::take(&mut reader.changed) || reader.gave_up() {
                break;
            }
            reader.follow();
        }
        reader.tangled = reader.changed;
        Some(reader)
    }

    // stops a file made to be slow from holding up an install
    pub fn gave_up(&self) -> bool {
        self.tangled || self.work.get() > (1_000_000 + 60 * self.t.len()).min(20_000_000)
    }

    fn worked(&self, steps: usize) {
        self.work.set(self.work.get() + steps);
    }

    pub fn end_of(&self, open: usize) -> usize {
        self.close.get(open).copied().unwrap_or(self.t.len())
    }

    pub fn resolve(&self, i: usize) -> (String, usize) {
        let (path, next) = dotted(self.t, i);
        if let Some(full) = self.aliases.get(&path) {
            return (full.clone(), next);
        }
        match path.split_once('.').and_then(|(first, rest)| Some((self.aliases.get(first)?, rest))) {
            Some((first, rest)) => (short(format!("{first}.{rest}")), next),
            None => (path, next),
        }
    }

    // what gets called at this point, where its arguments start, and if its name was written in pieces
    pub fn call(&self, i: usize) -> (String, usize, bool) {
        self.call_inside(i, 0)
    }

    fn call_inside(&self, i: usize, depth: u8) -> (String, usize, bool) {
        let (full, next, split) = self.call_at(i, depth);
        (short(full), next, split)
    }

    fn call_at(&self, i: usize, depth: u8) -> (String, usize, bool) {
        let t = self.t;
        let (full, next) = self.resolve(i);
        let nested = depth < MAX_CALLS && op(t, next, '(') && name(t, next + 1).is_some();
        // then whatever comes after the closing bracket, like .system
        let with_rest = |module: &str, close: usize, split: bool| {
            if op(t, close + 1, '.') {
                let (rest, after) = dotted(t, close + 1);
                return (format!("{module}{rest}"), after, split);
            }
            (module.to_string(), close + 1, split)
        };
        if is_importer(&full) && op(t, next, '(') {
            // import_module(name='os')
            let at = if op(t, next + 2, '=') && !op(t, next + 3, '=') { next + 3 } else { next + 1 };
            if let Some(module) = self.text_at(at) {
                return with_rest(module, self.end_of(next), t[at].split);
            }
        } else if (full == "eval" || full == "builtins.eval") && op(t, next, '(') && op(t, next + 2, ')') {
            // eval('exec') is exec
            let is_name = |s: &&str| s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && s.chars().all(|c| c.is_ascii_alphanumeric() || "_.".contains(c));
            if let Some(name) = string(t, next + 1).filter(is_name) {
                let (first, rest) = name.split_once('.').map_or((name, String::new()), |(first, rest)| (first, format!(".{rest}")));
                let real = format!("{}{rest}", self.aliases.get(first).map_or(first, String::as_str));
                let open = next + 3;
                // eval('__import__')('os')
                if let (true, true, Some(module)) = (is_importer(&real), op(t, open, '('), self.text_at(open + 1)) {
                    return with_rest(module, self.end_of(open), t[open + 1].split);
                }
                return with_rest(&real, next + 2, t[next + 1].split);
            }
        } else if full == "sys.modules" && op(t, next, '[') && op(t, next + 2, ']') {
            if let Some(module) = self.text_at(next + 1) {
                return with_rest(module, next + 2, t[next + 1].split);
            }
        } else if (full == "globals" || full == "locals") && op(t, next, '(') && op(t, next + 1, ')') && op(t, next + 2, '[') && op(t, next + 4, ']') {
            if let Some(key) = string(t, next + 3) {
                return with_rest(self.aliases.get(key).map_or(key, String::as_str), next + 4, t[next + 3].split);
            }
        } else if full == "getattr" && nested {
            let (object, after, split) = self.call_inside(next + 1, depth + 1);
            if let (true, Some(attribute)) = (op(t, after, ','), self.text_at(after + 1)) {
                return (format!("{object}.{attribute}"), self.end_of(next) + 1, split || t[after + 1].split);
            }
        } else if let Some(object) = full.strip_suffix(".__getattribute__").filter(|_| op(t, next, '(') && op(t, next + 2, ')')) {
            if let Some(attribute) = self.text_at(next + 1) {
                return (format!("{object}.{attribute}"), next + 3, t[next + 1].split);
            }
        } else if full == "vars" && nested {
            let (object, after, _) = self.call_inside(next + 1, depth + 1);
            if let (true, true, Some(key)) = (op(t, after, ')'), op(t, after + 1, '['), string(t, after + 2)) {
                return (format!("{object}.{key}"), after + 4, t[after + 2].split);
            }
        } else if op(t, next, '[') && op(t, next + 2, ']') && (full.ends_with("builtins") || full.ends_with("__dict__")) {
            if let Some(key) = string(t, next + 1) {
                return (format!("{}.{key}", full.trim_end_matches(".__dict__")), next + 3, t[next + 1].split);
            }
        }
        (full, next, false)
    }

    fn key(&self, name: &str, at: usize) -> String {
        match self.scope.get(at) {
            Some(scope) if *scope > 0 && !name.contains('.') && !self.global.contains(name) => format!("{scope}:{name}"),
            _ => name.to_string(),
        }
    }

    fn known(&self, path: &str, at: usize) -> u16 {
        let found = |key: &str| {
            let Some(mark) = self.marks.get(key) else { return 0 };
            let before = mark.files.partition_point(|(place, _)| *place < at);
            let files = before.checked_sub(1).map_or(mark.all, |last| mark.files[last].1);
            mark.all & !PLACED | files & PLACED
        };
        let first = path.split('.').next().unwrap_or_default();
        self.worked(path.matches('.').count());
        path.match_indices('.').map(|(dot, _)| found(&path[..dot])).fold(found(path) | found(&self.key(first, at)), |a, b| a | b)
    }

    fn look(&self, from: usize, to: usize, mut each: bool) -> u16 {
        let t = self.t;
        let to = to.min(t.len());
        self.worked(to.saturating_sub(from) + 1);
        if self.gave_up() {
            return 0;
        }
        let (mut found, mut numbers) = (0, 0);
        let (mut letters, mut mixes, mut bytes, mut opens) = (false, false, false, false);
        let (mut turned, mut joined) = (false, false);
        let mut words = String::new();
        for i in from..to {
            match &t[i].tok {
                Tok::Str(s) => {
                    if s.len() >= 100 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=-_\n".contains(&b)) {
                        found |= LONG;
                    }
                    if CODECS.contains(&s.as_str()) || s.contains("%c") {
                        found |= HIDE;
                    }
                    if is_data_file(s) {
                        found |= DATA;
                    } else if s.rsplit_once('.').is_some_and(|(_, ext)| CODE_FILES.contains(&ext)) {
                        found |= PYTHON;
                    }
                    if words.len() + s.len() < MAX_COMMAND {
                        words.push_str(s);
                        words.push(' ');
                    }
                }
                Tok::Op('0') => numbers += 1,
                Tok::Op('^') => mixes = true,
                Tok::Op('[') if self.has_step(i) => found |= HIDE,
                Tok::Name(n) if i > 0 && op(t, i - 1, '.') => match n.as_str() {
                    "hex" => found |= ENCODE,
                    "recv" => found |= RECV,
                    "getresponse" => found |= NET,
                    "translate" | "to_bytes" | "from_bytes" | "__doc__" => found |= HIDE,
                    "decompress" | "unhexlify" | "fromhex" | "b64decode" | "b32decode" | "b16decode" | "a85decode" | "b85decode" => {
                        found |= HIDE | DECODED;
                    }
                    "open" | "readframes" | "read_bytes" | "read_text" => opens = true,
                    "join" => joined = true,
                    _ => {}
                },
                Tok::Name(n) => {
                    match n.as_str() {
                        "chr" => letters = true,
                        "__doc__" => found |= HIDE,
                        "reversed" => turned = true,
                        // a file running text out of itself, such as its own comments
                        "__file__" if i > 1 && op(t, i - 1, '(') && name(t, i - 2) == Some("open") => {
                            found |= DATA;
                            opens = true;
                        }
                        "ord" => mixes = true,
                        "for" | "map" => each = true,
                        "bytes" | "bytearray" => bytes = true,
                        "open" => opens = true,
                        _ => {}
                    }
                    if op(t, i + 1, '=') && !op(t, i + 2, '=') {
                        continue;
                    }
                    let (full, _, _) = self.call(i);
                    if DECODE_CALLS.contains(&full.as_str()) {
                        found |= HIDE | DECODED;
                    } else if full == "marshal.loads" || full == "inspect.getdoc" {
                        found |= HIDE;
                    } else if DOWNLOAD_CALLS.contains(&full.as_str()) {
                        found |= NET;
                    } else if full == "pkgutil.get_data" {
                        opens = true;
                    } else if (full.starts_with("base64.") && full.contains("encode")) || full.ends_with("b64encode") || full == "binascii.hexlify" {
                        found |= ENCODE;
                    } else {
                        found |= self.known(&full, i);
                    }
                }
                _ => {}
            }
        }
        if numbers >= 40 {
            found |= NUMBERS;
        }
        // reversed() alone is how lists are walked backwards, so it only counts when the result is joined into text
        if (letters && mixes) || (each && (letters || mixes)) || (found & NUMBERS != 0 && (letters || bytes)) || (turned && joined) {
            found |= HIDE;
        }
        if opens {
            found |= OPENED;
            if found & DATA != 0 {
                found |= FILE;
            }
        }
        found | command(&words.to_ascii_lowercase(), found & LONG != 0)
    }

    // a[::2] or a[::-1], which puts text in another order
    fn has_step(&self, open: usize) -> bool {
        let mut colons = 0;
        for token in self.t.iter().skip(open + 1).take(24) {
            match token.tok {
                Tok::Op(':') => colons += 1,
                Tok::Op(']' | ',' | '(' | '[' | '{') | Tok::Newline => return false,
                _ if colons == 2 => return true,
                _ => {}
            }
        }
        false
    }

    // a string, or a name that was given one
    fn text_at(&self, i: usize) -> Option<&str> {
        string(self.t, i).or_else(|| {
            let name = name(self.t, i)?;
            self.texts.get(&self.key(name, i)).or_else(|| self.texts.get(name)).map(String::as_str)
        })
    }

    // these lines hand one of the function's own arguments straight to exec or eval
    fn passes_on(&self, from: usize, to: usize, arguments: &[String]) -> bool {
        let t = self.t;
        self.worked(to.saturating_sub(from));
        !arguments.is_empty() && (from..to).filter(|i| name(t, *i).is_some() && !(*i > 0 && op(t, *i - 1, '.'))).any(|i| {
            let (full, next) = self.resolve(i);
            ["exec", "eval", "builtins.exec", "builtins.eval"].contains(&full.as_str())
                && op(t, next, '(')
                && name(t, next + 1).is_some_and(|given| arguments.iter().any(|a| a == given))
                && (op(t, next + 2, ')') || op(t, next + 2, ','))
        })
    }

    fn wraps_exec(&mut self, name: &str) {
        for key in [name.to_string(), format!("self.{name}"), format!("cls.{name}")] {
            if let std::collections::hash_map::Entry::Vacant(free) = self.aliases.entry(key) {
                free.insert("exec".into());
                self.changed = true;
            }
        }
    }

    fn follow(&mut self) {
        let t = self.t;
        let mut functions: Vec<Function> = Vec::new();
        let mut from = 0;
        while from < t.len() {
            let first = if name(t, from) == Some("async") { from + 1 } else { from };
            let word = name(t, first).unwrap_or_default();
            let block = BLOCKS.contains(&word) || (word == "case" && !['=', '.', ':', ','].iter().any(|c| op(t, first + 1, *c)));
            // what comes after "if x:" on the same line is read as its own line
            let mut to = from;
            while to < t.len() && t[to].tok != Tok::Newline && !(block && op(t, to, ':') && !op(t, to + 1, '=')) {
                to = if matches!(t[to].tok, Tok::Op('(' | '[' | '{')) { self.end_of(to).max(to + 1) } else { to + 1 };
            }
            let to = to.min(t.len());
            if to > from {
                while functions.last().is_some_and(|f| t[from].column <= f.column) {
                    functions.pop();
                }
            }
            self.scope[from..to].fill(functions.first().map_or(0, |f| f.outermost));
            self.named_inside(from, to);
            // def run(c): exec(c) is exec under another name. With more arguments it's unclear which one is the code
            if let Some(function) = functions.last().filter(|f| f.arguments.len() == 1 && self.passes_on(from, to, &f.arguments)) {
                self.wraps_exec(&function.name);
            }
            match word {
                "def" => {
                    let name = name(t, first + 1).unwrap_or_default().to_string();
                    let own = |i: &usize| ['(', ',', '*'].iter().any(|c| op(t, i - 1, *c)) && [',', ')', '=', ':'].iter().any(|c| op(t, i + 1, *c));
                    let given = (first + 3..to).filter(own).filter_map(|i| crate::facts::name(t, i)).filter(|a| !["self", "cls"].contains(a));
                    let arguments = given.map(str::to_string).collect();
                    functions.push(Function { column: t[from].column, name, outermost: from + 1, arguments });
                    // def f(x=...)
                    for i in first..to {
                        if name_before_value(t, i) {
                            let found = self.look(i + 1, self.value_end(i + 1, to), false);
                            self.scope[from] = from + 1;
                            self.mark(crate::facts::name(t, i - 1).unwrap_or_default(), from, found, false);
                        }
                    }
                }
                "global" => self.global.extend((from + 1..to).filter_map(|i| name(t, i)).map(str::to_string)),
                "return" => {
                    if let Some(function) = functions.last().map(|f| f.name.clone()) {
                        let found = self.look(from, to, false);
                        for target in [function.clone(), format!("self.{function}"), format!("cls.{function}")] {
                            self.add(target, from, found, true);
                        }
                    }
                }
                "with" => {
                    let mut start = from;
                    for i in from..to {
                        if name(t, i) == Some("as") {
                            let (target, next) = dotted(t, i + 1);
                            let found = self.look(start, i, false);
                            self.mark(&target, i, found, false);
                            start = next;
                        }
                    }
                }
                "for" => {
                    if let Some(at) = (first..to).find(|i| name(t, *i) == Some("in")) {
                        let found = self.look(at + 1, to, false);
                        for target in (first + 1..at).filter_map(|i| name(t, i)) {
                            self.mark(target, from, found, false);
                        }
                    }
                }
                _ if block => {}
                _ => self.assignment(from, to),
            }
            from = to + 1;
        }
    }

    fn value_end(&self, from: usize, to: usize) -> usize {
        let mut i = from;
        while i < to && !self.gave_up() && !matches!(self.t[i].tok, Tok::Op(',' | ')' | ']' | '}')) {
            self.worked(1);
            i = if matches!(self.t[i].tok, Tok::Op('(' | '[' | '{')) { self.end_of(i) + 1 } else { i + 1 };
        }
        i.min(to)
    }

    // (x := ...)
    fn named_inside(&mut self, from: usize, to: usize) {
        for i in from + 1..to {
            if op(self.t, i, ':') && op(self.t, i + 1, '=') {
                if let Some(target) = name(self.t, i - 1) {
                    let found = self.look(i + 2, self.value_end(i + 2, to), false);
                    self.mark(target, i, found, false);
                }
            }
        }
    }

    fn mark(&mut self, target: &str, at: usize, mut found: u16, grows: bool) {
        if target.contains('.') {
            found &= !DATA;
        }
        if !target.is_empty() {
            self.add(self.key(target, at), at, found, grows);
        }
    }

    fn add(&mut self, key: String, at: usize, mut found: u16, grows: bool) {
        if found == 0 && !self.marks.contains_key(&key) {
            return;
        }
        let mark = self.marks.entry(key).or_default();
        let place = mark.files.partition_point(|(p, _)| *p < at);
        if grows && place > 0 {
            found |= mark.files[place - 1].1;
        }
        let files = found & PLACED;
        match mark.files.get_mut(place) {
            Some((p, old)) if *p == at => {
                self.changed |= *old | files != *old;
                *old |= files;
            }
            _ => {
                mark.files.insert(place, (at, files));
                self.changed = true;
            }
        }
        self.changed |= mark.all | found != mark.all;
        mark.all |= found;
    }

    fn assignment(&mut self, from: usize, to: usize) {
        let t = self.t;
        let (path, next) = dotted(t, from);
        if op(t, next, '(') {
            if let Some((object, "append" | "extend" | "insert" | "write")) = path.rsplit_once('.') {
                let found = self.look(next + 1, self.end_of(next).min(to), true);
                if found != 0 {
                    self.mark(object, from, found, true);
                }
            }
        }
        let (mut names, mut targets) = (Vec::new(), Vec::new());
        let (mut value, mut noted) = (None, false);
        let mut i = from;
        while i < to {
            match &t[i].tok {
                // (a, b) = ...
                Tok::Op('(' | '[') if names.is_empty() && value.is_none() => {}
                Tok::Op('(' | '[' | '{') => i = self.end_of(i),
                // x: str = ...
                Tok::Op(':') if next == i => noted = true,
                Tok::Name(_) => {
                    let (path, next) = dotted(t, i);
                    if !noted {
                        names.push(path);
                    }
                    i = next;
                    continue;
                }
                Tok::Op('=') if op(t, i + 1, '=') => i += 1,
                Tok::Op('=') if i > from && ['!', '<', '>', ':'].iter().any(|c| op(t, i - 1, *c)) => {}
                Tok::Op('=') => {
                    targets.append(&mut names);
                    value = Some(i + 1);
                    noted = false;
                }
                _ => {}
            }
            i += 1;
        }
        let Some(value) = value else { return };
        if let (Some(text), [target]) = (string(t, value).filter(|_| value + 1 >= to), &targets[..]) {
            let key = self.key(target, from);
            self.texts.entry(key).or_insert_with(|| text.to_string());
        }
        // run = lambda c: exec(c)
        if let (Some("lambda"), [target]) = (name(t, value), &targets[..]) {
            let colon = (value..to).find(|i| op(t, *i, ':')).unwrap_or(to);
            let arguments: Vec<String> = (value + 1..colon).filter_map(|i| name(t, i)).map(str::to_string).collect();
            if arguments.len() == 1 && self.passes_on(colon, to, &arguments) {
                self.wraps_exec(target);
            }
        }
        // run = exec
        let (full, next, _) = self.call(value);
        let named = self.resolve(value).0;
        let is_module = is_importer(&named) || is_importer(&full) || (named == "eval" && full != named);
        if next >= to && targets.len() == 1 && (is_module || called_kind(&full).is_some() || LOAD_CALLS.contains(&full.as_str())) {
            self.changed |= self.aliases.insert(targets[0].clone(), full).is_none();
        }
        let changes = value >= from + 2 && op(t, value - 2, '^');
        let grows = changes || (value >= from + 2 && op(t, value - 2, '+'));
        let found = self.look(value, to, grows) | if changes { HIDE } else { 0 };
        for target in targets {
            self.mark(&target, from, found, grows);
        }
    }

    // __import__(b64decode(...)) only loads a module, but hides which one
    pub fn hides_module(&self, open: usize) -> bool {
        if self.look(open + 1, self.end_of(open), false) & DECODED != 0 {
            return true;
        }
        (open + 1..self.end_of(open).min(self.t.len())).take_while(|_| !self.gave_up()).any(|i| {
            self.worked(1);
            name(self.t, i).is_some() && DECODE_CALLS.contains(&self.call(i).0.as_str())
        })
    }

    // looks at one call and says if what it runs is hidden
    pub fn judge(&self, full: &str, open: usize, split: bool, line: u32, facts: &mut Vec<Fact>) {
        let t = self.t;
        let first = full.split('.').next().unwrap_or_default();
        let last = full.rsplit('.').next().unwrap_or_default();
        if split && (called_kind(full).is_some() || RISKY_MODULES.contains(&first) || RISKY_NAMES.contains(&last)) {
            facts.push(self.fact(PIECES, open.saturating_sub(6), open, line));
        }
        if !op(t, open, '(') {
            return;
        }
        let close = self.end_of(open);
        let runs = ["exec", "eval", "builtins.exec", "builtins.eval", "types.FunctionType"].contains(&full);
        let loads = LOAD_CALLS.contains(&full);
        let starts = called_kind(full) == Some(Kind::Process);
        let looks_up = LOOKUP_CALLS.contains(&full);
        let loads_file = FILE_LOADERS.contains(&full);
        if !(runs || loads || starts || looks_up || loads_file) {
            return;
        }
        let found = self.look(open + 1, close, false);
        let has = |mark: u16| found & mark != 0;
        let message = if (runs && has(HIDE)) || (loads && has(HIDE) && has(LONG)) {
            UNPACKS
        } else if ((runs || loads) && has(NET)) || ((runs || full == "marshal.loads") && has(RECV)) || (starts && has(PIPED)) {
            DOWNLOADS
        } else if (runs && has(FILE)) || (loads_file && has(DATA)) {
            DATA_FILE
        } else if looks_up && has(ENCODE) {
            LOOKUPS
        } else if starts && (has(SHELL) || (has(HIDE) && has(LONG))) {
            COMMAND
        } else if runs && has(OPENED) && !has(PYTHON) {
            UNCLEAR
        } else {
            return;
        };
        facts.push(self.fact(message, open, close, line));
    }

    pub fn fact(&self, message: &str, from: usize, to: usize, line: u32) -> Fact {
        let mut hash = Sha256::new();
        for token in &self.t[from.min(self.t.len())..to.min(self.t.len())] {
            hash.update(format!("{:?}", token.tok));
        }
        let id: String = hash.finalize().iter().take(4).map(|b| format!("{b:02x}")).collect();
        Fact { kind: Kind::Hidden, detail: format!("{message}#{id}"), line }
    }
}

fn name_before_value(t: &[Token], i: usize) -> bool {
    i > 0 && op(t, i, '=') && !op(t, i + 1, '=') && name(t, i - 1).is_some()
}

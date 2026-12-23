use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

pub struct Reply {
    pub status: u16,
    pub reason: String,
    pub kind: &'static str,
    pub location: Option<String>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn new(status: u16, reason: &str) -> Reply {
        let reason = reason.chars().map(|c| if c.is_ascii() && !c.is_ascii_control() { c } else { '?' }).collect();
        Reply { status, reason, kind: "text/plain", location: None, body: Vec::new() }
    }

    pub fn ok(kind: &'static str, body: Vec<u8>) -> Reply {
        Reply { kind, body, ..Reply::new(200, "OK") }
    }

    pub fn redirect(to: &str) -> Reply {
        Reply { location: Some(to.to_string()), ..Reply::new(302, "Found") }
    }
}

pub struct Request {
    pub path: String,
    pub accept: String,
    pub head: bool,
}

pub fn serve(listener: TcpListener, answer: impl Fn(Request) -> Reply + Send + Sync + 'static) {
    let answer = Arc::new(answer);
    let host = listener.local_addr().map(|a| a.to_string()).unwrap_or_default();
    for stream in listener.incoming().flatten() {
        let (answer, host) = (answer.clone(), host.clone());
        std::thread::spawn(move || {
            let _ = handle(stream, &host, &*answer);
        });
    }
}

fn handle(stream: TcpStream, host: &str, answer: &dyn Fn(Request) -> Reply) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut lines = BufReader::new(&stream).take(32 * 1024).lines();
    let first = lines.next().transpose()?.unwrap_or_default();
    let (mut accept, mut asked_host, mut website) = (String::new(), String::new(), false);
    for line in lines {
        let line = line?;
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            match name.to_ascii_lowercase().as_str() {
                "accept" => accept = value.trim().to_ascii_lowercase(),
                "host" => asked_host = value.trim().to_string(),
                "origin" | "sec-fetch-site" => website = true,
                _ => {}
            }
        }
    }
    let mut words = first.split(' ');
    let (method, path) = (words.next().unwrap_or_default(), words.next().unwrap_or_default());
    // websites could otherwise reach this through your browser
    let reply = if asked_host != host || website {
        Reply::new(400, "Not allowed")
    } else if method != "GET" && method != "HEAD" {
        Reply::new(405, "Not allowed")
    } else {
        answer(Request { path: path.to_string(), accept, head: method == "HEAD" })
    };
    let mut out = &stream;
    write!(out, "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n", reply.status, reply.reason, reply.kind, reply.body.len())?;
    if let Some(to) = reply.location {
        write!(out, "Location: {to}\r\n")?;
    }
    write!(out, "Cache-Control: no-store\r\nConnection: close\r\n\r\n")?;
    if method != "HEAD" {
        out.write_all(&reply.body)?;
    }
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(request: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || serve(listener, |r| Reply::ok("text/plain", r.path.into_bytes())));
        let mut stream = TcpStream::connect(address).unwrap();
        stream.write_all(request.replace("HOST", &address.to_string()).as_bytes()).unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        answer
    }

    #[test]
    fn answers_only_what_it_should() {
        let good = ask("GET /a/b HTTP/1.1\r\nHost: HOST\r\n\r\n");
        assert!(good.starts_with("HTTP/1.1 200 OK") && good.ends_with("\r\n\r\n/a/b"), "{good}");
        assert!(ask("HEAD /a HTTP/1.1\r\nHost: HOST\r\n\r\n").ends_with("\r\n\r\n"));
        assert!(ask("GET / HTTP/1.1\r\nHost: evil.invalid\r\n\r\n").starts_with("HTTP/1.1 400"));
        assert!(ask("GET / HTTP/1.1\r\nHost: HOST\r\nSec-Fetch-Site: cross-site\r\n\r\n").starts_with("HTTP/1.1 400"));
        assert!(ask("POST / HTTP/1.1\r\nHost: HOST\r\n\r\n").starts_with("HTTP/1.1 405"));
        assert!(ask("\r\n\r\n").starts_with("HTTP/1.1 400"));
    }

    #[test]
    fn reasons_cannot_add_headers() {
        assert_eq!(Reply::new(403, "a\r\nX: b").reason, "a??X: b");
    }
}

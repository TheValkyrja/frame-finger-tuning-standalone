//! Bounded HTTP/1 transport used by the release reader and Devkit.
//! Callers decide allowed endpoints, redirect policy and response size.
#![forbid(unsafe_code)]
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};
type Result<T> = io::Result<T>;
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
pub fn left(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}
pub struct Timed(pub TcpStream, pub Instant);
impl Timed {
    pub fn connect(addr: SocketAddr, deadline: Instant) -> Result<Self> {
        let socket =
            TcpStream::connect_timeout(&addr, left(deadline)?.min(Duration::from_secs(4)))?;
        Ok(Self(socket, deadline))
    }
}
impl Read for Timed {
    fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        self.0.set_read_timeout(Some(left(self.1)?))?;
        self.0.read(out)
    }
}
impl Write for Timed {
    fn write(&mut self, data: &[u8]) -> Result<usize> {
        self.0.set_write_timeout(Some(left(self.1)?))?;
        self.0.write(data)
    }
    fn flush(&mut self) -> Result<()> {
        self.0.flush()
    }
}
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub location: Option<String>,
    pub body: Vec<u8>,
}
fn line(reader: &mut impl BufRead, budget: &mut usize) -> Result<String> {
    let mut buf = Vec::new();
    let n = reader.take(*budget as u64).read_until(b'\n', &mut buf)?;
    *budget -= n;
    if !buf.ends_with(b"\r\n") {
        return Err(invalid());
    }
    buf.truncate(n - 2);
    if buf.iter().any(|b| b.is_ascii_control() && *b != b'\t') {
        return Err(invalid());
    }
    String::from_utf8(buf).map_err(|_| invalid())
}
pub fn read_response(source: impl Read, max: usize) -> Result<Response> {
    let mut reader = BufReader::new(source);
    let mut budget = 32768;
    let first = line(&mut reader, &mut budget)?;
    let mut parts = first.split(' ');
    if !matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err(invalid());
    }
    let code = parts.next().ok_or_else(invalid)?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    let status = code.parse::<u16>().map_err(|_| invalid())?;
    let mut location = None;
    let mut len = None;
    let mut chunked = false;
    loop {
        let h = line(&mut reader, &mut budget)?;
        if h.is_empty() {
            break;
        }
        let (key, value) = h.split_once(':').ok_or_else(invalid)?;
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(invalid());
        }
        let val = value.trim();
        match key.to_ascii_lowercase().as_str() {
            "content-length" if len.is_none() && val.bytes().all(|c| c.is_ascii_digit()) => {
                len = Some(val.parse::<usize>().map_err(|_| invalid())?)
            }
            "transfer-encoding" if !chunked && val.eq_ignore_ascii_case("chunked") => {
                chunked = true
            }
            "location" if location.is_none() => location = Some(val.to_string()),
            "content-encoding" if val.eq_ignore_ascii_case("identity") => {}
            "transfer-encoding" | "location" | "content-length" | "content-encoding" => {
                return Err(invalid())
            }
            _ => {}
        }
    }
    if chunked && len.is_some() {
        return Err(invalid());
    }
    let mut body = Vec::new();
    if chunked {
        let mut framing = 1024 * 1024;
        loop {
            let l = line(&mut reader, &mut framing)?;
            let hex = l.split(';').next().ok_or_else(invalid)?;
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid());
            }
            let n = usize::from_str_radix(hex, 16).map_err(|_| invalid())?;
            if n > max - body.len() {
                return Err(invalid());
            }
            if n == 0 {
                if !line(&mut reader, &mut budget)?.is_empty() {
                    return Err(invalid());
                }
                break;
            }
            let start = body.len();
            body.resize(start + n, 0);
            reader.read_exact(&mut body[start..])?;
            if !line(&mut reader, &mut framing)?.is_empty() {
                return Err(invalid());
            }
        }
    } else if let Some(n) = len {
        if n > max {
            return Err(invalid());
        }
        body.resize(n, 0);
        reader.read_exact(&mut body)?;
    } else {
        reader.take(max as u64 + 1).read_to_end(&mut body)?;
        if body.len() > max {
            return Err(invalid());
        }
    }
    Ok(Response {
        status,
        location,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn framing_limits_and_short_reads() {
        let read = |s: &str| read_response(format!("HTTP/1.1 200 OK\r\n{s}").as_bytes(), 4);
        assert_eq!(
            read("Transfer-Encoding: chunked\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n")
                .unwrap()
                .body,
            b"abcd"
        );
        for bad in [
            "Content-Length: 4\r\n\r\nabc",
            "Content-Length: 5\r\n\r\nabcde",
            "Content-Length: 1\r\nContent-Length: 1\r\n\r\nx",
            "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
            "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
            "Transfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n0\r\n\r\n",
        ] {
            assert!(read(bad).is_err())
        }
        assert!(read(&"x".repeat(33000)).is_err());
    }
}

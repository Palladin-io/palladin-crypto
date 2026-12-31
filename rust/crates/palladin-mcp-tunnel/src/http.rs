//! HTTP/1.1 over the tunnel: one request per connection, identity encoding, bounded response.

use core::str;

pub const MAX_REQUEST_BODY: usize = 1 << 20;
pub const MAX_RESPONSE_HEAD: usize = 32 * 1024;
pub const MAX_RESPONSE_BODY: usize = 16 << 20;
const MAX_HEADERS: usize = 100;
const MAX_CHUNK_LINE: usize = 4096;

/// Headers the transport sets itself or that would change framing, routing or ambient
/// credentials of the request.
const RESERVED_HEADERS: [&str; 13] = [
    "accept-encoding",
    "connection",
    "content-length",
    "cookie",
    "expect",
    "host",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpError {
    InvalidRequest,
    InvalidResponse,
    ResponseTooLarge,
}

pub struct Request {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHead {
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn is_field_value(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte == b'\t' || (b' '..=b'~').contains(&byte))
}

pub fn encode_request(host: &str, request: &Request) -> Result<Vec<u8>, HttpError> {
    let method = request.method.as_str();
    let target = request.target.as_bytes();
    let valid = matches!(method, "GET" | "POST" | "DELETE")
        && target.first() == Some(&b'/')
        && target
            .iter()
            .all(|byte| (b'!'..=b'~').contains(byte) && *byte != b'#')
        && request.body.len() <= MAX_REQUEST_BODY
        && (method == "POST" || request.body.is_empty())
        && request.headers.iter().all(|(name, value)| {
            !name.is_empty()
                && name.bytes().all(is_token_byte)
                && !RESERVED_HEADERS.contains(&name.to_ascii_lowercase().as_str())
                && is_field_value(value)
        });
    if !valid {
        return Err(HttpError::InvalidRequest);
    }
    let mut head = format!("{method} {} HTTP/1.1\r\nHost: {host}\r\n", request.target);
    for (name, value) in &request.headers {
        head.push_str(&format!("{name}: {}\r\n", value.trim_matches([' ', '\t'])));
    }
    if method == "POST" {
        head.push_str(&format!("Content-Length: {}\r\n", request.body.len()));
    }
    head.push_str("Accept-Encoding: identity\r\nConnection: close\r\n\r\n");
    Ok([head.as_bytes(), &request.body].concat())
}

#[derive(Debug, Clone, Copy)]
enum Chunk {
    Size,
    Data(usize),
    DataEnd,
    Trailers(usize),
}

#[derive(Debug, Clone, Copy)]
enum State {
    Head,
    Length(usize),
    Chunked(Chunk),
    UntilClose,
    Done,
}

pub struct ResponseParser {
    buffer: Vec<u8>,
    state: State,
    head: Option<ResponseHead>,
    body: Vec<u8>,
    body_total: usize,
}

impl Default for ResponseParser {
    fn default() -> Self {
        Self {
            buffer: Vec::new(),
            state: State::Head,
            head: None,
            body: Vec::new(),
            body_total: 0,
        }
    }
}

impl ResponseParser {
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), HttpError> {
        if matches!(self.state, State::Done) {
            return if bytes.is_empty() {
                Ok(())
            } else {
                Err(HttpError::InvalidResponse)
            };
        }
        self.buffer.extend_from_slice(bytes);
        let mut offset = 0;
        let result = loop {
            match self.step(offset) {
                Ok(Some(consumed)) => offset += consumed,
                Ok(None) => break Ok(()),
                Err(error) => break Err(error),
            }
        };
        let trailing = matches!(self.state, State::Done) && offset < self.buffer.len();
        self.buffer.drain(..offset);
        // Bytes after the end of the response are ambiguous framing, wherever the TLS records split them.
        if result.is_ok() && trailing {
            return Err(HttpError::InvalidResponse);
        }
        result
    }

    /// The server sent `close_notify`: only a body delimited by the close may end here.
    pub fn finish(&mut self) -> Result<(), HttpError> {
        match self.state {
            State::UntilClose | State::Done => {
                self.state = State::Done;
                Ok(())
            }
            _ => Err(HttpError::InvalidResponse),
        }
    }

    pub fn is_done(&self) -> bool {
        matches!(self.state, State::Done)
    }

    pub fn take_head(&mut self) -> Option<ResponseHead> {
        self.head.take()
    }

    pub fn take_body(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.body)
    }

    /// Consumes input from `offset`; `None` means more bytes are needed.
    fn step(&mut self, offset: usize) -> Result<Option<usize>, HttpError> {
        let input = &self.buffer[offset..];
        match self.state {
            State::Done => Ok(None),
            State::Head => self.parse_head(offset),
            State::Length(remaining) => {
                let take = remaining.min(input.len());
                if take == 0 {
                    return Ok(None);
                }
                self.emit(offset, take)?;
                self.state = if remaining == take {
                    State::Done
                } else {
                    State::Length(remaining - take)
                };
                Ok(Some(take))
            }
            State::UntilClose => {
                let length = input.len();
                if length == 0 {
                    return Ok(None);
                }
                self.emit(offset, length)?;
                Ok(Some(length))
            }
            State::Chunked(chunk) => self.step_chunked(chunk, offset),
        }
    }

    fn emit(&mut self, offset: usize, length: usize) -> Result<(), HttpError> {
        self.body_total += length;
        if self.body_total > MAX_RESPONSE_BODY {
            return Err(HttpError::ResponseTooLarge);
        }
        self.body
            .extend_from_slice(&self.buffer[offset..offset + length]);
        Ok(())
    }

    fn parse_head(&mut self, offset: usize) -> Result<Option<usize>, HttpError> {
        let input = &self.buffer[offset..];
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut response = httparse::Response::new(&mut headers);
        let consumed = match response.parse(input) {
            Ok(httparse::Status::Complete(consumed)) if consumed <= MAX_RESPONSE_HEAD => consumed,
            Ok(httparse::Status::Partial) if input.len() <= MAX_RESPONSE_HEAD => return Ok(None),
            Ok(_) | Err(httparse::Error::TooManyHeaders) => {
                return Err(HttpError::ResponseTooLarge);
            }
            Err(_) => return Err(HttpError::InvalidResponse),
        };
        let status = response.code.ok_or(HttpError::InvalidResponse)?;
        if response.version != Some(1) || !(100..600).contains(&status) {
            return Err(HttpError::InvalidResponse);
        }
        if (100..200).contains(&status) {
            // Interim responses precede the real one; nothing here can switch protocols.
            return if status == 101 {
                Err(HttpError::InvalidResponse)
            } else {
                Ok(Some(consumed))
            };
        }
        let headers = response
            .headers
            .iter()
            .map(|header| {
                str::from_utf8(header.value)
                    .ok()
                    .filter(|value| is_field_value(value))
                    .map(|value| (header.name.to_owned(), value.to_owned()))
                    .ok_or(HttpError::InvalidResponse)
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.state = body_framing(status, &headers)?;
        self.head = Some(ResponseHead { status, headers });
        Ok(Some(consumed))
    }

    fn step_chunked(&mut self, chunk: Chunk, offset: usize) -> Result<Option<usize>, HttpError> {
        let input = &self.buffer[offset..];
        match chunk {
            Chunk::Size => {
                let Some(line) = line_end(input, MAX_CHUNK_LINE)? else {
                    return Ok(None);
                };
                let size = chunk_size(&input[..line])?;
                self.state = State::Chunked(if size == 0 {
                    Chunk::Trailers(0)
                } else {
                    Chunk::Data(size)
                });
                Ok(Some(line + 2))
            }
            Chunk::Data(remaining) => {
                let take = remaining.min(input.len());
                if take == 0 {
                    return Ok(None);
                }
                self.emit(offset, take)?;
                self.state = State::Chunked(if remaining == take {
                    Chunk::DataEnd
                } else {
                    Chunk::Data(remaining - take)
                });
                Ok(Some(take))
            }
            Chunk::DataEnd => {
                if input.len() < 2 {
                    return Ok(None);
                }
                if &input[..2] != b"\r\n" {
                    return Err(HttpError::InvalidResponse);
                }
                self.state = State::Chunked(Chunk::Size);
                Ok(Some(2))
            }
            Chunk::Trailers(seen) => {
                let Some(line) = line_end(input, MAX_RESPONSE_HEAD.saturating_sub(seen))? else {
                    return Ok(None);
                };
                let total = seen + line + 2;
                if total > MAX_RESPONSE_HEAD {
                    return Err(HttpError::ResponseTooLarge);
                }
                self.state = if line == 0 {
                    State::Done
                } else {
                    State::Chunked(Chunk::Trailers(total))
                };
                Ok(Some(line + 2))
            }
        }
    }
}

/// Position of the next CRLF, or `None` until it arrives; a longer line is an error.
fn line_end(input: &[u8], limit: usize) -> Result<Option<usize>, HttpError> {
    match input.windows(2).position(|pair| pair == b"\r\n") {
        Some(position) if position <= limit => Ok(Some(position)),
        Some(_) => Err(HttpError::ResponseTooLarge),
        None if input.len() > limit + 1 => Err(HttpError::ResponseTooLarge),
        None => Ok(None),
    }
}

fn chunk_size(line: &[u8]) -> Result<usize, HttpError> {
    let digits = line.split(|byte| *byte == b';').next().unwrap_or_default();
    if digits.is_empty() || digits.len() > 8 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return Err(HttpError::InvalidResponse);
    }
    let digits = str::from_utf8(digits).map_err(|_| HttpError::InvalidResponse)?;
    usize::from_str_radix(digits, 16).map_err(|_| HttpError::InvalidResponse)
}

fn header_values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(header, _)| header.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim_matches([' ', '\t']))
        .collect()
}

fn body_framing(status: u16, headers: &[(String, String)]) -> Result<State, HttpError> {
    if status == 204 || status == 304 {
        return Ok(State::Done);
    }
    let encodings = header_values(headers, "transfer-encoding");
    let lengths = header_values(headers, "content-length");
    match (encodings.as_slice(), lengths.as_slice()) {
        ([], []) => Ok(State::UntilClose),
        ([encoding], []) if encoding.eq_ignore_ascii_case("chunked") => {
            Ok(State::Chunked(Chunk::Size))
        }
        ([], [first, rest @ ..]) if rest.iter().all(|length| length == first) => {
            if first.is_empty()
                || first.len() > 12
                || !first.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(HttpError::InvalidResponse);
            }
            let length: usize = first.parse().map_err(|_| HttpError::InvalidResponse)?;
            if length > MAX_RESPONSE_BODY {
                return Err(HttpError::ResponseTooLarge);
            }
            Ok(if length == 0 {
                State::Done
            } else {
                State::Length(length)
            })
        }
        _ => Err(HttpError::InvalidResponse),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(method: &str, target: &str, headers: &[(&str, &str)], body: &[u8]) -> Request {
        Request {
            method: method.into(),
            target: target.into(),
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).into(), (*value).into()))
                .collect(),
            body: body.to_vec(),
        }
    }

    fn parse_in_pieces(
        raw: &[u8],
        piece: usize,
    ) -> Result<(ResponseHead, Vec<u8>, bool), HttpError> {
        let mut parser = ResponseParser::default();
        let mut body = Vec::new();
        let mut head = None;
        for part in raw.chunks(piece) {
            parser.push(part)?;
            head = head.or_else(|| parser.take_head());
            body.extend(parser.take_body());
        }
        Ok((
            head.ok_or(HttpError::InvalidResponse)?,
            body,
            parser.is_done(),
        ))
    }

    #[test]
    fn encodes_post_with_fixed_framing_headers() {
        let raw = encode_request(
            "mcp.posthog.com",
            &request(
                "POST",
                "/mcp?x=1",
                &[
                    ("Content-Type", "application/json"),
                    ("Authorization", "Bearer t"),
                ],
                b"{}",
            ),
        )
        .unwrap();
        assert_eq!(
            raw,
            b"POST /mcp?x=1 HTTP/1.1\r\nHost: mcp.posthog.com\r\nContent-Type: application/json\r\nAuthorization: Bearer t\r\nContent-Length: 2\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n{}"
        );
        assert!(
            !String::from_utf8(encode_request("a.com", &request("GET", "/", &[], b"")).unwrap())
                .unwrap()
                .contains("Content-Length")
        );
    }

    #[test]
    fn rejects_injection_and_reserved_headers() {
        let cases = [
            request("PUT", "/", &[], b""),
            request("GET", "http://evil/", &[], b""),
            request("GET", "/a b", &[], b""),
            request("GET", "/a\r\nX: y", &[], b""),
            request("GET", "/#frag", &[], b""),
            request("GET", "/", &[], b"body"),
            request("GET", "/", &[("X-A", "v\r\nInjected: 1")], b""),
            request("GET", "/", &[("X A", "v")], b""),
            request("GET", "/", &[("Host", "evil.com")], b""),
            request("GET", "/", &[("cookie", "a=b")], b""),
            request("GET", "/", &[("Transfer-Encoding", "chunked")], b""),
            request("GET", "/", &[("X-A", "zażółć")], b""),
            request("POST", "/", &[], &vec![0; MAX_REQUEST_BODY + 1]),
        ];
        for case in cases {
            assert_eq!(
                encode_request("a.com", &case),
                Err(HttpError::InvalidRequest),
                "{} {}",
                case.method,
                case.target
            );
        }
    }

    #[test]
    fn parses_content_length_in_any_split() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        for piece in [1, 3, 7, raw.len()] {
            let (head, body, done) = parse_in_pieces(raw, piece).unwrap();
            assert_eq!(head.status, 200);
            assert_eq!(
                head.headers[0],
                ("Content-Type".into(), "application/json".into())
            );
            assert_eq!(body, b"{\"ok\":true}");
            assert!(done);
        }
    }

    #[test]
    fn parses_chunked_with_extensions_trailers_and_interim_response() {
        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n";
        for piece in [1, 4, raw.len()] {
            let (head, body, done) = parse_in_pieces(raw, piece).unwrap();
            assert_eq!(head.status, 200);
            assert_eq!(body, b"hello world");
            assert!(done);
        }
    }

    #[test]
    fn streams_server_sent_events_until_close() {
        let mut parser = ResponseParser::default();
        parser
            .push(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n")
            .unwrap();
        assert_eq!(parser.take_head().unwrap().status, 200);
        assert_eq!(parser.take_body(), b"data: 1\n\n");
        parser.push(b"data: 2\n\n").unwrap();
        assert_eq!(parser.take_body(), b"data: 2\n\n");
        assert!(!parser.is_done());
        parser.finish().unwrap();
        assert!(parser.is_done());
    }

    #[test]
    fn redirects_and_empty_statuses_end_without_body() {
        let (head, body, done) = parse_in_pieces(
            b"HTTP/1.1 302 Found\r\nLocation: https://a.com/b\r\nContent-Length: 0\r\n\r\n",
            5,
        )
        .unwrap();
        assert_eq!((head.status, body.is_empty(), done), (302, true, true));
        let (head, _, done) = parse_in_pieces(b"HTTP/1.1 204 No Content\r\n\r\n", 5).unwrap();
        assert_eq!((head.status, done), (204, true));
    }

    #[test]
    fn rejects_malformed_and_ambiguous_framing() {
        let cases: [&[u8]; 9] = [
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabX\r\n",
            b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
            b"HTTP/1.0 200 OK\r\n\r\n",
            b"NOT HTTP\r\n\r\n",
        ];
        for raw in cases {
            assert_eq!(
                parse_in_pieces(raw, raw.len()).map(|_| ()),
                Err(HttpError::InvalidResponse),
                "{}",
                String::from_utf8_lossy(raw)
            );
        }
    }

    #[test]
    fn rejects_bytes_after_the_response_and_statuses_outside_http() {
        let mut parser = ResponseParser::default();
        assert_eq!(
            parser.push(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nab"),
            Err(HttpError::InvalidResponse)
        );
        let mut split = ResponseParser::default();
        split
            .push(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na")
            .unwrap();
        assert_eq!(split.push(b"b"), Err(HttpError::InvalidResponse));
        assert_eq!(
            ResponseParser::default().push(b"HTTP/1.1 600 Odd\r\nContent-Length: 0\r\n\r\n"),
            Err(HttpError::InvalidResponse)
        );
    }

    #[test]
    fn trailers_count_their_line_ends_against_the_head_limit() {
        let mut parser = ResponseParser::default();
        parser
            .push(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n")
            .unwrap();
        let line = format!("X: {}\r\n", "a".repeat(MAX_RESPONSE_HEAD - 3));
        let result = parser
            .push(line.as_bytes())
            .and_then(|()| parser.push(b"Y: 1\r\n\r\n"));
        assert_eq!(result, Err(HttpError::ResponseTooLarge));
    }

    #[test]
    fn truncated_bodies_are_errors_at_close() {
        for raw in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc"[..],
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab",
            b"HTTP/1.1 200",
        ] {
            let mut parser = ResponseParser::default();
            parser.push(raw).unwrap();
            assert_eq!(parser.finish(), Err(HttpError::InvalidResponse));
        }
    }

    #[test]
    fn enforces_size_limits_without_truncating() {
        let huge_head = format!(
            "HTTP/1.1 200 OK\r\nX: {}\r\n\r\n",
            "a".repeat(MAX_RESPONSE_HEAD)
        );
        assert_eq!(
            ResponseParser::default().push(huge_head.as_bytes()),
            Err(HttpError::ResponseTooLarge)
        );
        let declared = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_RESPONSE_BODY + 1
        );
        assert_eq!(
            ResponseParser::default().push(declared.as_bytes()),
            Err(HttpError::ResponseTooLarge)
        );
        let mut parser = ResponseParser::default();
        parser.push(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        assert_eq!(
            parser.push(&vec![0; MAX_RESPONSE_BODY + 1]),
            Err(HttpError::ResponseTooLarge)
        );
        let mut parser = ResponseParser::default();
        parser
            .push(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .unwrap();
        assert_eq!(
            parser.push(&vec![b'1'; MAX_CHUNK_LINE + 4]),
            Err(HttpError::ResponseTooLarge)
        );
        let mut parser = ResponseParser::default();
        let many = (0..=MAX_HEADERS)
            .map(|index| format!("X-{index}: 1\r\n"))
            .collect::<String>();
        assert_eq!(
            parser.push(format!("HTTP/1.1 200 OK\r\n{many}\r\n").as_bytes()),
            Err(HttpError::ResponseTooLarge)
        );
    }
}

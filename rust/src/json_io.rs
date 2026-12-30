use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    pub fn as_obj(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            JsonVal::Obj(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> Option<&[JsonVal]> {
        match self {
            JsonVal::Arr(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonVal::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonVal::Num(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonVal::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

pub fn get_str(obj: &BTreeMap<String, JsonVal>, key: &str, default: &str) -> String {
    obj.get(key)
        .and_then(JsonVal::as_str)
        .unwrap_or(default)
        .to_string()
}

pub fn get_i64(obj: &BTreeMap<String, JsonVal>, key: &str, default: i64) -> i64 {
    obj.get(key).and_then(JsonVal::as_i64).unwrap_or(default)
}

pub fn get_bool(obj: &BTreeMap<String, JsonVal>, key: &str, default: bool) -> bool {
    obj.get(key).and_then(JsonVal::as_bool).unwrap_or(default)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn parse_val(&mut self) -> Result<JsonVal, String> {
        match self.peek() {
            Some(b'{') => self.parse_obj(),
            Some(b'[') => self.parse_arr(),
            Some(b'"') => self.parse_str().map(JsonVal::Str),
            Some(b't') | Some(b'f') => self.parse_bool(),
            Some(b'n') => self.parse_null(),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_num(),
            _ => Err("invalid json token".to_string()),
        }
    }

    fn parse_null(&mut self) -> Result<JsonVal, String> {
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            Ok(JsonVal::Null)
        } else {
            Err("invalid null".to_string())
        }
    }

    fn parse_bool(&mut self) -> Result<JsonVal, String> {
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(JsonVal::Bool(true))
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(JsonVal::Bool(false))
        } else {
            Err("invalid bool".to_string())
        }
    }

    fn parse_num(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| e.to_string())?;
        slice.parse::<i64>().map(JsonVal::Num).map_err(|e| e.to_string())
    }

    fn parse_str(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = *self.bytes.get(self.pos).ok_or("eof in escape")?;
                self.pos += 1;
                out.push(self.decode_escape(esc)?);
            } else {
                let start = self.pos - 1;
                while self.pos < self.bytes.len()
                    && self.bytes[self.pos] != b'"'
                    && self.bytes[self.pos] != b'\\'
                {
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| e.to_string())?;
                out.push_str(s);
            }
        }
        Err("unterminated string".to_string())
    }

    fn decode_escape(&mut self, esc: u8) -> Result<char, String> {
        match esc {
            b'"' => Ok('"'),
            b'\\' => Ok('\\'),
            b'/' => Ok('/'),
            b'b' => Ok('\u{0008}'),
            b'f' => Ok('\u{000c}'),
            b'n' => Ok('\n'),
            b'r' => Ok('\r'),
            b't' => Ok('\t'),
            b'u' => {
                let end = self.pos + 4;
                let hex = self.bytes.get(self.pos..end).ok_or("short unicode escape")?;
                self.pos = end;
                let s = std::str::from_utf8(hex).map_err(|e| e.to_string())?;
                let code = u32::from_str_radix(s, 16).map_err(|e| e.to_string())?;
                if code == 0 || (0x202A..=0x202E).contains(&code) || (0x2066..=0x2069).contains(&code) {
                    return Err("REJECTED_BIDI_OR_NUL".to_string());
                }
                char::from_u32(code).ok_or_else(|| "invalid unicode scalar".to_string())
            }
            _ => Err("unsupported escape".to_string()),
        }
    }

    fn parse_arr(&mut self) -> Result<JsonVal, String> {
        self.pos += 1;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_val()?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err("expected ',' or ']'".to_string()),
            }
        }
    }

    fn parse_obj(&mut self) -> Result<JsonVal, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            if self.peek() != Some(b'"') {
                return Err("expected object key".to_string());
            }
            let key = self.parse_str()?;
            if self.peek() != Some(b':') {
                return Err("expected ':'".to_string());
            }
            self.pos += 1;
            let val = self.parse_val()?;
            map.insert(key, val);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err("expected ',' or '}'".to_string()),
            }
        }
    }
}

pub fn parse_json(input: &str) -> Result<JsonVal, String> {
    let mut parser = Parser::new(input);
    let val = parser.parse_val()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing characters after json".to_string());
    }
    Ok(val)
}

fn push_hex4(out: &mut String, code: u16) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push_str("\\u");
    out.push(HEX[((code >> 12) & 0xf) as usize] as char);
    out.push(HEX[((code >> 8) & 0xf) as usize] as char);
    out.push(HEX[((code >> 4) & 0xf) as usize] as char);
    out.push(HEX[(code & 0xf) as usize] as char);
}

fn write_escaped_char(out: &mut String, ch: char) {
    match ch {
        '"' => out.push_str("\\\""),
        '\\' => out.push_str("\\\\"),
        '\u{0008}' => out.push_str("\\b"),
        '\u{000c}' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        c if (c as u32) < 0x20 => push_hex4(out, c as u16),
        c if (c as u32) <= 0x7e => out.push(c),
        c => {
            let mut utf16 = [0u16; 2];
            for &unit in c.encode_utf16(&mut utf16).iter() {
                push_hex4(out, unit);
            }
        }
    }
}

fn write_json(out: &mut String, val: &JsonVal) {
    match val {
        JsonVal::Null => out.push_str("null"),
        JsonVal::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonVal::Num(n) => out.push_str(&n.to_string()),
        JsonVal::Str(s) => {
            out.push('"');
            for ch in s.chars() {
                write_escaped_char(out, ch);
            }
            out.push('"');
        }
        JsonVal::Arr(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json(out, item);
            }
            out.push(']');
        }
        JsonVal::Obj(map) => {
            out.push('{');
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                for ch in k.chars() {
                    write_escaped_char(out, ch);
                }
                out.push_str("\":");
                write_json(out, v);
            }
            out.push('}');
        }
    }
}

pub fn to_canonical_json(val: &JsonVal) -> String {
    let mut out = String::new();
    write_json(&mut out, val);
    out
}

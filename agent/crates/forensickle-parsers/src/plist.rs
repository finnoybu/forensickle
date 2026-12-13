//! Property lists: the files macOS and its programs keep settings in.
//!
//! A property list is a small tree of values: text, numbers, true and
//! false, times, raw bytes, lists, and dictionaries from a name to a value.
//! It is written one of two ways, and a reader cannot tell which from the
//! file's name:
//!
//!   binary  begins `bplist`. The values are stored once each and refer to
//!           one another by number; a table at the end says where each is.
//!   XML     the same tree as text, `<dict>`, `<key>`, `<string>` and so on.
//!
//! Both are read here into one `Plist`. A third way, the brace-and-
//! semicolon text older programs wrote, is not read: `read` says so.
//!
//! A binary list's values refer to one another, so a damaged or hostile
//! one can refer to itself or name the same large value many times. The
//! reader stops at a depth and at a count of values and says which.

use serde_json::{json, Value};

/// How far down a list is followed.
const DEPTH: usize = 64;
/// How many values a list may come to.
const VALUES: usize = 2_000_000;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Plist {
    Null,
    Bool(bool),
    Integer(i64),
    Real(f64),
    Text(String),
    /// UTC epoch milliseconds; `None` for a time that is not one.
    Date(Option<i64>),
    Data(Vec<u8>),
    /// A reference a keyed archive makes to another of its values.
    Uid(u64),
    List(Vec<Plist>),
    /// In the order written.
    Dict(Vec<(String, Plist)>),
}

impl Plist {
    /// The value under a name, of a dictionary.
    pub(crate) fn get(&self, key: &str) -> Option<&Plist> {
        match self {
            Plist::Dict(pairs) => pairs.iter().find(|(name, _)| name == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub(crate) fn text(&self) -> Option<&str> {
        match self {
            Plist::Text(text) => Some(text),
            _ => None,
        }
    }

    /// A whole number, or a real one that is whole.
    pub(crate) fn integer(&self) -> Option<i64> {
        match self {
            Plist::Integer(number) => Some(*number),
            Plist::Real(number) if number.fract() == 0.0 && number.abs() < 9.0e15 => {
                Some(*number as i64)
            }
            _ => None,
        }
    }

    /// True or false; a number is true unless it is zero, as launchd and
    /// others read one written where a flag belongs.
    pub(crate) fn boolean(&self) -> Option<bool> {
        match self {
            Plist::Bool(flag) => Some(*flag),
            Plist::Integer(number) => Some(*number != 0),
            _ => None,
        }
    }

    pub(crate) fn time(&self) -> Option<i64> {
        match self {
            Plist::Date(time) => *time,
            _ => None,
        }
    }

    pub(crate) fn list(&self) -> &[Plist] {
        match self {
            Plist::List(items) => items,
            _ => &[],
        }
    }

    pub(crate) fn pairs(&self) -> &[(String, Plist)] {
        match self {
            Plist::Dict(pairs) => pairs,
            _ => &[],
        }
    }

    /// The texts of a list; a text alone is a list of one, which is how
    /// several keys that take a list are also written.
    pub(crate) fn texts(&self) -> Vec<&str> {
        match self {
            Plist::Text(text) => vec![text],
            Plist::List(items) => items.iter().filter_map(Plist::text).collect(),
            _ => Vec::new(),
        }
    }

    /// The same tree as JSON. A time is its epoch milliseconds, and raw
    /// bytes are hexadecimal, shortened past 64 bytes and marked so.
    pub(crate) fn to_json(&self) -> Value {
        match self {
            Plist::Null => Value::Null,
            Plist::Bool(flag) => json!(flag),
            Plist::Integer(number) => json!(number),
            Plist::Real(number) => json!(number),
            Plist::Text(text) => json!(text),
            Plist::Date(time) => json!(time),
            Plist::Uid(number) => json!(number),
            Plist::Data(bytes) => {
                let mut hex: String = bytes.iter().take(64).map(|b| format!("{b:02x}")).collect();
                if bytes.len() > 64 {
                    hex.push_str(&format!("... ({} bytes)", bytes.len()));
                }
                json!(hex)
            }
            Plist::List(items) => Value::Array(items.iter().map(Plist::to_json).collect()),
            Plist::Dict(pairs) => Value::Object(
                pairs
                    .iter()
                    .map(|(name, value)| (name.clone(), value.to_json()))
                    .collect(),
            ),
        }
    }
}

/// Reads a property list, binary or XML.
pub(crate) fn read(bytes: &[u8]) -> Result<Plist, String> {
    if bytes.starts_with(b"bplist") {
        return binary(bytes);
    }
    let text = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let start = text
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(text.len());
    match text.get(start) {
        Some(b'<') => xml(&text[start..]),
        None => Err("the file is empty".into()),
        Some(b'{' | b'(' | b'/' | b'"') => {
            Err("an old-style text property list, which is not read".into())
        }
        Some(_) => Err("not a property list".into()),
    }
}

/// Seconds since the start of 2001, as macOS counts time, to UTC epoch
/// milliseconds.
pub(crate) fn mac_time(seconds: f64) -> Option<i64> {
    // A time is not far before 1900 or past the year 5000.
    (seconds.is_finite() && seconds.abs() < 1.0e11)
        // Kept to the microsecond, and what is less than a millisecond
        // dropped, as it is from every other time: rounding up would
        // put some a millisecond after when they were.
        .then(|| ((seconds * 1e6).round() as i64 + 978_307_200_000_000).div_euclid(1000))
}

struct Binary<'a> {
    bytes: &'a [u8],
    offsets: Vec<usize>,
    ref_size: usize,
    read: usize,
}

fn be(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |sum, b| (sum << 8) | u64::from(*b))
}

fn binary(bytes: &[u8]) -> Result<Plist, String> {
    let short = || "the binary property list is cut short".to_string();
    if bytes.len() < 40 {
        return Err(short());
    }
    let trailer = &bytes[bytes.len() - 32..];
    let offset_size = usize::from(trailer[6]);
    let ref_size = usize::from(trailer[7]);
    let count = be(&trailer[8..16]) as usize;
    let top = be(&trailer[16..24]) as usize;
    let table = be(&trailer[24..32]) as usize;
    if !(1..=8).contains(&offset_size) || !(1..=8).contains(&ref_size) {
        return Err("the binary property list's trailer is not one".into());
    }
    let end = count
        .checked_mul(offset_size)
        .and_then(|size| size.checked_add(table))
        .filter(|end| *end <= bytes.len() - 32)
        .ok_or_else(short)?;
    let offsets = bytes[table..end]
        .chunks(offset_size)
        .map(|chunk| be(chunk) as usize)
        .collect();
    let mut list = Binary {
        bytes,
        offsets,
        ref_size,
        read: 0,
    };
    list.object(top, 0)
}

impl Binary<'_> {
    fn take(&self, at: usize, length: usize) -> Result<&[u8], String> {
        at.checked_add(length)
            .and_then(|end| self.bytes.get(at..end))
            .ok_or_else(|| "the binary property list is cut short".to_string())
    }

    /// A length: the low half of the marker, or the whole number after it
    /// when that half is all ones. Gives the length and where what it
    /// measures begins.
    fn length(&self, at: usize, low: u8) -> Result<(usize, usize), String> {
        if low != 0x0f {
            return Ok((usize::from(low), at + 1));
        }
        let marker = self.take(at + 1, 1)?[0];
        if marker >> 4 != 0x1 {
            return Err("a length in the binary property list is not a number".into());
        }
        let size = 1usize << (marker & 0x0f);
        let number = self.take(at + 2, size)?;
        Ok((
            be(&number[number.len().saturating_sub(8)..]) as usize,
            at + 2 + size,
        ))
    }

    fn refs(&self, at: usize, count: usize) -> Result<Vec<usize>, String> {
        let size = count
            .checked_mul(self.ref_size)
            .ok_or("a count in the binary property list is too large")?;
        Ok(self
            .take(at, size)?
            .chunks(self.ref_size)
            .map(|chunk| be(chunk) as usize)
            .collect())
    }

    fn object(&mut self, index: usize, depth: usize) -> Result<Plist, String> {
        if depth > DEPTH {
            return Err(format!(
                "the property list goes more than {DEPTH} deep, or refers to itself"
            ));
        }
        self.read += 1;
        if self.read > VALUES {
            return Err(format!("the property list has more than {VALUES} values"));
        }
        let at = *self
            .offsets
            .get(index)
            .ok_or("the binary property list refers to a value it does not have")?;
        let marker = self.take(at, 1)?[0];
        let low = marker & 0x0f;
        Ok(match marker >> 4 {
            0x0 => match low {
                0x8 => Plist::Bool(false),
                0x9 => Plist::Bool(true),
                _ => Plist::Null,
            },
            0x1 => {
                let size = 1usize << low;
                let number = self.take(at + 1, size)?;
                // One, two and four bytes are never negative; eight are a
                // signed number, and sixteen keep it in the low eight.
                Plist::Integer(be(&number[number.len().saturating_sub(8)..]) as i64)
            }
            0x2 => match 1usize << low {
                4 => {
                    let raw = self.take(at + 1, 4)?;
                    Plist::Real(f64::from(f32::from_bits(be(raw) as u32)))
                }
                8 => Plist::Real(f64::from_bits(be(self.take(at + 1, 8)?))),
                _ => return Err("a real number in the binary property list is not one".into()),
            },
            0x3 => Plist::Date(mac_time(f64::from_bits(be(self.take(at + 1, 8)?)))),
            0x4 => {
                let (length, start) = self.length(at, low)?;
                Plist::Data(self.take(start, length)?.to_vec())
            }
            0x5 | 0x7 => {
                let (length, start) = self.length(at, low)?;
                Plist::Text(String::from_utf8_lossy(self.take(start, length)?).into_owned())
            }
            0x6 => {
                let (length, start) = self.length(at, low)?;
                let size = length
                    .checked_mul(2)
                    .ok_or("a text in the binary property list is too long")?;
                let units: Vec<u16> = self
                    .take(start, size)?
                    .chunks(2)
                    .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                    .collect();
                Plist::Text(String::from_utf16_lossy(&units))
            }
            0x8 => Plist::Uid(be(self.take(at + 1, usize::from(low) + 1)?)),
            0xa | 0xc => {
                let (count, start) = self.length(at, low)?;
                let mut items = Vec::new();
                for item in self.refs(start, count)? {
                    items.push(self.object(item, depth + 1)?);
                }
                Plist::List(items)
            }
            0xd => {
                let (count, start) = self.length(at, low)?;
                let keys = self.refs(start, count)?;
                let values = self.refs(start + count * self.ref_size, count)?;
                let mut pairs = Vec::new();
                for (key, value) in keys.into_iter().zip(values) {
                    let name = match self.object(key, depth + 1)? {
                        Plist::Text(name) => name,
                        other => other.to_json().to_string(),
                    };
                    pairs.push((name, self.object(value, depth + 1)?));
                }
                Plist::Dict(pairs)
            }
            other => {
                return Err(format!(
                    "the binary property list has a value of a kind not known ({other:#x})"
                ))
            }
        })
    }
}

fn xml(bytes: &[u8]) -> Result<Plist, String> {
    let text = String::from_utf8_lossy(bytes);
    // The lines that say it is XML and of what kind are not needed, and
    // macOS reads a file whose own are written wrongly (`version=1.0`,
    // or the kind's name, with no quotes); one of those it ships is.
    let mut text: &str = &text;
    for (opening, closing) in [("<?xml", "?>"), ("<!DOCTYPE", ">")] {
        let rest = text.trim_start();
        if let Some((_, after)) = rest
            .strip_prefix(opening)
            .and_then(|rest| rest.split_once(closing))
        {
            text = after;
        }
    }
    // The same file writes `<plist version=1.0>`; nothing in that tag is
    // needed either.
    let bare;
    if let Some((_, after)) = text
        .trim_start()
        .strip_prefix("<plist")
        .filter(|rest| rest.starts_with(|c: char| c == '>' || c.is_whitespace()))
        .and_then(|rest| rest.split_once('>'))
    {
        bare = format!("<plist>{after}");
        text = &bare;
    }
    let options = roxmltree::ParsingOptions {
        allow_dtd: true,
        ..roxmltree::ParsingOptions::default()
    };
    let document = roxmltree::Document::parse_with_options(text, options)
        .map_err(|error| format!("the XML is not well formed: {error}"))?;
    let root = document.root_element();
    if root.tag_name().name() != "plist" {
        return Err("the XML is not a property list".into());
    }
    let mut read = 0;
    match root.children().find(roxmltree::Node::is_element) {
        Some(node) => element(node, 0, &mut read),
        None => Err("the property list holds nothing".into()),
    }
}

fn element(node: roxmltree::Node<'_, '_>, depth: usize, read: &mut usize) -> Result<Plist, String> {
    if depth > DEPTH {
        return Err(format!("the property list goes more than {DEPTH} deep"));
    }
    *read += 1;
    if *read > VALUES {
        return Err(format!("the property list has more than {VALUES} values"));
    }
    // All of an element's text: it comes in pieces around a comment.
    let text = || -> String {
        node.children()
            .filter(roxmltree::Node::is_text)
            .filter_map(|child| child.text())
            .collect()
    };
    Ok(match node.tag_name().name() {
        "dict" => {
            let mut pairs = Vec::new();
            let mut name: Option<String> = None;
            for child in node.children().filter(roxmltree::Node::is_element) {
                if child.tag_name().name() == "key" && name.is_none() {
                    name = Some(
                        child
                            .children()
                            .filter_map(|piece| piece.text())
                            .collect::<String>(),
                    );
                } else if let Some(name) = name.take() {
                    pairs.push((name, element(child, depth + 1, read)?));
                } else {
                    return Err("a dictionary has a value with no name".into());
                }
            }
            Plist::Dict(pairs)
        }
        "array" => {
            let mut items = Vec::new();
            for child in node.children().filter(roxmltree::Node::is_element) {
                items.push(element(child, depth + 1, read)?);
            }
            Plist::List(items)
        }
        "string" => Plist::Text(text()),
        "true" => Plist::Bool(true),
        "false" => Plist::Bool(false),
        "integer" => {
            let text = text();
            let text = text.trim();
            let number = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                Some(hex) => i64::from_str_radix(hex, 16).ok(),
                // Past the largest signed number is one written unsigned.
                None => text
                    .parse::<i64>()
                    .ok()
                    .or_else(|| text.parse::<u64>().ok().map(|n| n as i64)),
            };
            Plist::Integer(number.ok_or_else(|| format!("{text:?} is not a whole number"))?)
        }
        "real" => {
            let text = text();
            Plist::Real(
                text.trim()
                    .parse()
                    .map_err(|_| format!("{:?} is not a number", text.trim()))?,
            )
        }
        "date" => Plist::Date(crate::wer::iso_time(&text())),
        "data" => Plist::Data(base64(&text())),
        other => {
            return Err(format!(
                "the property list has a <{other}>, which is not known"
            ))
        }
    })
}

/// Base64 as a property list writes it: with line breaks and tabs in it.
/// What is not base64 is passed over.
fn base64(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut held, mut bits) = (0u32, 0);
    for byte in text.bytes() {
        let six = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        held = (held << 6) | u32::from(six);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((held >> bits) as u8);
            held &= (1 << bits) - 1;
        }
    }
    out
}

/// Writes binary property lists, for tests of what reads them.
#[cfg(test)]
pub(crate) mod build {
    use super::Plist;

    fn sized(marker: u8, length: usize, out: &mut Vec<u8>) {
        if length < 15 {
            out.push(marker | length as u8);
        } else {
            out.push(marker | 0x0f);
            out.push(0x12);
            out.extend((length as u32).to_be_bytes());
        }
    }

    /// Stores a value after those it holds, and gives its number.
    fn store(value: &Plist, objects: &mut Vec<Vec<u8>>) -> u16 {
        let mut out = Vec::new();
        match value {
            Plist::Null => out.push(0x00),
            Plist::Bool(flag) => out.push(if *flag { 0x09 } else { 0x08 }),
            Plist::Integer(number) => match u8::try_from(*number) {
                Ok(small) => out.extend([0x10, small]),
                Err(_) => {
                    out.push(0x13);
                    out.extend(number.to_be_bytes());
                }
            },
            Plist::Real(number) => {
                out.push(0x23);
                out.extend(number.to_bits().to_be_bytes());
            }
            Plist::Date(time) => {
                let seconds = time.unwrap_or(0) as f64 / 1000.0 - 978_307_200.0;
                out.push(0x33);
                out.extend(seconds.to_bits().to_be_bytes());
            }
            Plist::Data(bytes) => {
                sized(0x40, bytes.len(), &mut out);
                out.extend(bytes);
            }
            Plist::Text(text) if text.is_ascii() => {
                sized(0x50, text.len(), &mut out);
                out.extend(text.bytes());
            }
            Plist::Text(text) => {
                let units: Vec<u16> = text.encode_utf16().collect();
                sized(0x60, units.len(), &mut out);
                out.extend(units.iter().flat_map(|unit| unit.to_be_bytes()));
            }
            Plist::Uid(number) => out.extend([0x80, *number as u8]),
            Plist::List(items) => {
                let refs: Vec<u16> = items.iter().map(|item| store(item, objects)).collect();
                sized(0xa0, refs.len(), &mut out);
                out.extend(refs.iter().flat_map(|r| r.to_be_bytes()));
            }
            Plist::Dict(pairs) => {
                let keys: Vec<u16> = pairs
                    .iter()
                    .map(|(name, _)| store(&Plist::Text(name.clone()), objects))
                    .collect();
                let values: Vec<u16> = pairs.iter().map(|(_, v)| store(v, objects)).collect();
                sized(0xd0, pairs.len(), &mut out);
                out.extend(keys.iter().chain(&values).flat_map(|r| r.to_be_bytes()));
            }
        }
        objects.push(out);
        (objects.len() - 1) as u16
    }

    /// A value as a binary property list.
    pub(crate) fn binary(value: &Plist) -> Vec<u8> {
        let mut objects = Vec::new();
        let top = store(value, &mut objects);
        let mut out = b"bplist00".to_vec();
        let mut offsets = Vec::new();
        for object in &objects {
            offsets.push(out.len() as u32);
            out.extend(object);
        }
        let table = out.len() as u64;
        out.extend(offsets.iter().flat_map(|offset| offset.to_be_bytes()));
        out.extend([0, 0, 0, 0, 0, 0, 4, 2]);
        out.extend((objects.len() as u64).to_be_bytes());
        out.extend(u64::from(top).to_be_bytes());
        out.extend(table.to_be_bytes());
        out
    }

    /// A dictionary, from names and values.
    pub(crate) fn dict(pairs: &[(&str, Plist)]) -> Plist {
        Plist::Dict(
            pairs
                .iter()
                .map(|(name, value)| (name.to_string(), value.clone()))
                .collect(),
        )
    }

    pub(crate) fn text(text: &str) -> Plist {
        Plist::Text(text.to_string())
    }

    pub(crate) fn texts(texts: &[&str]) -> Plist {
        Plist::List(texts.iter().map(|t| text(t)).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::build::{binary, dict, text, texts};

    #[test]
    fn a_time_keeps_its_millisecond_and_is_not_rounded_up_to_the_next() {
        // 2001-01-01 00:00:00 UTC is 978307200 seconds after 1970.
        assert_eq!(mac_time(0.0), Some(978_307_200_000));
        assert_eq!(mac_time(797_893_069.826_793), Some(1_776_200_269_826));
        assert_eq!(mac_time(1.000_9), Some(978_307_201_000));
        // What is a whole millisecond stays one, however it is held.
        assert_eq!(mac_time(797_893_069.827), Some(1_776_200_269_827));
        assert_eq!(mac_time(-0.000_5), Some(978_307_199_999));
        assert_eq!(mac_time(f64::NAN), None);
    }
    use super::*;

    const MARCH_MS: i64 = 1_709_251_200_000;

    fn sample() -> Plist {
        dict(&[
            ("Label", text("com.example.agent")),
            ("Caf\u{e9}", text("na\u{ef}ve \u{20ac}")),
            ("RunAtLoad", Plist::Bool(true)),
            ("StartInterval", Plist::Integer(300)),
            ("Negative", Plist::Integer(-2)),
            ("Share", Plist::Real(0.5)),
            ("When", Plist::Date(Some(MARCH_MS))),
            ("Blob", Plist::Data(vec![0, 1, 2, 254, 255])),
            (
                "ProgramArguments",
                texts(&["/usr/local/bin/agent", "--quiet"]),
            ),
            ("Long", text(&"x".repeat(40))),
            ("Inner", dict(&[("Empty", Plist::List(Vec::new()))])),
        ])
    }

    #[test]
    fn a_binary_list_reads_as_it_was_written() {
        let read = read(&binary(&sample())).unwrap();
        assert_eq!(read, sample());
        assert_eq!(
            read.get("StartInterval").and_then(Plist::integer),
            Some(300)
        );
        assert_eq!(read.get("When").and_then(Plist::time), Some(MARCH_MS));
        assert_eq!(
            read.get("ProgramArguments").unwrap().texts(),
            ["/usr/local/bin/agent", "--quiet"]
        );
        assert_eq!(read.to_json()["Blob"], "000102feff");
    }

    #[test]
    fn an_xml_list_reads_as_the_binary_one_does() {
        let xml = "\u{feff}<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n<dict>\n\
<key>Label</key><string>com.example.agent</string>\n\
<key>Caf\u{e9}</key><string>na\u{ef}ve &#x20AC;</string>\n\
<key>RunAtLoad</key><true/>\n\
<key>StartInterval</key><integer>300</integer>\n\
<key>Negative</key><integer>-2</integer>\n\
<key>Share</key><real>0.5</real>\n\
<key>When</key><date>2024-03-01T00:00:00Z</date>\n\
<key>Blob</key><data>\n\tAAEC\n\t/v8=\n</data>\n\
<key>ProgramArguments</key>\n<array><string>/usr/local/bin/agent</string><!-- quietly --><string>--quiet</string></array>\n\
<key>Long</key><string>xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx</string>\n\
<key>Inner</key><dict><key>Empty</key><array/></dict>\n\
</dict>\n</plist>\n";
        assert_eq!(read(xml.as_bytes()).unwrap(), sample());

        // A first line macOS accepts and XML does not.
        let loose = "<?xml version=1.0 encoding=UTF-8?>\n<!DOCTYPE plist PUBLIC -//Apple//DTD PLIST 1.0//EN http://www.apple.com/DTDs/PropertyList-1.0.dtd>\n<plist version=1.0>\n<array><string>a</string></array></plist>";
        assert_eq!(read(loose.as_bytes()).unwrap(), texts(&["a"]));
    }

    #[test]
    fn what_is_not_a_list_or_is_damaged_is_said_and_does_not_hang() {
        assert!(read(b"").is_err());
        assert!(read(b"hello").is_err());
        assert!(read(b"{ Label = x; }").unwrap_err().contains("old-style"));
        assert!(read(b"<html></html>").is_err());
        assert!(read(b"bplist00").is_err());

        let whole = binary(&sample());
        for cut in [9, 40, whole.len() / 2, whole.len() - 1] {
            assert!(read(&whole[..cut]).is_err(), "cut at {cut}");
        }

        // A list whose only value is a list of itself.
        let mut looped = b"bplist00".to_vec();
        looped.extend([0xa1, 0x00, 0x00]);
        looped.extend(8u32.to_be_bytes());
        looped.extend([0, 0, 0, 0, 0, 0, 4, 2]);
        looped.extend(1u64.to_be_bytes());
        looped.extend(0u64.to_be_bytes());
        looped.extend(11u64.to_be_bytes());
        assert!(read(&looped).unwrap_err().contains("refers to itself"));
    }
}

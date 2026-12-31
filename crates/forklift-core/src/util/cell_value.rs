//! The value a meta cell holds, its one spelling, and the reader for that spelling.
//!
//! A value is a table of strings, integers, booleans, arrays and nested tables. Nothing else can be
//! built, so everything built has a spelling: a float or a date-time has several for one value, and
//! TOML's other ways to write a table would each be a second one.
//!
//! The reader accepts what the writer writes and little else, and its caller settles the rest by
//! comparing the text with what the writer writes for it ([`Reader`]). A cell may come from anyone's
//! remote, and a general TOML parser accepts far more than a cell holds, some of it at several
//! hundred times the memory of its text. Here every value takes at least one byte of text and every
//! entry at least five, so what is built is bounded by the length of the text.
//!
//! The rules are those in `docs/format/TRACKED_METADATA.md` ("One spelling per record"); strings and
//! keys are written by `toml_spelling`, which the office records share.

use std::fmt;

use crate::util::toml_spelling::{write_key, write_string};

/// How deep arrays and tables may nest inside a cell's value: `a = []` is one deep. It is part of the
/// format, refused where a cell is written and where one is read.
pub const MAX_NESTING: usize = 32;

/// One value in a cell.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Value {
    String(String),
    Integer(i64),
    Boolean(bool),
    Array(Vec<Value>),
    Table(Table),
}

/// Named values, always sorted by the text of their names, each name once.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Table {
    entries: Vec<(String, Value)>,
}

// The memory a cell takes is these sizes over the shortest text for one value: a change here moves
// the bound that `a_costly_cell_stays_within_its_bound` measures and `docs/guide/contributing.md`
// states.
const _: () = assert!(size_of::<Value>() <= 32 && size_of::<(String, Value)>() <= 56);

impl Value {
    /// The text, when this is a string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(text) => Some(text),
            _ => None,
        }
    }

    /// The number, when this is an integer.
    pub fn as_integer(&self) -> Option<i64> {
        match self {
            Value::Integer(number) => Some(*number),
            _ => None,
        }
    }

    /// Whether this value nests at most `levels` deep. It looks no deeper than that.
    fn nests_within(&self, levels: usize) -> bool {
        match self {
            Value::String(_) | Value::Integer(_) | Value::Boolean(_) => true,
            Value::Array(values) => {
                levels > 0 && values.iter().all(|value| value.nests_within(levels - 1))
            }
            Value::Table(table) => levels > 0 && table.nests_within(levels - 1),
        }
    }

    fn write(&self, out: &mut String) {
        match self {
            Value::String(text) => write_string(out, text),
            Value::Integer(number) => out.push_str(&number.to_string()),
            Value::Boolean(flag) => out.push_str(if *flag { "true" } else { "false" }),
            Value::Array(values) => {
                out.push('[');

                for (index, value) in values.iter().enumerate() {
                    if index > 0 {
                        out.push_str(", ");
                    }

                    value.write(out);
                }

                out.push(']');
            }
            Value::Table(table) if table.entries.is_empty() => out.push_str("{}"),
            Value::Table(table) => {
                out.push_str("{ ");

                for (index, (key, value)) in table.entries.iter().enumerate() {
                    if index > 0 {
                        out.push_str(", ");
                    }

                    write_entry(out, key, value);
                }

                out.push_str(" }");
            }
        }
    }
}

fn write_entry(out: &mut String, key: &str, value: &Value) {
    write_key(out, key);
    out.push_str(" = ");
    value.write(out);
}

impl From<&str> for Value {
    fn from(text: &str) -> Value {
        Value::String(text.to_string())
    }
}

impl From<String> for Value {
    fn from(text: String) -> Value {
        Value::String(text)
    }
}

impl From<i64> for Value {
    fn from(number: i64) -> Value {
        Value::Integer(number)
    }
}

impl From<bool> for Value {
    fn from(flag: bool) -> Value {
        Value::Boolean(flag)
    }
}

impl From<Vec<Value>> for Value {
    fn from(values: Vec<Value>) -> Value {
        Value::Array(values)
    }
}

impl From<Table> for Value {
    fn from(table: Table) -> Value {
        Value::Table(table)
    }
}

impl Table {
    pub fn new() -> Table {
        Table::default()
    }

    fn position(&self, key: &str) -> Result<usize, usize> {
        self.entries.binary_search_by(|(name, _)| name.as_str().cmp(key))
    }

    /// Set `key`, replacing the value it had.
    pub fn insert(&mut self, key: &str, value: impl Into<Value>) {
        match self.position(key) {
            Ok(at) => self.entries[at].1 = value.into(),
            Err(at) => self.entries.insert(at, (key.to_string(), value.into())),
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.position(key).ok().map(|at| &self.entries[at].1)
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.position(key).is_ok()
    }

    pub fn remove(&mut self, key: &str) -> Option<Value> {
        self.position(key).ok().map(|at| self.entries.remove(at).1)
    }

    /// The entries, in the order of their names.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.entries.iter().map(|(key, value)| (key.as_str(), value))
    }

    /// Whether every value in the table nests at most `levels` deep.
    pub(crate) fn nests_within(&self, levels: usize) -> bool {
        self.entries.iter().all(|(_, value)| value.nests_within(levels))
    }

    /// Append every entry as a `key = value` line.
    pub(crate) fn write_lines(&self, out: &mut String) {
        for (key, value) in &self.entries {
            write_entry(out, key, value);
            out.push('\n');
        }
    }

    /// Append an entry whose key sorts after every other. `false` when it does not.
    fn append(&mut self, key: String, value: Value) -> bool {
        let sorted = self.entries.last().is_none_or(|(last, _)| *last < key);

        if sorted {
            self.entries.push((key, value));
        }

        sorted
    }
}

/// The entries as a cell spells them, one per line.
impl fmt::Display for Table {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        self.write_lines(&mut out);
        f.write_str(&out)
    }
}

/// Why a text was not read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Refusal {
    /// The writer could not have written it.
    AnotherSpelling,

    /// It nests deeper than [`MAX_NESTING`].
    TooDeep,
}

/// Reads the writer's spelling from the front of a text, a cell or an office record, and refuses where
/// the text leaves it. A key
/// out of order or repeated is refused later, once its value has been read.
///
/// It leaves these to the caller, who compares the text with what the writer writes for the value
/// read: a quoted key that needs no quotes, a `\u` escape for a character that needs none or has a
/// short one, an escape in lower-case hex, and an integer with a leading zero or `-0`.
pub(crate) struct Reader<'a> {
    rest: &'a str,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(text: &'a str) -> Reader<'a> {
        Reader { rest: text }
    }

    /// Step over `token` if the text goes on with it.
    pub(crate) fn eat(&mut self, token: &str) -> bool {
        match self.rest.strip_prefix(token) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    pub(crate) fn expect(&mut self, token: &str) -> Result<(), Refusal> {
        self.eat(token).then_some(()).ok_or(Refusal::AnotherSpelling)
    }

    /// Step over the longest run of bytes that `belongs` accepts, all of them ASCII.
    fn run(&mut self, belongs: impl Fn(u8) -> bool) -> &'a str {
        let end = self.rest.bytes().position(|b| !belongs(b)).unwrap_or(self.rest.len());
        let (run, rest) = self.rest.split_at(end);
        self.rest = rest;
        run
    }

    /// How often `token` occurs before the end of the line.
    pub(crate) fn count_in_line(&self, token: &str) -> usize {
        self.rest.split('\n').next().unwrap_or_default().matches(token).count()
    }

    /// An integer.
    pub(crate) fn integer(&mut self) -> Result<i64, Refusal> {
        self.run(|b| b.is_ascii_digit() || b == b'-').parse().map_err(|_| Refusal::AnotherSpelling)
    }

    /// A quoted string.
    pub(crate) fn string(&mut self) -> Result<String, Refusal> {
        self.expect("\"")?;
        let mut text = String::new();

        loop {
            // The bytes that stop a run are ASCII, so it ends between two characters.
            text.push_str(self.run(|b| b != b'"' && b != b'\\' && !b.is_ascii_control()));

            if self.eat("\"") {
                return Ok(text);
            }

            self.expect("\\")?;
            text.push(self.escaped()?);
        }
    }

    /// What follows a backslash.
    fn escaped(&mut self) -> Result<char, Refusal> {
        const SHORT: [(&str, char); 7] = [
            ("\"", '"'),
            ("\\", '\\'),
            ("n", '\n'),
            ("t", '\t'),
            ("r", '\r'),
            ("b", '\u{8}'),
            ("f", '\u{c}'),
        ];

        if let Some((_, c)) = SHORT.into_iter().find(|(token, _)| self.eat(token)) {
            return Ok(c);
        }

        self.expect("u")?;
        let digits = self
            .rest
            .get(..4)
            .filter(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or(Refusal::AnotherSpelling)?;
        self.rest = &self.rest[4..];

        u32::from_str_radix(digits, 16)
            .ok()
            .and_then(char::from_u32)
            .ok_or(Refusal::AnotherSpelling)
    }

    /// The entries of a table up to the end of the text, one per line.
    pub(crate) fn lines(mut self) -> Result<Table, Refusal> {
        let mut table = Table::new();

        while !self.rest.is_empty() {
            self.entry(&mut table, MAX_NESTING)?;
            self.expect("\n")?;
        }

        Ok(table)
    }

    /// One `key = value`, whose value may nest `levels` deep.
    fn entry(&mut self, table: &mut Table, levels: usize) -> Result<(), Refusal> {
        let key = match self.run(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
            "" => self.string()?,
            bare => bare.to_string(),
        };

        self.expect(" = ")?;
        let value = self.value(levels)?;

        table.append(key, value).then_some(()).ok_or(Refusal::AnotherSpelling)
    }

    fn value(&mut self, levels: usize) -> Result<Value, Refusal> {
        if self.rest.starts_with('"') {
            return self.string().map(Value::String);
        }

        if self.eat("true") {
            return Ok(Value::Boolean(true));
        }

        if self.eat("false") {
            return Ok(Value::Boolean(false));
        }

        if self.rest.starts_with(['[', '{']) {
            let within = levels.checked_sub(1).ok_or(Refusal::TooDeep)?;
            return if self.eat("[") { self.array(within) } else { self.table(within) };
        }

        self.integer().map(Value::Integer)
    }

    /// An array, after its opening bracket. The first element makes room for four, 128 bytes for
    /// brackets that take two of text, so what is spare at the end is given back.
    fn array(&mut self, levels: usize) -> Result<Value, Refusal> {
        let mut values = Vec::new();

        if self.eat("]") {
            return Ok(Value::Array(values));
        }

        loop {
            values.push(self.value(levels)?);

            if !self.eat(", ") {
                break;
            }
        }

        self.expect("]")?;
        values.shrink_to_fit();
        Ok(Value::Array(values))
    }

    /// A table written inline, from its opening brace.
    fn table(&mut self, levels: usize) -> Result<Value, Refusal> {
        let mut table = Table::new();

        if self.eat("{}") {
            return Ok(Value::Table(table));
        }

        self.expect("{ ")?;

        loop {
            self.entry(&mut table, levels)?;

            if !self.eat(", ") {
                break;
            }
        }

        self.expect(" }")?;
        Ok(Value::Table(table))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the writer writes is read back as the value it was written from: every kind of value, the
    /// ends of the integer range, and names that sort by their text and not by their spelling.
    #[test]
    fn what_is_written_reads_back() {
        let mut inner = Table::new();
        inner.insert("y", true);
        inner.insert("x", "q\"\u{1}");

        let mut table = Table::new();
        table.insert("z", vec![Value::from(i64::MIN), i64::MAX.into(), Value::Array(Vec::new())]);
        table.insert("a b", inner);
        table.insert("m", Table::new());
        table.insert("", false);
        table.insert("é", "ünï €");
        table.insert("\u{7f}", 0);
        table.insert("\"", "replaced");
        table.insert("\"", "\\\n\t\r\u{8}\u{c}\u{85}");

        let text = "\"\" = false\n\
            \"\\\"\" = \"\\\\\\n\\t\\r\\b\\f\u{85}\"\n\
            \"a b\" = { x = \"q\\\"\\u0001\", y = true }\n\
            m = {}\n\
            z = [-9223372036854775808, 9223372036854775807, []]\n\
            \"\\u007F\" = 0\n\
            \"é\" = \"ünï €\"\n";
        assert_eq!(table.to_string(), text);
        assert_eq!(Reader::new(text).lines(), Ok(table));
    }

    /// Nothing but the writer's productions is read, each refused where it stands.
    #[test]
    fn another_spelling_is_refused() {
        let foreign = [
            "\n",
            "a\n",
            "a = \n",
            "a = 1",
            "a = 1 \n",
            " a = 1\n",
            "a=1\n",
            "a =1\n",
            "a= 1\n",
            "a\t= 1\n",
            "a = 1\r\n",
            "a = 1 # note\n",
            "# note\n",
            "a.b = 1\n",
            "a = 1.0\n",
            "a = +1\n",
            "a = 0x1\n",
            "a = 1_0\n",
            "a = -\n",
            "a = 1-1\n",
            "a = 9223372036854775808\n",
            "a = truely\n",
            "a = True\n",
            "a = 1979-05-27\n",
            "a = 'x'\n",
            "a = \"x\n",
            "a = \"x\ny\"\n",
            "a = \"\t\"\n",
            "a = \"\u{7f}\"\n",
            "a = \"\\x\"\n",
            "a = \"\\u12\"\n",
            "a = \"\\u+123\"\n",
            "a = \"\\uD800\"\n",
            "a = \"\\u00é\"\n",
            "a = \"\"\"x\"\"\"\n",
            "a = \"x\"y\n",
            "a = x\"y\"\n",
            "a = [1,2]\n",
            "a = [1, ]\n",
            "a = [ 1]\n",
            "a = [1\n",
            "a = [, 1]\n",
            "a = {b = 1}\n",
            "a = { }\n",
            "a = { b = 1\n",
            "a = { b = 1, }\n",
            "[a]\n",
            "[[a]]\n",
            "é = 1\n",
            // Names out of order, or twice.
            "b = 1\na = 1\n",
            "a = 1\na = 1\n",
            "a = { c = 1, b = 1 }\n",
            "\"é\" = 1\n\"\\u007F\" = 1\n",
        ];

        for text in foreign {
            assert_eq!(Reader::new(text).lines(), Err(Refusal::AnotherSpelling), "{:?}", text);
        }
    }

    #[test]
    fn nesting_ends_at_its_limit() {
        assert_eq!(MAX_NESTING, 32, "a reader with a lower limit would refuse what another wrote");

        for (open, close) in [("[", "]"), ("{ a = ", " }")] {
            let nested =
                |depth: usize| format!("a = {}0{}\n", open.repeat(depth), close.repeat(depth));

            let deepest = Reader::new(&nested(32)).lines().unwrap();
            assert!(deepest.nests_within(32) && !deepest.nests_within(31));
            assert_eq!(Reader::new(&nested(33)).lines(), Err(Refusal::TooDeep));
        }

        // An empty array or table is a level too.
        let empty =
            |depth: usize| format!("a = {}{{}}{}\n", "[".repeat(depth - 1), "]".repeat(depth - 1));
        assert!(Reader::new(&empty(32)).lines().is_ok());
        assert_eq!(Reader::new(&empty(33)).lines(), Err(Refusal::TooDeep));
    }

    #[test]
    fn a_table_holds_each_name_once() {
        let mut table = Table::new();
        table.insert("b", 1);
        table.insert("a", 2);
        table.insert("b", 3);

        assert_eq!(
            table.iter().map(|(key, value)| (key, value.as_integer().unwrap())).collect::<Vec<_>>(),
            [("a", 2), ("b", 3)]
        );
        assert!(table.contains_key("a"));
        assert_eq!(table.remove("a"), Some(Value::Integer(2)));
        assert_eq!(table.remove("a"), None);
        assert!(!table.contains_key("a"));
    }
}

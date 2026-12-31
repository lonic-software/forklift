//! The one TOML spelling Forklift writes for a signed record: a cell envelope (`meta_tree`) and
//! an office user or key record (`office_utils`).
//!
//! These records are signed or content-addressed, so their decoders accept only the bytes this
//! writer produces for the data they parsed to; a second spelling of one record would be a
//! second byte string carrying the first one's meaning. That makes this writer part of the
//! on-disk format, which is why it is written here rather than left to a TOML library: a
//! library's choice of quote style is free to change between versions, and every record the
//! previous version wrote would then fail to read. The rules are those in
//! `docs/format/TRACKED_METADATA.md` ("One spelling per record"):
//!
//! - one `key = value` per line, `\n` line endings, a final newline, nothing else on any line;
//! - a key bare when it is non-empty and only `A-Z a-z 0-9 _ -`, otherwise a quoted string;
//! - a string in double quotes, `"` and `\` escaped as `\"` and `\\`, newline, tab, carriage
//!   return, backspace and form feed as `\n \t \r \b \f`, any other control character as
//!   `\uXXXX` (upper-case hex), everything else as itself;
//! - an integer in decimal, `-` for a negative one and no `+`; a boolean as `true` or `false`;
//! - an array as `[a, b]`, an inline table as `{ k = v, k2 = v2 }`, empty ones as `[]` and `{}`.
//!
//! Floats and date-times have more than one spelling of one value, so they are refused.

use toml_edit::{Item, Table, Value};

/// Whether `text` could be this writer's output, judged from its characters alone. `false` means it
/// is not; `true` leaves the question open, so a decoder still compares its bytes with what this
/// writer writes for them.
///
/// It is asked before a TOML parser sees the text, because the spellings this writer never uses are
/// the ones that cost a parser most: a dotted key (`a.a.a = 0`) builds one table per two bytes, a
/// run of table headers one per line, and leaving out the spaces (`{a=0},{a=0}`) packs more values
/// into the same length. A cell has one header, its `[value]`.
///
/// The answer holds only while this scan and the parser agree on where a string ends. So a string is
/// refused where they could differ: at a raw control character, since the parser ends a broken string
/// at a newline and reads on, and at a quote right after a closing quote, which is how a multi-line
/// string starts and ends.
pub(crate) fn may_be_written(text: &str) -> bool {
    let bytes = text.as_bytes();
    let next_is = |at: usize, wanted: &[u8]| bytes.get(at + 1).is_some_and(|b| wanted.contains(b));
    let mut in_string = false;
    let mut headers = 0;
    let mut at = 0;

    while at < bytes.len() {
        let fits = match bytes[at] {
            // The escaped quote or backslash is skipped with its backslash, so `\"` does not end the
            // string.
            b'\\' if in_string => { if next_is(at, b"\"\\") { at += 1; } true }
            b'"' if in_string => { in_string = false; !next_is(at, b"\"") }
            b'"' => { in_string = true; true }
            other if in_string => !other.is_ascii_control(),
            b',' => next_is(at, b" "),
            b'=' => at > 0 && bytes[at - 1] == b' ' && next_is(at, b" "),
            b'{' => next_is(at, b" }"),
            b'[' if at == 0 || bytes[at - 1] == b'\n' => { headers += 1; headers == 1 }
            b'[' | b']' | b'}' | b' ' | b'\n' | b'_' | b'-' => true,
            other => other.is_ascii_alphanumeric(),
        };

        if !fits {
            return false;
        }

        at += 1;
    }

    true
}

/// Append `key` in its one spelling.
pub(crate) fn write_key(out: &mut String, key: &str) {
    if !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        out.push_str(key);
    } else {
        write_string(out, key);
    }
}

/// Append `text` as a quoted string in its one spelling.
pub(crate) fn write_string(out: &mut String, text: &str) {
    out.push('"');

    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if c < ' ' || c == '\u{7f}' => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }

    out.push('"');
}

/// Append `key = "text"` and a newline.
pub(crate) fn write_string_line(out: &mut String, key: &str, text: &str) {
    write_key(out, key);
    out.push_str(" = ");
    write_string(out, text);
    out.push('\n');
}

/// Append `key = number` and a newline.
pub(crate) fn write_integer_line(out: &mut String, key: &str, number: i64) {
    write_key(out, key);
    out.push_str(&format!(" = {}\n", number));
}

/// Append `key = ["a", "b"]` and a newline.
pub(crate) fn write_strings_line<'a>(out: &mut String, key: &str, texts: impl IntoIterator<Item = &'a str>) {
    write_key(out, key);
    out.push_str(" = [");

    for (index, text) in texts.into_iter().enumerate() {
        if index > 0 {
            out.push_str(", ");
        }

        write_string(out, text);
    }

    out.push_str("]\n");
}

/// Append every entry of `table` as a `key = value` line, keys sorted by their text and every
/// nested table written inline. `Err` names the kind of value that has no one spelling (`"a
/// float"`, `"a date-time"`) and the top-level key holding it.
pub(crate) fn write_sorted_entries(out: &mut String, table: &Table) -> Result<(), (String, &'static str)> {
    for (key, item) in sorted_items(table) {
        let mut value = String::new();
        write_item(&mut value, item).map_err(|kind| (key.to_string(), kind))?;
        write_key(out, key);
        out.push_str(" = ");
        out.push_str(&value);
        out.push('\n');
    }

    Ok(())
}

/// A table's entries, `Item::None` left out, sorted by their key's text: the one order for every
/// table a record holds, top-level or nested, header or inline.
fn sorted<'a, T>(entries: impl Iterator<Item = (&'a str, T)>) -> Vec<(&'a str, T)> {
    let mut entries: Vec<(&str, T)> = entries.collect();
    entries.sort_by(|a, b| a.0.cmp(b.0));
    entries
}

fn sorted_items(table: &Table) -> Vec<(&str, &Item)> {
    sorted(table.iter().filter(|(_, item)| !item.is_none()))
}

/// A nested table's entry: a header or dotted table holds items, an inline table holds values.
enum Node<'a> {
    Item(&'a Item),
    Value(&'a Value),
}

fn write_item(out: &mut String, item: &Item) -> Result<(), &'static str> {
    match item {
        Item::None => Ok(()),
        Item::Value(value) => write_value(out, value),
        Item::Table(table) => write_inline(out, sorted_items(table).into_iter().map(|(key, item)| (key, Node::Item(item))).collect()),
        Item::ArrayOfTables(tables) => {
            out.push('[');

            for (index, table) in tables.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }

                write_inline(out, sorted_items(table).into_iter().map(|(key, item)| (key, Node::Item(item))).collect())?;
            }

            out.push(']');
            Ok(())
        }
    }
}

/// Sorted entries written as an inline table.
fn write_inline(out: &mut String, entries: Vec<(&str, Node)>) -> Result<(), &'static str> {
    if entries.is_empty() {
        out.push_str("{}");
        return Ok(());
    }

    out.push_str("{ ");

    for (index, (key, node)) in entries.into_iter().enumerate() {
        if index > 0 {
            out.push_str(", ");
        }

        write_key(out, key);
        out.push_str(" = ");

        match node {
            Node::Item(item) => write_item(out, item)?,
            Node::Value(value) => write_value(out, value)?,
        }
    }

    out.push_str(" }");
    Ok(())
}

fn write_value(out: &mut String, value: &Value) -> Result<(), &'static str> {
    match value {
        Value::String(text) => write_string(out, text.value()),
        Value::Integer(number) => out.push_str(&number.value().to_string()),
        Value::Boolean(flag) => out.push_str(if *flag.value() { "true" } else { "false" }),
        Value::Array(array) => {
            out.push('[');

            for (index, value) in array.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }

                write_value(out, value)?;
            }

            out.push(']');
        }
        Value::InlineTable(table) => return write_inline(out, sorted(table.iter()).into_iter().map(|(key, value)| (key, Node::Value(value))).collect()),
        Value::Float(_) => return Err("a float"),
        Value::Datetime(_) => return Err("a date-time"),
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn string(text: &str) -> String {
        let mut out = String::new();
        write_string(&mut out, text);
        out
    }

    /// Golden spellings, one per escaping rule. These bytes are part of the format: a change
    /// here changes the hash of every record that holds such a string.
    #[test]
    fn a_string_has_one_spelling() {
        assert_eq!(string("plain"), "\"plain\"");
        assert_eq!(string(""), "\"\"");
        assert_eq!(string("it's"), "\"it's\"");
        assert_eq!(string("say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(string("back\\slash"), "\"back\\\\slash\"");
        assert_eq!(string("two\nlines\r\n"), "\"two\\nlines\\r\\n\"");
        assert_eq!(string("tab\tbs\u{8}ff\u{c}"), "\"tab\\tbs\\bff\\f\"");
        assert_eq!(string("\u{1}\u{1f}\u{7f}"), "\"\\u0001\\u001F\\u007F\"");
        assert_eq!(string("'''\"\"\""), "\"'''\\\"\\\"\\\"\"");
        assert_eq!(string("ünï €"), "\"ünï €\"");

        let mut key = String::new();
        ["bare_KEY-9", "a b", "", "ü"].iter().for_each(|k| { write_key(&mut key, k); key.push(' '); });
        assert_eq!(key, "bare_KEY-9 \"a b\" \"\" \"ü\" ");
    }

    /// Text the writer could not have written is known by its characters, and nothing inside a
    /// string counts.
    #[test]
    fn what_the_writer_never_writes_is_seen_before_parsing() {
        let written = [
            "", "[value]\n", "a = 1\n[value]\nb = [[1, -2], []]\nc = { d = {}, e = true }\n",
            "s = \"a.b#'\\t+{=,\"\n", "s = \"q\\\"a.b\"\n", "s = \"\\\\\"\n", "\"a.b\" = \"[x]\\n[y]\"\n",
            "\"\" = [\"\", \"\"]\n", "s = \"\\\\\\\"a.b\"\n",
        ];
        for text in written {
            assert!(may_be_written(text), "{:?}", text);
        }

        let foreign = [
            "a.b = 1\n", "a = 1.0\n", "a = 1 # note\n", "a = 'x'\n", "a = +1\n", "a\t= 1\n", "a = 1\r\n",
            "a=1\n", "a =1\n", "a= 1\n", "a = [1,2]\n", "a = {b = 1}\n", "[a]\n[b]\n", "[[a]]\n[[a]]\n",
            "s = \"\\\\\"a.b\n",
            // Text after a string the scan could take for more of the string.
            "s = \"\"\"a\"\"\"\"\na.b = 1\n", "s = \"\"\"a\"b\"\"\"\na.b = 1\n", "s = \"a\na.b = 1\n",
            "s = \"a\\\na.b = 1\n", "s = \"a\tb\"\n", "s = \"\u{7f}\"\n",
        ];
        for text in foreign {
            assert!(!may_be_written(text), "{:?}", text);
        }
    }

    /// Whatever this writer emits parses back to the same data.
    #[test]
    fn written_entries_parse_back() {
        let source = "z = [1, -2]\n\"a b\" = { y = true, x = \"q\\\"\\u0001\" }\nm = {}\n";
        let table = source.parse::<toml_edit::DocumentMut>().unwrap().as_table().clone();
        let mut out = String::new();
        write_sorted_entries(&mut out, &table).unwrap();
        assert_eq!(out, "\"a b\" = { x = \"q\\\"\\u0001\", y = true }\nm = {}\nz = [1, -2]\n");

        let again = out.parse::<toml_edit::DocumentMut>().unwrap().as_table().clone();
        let mut twice = String::new();
        write_sorted_entries(&mut twice, &again).unwrap();
        assert_eq!(twice, out);
        assert!(may_be_written(&out));

        let floats = "f = 1.0\n".parse::<toml_edit::DocumentMut>().unwrap().as_table().clone();
        assert_eq!(write_sorted_entries(&mut String::new(), &floats), Err(("f".to_string(), "a float")));
    }
}

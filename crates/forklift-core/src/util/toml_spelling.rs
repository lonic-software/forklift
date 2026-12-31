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
//! This module writes keys, strings and the lines both records use. A cell's value, with its nested
//! arrays and tables, is written and read by `cell_value`, whose reader the office records use too.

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
pub(crate) fn write_strings_line<'a>(
    out: &mut String,
    key: &str,
    texts: impl IntoIterator<Item = &'a str>,
) {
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
        ["bare_KEY-9", "a b", "", "ü"].iter().for_each(|k| {
            write_key(&mut key, k);
            key.push(' ');
        });
        assert_eq!(key, "bare_KEY-9 \"a b\" \"\" \"ü\" ");
    }
}

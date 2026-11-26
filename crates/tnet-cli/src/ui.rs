//! What the commands print with: styles, tables, and times.
//!
//! Everything here builds strings. Printing them goes through `anstream`,
//! which drops the colors when the output is not a terminal.

use std::fmt::Display;

use anstyle::{AnsiColor, Style};
use jiff::{Timestamp, tz::TimeZone};
use unicode_width::UnicodeWidthStr;

pub const PLAIN: Style = Style::new();
pub const BOLD: Style = Style::new().bold();
pub const DIM: Style = Style::new().dimmed();
pub const GOOD: Style = AnsiColor::Green.on_default();
pub const WARN: Style = AnsiColor::Yellow.on_default();
pub const BAD: Style = AnsiColor::Red.on_default();

/// Makes text that came from outside safe to print.
///
/// Much of what tnet shows was written by someone else: a device reports
/// its own hostname and operating system, and the API passes them on. A
/// terminal obeys control characters wherever they come from, so each one
/// is shown in its escaped form instead: `\u{1b}` for ESC, `\r`, `\n`.
/// That covers the C0 set, DEL and the C1 set (`char::is_control`).
///
/// Cleaning twice changes nothing, since the result has no control
/// characters left.
pub fn clean(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// Wraps `text` in a style. The text is cleaned, so it must not hold
/// styled text itself: join painted pieces, do not nest them.
pub fn paint(style: Style, text: impl Display) -> String {
    let text = clean(&text.to_string());
    format!("{style}{text}{style:#}")
}

/// One cell of a [`Table`]: text and how to style it.
#[derive(Debug, Clone)]
pub struct Cell {
    text: String,
    style: Style,
}

impl Cell {
    /// The text is cleaned here, so that the table measures what it prints.
    pub fn styled(text: impl Into<String>, style: Style) -> Cell {
        Cell {
            text: clean(&text.into()),
            style,
        }
    }
}

impl<T: Into<String>> From<T> for Cell {
    fn from(text: T) -> Cell {
        Cell::styled(text, PLAIN)
    }
}

/// A table with a header row and aligned columns, in the style of `kubectl`.
#[derive(Debug)]
pub struct Table {
    headers: Vec<&'static str>,
    rows: Vec<Vec<Cell>>,
}

impl Table {
    pub fn new(headers: &[&'static str]) -> Table {
        Table {
            headers: headers.to_vec(),
            rows: Vec::new(),
        }
    }

    pub fn row(&mut self, cells: Vec<Cell>) {
        debug_assert_eq!(
            cells.len(),
            self.headers.len(),
            "a row needs a cell per column"
        );
        self.rows.push(cells);
    }

    /// Lays the table out, one line per row, each ending in a newline.
    pub fn render(&self) -> String {
        const GAP: &str = "  ";
        // An empty cell shows as a dash, so that the columns after it stay
        // readable. A column without a header holds marks, where empty is
        // the usual case, and stays blank.
        let shown = |column: usize, cell: &Cell| {
            let placeholder = if self.headers[column].is_empty() {
                ""
            } else {
                "-"
            };
            if cell.text.is_empty() {
                placeholder.to_string()
            } else {
                cell.text.clone()
            }
        };

        // Width is measured in terminal columns on the unstyled text, so
        // that neither color codes nor wide characters skew the alignment.
        let mut widths: Vec<usize> = self.headers.iter().map(|h| h.width()).collect();
        for row in &self.rows {
            for (column, cell) in row.iter().enumerate() {
                widths[column] = widths[column].max(shown(column, cell).width());
            }
        }

        let mut out = String::new();
        let mut line = |cells: Vec<(String, Style)>| {
            let last = cells.len().saturating_sub(1);
            for (i, (text, style)) in cells.into_iter().enumerate() {
                let padding = if i == last {
                    0
                } else {
                    widths[i] - text.width()
                };
                out.push_str(&paint(style, &text));
                out.push_str(&" ".repeat(padding));
                out.push_str(if i == last { "\n" } else { GAP });
            }
        };

        line(self.headers.iter().map(|h| (h.to_string(), DIM)).collect());
        for row in &self.rows {
            line(
                row.iter()
                    .enumerate()
                    .map(|(column, cell)| {
                        let style = if cell.text.is_empty() {
                            DIM
                        } else {
                            cell.style
                        };
                        (shown(column, cell), style)
                    })
                    .collect(),
            );
        }
        out
    }
}

/// Labelled values, with the values aligned in a column.
#[derive(Debug, Default)]
pub struct Fields {
    rows: Vec<(String, String)>,
}

impl Fields {
    pub fn new() -> Fields {
        Fields::default()
    }

    /// Adds a plain value. Both it and the label are cleaned.
    pub fn add(&mut self, label: impl Into<String>, value: impl Into<String>) {
        let value = clean(&value.into());
        self.add_styled(label, value);
    }

    /// Adds a value that tnet has styled, which is printed as it is. Build
    /// it from [`paint`] and [`clean`] only: anything else in it reaches
    /// the terminal unchecked.
    pub fn add_styled(&mut self, label: impl Into<String>, value: impl Into<String>) {
        self.rows.push((clean(&label.into()), value.into()));
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn render(&self) -> String {
        let width = self
            .rows
            .iter()
            .map(|(label, _)| label.width())
            .max()
            .unwrap_or(0);
        let mut out = String::new();
        for (label, value) in &self.rows {
            let padding = " ".repeat(width - label.width());
            out.push_str(&format!("  {}{padding}  {value}\n", paint(DIM, label)));
        }
        out
    }
}

/// A length of time in its largest whole unit: `45s`, `5m`, `3h`, `4d`,
/// `3mo`, `2y`.
pub fn span(seconds: i64) -> String {
    const MINUTE: i64 = 60;
    const HOUR: i64 = 60 * MINUTE;
    const DAY: i64 = 24 * HOUR;

    let s = seconds.abs();
    if s < MINUTE {
        format!("{s}s")
    } else if s < HOUR {
        format!("{}m", s / MINUTE)
    } else if s < DAY {
        format!("{}h", s / HOUR)
    } else if s < 60 * DAY {
        format!("{}d", s / DAY)
    } else if s < 730 * DAY {
        format!("{}mo", s / (30 * DAY))
    } else {
        format!("{}y", s / (365 * DAY))
    }
}

/// How far `then` is from `now`: `3h ago`, `in 5d`, `just now`.
pub fn relative(now: Timestamp, then: Timestamp) -> String {
    let seconds = now.duration_since(then).as_secs();
    if seconds.abs() < 60 {
        "just now".to_string()
    } else if seconds > 0 {
        format!("{} ago", span(seconds))
    } else {
        format!("in {}", span(seconds))
    }
}

/// A point in time in the local time zone: `Nov 3, 2026 10:21 AEDT`.
pub fn absolute(time: Timestamp) -> String {
    time.to_zoned_datetime(TimeZone::system())
        .strftime("%b %-d, %Y %H:%M %Z")
        .to_string()
}

/// Both forms together: `Nov 3, 2026 10:21 AEDT (3w ago)`.
pub fn dated(now: Timestamp, time: Timestamp) -> String {
    format!(
        "{} {}",
        absolute(time),
        paint(DIM, format!("({})", relative(now, time)))
    )
}

/// `1 device`, `2 devices`.
pub fn count(n: usize, noun: &str) -> String {
    if n == 1 {
        format!("{n} {noun}")
    } else {
        format!("{n} {noun}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain(text: &str) -> String {
        anstream::adapter::strip_str(text).to_string()
    }

    #[test]
    fn a_table_aligns_columns_and_marks_empty_cells() {
        let mut table = Table::new(&["NAME", "ADDRESS", "NOTES"]);
        table.row(vec![
            "web".into(),
            "100.64.0.1".into(),
            Cell::styled("ssh", GOOD),
        ]);
        table.row(vec!["database-primary".into(), "".into(), "".into()]);

        let expected = "\
NAME              ADDRESS     NOTES
web               100.64.0.1  ssh
database-primary  -           -
";
        assert_eq!(plain(&table.render()), expected);
    }

    #[test]
    fn a_column_without_a_header_stays_blank_when_empty() {
        let mut table = Table::new(&["", "NAME"]);
        table.row(vec!["*".into(), "one".into()]);
        table.row(vec!["".into(), "two".into()]);
        assert_eq!(plain(&table.render()), "   NAME\n*  one\n   two\n");
    }

    #[test]
    fn a_table_measures_wide_characters_in_columns() {
        let mut table = Table::new(&["NAME", "X"]);
        table.row(vec!["日本".into(), "1".into()]);
        table.row(vec!["abcdef".into(), "2".into()]);
        assert_eq!(plain(&table.render()), "NAME    X\n日本    1\nabcdef  2\n");
    }

    #[test]
    fn fields_align_their_values() {
        let mut fields = Fields::new();
        fields.add("OS", "linux");
        fields.add("Created", "today");
        assert_eq!(
            plain(&fields.render()),
            "  OS       linux\n  Created  today\n"
        );
    }

    #[test]
    fn spans_use_the_largest_whole_unit() {
        let cases = [
            (0, "0s"),
            (59, "59s"),
            (60, "1m"),
            (3_599, "59m"),
            (3_600, "1h"),
            (86_400, "1d"),
            (59 * 86_400, "59d"),
            (60 * 86_400, "2mo"),
            (729 * 86_400, "24mo"),
            (730 * 86_400, "2y"),
            (-7_200, "2h"),
        ];
        for (seconds, expected) in cases {
            assert_eq!(span(seconds), expected, "{seconds} seconds");
        }
    }

    #[test]
    fn relative_times_point_the_right_way() {
        let now: Timestamp = "2026-11-25T12:00:00Z".parse().unwrap();
        let at = |text: &str| text.parse::<Timestamp>().unwrap();
        assert_eq!(relative(now, at("2026-11-25T09:00:00Z")), "3h ago");
        assert_eq!(relative(now, at("2026-11-30T12:00:00Z")), "in 5d");
        assert_eq!(relative(now, at("2026-11-25T11:59:30Z")), "just now");
    }

    #[test]
    fn counts_agree_in_number() {
        assert_eq!(count(1, "device"), "1 device");
        assert_eq!(count(0, "device"), "0 devices");
    }
}

use std::sync::Arc;

use iced::{
    Element,
    widget::{
        button, row, text,
        text_editor::{Action, Content, Cursor, Edit, Motion, Position},
        tooltip,
    },
};

use super::{Message, list_button, segments, symbol};

pub const EDITOR_ID: &str = "solution-markdown";

#[derive(Clone, Copy, Debug)]
pub enum Format {
    Heading,
    Bold,
    Italic,
    Strikethrough,
    Bullets,
    Numbered,
    Quote,
    Rule,
    Link,
    InlineCode,
    CodeBlock,
    Table,
}

pub fn view(dark: bool) -> Element<'static, Message> {
    use Format::*;

    let groups = [
        [
            (Heading, c"textformat.size", "H2", "Kop"),
            (Bold, c"bold", "B", "Vet"),
            (Italic, c"italic", "I", "Cursief"),
            (Strikethrough, c"strikethrough", "S", "Doorhalen"),
        ],
        [
            (Bullets, c"list.bullet", "•", "Opsomming"),
            (Numbered, c"list.number", "1.", "Genummerde lijst"),
            (Quote, c"text.quote", "❝", "Citaat"),
            (Rule, c"minus", "−", "Scheidingslijn"),
        ],
        [
            (Link, c"link", "↗", "Link"),
            (
                InlineCode,
                c"chevron.left.forwardslash.chevron.right",
                "<>",
                "Code in tekst",
            ),
            (CodeBlock, c"curlybraces", "{}", "Codeblok"),
            (Table, c"tablecells", "▦", "Tabel"),
        ],
    ];
    row(groups.into_iter().map(|group| {
        segments(row(group.into_iter().map(
            |(format, icon, fallback, label)| {
                tooltip(
                    button(symbol(icon, fallback, 16, dark))
                        .padding([5, 6])
                        .style(list_button)
                        .on_press(Message::FormatSolution(format)),
                    text(label).size(12),
                    tooltip::Position::Top,
                )
                .into()
            },
        )))
    }))
    .spacing(5)
    .wrap()
    .into()
}

impl Format {
    pub fn apply(self, editor: &mut Content) {
        match self {
            Self::Heading => prefix_lines(editor, |_| "## ".into(), "Kop"),
            Self::Bullets => prefix_lines(editor, |_| "- ".into(), "Lijstitem"),
            Self::Numbered => prefix_lines(editor, |index| format!("{}. ", index + 1), "Lijstitem"),
            Self::Quote => prefix_lines(editor, |_| "> ".into(), "Citaat"),
            Self::Bold | Self::Italic | Self::Strikethrough | Self::InlineCode => {
                let selected = editor.selection().unwrap_or_default();
                let body = selected.trim();
                let (marker, placeholder) = match self {
                    Self::Bold => ("**".into(), "tekst"),
                    Self::Italic => ("*".into(), "tekst"),
                    Self::Strikethrough => ("~~".into(), "tekst"),
                    _ => (backticks(body, 1), "code"),
                };
                if body.is_empty() {
                    insert(editor, &marker, placeholder, &marker);
                    return;
                }
                let pad = if matches!(self, Self::InlineCode)
                    && (body.starts_with('`') || body.ends_with('`'))
                {
                    " "
                } else {
                    ""
                };
                let leading = selected.len() - selected.trim_start().len();
                let prefix = format!("{}{marker}{pad}", &selected[..leading]);
                let suffix = format!("{pad}{marker}{}", &selected[leading + body.len()..]);
                insert(editor, &prefix, body, &suffix);
            }
            Self::Link => {
                const URL: &str = "https://example.com";
                let selection = editor.selection().unwrap_or_default();
                if selection.trim().is_empty() {
                    insert(editor, "[", "linktekst", &format!("]({URL})"));
                } else {
                    let label = selection
                        .replace('\\', "\\\\")
                        .replace('[', "\\[")
                        .replace(']', "\\]");
                    insert(editor, &format!("[{label}]("), URL, ")");
                }
            }
            Self::CodeBlock => {
                let selection = editor.selection().unwrap_or_default();
                let code = if selection.is_empty() {
                    "code"
                } else {
                    &selection
                };
                let fence = backticks(code, 3);
                insert_block(editor, &format!("{fence}\n"), code, &format!("\n{fence}"));
            }
            Self::Table | Self::Rule => {
                if editor.cursor().selection.is_some() {
                    editor.perform(Action::Move(Motion::Right));
                }
                if matches!(self, Self::Table) {
                    insert_block(
                        editor,
                        "| ",
                        "Kolom 1",
                        " | Kolom 2 |\n| --- | --- |\n| Tekst | Tekst |",
                    );
                } else {
                    insert_block(editor, "---", "", "");
                }
            }
        }
    }
}

fn selection_start(cursor: Cursor) -> Position {
    let position = cursor.position;
    cursor
        .selection
        .filter(|anchor| (anchor.line, anchor.column) < (position.line, position.column))
        .unwrap_or(position)
}

fn before(editor: &Content, end: Position, text: &str) -> Position {
    let line = end.line - text.bytes().filter(|byte| *byte == b'\n').count();
    let column = match text.split_once('\n') {
        Some((first, _)) => editor.line(line).unwrap_or_default().text.len() - first.len(),
        None => end.column - text.len(),
    };
    Position { line, column }
}

fn paste(editor: &mut Content, value: String) {
    editor.perform(Action::Edit(Edit::Paste(Arc::new(value))));
}

fn insert(editor: &mut Content, prefix: &str, body: &str, suffix: &str) {
    paste(editor, format!("{prefix}{body}{suffix}"));
    if !body.is_empty() {
        // A word selected by double-click can extend beyond the reported cursor.
        let position = before(editor, editor.cursor().position, suffix);
        editor.move_to(Cursor {
            position,
            selection: Some(before(editor, position, body)),
        });
    }
}

fn insert_block(editor: &mut Content, prefix: &str, body: &str, suffix: &str) {
    let start = selection_start(editor.cursor());
    let break_before = if start.line == 0 && start.column == 0 {
        ""
    } else {
        "\n\n"
    };
    insert(
        editor,
        &format!("{break_before}{prefix}"),
        body,
        &format!("{suffix}\n\n"),
    );
}

fn backticks(value: &str, minimum: usize) -> String {
    let longest = value.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    "`".repeat(minimum.max(longest + 1))
}

fn prefix_lines(editor: &mut Content, marker: impl Fn(usize) -> String, placeholder: &str) {
    let cursor = editor.cursor();
    let start = selection_start(cursor);
    let end = if start == cursor.position {
        cursor.selection.unwrap_or(start)
    } else {
        cursor.position
    };
    // A selection ending at column zero does not include that next line.
    let excludes_last = end.line > start.line
        && end.column == 0
        && editor.selection().is_some_and(|text| text.ends_with('\n'));
    let last = end.line - usize::from(excludes_last);
    let formatted = (start.line..=last)
        .enumerate()
        .map(|(index, line)| {
            let line = editor.line(line).unwrap_or_default();
            format!("{}{}", marker(index), line.text)
        })
        .collect::<Vec<_>>()
        .join("\n");
    let column = editor.line(last).map_or(0, |line| line.text.len());
    let position = Position {
        line: start.line,
        column: 0,
    };
    editor.move_to(Cursor {
        position: Position { line: last, column },
        selection: Some(position),
    });
    if last == start.line && column == 0 {
        insert(editor, &formatted, placeholder, "");
    } else {
        paste(editor, formatted);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_format_keeps_whitespace_and_reselects_the_text() {
        let mut editor = Content::with_text("Werk café bij");
        editor.move_to(Cursor {
            position: Position { line: 0, column: 4 },
            selection: Some(Position {
                line: 0,
                column: 11,
            }),
        });
        Format::Bold.apply(&mut editor);
        assert_eq!(editor.text(), "Werk **café** bij");
        assert_eq!(editor.selection().as_deref(), Some("café"));

        Format::Link.apply(&mut editor);
        assert_eq!(editor.text(), "Werk **[café](https://example.com)** bij");
        assert_eq!(editor.selection().as_deref(), Some("https://example.com"));
    }

    #[test]
    fn formatting_reselects_a_word_selected_by_double_click() {
        let mut editor = Content::with_text("Werk café bij");
        editor.move_to(Cursor {
            position: Position { line: 0, column: 7 },
            selection: None,
        });
        editor.perform(Action::SelectWord);
        Format::Italic.apply(&mut editor);
        assert_eq!(editor.text(), "Werk *café* bij");
        assert_eq!(editor.selection().as_deref(), Some("café"));
    }

    #[test]
    fn numbering_applies_to_the_selected_lines() {
        let mut editor = Content::with_text("Start\nEerste stap\nTweede stap\nKlaar");
        editor.move_to(Cursor {
            position: Position { line: 3, column: 0 },
            selection: Some(Position { line: 1, column: 3 }),
        });
        Format::Numbered.apply(&mut editor);
        assert_eq!(
            editor.text(),
            "Start\n1. Eerste stap\n2. Tweede stap\nKlaar"
        );
    }

    #[test]
    fn code_blocks_can_contain_backticks() {
        let mut editor = Content::with_text("regel\n```");
        editor.perform(Action::SelectAll);
        Format::CodeBlock.apply(&mut editor);
        assert_eq!(editor.text(), "````\nregel\n```\n````\n\n");
        assert_eq!(editor.selection().as_deref(), Some("regel\n```"));
    }
}

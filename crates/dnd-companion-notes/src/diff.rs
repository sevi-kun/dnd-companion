//! A minimal unified line diff for note-write proposal previews (the
//! approval card shows what the write would change). Pure string work, no
//! I/O; output size is capped so a huge page cannot blow up the UI (CWE-400
//! discipline).

/// One diff hunk line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffLine {
    Context(String),
    Removed(String),
    Added(String),
}

impl DiffLine {
    pub fn marker(&self) -> char {
        match self {
            DiffLine::Context(_) => ' ',
            DiffLine::Removed(_) => '-',
            DiffLine::Added(_) => '+',
        }
    }
    pub fn text(&self) -> &str {
        match self {
            DiffLine::Context(l) | DiffLine::Removed(l) | DiffLine::Added(l) => l,
        }
    }
}

/// Maximum lines of diff output [`unified_diff`] produces.
pub const MAX_DIFF_LINES: usize = 200;

/// Splits text into lines (keeping trailing content after the last `\n`).
fn lines(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<&str> = text.split('\n').collect();
    if out.last() == Some(&"") {
        out.pop();
    }
    out
}

/// Longest-common-subsequence table over line indices (homelab-sized notes:
/// O(n·m) is fine for preview purposes; inputs are capped upstream).
fn lcs(a: &[&str], b: &[&str]) -> Vec<Vec<u32>> {
    let mut table = vec![vec![0u32; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            table[i][j] = if a[i] == b[j] {
                table[i + 1][j + 1] + 1
            } else {
                table[i + 1][j].max(table[i][j + 1])
            };
        }
    }
    table
}

/// A minimal unified-style line diff between two note contents. The output
/// is capped at [`MAX_DIFF_LINES`] lines (with an explicit truncation
/// marker); `None` old content renders as a pure addition (new page).
pub fn unified_diff(old: Option<&str>, new: &str) -> Vec<DiffLine> {
    let a = lines(old.unwrap_or(""));
    let b = lines(new);
    let table = lcs(&a, &b);
    let mut out: Vec<DiffLine> = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        if a[i] == b[j] {
            out.push(DiffLine::Context(a[i].to_string()));
            i += 1;
            j += 1;
        } else if table[i + 1][j] >= table[i][j + 1] {
            out.push(DiffLine::Removed(a[i].to_string()));
            i += 1;
        } else {
            out.push(DiffLine::Added(b[j].to_string()));
            j += 1;
        }
    }
    while i < a.len() {
        out.push(DiffLine::Removed(a[i].to_string()));
        i += 1;
    }
    while j < b.len() {
        out.push(DiffLine::Added(b[j].to_string()));
        j += 1;
    }
    if out.len() > MAX_DIFF_LINES {
        let marker = DiffLine::Context("… (diff truncated)".to_string());
        out.truncate(MAX_DIFF_LINES);
        out.push(marker);
    }
    if out.is_empty() {
        // Identical content: still show one context line so the card
        // renders something honest ("no textual change").
        out.push(DiffLine::Context("(no textual change)".to_string()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(diff: &[DiffLine]) -> String {
        diff.iter()
            .map(|l| format!("{}{}", l.marker(), l.text()))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn new_page_is_all_additions() {
        let d = unified_diff(None, "# Title\nBody");
        assert_eq!(render(&d), "+# Title\n+Body");
    }

    #[test]
    fn append_shows_minimal_diff() {
        let old = "# Journal\n\n## Session one";
        let new = "# Journal\n\n## Session one\n\n## Session two";
        let d = unified_diff(Some(old), new);
        assert_eq!(
            render(&d),
            " # Journal\n \n ## Session one\n+\n+## Session two"
        );
    }

    #[test]
    fn identical_content_produces_only_context_lines() {
        let d = unified_diff(Some("same"), "same");
        assert_eq!(render(&d), " same");
        assert!(d.iter().all(|l| matches!(l, DiffLine::Context(_))));
        // Truly empty contents collapse to the honest marker.
        let d = unified_diff(Some(""), "");
        assert_eq!(render(&d), " (no textual change)");
    }

    #[test]
    fn diff_is_capped() {
        let old = (0..500)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let new = (0..500)
            .map(|i| format!("LINE {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let d = unified_diff(Some(&old), &new);
        assert!(d.len() <= MAX_DIFF_LINES + 1);
        assert!(d.last().is_some_and(|l| l.text().contains("truncated")));
    }

    #[test]
    fn removed_and_replaced_lines() {
        let d = unified_diff(Some("a\nb\nc"), "a\nx\nc");
        assert_eq!(render(&d), " a\n-b\n+x\n c");
    }
}

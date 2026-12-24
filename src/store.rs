//! The store: a chain on disk, one JSON object per line.
//!
//! Append-only. The server never rewrites a line it did not write, and a
//! line that does not parse is reported by its number, never skipped.

use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

/// The rows a store holds, and the lines that do not parse.
#[derive(Clone, Debug, Default)]
pub struct Store {
    pub rows: Vec<Value>,
    pub corrupted_lines: Vec<usize>,
}

impl Store {
    /// Whether the store holds a line that does not parse. A corrupt store is
    /// never appended to and never verified as clean.
    pub fn is_corrupt(&self) -> bool {
        !self.corrupted_lines.is_empty()
    }

    /// The id of the last row: the tip the next row must link to.
    pub fn tip(&self) -> Option<&str> {
        self.rows
            .last()
            .and_then(|row| row.get("id"))
            .and_then(|id| id.as_str())
    }
}

/// Read a store. A missing file is an empty store; a line that does not
/// parse is reported by its line number, never dropped.
pub fn load(path: &Path) -> Result<Store, String> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Store::default()),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    let mut store = Store::default();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(line) {
            Ok(value) => store.rows.push(value),
            Err(_) => store.corrupted_lines.push(index + 1),
        }
    }
    Ok(store)
}

/// Append one row. The file is only ever added to: a store that was written
/// once is never rewritten.
pub fn append_row(path: &Path, row: &Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let line = serde_json::to_string(row).map_err(|e| format!("cannot write the row: {e}"))?;
    file.write_all(line.as_bytes())
        .and_then(|_| file.write_all(b"\n"))
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

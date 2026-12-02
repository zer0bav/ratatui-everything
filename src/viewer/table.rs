//! CSV / TSV as a sortable, filterable table. Enter opens a row as a tree.

use anyhow::Result;
use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::Rect;
use serde_json::{Map, Value, json};

use super::tree::TreeViewer;
use super::{Action, Input, Viewer, base_info, merge};
use crate::detect::{Kind, sniff_delimiter};
use crate::widgets::{DataTable, parse_num};

pub struct TableViewer {
    name: String,
    kind: Kind,
    size: usize,
    delimiter: u8,
    table: DataTable,
}

const MAX_ROWS: usize = 2_000_000;

impl TableViewer {
    pub fn parse(input: &Input, kind: Kind) -> Result<Self> {
        let text = String::from_utf8_lossy(&input.bytes);
        let delimiter = if kind == Kind::Tsv {
            b'\t'
        } else {
            sniff_delimiter(&text)
        };
        let mut rdr = csv::ReaderBuilder::new()
            .delimiter(delimiter)
            .flexible(true)
            .has_headers(true)
            .from_reader(text.as_bytes());
        let headers: Vec<String> = rdr
            .headers()?
            .iter()
            .map(|h| h.trim().to_string())
            .collect();
        let mut rows = Vec::new();
        // One reused record instead of a fresh allocation per row.
        let mut rec = csv::StringRecord::new();
        while rows.len() < MAX_ROWS && rdr.read_record(&mut rec)? {
            let mut row = Vec::with_capacity(rec.len());
            row.extend(rec.iter().map(str::to_string));
            rows.push(row);
        }
        if headers.is_empty() && rows.is_empty() {
            anyhow::bail!("no rows");
        }
        let mut table = DataTable::new(headers, rows);
        table.empty_text = "(no columns)";
        Ok(TableViewer {
            name: input.name.clone(),
            kind,
            size: input.bytes.len(),
            delimiter,
            table,
        })
    }

    fn column_stats(&self, c: usize) -> Value {
        let vals: Vec<&str> = self
            .table
            .rows
            .iter()
            .filter_map(|r| r.get(c).map(String::as_str))
            .collect();
        let nonempty: Vec<&str> = vals
            .iter()
            .copied()
            .filter(|v| !v.trim().is_empty())
            .collect();
        let nums: Vec<f64> = nonempty.iter().filter_map(|v| parse_num(v)).collect();
        let mut distinct: Vec<&str> = nonempty.clone();
        distinct.sort_unstable();
        distinct.dedup();
        let ty = if !nonempty.is_empty() && nums.len() == nonempty.len() {
            if nonempty.iter().all(|v| v.trim().parse::<i64>().is_ok()) {
                "int"
            } else {
                "float"
            }
        } else if !nonempty.is_empty()
            && nonempty
                .iter()
                .all(|v| matches!(v.trim().to_lowercase().as_str(), "true" | "false"))
        {
            "bool"
        } else {
            "string"
        };
        let mut o = json!({
            "name": self.table.headers.get(c).cloned().unwrap_or_default(),
            "type": ty,
            "non_empty": nonempty.len(),
            "distinct": distinct.len(),
        });
        if ty == "int" || ty == "float" {
            let min = nums.iter().cloned().fold(f64::INFINITY, f64::min);
            let max = nums.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
            let mean = nums.iter().sum::<f64>() / nums.len() as f64;
            o["min"] = json!(min);
            o["max"] = json!(max);
            o["mean"] = json!((mean * 1000.0).round() / 1000.0);
        } else if distinct.len() <= 12 {
            o["values"] = json!(distinct);
        }
        o
    }
}

impl Viewer for TableViewer {
    fn title(&self) -> String {
        self.name.clone()
    }
    fn kind(&self) -> Kind {
        self.kind
    }
    fn render(&mut self, f: &mut Frame, area: Rect) {
        self.table.render(f, area);
    }
    fn handle_key(&mut self, key: KeyEvent) -> Action {
        if self.table.handle_key(key) {
            return Action::None;
        }
        if key.code == KeyCode::Enter
            && let Some(i) = self.table.selected()
        {
            let row = &self.table.rows[i];
            let obj: Map<String, Value> = self
                .table
                .headers
                .iter()
                .enumerate()
                .map(|(c, h)| {
                    (
                        if h.is_empty() {
                            format!("col{c}")
                        } else {
                            h.clone()
                        },
                        json!(row.get(c).cloned().unwrap_or_default()),
                    )
                })
                .collect();
            let title = format!("row {}", i + 1);
            return Action::Push(Box::new(TreeViewer::from_value(
                &title,
                Kind::Json,
                Value::Object(obj),
                0,
            )));
        }
        Action::Unhandled
    }
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        vec![
            ("h/l", "column"),
            ("s", "sort"),
            ("/", "filter"),
            ("⏎", "row details"),
        ]
    }
    fn capturing(&self) -> bool {
        self.table.capturing()
    }
    fn inspect(&self) -> Value {
        let ncols = self.table.headers.len();
        let cols: Vec<Value> = (0..ncols.min(200)).map(|c| self.column_stats(c)).collect();
        let sample: Vec<&Vec<String>> = self.table.rows.iter().take(5).collect();
        merge(
            base_info(&self.name, self.kind, self.size),
            json!({
                "delimiter": (self.delimiter as char).to_string(),
                "rows": self.table.rows.len(),
                "columns": cols,
                "sample_rows": sample,
            }),
        )
    }
}

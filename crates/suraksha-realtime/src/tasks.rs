//! Scheduled tasks via `schtasks /query /fo CSV /v` (Windows only). The CSV
//! parser is pure and fixture-tested; on other platforms querying returns an
//! honest `Unsupported` error instead of empty-but-plausible data.

use crate::{RealtimeError, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledTask {
    pub name: String,
    pub status: String,
    pub next_run_time: Option<String>,
    pub last_run_time: Option<String>,
    /// "Task To Run" command line, when verbose output provides it.
    pub command: Option<String>,
    pub author: Option<String>,
}

impl ScheduledTask {
    pub fn key(&self) -> String {
        self.name.to_lowercase()
    }
}

/// Minimal RFC-4180-style CSV parser: quoted fields, embedded commas,
/// doubled quotes, CRLF. Shared by schtasks/tasklist parsing.
pub(crate) fn parse_csv(input: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut chars = input.chars().peekable();
    let mut in_quotes = false;
    while let Some(c) = chars.next() {
        if in_quotes {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    field.push('"');
                    chars.next();
                }
                '"' => in_quotes = false,
                _ => field.push(c),
            }
        } else {
            match c {
                '"' if field.is_empty() => in_quotes = true,
                ',' => row.push(std::mem::take(&mut field)),
                '\r' => {}
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    if row.iter().any(|f| !f.trim().is_empty()) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                _ => field.push(c),
            }
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        if row.iter().any(|f| !f.trim().is_empty()) {
            rows.push(row);
        }
    }
    rows
}

fn clean(v: Option<&String>) -> Option<String> {
    v.map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s != "N/A")
}

/// Parse `schtasks /query /fo CSV` output (with or without `/v`). Column
/// order is taken from the header row, so locale/verbose differences in
/// extra columns are tolerated; unrecognised rows are skipped.
pub fn parse_schtasks_csv(input: &str) -> Vec<ScheduledTask> {
    let rows = parse_csv(input);
    let Some((header, body)) = rows.split_first() else {
        return Vec::new();
    };
    let col = |names: &[&str]| {
        header.iter().position(|h| {
            names.iter().any(|n| h.trim().eq_ignore_ascii_case(n))
        })
    };
    let (Some(i_name), i_status) = (col(&["TaskName", "Task Name"]), col(&["Status"])) else {
        return Vec::new();
    };
    let i_next = col(&["Next Run Time"]);
    let i_last = col(&["Last Run Time"]);
    let i_cmd = col(&["Task To Run"]);
    let i_author = col(&["Author"]);

    body.iter()
        .filter_map(|r| {
            let name = clean(r.get(i_name))?;
            // Repeated header rows appear when output is concatenated.
            if name.eq_ignore_ascii_case("TaskName") {
                return None;
            }
            Some(ScheduledTask {
                name,
                status: clean(i_status.and_then(|i| r.get(i))).unwrap_or_else(|| "Unknown".into()),
                next_run_time: clean(i_next.and_then(|i| r.get(i))),
                last_run_time: clean(i_last.and_then(|i| r.get(i))),
                command: clean(i_cmd.and_then(|i| r.get(i))),
                author: clean(i_author.and_then(|i| r.get(i))),
            })
        })
        .collect()
}

/// Query scheduled tasks. Windows: runs `schtasks`. Elsewhere: Unsupported.
pub fn query_scheduled_tasks() -> Result<Vec<ScheduledTask>> {
    #[cfg(windows)]
    {
        let output = std::process::Command::new("schtasks")
            .args(["/query", "/fo", "CSV", "/v"])
            .output()?;
        if !output.status.success() {
            return Err(RealtimeError::Invalid(format!(
                "schtasks failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(parse_schtasks_csv(&String::from_utf8_lossy(&output.stdout)))
    }
    #[cfg(not(windows))]
    {
        Err(RealtimeError::Unsupported(
            "scheduled tasks via schtasks are Windows-only; no task data was read".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "\"HostName\",\"TaskName\",\"Next Run Time\",\"Status\",\"Logon Mode\",\"Last Run Time\",\"Last Result\",\"Author\",\"Task To Run\",\"Start In\",\"Comment\"\r\n\
\"PC\",\"\\Microsoft\\Windows\\Defrag\\ScheduledDefrag\",\"27-12-2026 01:00:00\",\"Ready\",\"Interactive/Background\",\"26-12-2026 01:00:00\",\"0\",\"Microsoft Corporation\",\"%windir%\\system32\\defrag.exe\",\"N/A\",\"Defrag\"\r\n\
\"PC\",\"\\EvilUpdate\",\"N/A\",\"Ready\",\"Interactive only\",\"N/A\",\"267011\",\"\",\"powershell.exe -w hidden -enc aQBmACAA, with comma\",\"C:\\\\Temp\",\"say \"\"hi\"\"\"\r\n";

    #[test]
    fn parses_verbose_schtasks_csv() {
        let tasks = parse_schtasks_csv(FIXTURE);
        assert_eq!(tasks.len(), 2);
        assert_eq!(tasks[0].name, r"\Microsoft\Windows\Defrag\ScheduledDefrag");
        assert_eq!(tasks[0].status, "Ready");
        assert_eq!(tasks[0].author.as_deref(), Some("Microsoft Corporation"));
        assert_eq!(tasks[1].name, r"\EvilUpdate");
        assert_eq!(tasks[1].next_run_time, None); // N/A cleaned
        assert!(tasks[1].command.as_deref().unwrap().contains("with comma"));
    }

    #[test]
    fn parses_basic_schtasks_csv_and_garbage() {
        let basic = "\"TaskName\",\"Next Run Time\",\"Status\"\n\"\\MyTask\",\"28-12-2026 09:00:00\",\"Running\"\n";
        let tasks = parse_schtasks_csv(basic);
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].command, None);
        assert!(parse_schtasks_csv("").is_empty());
        assert!(parse_schtasks_csv("not,csv,headers\n1,2,3").is_empty());
    }

    #[test]
    fn query_is_honest_off_windows() {
        if !cfg!(windows) {
            assert!(matches!(
                query_scheduled_tasks(),
                Err(RealtimeError::Unsupported(_))
            ));
        }
    }
}

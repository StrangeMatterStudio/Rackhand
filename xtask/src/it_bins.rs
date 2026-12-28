//! `cargo xtask it-bins <dir>`: every build `tests/it/bins.txt` lists, made once, without symbols, into `<dir>`, for
//! `RACKHAND_IT_BINS=<dir>` (D220). The test jobs then build nothing.

use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

use crate::workspace_root;

#[path = "../../tests/it/src/bins.rs"]
#[allow(dead_code)]
mod bins;

pub fn run(args: &[String]) -> Result<()> {
    let dir = args.first().context("usage: cargo xtask it-bins <dir>")?;
    build_all(Path::new(dir))
}

fn build_all(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    // one at a time: builds of one target with other features or versions write the same path
    for build in bins::listed() {
        let out = dir.join(build.file_name());
        println!("building {}", build.line());
        let exe = cargo_build(&build.cargo_args(), executable_name(&build.target))?;
        let strip = Command::new("strip").arg("-o").arg(&out).arg(&exe).status().context("strip")?;
        if !strip.success() {
            bail!("strip {} failed", exe.display());
        }
    }
    Ok(())
}

fn executable_name(target: &str) -> &str {
    target.strip_prefix("example:").unwrap_or(target)
}

fn cargo_build(args: &[String], name: &str) -> Result<std::path::PathBuf> {
    let out = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .current_dir(workspace_root())
        .args(["build", "-q"])
        .args(args)
        .arg("--message-format=json")
        .stderr(Stdio::inherit())
        .output()
        .context("cargo build")?;
    if !out.status.success() {
        bail!("cargo build {} failed", args.join(" "));
    }
    executable(&String::from_utf8_lossy(&out.stdout), name).with_context(|| format!("no executable for {name}"))
}

/// The executable `cargo build --message-format=json` reported for the target `name`.
fn executable(messages: &str, name: &str) -> Option<std::path::PathBuf> {
    messages
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|m| m["reason"] == "compiler-artifact" && m["target"]["name"] == name)
        .find_map(|m| m["executable"].as_str().map(Into::into))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_bins_reads_the_list_the_tests_read() {
        let builds = bins::listed();
        assert_eq!(builds.len(), 13);
        let sink = builds.iter().find(|b| b.target == "example:smtp_sink").expect("the smtp_sink example");
        assert_eq!(sink.cargo_args(), ["-p", "rackhand-it", "--example", "smtp_sink"]);
        assert_eq!(executable_name(&sink.target), "smtp_sink");
    }

    #[test]
    fn the_executable_is_the_named_targets() {
        let messages = [
            r#"{"reason":"compiler-artifact","target":{"name":"rackhand_hub"},"executable":null}"#,
            r#"{"reason":"compiler-artifact","target":{"name":"rackhand"},"executable":"/t/debug/rackhand"}"#,
            r#"{"reason":"build-finished","success":true}"#,
        ]
        .join("\n");
        assert_eq!(executable(&messages, "rackhand"), Some("/t/debug/rackhand".into()));
        assert_eq!(executable(&messages, "rackhand-probe"), None);
    }
}

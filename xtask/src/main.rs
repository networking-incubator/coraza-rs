// Copyright Coraza Kubernetes Operator contributors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Development tasks for coraza-rs.

#![allow(
    clippy::exit,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::unused_result_ok,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "development tooling"
)]

mod conformance;
mod corpus;
mod go_fixtures;
mod lint_license;
mod tables;

use std::{
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
};

use clap::{Parser, Subcommand};

/// Top-level CLI for xtask development commands.
#[derive(Parser)]
#[command(name = "xtask", about = "coraza-rs development tasks")]
struct Cli {
    /// The subcommand to run.
    #[command(subcommand)]
    command: Command,
}

/// Available xtask subcommands.
#[derive(Subcommand)]
enum Command {
    /// Check that every tracked `.rs` file starts with the required
    /// copyright header.
    LintLicense,
    /// Verify fixture hashes and the SQL oracle inputs.
    CorpusCheck,
    /// Refresh fixtures and the SQL oracle from the pinned Go module version.
    CorpusRefresh,
    /// Verify the vendored Go Coraza operator and profile fixtures.
    GoFixturesCheck(go_fixtures::CheckArgs),
    /// Refresh the vendored Go Coraza operator and profile fixtures.
    GoFixturesRefresh,
    /// Check local libperfusion table data against its semantic hashes.
    TablesCheck,
    /// Refresh libperfusion's local tables from a libinjection C checkout.
    TablesRefresh(tables::RefreshArgs),
    /// Verify the conformance manifest, ledger and example case.
    ConformanceCheck,
    /// Regenerate the conformance capability manifest from source and overrides.
    ConformanceRefresh,
}

/// Dispatch the CLI subcommand to its handler and report its error, if any.
fn main() {
    let result = match Cli::parse().command {
        Command::LintLicense => lint_license::run(),
        Command::CorpusCheck => corpus::run_check(),
        Command::CorpusRefresh => corpus::run_refresh(),
        Command::GoFixturesCheck(args) => go_fixtures::run_check(&args),
        Command::GoFixturesRefresh => go_fixtures::run_refresh(),
        Command::TablesCheck => tables::run_check(),
        Command::TablesRefresh(args) => tables::run_refresh(&args),
        Command::ConformanceCheck => conformance::run_check(),
        Command::ConformanceRefresh => conformance::run_refresh(),
    };
    if let Err(error) = result {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

/// The workspace root: the parent of this crate's manifest directory.
pub(crate) fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask is a workspace member")
        .to_owned()
}

/// Lower-case hexadecimal encoding of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut result, "{byte:02x}").unwrap();
    }
    result
}

/// The version that `<go_mod_dir>/go.mod` requires of `module`. Only `require` lines and blocks count, not an `exclude`
/// or `replace` entry for the same module.
pub(crate) fn pinned_version(go_mod_dir: &Path, module: &str) -> Result<String, String> {
    let path = go_mod_dir.join("go.mod");
    let go_mod = fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut in_require_block = false;
    for line in go_mod.lines() {
        let line = line.split("//").next().unwrap_or_default();
        let tokens: Vec<_> = line.split_whitespace().collect();
        match (tokens.as_slice(), in_require_block) {
            (["require", "("] | ["require("], _) => in_require_block = true,
            ([")"], _) => in_require_block = false,
            ([name, version], true) | (["require", name, version], false) if *name == module => {
                return Ok((*version).to_owned());
            },
            _ => {},
        }
    }
    Err(format!("{} does not pin {module}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An `exclude` or `replace` entry for the module before `require` is not what go.mod requires, whether `require`
    /// is a line or a block.
    #[test]
    fn pinned_version_reads_only_require() {
        let dir = std::env::temp_dir().join(format!("xtask-pinned-version-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let before = "exclude (\n\texample.com/dep v0.3.6\n)\n\nreplace (\n\texample.com/dep v0.3.5 => ../dep\n)\n\n";
        let mut versions = Vec::new();
        for require in [
            "require example.com/dep v0.3.7\n",
            "require (\n\texample.com/other v1.0.0\n\texample.com/dep v0.3.7 // indirect\n)\n",
        ] {
            let go_mod = format!("module example.com/tools\n\n{before}{require}");
            fs::write(dir.join("go.mod"), go_mod).unwrap();
            versions.push(pinned_version(&dir, "example.com/dep"));
        }
        for require in [
            "require\texample.com/dep\tv0.3.7\n",
            "require(\n\texample.com/dep v0.3.7\n)\n",
            "require  (\n\texample.com/dep v0.3.7\n)\n",
            "require\t(\n\texample.com/dep v0.3.7\n)\n",
            "require example.com/dep v0.3.7 extra\n",
        ] {
            fs::write(dir.join("go.mod"), format!("module example.com/tools\n\n{require}")).unwrap();
            versions.push(pinned_version(&dir, "example.com/dep"));
        }
        fs::remove_dir_all(&dir).unwrap();
        let found = Ok("v0.3.7".to_owned());
        let Some((rejected, accepted)) = versions.split_last() else {
            return;
        };
        assert!(accepted.iter().all(|version| *version == found));
        assert!(
            rejected
                .as_ref()
                .is_err_and(|error| error.ends_with("does not pin example.com/dep"))
        );
    }
}

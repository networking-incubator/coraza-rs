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

//! `cargo xtask lint-license` - enforce the appropriate license header on
//! every Rust file in a workspace member.

use std::{
    collections::HashSet,
    fmt, fs,
    path::{Path, PathBuf},
};

use glob::glob;

use crate::workspace_root;

/// The copyright header every `.rs` file must start with.
const LICENSE_HEADER: &str = r#"// Copyright Coraza Kubernetes Operator contributors.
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
"#;

/// The header for source files derived from BSD-3-Clause libinjection.
const LIBINJECTION_SOURCE_HEADER: &str = "// Copyright (c) 2012-2016, Nick Galbreath
// Copyright (c) 2017-2024, libinjection Contributors
// Copyright 2026 Coraza Kubernetes Operator contributors.
//
// SPDX-License-Identifier: BSD-3-Clause
// See the crate's LICENSE for the complete terms.
";

/// Existing Apache-2.0 headers preserved on upstream Coraza source.
const CORAZA_SOURCE_HEADERS: [&str; 2] = [
    "// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors\n// SPDX-License-Identifier: Apache-2.0\n",
    "// Copyright 2024 Coraza Rust Contributors\n// SPDX-License-Identifier: Apache-2.0\n",
];

/// Header for the Go standard library entity table retained under BSD-3-Clause.
const GO_HTML_SOURCE_HEADER: &str =
    "// Copyright 2010 The Go Authors. All rights reserved.\n// SPDX-License-Identifier: BSD-3-Clause\n";

/// Header for the Go standard library XML decoder retained under BSD-3-Clause.
const GO_XML_SOURCE_HEADER: &str =
    "// Copyright 2009 The Go Authors. All rights reserved.\n// SPDX-License-Identifier: BSD-3-Clause\n";

/// Directory names skipped while walking the workspace for `.rs` files, besides hidden directories.
const SKIPPED_DIRS: [&str; 2] = ["target", "coraza-rs"];

/// Errors surfaced while checking license headers.
#[derive(Debug, PartialEq, Eq)]
enum LintLicenseError {
    /// One or more `.rs` files are missing the required header.
    Violations(Vec<PathBuf>),
    /// A workspace `.rs` file could not be read.
    ReadFile {
        /// File that could not be read.
        path: PathBuf,
        /// Human-readable failure message for stderr.
        message: String,
    },
    /// The workspace manifest could not be read or parsed.
    Workspace {
        /// Human-readable failure message for stderr.
        message: String,
    },
}

impl fmt::Display for LintLicenseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Violations(paths) => {
                f.write_str("missing or malformed copyright header:")?;
                for path in paths {
                    write!(f, "\n  {}", path.display())?;
                }
                Ok(())
            },
            Self::ReadFile { path, message } => write!(f, "failed to read {}: {message}", path.display()),
            Self::Workspace { message } => f.write_str(message),
        }
    }
}

/// Check every `.rs` file under workspace members for the required
/// copyright header, returning the message to print if any are missing it.
pub(crate) fn run() -> Result<(), String> {
    execute_lint(&workspace_root()).map_err(|error| error.to_string())
}

/// Check every workspace member `.rs` file for the required header and print the status.
fn execute_lint(root: &Path) -> Result<(), LintLicenseError> {
    let violations = collect_violations(root)?;
    if !violations.is_empty() {
        return Err(LintLicenseError::Violations(violations));
    }
    println!("all .rs files carry the required copyright header");
    Ok(())
}

/// Collect `.rs` files under workspace members that lack the required header.
fn collect_violations(root: &Path) -> Result<Vec<PathBuf>, LintLicenseError> {
    let member_dirs = workspace_member_dirs(root)?;
    let files = member_dirs
        .iter()
        .map(|dir| find_rs_files(dir))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();

    // Upstream Coraza headers are accepted only on Rust files under `coraza/src`, and the Go headers only on the
    // imported HTML entity table and the XML decoder and tables.
    let coraza_sources = member_dirs
        .iter()
        .filter(|dir| dir.file_name().is_some_and(|name| name == "coraza"))
        .map(|dir| dir.join("src"))
        .collect::<Vec<_>>();
    let mut violations = Vec::new();
    for path in files {
        let content = fs::read_to_string(&path).map_err(|err| LintLicenseError::ReadFile {
            path: path.clone(),
            message: err.to_string(),
        })?;
        let is_coraza_file = |relative: &str| coraza_sources.iter().any(|src| path == src.join(relative));
        let has_expected_header = if is_coraza_file("transformations/html_entities.rs") {
            content.starts_with(GO_HTML_SOURCE_HEADER)
        } else if is_coraza_file("body_processors/xml/decoder.rs") || is_coraza_file("body_processors/xml/tables.rs") {
            content.starts_with(GO_XML_SOURCE_HEADER)
        } else if is_libinjection_source(&path) {
            content.starts_with(LIBINJECTION_SOURCE_HEADER)
        } else if coraza_sources.iter().any(|src| path.starts_with(src)) {
            content.starts_with(LICENSE_HEADER)
                || CORAZA_SOURCE_HEADERS.iter().any(|header| content.starts_with(header))
        } else {
            content.starts_with(LICENSE_HEADER)
        };
        if !has_expected_header {
            violations.push(path);
        }
    }

    Ok(violations)
}

/// Files containing the BSD-derived engine must preserve libinjection's
/// copyright and license; repository tests and tools use the project header.
fn is_libinjection_source(path: &Path) -> bool {
    let mut components = path.components();
    while let Some(component) = components.next() {
        if component.as_os_str() == "libperfusion" {
            return components
                .next()
                .is_some_and(|next| next.as_os_str() == "src" || next.as_os_str() == "build.rs");
        }
    }
    false
}

/// Recursively collect every `.rs` file under `root`, skipping
/// [`SKIPPED_DIRS`] and hidden directories.
fn find_rs_files(root: &Path) -> Result<Vec<PathBuf>, LintLicenseError> {
    let canonical_root = fs::canonicalize(root).map_err(|err| LintLicenseError::Workspace {
        message: format!("failed to canonicalize directory {}: {err}", root.display()),
    })?;
    let mut files = Vec::new();
    let mut visited = HashSet::from([canonical_root.clone()]);
    walk(root, &canonical_root, &mut visited, &mut files)?;
    Ok(files)
}

/// Walk `dir` recursively, appending `.rs` files found to `files`.
fn walk(
    dir: &Path,
    canonical_root: &Path,
    visited: &mut HashSet<PathBuf>,
    files: &mut Vec<PathBuf>,
) -> Result<(), LintLicenseError> {
    let entries = fs::read_dir(dir).map_err(|err| LintLicenseError::Workspace {
        message: format!("failed to read directory {}: {err}", dir.display()),
    })?;

    for entry in entries {
        let entry = entry.map_err(|err| LintLicenseError::Workspace {
            message: format!("failed to read directory entry in {}: {err}", dir.display()),
        })?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|err| LintLicenseError::Workspace {
            message: format!("failed to inspect workspace entry {}: {err}", path.display()),
        })?;

        if file_type.is_dir()
            && path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| SKIPPED_DIRS.contains(&name) || name.starts_with('.'))
        {
            continue;
        }

        let canonical_path = fs::canonicalize(&path).map_err(|err| LintLicenseError::Workspace {
            message: format!("failed to canonicalize workspace entry {}: {err}", path.display()),
        })?;
        if !canonical_path.starts_with(canonical_root) {
            return Err(LintLicenseError::Workspace {
                message: format!(
                    "workspace entry {} resolves outside workspace root {}",
                    path.display(),
                    canonical_root.display()
                ),
            });
        }

        if canonical_path.is_dir() {
            if visited.insert(canonical_path.clone()) {
                walk(&canonical_path, canonical_root, visited, files)?;
            }
        } else if canonical_path.extension().is_some_and(|ext| ext == "rs") {
            files.push(canonical_path);
        }
    }

    Ok(())
}

/// Glob-escapes only ordinary components, keeping prefixes such as Windows `\\?\C:` intact.
fn escape_normal_components(path: &Path) -> PathBuf {
    path.components()
        .map(|component| match component {
            std::path::Component::Normal(part) => PathBuf::from(glob::Pattern::escape(&part.to_string_lossy())),
            other => PathBuf::from(other.as_os_str()),
        })
        .collect()
}

/// Resolve workspace member directories from the root `Cargo.toml`.
fn workspace_member_dirs(root: &Path) -> Result<Vec<PathBuf>, LintLicenseError> {
    let cargo_toml_path = root.join("Cargo.toml");
    let cargo_toml = fs::read_to_string(&cargo_toml_path).map_err(|err| LintLicenseError::Workspace {
        message: format!("failed to read {}: {err}", cargo_toml_path.display()),
    })?;

    let members = extract_workspace_members(&cargo_toml).ok_or_else(|| LintLicenseError::Workspace {
        message: format!("failed to parse workspace members from {}", cargo_toml_path.display()),
    })?;

    let canonical_root = fs::canonicalize(root).map_err(|err| LintLicenseError::Workspace {
        message: format!("failed to canonicalize workspace root {}: {err}", root.display()),
    })?;

    let literal_root = escape_normal_components(&canonical_root);
    let mut member_dirs = Vec::with_capacity(members.len());
    for member in members {
        if !is_safe_workspace_member(&member) {
            return Err(LintLicenseError::Workspace {
                message: format!(
                    "invalid workspace member {member:?}: path must be relative and must not contain '..'"
                ),
            });
        }

        let member_pattern = literal_root.join(&member);
        let member_pattern = member_pattern.to_string_lossy();
        let matches = glob(&member_pattern).map_err(|err| LintLicenseError::Workspace {
            message: format!("failed to expand workspace member {member:?}: {err}"),
        })?;

        let mut matched_member = false;
        for matched in matches {
            matched_member = true;
            let member_path = matched.map_err(|err| LintLicenseError::Workspace {
                message: format!("failed to expand workspace member {member:?}: {err}"),
            })?;
            let canonical_member = fs::canonicalize(&member_path).map_err(|err| LintLicenseError::Workspace {
                message: format!(
                    "failed to canonicalize workspace member {}: {err}",
                    member_path.display()
                ),
            })?;

            if !canonical_member.starts_with(&canonical_root) {
                return Err(LintLicenseError::Workspace {
                    message: format!(
                        "workspace member {member:?} resolves outside workspace root {}",
                        canonical_root.display()
                    ),
                });
            }

            member_dirs.push(canonical_member);
        }

        if !matched_member {
            return Err(LintLicenseError::Workspace {
                message: format!("failed to canonicalize workspace member {member_pattern}: path does not exist"),
            });
        }
    }

    Ok(member_dirs)
}

/// Returns `true` when `member` is a relative path without parent-directory components.
fn is_safe_workspace_member(member: &str) -> bool {
    let path = Path::new(member);
    !path.is_absolute()
        && !path
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
}

/// Extract `[workspace].members` paths from a `Cargo.toml` string.
fn extract_workspace_members(content: &str) -> Option<Vec<String>> {
    let document = toml::from_str::<toml::Value>(content).ok()?;
    let members = document.get("workspace")?.get("members")?.as_array()?;
    let members = members.iter().map(toml::Value::as_str).collect::<Option<Vec<_>>>()?;

    (!members.is_empty()).then_some(members.into_iter().map(str::to_owned).collect())
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn run_succeeds_on_current_workspace() {
        run().unwrap();
    }

    #[test]
    fn workspace_member_dirs_reads_current_workspace() {
        let members = workspace_member_dirs(&workspace_root()).unwrap();
        assert!(members.iter().any(|path| path.ends_with("xtask")));
        assert!(members.iter().any(|path| path.ends_with("libperfusion")));
    }

    #[test]
    fn workspace_member_dirs_errors_when_cargo_toml_is_missing() {
        let root = tempfile_dir();
        let err = workspace_member_dirs(&root).unwrap_err();
        assert!(matches!(
            err,
            LintLicenseError::Workspace { message } if message.starts_with("failed to read")
        ));
    }

    #[test]
    fn workspace_member_dirs_errors_when_members_are_missing() {
        let root = tempfile_dir();
        fs::write(root.join("Cargo.toml"), "[workspace]\nresolver = \"3\"\n").unwrap();
        let err = workspace_member_dirs(&root).unwrap_err();
        assert_eq!(
            err,
            LintLicenseError::Workspace {
                message: format!(
                    "failed to parse workspace members from {}",
                    root.join("Cargo.toml").display()
                ),
            }
        );
    }

    #[test]
    fn workspace_member_dirs_rejects_unsafe_members() {
        let root = tempfile_dir();
        for member in ["../outside", "/tmp/crate-a"] {
            fs::write(
                root.join("Cargo.toml"),
                format!("[workspace]\nmembers = [\"{member}\"]\n"),
            )
            .unwrap();
            let err = workspace_member_dirs(&root).unwrap_err();
            assert!(
                matches!(
                    &err,
                    LintLicenseError::Workspace { message } if message.contains("invalid workspace member")
                ),
                "member {member:?} must be rejected as an invalid workspace member, got {err:?}"
            );
        }
    }

    #[test]
    fn workspace_member_dirs_errors_when_member_directory_is_missing() {
        let root = tempfile_dir();
        fs::write(root.join("Cargo.toml"), "[workspace]\nmembers = [\"missing-crate\"]\n").unwrap();
        let err = workspace_member_dirs(&root).unwrap_err();
        assert!(matches!(
            err,
            LintLicenseError::Workspace { message } if message.starts_with("failed to canonicalize workspace member")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn workspace_member_dirs_rejects_members_outside_workspace_root() {
        use std::os::unix::fs::symlink;

        let root = tempfile_dir();
        let outside = tempfile_dir();
        symlink(&outside, root.join("escape")).unwrap();
        fs::write(root.join("Cargo.toml"), "[workspace]\nmembers = [\"escape\"]\n").unwrap();

        let err = workspace_member_dirs(&root).unwrap_err();
        assert!(matches!(
            err,
            LintLicenseError::Workspace { message } if message.contains("resolves outside workspace root")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn collect_violations_rejects_nested_symlinks_outside_workspace() {
        use std::os::unix::fs::symlink;

        let root = write_temp_workspace(&["crate-a"], &[("crate-a/src/lib.rs", LICENSE_HEADER)]);
        let outside = tempfile_dir();
        fs::write(outside.join("escape.rs"), LICENSE_HEADER).unwrap();
        symlink(&outside, root.join("crate-a/escape")).unwrap();

        let err = collect_violations(&root).unwrap_err();
        assert!(matches!(
            err,
            LintLicenseError::Workspace { message }
                if message.contains("workspace entry") && message.contains("outside workspace root")
        ));
    }

    #[test]
    fn collect_violations_errors_on_invalid_utf8_file() {
        let root = write_temp_workspace(&["crate-a"], &[("crate-a/src/lib.rs", LICENSE_HEADER)]);
        let path = root.join("crate-a/src/lib.rs");
        fs::write(&path, [0xFF]).unwrap();

        let err = collect_violations(&root).unwrap_err();
        assert!(matches!(err, LintLicenseError::ReadFile { .. }));
    }

    #[test]
    fn execute_lint_reports_violations_without_exiting() {
        let root = write_temp_workspace(&["crate-a"], &[("crate-a/src/lib.rs", "fn main() {}\n")]);
        assert_eq!(
            execute_lint(&root),
            Err(LintLicenseError::Violations(vec![root.join("crate-a/src/lib.rs")])),
            "a headerless file must come back as the only violation"
        );
    }

    #[test]
    fn execute_lint_reports_workspace_errors_without_exiting() {
        let root = tempfile_dir();
        let err = execute_lint(&root).unwrap_err();
        assert!(matches!(err, LintLicenseError::Workspace { .. }));
    }

    #[test]
    fn walk_errors_for_missing_directory() {
        let dir = tempfile_dir().join("missing");
        assert!(matches!(find_rs_files(&dir), Err(LintLicenseError::Workspace { .. })));
    }

    #[test]
    fn is_safe_workspace_member_accepts_relative_paths() {
        assert!(is_safe_workspace_member("crate-a"));
        assert!(is_safe_workspace_member("crates/nested"));
    }

    #[test]
    fn is_safe_workspace_member_rejects_unsafe_paths() {
        assert!(!is_safe_workspace_member("/tmp/crate-a"));
        assert!(!is_safe_workspace_member("../outside"));
        assert!(!is_safe_workspace_member("crate-a/../../outside"));
    }

    #[test]
    fn is_libinjection_source_only_accepts_engine_sources_and_build_script() {
        assert!(is_libinjection_source(Path::new("libperfusion/src/lib.rs")));
        assert!(is_libinjection_source(Path::new("libperfusion/build.rs")));
        assert!(!is_libinjection_source(Path::new("libperfusion/tests/api.rs")));
    }

    #[test]
    fn upstream_coraza_headers_are_scoped_when_checkout_has_coraza_ancestor() {
        let root = write_temp_workspace_at(
            tempfile_dir().join("coraza").join("project"),
            &["coraza", "ordinary"],
            &[
                ("coraza/src/ported_2022.rs", CORAZA_SOURCE_HEADERS[0]),
                ("coraza/src/ported_2024.rs", CORAZA_SOURCE_HEADERS[1]),
                ("ordinary/src/copied.rs", CORAZA_SOURCE_HEADERS[0]),
            ],
        );

        assert_eq!(
            collect_violations(&root).unwrap(),
            vec![root.join("ordinary/src/copied.rs")]
        );
    }

    #[test]
    fn go_html_header_is_scoped_to_the_entity_table() {
        let root = write_temp_workspace_at(
            tempfile_dir().join("coraza").join("project"),
            &["coraza"],
            &[
                ("coraza/src/transformations/html_entities.rs", GO_HTML_SOURCE_HEADER),
                ("coraza/src/other.rs", GO_HTML_SOURCE_HEADER),
            ],
        );

        assert_eq!(
            collect_violations(&root).unwrap(),
            vec![root.join("coraza/src/other.rs")]
        );
    }

    #[test]
    fn go_xml_header_is_scoped_to_the_decoder_and_tables() {
        let root = write_temp_workspace_at(
            tempfile_dir().join("coraza").join("project"),
            &["coraza"],
            &[
                ("coraza/src/body_processors/xml/decoder.rs", GO_XML_SOURCE_HEADER),
                ("coraza/src/body_processors/xml/tables.rs", GO_XML_SOURCE_HEADER),
                ("coraza/src/body_processors/xml/mod.rs", GO_XML_SOURCE_HEADER),
                ("coraza/src/other.rs", GO_XML_SOURCE_HEADER),
            ],
        );

        let mut violations = collect_violations(&root).unwrap();
        violations.sort();
        assert_eq!(
            violations,
            vec![
                root.join("coraza/src/body_processors/xml/mod.rs"),
                root.join("coraza/src/other.rs")
            ]
        );
    }

    #[test]
    fn execute_lint_accepts_a_workspace_whose_files_carry_the_header() {
        let root = write_temp_workspace(&["crate-a"], &[("crate-a/src/lib.rs", LICENSE_HEADER)]);
        assert_eq!(execute_lint(&root), Ok(()));
    }

    #[test]
    fn lint_errors_print_the_message_the_run_reports() {
        let paths = vec![PathBuf::from("a.rs"), PathBuf::from("b.rs")];
        assert_eq!(
            LintLicenseError::Violations(paths).to_string(),
            "missing or malformed copyright header:\n  a.rs\n  b.rs"
        );
        let read = LintLicenseError::ReadFile {
            path: PathBuf::from("a.rs"),
            message: "denied".to_owned(),
        };
        assert_eq!(read.to_string(), "failed to read a.rs: denied");
        let workspace = LintLicenseError::Workspace {
            message: "no workspace".to_owned(),
        };
        assert_eq!(workspace.to_string(), "no workspace");
    }

    #[test]
    fn collect_violations_reports_missing_headers() {
        let root = write_temp_workspace(
            &["crate-a"],
            &[
                ("crate-a/src/lib.rs", "fn main() {}\n"),
                ("crate-a/src/good.rs", LICENSE_HEADER),
            ],
        );
        let violations = collect_violations(&root).unwrap();
        assert_eq!(violations, vec![root.join("crate-a/src/lib.rs")]);
    }

    #[test]
    fn skipped_dirs_are_not_walked() {
        let dir = tempfile_dir();
        let target_dir = dir.join("target");
        fs::create_dir(&target_dir).unwrap();
        fs::write(target_dir.join("generated.rs"), "fn main() {}\n").unwrap();
        assert!(find_rs_files(&dir).unwrap().is_empty());
    }

    #[test]
    fn walk_finds_nested_rs_files() {
        let dir = tempfile_dir();
        let nested = dir.join("src/nested");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("mod.rs"), "fn nested() {}\n").unwrap();
        assert_eq!(find_rs_files(&dir).unwrap(), vec![nested.join("mod.rs")]);
    }

    #[cfg(unix)]
    #[test]
    fn walk_skips_directory_symlinks_to_ancestors() {
        use std::os::unix::fs::symlink;

        let dir = tempfile_dir();
        let nested = dir.join("nested");
        fs::create_dir(&nested).unwrap();
        fs::write(nested.join("mod.rs"), "fn nested() {}\n").unwrap();
        symlink(&nested, nested.join("ancestor")).unwrap();

        assert_eq!(find_rs_files(&dir).unwrap(), vec![nested.join("mod.rs")]);
    }

    #[test]
    fn walk_skips_hidden_directories() {
        let dir = tempfile_dir();
        let hidden = dir.join(".hidden");
        fs::create_dir(&hidden).unwrap();
        fs::write(hidden.join("secret.rs"), "fn secret() {}\n").unwrap();
        assert!(find_rs_files(&dir).unwrap().is_empty());
    }

    #[test]
    fn walk_ignores_non_rs_files() {
        let dir = tempfile_dir();
        fs::write(dir.join("notes.txt"), "not rust\n").unwrap();
        assert!(find_rs_files(&dir).unwrap().is_empty());
    }

    #[test]
    fn escape_normal_components_escapes_only_ordinary_components() {
        let escaped = escape_normal_components(Path::new("/tmp/clone [review]/x"));
        assert_eq!(escaped, Path::new("/tmp/clone [[]review[]]/x"));
    }

    #[cfg(windows)]
    #[test]
    fn escape_normal_components_keeps_verbatim_prefix() {
        let escaped = escape_normal_components(Path::new(r"\\?\C:\repo [x]"));
        assert_eq!(escaped, Path::new(r"\\?\C:\repo [[]x[]]"));
    }

    #[test]
    fn workspace_member_dirs_expands_member_globs() {
        let root = tempfile_dir().join("clone [review]");
        fs::create_dir_all(root.join("crates/crate-a")).unwrap();
        fs::create_dir_all(root.join("crates/crate-b")).unwrap();
        fs::write(root.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/*\"]\n").unwrap();

        let members = workspace_member_dirs(&root).unwrap();
        assert_eq!(members.len(), 2);
        assert!(members.iter().any(|path| path.ends_with("crate-a")));
        assert!(members.iter().any(|path| path.ends_with("crate-b")));
    }

    fn write_temp_workspace(members: &[&str], files: &[(&str, &str)]) -> PathBuf {
        write_temp_workspace_at(tempfile_dir(), members, files)
    }

    fn write_temp_workspace_at(root: PathBuf, members: &[&str], files: &[(&str, &str)]) -> PathBuf {
        fs::create_dir_all(&root).unwrap();
        let member_list = members
            .iter()
            .map(|member| format!("\"{member}\""))
            .collect::<Vec<_>>()
            .join(", ");
        fs::write(
            root.join("Cargo.toml"),
            format!("[workspace]\nmembers = [{member_list}]\n"),
        )
        .unwrap();

        for (relative_path, contents) in files {
            let path = root.join(relative_path);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, contents).unwrap();
        }

        root
    }

    fn tempfile_dir() -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);

        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("xtask-lint-license-test-{}-{id}", std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir).unwrap();
        }
        fs::create_dir_all(&dir).unwrap();
        dir
    }
}

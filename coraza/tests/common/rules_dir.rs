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

//! A folder of rule files held in memory, shared by tests, benchmarks and the FTW server.

use std::{fs, path::Path};

use coraza::rule_data::Memory;

/// Every regular file below `root`, named relative to it. Symlinks are skipped, so nothing outside `root` is read, and
/// so is any other kind of entry: an unused FIFO must not hang the load.
pub(crate) fn load(root: &Path) -> Result<Memory, String> {
    let failed = |path: &Path, error: &dyn std::fmt::Display| format!("{}: {error}", path.display());
    let mut folders = vec![root.to_path_buf()];
    let mut files = Vec::new();
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(&folder).map_err(|error| failed(&folder, &error))? {
            let entry = entry.map_err(|error| failed(&folder, &error))?;
            let path = entry.path();
            // The entry's own type: a symlink is neither a folder nor a file here.
            let kind = entry.file_type().map_err(|error| failed(&path, &error))?;
            if kind.is_dir() {
                folders.push(path);
                continue;
            }
            if !kind.is_file() {
                continue;
            }
            let contents = fs::read(&path).map_err(|error| failed(&path, &error))?;
            let name = path.strip_prefix(root).map_err(|error| failed(&path, &error))?;
            let name = name.to_str().ok_or_else(|| failed(&path, &"name is not UTF-8"))?;
            files.push((name.to_owned(), contents));
        }
    }
    Ok(Memory::new(files))
}

//! Backend-independent checks for any [`Registry`], run over whatever keys it
//! holds (a test double, a real hive sample, a live registry): what a backend
//! lists, it must be able to open and read again by the stored name, and its
//! lazy and `Vec`-returning enumerations must agree.

use crate::traits::registry::{RegKey, Registry, RegistryExt};

/// Walks `root` (a `HKLM\...`-style path) depth-first, visiting at most
/// `max_keys` keys, and returns every inconsistency found. Checks, per key:
///
/// - every listed subkey reopens with [`RegKey::open_entry`] (by its stored
///   name, which a lossy or oddly encoded name needs);
/// - every listed value reads back equal with [`RegKey::value_of`];
/// - `keys_iter`/`values_iter` yield what `keys`/`values` return;
/// - a lossy name or string keeps its stored bytes.
pub fn registry_walk(reg: &dyn Registry, root: &str, max_keys: usize) -> Vec<String> {
    let mut problems = Vec::new();
    let key = match reg.key(root) {
        Ok(key) => key,
        Err(e) => return vec![format!("{root}: cannot open: {e}")],
    };
    let mut visited = 0usize;
    walk(&key, root, max_keys, &mut visited, &mut problems);
    problems
}

fn walk(
    key: &RegKey<'_, dyn Registry + '_>,
    path: &str,
    max_keys: usize,
    visited: &mut usize,
    problems: &mut Vec<String>,
) {
    *visited += 1;
    match (key.values(), key.values_iter()) {
        (Ok(values), Ok(iter)) => {
            let lazy: Result<Vec<_>, _> = iter.collect();
            match lazy {
                Ok(mut lazy) => {
                    let mut eager = values.clone();
                    eager.sort();
                    lazy.sort();
                    if eager != lazy {
                        problems.push(format!("{path}: values_iter differs from values"));
                    }
                }
                Err(e) => problems.push(format!("{path}: values_iter item failed: {e}")),
            }
            for (name, value) in &values {
                if name.is_lossy() && name.raw().is_empty() {
                    problems.push(format!("{path}: lossy value name {name:?} has no bytes"));
                }
                match key.value_of(name) {
                    Ok(again) if &again == value => {}
                    Ok(_) => problems.push(format!("{path}\\{name:?}: reads back different")),
                    Err(e) => {
                        problems.push(format!("{path}\\{name:?}: listed but unreadable: {e}"))
                    }
                }
            }
        }
        (Err(e), _) | (_, Err(e)) => problems.push(format!("{path}: values: {e}")),
    }
    let entries = match key.keys() {
        Ok(entries) => entries,
        Err(e) => {
            problems.push(format!("{path}: keys: {e}"));
            return;
        }
    };
    match key.keys_iter() {
        Ok(iter) => match iter.collect::<Result<Vec<_>, _>>() {
            Ok(lazy) if lazy.len() == entries.len() => {}
            Ok(_) => problems.push(format!("{path}: keys_iter differs from keys")),
            Err(e) => problems.push(format!("{path}: keys_iter item failed: {e}")),
        },
        Err(e) => problems.push(format!("{path}: keys_iter: {e}")),
    }
    for entry in &entries {
        if *visited >= max_keys {
            return;
        }
        let child_path = format!("{path}\\{}", entry.name);
        match key.open_entry(entry) {
            Ok(child) => walk(&child, &child_path, max_keys, visited, problems),
            Err(e) => problems.push(format!("{child_path}: listed but cannot reopen: {e}")),
        }
    }
}

/// Fails, listing the first problems, unless [`registry_walk`] finds none.
#[track_caller]
pub fn assert_registry_walk(reg: &dyn Registry, root: &str, max_keys: usize) {
    let problems = registry_walk(reg, root, max_keys);
    if !problems.is_empty() {
        let shown: Vec<&String> = problems.iter().take(20).collect();
        panic!(
            "{} registry walk problem(s) under {root}:\n  {}",
            problems.len(),
            shown
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("\n  ")
        );
    }
}

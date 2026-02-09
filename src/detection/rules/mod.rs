pub mod matcher;
pub mod parser;
pub mod types;

use std::collections::HashMap;
use std::path::Path;
use tracing::{info, warn};

use matcher::RuleEngine;

/// Load all rules from configured rule file paths and build the engine.
/// Supports simple glob patterns like "rules/*.rules".
pub fn load_rule_engine(
    rule_files: &[String],
    rule_vars: &HashMap<String, String>,
) -> RuleEngine {
    let mut all_rules = Vec::new();

    for pattern in rule_files {
        let paths = expand_rule_path(pattern);
        if paths.is_empty() {
            warn!(pattern = %pattern, "no rule files found matching pattern");
        }
        for path in paths {
            let rules = parser::load_rules_from_file(&path, rule_vars);
            all_rules.extend(rules);
        }
    }

    info!(count = all_rules.len(), "total rules loaded");
    RuleEngine::new(all_rules)
}

/// Simple glob-like expansion for rule file paths.
/// Supports "dir/*.ext" patterns.
fn expand_rule_path(pattern: &str) -> Vec<std::path::PathBuf> {
    let path = Path::new(pattern);

    // If no glob characters, treat as literal path
    if !pattern.contains('*') && !pattern.contains('?') {
        if path.exists() {
            return vec![path.to_path_buf()];
        }
        return Vec::new();
    }

    // Simple glob: split into directory and filename pattern
    if let (Some(parent), Some(file_pattern)) = (path.parent(), path.file_name()) {
        let file_pattern = file_pattern.to_string_lossy();
        let extension = if file_pattern.starts_with("*.") {
            Some(&file_pattern[2..])
        } else {
            None
        };

        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };

        if let Ok(entries) = std::fs::read_dir(dir) {
            let mut paths: Vec<_> = entries
                .filter_map(|e| e.ok())
                .filter(|e| {
                    if let Some(ext) = extension {
                        e.path().extension().map_or(false, |e| e == ext)
                    } else {
                        true
                    }
                })
                .map(|e| e.path())
                .collect();
            paths.sort();
            return paths;
        }
    }

    Vec::new()
}

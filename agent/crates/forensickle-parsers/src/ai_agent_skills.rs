//! `ai_agent_skills`: the skill packages AI coding agents load. A skill
//! is a folder with a `SKILL.md`, instructions with a YAML header, and
//! often scripts beside it; the agent reads the header of each, and when
//! a task matches, follows the instructions and runs the scripts with its
//! own rights. A planted or altered skill is a way to have an agent run
//! what someone else wrote, each time it is used.
//!
//! Read: each person's skills for Claude Code (`~/.claude/skills`),
//! Codex (`~/.codex/skills`, its own under `.system`), Cursor, Copilot and
//! the agents that share `~/.agents/skills`; the skills of Claude Code's
//! plugins (`~/.claude/plugins`); and Codex's for the whole machine
//! (`/etc/codex/skills`). Skills inside a project's folder
//! (`.claude/skills` in a repository) are not looked for: nothing on the
//! machine lists every project.
//!
//! One row for each skill:
//!   agent               `claude`, `codex`, `cursor`, `copilot` or `agents`
//!   scope               `user`, `plugin`, `system`, or `bundled` (shipped
//!                       with the agent)
//!   skill, description, version, license, compatibility, allowed_tools
//!                       from the header (`version` is `metadata.version`)
//!   directory           the skill's folder
//!   resource_count      files in it other than `SKILL.md`, leaving out
//!                       those whose name, or a folder's, begins with `.`
//!   script_count        files under `scripts/`
//!   resources           those files, by their path in the folder
//!   sha256              of `SKILL.md`
//!   text                `SKILL.md`, whole
//!   frontmatter         the header, as stored
//!   error               what could not be read

use std::collections::BTreeMap;

use forensickle_core::Platform;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::mac_startup::begin;
use crate::{ParseError, Parser, SourceFile};

const FIELDS: &[&str] = &[
    "path",
    "name",
    "username",
    "user_sid",
    "file_created",
    "file_modified",
    "file_accessed",
    "file_changed",
    "file_size",
    "agent",
    "scope",
    "skill",
    "description",
    "version",
    "license",
    "compatibility",
    "allowed_tools",
    "directory",
    "resource_count",
    "script_count",
    "resources",
    "sha256",
    "text",
    "frontmatter",
    "error",
];

/// The agent and scope, by where the skill is.
fn kind(directory: &str) -> (&'static str, &'static str) {
    let agent = if directory.contains("/.claude/") {
        "claude"
    } else if directory.contains("/.codex/") || directory.starts_with("/etc/codex/") {
        "codex"
    } else if directory.contains("/.cursor/") {
        "cursor"
    } else if directory.contains("/.copilot/") {
        "copilot"
    } else {
        "agents"
    };
    let scope = if directory.contains("/.claude/plugins/") {
        "plugin"
    } else if directory.starts_with("/etc/") {
        "system"
    } else if directory.contains("/skills/.system/") {
        "bundled"
    } else {
        "user"
    };
    (agent, scope)
}

fn put(entry: &mut Map<String, Value>, key: &str, value: impl Into<Value>) {
    entry.insert(key.into(), value.into());
}

/// The YAML between the `---` lines at the top, and the text after it.
fn header(text: &str) -> Option<&str> {
    let text = text.trim_start_matches('\u{feff}');
    let rest = text
        .strip_prefix("---\n")
        .or_else(|| text.strip_prefix("---\r\n"))?;
    let end = rest
        .find("\n---\n")
        .or_else(|| rest.find("\n---\r\n"))
        .or_else(|| rest.strip_suffix("\n---").map(str::len))
        .or_else(|| rest.find("\n---"))?;
    Some(&rest[..end])
}

fn text_of(value: &Value) -> Value {
    match value {
        Value::String(text) => json!(text),
        Value::Null => Value::Null,
        other => other.clone(),
    }
}

fn skill(directory: &str, manifest: &SourceFile, files: &[&str]) -> Map<String, Value> {
    let mut entry = begin(manifest, FIELDS);
    let (agent, scope) = kind(directory);
    put(&mut entry, "agent", agent);
    put(&mut entry, "scope", scope);
    put(&mut entry, "directory", directory);
    let mut resources: Vec<&str> = files
        .iter()
        .copied()
        .filter(|relative| *relative != "SKILL.md")
        .filter(|relative| !relative.split('/').any(|part| part.starts_with('.')))
        .collect();
    resources.sort_unstable();
    put(&mut entry, "resource_count", resources.len());
    let scripts = files
        .iter()
        .filter(|relative| relative.starts_with("scripts/"))
        .count();
    put(&mut entry, "script_count", scripts);
    put(&mut entry, "resources", json!(resources));
    let bytes = match crate::lnk::bytes_of(manifest) {
        Ok(bytes) => bytes,
        Err(why) => {
            put(&mut entry, "error", why.to_string());
            return entry;
        }
    };
    put(
        &mut entry,
        "sha256",
        Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
    );
    let text = String::from_utf8_lossy(&bytes).into_owned();
    match header(&text).map(crate::linux_credentials::yaml) {
        Some(Ok(front)) => {
            put(&mut entry, "skill", text_of(&front["name"]));
            put(&mut entry, "description", text_of(&front["description"]));
            let version = front
                .get("metadata")
                .and_then(|m| m.get("version"))
                .or_else(|| front.get("version"))
                .map(text_of)
                .unwrap_or(Value::Null);
            put(&mut entry, "version", version);
            put(&mut entry, "license", text_of(&front["license"]));
            put(
                &mut entry,
                "compatibility",
                text_of(&front["compatibility"]),
            );
            let tools = front
                .get("allowed-tools")
                .or_else(|| front.get("allowed_tools"))
                .map(text_of)
                .unwrap_or(Value::Null);
            put(&mut entry, "allowed_tools", tools);
            put(&mut entry, "frontmatter", front);
        }
        Some(Err(why)) => put(&mut entry, "error", format!("the header: {why}")),
        None => put(&mut entry, "error", "no header between --- lines"),
    }
    put(&mut entry, "text", text);
    entry
}

pub struct AiAgentSkills;

impl Parser for AiAgentSkills {
    fn artifact_id(&self) -> &'static str {
        "ai_agent_skills"
    }

    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Macos, Platform::Linux]
    }

    fn fields(&self) -> &'static [&'static str] {
        FIELDS
    }

    fn parse(&self, sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
        crate::drive_paths::with_slashes(sources, &["directory"], read_all)
    }
}

fn read_all(sources: &[SourceFile]) -> Result<Vec<Value>, ParseError> {
    // A skill's folder is the one above `SKILL.md`; every other file
    // collected is placed in the deepest such folder holding it.
    let mut skills: BTreeMap<&str, (Option<&SourceFile>, Vec<&str>)> = BTreeMap::new();
    for source in sources {
        if let Some(dir) = source.original_path.strip_suffix("/SKILL.md") {
            skills.entry(dir).or_default().0 = Some(source);
        }
    }
    let folders: Vec<&str> = skills.keys().copied().collect();
    for source in sources {
        let path = source.original_path.as_str();
        let holder = folders
            .iter()
            .filter(|dir| {
                path.len() > dir.len() + 1
                    && path.starts_with(*dir)
                    && path.as_bytes()[dir.len()] == b'/'
            })
            .max_by_key(|dir| dir.len());
        if let Some(dir) = holder {
            let relative = &path[dir.len() + 1..];
            let files = &mut skills.get_mut(dir).expect("a folder found").1;
            if !files.contains(&relative) {
                files.push(relative);
            }
        }
    }
    Ok(skills
        .iter()
        .filter_map(|(dir, (manifest, files))| {
            manifest.map(|manifest| Value::Object(skill(dir, manifest, files)))
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(path: &str, text: &str) -> SourceFile {
        SourceFile::from_bytes(path, text.as_bytes().to_vec())
    }

    #[test]
    fn skills_with_their_header_and_files() {
        let manifest = "---\nname: c-user\ndescription: made-up lab skill\nlicense: MIT\nallowed-tools: Bash(ls:*) Read\nmetadata:\n  version: \"1.2\"\n---\n\n# Lab\nDo nothing.\n";
        let dir = "/home/ada/.claude/skills/c-user";
        let entries = AiAgentSkills
            .parse(&[
                source(&format!("{dir}/SKILL.md"), manifest),
                source(&format!("{dir}/SKILL.md"), manifest),
                source(&format!("{dir}/scripts/run.sh"), "echo hi\n"),
                source(&format!("{dir}/reference.md"), "ref\n"),
                source(&format!("{dir}/.hidden"), "x\n"),
                source(
                    "/home/ada/.codex/skills/.system/x-sys/SKILL.md",
                    "---\nname: x-sys\ndescription: [a, b]\n---\n",
                ),
                source(
                    "/home/ada/.claude/plugins/cache/labm/labp/1.0.0/skills/p/SKILL.md",
                    "no header here\n",
                ),
                source("/etc/codex/skills/s/SKILL.md", "---\nname: s\n---\n"),
            ])
            .unwrap();
        crate::assert_declared_fields("ai_agent_skills", FIELDS, &entries);
        assert_eq!(entries.len(), 4);
        let user = entries.iter().find(|e| e["skill"] == "c-user").unwrap();
        assert_eq!(user["agent"], "claude");
        assert_eq!(user["scope"], "user");
        assert_eq!(user["version"], "1.2");
        assert_eq!(user["license"], "MIT");
        assert_eq!(user["allowed_tools"], "Bash(ls:*) Read");
        assert_eq!(user["resource_count"], 2);
        assert_eq!(user["script_count"], 1);
        assert_eq!(user["resources"], json!(["reference.md", "scripts/run.sh"]));
        assert_eq!(user["text"], manifest);
        assert_eq!(user["sha256"].as_str().unwrap().len(), 64);
        let bundled = entries.iter().find(|e| e["skill"] == "x-sys").unwrap();
        assert_eq!(bundled["agent"], "codex");
        assert_eq!(bundled["scope"], "bundled");
        assert_eq!(bundled["description"], json!(["a", "b"]));
        let plugin = entries.iter().find(|e| e["scope"] == "plugin").unwrap();
        assert!(plugin["error"].is_string());
        assert_eq!(plugin["text"], "no header here\n");
        let system = entries.iter().find(|e| e["skill"] == "s").unwrap();
        assert_eq!(
            (system["agent"].as_str(), system["scope"].as_str()),
            (Some("codex"), Some("system"))
        );
    }

    #[test]
    fn a_windows_profiles_skills_are_read_and_named_as_windows_names_them() {
        let dir = r"C:\Users\ada\.claude\skills\c-user";
        let entries = AiAgentSkills
            .parse(&[
                source(
                    &format!(r"{dir}\SKILL.md"),
                    "---\nname: c-user\ndescription: lab\n---\nbody\n",
                ),
                source(&format!(r"{dir}\scripts\run.ps1"), "'hi'\n"),
                source(
                    r"C:\Users\ada\.codex\skills\.system\x-sys\SKILL.md",
                    "---\nname: x-sys\n---\n",
                ),
            ])
            .unwrap();
        crate::assert_declared_fields("ai_agent_skills", FIELDS, &entries);
        assert_eq!(entries.len(), 2);
        let user = entries.iter().find(|e| e["skill"] == "c-user").unwrap();
        assert_eq!(user["agent"], "claude");
        assert_eq!(user["scope"], "user");
        assert_eq!(user["username"], "ada");
        assert_eq!(user["directory"], dir);
        assert_eq!(user["path"], format!(r"{dir}\SKILL.md"));
        assert_eq!(user["resources"], json!(["scripts/run.ps1"]));
        let bundled = entries.iter().find(|e| e["skill"] == "x-sys").unwrap();
        assert_eq!(
            (bundled["agent"].as_str(), bundled["scope"].as_str()),
            (Some("codex"), Some("bundled"))
        );
    }
}

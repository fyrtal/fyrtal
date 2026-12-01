//! Turns another platform's configuration into a Fyrtal application spec.
//!
//! A person who migrates pastes their `docker-compose.yml`, `Procfile`,
//! `fly.toml` or rendered Kubernetes manifests and gets a spec they can deploy, the secrets they have to set,
//! and a list of everything that could not be carried over. Nothing here
//! reads files or talks to the network: text in, text out.

mod compose;
mod draft;
mod env;
mod fly;
mod heroku;
mod kube;
mod util;
mod yaml;

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};

pub use env::parse_env;

/// The platform the configuration comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Compose,
    Heroku,
    Fly,
    Kubernetes,
}

impl Source {
    /// The file a person is asked to paste, for messages.
    fn file(self) -> &'static str {
        match self {
            Source::Compose => "docker-compose.yml",
            Source::Heroku => "Procfile",
            Source::Fly => "fly.toml",
            Source::Kubernetes => "Kubernetes manifest",
        }
    }
}

/// What to import and the few facts the source cannot tell.
#[derive(Debug, Clone, Copy)]
pub struct Input<'a> {
    /// Becomes `metadata.name`.
    pub project: &'a str,
    /// Becomes `spec.zone`.
    pub zone: &'a str,
    pub source: Source,
    /// `docker-compose.yml`, `Procfile`, `fly.toml` or Kubernetes manifests.
    pub main: &'a str,
    /// Heroku only: `app.json`, when there is one.
    pub extra: Option<&'a str>,
    /// The image to run where the source names none: always for Heroku, for
    /// Fly without `[build] image`, and for Compose services that only have `build:`.
    pub image: Option<&'a str>,
}

/// How much a note matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Dropped or changed without consequence.
    Info,
    /// The application will behave differently unless the person acts.
    Warning,
}

/// One thing the person should know about the import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Note {
    pub level: Level,
    /// The service, job or database of the result the note is about.
    pub about: Option<String>,
    pub text: String,
}

/// A secret the spec lists, with the value found in the source when there was one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecretHint {
    pub name: String,
    pub value: Option<String>,
    /// Where it was found, for example `services.web.environment`.
    pub from: String,
}

/// The result of an import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Imported {
    /// The application spec as YAML. It always passes `Application::parse`.
    pub spec: String,
    pub secrets: Vec<SecretHint>,
    pub notes: Vec<Note>,
}

/// Translates `input.main` into an application spec.
///
/// An error means nothing usable could be made of the input; it says why in
/// words meant for the person who pasted it.
pub fn import(input: &Input) -> Result<Imported, String> {
    if input.main.trim().is_empty() {
        return Err(format!("the {} is empty", input.source.file()));
    }
    let mut draft = draft::Draft::new(input)?;
    match input.source {
        Source::Compose => compose::import(input, &mut draft)?,
        Source::Heroku => heroku::import(input, &mut draft)?,
        Source::Fly => fly::import(input, &mut draft)?,
        Source::Kubernetes => kube::import(input, &mut draft)?,
    }
    draft.finish()
}

/// Guesses the format of a pasted file. `None` when it looks like none of the four.
pub fn detect(main: &str) -> Option<Source> {
    if main.trim().is_empty() {
        return None;
    }
    // Manifests are YAML with `apiVersion` and `kind`, often several documents in one text.
    if kube::looks_like(main) {
        return Some(Source::Kubernetes);
    }
    // A Procfile line is also valid YAML, so only a `services:` map counts as Compose.
    if let Ok(value) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(main) {
        if value.get("services").is_some_and(|s| s.is_mapping()) {
            return Some(Source::Compose);
        }
    }
    if let Ok(table) = main.parse::<toml::Table>() {
        if fly::KNOWN_KEYS.iter().any(|key| table.contains_key(*key)) {
            return Some(Source::Fly);
        }
    }
    if heroku::parse_procfile(main).is_ok_and(|p| !p.is_empty()) {
        return Some(Source::Heroku);
    }
    None
}

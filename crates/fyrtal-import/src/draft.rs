//! The application being put together, and the text it becomes.
//!
//! Every source fills the same draft. `finish` then enforces what the spec
//! demands (a secret is not also a plain variable, ports of dependencies do
//! not clash, reservations are not below the minimum), writes the YAML and
//! checks it with the real parser, so no source can hand out a spec that the
//! platform would refuse.

use fyrtal_spec::app::{Application, MIN_CPU, MIN_MEMORY_MB};
use fyrtal_spec::pod::LOCAL_PORT_FIRST;

use crate::util::{is_env_name, is_name, sanitize_name, sentence_list, size_text, Names};
use crate::{yaml, Imported, Input, Level, Note, SecretHint};

/// What a database reserves when its spec does not say. Kept equal to
/// `fyrtal-spec` by a test.
pub(crate) const DATABASE_CPU: f64 = 0.5;
pub(crate) const DATABASE_MEMORY_MB: u64 = 512;
/// The spec has no default volume size. This is a small one to start with.
pub(crate) const DATABASE_STORAGE: &str = "1Gi";

/// The kinds of database Fyrtal manages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Engine {
    Postgres,
    Redis,
}

impl Engine {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Engine::Postgres => "postgres",
            Engine::Redis => "redis",
        }
    }

    /// Where its clients expect it, and so the local port worth asking for.
    pub(crate) fn port(self) -> u16 {
        match self {
            Engine::Postgres => 5432,
            Engine::Redis => 6379,
        }
    }

    /// The variable Fyrtal sets to the full address when a service uses one database of this engine.
    pub(crate) fn url_var(self) -> &'static str {
        match self {
            Engine::Postgres => "DATABASE_URL",
            Engine::Redis => "REDIS_URL",
        }
    }

    /// For sentences.
    pub(crate) fn product(self) -> &'static str {
        match self {
            Engine::Postgres => "PostgreSQL",
            Engine::Redis => "Redis",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Health {
    pub command: Option<Vec<String>>,
    pub path: Option<String>,
    pub interval: Option<u64>,
    pub timeout: Option<u64>,
    pub retries: Option<u32>,
    pub start_period: Option<u64>,
}

/// A service or a job.
#[derive(Debug, Clone, Default)]
pub(crate) struct Unit {
    pub name: String,
    /// Written above the resource's fields.
    pub comments: Vec<String>,
    pub image: String,
    pub command: Vec<String>,
    pub port: Option<u16>,
    pub replicas: u32,
    pub cpu: Option<f64>,
    pub cpu_limit: Option<f64>,
    pub memory_mb: Option<u64>,
    pub public: bool,
    pub health: Option<Health>,
    /// Each dependency with the local port it is reached on, when that matters.
    pub uses: Vec<(String, Option<u16>)>,
    pub env: Vec<(String, String)>,
    /// For a job: run before every deploy instead of by hand.
    pub before_deploy: bool,
    /// For a job: run at these times, as five cron fields in UTC.
    pub schedule: Option<String>,
    /// For a service: a hostname of its own, besides the one `public` gives.
    pub host: Option<String>,
}

impl Unit {
    pub(crate) fn new(name: &str, image: &str) -> Self {
        Unit { name: name.to_string(), image: image.to_string(), replicas: 1, ..Unit::default() }
    }

    pub(crate) fn set_env(&mut self, name: &str, value: &str) {
        match self.env.iter_mut().find(|(n, _)| n == name) {
            Some(pair) => pair.1 = value.to_string(),
            None => self.env.push((name.to_string(), value.to_string())),
        }
    }

    /// Adds a dependency and returns the local port it is reached on, if one
    /// is fixed. `wanted` is the port the application already expects; it is
    /// kept unless it is the unit's own port or leads elsewhere already.
    pub(crate) fn use_target(&mut self, target: &str, wanted: Option<u16>) -> Option<u16> {
        if let Some(at) = self.uses.iter().position(|(name, _)| name == target) {
            if self.uses[at].1.is_none() && wanted.is_some() {
                self.uses[at].1 = Some(self.free_port(wanted));
            }
            return self.uses[at].1;
        }
        let port = wanted.map(|_| self.free_port(wanted));
        self.uses.push((target.to_string(), port));
        port
    }

    /// `wanted` when nothing stands in its way, otherwise the first free port
    /// of the range dependencies get by default.
    fn free_port(&self, wanted: Option<u16>) -> u16 {
        let taken = |port: u16| port == 0 || Some(port) == self.port || self.uses.iter().any(|(_, p)| *p == Some(port));
        match wanted {
            Some(port) if !taken(port) => port,
            _ => (LOCAL_PORT_FIRST..=u16::MAX).find(|port| !taken(*port)).unwrap_or(u16::MAX),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Database {
    pub name: String,
    pub engine: Engine,
    pub comments: Vec<String>,
    /// The engine's major version, when the source is clear about it.
    pub version: Option<String>,
    pub storage: String,
    pub cpu: Option<f64>,
    pub cpu_limit: Option<f64>,
    pub memory_mb: Option<u64>,
}

impl Database {
    pub(crate) fn new(name: &str, engine: Engine) -> Self {
        Database {
            name: name.to_string(),
            engine,
            comments: Vec::new(),
            version: None,
            storage: DATABASE_STORAGE.to_string(),
            cpu: None,
            cpu_limit: None,
            memory_mb: None,
        }
    }
}

pub(crate) struct Draft {
    pub project: String,
    zone: String,
    /// Comment lines at the top of the spec.
    pub header: Vec<String>,
    pub names: Names,
    pub services: Vec<Unit>,
    pub jobs: Vec<Unit>,
    pub databases: Vec<Database>,
    secrets: Vec<SecretHint>,
    notes: Vec<Note>,
}

impl Draft {
    /// Checks what the caller chose itself: the project's name, the zone and the image.
    pub(crate) fn new(input: &Input) -> Result<Self, String> {
        if !is_name(input.zone, 30) {
            return Err(format!(
                "zone {:?} is not the name of a zone: 1-30 characters of a-z, 0-9 and '-', starting with a letter",
                input.zone
            ));
        }
        if let Some(image) = input.image {
            if !is_image(image) {
                return Err(format!("{image:?} is not a valid image reference"));
            }
        }
        let mut draft = Draft {
            project: sanitize_name(input.project, 40, "app"),
            zone: input.zone.to_string(),
            header: Vec::new(),
            names: Names::default(),
            services: Vec::new(),
            jobs: Vec::new(),
            databases: Vec::new(),
            secrets: Vec::new(),
            notes: Vec::new(),
        };
        if draft.project != input.project {
            draft.info(None, format!("The project is called `{}`: names may only have a-z, 0-9 and '-'.", draft.project));
        }
        Ok(draft)
    }

    pub(crate) fn warn(&mut self, about: Option<&str>, text: impl Into<String>) {
        self.note(Level::Warning, about, text.into());
    }

    pub(crate) fn info(&mut self, about: Option<&str>, text: impl Into<String>) {
        self.note(Level::Info, about, text.into());
    }

    fn note(&mut self, level: Level, about: Option<&str>, text: String) {
        let note = Note { level, about: about.map(str::to_string), text };
        // The same remark about the same thing once is enough.
        if !self.notes.contains(&note) {
            self.notes.push(note);
        }
    }

    /// The image for a resource whose source names none: a placeholder that
    /// is obviously not real, so a deploy fails loudly instead of running
    /// something unexpected.
    pub(crate) fn placeholder_image(&self, name: &str) -> String {
        format!("registry.example.com/{}/{name}:latest", self.project)
    }

    /// Lists a secret. `value` is what the source had, as a hint to the
    /// person; it never goes into the spec or a note. `about` is the resource
    /// it was found on, for the note when two places disagree.
    pub(crate) fn secret(&mut self, name: &str, value: Option<String>, from: &str, about: Option<&str>) {
        let Some(at) = self.secrets.iter().position(|s| s.name == name) else {
            self.secrets.push(SecretHint { name: name.to_string(), value, from: from.to_string() });
            return;
        };
        let known = &mut self.secrets[at];
        if known.value.is_none() {
            if value.is_some() {
                known.value = value;
                known.from = from.to_string();
            }
        } else if value.is_some() && value != known.value {
            let first = known.from.clone();
            self.warn(
                about,
                format!(
                    "`{name}` has one value in {first} and another in {from}. A secret has one value for the whole application: only the first is kept. Rename one of the two if they must differ."
                ),
            );
        }
    }

    /// Makes the draft valid, writes it and checks the result.
    pub(crate) fn finish(mut self) -> Result<Imported, String> {
        if self.services.is_empty() && self.jobs.is_empty() && self.databases.is_empty() {
            return Err("nothing to import: the input declares no services".to_string());
        }
        let mut notes: Vec<Note> = Vec::new();
        let mut note = |level, about: &str, text: String| notes.push(Note { level, about: Some(about.to_string()), text });

        self.secrets.retain(|s| is_env_name(&s.name));
        let secrets: Vec<String> = self.secrets.iter().map(|s| s.name.clone()).collect();
        let ports: Vec<(String, Option<u16>)> = self.services.iter().map(|s| (s.name.clone(), s.port)).collect();
        let databases: Vec<(String, Engine)> = self.databases.iter().map(|d| (d.name.clone(), d.engine)).collect();

        let services = self.services.len();
        for (at, unit) in self.services.iter_mut().chain(self.jobs.iter_mut()).enumerate() {
            let is_service = at < services;
            let name = unit.name.clone();
            if !is_image(&unit.image) {
                note(
                    Level::Warning,
                    &name,
                    "Its image is not a valid image reference. A placeholder stands in its place: set the real image.".to_string(),
                );
                unit.image = format!("registry.example.com/{}/{name}:latest", self.project);
            }
            if !is_service {
                unit.port = None;
                unit.host = None;
            } else {
                unit.schedule = None;
            }
            if unit.schedule.as_ref().is_some_and(|s| fyrtal_spec::cron::Schedule::parse(s).map_or(true, |p| p.next_after(0).is_none())) {
                let schedule = unit.schedule.take().unwrap_or_default();
                note(Level::Warning, &name, format!("Its schedule {schedule:?} is not one Fyrtal reads, so it only runs when started by hand. Write it as five cron fields in UTC and set `run: schedule`."));
            }
            if unit.before_deploy {
                unit.schedule = None;
            }
            if unit.host.as_ref().is_some_and(|h| !is_hostname(h)) {
                let host = unit.host.take().unwrap_or_default();
                note(Level::Warning, &name, format!("The hostname {host:?} is not one Fyrtal can route, so it was left out."));
            }
            if unit.port == Some(0) {
                unit.port = None;
            }
            unit.replicas = unit.replicas.max(1);

            // A secret reaches every pod, so the name cannot also be a plain variable anywhere.
            let shared: Vec<String> = unit.env.iter().filter(|(n, _)| secrets.contains(n)).map(|(n, _)| n.clone()).collect();
            if !shared.is_empty() {
                unit.env.retain(|(n, _)| !secrets.contains(n));
                note(
                    Level::Info,
                    &name,
                    format!(
                        "{} is a secret of the whole application, so it is no longer set here as a plain variable.",
                        sentence_list(&shared)
                    ),
                );
            }
            let (kept, dropped): (Vec<_>, Vec<_>) =
                std::mem::take(&mut unit.env).into_iter().partition(|(n, v)| is_env_name(n) && !v.contains(['\n', '\0']));
            unit.env = kept;
            for (variable, _) in dropped {
                let why = if is_env_name(&variable) {
                    "values of several lines are not supported yet"
                } else {
                    "its name is not a valid variable name"
                };
                note(Level::Warning, &name, format!("The variable {variable:?} was dropped: {why}."));
            }

            if unit.host.is_some() && unit.port.is_none() {
                unit.host = None;
                unit.public = true;
            }
            if unit.public && unit.port.is_none() {
                unit.public = false;
                note(Level::Warning, &name, "It cannot be public because no port is known. Add `port` and `public: true`.".to_string());
            }
            if let Some(health) = &mut unit.health {
                if health.path.is_some() && (health.command.is_some() || unit.port.is_none()) {
                    health.path = None;
                }
                if health.path.as_ref().is_some_and(|p| !p.starts_with('/') || p.chars().any(|c| c.is_whitespace() || c.is_control())) {
                    health.path = None;
                }
                if health.command.as_ref().is_some_and(Vec::is_empty) {
                    health.command = None;
                }
                health.interval = health.interval.filter(|v| *v > 0);
                health.timeout = health.timeout.filter(|v| *v > 0);
                health.retries = health.retries.filter(|v| *v > 0);
            }
            if unit.health.as_ref().is_some_and(|h| h.path.is_none() && h.command.is_none()) || !is_service {
                unit.health = None;
            }

            if clamp(&mut unit.cpu, &mut unit.cpu_limit, &mut unit.memory_mb) {
                note(Level::Info, &name, format!("Its reservation was raised to the smallest Fyrtal allows: {MIN_CPU} CPU and {MIN_MEMORY_MB}Mi."));
            }

            // Dependencies: only what exists and listens, each on a port of its own.
            let mut uses: Vec<(String, Option<u16>)> = Vec::new();
            for (target, port) in std::mem::take(&mut unit.uses) {
                let listens = match ports.iter().find(|(n, _)| *n == target) {
                    Some((_, port)) => port.is_some(),
                    None => databases.iter().any(|(n, _)| *n == target),
                };
                if target == name || uses.iter().any(|(n, _)| *n == target) || !(listens || ports.iter().any(|(n, _)| *n == target)) {
                    continue;
                }
                if !listens {
                    note(
                        Level::Info,
                        &name,
                        format!("It no longer depends on `{target}`, which listens on no port. Fyrtal starts services independently of each other."),
                    );
                    continue;
                }
                let clash = port.is_some_and(|p| p == 0 || Some(p) == unit.port || uses.iter().any(|(_, other)| *other == Some(p)));
                uses.push((target, if clash { None } else { port }));
            }
            // Ports given by default start at LOCAL_PORT_FIRST. Next to named ports, or
            // when the service's own port is in that range, every port is written out.
            let own_in_range = unit.port.is_some_and(|p| (LOCAL_PORT_FIRST..=LOCAL_PORT_FIRST.saturating_add(uses.len() as u16)).contains(&p));
            if own_in_range || (uses.iter().any(|(_, p)| p.is_some()) && uses.iter().any(|(_, p)| p.is_none())) {
                for at in 0..uses.len() {
                    if uses[at].1.is_none() {
                        let free = |p: &u16| Some(*p) != unit.port && !uses.iter().any(|(_, other)| *other == Some(*p));
                        // A database where its clients look for one, when that is possible.
                        let first = databases.iter().find(|(n, _)| *n == uses[at].0).map(|(_, engine)| engine.port()).filter(free);
                        uses[at].1 = first.or_else(|| (LOCAL_PORT_FIRST..=u16::MAX).find(free));
                    }
                }
            }
            unit.uses = uses;
        }
        for db in &mut self.databases {
            let mut cpu = Some(db.cpu.unwrap_or(DATABASE_CPU));
            let mut memory = Some(db.memory_mb.unwrap_or(DATABASE_MEMORY_MB));
            clamp(&mut cpu, &mut db.cpu_limit, &mut memory);
            db.cpu = cpu.filter(|c| *c != DATABASE_CPU);
            db.memory_mb = memory.filter(|m| *m != DATABASE_MEMORY_MB);
            db.version = db.version.take().filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'));
        }
        self.notes.extend(notes);

        let spec = self.render();
        // The last word belongs to the real parser.
        Application::parse(&spec).map_err(|e| format!("the import produced a spec Fyrtal does not accept ({e}); please report this"))?;
        Ok(Imported { spec, secrets: self.secrets, notes: self.notes })
    }

    fn render(&self) -> String {
        let mut o = String::new();
        for line in &self.header {
            o.push_str(&format!("# {}\n", yaml::comment(line)));
        }
        o.push_str("apiVersion: fyrtal/v1alpha1\nkind: Application\nmetadata:\n");
        o.push_str(&format!("  name: {}\nspec:\n  zone: {}\n", yaml::scalar(&self.project), yaml::scalar(&self.zone)));
        if !self.secrets.is_empty() {
            o.push_str("  # Every pod gets these as environment variables. Give each a value before the first deploy.\n");
            let names: Vec<String> = self.secrets.iter().map(|s| yaml::scalar(&s.name)).collect();
            if names.len() <= 3 {
                o.push_str(&format!("  secrets: [{}]\n", names.join(", ")));
            } else {
                o.push_str("  secrets:\n");
                for name in &names {
                    o.push_str(&format!("    - {name}\n"));
                }
            }
        }
        for (key, units, is_service) in [("services", &self.services, true), ("jobs", &self.jobs, false)] {
            if units.is_empty() {
                continue;
            }
            o.push_str(&format!("  {key}:\n"));
            for unit in units {
                render_unit(&mut o, unit, is_service);
            }
        }
        if !self.databases.is_empty() {
            o.push_str("  databases:\n");
            for db in &self.databases {
                o.push_str(&format!("    {}:\n", yaml::scalar(&db.name)));
                for line in &db.comments {
                    o.push_str(&format!("      # {}\n", yaml::comment(line)));
                }
                o.push_str(&format!("      engine: {}\n", db.engine.as_str()));
                if let Some(version) = &db.version {
                    o.push_str(&format!("      version: {}\n", yaml::quoted(version)));
                }
                // Always digits and a unit, which YAML reads as text.
                o.push_str(&format!("      storage: {}\n", db.storage));
                render_resources(&mut o, db.cpu, db.cpu_limit, db.memory_mb);
            }
        }
        o
    }
}

fn render_unit(o: &mut String, unit: &Unit, is_service: bool) {
    o.push_str(&format!("    {}:\n", yaml::scalar(&unit.name)));
    for line in &unit.comments {
        o.push_str(&format!("      # {}\n", yaml::comment(line)));
    }
    o.push_str(&format!("      image: {}\n", yaml::scalar(&unit.image)));
    if !is_service && unit.before_deploy {
        o.push_str("      run: beforeDeploy\n");
    } else if let (false, Some(schedule)) = (is_service, &unit.schedule) {
        o.push_str(&format!("      run: schedule\n      schedule: {}\n", yaml::quoted(schedule)));
    }
    if !unit.command.is_empty() {
        o.push_str("      command:\n");
        for word in &unit.command {
            yaml::push_item(o, 8, word);
        }
    }
    if is_service {
        if let Some(port) = unit.port {
            o.push_str(&format!("      port: {port}\n"));
        }
        if unit.replicas > 1 {
            o.push_str(&format!("      replicas: {}\n", unit.replicas));
        }
        if unit.public {
            o.push_str("      public: true\n");
        }
        if let Some(host) = &unit.host {
            o.push_str(&format!("      host: {}\n", yaml::scalar(host)));
        }
        if let Some(health) = &unit.health {
            o.push_str("      health:\n");
            if let Some(path) = &health.path {
                o.push_str(&format!("        path: {}\n", yaml::scalar(path)));
            }
            if let Some(command) = &health.command {
                o.push_str("        command:\n");
                for word in command {
                    yaml::push_item(o, 10, word);
                }
            }
            for (key, value) in [
                ("intervalSeconds", health.interval),
                ("timeoutSeconds", health.timeout),
                ("retries", health.retries.map(u64::from)),
                ("startPeriodSeconds", health.start_period),
            ] {
                if let Some(value) = value {
                    o.push_str(&format!("        {key}: {value}\n"));
                }
            }
        }
    }
    render_resources(o, unit.cpu, unit.cpu_limit, unit.memory_mb);
    if !unit.uses.is_empty() {
        if unit.uses.iter().all(|(_, port)| port.is_none()) {
            let names: Vec<String> = unit.uses.iter().map(|(name, _)| yaml::scalar(name)).collect();
            o.push_str(&format!("      uses: [{}]\n", names.join(", ")));
        } else {
            o.push_str("      uses:\n");
            for (name, port) in &unit.uses {
                o.push_str(&format!("        {}: {}\n", yaml::scalar(name), port.unwrap_or(0)));
            }
        }
    }
    if !unit.env.is_empty() {
        o.push_str("      env:\n");
        for (name, value) in &unit.env {
            // Always quoted: a value is a string even when it reads `8080` or `yes`.
            o.push_str(&format!("        {}: {}\n", yaml::scalar(name), yaml::quoted(value)));
        }
    }
}

fn render_resources(o: &mut String, cpu: Option<f64>, cpu_limit: Option<f64>, memory_mb: Option<u64>) {
    if cpu.is_none() && cpu_limit.is_none() && memory_mb.is_none() {
        return;
    }
    o.push_str("      resources:\n");
    if let Some(cpu) = cpu {
        o.push_str(&format!("        cpu: {cpu}\n"));
    }
    if let Some(memory) = memory_mb {
        o.push_str(&format!("        memory: {}\n", size_text(memory)));
    }
    if let Some(limit) = cpu_limit {
        o.push_str(&format!("        cpuLimit: {limit}\n"));
    }
}

/// Brings a reservation up to the minimum and drops a limit that would be
/// below it. Returns whether something had to be raised.
fn clamp(cpu: &mut Option<f64>, cpu_limit: &mut Option<f64>, memory_mb: &mut Option<u64>) -> bool {
    let mut raised = false;
    if let Some(value) = cpu {
        // Two decimals are plenty and keep `0.30000000000000004` out of the spec.
        let rounded = (*value * 100.0).round() / 100.0;
        if !rounded.is_finite() || rounded < MIN_CPU {
            raised = true;
            *value = MIN_CPU;
        } else {
            *value = rounded;
        }
    }
    if let Some(value) = memory_mb {
        if *value < MIN_MEMORY_MB {
            raised = true;
            *value = MIN_MEMORY_MB;
        }
    }
    let reserved = cpu.unwrap_or(MIN_CPU);
    *cpu_limit = cpu_limit.map(|l| (l * 100.0).round() / 100.0).filter(|l| l.is_finite() && *l > reserved);
    raised
}

/// A lowercase DNS name of at least two labels, which is what `fyrtal-spec` accepts as a service's own hostname.
pub(crate) fn is_hostname(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// The check `fyrtal-spec` makes on an image reference.
pub(crate) fn is_image(image: &str) -> bool {
    !image.is_empty() && !image.starts_with('-') && !image.chars().any(|c| c.is_whitespace() || c.is_control())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Source;

    fn draft() -> Draft {
        Draft::new(&Input { project: "shop", zone: "dev-1", source: Source::Compose, main: "x", extra: None, image: None }).unwrap()
    }

    #[test]
    fn our_database_defaults_are_the_specs() {
        let yaml = "apiVersion: fyrtal/v1alpha1\nkind: Application\nmetadata: {name: p}\nspec:\n  zone: z\n  services:\n    s: {image: busybox}\n  databases:\n    d: {engine: postgres, storage: 1Gi}\n";
        let app = Application::parse(yaml).unwrap();
        let db = &app.spec.databases["d"].resources;
        assert_eq!(db.cpu, DATABASE_CPU);
        assert_eq!(db.memory, size_text(DATABASE_MEMORY_MB));
        let service = &app.spec.services["s"].resources;
        assert_eq!(service.cpu, MIN_CPU);
        assert_eq!(service.memory, size_text(MIN_MEMORY_MB));
        assert!(Application::parse(&yaml.replace("1Gi", DATABASE_STORAGE)).is_ok());
        // Redis reserves the same, and the ports and variables are the platform's.
        let redis = Application::parse(&yaml.replace("engine: postgres", "engine: redis")).unwrap();
        assert_eq!(redis.spec.databases["d"].resources, app.spec.databases["d"].resources);
        assert_eq!(redis.spec.databases["d"].engine.as_str(), Engine::Redis.as_str());
        assert_eq!(app.spec.databases["d"].engine.as_str(), Engine::Postgres.as_str());
    }

    #[test]
    fn a_dependency_keeps_the_port_the_application_expects_when_it_can() {
        let mut unit = Unit::new("web", "busybox");
        unit.port = Some(8080);
        assert_eq!(unit.use_target("api", Some(9000)), Some(9000));
        assert_eq!(unit.use_target("api", Some(9001)), Some(9000), "one port per dependency");
        assert_eq!(unit.use_target("auth", Some(8080)), Some(10000), "not the service's own port");
        assert_eq!(unit.use_target("cache", Some(9000)), Some(10001), "not a port that leads elsewhere");
        assert_eq!(unit.use_target("db", None), None);
        assert_eq!(unit.use_target("db", Some(5432)), Some(5432), "a port can be fixed later");
    }

    #[test]
    fn finish_repairs_what_the_spec_would_refuse() {
        let mut d = draft();
        let mut web = Unit::new("web", "has space");
        web.port = Some(10000);
        web.public = true;
        web.replicas = 0;
        web.cpu = Some(0.01);
        web.memory_mb = Some(64);
        web.cpu_limit = Some(0.05);
        web.uses = vec![("web".into(), None), ("ghost".into(), None), ("worker".into(), None), ("main".into(), None), ("main".into(), Some(1)), ("api".into(), Some(10000))];
        web.env = vec![("API_KEY".into(), "pl41n".into()), ("bad-name".into(), "x".into()), ("PEM".into(), "a\nb".into()), ("OK".into(), "1".into())];
        web.health = Some(Health { path: Some("no-slash".into()), interval: Some(0), ..Health::default() });
        let mut worker = Unit::new("worker", "busybox");
        worker.public = true;
        worker.health = Some(Health { path: Some("/ok".into()), ..Health::default() });
        let mut api = Unit::new("api", "busybox");
        api.port = Some(9000);
        d.services = vec![web, worker, api];
        d.databases.push(Database::new("main", Engine::Postgres));
        d.secret("API_KEY", Some("s3cr3t".into()), "somewhere", None);
        d.secret("not valid", None, "somewhere", None);

        let out = d.finish().unwrap();
        let app = Application::parse(&out.spec).unwrap();
        let web = &app.spec.services["web"];
        assert_eq!(web.image, "registry.example.com/shop/web:latest");
        assert_eq!(web.replicas, 1);
        assert_eq!((web.resources.cpu, web.resources.memory.as_str(), web.resources.cpu_limit), (0.1, "128Mi", None));
        assert_eq!(web.env.keys().collect::<Vec<_>>(), ["OK"]);
        assert!(web.health.is_none());
        // Its own port is where default ports start, so every dependency names one.
        let uses: Vec<(&str, Option<u16>)> = web.uses.0.iter().map(|u| (u.name.as_str(), u.port)).collect();
        assert_eq!(uses, [("api", Some(10001)), ("main", Some(5432))]);
        assert!(!app.spec.services["worker"].public);
        assert_eq!(app.spec.secrets, ["API_KEY"]);
        assert_eq!(out.secrets.len(), 1);
        assert!(out.notes.iter().all(|n| !n.text.contains("s3cr3t") && !n.text.contains("pl41n")));
        let about_web: Vec<&str> = out.notes.iter().filter(|n| n.about.as_deref() == Some("web")).map(|n| n.text.as_str()).collect();
        assert!(about_web.iter().any(|t| t.contains("not a valid image")));
        assert!(about_web.iter().any(|t| t.contains("API_KEY is a secret of the whole application")));
        assert!(about_web.iter().any(|t| t.contains("\"bad-name\"")));
        assert!(about_web.iter().any(|t| t.contains("\"PEM\"") && t.contains("several lines")));
        assert!(about_web.iter().any(|t| t.contains("`worker`, which listens on no port")));
        assert!(about_web.iter().any(|t| t.contains("smallest Fyrtal allows")));
    }

    #[test]
    fn a_secret_found_twice_keeps_its_first_value_and_says_so() {
        let mut d = draft();
        d.services.push(Unit::new("web", "busybox"));
        d.secret("TOKEN", None, "first", None);
        d.secret("TOKEN", Some("one".into()), "second", None);
        d.secret("TOKEN", Some("one".into()), "third", None);
        d.secret("TOKEN", Some("0ther".into()), "fourth", Some("web"));
        let out = d.finish().unwrap();
        assert_eq!(out.secrets, [SecretHint { name: "TOKEN".into(), value: Some("one".into()), from: "second".into() }]);
        assert_eq!(out.notes.len(), 1);
        assert_eq!(out.notes[0].level, Level::Warning);
        assert!(out.notes[0].text.contains("second") && out.notes[0].text.contains("fourth"));
        assert!(!out.notes[0].text.contains("0ther"));
    }

    #[test]
    fn names_yaml_would_misread_are_quoted() {
        let mut d = draft();
        for name in ["true", "null", "on", "y"] {
            let mut unit = Unit::new(name, "busybox");
            unit.port = Some(80);
            d.services.push(unit);
        }
        d.services[0].uses = vec![("null".into(), None), ("on".into(), None)];
        d.project = "yes".into();
        d.zone = "no".into();
        let out = d.finish().unwrap();
        let app = Application::parse(&out.spec).unwrap();
        assert_eq!((app.name(), app.spec.zone.as_str()), ("yes", "no"));
        assert_eq!(app.spec.services.keys().collect::<Vec<_>>(), ["null", "on", "true", "y"]);
        assert_eq!(app.spec.services["true"].uses.names().collect::<Vec<_>>(), ["null", "on"]);
    }

    #[test]
    fn refuses_what_the_caller_got_wrong() {
        let input = Input { project: "shop", zone: "EU West", source: Source::Compose, main: "x", extra: None, image: None };
        assert!(Draft::new(&input).err().unwrap().contains("zone \"EU West\""));
        let input = Input { zone: "dev-1", image: Some("my image"), ..input };
        assert!(Draft::new(&input).err().unwrap().contains("not a valid image"));
        assert!(draft().finish().unwrap_err().contains("nothing to import"));
    }
}

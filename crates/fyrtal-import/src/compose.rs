//! Docker Compose: a `services:` map of containers that find each other by name.
//!
//! The work beyond copying fields is twofold. PostgreSQL and Redis containers
//! become managed databases. And because Fyrtal services do not reach each other by
//! hostname but on a port of their own `localhost`, every address that names
//! another service is found, turned into a `uses` entry and rewritten.

use serde_yaml_ng::{Mapping, Value};

use crate::draft::{Database, Draft, Engine, Health, Unit};
use crate::util::{
    has_substitution, is_env_name, looks_secret, parse_duration_secs, parse_memory_mb, sentence_list, shell, split_words, url_has_password,
};
use crate::Input;

/// Keys of a service that are read somewhere below.
const HANDLED: [&str; 22] = [
    "image", "build", "command", "entrypoint", "ports", "expose", "environment", "env_file", "depends_on", "links", "healthcheck",
    "deploy", "volumes", "profiles", "extends", "secrets", "configs", "scale", "cpus", "mem_limit", "container_name", "hostname",
];
/// Keys that mean nothing on Fyrtal and whose loss changes nothing.
const HARMLESS: [&str; 15] = [
    "restart", "networks", "labels", "logging", "stdin_open", "tty", "init", "pull_policy", "platform", "stop_grace_period",
    "stop_signal", "annotations", "attach", "develop", "mem_reservation",
];

/// Images of stores Fyrtal does not offer, with the port each listens on.
const STORES: [(&str, &str, u16); 16] = [
    ("redis", "Redis", 6379),
    ("valkey", "Valkey", 6379),
    ("keydb", "KeyDB", 6379),
    ("dragonfly", "Dragonfly", 6379),
    ("memcached", "Memcached", 11211),
    ("mysql", "MySQL", 3306),
    ("mariadb", "MariaDB", 3306),
    ("percona", "MySQL", 3306),
    ("mongo", "MongoDB", 27017),
    ("mongodb", "MongoDB", 27017),
    ("rabbitmq", "RabbitMQ", 5672),
    ("elasticsearch", "Elasticsearch", 9200),
    ("opensearch", "OpenSearch", 9200),
    ("minio", "MinIO", 9000),
    ("clickhouse-server", "ClickHouse", 8123),
    ("nats", "NATS", 4222),
];

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Kind {
    Service,
    Database(Engine),
    /// Something others wait for to finish, such as a migration.
    Job,
}

/// What other services need to know about one service to refer to it.
pub(crate) struct Target {
    /// The name in the result.
    pub name: String,
    pub kind: Kind,
    pub port: Option<u16>,
    /// Other ports that lead to `port`: a Kubernetes Service in front of it may listen on 80 and pass on to 8080.
    pub also: Vec<u16>,
}

pub(crate) fn import(input: &Input, d: &mut Draft) -> Result<(), String> {
    let aliases = input
        .main
        .split(|c: char| c.is_whitespace() || matches!(c, '[' | ']' | '{' | '}' | ',' | ':'))
        .filter(|tok| tok.len() > 1 && tok.starts_with('*') && tok.as_bytes()[1].is_ascii_alphanumeric())
        .count();
    if aliases > 32 {
        return Err("the compose file uses too many YAML aliases".to_string());
    }
    let mut root: Value = serde_yaml_ng::from_str(input.main).map_err(|e| format!("the compose file is not valid YAML: {e}"))?;
    // `<<: *defaults` is common in compose files.
    root.apply_merge().map_err(|e| format!("the compose file is not valid YAML: {e}"))?;
    let services = match root.get("services") {
        Some(Value::Mapping(services)) if !services.is_empty() => services,
        Some(Value::Mapping(_)) => return Err("the compose file declares no services".to_string()),
        Some(_) => return Err("`services:` in the compose file must be a map of services".to_string()),
        None => return Err("the compose file has no `services:` section".to_string()),
    };
    d.header.push("Imported from a Docker Compose file. Read the comments and the notes that came with this spec.".to_string());

    let mut sources: Vec<(String, &Mapping)> = Vec::new();
    for (key, value) in services {
        let key = text(key).ok_or("a service name in the compose file is not text")?;
        let Value::Mapping(service) = value else {
            return Err(format!("service {key:?} in the compose file must be a map"));
        };
        sources.push((key, service));
    }

    // Whoever others wait for to complete runs before the deploy, not next to it.
    let mut completes: Vec<String> = Vec::new();
    for (_, service) in &sources {
        if let Some(Value::Mapping(deps)) = service.get("depends_on") {
            for (dep, how) in deps {
                if how.get("condition").and_then(Value::as_str) == Some("service_completed_successfully") {
                    completes.extend(text(dep));
                }
            }
        }
    }

    let mut targets: Vec<Target> = Vec::new();
    for (key, service) in &sources {
        let image = service.get("image").and_then(text);
        let kind = if image.as_deref().is_some_and(|i| postgres(i).is_some()) {
            Kind::Database(Engine::Postgres)
        } else if image.as_deref().is_some_and(|i| redis(i).is_some()) {
            Kind::Database(Engine::Redis)
        } else if completes.contains(key) {
            Kind::Job
        } else {
            Kind::Service
        };
        let name = d.names.claim(key, if matches!(kind, Kind::Database(_)) { "db" } else { "service" });
        if name != *key {
            d.info(Some(&name), format!("Compose service {key:?} is called `{name}` here: names may only have a-z, 0-9 and '-'."));
        }
        let port = match kind {
            Kind::Database(engine) => Some(engine.port()),
            _ => None,
        };
        targets.push(Target { name, kind, port, also: Vec::new() });
    }

    // Every name a service answers to, longest first so `api-v2` is not taken for `api`.
    let mut hosts: Vec<(String, usize)> = Vec::new();
    for (at, (key, service)) in sources.iter().enumerate() {
        hosts.push((key.clone(), at));
        for alias in ["container_name", "hostname"] {
            hosts.extend(service.get(alias).and_then(text).map(|host| (host, at)));
        }
    }
    hosts.sort_by_key(|(host, _)| std::cmp::Reverse(host.len()));

    let mut units: Vec<Option<Unit>> = Vec::new();
    let mut envs: Vec<Vec<(String, Option<String>)>> = Vec::new();
    for (at, (key, service)) in sources.iter().enumerate() {
        if let Kind::Database(engine) = targets[at].kind {
            database(d, key, service, &targets[at].name, engine);
            units.push(None);
            envs.push(Vec::new());
            continue;
        }
        let unit = unit(d, input, key, service, &targets[at]);
        targets[at].port = unit.port;
        units.push(Some(unit));
        envs.push(environment(d, service, &targets[at].name));
    }

    // What each service wants next to it, and the names it knows the others by:
    // `links: [db:database]` gives the target a second name inside that service only.
    let mut all_hosts: Vec<Vec<(String, usize)>> = Vec::new();
    let mut all_wanted: Vec<Vec<String>> = Vec::new();
    for (_, service) in &sources {
        let mut local_hosts = hosts.clone();
        let mut wanted: Vec<String> = Vec::new();
        for link in strings(service.get("links")) {
            let (target, alias) = link.split_once(':').unwrap_or((&link, ""));
            if let Some(index) = sources.iter().position(|(k, _)| k == target) {
                if !alias.is_empty() {
                    local_hosts.push((alias.to_string(), index));
                }
            }
            wanted.push(target.to_string());
        }
        match service.get("depends_on") {
            Some(Value::Mapping(deps)) => wanted.extend(deps.keys().filter_map(text)),
            other => wanted.extend(strings(other)),
        }
        local_hosts.sort_by_key(|(host, _)| std::cmp::Reverse(host.len()));
        all_hosts.push(local_hosts);
        all_wanted.push(wanted);
    }

    // A service that publishes no port still listens on one. How the others
    // address it tells which.
    for (at, env) in envs.iter().enumerate() {
        for (_, value) in env {
            for found in references(value.as_deref().unwrap_or(""), &all_hosts[at]) {
                let Some(port) = found.port.or_else(|| scheme_port(found.scheme)) else { continue };
                let target = &mut targets[found.target];
                if found.target != at && target.kind == Kind::Service && target.port.is_none() {
                    target.port = Some(port);
                    if let Some(unit) = &mut units[found.target] {
                        unit.port = Some(port);
                    }
                    let (name, by) = (targets[found.target].name.clone(), targets[at].name.clone());
                    d.info(Some(&name), format!("Its port {port} was taken from the way `{by}` addresses it. Check that it listens there."));
                }
            }
        }
    }

    for (at, (key, _)) in sources.iter().enumerate() {
        let Some(mut unit) = units[at].take() else { continue };
        let local_hosts = &all_hosts[at];
        let from = format!("services.{key}.environment");
        for (variable, value) in &envs[at] {
            let Some(value) = value else {
                d.secret(variable, None, &format!("{from} (taken from the shell)"), Some(&unit.name));
                d.info(Some(&unit.name), format!("`{variable}` has no value in the compose file; compose takes it from your shell. It is listed as a secret for you to set."));
                continue;
            };
            variable_into(d, &mut unit, &from, true, variable, value, at, &targets, local_hosts);
        }
        for dependency in &all_wanted[at] {
            let Some(index) = sources.iter().position(|(k, _)| k == dependency) else { continue };
            let target = &targets[index];
            match target.kind {
                _ if index == at => {}
                Kind::Job => {}
                Kind::Database(_) => {
                    unit.use_target(&target.name, None);
                }
                // The port it has itself is the one the application most likely expects.
                Kind::Service => {
                    unit.use_target(&target.name, target.port);
                }
            }
        }
        for engine in [Engine::Postgres, Engine::Redis] {
            let used = unit.uses.iter().filter(|(name, _)| targets.iter().any(|t| t.kind == Kind::Database(engine) && t.name == *name)).count();
            if used > 1 {
                d.warn(
                    Some(&unit.name),
                    format!(
                        "It uses more than one {} database, so Fyrtal does not set {}. Read each address from the variable named after the database, such as MAIN_URL.",
                        engine.product(),
                        engine.url_var()
                    ),
                );
            }
        }
        if targets[at].kind == Kind::Job {
            unit.before_deploy = true;
            unit.comments.push("Other services waited for this to complete, so it runs before every deploy.".to_string());
            d.info(Some(&unit.name), "Other services waited for it to complete, so it became a job that runs before every deploy.");
            d.jobs.push(unit);
        } else {
            d.services.push(unit);
        }
    }

    if d.services.iter().chain(d.jobs.iter()).any(|u| u.cpu.is_none() && u.memory_mb.is_none()) {
        d.warn(
            None,
            "Services without limits in the compose file get Fyrtal's smallest reservation, 0.1 CPU and 128Mi of memory, and memory is a hard limit. Set `resources` on those that need more.",
        );
    }
    Ok(())
}

/// A PostgreSQL or Redis container becomes a managed database.
fn database(d: &mut Draft, key: &str, service: &Mapping, name: &str, engine: Engine) {
    let image = service.get("image").and_then(text).unwrap_or_default();
    let (official, version) = match engine {
        Engine::Postgres => postgres(&image).unwrap_or((true, None)),
        Engine::Redis => (true, redis(&image).flatten()),
    };
    let mut db = Database::new(name, engine);
    db.comments.push(format!("From compose service {key:?} ({image}). Set `storage` to the size your data needs."));
    db.version = version;
    resources(service, &mut db.cpu, &mut db.cpu_limit, &mut db.memory_mb);
    d.databases.push(db);
    match engine {
        Engine::Postgres => d.info(
            Some(name),
            "This PostgreSQL container became a managed database. Its POSTGRES_* settings, ports and volume were not carried over: Fyrtal creates the user `app` and the database `app` with a password of its own and keeps the data on a volume it manages. Move existing data with pg_dump and pg_restore.",
        ),
        Engine::Redis => d.info(
            Some(name),
            "This Redis container became a managed Redis. Its command (with any `requirepass` or other options), ports and volume were not carried over: Fyrtal runs Redis with a password of its own, keeps the data on a volume it manages and never evicts keys. Services that use it get the full address as REDIS_URL. Existing data is not moved.",
        ),
    }
    if !official {
        d.warn(
            Some(name),
            format!("The image {image} is not the official PostgreSQL image. Fyrtal runs the official one, so extensions this image adds may be missing."),
        );
    }
}

/// Everything about a service except its environment and what it depends on.
fn unit(d: &mut Draft, input: &Input, key: &str, service: &Mapping, target: &Target) -> Unit {
    let name = target.name.as_str();
    let image = match (service.get("image").and_then(text), input.image) {
        (Some(image), _) => {
            if has_substitution(&image) {
                d.warn(Some(name), "Its image contains a ${...} placeholder. Fyrtal fills nothing in: write the full image reference.");
            }
            image
        }
        (None, Some(image)) => {
            d.info(Some(name), "It is built from source in the compose file. The image given for the import is used instead.");
            image.to_string()
        }
        (None, None) => {
            d.warn(
                Some(name),
                "It is built from source in the compose file. Fyrtal does not build images: build and push it yourself, then replace the placeholder image.",
            );
            d.placeholder_image(name)
        }
    };
    let mut unit = Unit::new(name, &image);
    unit.comments.push(format!("From compose service {key:?}."));
    if service.get("image").is_none() {
        unit.comments.push("FIX: the image is a placeholder. Fyrtal pulls images, it does not build them.".to_string());
    }

    // With an entrypoint, compose hands it the command's words as arguments.
    // A shell in between would swallow them, so both are split into words.
    let entrypoint = service.get("entrypoint").map(words).unwrap_or_default();
    unit.command = entrypoint.clone();
    unit.command.extend(service.get("command").map(if entrypoint.is_empty() { command } else { words }).unwrap_or_default());
    if !entrypoint.is_empty() {
        d.warn(
            Some(name),
            "It replaces the image's entrypoint. Fyrtal can only replace the command, so entrypoint and command were joined; if the image has an ENTRYPOINT of its own, they are passed to it as arguments.",
        );
    }

    let store = store(&image);
    let (mut ports, mut odd) = container_ports(service.get("ports"));
    let published = !ports.is_empty();
    let (exposed, odd_exposed) = container_ports(service.get("expose"));
    ports.extend(exposed);
    odd.extend(odd_exposed);
    ports.dedup();
    if target.kind == Kind::Service {
        unit.port = ports.first().copied().or(store.map(|(_, port)| port));
        if ports.len() > 1 {
            let extra: Vec<String> = ports[1..].iter().map(u16::to_string).collect();
            d.warn(
                Some(name),
                format!("A Fyrtal service has one port. {} is kept; not reachable any more: {}.", ports[0], sentence_list(&extra)),
            );
        }
        if !odd.is_empty() {
            d.warn(Some(name), format!("These port mappings were not understood and were dropped: {}.", sentence_list(&odd)));
        }
        match (published, store) {
            (true, Some((product, _))) => d.info(
                Some(name),
                format!("It publishes a port in the compose file. It was not made public here: {product} should not be reachable from the internet."),
            ),
            (true, None) => {
                unit.public = true;
                unit.comments.push("It published a port, so it gets a public hostname. Remove `public` if only other services call it.".to_string());
                d.info(Some(name), "It publishes a port in the compose file, so it was made public. Remove `public: true` if only other services call it.");
            }
            (false, _) => {}
        }
        if let Some((product, _)) = store {
            unit.comments.push(format!("{product} as a plain service: its data is lost on every restart."));
            if product == "Redis" {
                // Only the official images are swapped for the managed one; this one may differ.
                d.warn(
                    Some(name),
                    "It is not one of the official Redis images, so it stays a plain service and its data does not survive a restart or a deploy. If plain Redis will do, replace it with a database with `engine: redis`.",
                );
            } else {
                d.warn(
                    Some(name),
                    format!("Fyrtal has no managed {product}. It runs as a plain service and its data does not survive a restart or a deploy. For anything you need to keep, use a hosted {product} and set its address as a secret."),
                );
            }
        }
    }

    unit.replicas = service
        .get("deploy")
        .and_then(|deploy| deploy.get("replicas"))
        .or_else(|| service.get("scale"))
        .and_then(Value::as_u64)
        .map_or(1, |n| n.min(u64::from(u32::MAX)) as u32);
    if unit.replicas == 0 {
        d.info(Some(name), "It is scaled to zero in the compose file. A Fyrtal service runs at least once.");
    }
    resources(service, &mut unit.cpu, &mut unit.cpu_limit, &mut unit.memory_mb);
    unit.health = health(service.get("healthcheck"));

    let mounts = strings(service.get("volumes"));
    if !mounts.is_empty() && store.is_none() {
        unit.comments.push("FIX: it had volumes. Nothing it writes to disk survives a restart.".to_string());
        d.warn(
            Some(name),
            format!("Its volumes ({}) were dropped. Only databases have volumes on Fyrtal: whatever a service writes to disk is lost on restart, and files mounted from your machine must be part of the image.", sentence_list(&mounts)),
        );
    }
    if service.get("env_file").is_some() {
        d.warn(Some(name), "It reads variables from an env_file, which is not part of the compose file. Paste that file into the secret import, or add its variables to `env`.");
    }
    if service.get("extends").is_some() {
        d.warn(Some(name), "It extends another service definition, which was not followed. Settings that come from there are missing: add them by hand.");
    }
    for key in ["secrets", "configs"] {
        if service.get(key).is_some() {
            d.warn(Some(name), format!("It mounts compose {key} as files. Fyrtal has no such files: pass the values as secrets or variables and read them from the environment."));
        }
    }
    if service.get("profiles").is_some() {
        d.info(Some(name), "It belongs to a compose profile, so it only ran when asked for. Here it always runs: remove it if you do not want it.");
    }
    let unknown: Vec<String> = service
        .keys()
        .filter_map(text)
        .filter(|k| !HANDLED.contains(&k.as_str()) && !HARMLESS.contains(&k.as_str()) && !k.starts_with("x-"))
        .collect();
    if !unknown.is_empty() {
        d.info(Some(name), format!("These settings have no counterpart and were not carried over: {}.", sentence_list(&unknown)));
    }
    unit
}

/// The service's variables in either form compose allows. A variable without
/// a value is one compose passes through from the shell.
fn environment(d: &mut Draft, service: &Mapping, name: &str) -> Vec<(String, Option<String>)> {
    let mut env: Vec<(String, Option<String>)> = Vec::new();
    match service.get("environment") {
        Some(Value::Mapping(map)) => {
            for (key, value) in map {
                env.extend(text(key).map(|key| (key, text(value))));
            }
        }
        Some(Value::Sequence(list)) => {
            for item in list.iter().filter_map(text) {
                match item.split_once('=') {
                    Some((key, value)) => env.push((key.to_string(), Some(value.to_string()))),
                    None => env.push((item, None)),
                }
            }
        }
        _ => {}
    }
    env.retain(|(key, _)| {
        let valid = is_env_name(key);
        if !valid {
            d.warn(Some(name), format!("The variable {key:?} was dropped: its name is not a valid variable name."));
        }
        valid
    });
    env
}

/// Places one variable: as plain `env`, as a secret, or nowhere because
/// Fyrtal provides it. Addresses of other services are rewritten on the way.
/// Shared with the Kubernetes import, whose Services are names of the same kind.
#[allow(clippy::too_many_arguments)]
pub(crate) fn variable_into(
    d: &mut Draft,
    unit: &mut Unit,
    // Where the variable was found, for the person who sets the secret.
    from: &str,
    // Whether `${NAME}` in a value is something the source fills in from a shell.
    placeholders: bool,
    variable: &str,
    value: &str,
    own: usize,
    targets: &[Target],
    hosts: &[(String, usize)],
) {
    let name = unit.name.clone();

    let found = references(value, hosts);
    // Whole-value names such as `DB_HOST: db` only count where the name says it is a host.
    let found: Vec<Reference> = found.into_iter().filter(|r| !r.bare || names_a_host(variable)).collect();
    // The variable Fyrtal sets itself for the database it points at.
    if let Some(Kind::Database(engine)) = found.first().map(|r| targets[r.target].kind) {
        if variable == engine.url_var() && found.iter().all(|r| r.target == found[0].target) {
            let database = &targets[found[0].target].name;
            unit.use_target(database, None);
            d.info(
                Some(&name),
                format!("{variable} pointed at `{database}` and was dropped: Fyrtal sets it for every service that uses one {} database.", engine.product()),
            );
            return;
        }
    }

    let mut rewritten = String::new();
    let mut done = 0;
    let mut address_with_secret = false;
    for r in &found {
        let target = &targets[r.target];
        rewritten.push_str(&value[done..r.start]);
        done = r.end;
        let original = &value[r.start..r.end];
        let port_text = |port: u16| if r.bare { "localhost".to_string() } else { format!("localhost:{port}") };
        if r.target == own {
            // Its own name is its own localhost; nothing to declare.
            rewritten.push_str(&original.replacen(&value[r.start..r.host_end], "localhost", 1));
            continue;
        }
        // A port that only leads to the target's own port means that port.
        let asked = r.port.filter(|port| !(target.also.contains(port) && target.port.is_some()));
        let wanted = match target.kind {
            Kind::Job => None,
            Kind::Database(engine) => Some(asked.unwrap_or(engine.port())),
            Kind::Service => asked.or(target.port),
        };
        let Some(wanted) = wanted else {
            if target.kind == Kind::Service {
                d.warn(
                    Some(&name),
                    format!("`{variable}` names `{}`, but no port of that service is known. Give it a `port`, add it to `uses` here and point the variable at localhost.", target.name),
                );
            }
            rewritten.push_str(original);
            continue;
        };
        if target.kind == Kind::Service && asked.is_some() && asked != target.port {
            d.warn(
                Some(&name),
                format!(
                    "`{variable}` addresses `{}` on port {wanted}, but that service's one port is {}. Calls arrive on {}.",
                    target.name,
                    target.port.unwrap_or(0),
                    target.port.unwrap_or(0)
                ),
            );
        }
        let local = unit.use_target(&target.name, Some(wanted)).unwrap_or(wanted);
        rewritten.push_str(&port_text(local));
        if local != wanted {
            d.warn(
                Some(&name),
                format!("`{}` is reached on localhost:{local} here, because port {wanted} is already taken in this service. `{variable}` was changed to match; check other settings that name the port.", target.name),
            );
        }
        if let Kind::Database(engine) = target.kind {
            address_with_secret |= value.contains("://");
            let own_variable = format!("{}_URL", target.name.to_ascii_uppercase().replace('-', "_"));
            let wrong = match engine {
                Engine::Postgres => "the user, password and database name are Fyrtal's own (`app`, a generated password, `app`)",
                Engine::Redis => "Fyrtal's Redis has a generated password, so the password in it, or the lack of one, is no longer right",
            };
            d.warn(
                Some(&name),
                format!(
                    "`{variable}` addresses the {} database `{}`. It now points at localhost, but {wrong}. Best read the full address from {}, which Fyrtal sets.",
                    engine.product(),
                    target.name,
                    if own_variable == engine.url_var() { own_variable.clone() } else { format!("{} or {own_variable}", engine.url_var()) }
                ),
            );
        }
    }
    rewritten.push_str(&value[done..]);
    if rewritten != value && !found.is_empty() {
        d.info(Some(&name), format!("`{variable}` named another service by its hostname. It now points at localhost, where Fyrtal makes everything listed in `uses` reachable."));
    }

    if looks_secret(variable) || url_has_password(&rewritten) || address_with_secret {
        // A placeholder is no value worth offering.
        let hint = (!(placeholders && has_substitution(&rewritten))).then_some(rewritten);
        d.secret(variable, hint, from, Some(&name));
    } else {
        if placeholders && has_substitution(&rewritten) {
            d.warn(Some(&name), format!("`{variable}` contains a ${{...}} placeholder that compose fills in from your shell. Fyrtal does not: write the value out."));
        }
        unit.set_env(variable, &rewritten);
    }
}

/// A place in a value that names another service.
pub(crate) struct Reference<'a> {
    pub start: usize,
    pub host_end: usize,
    /// After the port, when there is one.
    pub end: usize,
    pub target: usize,
    pub port: Option<u16>,
    /// The whole value is the name and nothing else.
    pub bare: bool,
    /// `http` in `http://api/`, to tell the port when none is written.
    pub scheme: Option<&'a str>,
}

fn is_host_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
}

/// Finds hostnames of other services in a value: `api:9000`, `//api/` and
/// `user@api`, or the value being just the name. A name inside a longer word
/// or a path is left alone.
pub(crate) fn references<'a>(value: &'a str, hosts: &[(String, usize)]) -> Vec<Reference<'a>> {
    let bytes = value.as_bytes();
    let mut found = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let boundary = value.is_char_boundary(at) && (at == 0 || !is_host_byte(bytes[at - 1]));
        let hit = boundary.then(|| hosts.iter().find(|(host, _)| !host.is_empty() && value[at..].starts_with(host.as_str()))).flatten();
        let Some((host, target)) = hit else {
            at += 1;
            continue;
        };
        let host_end = at + host.len();
        let next = bytes.get(host_end).copied();
        if next.is_some_and(is_host_byte) {
            at += 1;
            continue;
        }
        let authority_start = value[..at].rfind("://").filter(|scheme_end| !value[scheme_end + 3..at].contains('/'));
        let scheme = authority_start.map(|end| {
            let start = value[..end]
                .rfind(|c: char| !c.is_ascii_alphanumeric() && c != '+')
                .map_or(0, |i| i + value[i..].chars().next().map_or(1, char::len_utf8));
            &value[start..end]
        });
        let digits = if next == Some(b':') { bytes[host_end + 1..].iter().take_while(|b| b.is_ascii_digit()).count() } else { 0 };
        let after_port = bytes.get(host_end + 1 + digits).copied();
        // `user:1234@host` is a password, `host:80a` is not a port.
        let port = (digits > 0 && after_port != Some(b'@') && !after_port.is_some_and(is_host_byte))
            .then(|| value[host_end + 1..host_end + 1 + digits].parse::<u16>().ok())
            .flatten()
            .filter(|port| *port != 0);
        let in_address = at >= 1 && (bytes[at - 1] == b'@' || (at >= 2 && &bytes[at - 2..at] == b"//"));
        let ends = matches!(next, None | Some(b'/' | b'?' | b'#' | b',' | b';' | b'&' | b' ' | b'"' | b'\''));
        let bare = at == 0 && host_end == bytes.len();
        if let Some(port) = port {
            let end = host_end + 1 + digits;
            found.push(Reference { start: at, host_end, end, target: *target, port: Some(port), bare: false, scheme });
            at = end;
        } else if (in_address && ends) || bare {
            found.push(Reference { start: at, host_end, end: host_end, target: *target, port: None, bare, scheme });
            at = host_end;
        } else {
            at += 1;
        }
    }
    found
}

/// Whether a variable is named like something that holds a hostname.
pub(crate) fn names_a_host(variable: &str) -> bool {
    let upper = variable.to_ascii_uppercase();
    ["HOST", "HOSTNAME", "ADDR", "ADDRESS", "SERVER", "ENDPOINT", "URL", "URI"].iter().any(|end| upper.ends_with(end))
}

/// The port an address means when it writes none.
pub(crate) fn scheme_port(scheme: Option<&str>) -> Option<u16> {
    Some(match scheme?.to_ascii_lowercase().as_str() {
        "http" | "ws" => 80,
        "https" | "wss" => 443,
        "postgres" | "postgresql" => Engine::Postgres.port(),
        "redis" | "rediss" | "valkey" => 6379,
        "mysql" | "mariadb" => 3306,
        "mongodb" => 27017,
        "amqp" => 5672,
        "memcached" => 11211,
        "nats" => 4222,
        _ => return None,
    })
}

/// The repository's last part and the tag: `docker.io/bitnami/postgresql:16.2` gives `postgresql` and `16.2`.
pub(crate) fn image_parts(image: &str) -> (&str, &str, &str) {
    let image = image.split('@').next().unwrap_or(image);
    let slash = image.rfind('/').map_or(0, |i| i + 1);
    let (repository, tag) = match image[slash..].find(':') {
        Some(colon) => (&image[..slash + colon], &image[slash + colon + 1..]),
        None => (image, ""),
    };
    (repository, &repository[slash..], tag)
}

/// For a PostgreSQL image: whether it is the official one, and the major
/// version when the tag is clear about it.
pub(crate) fn postgres(image: &str) -> Option<(bool, Option<String>)> {
    let (repository, last, tag) = image_parts(image);
    if !["postgres", "postgresql", "postgis", "pgvector", "timescaledb", "timescaledb-ha"].contains(&last) {
        return None;
    }
    let official = ["postgres", "library/postgres", "docker.io/postgres", "docker.io/library/postgres"].contains(&repository);
    let digits = |text: &str| text.chars().take_while(char::is_ascii_digit).collect::<String>();
    // `pg16` anywhere in the tag is unambiguous; a leading number is the
    // version only where the image is versioned like PostgreSQL itself.
    let from_pg = tag.match_indices("pg").map(|(i, _)| digits(&tag[i + 2..])).find(|d| !d.is_empty());
    let leading = ["postgres", "postgresql", "postgis"].contains(&last).then(|| digits(tag)).filter(|d| !d.is_empty());
    let version = from_pg.or(leading).and_then(|major| match major.parse::<u32>() {
        // Before 10 the major version had two parts: 9.6.
        Ok(n) if n < 10 => {
            let minor = digits(tag.strip_prefix(&format!("{major}."))?);
            (!minor.is_empty()).then(|| format!("{major}.{minor}"))
        }
        Ok(n) if n < 100 => Some(major),
        _ => None,
    });
    Some((official, version))
}

/// For one of the official Redis images: the major version when the tag is
/// clear about it. Images that only resemble Redis are not swapped for ours.
pub(crate) fn redis(image: &str) -> Option<Option<String>> {
    let (repository, _, tag) = image_parts(image);
    let repository = repository.strip_prefix("docker.io/").unwrap_or(repository);
    if !["redis", "library/redis", "bitnami/redis"].contains(&repository) {
        return None;
    }
    let major: String = tag.chars().take_while(char::is_ascii_digit).collect();
    Some(major.parse::<u32>().ok().filter(|n| (2..100).contains(n)).map(|_| major))
}

/// A store Fyrtal does not offer: its name for a sentence and its usual port.
pub(crate) fn store(image: &str) -> Option<(&'static str, u16)> {
    let (_, last, _) = image_parts(image);
    STORES.iter().find(|(repository, _, _)| *repository == last).map(|(_, product, port)| (*product, *port))
}

/// The container side of `ports` or `expose` entries, TCP only, and the
/// entries that could not be read.
fn container_ports(value: Option<&Value>) -> (Vec<u16>, Vec<String>) {
    let mut ports = Vec::new();
    let mut odd = Vec::new();
    let Some(Value::Sequence(entries)) = value else { return (ports, odd) };
    for entry in entries {
        let (port, protocol) = match entry {
            Value::Mapping(long) => (long.get("target").and_then(text), long.get("protocol").and_then(text)),
            other => match text(other) {
                Some(short) => {
                    let (mapping, protocol) = match short.split_once('/') {
                        Some((mapping, protocol)) => (mapping.to_string(), Some(protocol.to_string())),
                        None => (short.clone(), None),
                    };
                    // `127.0.0.1:8080:80` and `8000-8010`: the container's side is last, a range starts at its first.
                    let container = mapping.rsplit(':').next().and_then(|c| c.split('-').next()).map(str::to_string);
                    (container, protocol)
                }
                None => (None, None),
            },
        };
        let shown = text(entry).unwrap_or_else(|| port.clone().unwrap_or_else(|| "?".to_string()));
        match port.and_then(|p| p.trim().parse::<u16>().ok()).filter(|p| *p != 0) {
            Some(_) if protocol.as_deref().is_some_and(|p| !p.eq_ignore_ascii_case("tcp")) => odd.push(shown),
            Some(port) => {
                if !ports.contains(&port) {
                    ports.push(port);
                }
            }
            None => odd.push(shown),
        }
    }
    (ports, odd)
}

/// A `command` or `entrypoint`: a list as it is, a line through a shell.
fn command(value: &Value) -> Vec<String> {
    match value {
        Value::Sequence(words) => words.iter().filter_map(text).collect(),
        other => text(other).filter(|line| !line.trim().is_empty()).map(|line| shell(&line)).unwrap_or_default(),
    }
}

/// A `command` or `entrypoint` as the words compose itself would make of it.
fn words(value: &Value) -> Vec<String> {
    match value {
        Value::Sequence(words) => words.iter().filter_map(text).collect(),
        other => text(other).map(|line| split_words(&line).unwrap_or_else(|| shell(&line))).unwrap_or_default(),
    }
}

fn health(value: Option<&Value>) -> Option<Health> {
    let check = value?;
    if check.get("disable").and_then(Value::as_bool) == Some(true) {
        return None;
    }
    let command = match check.get("test")? {
        Value::Sequence(words) => {
            let words: Vec<String> = words.iter().filter_map(text).collect();
            match words.split_first() {
                Some((kind, rest)) if kind == "CMD" && !rest.is_empty() => rest.to_vec(),
                Some((kind, rest)) if kind == "CMD-SHELL" && !rest.is_empty() => shell(&rest.join(" ")),
                _ => return None,
            }
        }
        other => shell(&text(other)?),
    };
    let seconds = |key: &str| check.get(key).and_then(text).and_then(|t| parse_duration_secs(&t));
    Some(Health {
        command: Some(command),
        path: None,
        interval: seconds("interval"),
        timeout: seconds("timeout"),
        retries: check.get("retries").and_then(Value::as_u64).map(|n| n.min(1000) as u32),
        start_period: seconds("start_period"),
    })
}

/// Reservation and limits from `deploy.resources`, or the older `cpus` and `mem_limit`.
fn resources(service: &Mapping, cpu: &mut Option<f64>, cpu_limit: &mut Option<f64>, memory_mb: &mut Option<u64>) {
    let section = |name: &str, key: &str| service.get("deploy")?.get("resources")?.get(name)?.get(key).and_then(text);
    let cpus = |text: Option<String>| text.and_then(|t| t.trim().parse::<f64>().ok()).filter(|c| c.is_finite() && *c > 0.0);
    let memory = |text: Option<String>| text.and_then(|t| parse_memory_mb(&t, 1));
    let reserved = cpus(section("reservations", "cpus"));
    let limit = cpus(section("limits", "cpus")).or(cpus(service.get("cpus").and_then(text)));
    // Reserved CPU is what is billed; a higher limit is room to burst into.
    *cpu = reserved.or(limit);
    *cpu_limit = reserved.and(limit);
    // Memory is reservation and hard limit in one, so the limit is the faithful number.
    *memory_mb = memory(section("limits", "memory"))
        .or(memory(service.get("mem_limit").and_then(text)))
        .or(memory(section("reservations", "memory")));
}

/// A scalar as text, whatever YAML took it for: `8080` and `true` are
/// strings to compose wherever a string is expected.
pub(crate) fn text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// The scalars of a list, or the first scalar of each one-key map in it, as text.
fn strings(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Sequence(items)) => items
            .iter()
            .filter_map(|item| match item {
                // The long form of a volume: `{type: volume, source: data, target: /data}`.
                Value::Mapping(map) => map.get("target").or_else(|| map.get("source")).and_then(text),
                other => text(other),
            })
            .collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_postgres_images_and_their_version() {
        let version = |image| postgres(image).map(|(official, version)| (official, version.unwrap_or_default()));
        assert_eq!(version("postgres"), Some((true, String::new())));
        assert_eq!(version("postgres:16-alpine"), Some((true, "16".into())));
        assert_eq!(version("docker.io/library/postgres:17.2"), Some((true, "17".into())));
        assert_eq!(version("postgres:9.6.24"), Some((true, "9.6".into())));
        assert_eq!(version("postgres:alpine"), Some((true, String::new())));
        assert_eq!(version("postgres:latest@sha256:abc"), Some((true, String::new())));
        assert_eq!(version("postgis/postgis:16-3.4"), Some((false, "16".into())));
        assert_eq!(version("bitnami/postgresql:14.5.0"), Some((false, "14".into())));
        assert_eq!(version("pgvector/pgvector:pg15"), Some((false, "15".into())));
        assert_eq!(version("pgvector/pgvector:0.7.0-pg16"), Some((false, "16".into())));
        assert_eq!(version("timescale/timescaledb:2.14.2-pg15"), Some((false, "15".into())));
        assert_eq!(version("timescale/timescaledb:2.14.2"), Some((false, String::new())), "2 is not a PostgreSQL version");
        assert_eq!(version("registry.local:5000/team/postgres:15"), Some((false, "15".into())));
        assert_eq!(version("ghcr.io/acme/postgres-exporter:1"), None);
        assert_eq!(version("redis:7"), None);
        assert_eq!(redis("redis"), Some(None));
        assert_eq!(redis("redis:7.2-alpine"), Some(Some("7".into())));
        assert_eq!(redis("docker.io/library/redis:6"), Some(Some("6".into())));
        assert_eq!(redis("bitnami/redis:7.4.1-debian-12"), Some(Some("7".into())));
        assert_eq!(redis("redis:alpine"), Some(None));
        assert_eq!(redis("redis/redis-stack:7"), None);
        assert_eq!(redis("ghcr.io/acme/redis:7"), None);
        assert_eq!(redis("valkey/valkey:8"), None);
        assert_eq!(store("ghcr.io/acme/redis:7"), Some(("Redis", 6379)));
        assert_eq!(store("valkey/valkey:8"), Some(("Valkey", 6379)));
        assert_eq!(store("bitnami/mariadb"), Some(("MariaDB", 3306)));
        assert_eq!(store("ghcr.io/acme/redis-proxy"), None);
    }

    #[test]
    fn finds_hostnames_only_where_they_are_addresses() {
        let hosts = vec![("api-v2".to_string(), 1), ("api".to_string(), 0), ("db".to_string(), 2)];
        let found = |value: &str| -> Vec<(String, usize, Option<u16>)> {
            references(value, &hosts).iter().map(|r| (value[r.start..r.end].to_string(), r.target, r.port)).collect()
        };
        assert_eq!(found("http://api:9000/x"), [("api:9000".to_string(), 0, Some(9000))]);
        assert_eq!(found("http://api-v2:9000"), [("api-v2:9000".to_string(), 1, Some(9000))]);
        assert_eq!(found("http://api/x?y=1"), [("api".to_string(), 0, None)]);
        assert_eq!(found("postgres://u:p@db/app"), [("db".to_string(), 2, None)]);
        assert_eq!(found("api:9000,api-v2:9001"), [("api:9000".to_string(), 0, Some(9000)), ("api-v2:9001".to_string(), 1, Some(9001))]);
        assert_eq!(found("db"), [("db".to_string(), 2, None)]);
        // A user called like a service, with digits for a password.
        assert_eq!(found("postgres://db:12345@pg.example.com:5432/db"), []);
        for elsewhere in ["https://api.example.com/", "http://my-api:9000", "http://example.com/api", "the api is nice", "rapid:9000", "api:v2", "dbx"] {
            assert_eq!(found(elsewhere), [], "{elsewhere}");
        }
        let scheme = |value: &str| references(value, &hosts)[0].scheme.map(str::to_string);
        assert_eq!(scheme("jdbc:postgresql://db/app"), Some("postgresql".to_string()));
        assert_eq!(scheme("redis://:pw@api"), Some("redis".to_string()));
        assert_eq!(scheme("api:80"), None);
        assert_eq!(scheme_port(Some("https")), Some(443));
        assert_eq!(scheme_port(Some("gopher")), None);
    }

    #[test]
    fn reads_every_way_to_write_a_port() {
        let ports = |yaml: &str| container_ports(Some(&serde_yaml_ng::from_str(yaml).unwrap()));
        assert_eq!(ports("['8080:80', 9000, '127.0.0.1:5000:5001', '6000-6002:7000-7002', '80/tcp']"), (vec![80, 9000, 5001, 7000], vec![]));
        assert_eq!(ports("[{target: 3000, published: 80, protocol: tcp}, {target: 53, protocol: udp}]"), (vec![3000], vec!["53".to_string()]));
        assert_eq!(ports("['53:53/udp', '${PORT}:80', '${PORT}', '0']"), (vec![80], vec!["53:53/udp".to_string(), "${PORT}".to_string(), "0".to_string()]));
        assert_eq!(container_ports(None), (vec![], vec![]));
    }
}

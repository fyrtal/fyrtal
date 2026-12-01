//! Heroku: a `Procfile` of process types that all run the same build, and
//! optionally `app.json` with add-ons, variables and dyno sizes.

use serde_json::Value;

use crate::draft::{Database, Draft, Engine, Unit, DATABASE_STORAGE};
use crate::util::{is_env_name, sentence_list, shell};
use crate::Input;

/// The port `web` listens on. Heroku picks one at random and passes it as
/// `PORT`; here it is fixed, and passed the same way.
const WEB_PORT: u16 = 8080;

/// What the smallest dynos have. A process that fitted there fits here.
const DEFAULT_DYNO: (f64, u64) = (0.25, 512);

/// Reads a Procfile: one `name: command` per line.
pub(crate) fn parse_procfile(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut processes: Vec<(String, String)> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let entry = line.split_once(':').map(|(name, command)| (name.trim(), command.trim()));
        let Some((name, command)) = entry.filter(|(name, command)| {
            !name.is_empty() && !command.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        }) else {
            return Err(format!("line {} of the Procfile is not `name: command`", index + 1));
        };
        if processes.iter().any(|(known, _)| known == name) {
            return Err(format!("line {} of the Procfile declares {name:?} a second time", index + 1));
        }
        processes.push((name.to_string(), command.to_string()));
    }
    Ok(processes)
}

pub(crate) fn import(input: &Input, d: &mut Draft) -> Result<(), String> {
    let processes = parse_procfile(input.main)?;
    if processes.is_empty() {
        return Err("the Procfile declares no process types".to_string());
    }
    let app: Option<serde_json::Map<String, Value>> = match input.extra.filter(|text| !text.trim().is_empty()) {
        Some(text) => Some(serde_json::from_str(text).map_err(|e| format!("app.json is not a valid JSON object: {e}"))?),
        None => None,
    };
    d.header.push("Imported from a Heroku Procfile. Read the comments and the notes that came with this spec.".to_string());

    let image = match input.image {
        Some(image) => image.to_string(),
        None => {
            d.warn(
                None,
                "Heroku builds your code on every push; Fyrtal only pulls images. Build one image in CI, for example with Cloud Native Buildpacks (`pack build`) or a Dockerfile, push it to a registry and replace the placeholder image in every service and job.",
            );
            d.placeholder_image("app")
        }
    };

    let mut names: Vec<(String, String)> = Vec::new();
    for (process, command) in &processes {
        let is_release = process == "release";
        let name = d.names.claim(process, "process");
        if name != *process {
            d.info(Some(&name), format!("Process type {process:?} is called `{name}` here: names may only have a-z, 0-9 and '-'."));
        }
        let mut unit = Unit::new(&name, &image);
        unit.comments.push(format!("From process type {process:?} of the Procfile."));
        if input.image.is_none() {
            unit.comments.push("FIX: the image is a placeholder. Fyrtal pulls images, it does not build them.".to_string());
        }
        unit.command = shell(command);
        (unit.cpu, unit.memory_mb) = (Some(DEFAULT_DYNO.0), Some(DEFAULT_DYNO.1));
        if is_release {
            unit.before_deploy = true;
            unit.comments.push("Heroku's release phase: runs to the end before every deploy.".to_string());
            d.jobs.push(unit);
        } else {
            if process == "clock" {
                d.info(
                    Some(&name),
                    "A `clock` process usually only keeps time to start tasks. It stays a service here; consider replacing it with jobs that have `run: schedule` and a `schedule` of five cron fields in UTC.",
                );
            }
            if process == "web" {
                unit.port = Some(WEB_PORT);
                unit.public = true;
                unit.set_env("PORT", &WEB_PORT.to_string());
                unit.comments.push(format!("Heroku passes the port to listen on as PORT. Here it is always {WEB_PORT}."));
            }
            d.services.push(unit);
        }
        names.push((process.clone(), name));
    }
    d.info(
        None,
        format!(
            "Every process gets {} CPU and {}Mi of memory, as on Heroku's smallest dynos, unless app.json says otherwise. Fyrtal bills what is reserved: adjust `resources` to what each one needs.",
            DEFAULT_DYNO.0, DEFAULT_DYNO.1
        ),
    );

    if let Some(app) = &app {
        addons(d, app.get("addons"));
        variables(d, app.get("env"));
        formation(d, app.get("formation"), &names);
        if app.get("scripts").and_then(|s| s.get("postdeploy")).is_some_and(|v| !v.is_null()) {
            d.info(
                None,
                "app.json has a `postdeploy` script, which Heroku runs once when an app is created. Fyrtal has no such step: run it by hand once, or add it as a job with `run: manual`.",
            );
        }
    } else {
        d.info(
            None,
            "No app.json was given, so add-ons and config vars are unknown. If the app uses Heroku Postgres or Heroku Redis, add a database with `engine: postgres` or `engine: redis` and list it under `uses`; tasks of Heroku Scheduler become jobs with `run: schedule`; paste the output of `heroku config` into the secret import.",
        );
    }
    Ok(())
}

/// Heroku Postgres and Heroku Redis become databases every process uses.
/// No other add-on has a counterpart.
fn addons(d: &mut Draft, value: Option<&Value>) {
    let Some(Value::Array(addons)) = value else { return };
    let mut databases: Vec<(String, Engine)> = Vec::new();
    for addon in addons {
        let (plan, alias) = match addon {
            Value::String(plan) => (plan.as_str(), None),
            other => (other.get("plan").and_then(Value::as_str).unwrap_or(""), other.get("as").and_then(Value::as_str)),
        };
        let (service, tier) = plan.split_once(':').unwrap_or((plan, ""));
        let engine = match service {
            "heroku-postgresql" => Engine::Postgres,
            "heroku-redis" => Engine::Redis,
            "rediscloud" | "redistogo" | "upstash-redis" => {
                d.warn(
                    None,
                    format!("The add-on {service} was not carried over. Either keep it and set its address as a secret, or add a database with `engine: redis`, list it under `uses` and read REDIS_URL."),
                );
                continue;
            }
            "memcachier" | "memcachedcloud" => {
                d.warn(
                    None,
                    format!("The add-on {service} was not carried over: Fyrtal has no managed Memcached. Keep it and set its address as a secret, or run the official image as a service, whose data is lost on every restart."),
                );
                continue;
            }
            "scheduler" | "advanced-scheduler" | "cron-to-go" => {
                d.warn(
                    None,
                    format!("The add-on {service} was not carried over, because its tasks are kept by Heroku and are in no file. Write each one by hand as a job with `run: schedule` and a `schedule` of five cron fields in UTC, such as \"0 3 * * *\"."),
                );
                continue;
            }
            "" => continue,
            other => {
                d.warn(
                    None,
                    format!("The add-on {other} has no counterpart on Fyrtal. Sign up with its provider directly and set the variables it gave you as secrets."),
                );
                continue;
            }
        };
        // The first of each engine gets the usual name, a further one the name Heroku attached it as.
        let first = !databases.iter().any(|(_, known)| *known == engine);
        let usual = if engine == Engine::Postgres { "main" } else { "cache" };
        let name = d.names.claim(alias.filter(|_| !first).unwrap_or(usual), "db");
        let mut db = Database::new(&name, engine);
        db.comments.push(format!("From the add-on {plan}. Set `storage` to the size your data needs."));
        // What the plans of that name include.
        db.storage = match (engine, tier) {
            (Engine::Postgres, "essential-1" | "basic" | "hobby-basic") => "10Gi",
            (Engine::Postgres, "essential-2") => "32Gi",
            _ => DATABASE_STORAGE,
        }
        .to_string();
        d.databases.push(db);
        match engine {
            Engine::Postgres => d.info(
                Some(&name),
                "Heroku Postgres became a managed database that every process uses. Fyrtal sets DATABASE_URL itself. Move existing data with pg_dump and pg_restore.",
            ),
            Engine::Redis => d.info(
                Some(&name),
                "Heroku Redis became a managed Redis that every process uses. Fyrtal sets REDIS_URL itself, as a plain redis:// address on localhost: there is no REDIS_TLS_URL and no rediss://, so remove TLS settings from the Redis client. Existing data is not moved.",
            ),
        }
        databases.push((name, engine));
    }
    for unit in d.services.iter_mut().chain(d.jobs.iter_mut()) {
        for (database, _) in &databases {
            unit.use_target(database, None);
        }
    }
    for engine in [Engine::Postgres, Engine::Redis] {
        if databases.iter().filter(|(_, known)| *known == engine).count() > 1 {
            d.warn(
                None,
                format!(
                    "app.json attaches more than one {} database, so Fyrtal does not set {}. Read each address from the variable named after the database, such as MAIN_URL.",
                    engine.product(),
                    engine.url_var()
                ),
            );
        }
    }
}

/// Config vars become secrets: on Heroku they are one set, kept out of the code, for all processes.
fn variables(d: &mut Draft, value: Option<&Value>) {
    let Some(Value::Object(env)) = value else { return };
    let mut invalid: Vec<String> = Vec::new();
    for (name, entry) in env {
        if !is_env_name(name) {
            invalid.push(format!("{name:?}"));
            continue;
        }
        if name == "PORT" {
            d.info(None, format!("PORT from app.json was dropped: `web` always gets PORT={WEB_PORT}."));
            continue;
        }
        let provided = [Engine::Postgres, Engine::Redis].into_iter().find(|e| e.url_var() == name).filter(|e| d.databases.iter().any(|db| db.engine == *e));
        if provided.is_some() {
            d.info(None, format!("{name} from app.json was dropped: Fyrtal sets it for every service that uses the database."));
            continue;
        }
        if name == "REDIS_TLS_URL" && d.databases.iter().any(|db| db.engine == Engine::Redis) {
            d.info(None, "REDIS_TLS_URL from app.json was dropped: Fyrtal's Redis is reached without TLS on localhost, through REDIS_URL.");
            continue;
        }
        let scalar = |v: &Value| match v {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        };
        let (value, from) = match entry {
            Value::Object(detail) if detail.get("generator").is_some() => (None, "app.json env (generated by Heroku; make up a value of your own)"),
            Value::Object(detail) => (detail.get("value").and_then(scalar), "app.json env"),
            other => (scalar(other), "app.json env"),
        };
        d.secret(name, value, from, None);
    }
    if !invalid.is_empty() {
        d.warn(None, format!("These variables of app.json were dropped because their names are not valid variable names: {}.", sentence_list(&invalid)));
    }
}

/// Dyno counts and sizes become replicas and reservations.
fn formation(d: &mut Draft, value: Option<&Value>, names: &[(String, String)]) {
    let Some(Value::Object(formation)) = value else { return };
    for (process, entry) in formation {
        let Some((_, name)) = names.iter().find(|(known, _)| known == process) else {
            d.info(None, format!("app.json sizes a process type {process:?} that the Procfile does not declare. It was ignored."));
            continue;
        };
        let size = entry.get("size").and_then(Value::as_str).map(dyno);
        let quantity = entry.get("quantity").and_then(Value::as_u64);
        let mut notes: Vec<(bool, String)> = Vec::new();
        if let Some(unit) = d.services.iter_mut().chain(d.jobs.iter_mut()).find(|u| u.name == *name) {
            match size {
                Some(Some((cpu, memory))) => (unit.cpu, unit.memory_mb) = (Some(cpu), Some(memory)),
                Some(None) => notes.push((false, "Its dyno size in app.json is not one this import knows. It got the smallest size: set `resources` yourself.".to_string())),
                None => {}
            }
            match quantity {
                Some(0) => notes.push((false, "app.json runs it zero times. A Fyrtal service runs at least once: remove it from the spec if you do not want it.".to_string())),
                Some(n) => unit.replicas = n.min(u64::from(u32::MAX)) as u32,
                None => {}
            }
        }
        for (_, text) in notes {
            d.info(Some(name), text);
        }
    }
}

/// CPU and memory in MiB that come closest to a dyno size.
fn dyno(size: &str) -> Option<(f64, u64)> {
    Some(match size.to_ascii_lowercase().replace('_', "-").as_str() {
        "eco" | "basic" | "free" | "hobby" | "standard-1x" | "1x" => DEFAULT_DYNO,
        "standard-2x" | "2x" => (0.5, 1024),
        "performance-m" => (2.0, 2560),
        "performance-l" => (8.0, 14 * 1024),
        "performance-l-ram" => (4.0, 30 * 1024),
        "performance-xl" => (8.0, 62 * 1024),
        "performance-2xl" => (16.0, 126 * 1024),
        _ => return None,
    })
}

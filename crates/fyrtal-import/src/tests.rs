//! Whole imports, checked on the spec as the platform's own parser reads it.

use fyrtal_spec::app::{Application, Engine, JobRun, Service};

use crate::*;

/// Imports and holds the result to what every import must keep: the spec
/// parses, and no value of a secret shows up in the spec or in a note.
fn run(source: Source, main: &str, extra: Option<&str>, image: Option<&str>) -> (Imported, Application) {
    let input = Input { project: "shop", zone: "dev-1", source, main, extra, image };
    let out = import(&input).unwrap_or_else(|e| panic!("import failed: {e}"));
    let app = Application::parse(&out.spec).unwrap_or_else(|e| panic!("{e}\n{}", out.spec));
    assert_eq!((app.name(), app.spec.zone.as_str()), ("shop", "dev-1"));
    assert_eq!(app.spec.secrets, out.secrets.iter().map(|s| s.name.clone()).collect::<Vec<_>>(), "hints and spec.secrets agree");
    for value in out.secrets.iter().filter_map(|s| s.value.as_deref()).filter(|v| v.len() >= 6) {
        assert!(!out.spec.contains(value), "a secret's value is in the spec:\n{}", out.spec);
        assert!(out.notes.iter().all(|n| !n.text.contains(value)), "a secret's value is in a note");
    }
    for note in &out.notes {
        let about = note.about.as_deref();
        let known = |name: &str| app.spec.services.contains_key(name) || app.spec.jobs.contains_key(name) || app.spec.databases.contains_key(name);
        assert!(about.is_none_or(known), "note about something that is not in the spec: {about:?}");
    }
    (out, app)
}

fn compose(main: &str) -> (Imported, Application) {
    run(Source::Compose, main, None, None)
}

fn fails(source: Source, main: &str, extra: Option<&str>) -> String {
    import(&Input { project: "shop", zone: "dev-1", source, main, extra, image: None }).expect_err("should not import")
}

/// Whether a note of that level about that resource contains the words.
fn noted(out: &Imported, level: Level, about: Option<&str>, words: &str) -> bool {
    out.notes.iter().any(|n| n.level == level && n.about.as_deref() == about && n.text.contains(words))
}

fn uses(service: &Service) -> Vec<(&str, Option<u16>)> {
    service.uses.0.iter().map(|u| (u.name.as_str(), u.port)).collect()
}

fn env<'a>(service: &'a Service, name: &str) -> Option<&'a str> {
    service.env.get(name).map(String::as_str)
}

fn hint<'a>(out: &'a Imported, name: &str) -> &'a SecretHint {
    out.secrets.iter().find(|s| s.name == name).unwrap_or_else(|| panic!("no secret {name}"))
}

// ---------------------------------------------------------------- compose

const COMPOSE: &str = r#"
version: "3.9"
x-defaults: &defaults
  restart: unless-stopped
  networks: [backend]
services:
  web:
    <<: *defaults
    build: ./web
    container_name: shop_web
    ports:
      - "80:3000"
    environment:
      API_URL: http://api:9000/v1
      NODE_ENV: production
      SESSION_SECRET: s3ss10n-value
    depends_on:
      - api
  api:
    <<: *defaults
    image: ghcr.io/acme/api:1.4
    command: ["./api", "--listen", ":9000"]
    expose:
      - "9000"
    environment:
      - DATABASE_URL=postgres://shop:pgpassw0rd@db:5432/shop
      - REDIS_URL=redis://redis:6379/0
      - STRIPE_API_KEY
      - FEATURE_FLAGS=yes
    depends_on:
      db:
        condition: service_healthy
      redis:
        condition: service_started
    healthcheck:
      test: ["CMD", "wget", "-qO-", "http://localhost:9000/healthz"]
      interval: 30s
      timeout: 5s
      retries: 5
      start_period: 1m
    deploy:
      replicas: 2
      resources:
        limits:
          cpus: "1.0"
          memory: 512M
        reservations:
          cpus: "0.5"
  worker:
    image: ghcr.io/acme/api:1.4
    command: ./api work --queue default
    environment:
      DATABASE_URL: postgres://shop:pgpassw0rd@db:5432/shop
      REDIS_URL: redis://redis:6379/1
    volumes:
      - uploads:/data/uploads
    env_file: .env
  db:
    image: postgres:16-alpine
    environment:
      POSTGRES_USER: shop
      POSTGRES_PASSWORD: pgpassw0rd
      POSTGRES_DB: shop
    volumes:
      - pgdata:/var/lib/postgresql/data
    ports:
      - "5432:5432"
  redis:
    image: redis:7
    volumes:
      - redisdata:/data
volumes:
  pgdata:
  redisdata:
  uploads:
networks:
  backend:
"#;

#[test]
fn compose_shop_with_web_api_worker_postgres_and_redis() {
    let (out, app) = compose(COMPOSE);
    let s = &app.spec;
    assert_eq!(s.services.keys().collect::<Vec<_>>(), ["api", "web", "worker"]);
    assert!(s.jobs.is_empty());

    let web = &s.services["web"];
    assert_eq!(web.image, "registry.example.com/shop/web:latest");
    assert_eq!((web.port, web.public, web.replicas), (Some(3000), true, 1));
    assert_eq!(uses(web), [("api", Some(9000))]);
    assert_eq!(env(web, "API_URL"), Some("http://localhost:9000/v1"));
    assert_eq!(env(web, "NODE_ENV"), Some("production"));
    assert_eq!(env(web, "SESSION_SECRET"), None);
    assert!(web.command.is_empty());
    assert_eq!(web.resources, fyrtal_spec::app::Resources::default());

    let api = &s.services["api"];
    assert_eq!(api.image, "ghcr.io/acme/api:1.4");
    assert_eq!(api.command, ["./api", "--listen", ":9000"]);
    assert_eq!((api.port, api.public, api.replicas), (Some(9000), false, 2));
    assert_eq!((api.resources.cpu, api.resources.memory.as_str(), api.resources.cpu_limit), (0.5, "512Mi", Some(1.0)));
    let health = api.health.as_ref().unwrap();
    assert_eq!(health.command.as_deref().unwrap(), ["wget", "-qO-", "http://localhost:9000/healthz"]);
    assert_eq!((health.interval_seconds, health.timeout_seconds, health.retries, health.start_period_seconds), (Some(30), Some(5), Some(5), Some(60)));
    // Both addresses come from Fyrtal now, so no port has to be pinned.
    assert_eq!(uses(api), [("db", None), ("redis", None)]);
    assert_eq!(env(api, "REDIS_URL"), None, "Fyrtal provides it");
    assert_eq!(env(api, "FEATURE_FLAGS"), Some("yes"));
    assert_eq!(env(api, "DATABASE_URL"), None, "Fyrtal provides it");

    let worker = &s.services["worker"];
    assert_eq!(worker.command, ["sh", "-c", "./api work --queue default"]);
    assert_eq!(worker.port, None);
    assert_eq!(uses(worker), [("db", None), ("redis", None)]);
    assert!(worker.env.is_empty());

    let redis = &s.databases["redis"];
    assert_eq!((redis.engine, redis.version.as_deref(), redis.storage.as_str()), (Engine::Redis, Some("7"), "1Gi"));

    let db = &s.databases["db"];
    assert_eq!((db.engine, db.version.as_deref(), db.storage.as_str()), (Engine::Postgres, Some("16"), "1Gi"));
    assert_eq!((db.resources.cpu, db.resources.memory.as_str()), (0.5, "512Mi"));

    assert_eq!(hint(&out, "SESSION_SECRET").value.as_deref(), Some("s3ss10n-value"));
    assert_eq!(hint(&out, "SESSION_SECRET").from, "services.web.environment");
    assert_eq!(hint(&out, "STRIPE_API_KEY").value, None);
    assert_eq!(out.secrets.len(), 2);
    assert!(!out.spec.contains("pgpassw0rd") && out.notes.iter().all(|n| !n.text.contains("pgpassw0rd")));

    assert!(noted(&out, Level::Warning, Some("web"), "does not build images"));
    assert!(noted(&out, Level::Info, Some("web"), "made public"));
    assert!(noted(&out, Level::Warning, Some("worker"), "uploads:/data/uploads"));
    assert!(noted(&out, Level::Warning, Some("worker"), "env_file"));
    assert!(noted(&out, Level::Info, Some("redis"), "became a managed Redis"));
    assert!(noted(&out, Level::Info, Some("worker"), "REDIS_URL pointed at `redis`"));
    assert!(!out.notes.iter().any(|n| n.level == Level::Warning && n.about.as_deref() == Some("redis")));
    assert!(noted(&out, Level::Info, Some("db"), "POSTGRES_*"));
    assert!(noted(&out, Level::Info, Some("api"), "DATABASE_URL pointed at `db`"));
    assert!(noted(&out, Level::Warning, None, "smallest reservation"));
    assert!(!out.notes.iter().any(|n| n.text.contains("restart") && n.text.contains("not carried over")), "restart and networks are dropped silently");

    // The text is for people: comments say where things came from, defaults are left out.
    assert!(out.spec.starts_with("# Imported from a Docker Compose file."));
    assert!(out.spec.contains("      # From compose service \"web\".\n"));
    assert!(out.spec.contains("      # FIX: the image is a placeholder."));
    assert!(out.spec.contains("        FEATURE_FLAGS: \"yes\"\n"));
    assert!(out.spec.contains("      version: \"16\"\n"));
    assert!(out.spec.contains("      uses: [db, redis]\n") && out.spec.contains("      engine: redis\n      version: \"7\"\n      storage: 1Gi\n"));
    assert!(out.spec.contains("  secrets: [SESSION_SECRET, STRIPE_API_KEY]\n"));
    assert!(!out.spec.contains("replicas: 1\n") && !out.spec.contains("public: false") && !out.spec.contains("environment:"));
}

#[test]
fn compose_fields_in_their_other_forms() {
    let (out, app) = compose(
        r#"
services:
  app:
    image: nginx:1.27
    entrypoint: /docker-entrypoint.sh --verbose
    command: nginx -g 'daemon off;'
    ports:
      - target: 8080
        published: 80
        protocol: tcp
      - "127.0.0.1:9090:9090"
      - "53:53/udp"
      - 7000-7005:7000-7005
    environment:
      DEBUG: true
      WORKERS: 4
      RATIO: "1.10"
      EMPTY: ""
      MOTTO: "a: b #c"
      QUOTES: 'say "hi" \ bye'
      NOTHING:
      "bad name": x
    scale: 3
    cpus: 0.75
    mem_limit: 1g
    working_dir: /srv
    user: "1000"
    labels:
      team: shop
"#,
    );
    let service = &app.spec.services["app"];
    assert_eq!(service.command, ["/docker-entrypoint.sh", "--verbose", "nginx", "-g", "daemon off;"]);
    assert_eq!((service.port, service.public, service.replicas), (Some(8080), true, 3));
    assert_eq!((service.resources.cpu, service.resources.memory.as_str(), service.resources.cpu_limit), (0.75, "1Gi", None));
    for (name, value) in [("DEBUG", "true"), ("WORKERS", "4"), ("RATIO", "1.10"), ("EMPTY", ""), ("MOTTO", "a: b #c"), ("QUOTES", "say \"hi\" \\ bye")] {
        assert_eq!(env(service, name), Some(value), "{name}");
    }
    assert_eq!(service.env.len(), 6);
    assert_eq!(hint(&out, "NOTHING").value, None);
    assert!(noted(&out, Level::Info, Some("app"), "`NOTHING` has no value"));
    assert!(noted(&out, Level::Warning, Some("app"), "\"bad name\""));
    assert!(noted(&out, Level::Warning, Some("app"), "8080 is kept; not reachable any more: 9090 and 7000."));
    assert!(noted(&out, Level::Warning, Some("app"), "53:53/udp"));
    assert!(noted(&out, Level::Warning, Some("app"), "entrypoint"));
    assert!(noted(&out, Level::Info, Some("app"), "not carried over: working_dir and user."));
    assert!(!noted(&out, Level::Warning, None, "smallest reservation"), "it has limits");
}

#[test]
fn compose_names_are_made_valid_and_references_follow() {
    let (out, app) = compose(
        r#"
services:
  Web_App:
    image: acme/web
    ports: ["8080"]
    environment:
      BACKEND: http://My.API:8000/
      FALLBACK: http://legacy_api:8000/
    depends_on: [My.API, 2nd]
  My.API:
    image: acme/api
    container_name: legacy_api
    expose: [8000]
  web-app:
    image: acme/other
  2nd:
    image: acme/second
    expose: [1234]
"#,
    );
    assert_eq!(app.spec.services.keys().collect::<Vec<_>>(), ["my-api", "service-2nd", "web-app", "web-app-2"]);
    let web = &app.spec.services["web-app"];
    assert_eq!(web.image, "acme/web");
    assert_eq!(uses(web), [("my-api", Some(8000)), ("service-2nd", Some(1234))]);
    assert_eq!(env(web, "BACKEND"), Some("http://localhost:8000/"));
    assert_eq!(env(web, "FALLBACK"), Some("http://localhost:8000/"), "the container name is a hostname too");
    assert_eq!(app.spec.services["web-app-2"].image, "acme/other");
    assert!(noted(&out, Level::Info, Some("web-app"), "\"Web_App\" is called `web-app`"));
    assert!(noted(&out, Level::Info, Some("my-api"), "\"My.API\" is called `my-api`"));
    assert!(noted(&out, Level::Info, Some("web-app-2"), "\"web-app\" is called `web-app-2`"));
    assert!(noted(&out, Level::Info, Some("service-2nd"), "\"2nd\""));
}

#[test]
fn compose_port_clashes_move_the_dependency_and_the_address_with_it() {
    let (out, app) = compose(
        r#"
services:
  web:
    image: acme/web
    ports: ["3000:3000"]
    environment:
      API_URL: http://api:3000
      AUTH_URL: http://auth:8080/login
      BILLING_URL: http://billing:8080
      BILLING_HOST: billing
      SECOND_PORT: http://auth:8443/
      SELF_URL: http://web:3000/callback
  api: {image: acme/api, expose: [3000]}
  auth: {image: acme/auth, expose: [8080]}
  billing: {image: acme/billing, expose: [8080]}
"#,
    );
    let web = &app.spec.services["web"];
    // api wants web's own port, billing wants the port auth already has.
    assert_eq!(uses(web), [("api", Some(10000)), ("auth", Some(8080)), ("billing", Some(10001))]);
    assert_eq!(env(web, "API_URL"), Some("http://localhost:10000"));
    assert_eq!(env(web, "AUTH_URL"), Some("http://localhost:8080/login"));
    assert_eq!(env(web, "BILLING_URL"), Some("http://localhost:10001"));
    assert_eq!(env(web, "BILLING_HOST"), Some("localhost"));
    assert_eq!(env(web, "SECOND_PORT"), Some("http://localhost:8080/"), "one port per dependency");
    assert_eq!(env(web, "SELF_URL"), Some("http://localhost:3000/callback"));
    assert!(noted(&out, Level::Warning, Some("web"), "`api` is reached on localhost:10000"));
    assert!(noted(&out, Level::Warning, Some("web"), "`billing` is reached on localhost:10001"));
    assert!(noted(&out, Level::Warning, Some("web"), "`SECOND_PORT` addresses `auth` on port 8443, but that service's one port is 8080"));
    assert!(app.spec.services["api"].uses.is_empty());
}

#[test]
fn compose_database_addresses_other_than_database_url_become_secrets_on_localhost() {
    let (out, app) = compose(
        r#"
services:
  app:
    image: acme/app
    environment:
      PG_DSN: postgres://shop:hunter22@pg:5432/shop?sslmode=disable
      DB_HOST: pg
      DB_PORT: 5432
      DB_PASSWORD: hunter22
      MODE: pg
  pg:
    image: postgis/postgis:16-3.4
    deploy:
      resources:
        limits: {cpus: "2", memory: 2G}
"#,
    );
    let service = &app.spec.services["app"];
    assert_eq!(uses(service), [("pg", Some(5432))]);
    assert_eq!(env(service, "DB_HOST"), Some("localhost"));
    assert_eq!(env(service, "DB_PORT"), Some("5432"));
    assert_eq!(env(service, "MODE"), Some("pg"), "not every value that equals a name is a hostname");
    assert_eq!(hint(&out, "PG_DSN").value.as_deref(), Some("postgres://shop:hunter22@localhost:5432/shop?sslmode=disable"));
    assert_eq!(hint(&out, "DB_PASSWORD").value.as_deref(), Some("hunter22"));
    let db = &app.spec.databases["pg"];
    assert_eq!(db.version.as_deref(), Some("16"));
    assert_eq!((db.resources.cpu, db.resources.memory.as_str()), (2.0, "2Gi"));
    assert!(noted(&out, Level::Warning, Some("pg"), "not the official PostgreSQL image"));
    assert!(noted(&out, Level::Warning, Some("app"), "`PG_DSN` addresses the PostgreSQL database `pg`"));
    assert!(noted(&out, Level::Warning, Some("app"), "PG_URL"));
}

#[test]
fn compose_two_databases_leave_no_database_url() {
    let (out, app) = compose(
        r#"
services:
  app:
    image: acme/app
    expose: [5432]
    environment:
      DATABASE_URL: postgres://u:pw-main-1@main:5432/app
      ANALYTICS_URL: postgresql://u:pw-stats-2@stats:5432/stats
  main: {image: "postgres:17"}
  stats: {image: "postgres"}
"#,
    );
    let service = &app.spec.services["app"];
    // 5432 is the service's own port, so neither database can sit there.
    assert_eq!(uses(service), [("main", Some(10001)), ("stats", Some(10000))]);
    assert_eq!(hint(&out, "ANALYTICS_URL").value.as_deref(), Some("postgresql://u:pw-stats-2@localhost:10000/stats"));
    assert_eq!(out.secrets.len(), 1);
    assert_eq!(app.spec.databases["main"].version.as_deref(), Some("17"));
    assert_eq!(app.spec.databases["stats"].version, None);
    assert!(noted(&out, Level::Warning, Some("app"), "more than one PostgreSQL database, so Fyrtal does not set DATABASE_URL"));
}

#[test]
fn compose_stores_fyrtal_does_not_offer_stay_services_and_stay_private() {
    let (out, app) = compose(
        r#"
services:
  app:
    image: acme/app
    environment:
      MYSQL_HOST: mysql
      SEARCH: http://find:7700/indexes
      QUEUE_URL: amqp://guest:guestpw99@bus
    links: ["search:find", "sidecar"]
    depends_on: [mysql, cache, sidecar, ghost]
  mysql:
    image: mysql:8
    ports: ["3306:3306"]
    volumes: [dbdata:/var/lib/mysql]
  cache:
    image: memcached:alpine
  search:
    image: acme/search
  bus:
    image: acme/bus
  sidecar:
    image: acme/sidecar
"#,
    );
    let s = &app.spec.services;
    assert_eq!((s["mysql"].port, s["mysql"].public), (Some(3306), false));
    assert_eq!(s["cache"].port, Some(11211));
    assert_eq!(s["search"].port, Some(7700), "taken from the address");
    assert_eq!(s["bus"].port, Some(5672), "taken from the scheme");
    assert_eq!(s["sidecar"].port, None);
    assert_eq!(uses(&s["app"]), [("bus", Some(5672)), ("cache", Some(11211)), ("mysql", Some(3306)), ("search", Some(7700))]);
    assert_eq!(env(&s["app"], "MYSQL_HOST"), Some("localhost"));
    assert_eq!(env(&s["app"], "SEARCH"), Some("http://localhost:7700/indexes"));
    assert_eq!(hint(&out, "QUEUE_URL").value.as_deref(), Some("amqp://guest:guestpw99@localhost:5672"));
    assert!(noted(&out, Level::Warning, Some("mysql"), "no managed MySQL"));
    assert!(noted(&out, Level::Info, Some("mysql"), "was not made public"));
    assert!(!noted(&out, Level::Warning, Some("mysql"), "volumes"), "the one warning about its data is enough");
    assert!(noted(&out, Level::Warning, Some("cache"), "no managed Memcached"));
    assert!(noted(&out, Level::Info, Some("search"), "Its port 7700 was taken from the way `app` addresses it"));
    assert!(noted(&out, Level::Info, Some("app"), "no longer depends on `sidecar`"));
}

#[test]
fn compose_build_only_services_take_the_given_image() {
    let main = "services:\n  web:\n    build: .\n    expose: [8000]\n  api:\n    build: {context: ./api}\n    image: ghcr.io/acme/api:3\n";
    let (out, app) = run(Source::Compose, main, None, Some("ghcr.io/acme/web:7"));
    assert_eq!(app.spec.services["web"].image, "ghcr.io/acme/web:7");
    assert_eq!(app.spec.services["api"].image, "ghcr.io/acme/api:3");
    assert_eq!((app.spec.services["web"].port, app.spec.services["web"].public), (Some(8000), false));
    assert!(noted(&out, Level::Info, Some("web"), "The image given for the import is used"));
    assert!(!out.notes.iter().any(|n| n.level == Level::Warning && n.text.contains("build")));

    let (out, app) = compose(main);
    assert_eq!(app.spec.services["web"].image, "registry.example.com/shop/web:latest");
    assert!(noted(&out, Level::Warning, Some("web"), "does not build images"));
    assert!(!noted(&out, Level::Warning, Some("api"), "does not build images"));
}

#[test]
fn compose_health_checks_in_every_form() {
    let (_, app) = compose(
        r#"
services:
  exec: {image: a/a, healthcheck: {test: ["CMD", "pg_isready", "-q"], interval: 1m30s, timeout: 500ms}}
  shell: {image: a/a, healthcheck: {test: ["CMD-SHELL", "curl -f http://localhost/ || exit 1"], retries: 3}}
  line: {image: a/a, healthcheck: {test: "test -f /tmp/ready", start_period: 5s}}
  none: {image: a/a, healthcheck: {test: ["NONE"]}}
  disabled: {image: a/a, healthcheck: {test: ["CMD", "true"], disable: true}}
"#,
    );
    let health = |name: &str| app.spec.services[name].health.clone();
    let exec = health("exec").unwrap();
    assert_eq!(exec.command.unwrap(), ["pg_isready", "-q"]);
    assert_eq!((exec.interval_seconds, exec.timeout_seconds, exec.retries, exec.path), (Some(90), Some(1), None, None));
    let shell = health("shell").unwrap();
    assert_eq!(shell.command.unwrap(), ["sh", "-c", "curl -f http://localhost/ || exit 1"]);
    assert_eq!(shell.retries, Some(3));
    let line = health("line").unwrap();
    assert_eq!(line.command.unwrap(), ["sh", "-c", "test -f /tmp/ready"]);
    assert_eq!(line.start_period_seconds, Some(5));
    assert_eq!(health("none"), None);
    assert_eq!(health("disabled"), None);
}

#[test]
fn compose_service_others_wait_for_becomes_a_job_before_deploy() {
    let (out, app) = compose(
        r#"
services:
  migrate:
    image: acme/app
    command: ["rake", "db:migrate"]
    ports: ["9999:9999"]
    environment:
      DATABASE_URL: postgres://u:pw123456@db/app
    depends_on: [db]
  web:
    image: acme/app
    ports: ["3000:3000"]
    depends_on:
      migrate:
        condition: service_completed_successfully
      db:
        condition: service_healthy
  db:
    image: postgres:17
"#,
    );
    let job = &app.spec.jobs["migrate"];
    assert_eq!(job.run, JobRun::BeforeDeploy);
    assert_eq!(job.command, ["rake", "db:migrate"]);
    assert_eq!(job.uses.names().collect::<Vec<_>>(), ["db"]);
    assert!(job.env.is_empty());
    assert_eq!(app.jobs_before_deploy(), ["migrate"]);
    assert_eq!(app.spec.services.keys().collect::<Vec<_>>(), ["web"]);
    assert_eq!(uses(&app.spec.services["web"]), [("db", None)], "a job is not a dependency to connect to");
    assert!(out.secrets.is_empty());
    assert!(out.spec.contains("      uses: [db]\n") && out.spec.contains("      run: beforeDeploy\n"));
    assert!(noted(&out, Level::Info, Some("migrate"), "runs before every deploy"));
}

#[test]
fn compose_placeholders_and_shell_variables_are_not_values() {
    let (out, app) = compose(
        r#"
services:
  app:
    image: "ghcr.io/acme/app:${TAG}"
    environment:
      API_TOKEN: ${API_TOKEN}
      LOG_LEVEL: ${LOG_LEVEL:-info}
      PASSTHROUGH:
"#,
    );
    let service = &app.spec.services["app"];
    assert_eq!(service.image, "ghcr.io/acme/app:${TAG}");
    assert_eq!(env(service, "LOG_LEVEL"), Some("${LOG_LEVEL:-info}"));
    assert_eq!(hint(&out, "API_TOKEN").value, None);
    assert_eq!(hint(&out, "PASSTHROUGH").value, None);
    assert!(hint(&out, "PASSTHROUGH").from.contains("taken from the shell"));
    assert!(noted(&out, Level::Warning, Some("app"), "Its image contains a ${...} placeholder"));
    assert!(noted(&out, Level::Warning, Some("app"), "`LOG_LEVEL` contains a ${...} placeholder"));
}

#[test]
fn compose_a_secret_is_one_value_for_the_whole_application() {
    let (out, app) = compose(
        r#"
services:
  a:
    image: acme/a
    environment:
      API_KEY: first-value-1
      CACHE_URL: "redis://:pw-abcdef@cache.example.com:6379"
      SMTP_PASS: same-in-both
  b:
    image: acme/b
    environment:
      API_KEY: second-value-2
      CACHE_URL: "redis://cache.example.com:6379"
      SMTP_PASS: same-in-both
"#,
    );
    assert_eq!(app.spec.secrets, ["API_KEY", "CACHE_URL", "SMTP_PASS"]);
    assert_eq!(hint(&out, "API_KEY").value.as_deref(), Some("first-value-1"));
    assert!(app.spec.services["a"].env.is_empty() && app.spec.services["b"].env.is_empty());
    assert!(noted(&out, Level::Warning, Some("b"), "`API_KEY` has one value in services.a.environment and another in services.b.environment"));
    assert!(!out.notes.iter().any(|n| n.text.contains("SMTP_PASS")), "the same value twice is no conflict");
    assert!(noted(&out, Level::Info, Some("b"), "CACHE_URL is a secret of the whole application"));
    assert!(out.notes.iter().all(|n| !n.text.contains("second-value-2")));
}

#[test]
fn compose_things_without_a_counterpart_are_noted() {
    let (out, app) = compose(
        r#"
services:
  app:
    image: acme/app
    profiles: [debug]
    extends: {file: common.yml, service: base}
    secrets: [db_password]
    configs: [app_config]
    volumes:
      - ./config:/etc/app:ro
      - type: volume
        source: data
        target: /var/lib/app
    restart: always
    networks: [internal]
    container_name: app
    deploy:
      replicas: 0
      resources:
        limits: {cpus: "0.05", memory: 64M}
    privileged: true
secrets:
  db_password: {file: ./pw.txt}
configs:
  app_config: {file: ./app.toml}
"#,
    );
    let service = &app.spec.services["app"];
    assert_eq!(service.replicas, 1);
    assert_eq!((service.resources.cpu, service.resources.memory.as_str()), (0.1, "128Mi"));
    assert!(noted(&out, Level::Info, Some("app"), "compose profile"));
    assert!(noted(&out, Level::Warning, Some("app"), "extends another service"));
    assert!(noted(&out, Level::Warning, Some("app"), "compose secrets as files"));
    assert!(noted(&out, Level::Warning, Some("app"), "compose configs as files"));
    assert!(noted(&out, Level::Warning, Some("app"), "./config:/etc/app:ro and /var/lib/app"));
    assert!(noted(&out, Level::Info, Some("app"), "scaled to zero"));
    assert!(noted(&out, Level::Info, Some("app"), "raised to the smallest Fyrtal allows"));
    assert!(noted(&out, Level::Info, Some("app"), "not carried over: privileged."));
}

#[test]
fn compose_input_that_cannot_be_imported_says_why() {
    assert_eq!(fails(Source::Compose, "", None), "the docker-compose.yml is empty");
    assert_eq!(fails(Source::Compose, "  \n\t\n", None), "the docker-compose.yml is empty");
    assert!(fails(Source::Compose, "services: [unclosed", None).starts_with("the compose file is not valid YAML"));
    assert_eq!(fails(Source::Compose, "version: '3'\nvolumes: {}\n", None), "the compose file has no `services:` section");
    assert_eq!(fails(Source::Compose, "services: {}\n", None), "the compose file declares no services");
    assert_eq!(fails(Source::Compose, "services: [web, api]\n", None), "`services:` in the compose file must be a map of services");
    assert_eq!(fails(Source::Compose, "services:\n  web: nginx\n", None), "service \"web\" in the compose file must be a map");
    assert!(fails(Source::Compose, "just some words", None).contains("no `services:` section"));

    let input = Input { project: "shop", zone: "Frankfurt 1", source: Source::Compose, main: COMPOSE, extra: None, image: None };
    assert!(import(&input).unwrap_err().contains("zone \"Frankfurt 1\""));
    let input = Input { zone: "dev-1", image: Some("not an image"), ..input };
    assert!(import(&input).unwrap_err().contains("not a valid image reference"));
}

#[test]
fn a_project_name_is_made_valid_too() {
    let input = Input { project: "Acme Shop_2", zone: "dev-1", source: Source::Compose, main: "services:\n  web:\n    build: .\n", extra: None, image: None };
    let out = import(&input).unwrap();
    let app = Application::parse(&out.spec).unwrap();
    assert_eq!(app.name(), "acme-shop-2");
    assert_eq!(app.spec.services["web"].image, "registry.example.com/acme-shop-2/web:latest");
    assert!(noted(&out, Level::Info, None, "The project is called `acme-shop-2`"));
}

// ----------------------------------------------------------------- heroku

const PROCFILE: &str = "\
# Rails
web: bundle exec puma -C config/puma.rb
worker: bundle exec sidekiq -q default -q mailers
release: bin/rails db:migrate && bin/rails assets:clean
clock_work:   bundle exec clockwork config/clock.rb
";

const APP_JSON: &str = r#"{
  "name": "Acme Shop",
  "stack": "heroku-24",
  "buildpacks": [{"url": "heroku/ruby"}],
  "addons": [
    "heroku-postgresql:essential-1",
    {"plan": "heroku-redis:mini", "as": "REDIS"},
    "scheduler:standard",
    "papertrail"
  ],
  "env": {
    "RAILS_ENV": "production",
    "RAILS_MASTER_KEY": {"description": "Decrypts credentials", "required": true},
    "SECRET_KEY_BASE": {"generator": "secret"},
    "LANG": {"value": "en_US.UTF-8"},
    "WEB_CONCURRENCY": 2,
    "PORT": "5000",
    "DATABASE_URL": "postgres://old:0ldpassw0rd@ec2.example.com/d1",
    "REDIS_URL": {"required": true},
    "REDIS_TLS_URL": "rediss://:0ldredispw@ec2.example.com:6380",
    "bad-name": "x"
  },
  "formation": {
    "web": {"quantity": 2, "size": "standard-2x"},
    "worker": {"quantity": 1, "size": "Performance-M"},
    "clock_work": {"quantity": 0, "size": "private-xyz"},
    "ghost": {"quantity": 1}
  },
  "scripts": {"postdeploy": "bin/rails db:seed"}
}"#;

#[test]
fn heroku_rails_app_with_app_json() {
    let (out, app) = run(Source::Heroku, PROCFILE, Some(APP_JSON), Some("ghcr.io/acme/shop:42"));
    let s = &app.spec;
    assert_eq!(s.services.keys().collect::<Vec<_>>(), ["clock-work", "web", "worker"]);

    let web = &s.services["web"];
    assert_eq!(web.image, "ghcr.io/acme/shop:42");
    assert_eq!(web.command, ["sh", "-c", "bundle exec puma -C config/puma.rb"]);
    assert_eq!((web.port, web.public, web.replicas), (Some(8080), true, 2));
    assert_eq!(web.env.iter().collect::<Vec<_>>(), [(&"PORT".to_string(), &"8080".to_string())]);
    assert_eq!((web.resources.cpu, web.resources.memory.as_str()), (0.5, "1Gi"));
    assert_eq!(uses(web), [("main", None), ("cache", None)]);

    let worker = &s.services["worker"];
    assert_eq!(worker.command, ["sh", "-c", "bundle exec sidekiq -q default -q mailers"]);
    assert_eq!((worker.port, worker.public, worker.replicas), (None, false, 1));
    assert_eq!((worker.resources.cpu, worker.resources.memory.as_str()), (2.0, "2560Mi"));
    assert!(worker.env.is_empty());
    assert_eq!(uses(worker), [("main", None), ("cache", None)]);

    let clock = &s.services["clock-work"];
    assert_eq!(clock.command, ["sh", "-c", "bundle exec clockwork config/clock.rb"]);
    assert_eq!((clock.replicas, clock.resources.cpu, clock.resources.memory.as_str()), (1, 0.25, "512Mi"));

    let release = &s.jobs["release"];
    assert_eq!(release.run, JobRun::BeforeDeploy);
    assert_eq!(release.image, "ghcr.io/acme/shop:42");
    assert_eq!(release.command, ["sh", "-c", "bin/rails db:migrate && bin/rails assets:clean"]);
    assert_eq!(release.uses.names().collect::<Vec<_>>(), ["main", "cache"]);

    let db = &s.databases["main"];
    assert_eq!((db.engine, db.version.as_deref(), db.storage.as_str()), (Engine::Postgres, None, "10Gi"));
    let cache = &s.databases["cache"];
    assert_eq!((cache.engine, cache.version.as_deref(), cache.storage.as_str()), (Engine::Redis, None, "1Gi"));

    assert_eq!(s.secrets, ["RAILS_ENV", "RAILS_MASTER_KEY", "SECRET_KEY_BASE", "LANG", "WEB_CONCURRENCY"]);
    assert_eq!(hint(&out, "RAILS_ENV").value.as_deref(), Some("production"));
    assert_eq!(hint(&out, "RAILS_MASTER_KEY").value, None);
    assert_eq!(hint(&out, "SECRET_KEY_BASE").value, None);
    assert!(hint(&out, "SECRET_KEY_BASE").from.contains("generated by Heroku"));
    assert_eq!(hint(&out, "LANG").value.as_deref(), Some("en_US.UTF-8"));
    assert_eq!(hint(&out, "WEB_CONCURRENCY").value.as_deref(), Some("2"));
    assert!(!out.spec.contains("0ldpassw0rd") && out.notes.iter().all(|n| !n.text.contains("0ldpassw0rd")));

    assert!(noted(&out, Level::Info, Some("main"), "Heroku Postgres became a managed database"));
    assert!(noted(&out, Level::Info, Some("cache"), "Fyrtal sets REDIS_URL itself"));
    assert!(noted(&out, Level::Info, Some("cache"), "no REDIS_TLS_URL and no rediss://"));
    assert!(noted(&out, Level::Info, None, "REDIS_URL from app.json was dropped"));
    assert!(noted(&out, Level::Info, None, "REDIS_TLS_URL from app.json was dropped"));
    assert!(noted(&out, Level::Warning, None, "add-on scheduler") && noted(&out, Level::Warning, None, "`run: schedule`"));
    assert!(!out.notes.iter().any(|n| n.text.contains("no managed Redis") || n.text.contains("no scheduled jobs")));
    assert!(noted(&out, Level::Warning, None, "add-on papertrail has no counterpart"));
    assert!(noted(&out, Level::Info, None, "postdeploy"));
    assert!(noted(&out, Level::Info, None, "PORT from app.json was dropped"));
    assert!(noted(&out, Level::Info, None, "DATABASE_URL from app.json was dropped"));
    assert!(noted(&out, Level::Warning, None, "\"bad-name\""));
    assert!(noted(&out, Level::Info, Some("clock-work"), "\"clock_work\" is called `clock-work`"));
    assert!(noted(&out, Level::Info, Some("clock-work"), "zero times"));
    assert!(noted(&out, Level::Info, Some("clock-work"), "not one this import knows"));
    assert!(noted(&out, Level::Info, None, "\"ghost\""));
    assert!(!out.notes.iter().any(|n| n.text.contains("placeholder")), "an image was given");
    assert!(out.spec.contains("      # From process type \"web\" of the Procfile.\n"));
    assert!(out.spec.contains("  secrets:\n    - RAILS_ENV\n"));
}

#[test]
fn heroku_procfile_alone_gets_a_placeholder_image_and_small_dynos() {
    let (out, app) = run(Source::Heroku, "web: npm start\r\n\r\nworker:node worker.js\r\n", None, None);
    let web = &app.spec.services["web"];
    assert_eq!(web.image, "registry.example.com/shop/app:latest");
    assert_eq!(web.command, ["sh", "-c", "npm start"]);
    assert_eq!((web.port, web.public, env(web, "PORT")), (Some(8080), true, Some("8080")));
    assert_eq!((web.resources.cpu, web.resources.memory.as_str()), (0.25, "512Mi"));
    let worker = &app.spec.services["worker"];
    assert_eq!((worker.image.as_str(), worker.port), ("registry.example.com/shop/app:latest", None));
    assert_eq!(worker.command, ["sh", "-c", "node worker.js"]);
    assert!(app.spec.jobs.is_empty() && app.spec.databases.is_empty() && out.secrets.is_empty());
    assert!(noted(&out, Level::Warning, None, "Fyrtal only pulls images"));
    assert!(noted(&out, Level::Warning, None, "Buildpacks"));
    assert!(noted(&out, Level::Info, None, "No app.json was given"));
    assert!(noted(&out, Level::Info, None, "`engine: redis`"));
    assert!(noted(&out, Level::Info, None, "0.25 CPU and 512Mi"));
    assert!(out.spec.contains("# FIX: the image is a placeholder."));
}

#[test]
fn heroku_databases_get_names_nothing_else_has() {
    let app_json = r#"{"addons": ["heroku-postgresql", {"plan": "heroku-postgresql:standard-0", "as": "ANALYTICS_DB"}], "env": {"DATABASE_URL": {"required": true}}}"#;
    let (out, app) = run(Source::Heroku, "main: ./serve\nrelease: ./migrate\n", Some(app_json), Some("acme/app"));
    assert_eq!(app.spec.databases.keys().collect::<Vec<_>>(), ["analytics-db", "main-2"]);
    assert_eq!(app.spec.databases["main-2"].storage, "1Gi");
    assert_eq!(uses(&app.spec.services["main"]), [("main-2", None), ("analytics-db", None)]);
    assert_eq!(app.spec.jobs["release"].uses.len(), 2);
    assert!(noted(&out, Level::Warning, None, "more than one PostgreSQL database, so Fyrtal does not set DATABASE_URL"));
    assert!(out.secrets.is_empty());
}

#[test]
fn heroku_input_that_cannot_be_imported_says_why() {
    assert_eq!(fails(Source::Heroku, "\n", None), "the Procfile is empty");
    assert_eq!(fails(Source::Heroku, "# only a comment\n", None), "the Procfile declares no process types");
    assert_eq!(fails(Source::Heroku, "web: a\nthis is not a process\n", None), "line 2 of the Procfile is not `name: command`");
    assert_eq!(fails(Source::Heroku, "web:\n", None), "line 1 of the Procfile is not `name: command`");
    assert_eq!(fails(Source::Heroku, "web: a\n\nweb: b\n", None), "line 3 of the Procfile declares \"web\" a second time");
    assert!(fails(Source::Heroku, "web: a\n", Some("{not json")).starts_with("app.json is not a valid JSON object"));
    assert!(fails(Source::Heroku, "web: a\n", Some("[1, 2]")).starts_with("app.json is not a valid JSON object"));
    // An app.json that is there but empty is no app.json.
    let (out, _) = run(Source::Heroku, "web: a\n", Some("  "), Some("acme/app"));
    assert!(noted(&out, Level::Info, None, "No app.json was given"));
}

// -------------------------------------------------------------------- fly

const FLY: &str = r#"
app = "acme-shop"
primary_region = "fra"
kill_signal = "SIGINT"
console_command = "bin/rails console"

[build]
  dockerfile = "Dockerfile"

[deploy]
  release_command = "bin/rails db:migrate"

[env]
  RAILS_ENV = "production"
  PORT = "3000"
  WEB_CONCURRENCY = 2
  SENTRY_API_KEY = "sentry-abc-123"
  CACHE = "redis://default:cachepw77@fly-cache.upstash.io:6379"

[processes]
  web = "bin/rails server -b 0.0.0.0"
  app = "bin/thrust"
  sidekiq_worker = "bundle exec sidekiq -q 'default mailers'"

[http_service]
  internal_port = 3000
  force_https = true
  auto_stop_machines = "stop"
  auto_start_machines = true
  min_machines_running = 0
  processes = ["web"]

  [[http_service.checks]]
    grace_period = "10s"
    interval = "30s"
    method = "GET"
    timeout = "5s"
    path = "/up"

[[vm]]
  memory = "1gb"
  cpu_kind = "shared"
  cpus = 2

[[vm]]
  size = "performance-2x"
  processes = ["sidekiq_worker"]

[mounts]
  source = "data"
  destination = "/data"

[[statics]]
  guest_path = "/rails/public"
  url_prefix = "/"

[metrics]
  port = 9091
  path = "/metrics"

[http_options]
  idle_timeout = 60
"#;

#[test]
fn fly_app_with_processes() {
    let (out, app) = run(Source::Fly, FLY, None, None);
    let s = &app.spec;
    assert_eq!(s.services.keys().collect::<Vec<_>>(), ["app", "sidekiq-worker", "web"]);

    let web = &s.services["web"];
    assert_eq!(web.image, "registry.example.com/shop/app:latest");
    assert_eq!(web.command, ["bin/rails", "server", "-b", "0.0.0.0"]);
    assert_eq!((web.port, web.public, web.replicas), (Some(3000), true, 1));
    let health = web.health.as_ref().unwrap();
    assert_eq!(health.path.as_deref(), Some("/up"));
    assert_eq!((health.interval_seconds, health.timeout_seconds, health.start_period_seconds, health.retries), (Some(30), Some(5), Some(10), None));
    assert_eq!((web.resources.cpu, web.resources.memory.as_str(), web.resources.cpu_limit), (0.5, "1Gi", Some(2.0)));
    assert_eq!(env(web, "RAILS_ENV"), Some("production"));
    assert_eq!(env(web, "PORT"), Some("3000"));
    assert_eq!(env(web, "WEB_CONCURRENCY"), Some("2"));
    assert_eq!(web.env.len(), 3);

    let other = &s.services["app"];
    assert_eq!((other.port, other.public, other.health.clone()), (None, false, None));
    assert_eq!(other.command, ["bin/thrust"]);

    let worker = &s.services["sidekiq-worker"];
    assert_eq!(worker.command, ["bundle", "exec", "sidekiq", "-q", "default mailers"]);
    assert_eq!((worker.port, worker.public), (None, false));
    assert_eq!((worker.resources.cpu, worker.resources.memory.as_str(), worker.resources.cpu_limit), (2.0, "4Gi", None));
    assert_eq!(worker.env, web.env);

    let release = &s.jobs["release"];
    assert_eq!(release.run, JobRun::BeforeDeploy);
    assert_eq!(release.command, ["bin/rails", "db:migrate"]);
    assert_eq!(release.image, web.image);
    assert_eq!((release.resources.cpu, release.resources.memory.as_str()), (0.5, "1Gi"));
    assert_eq!(release.env, web.env);

    assert_eq!(s.secrets, ["SENTRY_API_KEY", "CACHE"]);
    assert_eq!(hint(&out, "SENTRY_API_KEY").value.as_deref(), Some("sentry-abc-123"));
    assert_eq!(hint(&out, "CACHE").from, "fly.toml [env]");

    assert!(noted(&out, Level::Warning, None, "fly.toml names no image"));
    assert!(noted(&out, Level::Warning, None, "The volume mounted at /data was dropped"));
    assert!(noted(&out, Level::Info, None, "primary region \"fra\""));
    assert!(noted(&out, Level::Info, None, "`[[statics]]` was dropped"));
    assert!(noted(&out, Level::Info, None, "`[metrics]` was dropped"));
    assert!(noted(&out, Level::Info, Some("web"), "does not scale to zero"));
    assert!(noted(&out, Level::Info, Some("sidekiq-worker"), "\"sidekiq_worker\" is called `sidekiq-worker`"));
    assert!(noted(&out, Level::Info, None, "not carried over: http_options."));
    assert!(noted(&out, Level::Info, None, "`fly secrets`"));
    assert!(!out.notes.iter().any(|n| n.text.contains("kill_signal") || n.text.contains("console_command")));
    assert!(out.spec.starts_with("# Imported from the fly.toml of \"acme-shop\"."));
    assert!(out.spec.contains("# FIX: fly.toml mounted a volume."));
}

#[test]
fn fly_minimal_app_is_one_public_service() {
    let main = "app = 'hello'\n\n[build]\nimage = 'flyio/hellofly:latest'\n\n[http_service]\ninternal_port = 8080\nmin_machines_running = 3\n\n[vm]\nsize = 'shared-cpu-4x'\n";
    let (out, app) = run(Source::Fly, main, None, Some("ignored/when-the-file:names-one"));
    assert_eq!(app.spec.services.keys().collect::<Vec<_>>(), ["app"]);
    let service = &app.spec.services["app"];
    assert_eq!(service.image, "flyio/hellofly:latest");
    assert!(service.command.is_empty());
    assert_eq!((service.port, service.public, service.replicas), (Some(8080), true, 3));
    assert_eq!((service.resources.cpu, service.resources.memory.as_str(), service.resources.cpu_limit), (1.0, "1Gi", Some(4.0)));
    assert!(service.health.is_none() && service.env.is_empty());
    assert!(app.spec.jobs.is_empty() && out.secrets.is_empty());
    assert!(out.notes.iter().all(|n| n.level == Level::Info), "{:?}", out.notes);
    assert!(!out.notes.iter().any(|n| n.text.contains("scale to zero")));
}

#[test]
fn fly_image_comes_from_the_caller_when_the_file_builds_it() {
    let main = "app = 'hello'\n[build]\n  builder = 'paketobuildpacks/builder:base'\n[deploy]\n  release_command = \"sh -c 'echo \\\"migrating\\\" && ./migrate'\"\n";
    let (out, app) = run(Source::Fly, main, None, Some("ghcr.io/acme/hello:9"));
    let service = &app.spec.services["app"];
    assert_eq!(service.image, "ghcr.io/acme/hello:9");
    assert_eq!((service.port, service.public), (None, false));
    // Fly's own default machine.
    assert_eq!((service.resources.cpu, service.resources.memory.as_str(), service.resources.cpu_limit), (0.25, "256Mi", Some(1.0)));
    assert_eq!(app.spec.jobs["release"].command, ["sh", "-c", "echo \"migrating\" && ./migrate"]);
    assert_eq!(app.spec.jobs["release"].image, "ghcr.io/acme/hello:9");
    assert!(!out.notes.iter().any(|n| n.level == Level::Warning));
}

#[test]
fn fly_services_sections_give_the_port_and_say_what_cannot_be_public() {
    let main = r#"
app = "thing"
[build]
  image = "ghcr.io/acme/thing:2"

[processes]
  api = "./thing serve"
  cache = "./thing cache"
  dns = "./thing dns"

[[services]]
  internal_port = 8080
  protocol = "tcp"
  processes = ["api"]
  min_machines_running = 2
  auto_stop_machines = true
  [[services.ports]]
    port = 80
    handlers = ["http"]
  [[services.ports]]
    port = 443
    handlers = ["tls", "http"]
  [[services.http_checks]]
    interval = 10000
    timeout = 1500
    path = "/healthz"
  [[services.tcp_checks]]
    interval = "15s"

[[services]]
  internal_port = 5000
  protocol = "tcp"
  processes = ["api"]
  [[services.ports]]
    port = 5000

[[services]]
  internal_port = 6379
  protocol = "tcp"
  processes = ["cache"]
  [[services.ports]]
    port = 6379

[[services]]
  internal_port = 53
  protocol = "udp"
  processes = ["dns"]
  [[services.ports]]
    port = 53

[checks.alive]
  type = "tcp"
  port = 8080
"#;
    let (out, app) = run(Source::Fly, main, None, None);
    let api = &app.spec.services["api"];
    assert_eq!(api.command, ["./thing", "serve"]);
    assert_eq!((api.port, api.public, api.replicas), (Some(8080), true, 2));
    let health = api.health.as_ref().unwrap();
    assert_eq!((health.path.as_deref(), health.interval_seconds, health.timeout_seconds), (Some("/healthz"), Some(10), Some(2)));
    let cache = &app.spec.services["cache"];
    assert_eq!((cache.port, cache.public), (Some(6379), false));
    let dns = &app.spec.services["dns"];
    assert_eq!((dns.port, dns.public), (None, false));
    assert!(noted(&out, Level::Warning, Some("api"), "8080 is kept; 5000 is not reachable"));
    assert!(noted(&out, Level::Warning, Some("cache"), "plain TCP"));
    assert!(noted(&out, Level::Warning, Some("dns"), "without a TCP `internal_port`"));
    assert!(noted(&out, Level::Info, None, "`[checks]` was not carried over"));
    assert!(!out.notes.iter().any(|n| n.text.contains("names no image")));
}

#[test]
fn fly_top_level_http_check_and_machine_sizes() {
    let main = r#"
app = "sized"
[build]
  image = "acme/sized"
[experimental]
  cmd = ["./run"]
[env]
  FLAG = true
  "odd name" = "x"
[[services]]
  internal_port = 4000
  [[services.ports]]
    port = 443
[checks.web]
  type = "http"
  path = "/ready"
  interval = "1m"
[[vm]]
  size = "performance-1x"
  memory_mb = 3072
[[vm]]
  size = "gigantic"
"#;
    let (out, app) = run(Source::Fly, main, None, None);
    let service = &app.spec.services["app"];
    assert_eq!((service.port, service.public), (Some(4000), true));
    assert_eq!(service.health.as_ref().unwrap().path.as_deref(), Some("/ready"));
    assert_eq!(service.health.as_ref().unwrap().interval_seconds, Some(60));
    assert_eq!((service.resources.cpu, service.resources.memory.as_str(), service.resources.cpu_limit), (1.0, "3Gi", None));
    assert_eq!(env(service, "FLAG"), Some("true"));
    assert!(noted(&out, Level::Warning, None, "\"odd name\""));
    assert!(noted(&out, Level::Info, None, "`[experimental]` was dropped"));
    assert!(noted(&out, Level::Info, None, "machine size in `[[vm]]` is not one this import knows"));
}

#[test]
fn fly_input_that_cannot_be_imported_says_why() {
    assert_eq!(fails(Source::Fly, " ", None), "the fly.toml is empty");
    assert!(fails(Source::Fly, "app = \n[build", None).starts_with("fly.toml is not valid TOML"));
    assert!(fails(Source::Fly, "[package]\nname = \"not-fly\"\n", None).contains("does not look like a fly.toml"));
}

// ------------------------------------------------------------ all sources

#[test]
fn detects_the_format_from_the_text() {
    assert_eq!(detect(COMPOSE), Some(Source::Compose));
    assert_eq!(detect("services:\n  web:\n    image: nginx\n"), Some(Source::Compose));
    assert_eq!(detect(PROCFILE), Some(Source::Heroku));
    assert_eq!(detect("web: gunicorn app:app\n"), Some(Source::Heroku));
    assert_eq!(detect(FLY), Some(Source::Fly));
    assert_eq!(detect("app = \"x\"\n"), Some(Source::Fly));
    // A Procfile that happens to have a process called `services`.
    assert_eq!(detect("services: ./run-all\nweb: ./web\n"), Some(Source::Heroku));
    assert_eq!(detect(""), None);
    assert_eq!(detect("   \n"), None);
    assert_eq!(detect("Hello, I would like to migrate my app."), None);
    assert_eq!(detect("[package]\nname = \"some-crate\"\n"), None);
    assert_eq!(detect(APP_JSON), None);
    // What is detected can be imported as that.
    for main in [COMPOSE, PROCFILE, FLY] {
        let source = detect(main).unwrap();
        run(source, main, None, None);
    }
}

#[test]
fn results_serialize_for_an_http_answer() {
    let (out, _) = compose(COMPOSE);
    let json = serde_json::to_value(&out).unwrap();
    assert!(json["spec"].as_str().unwrap().starts_with("# Imported"));
    assert_eq!(json["secrets"][0], serde_json::json!({"name": "SESSION_SECRET", "value": "s3ss10n-value", "from": "services.web.environment"}));
    assert_eq!(json["secrets"][1]["value"], serde_json::Value::Null);
    let levels: Vec<&str> = json["notes"].as_array().unwrap().iter().map(|n| n["level"].as_str().unwrap()).collect();
    assert!(levels.contains(&"info") && levels.contains(&"warning") && levels.iter().all(|l| ["info", "warning"].contains(l)));
    assert!(json["notes"].as_array().unwrap().iter().any(|n| n["about"] == "web") && json["notes"].as_array().unwrap().iter().any(|n| n["about"].is_null()));
    assert_eq!(serde_json::to_value([Source::Compose, Source::Heroku, Source::Fly, Source::Kubernetes]).unwrap(), serde_json::json!(["compose", "heroku", "fly", "kubernetes"]));
    assert_eq!(serde_json::from_str::<Source>("\"fly\"").unwrap(), Source::Fly);
}

#[test]
fn text_that_yaml_could_misread_comes_back_unchanged() {
    let nasty = ["yes", "1.10", "a: b", "x #y", "", " padded ", "it's \"quoted\"", "back\\slash", "tab\there", "{braces}", "[brackets]", "*star", "100%", "@home", "null", "~", "0x10", "ünïcödé"];
    let mut main = String::from("services:\n  app:\n    image: acme/app\n    command:\n");
    for value in nasty {
        main.push_str(&format!("      - {}\n", serde_json::to_string(value).unwrap()));
    }
    main.push_str("      - \"line one\\nline two\\n\"\n    environment:\n");
    for (at, value) in nasty.iter().enumerate() {
        main.push_str(&format!("      V{at}: {}\n", serde_json::to_string(value).unwrap()));
    }
    let (_, app) = compose(&main);
    let service = &app.spec.services["app"];
    assert_eq!(service.command[..nasty.len()], nasty);
    assert_eq!(service.command[nasty.len()], "line one\nline two\n");
    for (at, value) in nasty.iter().enumerate() {
        assert_eq!(env(service, &format!("V{at}")), Some(*value));
    }
}

#[test]
fn text_outside_ascii_is_handled_like_any_other() {
    let main = "services:\n  wëb:\n    image: acme/wëb\n    container_name: ünï\n    environment:\n      GREETING: \"grüß dich, ünï:80 → http://äpi:9000/ü\"\n      TÖKEN: x\n  äpi:\n    image: acme/api\n  日本:\n    image: acme/third\n";
    let (out, app) = compose(main);
    assert_eq!(app.spec.services.keys().collect::<Vec<_>>(), ["pi", "service", "w-b"]);
    let web = &app.spec.services["w-b"];
    assert_eq!(web.image, "acme/wëb");
    assert_eq!(env(web, "GREETING"), Some("grüß dich, localhost:80 → http://localhost:9000/ü"));
    assert_eq!(uses(web), [("pi", Some(9000))]);
    assert!(noted(&out, Level::Warning, Some("w-b"), "\"TÖKEN\""));
    assert_eq!(parse_env("NAME=\"grüß → dich\"\nOTHER='日本'\n").unwrap()[1].1, "日本");
    assert!(parse_env("TÖKEN=x\n").unwrap_err().starts_with("line 1:"));
    assert_eq!(detect("wëb: ./run\n"), None);
}

#[test]
fn compose_official_redis_becomes_a_managed_database() {
    let (out, app) = compose(
        r#"
services:
  app:
    image: acme/app
    environment:
      REDIS_URL: redis://:0ldredispw@cache:6379/0
      SIDEKIQ_REDIS: redis://cache:6379/1
      REDIS_HOST: cache
      REDIS_PORT: 6379
      SESSIONS_URL: redis://sessions:6379
      KV_URL: redis://kv:6379
      OWN_URL: redis://custom:6379
    depends_on: [cache, sessions]
  cache:
    image: bitnami/redis:7.2.4
    command: redis-server --requirepass 0ldredispw --appendonly yes
    ports: ["6379:6379"]
    volumes: [redisdata:/data]
    deploy:
      resources:
        limits: {memory: 256M}
  sessions:
    image: docker.io/library/redis
  kv:
    image: valkey/valkey:8
  custom:
    image: ghcr.io/acme/redis:7
"#,
    );
    let s = &app.spec;
    assert_eq!(s.databases.keys().collect::<Vec<_>>(), ["cache", "sessions"]);
    let cache = &s.databases["cache"];
    assert_eq!((cache.engine, cache.version.as_deref(), cache.storage.as_str(), cache.resources.memory.as_str()), (Engine::Redis, Some("7"), "1Gi", "256Mi"));
    assert_eq!((s.databases["sessions"].engine, s.databases["sessions"].version.clone()), (Engine::Redis, None));
    assert_eq!(s.services.keys().collect::<Vec<_>>(), ["app", "custom", "kv"]);
    assert_eq!((s.services["kv"].port, s.services["custom"].port), (Some(6379), Some(6379)));

    let service = &s.services["app"];
    // Four things want 6379: the first address keeps it, the rest move.
    assert_eq!(uses(service), [("cache", Some(6379)), ("custom", Some(10002)), ("kv", Some(10001)), ("sessions", Some(10000))]);
    assert_eq!(env(service, "REDIS_URL"), None, "Fyrtal provides it");
    assert_eq!(env(service, "REDIS_HOST"), Some("localhost"));
    assert_eq!(env(service, "REDIS_PORT"), Some("6379"));
    assert_eq!(env(service, "KV_URL"), Some("redis://localhost:10001"));
    assert_eq!(env(service, "OWN_URL"), Some("redis://localhost:10002"));
    assert_eq!(hint(&out, "SIDEKIQ_REDIS").value.as_deref(), Some("redis://localhost:6379/1"));
    assert_eq!(hint(&out, "SESSIONS_URL").value.as_deref(), Some("redis://localhost:10000"));
    assert_eq!(s.secrets, ["SIDEKIQ_REDIS", "SESSIONS_URL"]);
    assert!(!out.spec.contains("0ldredispw") && out.notes.iter().all(|n| !n.text.contains("0ldredispw")));

    assert!(noted(&out, Level::Info, Some("cache"), "became a managed Redis"));
    assert!(noted(&out, Level::Info, Some("cache"), "requirepass"));
    assert!(noted(&out, Level::Info, Some("app"), "REDIS_URL pointed at `cache` and was dropped"));
    assert!(noted(&out, Level::Warning, Some("app"), "`SIDEKIQ_REDIS` addresses the Redis database `cache`"));
    assert!(noted(&out, Level::Warning, Some("app"), "`REDIS_HOST` addresses the Redis database `cache`"));
    assert!(noted(&out, Level::Warning, Some("app"), "REDIS_URL or CACHE_URL"));
    assert!(noted(&out, Level::Warning, Some("app"), "more than one Redis database, so Fyrtal does not set REDIS_URL"));
    assert!(noted(&out, Level::Warning, Some("kv"), "no managed Valkey"));
    assert!(noted(&out, Level::Warning, Some("custom"), "not one of the official Redis images"));
    assert!(!out.notes.iter().any(|n| n.text.contains("no managed Redis")));
    assert!(!out.notes.iter().any(|n| n.level == Level::Warning && ["cache", "sessions"].contains(&n.about.as_deref().unwrap_or(""))));
}

#[test]
fn heroku_redis_scheduler_and_clock() {
    let app_json = r#"{"addons": ["heroku-redis", {"plan": "heroku-redis:premium-0", "as": "SIDEKIQ"}, "rediscloud:30", "memcachier:dev", "scheduler"], "env": {"REDIS_URL": "redis://h:0ldherokupw@ec2.example.com:6379"}}"#;
    let (out, app) = run(Source::Heroku, "web: ./web\nclock: ./clock\ncache: ./warm\n", Some(app_json), Some("acme/app"));
    assert_eq!(app.spec.databases.keys().collect::<Vec<_>>(), ["cache-2", "sidekiq"]);
    assert!(app.spec.databases.values().all(|db| db.engine == Engine::Redis && db.storage == "1Gi"));
    assert_eq!(app.spec.services.keys().collect::<Vec<_>>(), ["cache", "clock", "web"]);
    assert_eq!(uses(&app.spec.services["clock"]), [("cache-2", None), ("sidekiq", None)]);
    assert!(app.spec.jobs.is_empty(), "scheduler entries are in no file, so no job is made up");
    assert!(out.secrets.is_empty(), "REDIS_URL is Fyrtal's");
    assert!(noted(&out, Level::Info, Some("clock"), "`run: schedule`"));
    assert!(noted(&out, Level::Warning, None, "add-on scheduler was not carried over, because its tasks are kept by Heroku"));
    assert!(noted(&out, Level::Warning, None, "add-on rediscloud") && noted(&out, Level::Warning, None, "`engine: redis`"));
    assert!(noted(&out, Level::Warning, None, "no managed Memcached"));
    assert!(noted(&out, Level::Warning, None, "more than one Redis database, so Fyrtal does not set REDIS_URL"));
    assert!(!noted(&out, Level::Warning, None, "more than one PostgreSQL"));
}

#[test]
fn fly_cron_processes_are_pointed_to_scheduled_jobs() {
    let main = "app = 'x'\n[build]\nimage = 'acme/x'\n[processes]\napp = './serve'\ncron = './tick'\nnightly = '/usr/local/bin/supercronic /app/crontab'\nbusy = 'crond -f'\n";
    let (out, app) = run(Source::Fly, main, None, None);
    assert_eq!(app.spec.services.keys().collect::<Vec<_>>(), ["app", "busy", "cron", "nightly"]);
    assert!(app.spec.jobs.is_empty());
    for name in ["cron", "nightly", "busy"] {
        assert!(noted(&out, Level::Info, Some(name), "`run: schedule`"), "{name}");
    }
    assert!(!noted(&out, Level::Info, Some("app"), "`run: schedule`"));
    assert!(noted(&out, Level::Info, None, "Upstash Redis"));
}

#[test]
fn a_scheduled_job_is_what_the_notes_say_it_is() {
    // The notes tell people to write `run: schedule` with five cron fields; hold the spec to that.
    let yaml = "apiVersion: fyrtal/v1alpha1\nkind: Application\nmetadata: {name: p}\nspec:\n  zone: z\n  jobs:\n    nightly: {image: busybox, run: schedule, schedule: \"0 3 * * *\"}\n";
    assert_eq!(Application::parse(yaml).unwrap().spec.jobs["nightly"].run, JobRun::Schedule);
}

// ---------------------------------------------------------------- kubernetes

const KUBE: &str = r#"
apiVersion: v1
kind: Namespace
metadata: {name: shop}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: web-config, namespace: shop}
data:
  LOG_LEVEL: info
  API_URL: http://api.shop.svc.cluster.local/v1
  CACHE_HOST: cache
---
apiVersion: v1
kind: Secret
metadata: {name: web-secrets, namespace: shop}
type: Opaque
data:
  SESSION_KEY: czNzc2lvbi1rM3k=
stringData:
  DATABASE_URL: postgres://shop:hunter2pw@postgres:5432/shop
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: shop}
spec:
  replicas: 2
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web, tier: front}}
    spec:
      serviceAccountName: web
      nodeSelector: {pool: general}
      imagePullSecrets: [{name: regcred}]
      initContainers:
        - name: wait-for-db
          image: busybox:1.36
          command: [sh, -c, "until nc -z postgres 5432; do sleep 1; done"]
      containers:
        - name: istio-proxy
          image: docker.io/istio/proxyv2:1.22
        - name: web
          image: ghcr.io/acme/shop-web:1.4.2
          args: [serve, --port=8080]
          ports:
            - {name: http, containerPort: 8080}
            - {name: metrics, containerPort: 9090}
          envFrom:
            - configMapRef: {name: web-config}
          env:
            - name: SESSION_KEY
              valueFrom: {secretKeyRef: {name: web-secrets, key: SESSION_KEY}}
            - name: DATABASE_URL
              valueFrom: {secretKeyRef: {name: web-secrets, key: DATABASE_URL}}
            - name: STRIPE_KEY
              valueFrom: {secretKeyRef: {name: payments, key: api-key}}
            - name: POD_NAME
              valueFrom: {fieldRef: {fieldPath: metadata.name}}
            - name: GREETING
              value: "level is $(LOG_LEVEL)"
          readinessProbe:
            httpGet: {path: /healthz, port: http}
            periodSeconds: 5
            failureThreshold: 3
            initialDelaySeconds: 10
          resources:
            requests: {cpu: 250m, memory: 256Mi}
            limits: {cpu: "1", memory: 512Mi}
          volumeMounts:
            - {name: config, mountPath: /etc/shop}
            - {name: scratch, mountPath: /tmp}
        - name: exporter
          image: ghcr.io/acme/exporter:2
      volumes:
        - name: config
          configMap: {name: web-config}
        - name: scratch
          emptyDir: {}
---
apiVersion: v1
kind: Service
metadata: {name: web, namespace: shop}
spec:
  selector: {app: web}
  ports: [{port: 80, targetPort: http}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: api, namespace: shop}
spec:
  selector: {matchLabels: {app: api}}
  template:
    metadata: {labels: {app: api}}
    spec:
      containers:
        - name: api
          image: ghcr.io/acme/shop-api:1.4.2
          command: [/bin/api]
          args: ["--listen=:9000"]
          env:
            - {name: REDIS_URL, value: "redis://cache:6379/0"}
          livenessProbe:
            tcpSocket: {port: 9000}
---
apiVersion: v1
kind: Service
metadata: {name: api, namespace: shop}
spec:
  selector: {app: api}
  ports: [{port: 80, targetPort: 9000}]
---
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata: {name: api, namespace: shop}
spec:
  scaleTargetRef: {apiVersion: apps/v1, kind: Deployment, name: api}
  minReplicas: 2
  maxReplicas: 6
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: postgres, namespace: shop}
spec:
  serviceName: postgres
  selector: {matchLabels: {app: postgres}}
  template:
    metadata: {labels: {app: postgres}}
    spec:
      containers:
        - name: postgres
          image: postgres:16-alpine
          ports: [{containerPort: 5432}]
          env:
            - {name: POSTGRES_PASSWORD, value: hunter2pw}
  volumeClaimTemplates:
    - metadata: {name: data}
      spec:
        accessModes: [ReadWriteOnce]
        resources: {requests: {storage: 20Gi}}
---
apiVersion: v1
kind: Service
metadata: {name: postgres, namespace: shop}
spec:
  clusterIP: None
  selector: {app: postgres}
  ports: [{port: 5432}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: redis, namespace: shop}
spec:
  selector: {matchLabels: {app: redis}}
  template:
    metadata: {labels: {app: redis}}
    spec:
      containers:
        - {name: redis, image: "redis:7.2", ports: [{containerPort: 6379}]}
---
apiVersion: v1
kind: Service
metadata: {name: cache, namespace: shop}
spec:
  selector: {app: redis}
  ports: [{port: 6379}]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  namespace: shop
  annotations:
    nginx.ingress.kubernetes.io/proxy-body-size: 20m
spec:
  tls: [{hosts: [shop.example.com], secretName: shop-tls}]
  rules:
    - host: shop.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend: {service: {name: web, port: {number: 80}}}
          - path: /api
            pathType: Prefix
            backend: {service: {name: api, port: {number: 80}}}
---
apiVersion: batch/v1
kind: CronJob
metadata: {name: nightly-report, namespace: shop}
spec:
  schedule: "0 3 * * *"
  timeZone: Europe/Sofia
  jobTemplate:
    spec:
      template:
        spec:
          restartPolicy: Never
          containers:
            - name: report
              image: ghcr.io/acme/shop-api:1.4.2
              args: [report, --to, "http://web/internal/reports"]
---
apiVersion: batch/v1
kind: Job
metadata:
  name: migrate
  namespace: shop
  annotations: {"helm.sh/hook": "pre-install,pre-upgrade"}
spec:
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: migrate
          image: ghcr.io/acme/shop-api:1.4.2
          args: [migrate]
          env:
            - name: DATABASE_URL
              valueFrom: {secretKeyRef: {name: web-secrets, key: DATABASE_URL}}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: default-deny, namespace: shop}
spec: {podSelector: {}}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: web, namespace: shop}
---
apiVersion: kafka.strimzi.io/v1beta2
kind: KafkaTopic
metadata: {name: orders, namespace: shop}
---
apiVersion: bitnami.com/v1alpha1
kind: SealedSecret
metadata: {name: payments, namespace: shop}
"#;

fn kube(main: &str) -> (Imported, Application) {
    run(Source::Kubernetes, main, None, None)
}

#[test]
fn kubernetes_workloads_become_services_jobs_and_databases() {
    let (out, app) = kube(KUBE);
    assert_eq!(app.spec.services.keys().collect::<Vec<_>>(), ["api", "web"]);
    assert_eq!(app.spec.jobs.keys().collect::<Vec<_>>(), ["migrate", "nightly-report"]);
    assert_eq!(app.spec.databases.keys().collect::<Vec<_>>(), ["postgres", "redis"]);

    let web = &app.spec.services["web"];
    assert_eq!(web.image, "ghcr.io/acme/shop-web:1.4.2", "the application's container, not the proxy in front of it");
    assert_eq!(web.command, ["serve", "--port=8080"]);
    assert_eq!((web.port, web.replicas), (Some(8080), 2));
    assert_eq!((web.resources.cpu, web.resources.memory.as_str(), web.resources.cpu_limit), (0.25, "512Mi", Some(1.0)));
    let health = web.health.as_ref().unwrap();
    assert_eq!((health.path.as_deref(), health.interval_seconds, health.retries, health.start_period_seconds), (Some("/healthz"), Some(5), Some(3), Some(10)));
    assert!(noted(&out, Level::Warning, Some("web"), "not reachable any more: 9090"));
    assert!(noted(&out, Level::Info, Some("web"), "istio-proxy"));
    assert!(noted(&out, Level::Warning, Some("web"), "Left out: exporter"));
    assert!(noted(&out, Level::Warning, Some("web"), "init containers were left out: wait-for-db"));
    assert!(noted(&out, Level::Warning, Some("web"), "as files (/etc/shop)"));
    assert!(!out.notes.iter().any(|n| n.text.contains("/tmp")), "scratch space needs no note");
    assert!(noted(&out, Level::Info, Some("web"), "nodeSelector"));
    assert!(noted(&out, Level::Info, Some("web"), "service account \"web\""));

    let api = &app.spec.services["api"];
    assert_eq!(api.command, ["/bin/api", "--listen=:9000"]);
    assert!(noted(&out, Level::Warning, Some("api"), "replaces the image's entrypoint"));
    assert_eq!(api.port, Some(9000), "from the Service in front of it");
    assert_eq!(api.replicas, 2, "what the autoscaler kept at least");
    assert!(noted(&out, Level::Warning, Some("api"), "between 2 and 6 replicas"));
    assert!(api.health.is_none());

    let postgres = &app.spec.databases["postgres"];
    assert_eq!((postgres.engine, postgres.version.as_deref(), postgres.storage.as_str()), (Engine::Postgres, Some("16"), "20Gi"));
    let redis = &app.spec.databases["redis"];
    assert_eq!((redis.engine, redis.version.as_deref()), (Engine::Redis, Some("7")));

    let nightly = &app.spec.jobs["nightly-report"];
    assert_eq!((nightly.run, nightly.schedule.as_deref()), (JobRun::Schedule, Some("0 3 * * *")));
    assert!(noted(&out, Level::Warning, Some("nightly-report"), "Europe/Sofia"));
    assert!(noted(&out, Level::Warning, Some("nightly-report"), "names `web` by hostname"));
    let migrate = &app.spec.jobs["migrate"];
    assert_eq!(migrate.run, JobRun::BeforeDeploy);
    assert_eq!(migrate.uses.names().collect::<Vec<_>>(), ["postgres"]);

    assert!(noted(&out, Level::Info, None, "Namespace, NetworkPolicy and ServiceAccount"));
    assert!(noted(&out, Level::Warning, None, "KafkaTopic \"orders\""));
    assert!(noted(&out, Level::Warning, None, "SealedSecret"));
}

#[test]
fn kubernetes_service_names_become_uses_and_localhost() {
    let (out, app) = kube(KUBE);
    let web = &app.spec.services["web"];
    // The Service listens on 80 and passes on to 8080 or 9000: the address means the container's port.
    assert_eq!(env(web, "API_URL"), Some("http://localhost:9000/v1"));
    assert_eq!(env(web, "CACHE_HOST"), Some("localhost"), "the Service is called cache, the workload redis");
    assert_eq!(uses(web), [("api", Some(9000)), ("postgres", Some(5432)), ("redis", Some(6379))]);
    assert_eq!(env(web, "LOG_LEVEL"), Some("info"), "from the ConfigMap");
    assert_eq!(env(web, "GREETING"), Some("level is info"), "$(NAME) is filled in as Kubernetes would");
    assert!(noted(&out, Level::Warning, Some("web"), "`POD_NAME` was filled in by Kubernetes"));

    // Fyrtal sets these itself for whoever uses the database.
    assert_eq!(env(web, "DATABASE_URL"), None);
    assert_eq!(env(&app.spec.services["api"], "REDIS_URL"), None);
    assert_eq!(uses(&app.spec.services["api"]), [("redis", None)]);
    assert!(!out.secrets.iter().any(|s| s.name == "DATABASE_URL"));

    assert_eq!(hint(&out, "SESSION_KEY").value.as_deref(), Some("s3ssion-k3y"), "decoded from the Secret");
    assert_eq!(hint(&out, "STRIPE_KEY").value, None);
    assert!(hint(&out, "STRIPE_KEY").from.contains("not in the manifests"));
    assert!(!out.spec.contains("hunter2pw"));
}

#[test]
fn kubernetes_ingress_gives_hostnames() {
    let (out, app) = kube(KUBE);
    let (web, api) = (&app.spec.services["web"], &app.spec.services["api"]);
    assert_eq!((web.host.as_deref(), web.public), (Some("shop.example.com"), false));
    assert_eq!((api.host.as_deref(), api.public), (None, true));
    assert!(noted(&out, Level::Warning, Some("api"), "routes by hostname, not by path"));
    assert!(noted(&out, Level::Warning, None, "proxy-body-size"));
    assert!(noted(&out, Level::Info, None, "shop.example.com"));

    // A LoadBalancer makes public without naming a host; a database behind one stays private.
    let main = r#"
apiVersion: apps/v1
kind: Deployment
metadata: {name: front}
spec:
  template:
    metadata: {labels: {app: front}}
    spec:
      containers: [{name: front, image: nginx, ports: [{containerPort: 80}]}]
---
apiVersion: v1
kind: Service
metadata: {name: front-lb}
spec: {type: LoadBalancer, selector: {app: front}, ports: [{port: 443, targetPort: 80}]}
---
apiVersion: v1
kind: Pod
metadata: {name: pg, labels: {app: pg}}
spec:
  containers: [{name: pg, image: "postgres:17"}]
---
apiVersion: v1
kind: Service
metadata: {name: pg}
spec: {type: NodePort, selector: {app: pg}, ports: [{port: 5432}]}
---
apiVersion: v1
kind: Service
metadata: {name: legacy}
spec: {type: ExternalName, externalName: db.example.com}
"#;
    let (out, app) = kube(main);
    assert!(app.spec.services["front"].public);
    assert_eq!(app.spec.databases["pg"].version.as_deref(), Some("17"));
    assert!(noted(&out, Level::Info, Some("pg"), "A managed database is not"));
    assert!(noted(&out, Level::Warning, None, "Service \"legacy\" is another name for db.example.com"));
}

#[test]
fn kubernetes_odd_inputs() {
    // What a controller made is in a dump next to its owner, and is not imported twice.
    let dump = r#"
apiVersion: v1
kind: List
items:
  - apiVersion: apps/v1
    kind: DaemonSet
    metadata: {name: Agent_Node}
    spec:
      template:
        spec:
          containers: [{name: agent, image: ghcr.io/acme/agent, env: [{name: "bad-name", value: x}, {name: TOKEN, value: "t0k3n-value"}]}]
  - apiVersion: v1
    kind: Pod
    metadata: {name: agent-node-x7k2p, ownerReferences: [{kind: DaemonSet, name: Agent_Node}]}
    spec:
      containers: [{name: agent, image: ghcr.io/acme/agent}]
  - apiVersion: batch/v1
    kind: CronJob
    metadata: {name: weekly}
    spec:
      schedule: "@weekly"
      jobTemplate: {spec: {template: {spec: {containers: [{name: w, image: busybox}]}}}}
  - apiVersion: batch/v1
    kind: CronJob
    metadata: {name: odd}
    spec:
      schedule: "TZ=UTC 0 3 * * *"
      jobTemplate: {spec: {template: {spec: {containers: [{name: o, image: busybox}]}}}}
  - apiVersion: batch/v1
    kind: Job
    metadata: {name: once}
    spec: {template: {spec: {containers: [{name: o, image: busybox}]}}}
"#;
    let (out, app) = kube(dump);
    assert_eq!(app.spec.services.keys().collect::<Vec<_>>(), ["agent-node"]);
    assert!(noted(&out, Level::Info, Some("agent-node"), "DaemonSet \"Agent_Node\" is called `agent-node`"));
    assert!(noted(&out, Level::Warning, Some("agent-node"), "once on every node"));
    assert!(noted(&out, Level::Warning, Some("agent-node"), "\"bad-name\""));
    assert_eq!(hint(&out, "TOKEN").value.as_deref(), Some("t0k3n-value"), "a secret by its name, though written in plain");
    assert_eq!(app.spec.jobs["weekly"].schedule.as_deref(), Some("0 0 * * 0"));
    assert_eq!((app.spec.jobs["odd"].run, app.spec.jobs["odd"].schedule.as_deref()), (JobRun::Manual, None));
    assert!(noted(&out, Level::Warning, Some("odd"), "is not one Fyrtal reads"));
    assert_eq!(app.spec.jobs["once"].run, JobRun::Manual);
    assert!(noted(&out, Level::Info, Some("once"), "ran once when the manifests were applied"));

    assert_eq!(detect(KUBE), Some(Source::Kubernetes));
    assert_eq!(detect(dump), Some(Source::Kubernetes));
    assert!(fails(Source::Kubernetes, "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n", None).contains("nothing that runs"));
    assert!(fails(Source::Kubernetes, "services:\n  web: {image: nginx}\n", None).contains("no Kubernetes objects"));
    assert!(fails(Source::Kubernetes, "{{- if .Values.enabled }}\nkind: Deployment\n{{- end }}\n", None).contains("helm template"));
    assert!(fails(Source::Kubernetes, "kind: [unclosed", None).contains("not valid YAML"));
}

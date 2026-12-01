//! Kubernetes manifests: Deployments and their kin, the Services in front of
//! them, Ingresses, ConfigMaps and Secrets, as rendered YAML.
//!
//! Much of a manifest describes the cluster rather than the application, and
//! that part has nothing to become. What is carried over:
//!
//! - a Deployment, StatefulSet, DaemonSet or bare Pod becomes a service, a
//!   Job or CronJob a job, and a PostgreSQL or Redis workload a managed database;
//! - a Service is the name others call a workload by. As with Compose, every
//!   address that uses such a name becomes a `uses` entry and points at `localhost`;
//! - an Ingress gives the workload behind it a public hostname;
//! - variables from ConfigMaps are written out, those from Secrets are listed as secrets.
//!
//! A pod here runs one container, so sidecars and init containers are named
//! in the notes and left out. Charts and overlays are not read: the input is
//! what `helm template` or `kustomize build` prints.

use serde::Deserialize;
use serde_yaml_ng::Value;

use crate::compose::{postgres, redis, references, store, text, variable_into, Kind, Target};
use crate::draft::{Database, Draft, Engine, Health, Unit};
use crate::util::{is_env_name, parse_memory_mb, sentence_list, size_text};
use crate::Input;

/// Kinds that run containers.
const WORKLOADS: [&str; 8] = ["Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Pod", "Job", "CronJob"];
/// Kinds that are read where something refers to them.
const READ: [&str; 8] =
    ["Service", "Ingress", "HTTPRoute", "ConfigMap", "Secret", "HorizontalPodAutoscaler", "PersistentVolumeClaim", "List"];
/// Kinds that describe the cluster, or something Fyrtal does itself.
const CLUSTER: [&str; 26] = [
    "Namespace",
    "ServiceAccount",
    "Role",
    "RoleBinding",
    "ClusterRole",
    "ClusterRoleBinding",
    "NetworkPolicy",
    "PodDisruptionBudget",
    "PersistentVolume",
    "StorageClass",
    "LimitRange",
    "ResourceQuota",
    "PriorityClass",
    "IngressClass",
    "Endpoints",
    "EndpointSlice",
    "CustomResourceDefinition",
    "VerticalPodAutoscaler",
    "Certificate",
    "Issuer",
    "ClusterIssuer",
    "ServiceMonitor",
    "PodMonitor",
    "PrometheusRule",
    "Gateway",
    "GatewayClass",
];
/// Kinds that stand for a Secret whose values are not in the manifest.
const SEALED: [&str; 4] = ["SealedSecret", "ExternalSecret", "SecretProviderClass", "VaultStaticSecret"];

/// Containers next to the main one that Fyrtal's own machinery replaces:
/// traffic between services is encrypted and logs are collected by the platform.
const REPLACED_SIDECARS: [&str; 11] = [
    "istio-proxy",
    "linkerd-proxy",
    "envoy",
    "fluent-bit",
    "fluentd",
    "filebeat",
    "promtail",
    "vector",
    "datadog-agent",
    "otel-collector",
    "opentelemetry-collector",
];

/// Settings of a pod or container that mean something and cannot be carried over.
const POD_ONLY: [&str; 10] = [
    "nodeSelector",
    "affinity",
    "tolerations",
    "topologySpreadConstraints",
    "hostNetwork",
    "hostPID",
    "hostAliases",
    "priorityClassName",
    "runtimeClassName",
    "shareProcessNamespace",
];
const CONTAINER_ONLY: [&str; 3] = ["lifecycle", "workingDir", "securityContext"];

/// One object of the input.
#[derive(Debug)]
struct Object {
    kind: String,
    name: String,
    namespace: String,
    body: Value,
}

/// A workload with the parts of it that are looked at more than once.
struct Workload<'a> {
    object: &'a Object,
    /// The pod's spec.
    pod: &'a Value,
    labels: Vec<(String, String)>,
    /// The container that becomes the service or job.
    container: &'a Value,
}

/// A Kubernetes Service: a name, and the workload it leads to.
struct Front<'a> {
    object: &'a Object,
    target: Option<usize>,
    /// Each port it listens on with where it passes that on to.
    ports: Vec<(u16, Option<&'a Value>)>,
    /// A LoadBalancer or NodePort: reachable from outside the cluster.
    external: bool,
}

/// A variable of a container and where its value comes from.
enum Found {
    Plain(String),
    Secret { value: Option<String>, from: String },
}

/// Every object in the text, with `List` objects opened.
fn documents(main: &str) -> Result<Vec<Object>, String> {
    // A chart's template is sometimes valid YAML by accident, so it is looked for first.
    if main.contains("{{") && [".Values", ".Release", ".Chart", "{{ include", "{{- include"].iter().any(|helm| main.contains(helm)) {
        return Err("this is a chart template, not rendered manifests: paste what `helm template` prints".to_string());
    }
    let mut objects = Vec::new();
    for document in serde_yaml_ng::Deserializer::from_str(main) {
        let mut value = Value::deserialize(document).map_err(|e| format!("the manifests are not valid YAML: {e}"))?;
        value.apply_merge().map_err(|e| format!("the manifests are not valid YAML: {e}"))?;
        collect(value, &mut objects);
    }
    Ok(objects)
}

fn collect(value: Value, objects: &mut Vec<Object>) {
    let Some(kind) = value.get("kind").and_then(text) else { return };
    if value.get("apiVersion").is_none() {
        return;
    }
    if kind.ends_with("List") && value.get("items").is_some_and(Value::is_sequence) {
        if let Some(Value::Sequence(items)) = value.get("items").cloned() {
            for item in items {
                collect(item, objects);
            }
        }
        return;
    }
    let name = string(&value, &["metadata", "name"]).or_else(|| string(&value, &["metadata", "generateName"])).unwrap_or_default();
    let namespace = string(&value, &["metadata", "namespace"]).unwrap_or_else(|| "default".to_string());
    objects.push(Object { kind, name, namespace, body: value });
}

/// Whether the text is Kubernetes manifests: at least one object with `apiVersion` and `kind`.
pub(crate) fn looks_like(main: &str) -> bool {
    documents(main).is_ok_and(|objects| !objects.is_empty())
}

pub(crate) fn import(input: &Input, d: &mut Draft) -> Result<(), String> {
    let objects = documents(input.main)?;
    if objects.is_empty() {
        return Err("no Kubernetes objects found: each one needs `apiVersion` and `kind`".to_string());
    }
    d.header.push("Imported from Kubernetes manifests. Read the comments and the notes that came with this spec.".to_string());

    // A dump of a running cluster also holds what controllers made: the pods of a
    // Deployment, the jobs of a CronJob. Their owners are in the dump too.
    let owned = |o: &Object| !sequence(o.body.get("metadata").and_then(|m| m.get("ownerReferences"))).is_empty();
    let mut workloads: Vec<Workload> = Vec::new();
    for object in objects.iter().filter(|o| WORKLOADS.contains(&o.kind.as_str()) && !owned(o)) {
        let template: &[&str] = match object.kind.as_str() {
            "Pod" => &[],
            "CronJob" => &["spec", "jobTemplate", "spec", "template"],
            _ => &["spec", "template"],
        };
        let Some(holder) = at(&object.body, template) else { continue };
        let Some(pod) = holder.get("spec") else { continue };
        let containers = sequence(pod.get("containers"));
        // The first container that is not a known helper is the application.
        let Some(container) = containers.iter().find(|c| !replaced_sidecar(c)).or(containers.first()) else {
            d.warn(None, format!("{} {:?} has no containers and was left out.", object.kind, object.name));
            continue;
        };
        workloads.push(Workload { object, pod, labels: pairs(at(holder, &["metadata", "labels"])), container });
    }
    if workloads.is_empty() {
        return Err("the manifests declare nothing that runs: no Deployment, StatefulSet, DaemonSet, Pod, Job or CronJob".to_string());
    }
    let mut namespaces: Vec<&str> = workloads.iter().map(|w| w.object.namespace.as_str()).collect();
    namespaces.sort_unstable();
    namespaces.dedup();
    if namespaces.len() > 1 {
        d.info(None, format!("The manifests span {} namespaces. A Fyrtal project is one space: everything was put into this one.", namespaces.len()));
    }

    let mut targets: Vec<Target> = Vec::new();
    for w in &workloads {
        let image = w.container.get("image").and_then(text).unwrap_or_default();
        let runs_on = !matches!(w.object.kind.as_str(), "Job" | "CronJob");
        let kind = if !runs_on {
            Kind::Job
        } else if postgres(&image).is_some() {
            Kind::Database(Engine::Postgres)
        } else if redis(&image).is_some() {
            Kind::Database(Engine::Redis)
        } else {
            Kind::Service
        };
        let fallback = match kind {
            Kind::Database(_) => "db",
            Kind::Job => "job",
            Kind::Service => "service",
        };
        let name = d.names.claim(&w.object.name, fallback);
        if name != w.object.name {
            d.info(Some(&name), format!("{} {:?} is called `{name}` here: names are at most 30 characters of a-z, 0-9 and '-'.", w.object.kind, w.object.name));
        }
        let port = match kind {
            Kind::Database(engine) => Some(engine.port()),
            _ => None,
        };
        targets.push(Target { name, kind, port, also: Vec::new() });
    }

    // Services: which workload each leads to.
    let mut fronts: Vec<Front> = Vec::new();
    for object in objects.iter().filter(|o| o.kind == "Service") {
        let selector = pairs(at(&object.body, &["spec", "selector"]));
        let kind = string(&object.body, &["spec", "type"]).unwrap_or_default();
        let matching: Vec<usize> = workloads
            .iter()
            .enumerate()
            .filter(|(_, w)| !selector.is_empty() && w.object.namespace == object.namespace && selector.iter().all(|pair| w.labels.contains(pair)))
            .map(|(index, _)| index)
            .collect();
        // Jobs are not called; a Service that happens to match one means the others.
        let target = matching.iter().copied().find(|index| targets[*index].kind != Kind::Job);
        if target.is_none() {
            let why = if kind == "ExternalName" {
                format!("is another name for {}, outside the cluster", string(&object.body, &["spec", "externalName"]).unwrap_or_default())
            } else if selector.is_empty() {
                "selects no pods, so it leads somewhere outside these manifests".to_string()
            } else {
                "selects pods that are not in these manifests".to_string()
            };
            d.warn(None, format!("Service {:?} {why}. Addresses that name it were left as they are: write the real address there.", object.name));
        } else if matching.len() > 1 {
            let names: Vec<String> = matching.iter().map(|index| format!("`{}`", targets[*index].name)).collect();
            d.warn(None, format!("Service {:?} leads to more than one workload ({}). Here its name means the first.", object.name, sentence_list(&names)));
        }
        let ports = sequence(at(&object.body, &["spec", "ports"]))
            .iter()
            .filter(|p| p.get("protocol").and_then(text).is_none_or(|protocol| protocol.eq_ignore_ascii_case("tcp")))
            .filter_map(|p| Some((port_number(p.get("port")?)?, p.get("targetPort"))))
            .collect();
        fronts.push(Front { object, target, ports, external: kind == "LoadBalancer" || kind == "NodePort" });
    }

    // Every name a workload answers to inside the cluster, longest first.
    let mut hosts: Vec<(String, usize)> = Vec::new();
    for front in &fronts {
        let Some(target) = front.target else { continue };
        let (name, namespace) = (&front.object.name, &front.object.namespace);
        for host in [name.clone(), format!("{name}.{namespace}"), format!("{name}.{namespace}.svc"), format!("{name}.{namespace}.svc.cluster.local")] {
            hosts.push((host, target));
        }
    }
    hosts.sort_by_key(|(host, _)| std::cmp::Reverse(host.len()));
    hosts.dedup_by(|a, b| a.0 == b.0);

    let configs = Values::of(&objects, "ConfigMap");
    let secrets = Values::of(&objects, "Secret");

    let mut units: Vec<Option<Unit>> = Vec::new();
    for (index, w) in workloads.iter().enumerate() {
        if let Kind::Database(engine) = targets[index].kind {
            database(d, &objects, w, &targets[index].name, engine);
            units.push(None);
            continue;
        }
        let mine: Vec<&Front> = fronts.iter().filter(|f| f.target == Some(index)).collect();
        let unit = unit(d, &objects, w, &targets[index], &mine);
        targets[index].port = unit.port;
        targets[index].also = mine.iter().flat_map(|f| f.ports.iter().map(|(port, _)| *port)).filter(|port| Some(*port) != unit.port).collect();
        units.push(Some(unit));
    }

    publish(d, &objects, &fronts, &targets, &mut units);

    for (index, w) in workloads.iter().enumerate() {
        let Some(mut unit) = units[index].take() else { continue };
        let name = unit.name.clone();
        let from = format!("{} {}, env", w.object.kind, w.object.name);
        for (variable, found) in environment(d, w, &name, &configs, &secrets) {
            match found {
                Found::Plain(value) => variable_into(d, &mut unit, &from, false, &variable, &value, index, &targets, &hosts),
                Found::Secret { value: None, from } => d.secret(&variable, None, &from, Some(&name)),
                Found::Secret { value: Some(value), from } => {
                    variable_into(d, &mut unit, &from, false, &variable, &value, index, &targets, &hosts);
                    // Whatever its name looks like, it came out of a Secret.
                    if let Some(place) = unit.env.iter().position(|(n, _)| *n == variable) {
                        let (_, value) = unit.env.remove(place);
                        d.secret(&variable, Some(value), &from, Some(&name));
                    }
                }
            }
        }
        // Addresses in a command are not rewritten: a wrong guess there breaks the start.
        let mut named: Vec<String> = Vec::new();
        for word in &unit.command {
            for found in references(word, &hosts) {
                let target = &targets[found.target];
                if !found.bare && found.target != index && !named.contains(&target.name) {
                    named.push(target.name.clone());
                }
            }
        }
        if !named.is_empty() {
            let list: Vec<String> = named.iter().map(|n| format!("`{n}`")).collect();
            d.warn(
                Some(&name),
                format!("Its command names {} by hostname. Add that to `uses` and write `localhost` with the port it gets there.", sentence_list(&list)),
            );
        }
        for engine in [Engine::Postgres, Engine::Redis] {
            let used = unit.uses.iter().filter(|(n, _)| targets.iter().any(|t| t.kind == Kind::Database(engine) && t.name == *n)).count();
            if used > 1 {
                d.warn(
                    Some(&name),
                    format!(
                        "It uses more than one {} database, so Fyrtal does not set {}. Read each address from the variable named after the database, such as MAIN_URL.",
                        engine.product(),
                        engine.url_var()
                    ),
                );
            }
        }
        if targets[index].kind == Kind::Job {
            d.jobs.push(unit);
        } else {
            d.services.push(unit);
        }
    }

    left_out(d, &objects);
    if d.services.iter().chain(d.jobs.iter()).any(|u| u.cpu.is_none() && u.memory_mb.is_none()) {
        d.warn(
            None,
            "Workloads without requests or limits get Fyrtal's smallest reservation, 0.1 CPU and 128Mi of memory, and memory is a hard limit. Set `resources` on those that need more.",
        );
    }
    Ok(())
}

/// A PostgreSQL or Redis workload becomes a managed database.
fn database(d: &mut Draft, objects: &[Object], w: &Workload, name: &str, engine: Engine) {
    let image = w.container.get("image").and_then(text).unwrap_or_default();
    let (official, version) = match engine {
        Engine::Postgres => postgres(&image).unwrap_or((true, None)),
        Engine::Redis => (true, redis(&image).flatten()),
    };
    let mut db = Database::new(name, engine);
    db.version = version;
    // The size of the first volume it claims, whether from a template or a claim of its own.
    let from_template = sequence(at(&w.object.body, &["spec", "volumeClaimTemplates"])).first().and_then(claim_size);
    let from_claim = sequence(w.pod.get("volumes")).iter().find_map(|volume| {
        let claim = string(volume, &["persistentVolumeClaim", "claimName"])?;
        objects.iter().find(|o| o.kind == "PersistentVolumeClaim" && o.name == claim).and_then(|o| claim_size(&o.body))
    });
    match from_template.or(from_claim) {
        Some(mb) => {
            db.storage = size_text(mb);
            db.comments.push(format!("From {} {:?} ({image}). `storage` is the size of the volume it claimed.", w.object.kind, w.object.name));
        }
        None => db.comments.push(format!("From {} {:?} ({image}). Set `storage` to the size your data needs.", w.object.kind, w.object.name)),
    }
    resources(w.container, &mut db.cpu, &mut db.cpu_limit, &mut db.memory_mb);
    d.databases.push(db);
    match engine {
        Engine::Postgres => d.info(
            Some(name),
            "This PostgreSQL workload became a managed database. Its settings, users and volume were not carried over: Fyrtal creates the user `app` and the database `app` with a password of its own and keeps the data on a volume it manages. Move existing data with pg_dump and pg_restore.",
        ),
        Engine::Redis => d.info(
            Some(name),
            "This Redis workload became a managed Redis. Its options, password and volume were not carried over: Fyrtal runs Redis with a password of its own, keeps the data on a volume it manages and never evicts keys. Services that use it get the full address as REDIS_URL. Existing data is not moved.",
        ),
    }
    if !official {
        d.warn(
            Some(name),
            format!("The image {image} is not the official PostgreSQL image. Fyrtal runs the official one, so extensions this image adds may be missing."),
        );
    }
    let replicas = at(&w.object.body, &["spec", "replicas"]).and_then(Value::as_u64).unwrap_or(1);
    if replicas > 1 {
        d.warn(Some(name), format!("It ran {replicas} replicas. A Fyrtal database is one instance with snapshots; there is no standby."));
    }
}

/// Everything about a workload except its variables.
fn unit(d: &mut Draft, objects: &[Object], w: &Workload, target: &Target, fronts: &[&Front]) -> Unit {
    let name = target.name.as_str();
    let (kind, key) = (w.object.kind.as_str(), w.object.name.as_str());
    let c = w.container;
    let image = match c.get("image").and_then(text) {
        Some(image) => image,
        None => {
            d.warn(Some(name), "Its container names no image. Replace the placeholder with the image to run.");
            d.placeholder_image(name)
        }
    };
    let mut unit = Unit::new(name, &image);
    unit.comments.push(format!("From {kind} {key:?}."));

    // `command` replaces the image's entrypoint and `args` its command.
    let entrypoint: Vec<String> = sequence(c.get("command")).iter().filter_map(text).collect();
    unit.command = entrypoint.clone();
    unit.command.extend(sequence(c.get("args")).iter().filter_map(text));
    if !entrypoint.is_empty() {
        d.warn(
            Some(name),
            "It replaces the image's entrypoint. Fyrtal can only replace the command, so `command` and `args` were joined; if the image has an ENTRYPOINT of its own, they are passed to it as arguments.",
        );
    }
    if unit.command.iter().any(|word| word.contains("$(")) {
        d.warn(
            Some(name),
            "Its command uses $(NAME), which Kubernetes fills in from the container's variables. Fyrtal does not: start it through `sh -c` and write $NAME.",
        );
    }

    let named = container_ports(c);
    let mut ports: Vec<u16> = Vec::new();
    for (_, port) in &named {
        if !ports.contains(port) {
            ports.push(*port);
        }
    }
    let store = store(&image);
    if target.kind == Kind::Service {
        // Where its Services pass traffic on to is the port others mean.
        let passed_on: Vec<u16> = fronts
            .iter()
            .flat_map(|f| f.ports.iter())
            .filter_map(|(port, to)| match to {
                Some(to) => resolve_port(to, &named),
                None => Some(*port),
            })
            .collect();
        unit.port = passed_on.iter().copied().find(|p| ports.is_empty() || ports.contains(p)).or(ports.first().copied()).or(store.map(|(_, port)| port));
        if ports.is_empty() && unit.port.is_some() && store.is_none() {
            d.info(Some(name), format!("Its container declares no port. {} was taken from the Service in front of it.", unit.port.unwrap_or(0)));
        }
        let extra: Vec<String> = ports.iter().filter(|p| Some(**p) != unit.port).map(u16::to_string).collect();
        if !extra.is_empty() {
            d.warn(
                Some(name),
                format!("A Fyrtal service has one port. {} is kept; not reachable any more: {}.", unit.port.unwrap_or(0), sentence_list(&extra)),
            );
        }
        if let Some((product, _)) = store {
            unit.comments.push(format!("{product} as a plain service: its data is lost on every restart."));
            if product == "Redis" {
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
        replicas(d, objects, w, &mut unit);
        unit.health = health(d, name, c, &named, unit.port);
    } else {
        job(d, w, &mut unit);
    }
    resources(c, &mut unit.cpu, &mut unit.cpu_limit, &mut unit.memory_mb);
    mounts(d, w, &mut unit, store.is_some());
    others(d, w, name);
    unit
}

/// How many copies run, and what an autoscaler made of that.
fn replicas(d: &mut Draft, objects: &[Object], w: &Workload, unit: &mut Unit) {
    let name = unit.name.clone();
    let declared = at(&w.object.body, &["spec", "replicas"]).and_then(Value::as_u64);
    unit.replicas = declared.map_or(1, |n| n.min(u64::from(u32::MAX)) as u32);
    if declared == Some(0) {
        d.info(Some(&name), "It is scaled to zero in the manifests. A Fyrtal service runs at least once.");
    }
    if w.object.kind == "DaemonSet" {
        d.warn(Some(&name), "It ran once on every node of the cluster. Here it is one service with one replica: set `replicas` to what it needs.");
    }
    let scaler = objects.iter().find(|o| {
        o.kind == "HorizontalPodAutoscaler"
            && o.namespace == w.object.namespace
            && string(&o.body, &["spec", "scaleTargetRef", "name"]).as_deref() == Some(w.object.name.as_str())
            && string(&o.body, &["spec", "scaleTargetRef", "kind"]).is_none_or(|kind| kind == w.object.kind)
    });
    if let Some(scaler) = scaler {
        let least = at(&scaler.body, &["spec", "minReplicas"]).and_then(Value::as_u64).unwrap_or(1);
        let most = at(&scaler.body, &["spec", "maxReplicas"]).and_then(Value::as_u64).unwrap_or(least);
        unit.replicas = unit.replicas.max(least.min(u64::from(u32::MAX)) as u32);
        d.warn(
            Some(&name),
            format!(
                "It was scaled automatically between {least} and {most} replicas. Fyrtal does not scale by itself: `replicas` is {} here, set it to what the busiest hour needs.",
                unit.replicas.max(1)
            ),
        );
    }
}

/// When a job runs.
fn job(d: &mut Draft, w: &Workload, unit: &mut Unit) {
    let name = unit.name.clone();
    if w.object.kind == "CronJob" {
        let schedule = string(&w.object.body, &["spec", "schedule"]).unwrap_or_default();
        let schedule = match schedule.trim() {
            "@hourly" => "0 * * * *",
            "@daily" | "@midnight" => "0 0 * * *",
            "@weekly" => "0 0 * * 0",
            "@monthly" => "0 0 1 * *",
            "@yearly" | "@annually" => "0 0 1 1 *",
            other => other,
        };
        unit.schedule = Some(schedule.to_string());
        let zone = string(&w.object.body, &["spec", "timeZone"]).filter(|z| !matches!(z.as_str(), "UTC" | "Etc/UTC" | "Z"));
        if let Some(zone) = zone {
            d.warn(Some(&name), format!("Its schedule was read in the time zone {zone}. Fyrtal reads schedules in UTC: shift the hours."));
        }
        if at(&w.object.body, &["spec", "suspend"]).and_then(Value::as_bool) == Some(true) {
            d.info(Some(&name), "It is suspended in the manifests. Here it runs on its schedule: remove it if you do not want it.");
        }
        return;
    }
    let annotations = pairs(at(&w.object.body, &["metadata", "annotations"]));
    let hook = annotations.iter().find(|(key, _)| key == "helm.sh/hook" || key == "argocd.argoproj.io/hook").map(|(_, value)| value.as_str());
    match hook {
        Some(hook) if hook.split(',').any(|h| matches!(h.trim(), "pre-install" | "pre-upgrade" | "PreSync")) => {
            unit.before_deploy = true;
            unit.comments.push("It ran before every upgrade, so it runs before every deploy.".to_string());
            d.info(Some(&name), "It was a hook that ran before every upgrade, so it became a job that runs before every deploy.");
        }
        Some(hook) => {
            d.warn(Some(&name), format!("It was a {hook} hook. Fyrtal runs jobs before a deploy, on a schedule or by hand: here it only runs when started by hand."));
        }
        None => {
            d.info(Some(&name), "It ran once when the manifests were applied. Here it runs when started by hand; set `run: beforeDeploy` if it belongs before every deploy.");
        }
    }
}

/// What the container mounts, and what becomes of each mount.
fn mounts(d: &mut Draft, w: &Workload, unit: &mut Unit, is_store: bool) {
    let name = unit.name.clone();
    let volumes = sequence(w.pod.get("volumes"));
    let templates: Vec<String> =
        sequence(at(&w.object.body, &["spec", "volumeClaimTemplates"])).iter().filter_map(|t| string(t, &["metadata", "name"])).collect();
    let mut files: Vec<String> = Vec::new();
    let mut data: Vec<String> = Vec::new();
    for mount in sequence(w.container.get("volumeMounts")) {
        let Some(volume) = mount.get("name").and_then(text) else { continue };
        let path = mount.get("mountPath").and_then(text).unwrap_or_else(|| volume.clone());
        let source = volumes.iter().find(|v| v.get("name").and_then(text).as_deref() == Some(volume.as_str()));
        let is = |key: &str| source.is_some_and(|v| v.get(key).is_some());
        if is("configMap") || is("secret") || is("projected") || is("downwardAPI") {
            files.push(path);
        } else if is("emptyDir") {
            // Scratch space that was lost with the pod there as well.
        } else if templates.contains(&volume) || source.is_some() {
            data.push(path);
        }
    }
    if !files.is_empty() {
        unit.comments.push("FIX: it read ConfigMaps or Secrets as files. Those files are not there.".to_string());
        d.warn(
            Some(&name),
            format!("It mounts ConfigMaps or Secrets as files ({}). Fyrtal has no such files: pass the values as variables or secrets and read them from the environment, or make the files part of the image.", sentence_list(&files)),
        );
    }
    if !data.is_empty() && !is_store {
        unit.comments.push("FIX: it had volumes. Nothing it writes to disk survives a restart.".to_string());
        d.warn(
            Some(&name),
            format!("Its volumes ({}) were dropped. Only databases have volumes on Fyrtal: whatever a service writes to disk is lost on restart.", sentence_list(&data)),
        );
    }
}

/// The containers next to the main one, and settings that have no counterpart.
fn others(d: &mut Draft, w: &Workload, name: &str) {
    let label = |c: &Value| {
        let container = c.get("name").and_then(text).unwrap_or_else(|| "unnamed".to_string());
        match c.get("image").and_then(text) {
            Some(image) => format!("{container} ({image})"),
            None => container,
        }
    };
    let (replaced, dropped): (Vec<&Value>, Vec<&Value>) =
        sequence(w.pod.get("containers")).iter().filter(|c| !std::ptr::eq(*c, w.container)).partition(|c| replaced_sidecar(c));
    if !replaced.is_empty() {
        let list: Vec<String> = replaced.iter().map(|c| label(c)).collect();
        d.info(
            Some(name),
            format!("Left out: {}. Fyrtal encrypts the traffic between services and collects logs and metrics itself.", sentence_list(&list)),
        );
    }
    if !dropped.is_empty() {
        let list: Vec<String> = dropped.iter().map(|c| label(c)).collect();
        d.warn(
            Some(name),
            format!("A Fyrtal pod runs one container. Left out: {}. If the application needs it, run it as a service of its own and list it in `uses`.", sentence_list(&list)),
        );
    }
    let init: Vec<String> = sequence(w.pod.get("initContainers")).iter().map(label).collect();
    if !init.is_empty() {
        d.warn(
            Some(name),
            format!("Its init containers were left out: {}. What has to happen before every deploy, such as a database migration, belongs in a job with `run: beforeDeploy`. Waiting for another service is not needed.", sentence_list(&init)),
        );
    }
    if !sequence(w.pod.get("imagePullSecrets")).is_empty() {
        d.info(Some(name), "Its image is pulled with a pull secret. Add the registry's credentials on the project's Secrets tab.");
    }
    let account = w.pod.get("serviceAccountName").and_then(text).filter(|account| account != "default");
    if let Some(account) = account {
        d.info(Some(name), format!("It ran as the service account {account:?}. There is no cluster API here for it to call: if the application talks to Kubernetes, that part will not work."));
    }
    let mut unknown: Vec<String> = POD_ONLY.iter().filter(|key| w.pod.get(**key).is_some()).map(|key| key.to_string()).collect();
    unknown.extend(CONTAINER_ONLY.iter().filter(|key| w.container.get(**key).is_some()).map(|key| key.to_string()));
    if !unknown.is_empty() {
        d.info(Some(name), format!("These settings have no counterpart and were not carried over: {}.", sentence_list(&unknown)));
    }
}

/// Makes public what was reachable from outside the cluster: through a
/// LoadBalancer or NodePort Service, an Ingress or an HTTPRoute.
fn publish(d: &mut Draft, objects: &[Object], fronts: &[Front], targets: &[Target], units: &mut [Option<Unit>]) {
    // (the workload, a hostname if one was named, what said so)
    let mut wanted: Vec<(usize, Option<String>, String)> = Vec::new();
    let behind = |service: &str, namespace: &str| {
        fronts.iter().find(|f| f.object.name == service && f.object.namespace == namespace).or_else(|| fronts.iter().find(|f| f.object.name == service))?.target
    };
    for front in fronts.iter().filter(|f| f.external) {
        if let Some(target) = front.target {
            wanted.push((target, None, format!("Service {:?}", front.object.name)));
        }
    }
    for object in objects.iter().filter(|o| o.kind == "Ingress" || o.kind == "HTTPRoute") {
        let said = format!("{} {:?}", object.kind, object.name);
        // (hostname, the Service traffic goes to)
        let mut routes: Vec<(Option<String>, String)> = Vec::new();
        let backend = |b: &Value| string(b, &["service", "name"]).or_else(|| string(b, &["serviceName"]));
        if object.kind == "Ingress" {
            for rule in sequence(at(&object.body, &["spec", "rules"])) {
                let host = rule.get("host").and_then(text);
                for path in sequence(at(rule, &["http", "paths"])) {
                    routes.extend(path.get("backend").and_then(backend).map(|service| (host.clone(), service)));
                }
            }
            if let Some(service) = at(&object.body, &["spec", "defaultBackend"]).or_else(|| at(&object.body, &["spec", "backend"])).and_then(backend) {
                routes.push((None, service));
            }
            let annotated: Vec<String> = pairs(at(&object.body, &["metadata", "annotations"]))
                .into_iter()
                .map(|(key, _)| key)
                .filter(|key| key.contains("ingress.kubernetes.io/") || key.starts_with("traefik."))
                .collect();
            if !annotated.is_empty() {
                d.warn(None, format!("{said} is tuned with annotations Fyrtal's edge does not read: {}. What they did (rewrites, limits, sign-in) is gone.", sentence_list(&annotated)));
            }
        } else {
            let hostnames: Vec<Option<String>> = sequence(at(&object.body, &["spec", "hostnames"])).iter().map(text).collect();
            let hostnames = if hostnames.is_empty() { vec![None] } else { hostnames };
            for rule in sequence(at(&object.body, &["spec", "rules"])) {
                for reference in sequence(rule.get("backendRefs")) {
                    let Some(service) = reference.get("name").and_then(text) else { continue };
                    routes.extend(hostnames.iter().map(|host| (host.clone(), service.clone())));
                }
            }
        }
        let mut seen: Vec<(Option<String>, usize)> = Vec::new();
        for (host, service) in routes {
            let Some(target) = behind(&service, &object.namespace) else {
                d.warn(None, format!("{said} sends traffic to Service {service:?}, which leads to nothing in these manifests."));
                continue;
            };
            if seen.contains(&(host.clone(), target)) {
                continue;
            }
            // One hostname, several services behind different paths.
            if let Some((_, first)) = seen.iter().find(|(known, _)| *known == host && host.is_some()) {
                d.warn(
                    Some(&targets[target].name),
                    format!(
                        "{said} sent some paths of {} to it and others to `{}`. Fyrtal routes by hostname, not by path: that hostname went to `{}`, and this service got one of its own under the platform's domain.",
                        host.clone().unwrap_or_default(),
                        targets[*first].name,
                        targets[*first].name
                    ),
                );
                seen.push((host, target));
                wanted.push((target, None, said.clone()));
                continue;
            }
            seen.push((host.clone(), target));
            wanted.push((target, host, said.clone()));
        }
    }

    let mut hostnames: Vec<String> = Vec::new();
    for (target, host, said) in wanted {
        let name = targets[target].name.clone();
        let Some(unit) = units[target].as_mut() else {
            d.info(Some(&name), format!("{said} made it reachable from outside. A managed database is not: only the services that use it reach it."));
            continue;
        };
        if let Some((product, _)) = store(&unit.image) {
            d.info(Some(&name), format!("{said} made it reachable from outside. It was not made public here: {product} should not be reachable from the internet."));
            continue;
        }
        match host.map(|h| h.to_ascii_lowercase()) {
            Some(host) if unit.host.is_none() && !hostnames.contains(&host) => {
                hostnames.push(host.clone());
                unit.host = Some(host);
            }
            Some(host) if unit.host.as_deref() == Some(host.as_str()) => {}
            Some(host) => {
                if unit.host.is_none() {
                    unit.public = true;
                    d.warn(Some(&name), format!("{said} also routed hostname {host}, which is already used by another service; using default public hostname instead."));
                } else {
                    d.warn(Some(&name), format!("{said} also gave it the hostname {host}. A service has one hostname of its own in the spec, so this one is not routed."));
                }
            }
            None => {
                if unit.host.is_none() && !unit.public {
                    unit.public = true;
                    unit.comments.push("It was reachable from outside the cluster, so it gets a public hostname.".to_string());
                    d.info(Some(&name), format!("{said} made it reachable from outside, so it was made public. Remove `public: true` if only other services call it."));
                }
            }
        }
    }
    if !hostnames.is_empty() {
        d.info(None, format!("Hostnames were taken from the manifests: {}. Point their DNS at this installation's edge; Fyrtal gets the certificates itself.", sentence_list(&hostnames)));
    }
}

/// The container's variables in the order Kubernetes applies them: `envFrom`
/// first, then `env`, which may refer to what came before with `$(NAME)`.
fn environment(d: &mut Draft, w: &Workload, name: &str, configs: &Values, secrets: &Values) -> Vec<(String, Found)> {
    let namespace = w.object.namespace.as_str();
    let mut env: Vec<(String, Found)> = Vec::new();
    let set = |env: &mut Vec<(String, Found)>, variable: String, found: Found| match env.iter().position(|(n, _)| *n == variable) {
        Some(place) => env[place].1 = found,
        None => env.push((variable, found)),
    };

    for source in sequence(w.container.get("envFrom")) {
        let prefix = source.get("prefix").and_then(text).unwrap_or_default();
        if let Some(map) = string(source, &["configMapRef", "name"]) {
            match configs.get(namespace, &map) {
                Some(values) => {
                    for (key, value) in values {
                        set(&mut env, format!("{prefix}{key}"), Found::Plain(value.clone().unwrap_or_default()));
                    }
                }
                None => d.warn(Some(name), format!("It takes its variables from ConfigMap {map:?}, which is not in these manifests. Add them to `env`.")),
            }
        }
        if let Some(secret) = string(source, &["secretRef", "name"]) {
            match secrets.get(namespace, &secret) {
                Some(values) => {
                    for (key, value) in values {
                        set(&mut env, format!("{prefix}{key}"), Found::Secret { value: value.clone(), from: format!("Secret {secret}, key {key}") });
                    }
                }
                None => d.warn(Some(name), format!("It takes its variables from Secret {secret:?}, which is not in these manifests. List them under `secrets` and give each a value.")),
            }
        }
    }

    for entry in sequence(w.container.get("env")) {
        let Some(variable) = entry.get("name").and_then(text) else { continue };
        if let Some(value) = entry.get("value") {
            let value = text(value).unwrap_or_default();
            let (value, from_secret, unresolved_secret) = expand(d, name, &variable, &value, &env);
            let found = match from_secret {
                Some(from) => Found::Secret { value: (!unresolved_secret).then_some(value), from },
                None => Found::Plain(value),
            };
            set(&mut env, variable, found);
        } else if let Some(reference) = at(entry, &["valueFrom", "secretKeyRef"]) {
            let (secret, key) = (string(reference, &["name"]).unwrap_or_default(), string(reference, &["key"]).unwrap_or_default());
            let known = secrets.get(namespace, &secret).and_then(|values| values.iter().find(|(k, _)| *k == key));
            let found = match known {
                Some((_, value)) => Found::Secret { value: value.clone(), from: format!("Secret {secret}, key {key}") },
                None => Found::Secret { value: None, from: format!("Secret {secret}, key {key} (not in the manifests)") },
            };
            set(&mut env, variable, found);
        } else if let Some(reference) = at(entry, &["valueFrom", "configMapKeyRef"]) {
            let (map, key) = (string(reference, &["name"]).unwrap_or_default(), string(reference, &["key"]).unwrap_or_default());
            match configs.get(namespace, &map).and_then(|values| values.iter().find(|(k, _)| *k == key)) {
                Some((_, value)) => set(&mut env, variable, Found::Plain(value.clone().unwrap_or_default())),
                None => d.warn(Some(name), format!("`{variable}` comes from key {key:?} of ConfigMap {map:?}, which is not in these manifests. Add it to `env`.")),
            }
        } else if let Some(field) = at(entry, &["valueFrom", "fieldRef"]).or_else(|| at(entry, &["valueFrom", "resourceFieldRef"])) {
            let what = string(field, &["fieldPath"]).or_else(|| string(field, &["resource"])).unwrap_or_default();
            d.warn(Some(name), format!("`{variable}` was filled in by Kubernetes with {what}. There is no such value here, so it was dropped."));
        } else {
            set(&mut env, variable, Found::Plain(String::new()));
        }
    }

    env.retain(|(variable, _)| {
        let valid = is_env_name(variable);
        if !valid {
            d.warn(Some(name), format!("The variable {variable:?} was dropped: its name is not a valid variable name."));
        }
        valid
    });
    env
}

/// Fills `$(NAME)` in from the variables defined before, as Kubernetes does.
/// Returns the value and, when a secret went into it, where that came from.
fn expand(d: &mut Draft, name: &str, variable: &str, value: &str, before: &[(String, Found)]) -> (String, Option<String>, bool) {
    let mut out = String::new();
    let mut from_secret = None;
    let mut unresolved_secret = false;
    let mut rest = value;
    while let Some(at) = rest.find("$(") {
        // `$$(NAME)` is how a literal `$(NAME)` is written.
        if rest[..at].ends_with('$') {
            out.push_str(&rest[..at - 1]);
            out.push_str("$(");
            rest = &rest[at + 2..];
            continue;
        }
        let Some(end) = rest[at..].find(')') else { break };
        out.push_str(&rest[..at]);
        let wanted = &rest[at + 2..at + end];
        match before.iter().find(|(n, _)| n == wanted) {
            Some((_, Found::Plain(known))) => out.push_str(known),
            Some((_, Found::Secret { value: Some(known), from })) => {
                out.push_str(known);
                from_secret = Some(format!("{from}, put into {variable}"));
            }
            Some((_, Found::Secret { value: None, .. })) => {
                out.push_str(&rest[at..at + end + 1]);
                from_secret = Some(format!("a Secret that is not in the manifests, put into {variable}"));
                unresolved_secret = true;
                d.warn(Some(name), format!("`{variable}` is put together from `{wanted}`, a secret whose value is not in these manifests. Write the whole value as the secret `{variable}`."));
            }
            None => {
                out.push_str(&rest[at..at + end + 1]);
                if is_env_name(wanted) {
                    d.warn(Some(name), format!("`{variable}` contains $({wanted}), which Kubernetes would fill in from another variable. None of that name is defined before it: write the value out."));
                }
            }
        }
        rest = &rest[at + end + 1..];
    }
    out.push_str(rest);
    (out, from_secret, unresolved_secret)
}

/// The data of every ConfigMap or Secret, by namespace and name.
struct Values(Vec<(String, String, Entries)>);

/// Keys with their values; a value that could not be read is `None`.
type Entries = Vec<(String, Option<String>)>;

impl Values {
    fn of(objects: &[Object], kind: &str) -> Self {
        let mut all = Vec::new();
        for object in objects.iter().filter(|o| o.kind == kind) {
            let mut values: Entries = Vec::new();
            let mut set = |key: String, value: Option<String>| match values.iter().position(|(k, _)| *k == key) {
                Some(place) => values[place].1 = value,
                None => values.push((key, value)),
            };
            // A Secret's `data` is base64; `stringData` is plain and wins.
            for (key, value) in pairs(object.body.get("data")) {
                let value = if kind == "Secret" { base64(&value).and_then(|bytes| String::from_utf8(bytes).ok()) } else { Some(value) };
                set(key, value);
            }
            for (key, value) in pairs(object.body.get("stringData")) {
                set(key, Some(value));
            }
            all.push((object.namespace.clone(), object.name.clone(), values));
        }
        Values(all)
    }

    /// The one in the same namespace, or of that name anywhere: manifests often leave the namespace to the command line.
    fn get(&self, namespace: &str, name: &str) -> Option<&Entries> {
        let named = |all: bool| self.0.iter().find(|(ns, n, _)| n == name && (all || ns == namespace)).map(|(_, _, values)| values);
        named(false).or_else(|| named(true))
    }
}

/// Says once what was in the input and has nothing to become.
fn left_out(d: &mut Draft, objects: &[Object]) {
    let count = |kinds: &dyn Fn(&str) -> bool| {
        let mut found: Vec<(String, usize)> = Vec::new();
        for object in objects.iter().filter(|o| kinds(&o.kind)) {
            match found.iter_mut().find(|(kind, _)| *kind == object.kind) {
                Some(entry) => entry.1 += 1,
                None => found.push((object.kind.clone(), 1)),
            }
        }
        found.iter().map(|(kind, n)| if *n == 1 { kind.clone() } else { format!("{n} × {kind}") }).collect::<Vec<String>>()
    };
    let cluster = count(&|kind| CLUSTER.contains(&kind));
    if !cluster.is_empty() {
        d.info(
            None,
            format!("Left out, because it describes the cluster or is something Fyrtal does itself: {}. Services reach only what they list in `uses`, deploys replace pods one at a time, and certificates and metrics are the platform's work.", sentence_list(&cluster)),
        );
    }
    let sealed = count(&|kind| SEALED.contains(&kind));
    if !sealed.is_empty() {
        d.warn(None, format!("The values of some secrets are not in the manifests ({}). Set them on the project's Secrets tab.", sentence_list(&sealed)));
    }
    if objects.iter().any(|o| o.kind == "Secret" && string(&o.body, &["type"]).as_deref() == Some("kubernetes.io/dockerconfigjson")) {
        d.info(None, "The manifests hold registry credentials. They are not part of a spec: add them on the project's Secrets tab.");
    }
    let unknown: Vec<String> = objects
        .iter()
        .filter(|o| ![&WORKLOADS[..], &READ[..], &CLUSTER[..], &SEALED[..]].iter().any(|known| known.contains(&o.kind.as_str())))
        .map(|o| format!("{} {:?}", o.kind, o.name))
        .collect();
    if !unknown.is_empty() {
        d.warn(None, format!("Not understood and left out: {}. If the application needs what they set up, that has to be replaced by hand.", sentence_list(&unknown)));
    }
}

/// Whether a container is a helper Fyrtal's own machinery replaces.
fn replaced_sidecar(container: &Value) -> bool {
    let name = container.get("name").and_then(text).unwrap_or_default();
    let image = container.get("image").and_then(text).unwrap_or_default();
    let image = image.split('@').next().unwrap_or_default();
    let repository = image.rsplit('/').next().unwrap_or_default().split(':').next().unwrap_or_default();
    REPLACED_SIDECARS.iter().any(|known| name == *known || repository == *known)
}

/// The container's TCP ports with their names.
fn container_ports(container: &Value) -> Vec<(Option<String>, u16)> {
    sequence(container.get("ports"))
        .iter()
        .filter(|p| p.get("protocol").and_then(text).is_none_or(|protocol| protocol.eq_ignore_ascii_case("tcp")))
        .filter_map(|p| Some((p.get("name").and_then(text), port_number(p.get("containerPort")?)?)))
        .collect()
}

fn port_number(value: &Value) -> Option<u16> {
    text(value)?.trim().parse::<u16>().ok().filter(|port| *port != 0)
}

/// A port given as a number or as the name of one of the container's ports.
fn resolve_port(value: &Value, named: &[(Option<String>, u16)]) -> Option<u16> {
    port_number(value).or_else(|| {
        let wanted = text(value)?;
        named.iter().find(|(name, _)| name.as_deref() == Some(wanted.as_str())).map(|(_, port)| *port)
    })
}

/// The readiness probe, or failing that the liveness or startup probe.
fn health(d: &mut Draft, name: &str, container: &Value, named: &[(Option<String>, u16)], port: Option<u16>) -> Option<Health> {
    let probe = ["readinessProbe", "livenessProbe", "startupProbe"].iter().find_map(|key| container.get(*key))?;
    let number = |key: &str| probe.get(key).and_then(Value::as_u64).filter(|n| *n > 0);
    let mut health = Health {
        interval: number("periodSeconds"),
        timeout: number("timeoutSeconds"),
        retries: number("failureThreshold").map(|n| n.min(1000) as u32),
        start_period: number("initialDelaySeconds"),
        ..Health::default()
    };
    if let Some(command) = at(probe, &["exec", "command"]) {
        health.command = Some(sequence(Some(command)).iter().filter_map(text).collect());
    } else if let Some(get) = probe.get("httpGet") {
        let asked = get.get("port").and_then(|p| resolve_port(p, named));
        if asked.is_some() && asked != port {
            d.warn(
                Some(name),
                format!("Its health check asked port {}, not the service's port. Fyrtal checks the service's own port, so the check was left out: add `health` with a path that answers there.", asked.unwrap_or(0)),
            );
            return None;
        }
        health.path = Some(get.get("path").and_then(text).unwrap_or_else(|| "/".to_string()));
    } else {
        d.info(Some(name), "Its probe only opened a connection. Fyrtal's health check asks a path or runs a command: add `health` if you want one.");
        return None;
    }
    Some(health)
}

/// Requests and limits. What is requested is reserved, and reserved is billed;
/// memory is reservation and hard limit in one, so its limit is the faithful number.
fn resources(container: &Value, cpu: &mut Option<f64>, cpu_limit: &mut Option<f64>, memory_mb: &mut Option<u64>) {
    let quantity = |section: &str, key: &str| string(container, &["resources", section, key]);
    let cores = |text: Option<String>| {
        let text = text?;
        let text = text.trim();
        let value = match text.strip_suffix('m') {
            Some(milli) => milli.parse::<f64>().ok()? / 1000.0,
            None => text.parse::<f64>().ok()?,
        };
        (value.is_finite() && value > 0.0).then_some(value)
    };
    let memory = |text: Option<String>| text.and_then(|t| parse_memory_mb(&t, 1));
    let requested = cores(quantity("requests", "cpu"));
    let limit = cores(quantity("limits", "cpu"));
    // Without a request Kubernetes takes the limit for one.
    *cpu = requested.or(limit);
    *cpu_limit = requested.and(limit);
    *memory_mb = memory(quantity("limits", "memory")).or(memory(quantity("requests", "memory")));
}

/// The storage a claim, or a claim template, asks for, in mebibytes.
fn claim_size(claim: &Value) -> Option<u64> {
    parse_memory_mb(&string(claim, &["spec", "resources", "requests", "storage"])?, 1)
}

fn at<'a>(value: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(value, |value, key| value.get(*key))
}

fn string(value: &Value, path: &[&str]) -> Option<String> {
    at(value, path).and_then(text)
}

fn sequence(value: Option<&Value>) -> &[Value] {
    match value {
        Some(Value::Sequence(items)) => items,
        _ => &[],
    }
}

/// A map of text to text, such as labels, in the order written.
fn pairs(value: Option<&Value>) -> Vec<(String, String)> {
    match value {
        Some(Value::Mapping(map)) => map.iter().filter_map(|(key, value)| Some((text(key)?, text(value)?))).collect(),
        _ => Vec::new(),
    }
}

/// Decodes standard base64, with or without padding and line breaks.
fn base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b'\n' | b'\r' | b' ' => continue,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_what_kubectl_encodes() {
        assert_eq!(base64("aHVudGVyMg==").unwrap(), b"hunter2");
        assert_eq!(base64("aHVudGVyMg").unwrap(), b"hunter2");
        assert_eq!(base64("cG9zdGdyZXM6Ly9hcHA6cHdAZGIvYXBw\n").unwrap(), b"postgres://app:pw@db/app");
        assert_eq!(base64("").unwrap(), b"");
        assert_eq!(base64("not base64!"), None);
    }

    #[test]
    fn reads_quantities_the_way_kubernetes_writes_them() {
        let of = |yaml: &str| {
            let container: Value = serde_yaml_ng::from_str(yaml).unwrap();
            let (mut cpu, mut limit, mut memory) = (None, None, None);
            resources(&container, &mut cpu, &mut limit, &mut memory);
            (cpu, limit, memory)
        };
        assert_eq!(of("resources: {requests: {cpu: 250m, memory: 256Mi}, limits: {cpu: '1', memory: 1Gi}}"), (Some(0.25), Some(1.0), Some(1024)));
        assert_eq!(of("resources: {limits: {cpu: 2, memory: 512M}}"), (Some(2.0), None, Some(512)));
        assert_eq!(of("resources: {requests: {cpu: 0.5, memory: 134217728}}"), (Some(0.5), None, Some(128)));
        assert_eq!(of("image: x"), (None, None, None));
    }

    #[test]
    fn opens_lists_and_skips_what_is_no_object() {
        let objects = documents("apiVersion: v1\nkind: List\nitems:\n  - {apiVersion: v1, kind: ConfigMap, metadata: {name: a}}\n  - {apiVersion: v1, kind: Secret, metadata: {name: b, namespace: prod}}\n---\n# nothing\n---\njust: text\n").unwrap();
        let seen: Vec<(&str, &str, &str)> = objects.iter().map(|o| (o.kind.as_str(), o.name.as_str(), o.namespace.as_str())).collect();
        assert_eq!(seen, [("ConfigMap", "a", "default"), ("Secret", "b", "prod")]);
        assert!(looks_like("apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\n"));
        assert!(!looks_like("services:\n  web: {image: nginx}\n"));
        assert!(!looks_like("web: bundle exec puma\n"));
        assert!(documents("kind: Deployment\nspec: {{ .Values.x }}\n").unwrap_err().contains("helm template"));
    }
}

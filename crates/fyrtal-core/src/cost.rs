//! What a spec costs per month.
//!
//! The price is a pure function of what the spec reserves, so it is known
//! before anything is applied. The prices here are the proposal from
//! BILLING.md; they are placeholders until prices are decided.

use fyrtal_spec::app::{parse_size_mb, Application, Resources};
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy)]
pub struct Prices {
    /// Per reserved vCPU, per month.
    pub cpu: f64,
    /// Per reserved GB of memory, per month.
    pub memory_gb: f64,
    /// Per GB of volume, per month.
    pub volume_gb: f64,
}

pub const PROPOSED: Prices = Prices {
    cpu: 12.0,
    memory_gb: 6.0,
    volume_gb: 0.25,
};

pub const CURRENCY: &str = "EUR";

impl Prices {
    pub fn monthly(&self, cpu: f64, memory_mb: f64, volume_mb: f64) -> f64 {
        let total = cpu * self.cpu + memory_mb / 1024.0 * self.memory_gb + volume_mb / 1024.0 * self.volume_gb;
        (total * 100.0).round() / 100.0
    }
}

/// Hours in an average month, for showing an hourly rate.
const HOURS_PER_MONTH: f64 = 730.0;

fn cents(amount: f64) -> f64 {
    (amount * 100.0).round() / 100.0
}

impl Prices {
    /// The cost of a spec, resource by resource.
    ///
    /// Each line is rounded to cents and the total is the sum of the lines, so
    /// the lines always add up to the total a person sees.
    pub fn breakdown(&self, app: &Application) -> Value {
        let memory_mb = |r: &Resources| parse_size_mb(&r.memory).unwrap_or(0) as f64;
        let mut items = Vec::new();
        let mut total = 0.0;
        let mut line = |name: &str, kind: &str, count: u32, r: &Resources, volume_mb: f64| {
            let n = f64::from(count);
            let cpu = cents(r.cpu * n * self.cpu);
            let memory = cents(memory_mb(r) * n / 1024.0 * self.memory_gb);
            let volume = cents(volume_mb / 1024.0 * self.volume_gb);
            let monthly = cents(cpu + memory + volume);
            total += monthly;
            items.push(json!({
                "name": name, "kind": kind, "count": count,
                "reserved": { "cpu": r.cpu * n, "memory_mb": memory_mb(r) * n, "volume_mb": volume_mb },
                "each": { "cpu": r.cpu, "memory_mb": memory_mb(r) },
                "cost": { "cpu": cpu, "memory": memory, "volume": volume },
                "monthly": monthly,
            }));
        };
        for (name, db) in &app.spec.databases {
            let count = 1 + db.read_replicas;
            let storage_mb = parse_size_mb(&db.storage).unwrap_or(0) as f64;
            line(name, "database", count, &db.resources, storage_mb * f64::from(count));
            if let Some(pooler) = &db.pooler {
                let pooler_res = Resources {
                    cpu: fyrtal_spec::app::POOLER_CPU,
                    memory: format!("{}Mi", fyrtal_spec::app::POOLER_MEMORY_MB),
                    cpu_limit: None,
                };
                line(&fyrtal_spec::app::pooler_service_name(name), "pooler", pooler.replicas, &pooler_res, 0.0);
            }
        }
        for (name, svc) in &app.spec.services {
            let vol_mb = svc
                .volume
                .as_ref()
                .and_then(|v| parse_size_mb(&v.size).ok())
                .unwrap_or(0) as f64;
            line(name, "service", svc.replicas, &svc.resources, vol_mb);
        }
        // Platform-managed buckets with maxSize are priced at the storage rate; 3rd-party S3 buckets cost 0 here.
        let empty_res = Resources { cpu: 0.0, memory: "0Mi".to_string(), cpu_limit: None };
        for (name, bucket) in &app.spec.buckets {
            if !bucket.is_external() {
                let sz = bucket.max_size.as_deref().and_then(|s| parse_size_mb(s).ok()).unwrap_or(0) as f64;
                if sz > 0.0 {
                    line(name, "bucket", 1, &empty_res, sz);
                }
            }
        }
        // Jobs and scale-to-zero Wasm functions reserve nothing while idle.
        let jobs: Vec<&String> = app.spec.jobs.keys().collect();
        let functions: Vec<&String> = app.spec.functions.keys().collect();
        let monthly = cents(total);
        json!({
            "monthly": monthly,
            "hourly": (monthly / HOURS_PER_MONTH * 10_000.0).round() / 10_000.0,
            "currency": CURRENCY,
            "items": items,
            "jobs": jobs,
            "functions": functions,
            "prices": { "cpu": self.cpu, "memory_gb": self.memory_gb, "volume_gb": self.volume_gb },
            // Stated wherever the price is shown: these are proposals, not a price list.
            "proposed": true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_worked_example_in_the_billing_document() {
        // Two API pods, a worker and PostgreSQL: 2.5 vCPU, 4 GB, 50 GB. About 67 euros.
        assert_eq!(PROPOSED.monthly(2.5, 4096.0, 50.0 * 1024.0), 66.5);
    }

    const SHOP: &str = r#"
apiVersion: fyrtal/v1alpha1
kind: Application
metadata: {name: shop}
spec:
  zone: z
  services:
    web: {image: busybox, replicas: 2, resources: {cpu: 0.2, memory: 128Mi}}
    api: {image: busybox, resources: {cpu: 0.5, memory: 256Mi}}
  jobs:
    migrate: {image: busybox}
  databases:
    main: {engine: postgres, storage: 500Mi, resources: {cpu: 0.5, memory: 512Mi}}
"#;

    #[test]
    fn breakdown_lists_every_resource_and_adds_up() {
        let b = PROPOSED.breakdown(&Application::parse(SHOP).unwrap());
        let items = b["items"].as_array().unwrap();
        let names: Vec<&str> = items.iter().map(|i| i["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["main", "api", "web"]);

        let web = &items[2];
        assert_eq!(web["count"], 2);
        assert_eq!(web["reserved"]["cpu"], 0.4);
        // 2 x (0.2 vCPU x 12 + 0.125 GB x 6)
        assert_eq!(web["cost"]["cpu"], 4.8);
        assert_eq!(web["cost"]["memory"], 1.5);
        assert_eq!(web["monthly"], 6.3);

        // 0.5 x 12 + 0.5 x 6 + 500/1024 GB x 0.25, the last rounded to 12 cents
        assert_eq!(items[0]["cost"]["volume"], 0.12);
        assert_eq!(items[0]["monthly"], 9.12);

        let sum: f64 = items.iter().map(|i| i["monthly"].as_f64().unwrap()).sum();
        assert_eq!(b["monthly"].as_f64().unwrap(), (sum * 100.0).round() / 100.0);
        assert_eq!(b["monthly"], 22.92);
        assert_eq!(b["jobs"][0], "migrate");
    }

    #[test]
    fn nothing_reserved_costs_nothing() {
        assert_eq!(PROPOSED.monthly(0.0, 0.0, 0.0), 0.0);
    }

    #[test]
    fn breakdown_counts_database_read_replicas_in_compute_and_storage() {
        let yaml = SHOP.replace("storage: 500Mi,", "storage: 1Gi, readReplicas: 2,");
        let app = Application::parse(&yaml).unwrap();
        let b = PROPOSED.breakdown(&app);
        let main = b["items"].as_array().unwrap().iter().find(|i| i["name"] == "main").unwrap();
        assert_eq!(main["count"], 3);
        assert_eq!(main["reserved"]["cpu"], 1.5);
        assert_eq!(main["reserved"]["memory_mb"], 1536.0);
        assert_eq!(main["reserved"]["volume_mb"], 3072.0);
        assert_eq!(main["cost"]["volume"], 0.75);
    }
}

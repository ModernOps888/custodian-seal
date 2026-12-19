#![forbid(unsafe_code)]

pub mod http;
pub mod incidents;
pub mod ledger;
pub mod orchestrator;

pub use http::{serve_cockpit, CockpitConfig};
pub use incidents::{
    list_incident_catalog, run_all_enterprise_incidents, run_all_enterprise_incidents_with_key,
    run_single_enterprise_incident, run_single_enterprise_incident_with_key,
    EnterpriseIncidentCatalogItem, EnterpriseIncidentResult, EnterpriseProofSuiteSummary,
};
pub use ledger::{DogfoodMetrics, DogfoodRepoSummary, LedgerEntry, RunLedger};
pub use orchestrator::{run_verification_pipeline, VerifyOptions};

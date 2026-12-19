#![forbid(unsafe_code)]

pub mod github;
pub mod http;
pub mod incidents;
pub mod ledger;
pub mod orchestrator;
pub mod workspaces;

pub use github::{
    clone_github_ephemeral, looks_like_github_target, parse_github_target, ClonedGitHubRepo,
    GitHubRef, GitHubTarget,
};
pub use http::{serve_cockpit, CockpitConfig};
pub use incidents::{
    list_incident_catalog, run_all_enterprise_incidents, run_all_enterprise_incidents_with_key,
    run_single_enterprise_incident, run_single_enterprise_incident_with_key,
    EnterpriseIncidentCatalogItem, EnterpriseIncidentResult, EnterpriseProofSuiteSummary,
};
pub use ledger::{ApprovalRecord, DogfoodMetrics, DogfoodRepoSummary, LedgerEntry, RunLedger};
pub use orchestrator::{run_verification_pipeline, VerifyOptions};
pub use workspaces::{
    clean_display_path, is_path_denied, pick_folder_native, validate_new_workspace_path,
    ResolvedWorkspaceItem, WorkspaceEntry, WorkspaceRegistry, WorkspaceRegistryFile,
};

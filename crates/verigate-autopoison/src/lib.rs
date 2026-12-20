#![forbid(unsafe_code)]

pub mod ast_mutators;
pub mod diff;
pub mod mutators;
pub mod runner;

pub use diff::parse_unified_diff;
pub use mutators::{generate_poisons, PoisonCategory, PoisonMutant};
pub use runner::{
    autodetect_test_command, run_autopoisoning, AutopoisonConfig, AutopoisonReport, PoisonOutcome,
    PoisonRunResult, RunnerNotAutoDetectedError,
};

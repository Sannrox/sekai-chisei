//! Checked-in inventory of reusable `SekaiService` RPCs, including governed
//! definition branches, for PostgreSQL parity.
//!
//! The inventory is the fail-closed bridge between `proto/sekai.proto` and the
//! shared SQLite/PostgreSQL evidence harnesses. PostgreSQL may advertise the
//! complete reusable Sekai surface set only when this inventory is complete
//! and every listed evidence path exists (checked by `cargo test`).

use crate::db::graph::POSTGRES_GRAPH_SURFACES;
use crate::db::reusable::{POSTGRES_FOUNDATION_SURFACES, postgres_reusable_capabilities};
use crate::runtime_backend::{
    BackendCapabilities, BackendIdentity, RUNTIME_BACKEND_CONTRACT_VERSION,
};
use serde::Deserialize;
use std::collections::{BTreeSet, HashMap};

/// Fixture evidence paths are repo-relative (`crates/sekai-core/...`, `tests/...`).
/// Crate tests run with cwd = this package, so also accept the crate-relative
/// suffix and paths resolved from `CARGO_MANIFEST_DIR`. Test-only: a running
/// server has no checkout to look in.
#[cfg(test)]
pub(crate) fn repo_evidence_exists(path: &str) -> bool {
    use std::path::Path;
    if Path::new(path).exists() {
        return true;
    }
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    if manifest.join(path).exists() {
        return true;
    }
    if let Some(rest) = path.strip_prefix("crates/sekai-core/")
        && (Path::new(rest).exists() || manifest.join(rest).exists())
    {
        return true;
    }
    manifest.join("../..").join(path).exists()
}

pub const SEKAI_RPC_INVENTORY_VERSION: &str = "sekai.rpc-inventory/v1";
pub const SEKAI_RPC_INVENTORY_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/fixtures/sekai_rpc_inventory/v1.json"
));
pub const SEKAI_SERVICE_PROTO: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../proto/sekai.proto"
));

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcPersistenceKind {
    Persistent,
    Computed,
    Query,
}

/// Product-facing stability tier (#383 / #386). Orthogonal to backend
/// `surfaces` / completeness — do not use this to redefine dual-backend claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProductTier {
    Core,
    #[default]
    Advanced,
    Experimental,
}

impl ProductTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Advanced => "advanced",
            Self::Experimental => "experimental",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "core" => Ok(Self::Core),
            "advanced" => Ok(Self::Advanced),
            "experimental" => Ok(Self::Experimental),
            other => Err(format!(
                "product_tier must be core|advanced|experimental, got {other:?}"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RpcInventoryEntry {
    pub rpc: String,
    pub kind: RpcPersistenceKind,
    pub surfaces: Vec<String>,
    pub evidence: Vec<String>,
    #[serde(default)]
    pub durable_dependencies: Vec<String>,
    /// Product tier for docs/SDKs/agents (#386). Defaults to advanced when absent.
    #[serde(default)]
    pub product_tier: ProductTier,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct InternalSurfaceEvidence {
    pub surface: String,
    pub evidence: Vec<String>,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SekaiRpcInventory {
    pub version: String,
    pub service: String,
    pub proto: String,
    pub entries: Vec<RpcInventoryEntry>,
    pub complete_sekai_surfaces: Vec<String>,
    #[serde(default)]
    pub prerequisite_issues: Vec<u64>,
    #[serde(default)]
    pub evidence_harnesses: Vec<String>,
    #[serde(default)]
    pub internal_surfaces: Vec<InternalSurfaceEvidence>,
}

impl SekaiRpcInventory {
    pub fn load() -> Result<Self, String> {
        let inventory: Self = serde_json::from_str(SEKAI_RPC_INVENTORY_JSON)
            .map_err(|error| format!("parse sekai rpc inventory: {error}"))?;
        inventory.validate()?;
        Ok(inventory)
    }

    /// Checks the embedded inventory against the embedded proto. Runs at server
    /// boot, so it reads no files: the server image ships without the source
    /// tree. Evidence paths are checked by `cargo test` instead.
    pub fn validate(&self) -> Result<(), String> {
        if self.version != SEKAI_RPC_INVENTORY_VERSION {
            return Err(format!(
                "unsupported inventory version {:?}; expected {SEKAI_RPC_INVENTORY_VERSION:?}",
                self.version
            ));
        }
        if self.service != "SekaiService" {
            return Err(format!(
                "inventory service must be SekaiService, got {}",
                self.service
            ));
        }
        if self.proto != "proto/sekai.proto" {
            return Err(format!(
                "inventory proto path must be proto/sekai.proto, got {}",
                self.proto
            ));
        }

        let proto_rpcs = parse_sekai_service_rpcs(SEKAI_SERVICE_PROTO)?;
        let mut seen = BTreeSet::new();
        for entry in &self.entries {
            if entry.rpc.trim().is_empty() {
                return Err("inventory contains empty rpc name".into());
            }
            if !seen.insert(entry.rpc.as_str()) {
                return Err(format!("duplicate inventory rpc {}", entry.rpc));
            }
            if entry.evidence.is_empty() {
                return Err(format!("rpc {} is missing evidence links", entry.rpc));
            }
            // product_tier is always present after deserialize (default advanced).
            match entry.kind {
                RpcPersistenceKind::Persistent => {
                    if entry.surfaces.is_empty() {
                        return Err(format!(
                            "persistent rpc {} must declare at least one surface",
                            entry.rpc
                        ));
                    }
                }
                RpcPersistenceKind::Computed | RpcPersistenceKind::Query => {
                    if entry.durable_dependencies.is_empty() {
                        return Err(format!(
                            "computed/query rpc {} must name durable dependencies",
                            entry.rpc
                        ));
                    }
                }
            }
        }

        let inventory_rpcs = self
            .entries
            .iter()
            .map(|entry| entry.rpc.as_str())
            .collect::<BTreeSet<_>>();
        let missing = proto_rpcs
            .difference(&inventory_rpcs)
            .cloned()
            .collect::<Vec<_>>();
        let stale = inventory_rpcs
            .difference(&proto_rpcs)
            .cloned()
            .collect::<Vec<_>>();
        if !missing.is_empty() || !stale.is_empty() {
            return Err(format!(
                "inventory does not match proto/sekai.proto SekaiService RPCs; missing={missing:?} stale={stale:?}"
            ));
        }

        let complete = self
            .complete_sekai_surfaces
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        for surface in POSTGRES_GRAPH_SURFACES
            .iter()
            .chain(POSTGRES_FOUNDATION_SURFACES.iter())
        {
            if !complete.contains(*surface) {
                return Err(format!(
                    "complete_sekai_surfaces is missing implemented surface {surface}"
                ));
            }
        }
        for entry in &self.entries {
            for surface in &entry.surfaces {
                if !complete.contains(surface.as_str()) {
                    return Err(format!(
                        "rpc {} references surface {surface} outside complete_sekai_surfaces",
                        entry.rpc
                    ));
                }
            }
            for surface in &entry.durable_dependencies {
                if !surface.starts_with("sekai.") {
                    return Err(format!(
                        "rpc {} durable dependency {surface} must be a sekai surface",
                        entry.rpc
                    ));
                }
            }
        }
        for internal in &self.internal_surfaces {
            if internal.evidence.is_empty() {
                return Err(format!(
                    "internal surface {} is missing evidence",
                    internal.surface
                ));
            }
        }

        // Tenant / identity surfaces stay out of the complete and internal sets.
        let named = self
            .complete_sekai_surfaces
            .iter()
            .map(|surface| ("complete_sekai_surfaces", surface))
            .chain(
                self.internal_surfaces
                    .iter()
                    .map(|internal| ("internal_surfaces", &internal.surface)),
            );
        for (list, surface) in named {
            let lower = surface.to_ascii_lowercase();
            for banned in ["tenant", "oidc", "oauth"] {
                if lower.contains(banned) {
                    return Err(format!(
                        "{list} must not include {banned} surface {surface}"
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn all_evidence_paths(&self) -> BTreeSet<&str> {
        let mut paths = BTreeSet::new();
        for entry in &self.entries {
            for path in &entry.evidence {
                paths.insert(path.as_str());
            }
        }
        for internal in &self.internal_surfaces {
            for path in &internal.evidence {
                paths.insert(path.as_str());
            }
        }
        for path in &self.evidence_harnesses {
            paths.insert(path.as_str());
        }
        paths
    }

    pub fn entry(&self, rpc: &str) -> Option<&RpcInventoryEntry> {
        self.entries.iter().find(|entry| entry.rpc == rpc)
    }

    pub fn entries_for_tier(&self, tier: ProductTier) -> impl Iterator<Item = &RpcInventoryEntry> {
        self.entries
            .iter()
            .filter(move |entry| entry.product_tier == tier)
    }

    pub fn by_kind(&self) -> HashMap<&'static str, usize> {
        let mut counts = HashMap::from([
            ("persistent", 0usize),
            ("computed", 0usize),
            ("query", 0usize),
        ]);
        for entry in &self.entries {
            match entry.kind {
                RpcPersistenceKind::Persistent => *counts.get_mut("persistent").unwrap() += 1,
                RpcPersistenceKind::Computed => *counts.get_mut("computed").unwrap() += 1,
                RpcPersistenceKind::Query => *counts.get_mut("query").unwrap() += 1,
            }
        }
        counts
    }

    pub fn by_product_tier(&self) -> HashMap<&'static str, usize> {
        let mut counts = HashMap::from([
            ("core", 0usize),
            ("advanced", 0usize),
            ("experimental", 0usize),
        ]);
        for entry in &self.entries {
            *counts.get_mut(entry.product_tier.as_str()).unwrap() += 1;
        }
        counts
    }
}

pub fn parse_sekai_service_rpcs(proto: &str) -> Result<BTreeSet<&str>, String> {
    let service = proto
        .split("service SekaiService")
        .nth(1)
        .ok_or_else(|| "proto/sekai.proto is missing service SekaiService".to_string())?;
    let body = service
        .split_once('{')
        .and_then(|(_, rest)| rest.rsplit_once('}'))
        .map(|(body, _)| body)
        .ok_or_else(|| "SekaiService body is malformed".to_string())?;
    let mut rpcs = BTreeSet::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("rpc ") {
            let name = rest
                .split_whitespace()
                .next()
                .and_then(|token| token.split('(').next())
                .unwrap_or_default()
                .trim();
            if !name.is_empty() {
                rpcs.insert(name);
            }
        }
    }
    if rpcs.is_empty() {
        return Err("no RPCs found in SekaiService".into());
    }
    Ok(rpcs)
}

/// PostgreSQL capabilities for the complete reusable Sekai surface set.
///
/// This is distinct from community runtime selection: Chisei, gateway, and
/// operations surfaces remain outside the complete-Sekai advertisement.
pub fn postgres_complete_sekai_capabilities() -> Result<BackendCapabilities, String> {
    let inventory = SekaiRpcInventory::load()?;
    let mut surfaces = inventory.complete_sekai_surfaces.clone();
    surfaces.sort();
    surfaces.dedup();
    let capabilities = BackendCapabilities {
        contract_version: RUNTIME_BACKEND_CONTRACT_VERSION.into(),
        backend: BackendIdentity::Postgres,
        reusable_surfaces: surfaces,
        migration_version: None,
    };
    // Complete Sekai still must include every implemented foundation surface.
    let required = postgres_reusable_capabilities().reusable_surfaces;
    let required_refs = required.iter().map(String::as_str).collect::<Vec<_>>();
    capabilities.validate_required(&required_refs)?;
    Ok(capabilities)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_evidence_paths_exist() {
        let inventory = SekaiRpcInventory::load().unwrap();
        for path in inventory.all_evidence_paths() {
            assert!(repo_evidence_exists(path), "missing evidence path {path}");
        }
    }

    #[test]
    fn inventory_matches_proto_and_evidence_paths() {
        let inventory = SekaiRpcInventory::load().expect("inventory must validate");
        assert!(inventory.entry("PutGovernedTransform").is_some());
        assert!(inventory.entry("ListGovernedTransforms").is_some());
        assert!(inventory.entry("ListGovernedTransformRuns").is_some());
        for rpc in [
            "GetGovernedFactVersion",
            "ResolveInvariantSet",
            "GetDefinitionMember",
        ] {
            assert!(inventory.entry(rpc).is_some(), "missing {rpc}");
        }
        for rpc in [
            "PutObjectSecurityPolicyRevision",
            "GetObjectSecurityPolicyRevision",
            "ActivateObjectSecurityPolicies",
            "GetObjectSecurityActivation",
            "PutPurposeAuthorization",
            "RevokePurposeAuthorization",
            "PutClassificationLattice",
            "GetClassificationLattice",
            "ListClearedMarkings",
            "SimulateObjectPolicyChange",
            "QueryCounterfactualView",
            "QueryObjectPolicyAudit",
        ] {
            assert!(inventory.entry(rpc).is_some(), "missing {rpc}");
        }
        assert!(inventory.entry("ApplySourceBatch").is_some());
        assert!(inventory.entry("GetSourceSyncState").is_some());
        assert!(inventory.entry("RegisterSourceTypeDescriptor").is_some());
        assert!(inventory.entry("InspectSourceTypeDescriptor").is_some());
        assert!(inventory.entry("RetireSourceTypeDescriptor").is_some());
        assert!(inventory.entry("CreateDefinitionBranch").is_some());
        assert!(inventory.entry("GetDefinitionBranch").is_some());
        assert!(inventory.entry("ApplyDefinitionBranchEdit").is_some());
        assert!(inventory.entry("CreateDefinitionProposal").is_some());
        assert!(inventory.entry("GetDefinitionProposal").is_some());
        assert!(inventory.entry("ApproveDefinitionProposal").is_some());
        assert!(inventory.entry("MergeDefinitionProposal").is_some());
        assert!(inventory.entry("PutDefinitionCertification").is_some());
        assert!(inventory.entry("GetDefinitionCertificationGate").is_some());
        assert!(inventory.entry("DryRunAgent").is_some());
        assert!(inventory.entry("RunAgentShadow").is_some());
        assert!(inventory.entry("GetAgentShadowReport").is_some());
        assert!(inventory.entry("CloseDefinitionProposal").is_some());
        assert!(inventory.entry("GetPublishedDefinitionRevision").is_some());
        assert!(
            inventory
                .entry("ListPublishedDefinitionRevisions")
                .is_some()
        );
        assert!(inventory.entry("ProposeDefinitionRollback").is_some());
        assert!(inventory.entry("ListDatasetVersions").is_some());
        assert!(inventory.entry("GetDatasetVersion").is_some());
        assert!(inventory.entry("RollbackDataset").is_some());
        assert!(inventory.entry("PutDatasetHealthCheck").is_some());
        assert!(inventory.entry("ListDatasetHealthChecks").is_some());
        assert!(inventory.entry("ListDatasetHealthResults").is_some());
        assert!(inventory.entry("RunDatasetHealthChecks").is_some());
        assert!(inventory.entry("ListDatasetAlerts").is_some());
        assert!(
            inventory
                .entry("ListConsumerViolationNotifications")
                .is_some()
        );
        assert!(
            inventory
                .entry("AcknowledgeConsumerViolationNotification")
                .is_some()
        );
        assert!(inventory.entry("CompareDefinitionRevisions").is_some());
        assert!(inventory.entry("ReportDefinitionConsumerImpact").is_some());
        assert!(
            inventory
                .entry("ClassifyDefinitionRevisionCompatibility")
                .is_some()
        );
        assert!(inventory.entry("ExecuteDefinitionFactMigration").is_some());
        assert!(inventory.entry("GetDefinitionFactMigration").is_some());
        assert!(inventory.entry("ListEvidenceAdapters").is_some());
        assert!(inventory.entry("PutGovernedActionType").is_some());
        assert!(inventory.entry("SubmitActionInstance").is_some());
        assert!(inventory.entry("EvaluateObjectSet").is_some());
        assert!(inventory.entry("ReadObjectChangeSubscription").is_some());
        assert!(inventory.entry("DescribeObjectAction").is_some());
        assert!(inventory.entry("PreviewObjectAction").is_some());
        assert!(inventory.entry("GetActionInstance").is_some());
        assert!(inventory.entry("ListActionInstances").is_some());
        assert!(inventory.entry("GetActionEffect").is_some());
        assert!(inventory.entry("ListActionEffects").is_some());
        assert!(inventory.entry("ClaimActionWork").is_some());
        assert!(inventory.entry("ReportActionClaimEvent").is_some());
        assert!(inventory.entry("ListClaimableActionWork").is_some());
        assert!(inventory.entry("HeartbeatActionClaim").is_some());
        assert!(inventory.entry("AckActionWork").is_some());
        assert!(inventory.entry("ExpandRelations").is_some());
        assert!(inventory.entry("ExplainDerivation").is_some());
        assert!(inventory.by_kind()["persistent"] >= 90);
        assert!(inventory.by_kind()["computed"] >= 1);
        assert!(inventory.entry("CreateObject").is_some());
        assert_eq!(
            inventory.entry("CreateObject").unwrap().product_tier,
            ProductTier::Core
        );
        let tiers = inventory.by_product_tier();
        assert!(
            tiers["core"] >= 30,
            "core pack unexpectedly small: {tiers:?}"
        );
        assert!(tiers["advanced"] >= 50);
        assert_eq!(
            inventory.entries_for_tier(ProductTier::Core).count(),
            tiers["core"]
        );
    }

    #[test]
    fn complete_sekai_capabilities_include_all_foundation_surfaces() {
        let complete = postgres_complete_sekai_capabilities().unwrap();
        let foundations = postgres_reusable_capabilities();
        assert_eq!(complete.backend, BackendIdentity::Postgres);
        for surface in &foundations.reusable_surfaces {
            assert!(
                complete
                    .reusable_surfaces
                    .iter()
                    .any(|item| item == surface),
                "missing {surface}"
            );
        }
        assert!(
            complete
                .reusable_surfaces
                .iter()
                .all(|surface| !surface.to_ascii_lowercase().contains("tenant"))
        );
        let fixture: BackendCapabilities = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/runtime_backend/postgres-sekai-complete-v1.json"
        )))
        .unwrap();
        assert_eq!(complete, fixture);
    }

    #[test]
    fn internal_surfaces_with_identity_names_are_refused() {
        for name in [
            "sekai.tenant-audit",
            "sekai.OIDC-sessions",
            "sekai.oauth-grants",
        ] {
            let mut inventory = SekaiRpcInventory::load().unwrap();
            inventory.internal_surfaces.push(InternalSurfaceEvidence {
                surface: name.into(),
                evidence: vec!["src/lib.rs".into()],
                note: String::new(),
            });
            let refused = inventory.validate().unwrap_err();
            assert!(
                refused.starts_with("internal_surfaces must not include"),
                "{name}: {refused}"
            );
        }
    }

    #[test]
    fn proto_parser_rejects_empty_service() {
        assert!(parse_sekai_service_rpcs("service Other {}").is_err());
    }
}

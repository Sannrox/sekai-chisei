//! Product-loop CLI for ontology-first onboarding (#385 / research #383).
//!
//! Subcommands (under `sekaictl ontology`):
//! - `apply`  — create ontology classes/relations; ensure ObjectTypes when needed
//! - `seed`   — create objects and links under a namespace
//! - `run`    — plan + execute one governed operation (lookup-first friendly)
//! - `first-run` — apply → seed → lookup-first resolve → print receipt id
//!
//! All mutations go through public authenticated gRPC (same ACL/audit as native
//! clients). No second trust path.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tonic::Request;

use chisei_core::lookup_first;
use sekai_admin_client::client::{GatewayClient, connect_sekai};
use sekai_core::sekai::schema::is_builtin_schema_kind;
use sekai_core::sekai::semantic;
use sekai_proto::chisei::chisei_service_client::ChiseiServiceClient;
use sekai_proto::chisei::{
    ExecutePlanRequest, ExecutionInput, ExecutionPlan, GetOperationReceiptRequest,
    PlanExecutionRequest, PlannedChatResponse,
};
use sekai_proto::sekai::sekai_service_client::SekaiServiceClient;
use sekai_proto::sekai::{
    Cardinality as ProtoCardinality, ContextCandidate, ContextRoot, CreateLinkRequest,
    CreateObjectRequest, CreateOntologyClassRequest, CreateOntologyRelationRequest,
    CreateSchemaTypeRequest, ExpandRelationsRequest, ExplainDerivationRequest,
    GetDefinitionBranchRequest, GetOntologyLintReportRequest, Link, Object, ObjectType,
    OntologyClass, OntologyProperty, OntologyRelation, RetrieveContextRequest,
};

type BoxErr = Box<dyn std::error::Error + Send + Sync>;

pub const DOMAIN_DOC_VERSION: &str = "sekai.ontology-product/v1";
pub const SEED_DOC_VERSION: &str = "sekai.seed/v1";

pub fn usage() -> &'static str {
    "sekaictl ontology <inspect|apply|export|import|draft|find|seed|run|first-run|context|expand|explain|lint> ...\n  \
     sekaictl ontology export --namespace <ns> --out <dir> [--target <url-or-socket>]\n  \
     sekaictl ontology import --namespace <ns> --dir <dir> --source-commit <sha> [--target <url-or-socket>]\n  \
     sekaictl ontology draft --discovery <file> --out <dir> [--namespace <ns>] [--update] [--describe [--credential-file <file>]] [--target <url-or-socket>]\n  \
     sekaictl ontology find --namespace <ns> --name <name> [--target <url-or-socket>]\n  \
     sekaictl ontology apply --file <domain.json> [--target <url-or-socket>]\n  \
     sekaictl ontology seed --file <seed.json> [--target <url-or-socket>]\n  \
     sekaictl ontology run --namespace <ns> --task-type <capability> --spec <json-or-@file> [--target ...]\n  \
     sekaictl ontology first-run --domain <domain.json> --seed <seed.json> [--resolve-object <id>] [--target ...]\n  \
     sekaictl ontology context --object <id> [--object <id> ...] [--relation <r>] [--depth <n>] [--entailment] [--target ...]\n  \
     sekaictl ontology expand --namespace <ns> --object <id> [--relation <r>] [--depth <n>] [--entailment] [--target ...]\n  \
     sekaictl ontology explain --namespace <ns> --from <id> --to <id> [--relation <r>] [--entailment] [--target ...]\n  \
     sekaictl ontology lint --namespace <ns> [--branch <id>] [--target ...]\n  \
     sekaictl ontology inspect ...  (see inspect --help path)"
}

fn default_target() -> String {
    std::env::var("CHISEI_GRPC_URL")
        .or_else(|_| std::env::var("SEKAI_SOCKET"))
        .unwrap_or_else(|_| "./data/sekai.sock".into())
}

fn require_flag(args: &[String], flag: &str) -> Result<String, String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
        .ok_or_else(|| format!("{flag} is required"))
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn target_from_args(args: &[String]) -> String {
    flag_value(args, "--target").unwrap_or_else(default_target)
}

// --- Documents ----------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DomainDocument {
    pub version: String,
    #[serde(default)]
    pub classes: Vec<DomainClass>,
    #[serde(default)]
    pub relations: Vec<DomainRelation>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DomainClass {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Object kind used when seeding instances of this class. Empty = no kind bind.
    #[serde(default)]
    pub mapped_kind: String,
    /// When true (or when mapped_kind is non-empty and not builtin), create ObjectType first.
    #[serde(default)]
    pub ensure_kind: bool,
    #[serde(default)]
    pub kind_description: String,
    #[serde(default)]
    pub superclasses: Vec<String>,
    #[serde(default)]
    pub equivalent_classes: Vec<String>,
    #[serde(default)]
    pub disjoint_classes: Vec<String>,
    #[serde(default)]
    pub properties: Vec<DomainProperty>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DomainProperty {
    pub name: String,
    #[serde(rename = "type")]
    pub value_type: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DomainRelation {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub domain: String,
    pub range: String,
    #[serde(default)]
    pub mapped_relation: String,
    #[serde(default)]
    pub inverse: String,
    #[serde(default)]
    pub transitive: bool,
    #[serde(default)]
    pub cardinality: DomainCardinality,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct DomainCardinality {
    #[serde(default)]
    pub min: u32,
    #[serde(default)]
    pub max: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeedDocument {
    pub version: String,
    pub namespace: String,
    #[serde(default)]
    pub objects: Vec<SeedObject>,
    #[serde(default)]
    pub links: Vec<SeedLink>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeedObject {
    pub id: String,
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub external_id: String,
    #[serde(default)]
    pub properties: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeedLink {
    #[serde(default)]
    pub id: String,
    pub from: String,
    pub to: String,
    pub relation: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyReport {
    pub kinds_ensured: Vec<String>,
    pub classes_created: Vec<String>,
    pub relations_created: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedReport {
    pub objects_created: Vec<String>,
    pub links_created: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunReport {
    pub request_id: String,
    pub plan_id: String,
    pub executable: bool,
    pub resolved_model: String,
    pub content_preview: String,
    pub provider: String,
    pub stop_reason: String,
}

pub fn load_domain_document(path: &Path) -> Result<DomainDocument, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("read domain file: {e}"))?;
    parse_domain_document(&raw)
}

pub fn parse_domain_document(raw: &str) -> Result<DomainDocument, String> {
    let value: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("parse domain document: {e}"))?;
    let apply_hints = apply_hints_from_value(&value);
    let wire_version = definition_wire_version(&value);
    let imported = sekai_ontology::parse_definition_document_value(value)
        .map_err(|error| error.to_string())?;
    let mut doc = domain_from_import(imported, wire_version);
    for class in &mut doc.classes {
        if let Some((ensure_kind, kind_description)) = apply_hints.get(&class.name) {
            class.ensure_kind = *ensure_kind;
            class.kind_description = kind_description.clone();
        }
    }
    validate_domain_document(&doc)?;
    Ok(doc)
}

fn definition_wire_version(value: &serde_json::Value) -> String {
    if let Some(version) = value.get("version").and_then(|value| value.as_str()) {
        return version.to_string();
    }
    if value.get("command").and_then(|value| value.as_str()) == Some("export") {
        if let Some(version) = value
            .pointer("/data/version")
            .and_then(|value| value.as_str())
        {
            return version.to_string();
        }
        if value
            .pointer("/data/schema_version")
            .and_then(|value| value.as_u64())
            == Some(1)
        {
            return "1".into();
        }
    }
    if value.get("schema_version").and_then(|value| value.as_u64()) == Some(1) {
        return "1".into();
    }
    String::new()
}

fn apply_hints_from_value(value: &serde_json::Value) -> HashMap<String, (bool, String)> {
    let classes = value
        .get("data")
        .and_then(|data| data.get("classes"))
        .or_else(|| value.get("classes"))
        .and_then(|classes| classes.as_array())
        .cloned()
        .unwrap_or_default();
    let mut hints = HashMap::new();
    for class in classes {
        let name = class
            .get("name")
            .and_then(|name| name.as_str())
            .unwrap_or_default()
            .to_string();
        if name.is_empty() {
            continue;
        }
        hints.insert(
            name,
            (
                class
                    .get("ensure_kind")
                    .and_then(|value| value.as_bool())
                    .unwrap_or(false),
                class
                    .get("kind_description")
                    .and_then(|value| value.as_str())
                    .unwrap_or_default()
                    .to_string(),
            ),
        );
    }
    hints
}

fn domain_from_import(imported: sekai_ontology::ImportDocument, version: String) -> DomainDocument {
    DomainDocument {
        version,
        classes: imported
            .classes
            .into_iter()
            .map(|class| DomainClass {
                name: class.name,
                description: class.description,
                mapped_kind: class.mapped_kind,
                ensure_kind: false,
                kind_description: String::new(),
                superclasses: class.superclasses,
                equivalent_classes: class.equivalent_classes,
                disjoint_classes: class.disjoint_classes,
                properties: class
                    .properties
                    .into_iter()
                    .map(|property| DomainProperty {
                        name: property.name,
                        value_type: property.value_type,
                        required: property.required,
                        description: property.description,
                    })
                    .collect(),
            })
            .collect(),
        relations: imported
            .relations
            .into_iter()
            .map(|relation| DomainRelation {
                name: relation.name,
                description: relation.description,
                domain: relation.domain,
                range: relation.range,
                mapped_relation: relation.mapped_relation,
                inverse: relation.inverse,
                transitive: relation.transitive,
                cardinality: DomainCardinality {
                    min: relation.cardinality.min,
                    max: relation.cardinality.max,
                },
            })
            .collect(),
    }
}

pub fn validate_domain_document(doc: &DomainDocument) -> Result<(), String> {
    if !matches!(
        doc.version.as_str(),
        DOMAIN_DOC_VERSION | sekai_ontology::DEFINITION_DOC_VERSION | "1"
    ) {
        return Err(format!(
            "domain document version must be {DOMAIN_DOC_VERSION}, {}, or portable schema_version 1, got {:?}",
            sekai_ontology::DEFINITION_DOC_VERSION,
            doc.version
        ));
    }
    if doc.classes.is_empty() && doc.relations.is_empty() {
        return Err("domain document must list at least one class or relation".into());
    }
    for class in &doc.classes {
        if class.name.trim().is_empty() {
            return Err("class name must not be empty".into());
        }
        if class.name.len() > 128 {
            return Err(format!("class name {:?} is too long", class.name));
        }
    }
    for rel in &doc.relations {
        if rel.name.trim().is_empty() {
            return Err("relation name must not be empty".into());
        }
        if rel.domain.trim().is_empty() || rel.range.trim().is_empty() {
            return Err(format!("relation {:?} requires domain and range", rel.name));
        }
    }
    Ok(())
}

pub fn load_seed_document(path: &Path) -> Result<SeedDocument, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("read seed file: {e}"))?;
    parse_seed_document(&raw)
}

pub fn parse_seed_document(raw: &str) -> Result<SeedDocument, String> {
    let doc: SeedDocument =
        serde_json::from_str(raw).map_err(|e| format!("parse seed document: {e}"))?;
    validate_seed_document(&doc)?;
    Ok(doc)
}

pub fn validate_seed_document(doc: &SeedDocument) -> Result<(), String> {
    if doc.version != SEED_DOC_VERSION {
        return Err(format!(
            "seed document version must be {SEED_DOC_VERSION}, got {:?}",
            doc.version
        ));
    }
    if doc.namespace.trim().is_empty() {
        return Err("seed document namespace must not be empty".into());
    }
    if doc.objects.is_empty() {
        return Err("seed document must list at least one object".into());
    }
    for obj in &doc.objects {
        if obj.id.trim().is_empty() || obj.kind.trim().is_empty() || obj.name.trim().is_empty() {
            return Err("each seed object requires id, kind, and name".into());
        }
    }
    for link in &doc.links {
        if link.from.trim().is_empty()
            || link.to.trim().is_empty()
            || link.relation.trim().is_empty()
        {
            return Err("each seed link requires from, to, and relation".into());
        }
    }
    Ok(())
}

/// Whether apply should call CreateSchemaType for this class before the ontology class.
pub fn should_ensure_kind(class: &DomainClass) -> bool {
    let kind = class.mapped_kind.trim();
    if kind.is_empty() {
        return false;
    }
    if class.ensure_kind {
        return true;
    }
    // Ontology create requires mapped_kind schema to exist when set.
    // Builtins already exist; custom kinds need ensure.
    !is_builtin_schema_kind(kind)
}

// --- gRPC apply / seed / run --------------------------------------------------

/// Orders the document's classes so each comes after the superclasses it names
/// that the same document defines. Superclasses defined elsewhere impose no
/// order, and independent classes keep document order. A superclass cycle
/// inside the document is refused, naming the classes in it.
fn classes_parent_first(classes: &[DomainClass]) -> Result<Vec<&DomainClass>, String> {
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        Unvisited,
        Visiting,
        Done,
    }
    let index: HashMap<&str, usize> = classes
        .iter()
        .enumerate()
        .map(|(position, class)| (class.name.as_str(), position))
        .collect();
    let mut marks = vec![Mark::Unvisited; classes.len()];
    let mut ordered = Vec::with_capacity(classes.len());
    // Depth-first from each class in document order; `path` holds the chain
    // being visited so a cycle can be reported by name.
    fn visit<'a>(
        position: usize,
        classes: &'a [DomainClass],
        index: &HashMap<&str, usize>,
        marks: &mut [Mark],
        path: &mut Vec<usize>,
        ordered: &mut Vec<&'a DomainClass>,
    ) -> Result<(), String> {
        match marks[position] {
            Mark::Done => return Ok(()),
            Mark::Visiting => {
                let start = path
                    .iter()
                    .position(|&entry| entry == position)
                    .unwrap_or(0);
                let mut cycle: Vec<&str> = path[start..]
                    .iter()
                    .map(|&entry| classes[entry].name.as_str())
                    .collect();
                cycle.push(classes[position].name.as_str());
                return Err(format!(
                    "superclass cycle in the document: {}",
                    cycle.join(" -> ")
                ));
            }
            Mark::Unvisited => {}
        }
        marks[position] = Mark::Visiting;
        path.push(position);
        for superclass in &classes[position].superclasses {
            if let Some(&parent) = index.get(superclass.as_str()) {
                visit(parent, classes, index, marks, path, ordered)?;
            }
        }
        path.pop();
        marks[position] = Mark::Done;
        ordered.push(&classes[position]);
        Ok(())
    }
    let mut path = Vec::new();
    for position in 0..classes.len() {
        visit(
            position,
            classes,
            &index,
            &mut marks,
            &mut path,
            &mut ordered,
        )?;
    }
    Ok(ordered)
}

pub async fn apply_domain(target: &str, doc: &DomainDocument) -> Result<ApplyReport, BoxErr> {
    // Ordered before connecting so a superclass cycle fails without any RPC.
    let classes = classes_parent_first(&doc.classes)?;
    let channel = connect_sekai(target).await?;
    let mut client = SekaiServiceClient::new(channel);
    let mut report = ApplyReport {
        kinds_ensured: Vec::new(),
        classes_created: Vec::new(),
        relations_created: Vec::new(),
    };

    for class in classes {
        if should_ensure_kind(class) {
            let kind = class.mapped_kind.trim();
            let description = if class.kind_description.trim().is_empty() {
                format!("Object kind for ontology class {}", class.name)
            } else {
                class.kind_description.clone()
            };
            let response = client
                .create_schema_type(Request::new(CreateSchemaTypeRequest {
                    r#type: Some(ObjectType {
                        kind: kind.to_string(),
                        description,
                        properties: Vec::new(),
                        is_builtin: false,
                        implements: Vec::new(),
                    }),
                }))
                .await;
            match response {
                Ok(_) => report.kinds_ensured.push(kind.to_string()),
                Err(status) if status.code() == tonic::Code::AlreadyExists => {
                    // Idempotent re-apply.
                }
                Err(status)
                    if status.message().contains("already")
                        || status.message().contains("exists") =>
                {
                    // Some paths return invalid_argument for duplicates.
                }
                Err(status) => {
                    // If kind already registered, create_schema_type may still
                    // fail validation on replace; treat "already present" soft.
                    let msg = status.message().to_string();
                    if msg.contains("builtin") {
                        return Err(format!(
                            "ensure kind {kind:?} failed: {msg} (do not ensure_kind for builtins)"
                        )
                        .into());
                    }
                    // Retry path: list is expensive; re-attempt ontology after soft fail only when
                    // message indicates conflict. Otherwise surface.
                    if !msg.contains("duplicate") && !msg.contains("already") {
                        // Kind may already be loaded from a prior apply; continue and let
                        // ontology create fail closed if missing.
                        eprintln!("warning: ensure kind {kind:?}: {msg}");
                    }
                }
            }
        }

        let created = client
            .create_ontology_class(Request::new(CreateOntologyClassRequest {
                class: Some(OntologyClass {
                    name: class.name.clone(),
                    description: class.description.clone(),
                    superclasses: class.superclasses.clone(),
                    equivalent_classes: class.equivalent_classes.clone(),
                    disjoint_classes: class.disjoint_classes.clone(),
                    properties: class
                        .properties
                        .iter()
                        .map(|property| OntologyProperty {
                            name: property.name.clone(),
                            r#type: property.value_type.clone(),
                            required: property.required,
                            description: property.description.clone(),
                        })
                        .collect(),
                    is_builtin: false,
                    mapped_kind: class.mapped_kind.clone(),
                }),
            }))
            .await;
        match created {
            Ok(_) => report.classes_created.push(class.name.clone()),
            Err(status) => {
                let msg = status.message().to_string();
                if msg.contains("already") || msg.contains("exists") || msg.contains("duplicate") {
                    eprintln!("warning: class {:?} already present: {msg}", class.name);
                } else if status.code() == tonic::Code::Unavailable {
                    // Lock contention, not a mapped_kind problem: no schema hint.
                    return Err(format!(
                        "create ontology class {:?}: store busy, retry: {msg}",
                        class.name
                    )
                    .into());
                } else if msg.contains("superclass") {
                    return Err(format!(
                        "create ontology class {:?}: {msg}. Hint: each superclass must be defined in this document or already applied.",
                        class.name
                    )
                    .into());
                } else {
                    return Err(format!(
                        "create ontology class {:?}: {msg}. Hint: mapped_kind must exist as a schema type (apply ensures non-builtin kinds; builtins need no ensure).",
                        class.name
                    )
                    .into());
                }
            }
        }
    }

    for rel in &doc.relations {
        let created = client
            .create_ontology_relation(Request::new(CreateOntologyRelationRequest {
                relation: Some(OntologyRelation {
                    name: rel.name.clone(),
                    description: rel.description.clone(),
                    domain: rel.domain.clone(),
                    range: rel.range.clone(),
                    cardinality: Some(ProtoCardinality {
                        min: rel.cardinality.min,
                        max: rel.cardinality.max,
                    }),
                    inverse: rel.inverse.clone(),
                    transitive: rel.transitive,
                    is_builtin: false,
                    mapped_relation: if rel.mapped_relation.is_empty() {
                        rel.name.clone()
                    } else {
                        rel.mapped_relation.clone()
                    },
                }),
            }))
            .await;
        match created {
            Ok(_) => report.relations_created.push(rel.name.clone()),
            Err(status) => {
                let msg = status.message().to_string();
                if msg.contains("already") || msg.contains("exists") || msg.contains("duplicate") {
                    eprintln!("warning: relation {:?} already present: {msg}", rel.name);
                } else {
                    return Err(format!("create ontology relation {:?}: {msg}", rel.name).into());
                }
            }
        }
    }

    Ok(report)
}

pub async fn seed_graph(target: &str, doc: &SeedDocument) -> Result<SeedReport, BoxErr> {
    let channel = connect_sekai(target).await?;
    let mut client = SekaiServiceClient::new(channel);
    let mut report = SeedReport {
        objects_created: Vec::new(),
        links_created: Vec::new(),
    };

    for obj in &doc.objects {
        let created = client
            .create_object(Request::new(CreateObjectRequest {
                object: Some(Object {
                    revision: String::new(),
                    id: obj.id.clone(),
                    kind: obj.kind.clone(),
                    name: obj.name.clone(),
                    namespace: doc.namespace.clone(),
                    external_id: obj.external_id.clone(),
                    properties: obj.properties.clone(),
                    created: 0,
                    updated: 0,
                }),
                lease_precondition: None,
            }))
            .await;
        match created {
            Ok(_) => report.objects_created.push(obj.id.clone()),
            Err(status) => {
                let msg = status.message().to_string();
                if msg.contains("already") || msg.contains("exists") || msg.contains("UNIQUE") {
                    eprintln!("warning: object {:?} already present: {msg}", obj.id);
                } else {
                    return Err(format!(
                        "create object {:?}: {msg}. Hint: untyped kinds use CreateObject; a published type revision writes through SubmitActionInstance or source sync.",
                        obj.id
                    )
                    .into());
                }
            }
        }
    }

    for (idx, link) in doc.links.iter().enumerate() {
        let id = if link.id.trim().is_empty() {
            format!("link-{}-{}", link.relation, idx)
        } else {
            link.id.clone()
        };
        let created = client
            .create_link(Request::new(CreateLinkRequest {
                link: Some(Link {
                    id: id.clone(),
                    from_id: link.from.clone(),
                    to_id: link.to.clone(),
                    relation: link.relation.clone(),
                    created: 0,
                }),
                fail_if_exists: false,
            }))
            .await;
        match created {
            Ok(_) => report.links_created.push(id),
            Err(status) => {
                return Err(format!("create link {id:?}: {}", status.message()).into());
            }
        }
    }

    Ok(report)
}

pub async fn plan_and_execute(
    target: &str,
    namespace: &str,
    task_type: &str,
    spec: &str,
) -> Result<RunReport, BoxErr> {
    let channel = connect_sekai(target).await?;
    let mut client = ChiseiServiceClient::new(channel);
    let request_id = format!("product-loop-{}", uuid::Uuid::new_v4().simple());
    let input = ExecutionInput {
        request_id: request_id.clone(),
        namespace: namespace.to_string(),
        spec: spec.to_string(),
        preferred_model: String::new(),
        preferred_runtime: String::new(),
        task_type: task_type.to_string(),
        priority: 5,
        user_id: String::new(),
        estimated_tokens: 0,
        messages: Vec::new(),
        tools: Vec::new(),
        system: String::new(),
        max_tokens: 256,
        task_class: String::new(),
        logical_operation_id: String::new(),
        attempt_id: String::new(),
        route_override: String::new(),
        learning_pin: None,
        budget_work_unit: String::new(),
        action_claim: None,
    };

    let plan = plan_execution(&mut client, input).await?;

    let plan_id = plan.plan_id.clone();
    let executable = plan.executable;
    let resolved_model = plan.resolved_model.clone();

    if !executable {
        return Ok(RunReport {
            request_id,
            plan_id,
            executable: false,
            resolved_model,
            content_preview: String::new(),
            provider: String::new(),
            stop_reason: "plan_not_executable".into(),
        });
    }

    let response = execute_plan(&mut client, plan).await?;

    let (content, provider, stop_reason) =
        (response.content, response.provider, response.stop_reason);
    let preview: String = content.chars().take(240).collect();

    Ok(RunReport {
        request_id,
        plan_id,
        executable: true,
        resolved_model,
        content_preview: preview,
        provider,
        stop_reason,
    })
}

/// Plans one governed execution. Chisei admits or refuses it: namespace
/// policy, route, budget and egress are decided here, never in the client.
pub(crate) async fn plan_execution(
    client: &mut ChiseiServiceClient<GatewayClient>,
    input: ExecutionInput,
) -> Result<ExecutionPlan, tonic::Status> {
    client
        .plan_execution(Request::new(PlanExecutionRequest {
            routing_profile_id: String::new(),
            input: Some(input),
            gunshi_allocation: None,
        }))
        .await?
        .into_inner()
        .plan
        .ok_or_else(|| tonic::Status::internal("plan_execution returned empty plan"))
}

/// Executes an admitted plan and returns the final response of its stream.
pub(crate) async fn execute_plan(
    client: &mut ChiseiServiceClient<GatewayClient>,
    plan: ExecutionPlan,
) -> Result<PlannedChatResponse, BoxErr> {
    let mut stream = client
        .execute_plan_stream(Request::new(ExecutePlanRequest { plan: Some(plan) }))
        .await?
        .into_inner();
    let mut response = None;
    while let Some(event) = stream.message().await? {
        if event.response.is_some() {
            response = event.response;
        }
    }
    Ok(response.ok_or("execution stream returned no response")?)
}

pub async fn fetch_receipt_json(target: &str, request_id: &str) -> Result<String, BoxErr> {
    let channel = connect_sekai(target).await?;
    let mut client = ChiseiServiceClient::new(channel);
    let response = client
        .get_operation_receipt(Request::new(GetOperationReceiptRequest {
            operation_id: String::new(),
            request_id: request_id.to_string(),
            caller_scope: String::new(),
            attempt: 0,
        }))
        .await?
        .into_inner();
    Ok(response.receipt_json)
}

// --- Semantic reads -------------------------------------------------------------

fn flag_values(args: &[String], flag: &str) -> Vec<String> {
    args.windows(2)
        .filter(|window| window[0] == flag)
        .map(|window| window[1].clone())
        .collect()
}

fn reasoning_mode(args: &[String]) -> String {
    if args.iter().any(|arg| arg == "--entailment") {
        "entailment".into()
    } else {
        String::new()
    }
}

fn depth(args: &[String]) -> Result<u32, String> {
    flag_value(args, "--depth")
        .map(|value| {
            value
                .parse::<u32>()
                .map_err(|error| format!("--depth: {error}"))
        })
        .transpose()
        .map(|depth| depth.unwrap_or(1))
}

fn object_root(object_id: String) -> ContextRoot {
    ContextRoot {
        object_id,
        external_id: String::new(),
        link_id: String::new(),
    }
}

fn print_candidates(candidates: &[ContextCandidate]) {
    for candidate in candidates {
        let object = candidate.object.clone().unwrap_or_default();
        println!(
            "  object: {} kind={} depth={} via={} derived={}",
            object.id,
            object.kind,
            candidate.depth,
            if candidate.via_relation.is_empty() {
                "-"
            } else {
                candidate.via_relation.as_str()
            },
            candidate
                .explanation
                .as_ref()
                .is_some_and(|explanation| explanation.derived)
        );
    }
}

fn print_links(links: &[Link]) {
    for link in links {
        println!(
            "  link: {} -[{}]-> {}",
            link.from_id, link.relation, link.to_id
        );
    }
}

async fn retrieve_context(target: &str, args: &[String]) -> Result<(), BoxErr> {
    let roots = flag_values(args, "--object");
    if roots.is_empty() {
        return Err(std::io::Error::other("--object is required").into());
    }
    let response = SekaiServiceClient::new(connect_sekai(target).await?)
        .retrieve_context(RetrieveContextRequest {
            roots: roots.into_iter().map(object_root).collect(),
            relations: flag_values(args, "--relation"),
            max_depth: depth(args).map_err(std::io::Error::other)?,
            reasoning_mode: reasoning_mode(args),
            ..Default::default()
        })
        .await?
        .into_inner();
    println!(
        "context: candidates={} links={} truncated={} revision={}",
        response.candidates.len(),
        response.links.len(),
        response.truncated,
        response.ontology_revision
    );
    print_candidates(&response.candidates);
    print_links(&response.links);
    Ok(())
}

async fn expand_relations(target: &str, args: &[String]) -> Result<(), BoxErr> {
    let namespace = require_flag(args, "--namespace").map_err(std::io::Error::other)?;
    let object = require_flag(args, "--object").map_err(std::io::Error::other)?;
    let response = SekaiServiceClient::new(connect_sekai(target).await?)
        .expand_relations(ExpandRelationsRequest {
            namespace,
            root: Some(object_root(object)),
            relations: flag_values(args, "--relation"),
            reasoning_mode: reasoning_mode(args),
            max_depth: depth(args).map_err(std::io::Error::other)?,
            ..Default::default()
        })
        .await?
        .into_inner();
    println!(
        "expand: candidates={} links={} truncated={} mode={} revision={}",
        response.candidates.len(),
        response.links.len(),
        response.truncated,
        if response.reasoning_mode.is_empty() {
            "asserted_only"
        } else {
            response.reasoning_mode.as_str()
        },
        response.ontology_revision
    );
    print_candidates(&response.candidates);
    print_links(&response.links);
    Ok(())
}

async fn explain_derivation(target: &str, args: &[String]) -> Result<(), BoxErr> {
    let namespace = require_flag(args, "--namespace").map_err(std::io::Error::other)?;
    let from = require_flag(args, "--from").map_err(std::io::Error::other)?;
    let to = require_flag(args, "--to").map_err(std::io::Error::other)?;
    let response = SekaiServiceClient::new(connect_sekai(target).await?)
        .explain_derivation(ExplainDerivationRequest {
            namespace,
            from: Some(object_root(from)),
            to: Some(object_root(to)),
            relations: flag_values(args, "--relation"),
            reasoning_mode: reasoning_mode(args),
            ..Default::default()
        })
        .await?
        .into_inner();
    let explanation = response.explanation.unwrap_or_default();
    println!(
        "explain: found={} derived={} steps={} truncated={} revision={}",
        response.found,
        explanation.derived,
        explanation.steps.len(),
        response.truncated,
        response.ontology_revision
    );
    for evidence in &response.evidence_refs {
        println!("  evidence: {evidence}");
    }
    Ok(())
}

/// Prints the namespace's lint findings, one per line. It reports and does
/// not gate: blocking a proposal on findings is the proposal gate's job.
async fn lint_namespace(target: &str, args: &[String]) -> Result<(), BoxErr> {
    let namespace = require_flag(args, "--namespace").map_err(std::io::Error::other)?;
    let branch_id = flag_value(args, "--branch").unwrap_or_default();
    let mut client = SekaiServiceClient::new(connect_sekai(target).await?);
    let report = client
        .get_ontology_lint_report(GetOntologyLintReportRequest {
            namespace: namespace.clone(),
            branch_id: branch_id.clone(),
        })
        .await?
        .into_inner();
    // A server without branch lint answers for the published revision.
    if !branch_id.is_empty() {
        let head = client
            .get_definition_branch(GetDefinitionBranchRequest {
                namespace,
                branch_id,
            })
            .await?
            .into_inner()
            .branch
            .map(|branch| branch.head_revision_digest)
            .unwrap_or_default();
        if head != report.revision_digest {
            return Err(std::io::Error::other(
                "the server linted a different revision than the branch head; it may not support branch lint",
            )
            .into());
        }
    }
    for finding in &report.findings {
        let property = if finding.property.is_empty() {
            String::new()
        } else {
            format!(".{}", finding.property)
        };
        let suppressed = if finding.suppressed {
            format!(" (suppressed: {})", finding.suppression_reason)
        } else {
            String::new()
        };
        println!(
            "{} {} {}:{}{} {}{}",
            finding.severity,
            finding.rule,
            finding.subject_kind,
            finding.subject_id,
            property,
            finding.detail,
            suppressed
        );
    }
    println!(
        "lint: findings={} complete={} revision={}",
        report.findings.len(),
        report.complete,
        report.revision_digest
    );
    Ok(())
}

// --- CLI entry ----------------------------------------------------------------

/// One line per changed definition, then the compatibility verdict, so an
/// incompatible change is visible before anyone reviews the proposal.
fn print_import_outcome(namespace: &str, outcome: &crate::ontology_import::ImportOutcome) {
    use crate::ontology_import::ImportOutcome;
    let ImportOutcome::Proposed(proposal) = outcome else {
        println!("{namespace}: tree matches the published definitions; no proposal opened");
        return;
    };
    let crate::ontology_import::ImportProposal {
        proposal_id,
        preview,
        compatibility,
        lint_findings,
        lint_complete,
    } = proposal.as_ref();
    println!("{namespace}: opened proposal {proposal_id}");
    for (change, members) in [
        ("added", &preview.added),
        ("changed", &preview.changed),
        ("removed", &preview.removed),
    ] {
        for member in members {
            println!("  {change} {}/{}", member.member_kind, member.member_id);
        }
    }
    println!("compatibility: {}", compatibility.class);
    for reason in &compatibility.reasons {
        println!(
            "  {} {}/{}: {}{}",
            reason.class,
            reason.member_kind,
            reason.member_id,
            reason.code,
            if reason.property.is_empty() {
                String::new()
            } else {
                format!(" ({})", reason.property)
            }
        );
    }
    // The merge gate refuses an unsuppressed error finding (#1687).
    let blocking = lint_findings
        .iter()
        .filter(|finding| finding.severity == "error" && !finding.suppressed)
        .count();
    println!(
        "lint: {} finding(s), {blocking} blocking the merge{}",
        lint_findings.len(),
        if *lint_complete {
            ""
        } else {
            " (judged on the consumers you may see)"
        }
    );
    for finding in lint_findings {
        println!(
            "  {} {} {}/{}{}: {}",
            finding.severity,
            finding.rule,
            finding.subject_kind,
            finding.subject_id,
            if finding.suppressed {
                " (suppressed)"
            } else {
                ""
            },
            finding.detail
        );
    }
}

pub async fn run_ontology_product_command(args: Vec<String>) -> Result<(), BoxErr> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(std::io::Error::other(usage()).into());
    };
    match sub {
        "export" => {
            let rest = &args[1..];
            let namespace = require_flag(rest, "--namespace").map_err(std::io::Error::other)?;
            let out = require_flag(rest, "--out").map_err(std::io::Error::other)?;
            let files = crate::ontology_export::export(
                &target_from_args(rest),
                &namespace,
                Path::new(&out),
            )
            .await?;
            println!("exported {namespace}: {files} files to {out}");
            Ok(())
        }
        "import" => {
            let rest = &args[1..];
            let namespace = require_flag(rest, "--namespace").map_err(std::io::Error::other)?;
            let dir = require_flag(rest, "--dir").map_err(std::io::Error::other)?;
            let commit = require_flag(rest, "--source-commit").map_err(std::io::Error::other)?;
            let outcome = crate::ontology_import::import(
                &target_from_args(rest),
                &namespace,
                Path::new(&dir),
                &commit,
            )
            .await?;
            print_import_outcome(&namespace, &outcome);
            Ok(())
        }
        "draft" => {
            let rest = &args[1..];
            let discovery = require_flag(rest, "--discovery").map_err(std::io::Error::other)?;
            let out = require_flag(rest, "--out").map_err(std::io::Error::other)?;
            let namespace = flag_value(rest, "--namespace");
            // Given without a file is an error, never a run as the operator.
            let credential_file = if rest.iter().any(|arg| arg.starts_with("--credential-file")) {
                Some(require_flag(rest, "--credential-file").map_err(std::io::Error::other)?)
            } else {
                None
            };
            // Read again for every request, so a refreshed file takes effect.
            let token = || {
                let path = credential_file.as_deref().unwrap_or_default();
                std::fs::read_to_string(path)
                    .map_err(|_| format!("credential file {path} is unreadable"))
            };
            let outcome = crate::ontology_draft::run(
                &target_from_args(rest),
                Path::new(&discovery),
                Path::new(&out),
                crate::ontology_draft::DraftOptions {
                    namespace: namespace.as_deref(),
                    update: rest.iter().any(|flag| flag == "--update"),
                    describe: rest.iter().any(|flag| flag == "--describe"),
                    identity: credential_file
                        .is_some()
                        .then(|| crate::ontology_describe::Identity::new(&token)),
                },
            )
            .await?;
            println!("drafted {} files to {out}", outcome.files);
            if let Some(described) = &outcome.described {
                println!(
                    "described with model {} (request {}, plan {}, prompt {}); every proposed text is unreviewed",
                    described.model,
                    described.request_id,
                    described.plan_id,
                    described.prompt_digest
                );
                if let Some(principal) = &described.requested_by {
                    println!("requested by {principal}");
                }
            }
            for path in &outcome.removed {
                println!("removed {path}");
            }
            for change in &outcome.changes {
                println!("{change}");
            }
            for decision in &outcome.stale {
                println!("stale decision, the source no longer has its subject: {decision}");
            }
            Ok(())
        }
        "find" => {
            let rest = &args[1..];
            let namespace = require_flag(rest, "--namespace").map_err(std::io::Error::other)?;
            let name = require_flag(rest, "--name").map_err(std::io::Error::other)?;
            let found =
                crate::ontology_find::find(&target_from_args(rest), &namespace, &name).await?;
            if found.is_empty() {
                println!("no published type or property goes by {name:?}");
            }
            for hit in &found {
                println!(
                    "{}/{}{} by {}{}",
                    hit.member_kind,
                    hit.member_id,
                    hit.property
                        .as_deref()
                        .map(|property| format!(" property {property}"))
                        .unwrap_or_default(),
                    hit.field,
                    if hit.unreviewed { " (unreviewed)" } else { "" }
                );
            }
            Ok(())
        }
        "apply" => {
            let rest = &args[1..];
            let file = require_flag(rest, "--file").map_err(std::io::Error::other)?;
            let target = target_from_args(rest);
            let doc = load_domain_document(Path::new(&file)).map_err(std::io::Error::other)?;
            let report = apply_domain(&target, &doc).await?;
            println!(
                "applied domain: kinds={} classes={} relations={}",
                report.kinds_ensured.len(),
                report.classes_created.len(),
                report.relations_created.len()
            );
            for k in &report.kinds_ensured {
                println!("  kind ensured: {k}");
            }
            for c in &report.classes_created {
                println!("  class: {c}");
            }
            for r in &report.relations_created {
                println!("  relation: {r}");
            }
            Ok(())
        }
        "seed" => {
            let rest = &args[1..];
            let file = require_flag(rest, "--file").map_err(std::io::Error::other)?;
            let target = target_from_args(rest);
            let doc = load_seed_document(Path::new(&file)).map_err(std::io::Error::other)?;
            let report = seed_graph(&target, &doc).await?;
            println!(
                "seeded namespace {:?}: objects={} links={}",
                doc.namespace,
                report.objects_created.len(),
                report.links_created.len()
            );
            for id in &report.objects_created {
                println!("  object: {id}");
            }
            for id in &report.links_created {
                println!("  link: {id}");
            }
            Ok(())
        }
        "run" => {
            let rest = &args[1..];
            let namespace = require_flag(rest, "--namespace").map_err(std::io::Error::other)?;
            let task_type = require_flag(rest, "--task-type").map_err(std::io::Error::other)?;
            let spec_arg = require_flag(rest, "--spec").map_err(std::io::Error::other)?;
            let target = target_from_args(rest);
            let spec = load_spec(&spec_arg).map_err(std::io::Error::other)?;
            let report = plan_and_execute(&target, &namespace, &task_type, &spec).await?;
            println!(
                "run request_id={} plan_id={} executable={} model={} provider={} stop={}",
                report.request_id,
                report.plan_id,
                report.executable,
                report.resolved_model,
                report.provider,
                report.stop_reason
            );
            if !report.content_preview.is_empty() {
                println!("content: {}", report.content_preview);
            }
            Ok(())
        }
        "first-run" => {
            let rest = &args[1..];
            let domain_path = require_flag(rest, "--domain").map_err(std::io::Error::other)?;
            let seed_path = require_flag(rest, "--seed").map_err(std::io::Error::other)?;
            let target = target_from_args(rest);
            let resolve_object = flag_value(rest, "--resolve-object");

            let domain =
                load_domain_document(Path::new(&domain_path)).map_err(std::io::Error::other)?;
            let seed = load_seed_document(Path::new(&seed_path)).map_err(std::io::Error::other)?;

            let apply = apply_domain(&target, &domain).await?;
            println!(
                "1/3 apply: kinds={} classes={} relations={}",
                apply.kinds_ensured.len(),
                apply.classes_created.len(),
                apply.relations_created.len()
            );

            let seeded = seed_graph(&target, &seed).await?;
            println!(
                "2/3 seed: objects={} links={}",
                seeded.objects_created.len(),
                seeded.links_created.len()
            );

            let object_id = resolve_object
                .or_else(|| seed.objects.first().map(|o| o.id.clone()))
                .ok_or_else(|| std::io::Error::other("seed has no objects to resolve"))?;
            let spec = serde_json::to_string(&lookup_first::ResolveRefInput {
                object_id: object_id.clone(),
                ..Default::default()
            })?;

            let run = plan_and_execute(
                &target,
                &seed.namespace,
                semantic::CAPABILITY_RESOLVE_REF,
                &spec,
            )
            .await?;
            println!(
                "3/3 run: request_id={} executable={} provider={} stop={}",
                run.request_id, run.executable, run.provider, run.stop_reason
            );
            if !run.content_preview.is_empty() {
                println!("content: {}", run.content_preview);
            }

            match fetch_receipt_json(&target, &run.request_id).await {
                Ok(json) if !json.is_empty() => {
                    println!(
                        "receipt: available for request_id={} (use: sekaictl receipt {} --request-id)",
                        run.request_id, run.request_id
                    );
                }
                Ok(_) => {
                    println!(
                        "receipt: empty or not yet visible; try sekaictl receipt {} --request-id",
                        run.request_id
                    );
                }
                Err(err) => {
                    eprintln!(
                        "receipt: fetch failed ({err}); try sekaictl receipt {} --request-id",
                        run.request_id
                    );
                }
            }
            Ok(())
        }
        "context" => retrieve_context(&target_from_args(&args[1..]), &args[1..]).await,
        "expand" => expand_relations(&target_from_args(&args[1..]), &args[1..]).await,
        "explain" => explain_derivation(&target_from_args(&args[1..]), &args[1..]).await,
        "lint" => lint_namespace(&target_from_args(&args[1..]), &args[1..]).await,
        "inspect" => Err(std::io::Error::other(
            "use sekaictl ontology inspect via the main dispatcher",
        )
        .into()),
        _ => Err(std::io::Error::other(usage()).into()),
    }
}

fn load_spec(arg: &str) -> Result<String, String> {
    if let Some(path) = arg.strip_prefix('@') {
        std::fs::read_to_string(PathBuf::from(path)).map_err(|e| format!("read --spec file: {e}"))
    } else {
        Ok(arg.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sekai_core::db::runtime_db::RuntimeDb;
    use sekai_domain::domain::{Link, Object};
    use serde::Deserialize;
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    fn workspace_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    #[derive(Debug, Deserialize)]
    struct ReferenceLookupPack {
        version: String,
        namespace: String,
        actor: String,
        cases: Vec<ReferenceLookupCase>,
    }

    #[derive(Debug, Deserialize)]
    struct ReferenceLookupCase {
        id: String,
        capability: String,
        namespace: String,
        actor: String,
        input: serde_json::Value,
        expected_path: String,
        #[serde(default)]
        expected_refusal: Option<String>,
        expected: ReferenceLookupExpectation,
    }

    #[derive(Debug, Default, Deserialize)]
    struct ReferenceLookupExpectation {
        #[serde(default)]
        object_ids: Vec<String>,
        #[serde(default)]
        link_ids: Vec<String>,
        #[serde(default)]
        min_candidates: usize,
        #[serde(default)]
        found: Option<bool>,
        #[serde(default)]
        min_explanation_steps: usize,
        #[serde(default)]
        step_relations: Vec<String>,
        #[serde(default)]
        evidence_ids: Vec<String>,
    }

    const SAMPLE_DOMAIN: &str = r#"{
      "version": "sekai.ontology-product/v1",
      "classes": [
        {
          "name": "Service",
          "description": "A deployable service",
          "mapped_kind": "component"
        },
        {
          "name": "Incident",
          "description": "An operational incident",
          "mapped_kind": "incident",
          "ensure_kind": true,
          "kind_description": "Incident object kind"
        }
      ],
      "relations": [
        {
          "name": "affects",
          "domain": "Incident",
          "range": "Service",
          "description": "Incident affects service"
        }
      ]
    }"#;

    const SAMPLE_SEED: &str = r#"{
      "version": "sekai.seed/v1",
      "namespace": "demo",
      "objects": [
        {
          "id": "svc-api",
          "kind": "component",
          "name": "billing-api",
          "properties": { "tier": "prod" }
        },
        {
          "id": "inc-1",
          "kind": "incident",
          "name": "elevated latency"
        }
      ],
      "links": [
        {
          "from": "inc-1",
          "to": "svc-api",
          "relation": "affects"
        }
      ]
    }"#;

    fn class(name: &str, superclasses: &[&str]) -> DomainClass {
        DomainClass {
            name: name.into(),
            description: String::new(),
            mapped_kind: String::new(),
            ensure_kind: false,
            kind_description: String::new(),
            superclasses: superclasses.iter().map(|name| name.to_string()).collect(),
            equivalent_classes: Vec::new(),
            disjoint_classes: Vec::new(),
            properties: Vec::new(),
        }
    }

    fn order(classes: &[DomainClass]) -> Result<Vec<&str>, String> {
        classes_parent_first(classes).map(|ordered| {
            ordered
                .into_iter()
                .map(|class| class.name.as_str())
                .collect()
        })
    }

    #[test]
    fn usage_names_draft_from_a_discovery_file() {
        assert!(usage().contains("ontology draft --discovery"));
    }

    #[test]
    fn classes_apply_parent_first_and_keep_document_order_otherwise() {
        let chain = [class("C", &["B"]), class("B", &["A"]), class("A", &[])];
        assert_eq!(order(&chain), Ok(vec!["A", "B", "C"]));
        // Superclasses outside the document impose no order.
        let independent = [
            class("Zeta", &["Thing"]),
            class("Alpha", &[]),
            class("Mid", &["Builtin", "Other"]),
        ];
        assert_eq!(order(&independent), Ok(vec!["Zeta", "Alpha", "Mid"]));
        let mixed = [
            class("Leaf", &["Root"]),
            class("Solo", &[]),
            class("Root", &[]),
        ];
        assert_eq!(order(&mixed), Ok(vec!["Root", "Leaf", "Solo"]));
    }

    #[test]
    fn a_superclass_cycle_is_refused_by_name() {
        let cycle = [class("A", &["B"]), class("B", &["C"]), class("C", &["A"])];
        assert_eq!(
            order(&cycle),
            Err("superclass cycle in the document: A -> B -> C -> A".to_string())
        );
        assert_eq!(
            order(&[class("Self", &["Self"])]),
            Err("superclass cycle in the document: Self -> Self".to_string())
        );
    }

    #[test]
    fn parses_and_validates_domain_document() {
        let doc = parse_domain_document(SAMPLE_DOMAIN).unwrap();
        assert_eq!(doc.classes.len(), 2);
        assert_eq!(doc.relations.len(), 1);
        assert!(!should_ensure_kind(&doc.classes[0])); // builtin component
        assert!(should_ensure_kind(&doc.classes[1])); // custom incident
    }

    #[test]
    fn parses_portable_definition_document_as_the_same_design() {
        let portable = r#"{
          "schema_version": 1,
          "classes": [
            {
              "name": "Receipt",
              "description": "Inspectable operation outcome",
              "mapped_kind": "receipt",
              "properties": [{"name": "request_id", "type": "string", "required": true}]
            }
          ],
          "relations": [
            {
              "name": "records",
              "domain": "Receipt",
              "range": "Receipt",
              "cardinality": {"min": 0, "max": 1},
              "mapped_relation": "records"
            }
          ],
          "provenance": [
            {
              "subject": "Receipt",
              "source": "VISION.md",
              "locator": "Inspectable outcomes"
            }
          ]
        }"#;
        let doc = parse_domain_document(portable).unwrap();
        assert_eq!(doc.version, "1");
        assert_eq!(doc.classes[0].name, "Receipt");
        assert_eq!(doc.classes[0].mapped_kind, "receipt");
        assert_eq!(doc.classes[0].properties[0].name, "request_id");
        assert_eq!(doc.relations[0].cardinality.max, Some(1));
        assert!(!doc.classes[0].ensure_kind);
        assert!(doc.classes[0].kind_description.is_empty());
        assert!(should_ensure_kind(&doc.classes[0]));
    }

    #[test]
    fn product_sample_preserves_apply_io_hints_outside_definition() {
        let doc = parse_domain_document(SAMPLE_DOMAIN).unwrap();
        assert_eq!(doc.version, DOMAIN_DOC_VERSION);
        assert_eq!(doc.classes[1].name, "Incident");
        assert!(doc.classes[1].ensure_kind);
        assert_eq!(doc.classes[1].kind_description, "Incident object kind");
        assert_eq!(doc.classes[1].mapped_kind, "incident");
    }

    #[test]
    fn rejects_wrong_domain_version() {
        let err =
            parse_domain_document(r#"{"version":"v0","classes":[{"name":"A"}]}"#).unwrap_err();
        assert!(err.contains("version"), "{err}");
    }

    #[test]
    fn parses_and_validates_seed_document() {
        let doc = parse_seed_document(SAMPLE_SEED).unwrap();
        assert_eq!(doc.namespace, "demo");
        assert_eq!(doc.objects.len(), 2);
        assert_eq!(doc.links.len(), 1);
    }

    #[test]
    fn reject_empty_seed_objects() {
        let err =
            parse_seed_document(r#"{"version":"sekai.seed/v1","namespace":"demo","objects":[]}"#)
                .unwrap_err();
        assert!(err.contains("at least one object"), "{err}");
    }

    #[test]
    fn resolve_ref_spec_roundtrip() {
        let input = lookup_first::ResolveRefInput {
            object_id: "svc-api".into(),
            ..Default::default()
        };
        let json = serde_json::to_string(&input).unwrap();
        let back: lookup_first::ResolveRefInput = serde_json::from_str(&json).unwrap();
        assert_eq!(back.object_id, "svc-api");
        assert!(lookup_first::is_lookup_first_capability(
            semantic::CAPABILITY_RESOLVE_REF
        ));
    }

    #[test]
    fn product_loop_fixture_files_parse() {
        let domain_path = workspace_root().join("tests/fixtures/product_loop/domain-v1.json");
        let seed_path = workspace_root().join("tests/fixtures/product_loop/seed-v1.json");
        if domain_path.exists() {
            load_domain_document(&domain_path).unwrap();
        }
        if seed_path.exists() {
            load_seed_document(&seed_path).unwrap();
        }
    }

    #[test]
    fn reference_domain_pack_validates_versions_graph_and_lookup_paths() {
        let domain = load_domain_document(
            &workspace_root().join("tests/fixtures/lookup_first/reference_domain/domain-v1.json"),
        )
        .expect("reference domain");
        let seed = load_seed_document(
            &workspace_root().join("tests/fixtures/lookup_first/reference_domain/seed-v1.json"),
        )
        .expect("reference seed");
        let raw_cases = std::fs::read_to_string(
            workspace_root()
                .join("tests/fixtures/lookup_first/reference_domain/lookup-first-v1.json"),
        )
        .expect("reference lookup cases");
        let pack: ReferenceLookupPack =
            serde_json::from_str(&raw_cases).expect("reference lookup pack");

        assert_eq!(domain.version, DOMAIN_DOC_VERSION);
        assert_eq!(seed.version, SEED_DOC_VERSION);
        assert_eq!(pack.version, "sekai.lookup-first-reference-domain/v1");
        assert_eq!(pack.namespace, seed.namespace);
        assert_eq!(pack.actor, "local");

        let class_names: BTreeSet<_> = domain
            .classes
            .iter()
            .map(|class| class.name.as_str())
            .collect();
        assert_eq!(
            class_names,
            BTreeSet::from(["Incident", "Runbook", "Service", "Team"])
        );
        assert!(
            domain
                .classes
                .iter()
                .all(|class| class.mapped_kind.starts_with("demo_"))
        );
        let relation_names: BTreeSet<_> = domain
            .relations
            .iter()
            .map(|relation| relation.name.as_str())
            .collect();
        assert_eq!(
            relation_names,
            BTreeSet::from([
                "incident_affects",
                "incident_mitigated_by",
                "service_depends_on",
                "service_owned_by",
            ])
        );
        assert!(domain.relations.iter().all(|relation| {
            class_names.contains(relation.domain.as_str())
                && class_names.contains(relation.range.as_str())
        }));

        let object_ids: BTreeSet<_> = seed
            .objects
            .iter()
            .map(|object| object.id.as_str())
            .collect();
        assert_eq!(object_ids.len(), 6);
        assert!(seed.links.iter().all(|link| {
            object_ids.contains(link.from.as_str())
                && object_ids.contains(link.to.as_str())
                && relation_names.contains(link.relation.as_str())
        }));
        assert!(
            seed.links.len() >= 5,
            "multi-hop graph must include enough links"
        );

        let db = RuntimeDb::memory();
        let now = 1_700_000_000_000;
        for object in &seed.objects {
            db.create_object(&Object {
                id: object.id.clone(),
                kind: object.kind.clone(),
                name: object.name.clone(),
                namespace: seed.namespace.clone(),
                external_id: object.external_id.clone(),
                properties: object.properties.clone(),
                created: now,
                updated: now,
            })
            .expect("seed object");
        }
        for link in &seed.links {
            db.create_link(&Link {
                id: link.id.clone(),
                from_id: link.from.clone(),
                to_id: link.to.clone(),
                relation: link.relation.clone(),
                created: now,
            })
            .expect("seed link");
        }

        let capabilities: BTreeSet<_> = pack
            .cases
            .iter()
            .map(|case| case.capability.as_str())
            .collect();
        assert!(capabilities.contains(semantic::CAPABILITY_RESOLVE_REF));
        assert!(capabilities.contains(semantic::CAPABILITY_EXPAND_RELATIONS));
        assert!(capabilities.contains(semantic::CAPABILITY_RETRIEVE_CONTEXT));
        assert!(capabilities.contains(semantic::CAPABILITY_EXPLAIN_DERIVATION));

        for case in &pack.cases {
            let decision = lookup_first::try_lookup_first(
                &case.capability,
                &case.namespace,
                &case.actor,
                &case.input.to_string(),
                &sekai_core::db::store::SekaiStore::from_shared_runtime(std::sync::Arc::new(
                    db.clone(),
                )),
            )
            .expect("lookup-first case");
            match case.expected_path.as_str() {
                lookup_first::ANSWER_PATH_LOOKUP_HIT => {
                    let lookup_first::LookupDecision::Hit { answer_json, .. } = decision else {
                        panic!("{} expected lookup hit, got {decision:?}", case.id);
                    };
                    assert_reference_lookup_answer(case, &answer_json);
                }
                lookup_first::ANSWER_PATH_MODEL => match decision {
                    lookup_first::LookupDecision::Refusal { reason, .. } => {
                        assert_eq!(case.expected_refusal.as_deref(), Some(reason.as_str()));
                    }
                    other => panic!("{} expected model-path refusal, got {other:?}", case.id),
                },
                other => panic!("{} has unsupported answer path {other:?}", case.id),
            }
        }
    }

    fn assert_reference_lookup_answer(case: &ReferenceLookupCase, answer_json: &str) {
        let answer: serde_json::Value =
            serde_json::from_str(answer_json).expect("lookup answer JSON");
        let expected = &case.expected;

        if !expected.object_ids.is_empty() {
            let actual_ids: BTreeSet<String> = answer
                .get("candidates")
                .and_then(serde_json::Value::as_array)
                .map(|candidates| {
                    candidates
                        .iter()
                        .filter_map(|candidate| candidate["object"]["id"].as_str())
                        .map(str::to_owned)
                        .collect()
                })
                .or_else(|| {
                    answer
                        .get("object")
                        .and_then(|object| object["id"].as_str())
                        .map(|id| BTreeSet::from([id.to_owned()]))
                })
                .unwrap_or_default();
            for object_id in &expected.object_ids {
                assert!(
                    actual_ids.contains(object_id),
                    "{} answer omitted expected object {object_id}: {answer}",
                    case.id
                );
            }
        }

        if expected.min_candidates > 0 {
            let actual_count = answer
                .get("candidates")
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len);
            assert!(
                actual_count >= expected.min_candidates,
                "{} expected at least {} candidates, got {actual_count}: {answer}",
                case.id,
                expected.min_candidates
            );
        }

        if !expected.link_ids.is_empty() {
            let actual_link_ids: BTreeSet<String> = answer
                .get("links")
                .and_then(serde_json::Value::as_array)
                .map(|links| {
                    links
                        .iter()
                        .filter_map(|link| link["id"].as_str())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            for link_id in &expected.link_ids {
                assert!(
                    actual_link_ids.contains(link_id),
                    "{} answer omitted expected link {link_id}: {answer}",
                    case.id
                );
            }
        }

        if let Some(found) = expected.found {
            assert_eq!(answer["found"], found, "{} answer: {answer}", case.id);
        }

        if expected.min_explanation_steps > 0 || !expected.step_relations.is_empty() {
            let steps = answer["explanation"]["steps"]
                .as_array()
                .unwrap_or_else(|| panic!("{} answer has no explanation steps: {answer}", case.id));
            assert!(
                steps.len() >= expected.min_explanation_steps,
                "{} expected at least {} explanation steps, got {}: {answer}",
                case.id,
                expected.min_explanation_steps,
                steps.len()
            );
            let actual_relations: BTreeSet<_> = steps
                .iter()
                .filter_map(|step| step["relation"].as_str())
                .collect();
            for relation in &expected.step_relations {
                assert!(
                    actual_relations.contains(relation.as_str()),
                    "{} answer omitted explanation relation {relation}: {answer}",
                    case.id
                );
            }
        }

        if !expected.evidence_ids.is_empty() {
            let actual_evidence: BTreeSet<_> = answer["evidence_refs"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(serde_json::Value::as_str)
                .collect();
            for evidence_id in &expected.evidence_ids {
                assert!(
                    actual_evidence.contains(evidence_id.as_str()),
                    "{} answer omitted evidence {evidence_id}: {answer}",
                    case.id
                );
            }
        }
    }
}

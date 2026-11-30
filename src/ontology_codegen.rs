//! Revision-pinned TypeScript and Python ontology client codegen (#694, #698).
//!
//! Generates a typed client from a **selected** subset of one published
//! definition revision. The package embeds the revision digest, selected
//! member identities, and the governed version each selected Action Type
//! submits (#3576). It never embeds credentials. Clients target native gRPC
//! or the HTTP projection (#3228, ADR 0160); live invocation reauthorizes on
//! either. Discovery and generation are not grants.

use crate::http_projection::HTTP_PROJECTION_CONTRACT;
use crate::sekai::definition_branch::{DefinitionMember, DefinitionRevision};
use crate::sekai::governed_action_type::GovernedActionType;
use crate::sekai::object_set::CONTRACT_VERSION as OBJECT_SET_CONTRACT;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const GENERATOR_CONTRACT_VERSION: &str = "sekai.ontology-client/v1";

/// Published HTTP runtime the generated HTTP package depends on (today's helper).
pub const HTTP_RUNTIME_TS_PACKAGE: &str = "@sannrox/sekai-chisei-sdk";
pub const HTTP_RUNTIME_PY_PACKAGE: &str = "sekai-chisei-sdk";
pub const HTTP_RUNTIME_VERSION: &str = "0.1.0";

const SELECTABLE_MEMBER_KINDS: &[&str] = &["action_type", "function", "link_type", "object_type"];

const RESERVED_TS_NAMES: &[&str] = &[
    "ALLOWED_MEMBERS",
    "GENERATED_CONTRACT_VERSION",
    "GENERATED_NAMESPACE",
    "GENERATED_REVISION_DIGEST",
    "GENERATED_TRANSPORT",
    "OntologyInvocation",
    "OntologyType",
    "ScopedOntologyClient",
    "bindLiveRevision",
    "httpHeaders",
    "invoke",
    "invokeHttpJson",
    "LinkTraversal",
    "nativeMetadata",
    "ObjectSetPage",
    "pageHttpJson",
    "scopeAllows",
];

const RESERVED_PY_NAMES: &[&str] = &[
    "ALLOWED_MEMBERS",
    "GENERATED_CONTRACT_VERSION",
    "GENERATED_NAMESPACE",
    "GENERATED_REVISION_DIGEST",
    "GENERATED_TRANSPORT",
    "NotRequired",
    "OntologyInvocation",
    "OntologyType",
    "ScopedOntologyClient",
    "TypedDict",
    "ValueError",
    "bind_live_revision",
    "http_headers",
    "invoke",
    "invoke_http_json",
    "json",
    "LinkTraversal",
    "native_metadata",
    "ObjectSetPage",
    "page_http_json",
    "scope_allows",
];

const PYTHON_KEYWORDS: &[&str] = &[
    "False", "None", "True", "and", "as", "assert", "async", "await", "break", "case", "class",
    "continue", "def", "del", "elif", "else", "except", "finally", "for", "from", "global", "if",
    "import", "in", "is", "lambda", "match", "nonlocal", "not", "or", "pass", "raise", "return",
    "try", "type", "while", "with", "yield",
];

/// Where a generated client sends its calls. Both targets share one typed
/// surface, selection, and fail-closed rules. Native gRPC emits
/// `nativeMetadata`. HTTP emits `httpHeaders` and calls EvaluateObjectSet and
/// SubmitActionInstance through the shared runtime (ADR 0075, ADR 0160).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
    NativeGrpc,
    HttpProjection,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OntologyClientMemberRef {
    pub member_kind: String,
    pub member_id: String,
}

impl OntologyClientMemberRef {
    pub fn new(member_kind: impl Into<String>, member_id: impl Into<String>) -> Self {
        Self {
            member_kind: member_kind.into(),
            member_id: member_id.into(),
        }
    }

    fn key(&self) -> (&str, &str) {
        (&self.member_kind, &self.member_id)
    }

    fn scope_token(&self) -> String {
        format!("{}:{}", self.member_kind, self.member_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OntologyClientSelection {
    pub namespace: String,
    pub revision_digest_pin: String,
    pub members: BTreeSet<OntologyClientMemberRef>,
    /// Optional envelope. The selection must be a subset; failures do not name
    /// the envelope or the unpublished catalog.
    pub max_scope: Option<BTreeSet<OntologyClientMemberRef>>,
    /// Governed Action Type version for each selected `action_type` member,
    /// keyed by member id (#3576). A revision carries no version and one type
    /// may have several, so the request names it; generation requires it to
    /// be registered and enabled.
    #[serde(default)]
    pub action_type_versions: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OntologyClientScope {
    pub contract_version: String,
    pub namespace: String,
    pub revision_digest: String,
    pub selected_members: BTreeSet<OntologyClientMemberRef>,
    /// The version each generated submit sends, keyed by Action Type id.
    /// Omitted when empty, so a package without Action Types keeps the
    /// identity it had before this field existed.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub action_type_versions: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedOntologyClient {
    pub typescript: String,
    pub scope: OntologyClientScope,
    pub package_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedOntologyPythonClient {
    pub python: String,
    pub scope: OntologyClientScope,
    pub package_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OntologyCodegenError {
    EmptySelection,
    UnpublishedRevision,
    RevisionPinMismatch,
    NamespaceMismatch,
    UnknownMember,
    UnsupportedMemberKind,
    UnsupportedProtocol,
    InvalidDefinition,
    ExcessiveScope,
    TamperedPackage,
    InvalidContext(&'static str),
}

impl std::fmt::Display for OntologyCodegenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptySelection => write!(f, "ontology client selection is empty"),
            Self::UnpublishedRevision => write!(f, "ontology client requires a published revision"),
            Self::RevisionPinMismatch => write!(f, "ontology client revision pin is stale"),
            Self::NamespaceMismatch => {
                write!(f, "ontology client namespace does not match the revision")
            }
            Self::UnknownMember => write!(f, "selected member is unavailable"),
            Self::UnsupportedMemberKind => write!(f, "selected member kind is unsupported"),
            Self::UnsupportedProtocol => write!(f, "ontology client protocol is unsupported"),
            Self::InvalidDefinition => write!(f, "selected member definition is invalid"),
            Self::ExcessiveScope => {
                write!(f, "ontology client selection exceeds the allowed scope")
            }
            Self::TamperedPackage => write!(f, "ontology client package identity is invalid"),
            Self::InvalidContext(field) => write!(f, "ontology client requires {field}"),
        }
    }
}

impl std::error::Error for OntologyCodegenError {}

pub fn scope_allows(scope: &OntologyClientScope, member_kind: &str, member_id: &str) -> bool {
    scope
        .selected_members
        .contains(&OntologyClientMemberRef::new(member_kind, member_id))
}

pub fn bind_live_revision(
    scope: &OntologyClientScope,
    live_revision_digest: &str,
) -> Result<(), OntologyCodegenError> {
    if live_revision_digest != scope.revision_digest {
        return Err(OntologyCodegenError::RevisionPinMismatch);
    }
    Ok(())
}

pub fn verify_ontology_client_package(
    package: &GeneratedOntologyClient,
    expected_digest: &str,
) -> Result<(), OntologyCodegenError> {
    let computed = package_digest(&package.typescript, &package.scope)?;
    if computed != expected_digest || package.package_digest != expected_digest {
        return Err(OntologyCodegenError::TamperedPackage);
    }
    Ok(())
}

pub fn verify_ontology_python_client_package(
    package: &GeneratedOntologyPythonClient,
    expected_digest: &str,
) -> Result<(), OntologyCodegenError> {
    let computed = python_package_digest(&package.python, &package.scope)?;
    if computed != expected_digest || package.package_digest != expected_digest {
        return Err(OntologyCodegenError::TamperedPackage);
    }
    Ok(())
}

/// Manifest for a generated TypeScript HTTP package. The application depends
/// on this file; the runtime comes with it.
pub fn ontology_http_package_json() -> String {
    format!(
        "{{\n  \"name\": \"@sannrox/sekai-ontology-client\",\n  \"version\": \"0.1.0\",\n  \"type\": \"module\",\n  \"dependencies\": {{\n    {package}: {range}\n  }}\n}}\n",
        package = js_string(HTTP_RUNTIME_TS_PACKAGE),
        range = js_string(&format!("^{HTTP_RUNTIME_VERSION}")),
    )
}

/// Manifest for a generated Python HTTP package. Same runtime pin as TypeScript.
pub fn ontology_http_pyproject() -> String {
    format!(
        "[project]\nname = \"sekai-ontology-client\"\nversion = \"0.1.0\"\ndependencies = [{dep}]\n",
        dep = js_string(&format!(
            "{HTTP_RUNTIME_PY_PACKAGE}>={HTTP_RUNTIME_VERSION},<1"
        )),
    )
}

/// Generate a TypeScript ontology client from one published revision and an
/// explicit member selection. Failures do not disclose other catalog members.
pub fn generate_ontology_typescript_client(
    revision: &DefinitionRevision,
    members: &[DefinitionMember],
    action_types: &[GovernedActionType],
    selection: &OntologyClientSelection,
) -> Result<GeneratedOntologyClient, OntologyCodegenError> {
    typescript_client(
        revision,
        members,
        action_types,
        selection,
        Transport::NativeGrpc,
    )
}

/// Generate a TypeScript ontology client whose calls target the plane's
/// `sekai.http-projection/v1` listener (ADR 0160). Same selection, typed
/// members, and failures as the native target. The package depends on the
/// shared HTTP runtime, types object-set descriptors and Action parameters,
/// and `httpHeaders` carries the revision pin. The application supplies the
/// bearer at call time.
pub fn generate_ontology_typescript_http_client(
    revision: &DefinitionRevision,
    members: &[DefinitionMember],
    action_types: &[GovernedActionType],
    selection: &OntologyClientSelection,
) -> Result<GeneratedOntologyClient, OntologyCodegenError> {
    typescript_client(
        revision,
        members,
        action_types,
        selection,
        Transport::HttpProjection,
    )
}

fn typescript_client(
    revision: &DefinitionRevision,
    members: &[DefinitionMember],
    action_types: &[GovernedActionType],
    selection: &OntologyClientSelection,
    transport: Transport,
) -> Result<GeneratedOntologyClient, OntologyCodegenError> {
    let (selected, scope) = select_rendered_members(
        revision,
        members,
        action_types,
        selection,
        RESERVED_TS_NAMES,
        false,
    )?;
    let typescript = render_typescript(&selected, &scope, transport);
    let digest = package_digest(&typescript, &scope)?;
    Ok(GeneratedOntologyClient {
        typescript,
        scope,
        package_digest: digest,
    })
}

/// Generate a Python ontology client from the same selection contract as
/// TypeScript. Failures do not disclose other catalog members.
pub fn generate_ontology_python_client(
    revision: &DefinitionRevision,
    members: &[DefinitionMember],
    action_types: &[GovernedActionType],
    selection: &OntologyClientSelection,
) -> Result<GeneratedOntologyPythonClient, OntologyCodegenError> {
    python_client(
        revision,
        members,
        action_types,
        selection,
        Transport::NativeGrpc,
    )
}

/// Generate a Python ontology client for the HTTP projection, the Python
/// counterpart of [`generate_ontology_typescript_http_client`].
pub fn generate_ontology_python_http_client(
    revision: &DefinitionRevision,
    members: &[DefinitionMember],
    action_types: &[GovernedActionType],
    selection: &OntologyClientSelection,
) -> Result<GeneratedOntologyPythonClient, OntologyCodegenError> {
    python_client(
        revision,
        members,
        action_types,
        selection,
        Transport::HttpProjection,
    )
}

fn python_client(
    revision: &DefinitionRevision,
    members: &[DefinitionMember],
    action_types: &[GovernedActionType],
    selection: &OntologyClientSelection,
    transport: Transport,
) -> Result<GeneratedOntologyPythonClient, OntologyCodegenError> {
    let (selected, scope) = select_rendered_members(
        revision,
        members,
        action_types,
        selection,
        RESERVED_PY_NAMES,
        true,
    )?;
    let python = render_python(&selected, &scope, transport)?;
    let digest = python_package_digest(&python, &scope)?;
    Ok(GeneratedOntologyPythonClient {
        python,
        scope,
        package_digest: digest,
    })
}

fn select_rendered_members(
    revision: &DefinitionRevision,
    members: &[DefinitionMember],
    action_types: &[GovernedActionType],
    selection: &OntologyClientSelection,
    reserved_names: &[&str],
    snake_methods: bool,
) -> Result<(Vec<RenderedMember>, OntologyClientScope), OntologyCodegenError> {
    validate_context(selection)?;
    if selection.members.is_empty() {
        return Err(OntologyCodegenError::EmptySelection);
    }
    if !revision.published {
        return Err(OntologyCodegenError::UnpublishedRevision);
    }
    if revision.namespace != selection.namespace {
        return Err(OntologyCodegenError::NamespaceMismatch);
    }
    if revision.revision_digest != selection.revision_digest_pin {
        return Err(OntologyCodegenError::RevisionPinMismatch);
    }
    revision
        .verify()
        .map_err(|_| OntologyCodegenError::UnsupportedProtocol)?;

    if let Some(max_scope) = &selection.max_scope
        && !selection.members.is_subset(max_scope)
    {
        return Err(OntologyCodegenError::ExcessiveScope);
    }

    let revision_digests = revision
        .members
        .iter()
        .map(|member| {
            (
                (member.member_kind.as_str(), member.member_id.as_str()),
                member.member_digest.as_str(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let by_identity = members
        .iter()
        .map(|member| {
            (
                (member.member_kind.as_str(), member.member_id.as_str()),
                member,
            )
        })
        .collect::<BTreeMap<_, _>>();

    let mut selected = Vec::new();
    let mut type_names = BTreeSet::new();
    let mut method_names = BTreeSet::new();
    for selected_ref in &selection.members {
        if !SELECTABLE_MEMBER_KINDS.contains(&selected_ref.member_kind.as_str()) {
            return Err(OntologyCodegenError::UnsupportedMemberKind);
        }
        let expected_digest = *revision_digests
            .get(&selected_ref.key())
            .ok_or(OntologyCodegenError::UnknownMember)?;
        let member = by_identity
            .get(&selected_ref.key())
            .copied()
            .ok_or(OntologyCodegenError::UnknownMember)?;
        member
            .verify()
            .map_err(|_| OntologyCodegenError::InvalidDefinition)?;
        if member.namespace != selection.namespace {
            return Err(OntologyCodegenError::NamespaceMismatch);
        }
        if member.member_digest != expected_digest {
            return Err(OntologyCodegenError::UnsupportedProtocol);
        }
        if !is_metadata_safe(&member.member_kind) || !is_metadata_safe(&member.member_id) {
            return Err(OntologyCodegenError::UnsupportedProtocol);
        }
        let mut rendered = render_member_types(member)?;
        if member.member_kind == "action_type" {
            rendered.action_version =
                Some(registered_action_version(action_types, selection, &member.member_id)?.into());
        }
        if snake_methods {
            rendered.type_name = sanitize_py_type_name(&member.member_id);
            rendered.method_name = sanitize_py_method_name(&member.member_id);
        }
        if reserved_names.contains(&rendered.type_name.as_str())
            || reserved_names.contains(&rendered.method_name.as_str())
            || !type_names.insert(rendered.type_name.clone())
            || !method_names.insert(rendered.method_name.clone())
        {
            return Err(OntologyCodegenError::InvalidDefinition);
        }
        selected.push(rendered);
    }

    for name in http_surface_names(&selected, snake_methods) {
        if !type_names.insert(name.clone()) || !method_names.insert(name) {
            return Err(OntologyCodegenError::InvalidDefinition);
        }
    }

    // A version for a type outside the selection would widen the package.
    if selection.action_type_versions.keys().any(|type_id| {
        !selection
            .members
            .contains(&OntologyClientMemberRef::new("action_type", type_id))
    }) {
        return Err(OntologyCodegenError::InvalidContext("action_type version"));
    }

    let scope = OntologyClientScope {
        contract_version: GENERATOR_CONTRACT_VERSION.into(),
        namespace: selection.namespace.clone(),
        revision_digest: revision.revision_digest.clone(),
        selected_members: selection.members.clone(),
        action_type_versions: selection.action_type_versions.clone(),
    };
    Ok((selected, scope))
}

/// The version the selection names for one selected Action Type, once the
/// registry holds it enabled in the selection's namespace. A missing version
/// is a context error; an unregistered or disabled one is unavailable, like
/// any other member the caller cannot use.
fn registered_action_version<'a>(
    action_types: &[GovernedActionType],
    selection: &'a OntologyClientSelection,
    type_id: &str,
) -> Result<&'a str, OntologyCodegenError> {
    let version = selection
        .action_type_versions
        .get(type_id)
        .ok_or(OntologyCodegenError::InvalidContext("action_type version"))?;
    action_types
        .iter()
        .any(|registered| {
            registered.enabled
                && registered.namespace == selection.namespace
                && registered.type_id == type_id
                && registered.version == *version
        })
        .then_some(version.as_str())
        .ok_or(OntologyCodegenError::UnknownMember)
}

fn validate_context(selection: &OntologyClientSelection) -> Result<(), OntologyCodegenError> {
    for (field, value) in [
        ("namespace", selection.namespace.as_str()),
        (
            "revision_digest_pin",
            selection.revision_digest_pin.as_str(),
        ),
    ] {
        if !is_metadata_safe(value) {
            return Err(OntologyCodegenError::InvalidContext(field));
        }
    }
    for member in &selection.members {
        if !is_metadata_safe(&member.member_kind) || !is_metadata_safe(&member.member_id) {
            return Err(OntologyCodegenError::InvalidContext("member"));
        }
    }
    for (type_id, version) in &selection.action_type_versions {
        if !is_metadata_safe(type_id) || !is_metadata_safe(version.trim()) {
            return Err(OntologyCodegenError::InvalidContext("action_type version"));
        }
    }
    Ok(())
}

struct RenderedMember {
    member_kind: String,
    member_id: String,
    type_name: String,
    method_name: String,
    fields: Vec<RenderedField>,
    /// The registered version a submit of this Action Type sends; `None` for
    /// other member kinds.
    action_version: Option<String>,
}

struct RenderedField {
    name: String,
    ts_type: String,
    required: bool,
}

fn http_surface_names(selected: &[RenderedMember], snake_methods: bool) -> Vec<String> {
    let mut names = vec!["ObjectSetPage".into(), "LinkTraversal".into()];
    for member in selected {
        match member.member_kind.as_str() {
            "object_type" => {
                names.push(format!("{}Property", member.type_name));
                names.push(format!("{}PropertyFilter", member.type_name));
                names.push(format!("{}SetDescriptor", member.type_name));
                if snake_methods {
                    names.push(format!("evaluate_{}_set", member.method_name));
                    names.push(format!("page_{}_set", member.method_name));
                } else {
                    names.push(format!("evaluate{}Set", member.type_name));
                    names.push(format!("page{}Set", member.type_name));
                }
            }
            "action_type" => {
                if snake_methods {
                    names.push(format!("submit_{}", member.method_name));
                } else {
                    names.push(format!("submit{}", member.type_name));
                }
            }
            _ => {}
        }
    }
    names
}

fn object_members(selected: &[RenderedMember]) -> Vec<&RenderedMember> {
    selected
        .iter()
        .filter(|member| member.member_kind == "object_type")
        .collect()
}

fn action_members(selected: &[RenderedMember]) -> Vec<&RenderedMember> {
    selected
        .iter()
        .filter(|member| member.member_kind == "action_type")
        .collect()
}

fn link_members(selected: &[RenderedMember]) -> Vec<&RenderedMember> {
    selected
        .iter()
        .filter(|member| member.member_kind == "link_type")
        .collect()
}

fn quoted_names(names: impl IntoIterator<Item = String>, sep: &str) -> String {
    names.into_iter().collect::<Vec<_>>().join(sep)
}

fn property_literals(member: &RenderedMember, sep: &str) -> String {
    quoted_names(
        member.fields.iter().map(|field| js_string(&field.name)),
        sep,
    )
}

fn link_relation_literals(selected: &[RenderedMember], sep: &str) -> String {
    quoted_names(
        link_members(selected)
            .into_iter()
            .map(|member| js_string(&member.member_id)),
        sep,
    )
}

fn render_member_types(member: &DefinitionMember) -> Result<RenderedMember, OntologyCodegenError> {
    let value: serde_json::Value = serde_json::from_str(&member.definition_json)
        .map_err(|_| OntologyCodegenError::InvalidDefinition)?;
    let object = value
        .as_object()
        .ok_or(OntologyCodegenError::InvalidDefinition)?;
    if object.contains_key("$schema") {
        return Err(OntologyCodegenError::UnsupportedProtocol);
    }
    let fields = properties_from_definition(object)?;
    Ok(RenderedMember {
        member_kind: member.member_kind.clone(),
        member_id: member.member_id.clone(),
        type_name: sanitize_type_name(&member.member_id),
        method_name: sanitize_method_name(&member.member_id),
        fields,
        action_version: None,
    })
}

fn properties_from_definition(
    object: &serde_json::Map<String, serde_json::Value>,
) -> Result<Vec<RenderedField>, OntologyCodegenError> {
    let required = named_string_set(object.get("required"))?;
    let mut fields = match object.get("properties") {
        None => Vec::new(),
        Some(serde_json::Value::Array(items)) => {
            let mut fields = Vec::new();
            let mut seen = BTreeSet::new();
            for item in items {
                let name = item
                    .as_str()
                    .ok_or(OntologyCodegenError::InvalidDefinition)?;
                if !seen.insert(name.to_string()) {
                    return Err(OntologyCodegenError::InvalidDefinition);
                }
                fields.push(RenderedField {
                    name: name.to_string(),
                    ts_type: "unknown".into(),
                    required: required.contains(name),
                });
            }
            fields
        }
        Some(serde_json::Value::Object(map)) => {
            let mut fields = Vec::new();
            for (name, spec) in map {
                let ts_type = spec
                    .as_object()
                    .and_then(|item| item.get("type"))
                    .and_then(serde_json::Value::as_str)
                    .map(map_json_schema_type)
                    .transpose()?
                    .unwrap_or_else(|| "unknown".into());
                fields.push(RenderedField {
                    name: name.clone(),
                    ts_type,
                    required: required.contains(name),
                });
            }
            fields
        }
        Some(_) => return Err(OntologyCodegenError::InvalidDefinition),
    };
    let present = fields
        .iter()
        .map(|field| field.name.clone())
        .collect::<BTreeSet<_>>();
    for name in &required {
        if !present.contains(name) {
            fields.push(RenderedField {
                name: name.clone(),
                ts_type: "unknown".into(),
                required: true,
            });
        }
    }
    fields.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(fields)
}

fn named_string_set(
    value: Option<&serde_json::Value>,
) -> Result<BTreeSet<String>, OntologyCodegenError> {
    let Some(value) = value else {
        return Ok(BTreeSet::new());
    };
    let items = value
        .as_array()
        .ok_or(OntologyCodegenError::InvalidDefinition)?;
    let mut names = BTreeSet::new();
    for item in items {
        let name = item
            .as_str()
            .ok_or(OntologyCodegenError::InvalidDefinition)?;
        if !names.insert(name.to_string()) {
            return Err(OntologyCodegenError::InvalidDefinition);
        }
    }
    Ok(names)
}

fn map_json_schema_type(value: &str) -> Result<String, OntologyCodegenError> {
    Ok(match value {
        "string" | "timestamp" | "series" => "string".into(),
        "integer" | "int" | "number" | "float" => "number".into(),
        "boolean" | "bool" => "boolean".into(),
        "array" => "unknown[]".into(),
        "object" | "struct" => "Record<string, unknown>".into(),
        "link" | "computed" | "enum" => "unknown".into(),
        _ => return Err(OntologyCodegenError::UnsupportedProtocol),
    })
}

fn render_typescript(
    selected: &[RenderedMember],
    scope: &OntologyClientScope,
    transport: Transport,
) -> String {
    let mut interfaces = String::new();
    let mut methods = String::new();
    for member in selected {
        interfaces.push_str(&render_interface(member));
        methods.push_str(&format!(
            r#"
  {method}(operationId: string, input: {type_name}): OntologyInvocation {{
    return invoke({kind}, {id}, operationId, input);
  }}
"#,
            method = member.method_name,
            type_name = member.type_name,
            kind = js_string(&member.member_kind),
            id = js_string(&member.member_id),
        ));
    }
    match transport {
        Transport::NativeGrpc => methods.push_str(&typescript_native_submits(selected)),
        Transport::HttpProjection => methods.push_str(&typescript_http_methods(selected)),
    }

    let allowed = selected
        .iter()
        .map(|member| {
            js_string(
                &OntologyClientMemberRef::new(&member.member_kind, &member.member_id).scope_token(),
            )
        })
        .collect::<Vec<_>>()
        .join(", ");

    format!(
        r#"// Generated by sekai-chisei ontology codegen. DO NOT EDIT.
// contract_version={contract_version}
// namespace={namespace}
// revision_digest={revision_digest}
{import}
export const GENERATED_CONTRACT_VERSION = {contract_version};
export const GENERATED_NAMESPACE = {namespace};
export const GENERATED_REVISION_DIGEST = {revision_digest};
{transport_constant}export const ALLOWED_MEMBERS = [{allowed}] as const;

{interfaces}{descriptors}export interface OntologyInvocation {{
  contract_version: string;
  namespace: string;
  revision_digest: string;
  member_kind: string;
  member_id: string;
  operation_id: string;
  input: Record<string, unknown>;
}}

export function scopeAllows(memberKind: string, memberId: string): boolean {{
  return (ALLOWED_MEMBERS as readonly string[]).includes(`${{memberKind}}:${{memberId}}`);
}}

export function bindLiveRevision(liveRevisionDigest: string): void {{
  if (liveRevisionDigest !== GENERATED_REVISION_DIGEST) {{
    throw new Error("ontology client revision pin is stale");
  }}
}}

export function invoke<T extends object>(
  memberKind: string,
  memberId: string,
  operationId: string,
  input: T,
): OntologyInvocation {{
  if (!scopeAllows(memberKind, memberId)) {{
    throw new Error("member is not in generated scope");
  }}
  if (!operationId.trim()) throw new Error("operation_id required");
  return {{
    contract_version: GENERATED_CONTRACT_VERSION,
    namespace: GENERATED_NAMESPACE,
    revision_digest: GENERATED_REVISION_DIGEST,
    member_kind: memberKind,
    member_id: memberId,
    operation_id: operationId,
    input: {{ ...input }} as Record<string, unknown>,
  }};
}}

{metadata}
export class ScopedOntologyClient {{
{constructor}{methods}}}
"#,
        contract_version = js_string(&scope.contract_version),
        namespace = js_string(&scope.namespace),
        revision_digest = js_string(&scope.revision_digest),
        allowed = allowed,
        interfaces = interfaces,
        methods = methods,
        import = match transport {
            Transport::NativeGrpc => String::new(),
            Transport::HttpProjection => format!(
                "\nimport {{ invokeHttpJson, pageHttpJson }} from {}/http\";\n",
                js_string(HTTP_RUNTIME_TS_PACKAGE).trim_end_matches('"')
            ),
        },
        descriptors = match transport {
            Transport::NativeGrpc => String::new(),
            Transport::HttpProjection => typescript_descriptor_types(selected),
        },
        constructor = match transport {
            Transport::NativeGrpc => String::new(),
            Transport::HttpProjection => r#"  readonly baseUrl: string;
  readonly authorization: string;

  constructor(options: { baseUrl: string; authorization: string }) {
    this.baseUrl = options.baseUrl;
    this.authorization = options.authorization;
  }
"#
            .into(),
        },
        transport_constant = match transport {
            Transport::NativeGrpc => String::new(),
            Transport::HttpProjection => format!(
                "export const GENERATED_TRANSPORT = {};\nexport const GENERATED_RUNTIME_PACKAGE = {};\nexport const GENERATED_RUNTIME_RANGE = {};\n",
                js_string(HTTP_PROJECTION_CONTRACT),
                js_string(HTTP_RUNTIME_TS_PACKAGE),
                js_string(&format!("^{HTTP_RUNTIME_VERSION}")),
            ),
        },
        metadata = typescript_metadata(transport),
    )
}

fn typescript_descriptor_types(selected: &[RenderedMember]) -> String {
    let mut out = String::new();
    let relations = link_relation_literals(selected, " | ");
    if !relations.is_empty() {
        out.push_str(&format!(
            "export type LinkTraversal = {{\n  relation: {relations};\n  direction?: string;\n  farKind?: string;\n  joinProperty?: string;\n}};\n\n"
        ));
    }
    out.push_str(
        "export type ObjectSetPage = {\n  members?: unknown[];\n  total?: number;\n  nextPageToken?: string;\n  [key: string]: unknown;\n};\n\n",
    );
    for member in object_members(selected) {
        let properties = property_literals(member, " | ");
        let filter = if properties.is_empty() {
            "export type {type}PropertyFilter = {\n  key: \"id\";\n  op: \"in\";\n  value: string;\n};\n\n"
                .replace("{type}", &member.type_name)
        } else {
            format!(
                "export type {type}Property = {properties};\n\nexport type {type}PropertyFilter =\n  | {{ key: {type}Property; op: \"eq\" | \"gt\" | \"gte\" | \"lt\" | \"lte\"; value: string }}\n  | {{ key: \"id\"; op: \"in\"; value: string }};\n\n",
                type = member.type_name,
                properties = properties,
            )
        };
        out.push_str(&filter);
        let mut descriptor = format!(
            "export type {}SetDescriptor = {{\n  propertyFilters?: {}PropertyFilter[];\n",
            member.type_name, member.type_name
        );
        if !relations.is_empty() {
            descriptor.push_str("  traversal?: LinkTraversal;\n");
        }
        if !properties.is_empty() {
            descriptor.push_str(&format!("  orderBy?: {}Property;\n", member.type_name));
        }
        descriptor
            .push_str("  descending?: boolean;\n  limit?: number;\n  pageToken?: string;\n};\n\n");
        out.push_str(&descriptor);
    }
    out
}

fn typescript_http_methods(selected: &[RenderedMember]) -> String {
    let mut out = String::new();
    for member in object_members(selected) {
        let kind = js_string(&member.member_kind);
        let id = js_string(&member.member_id);
        let type_name = &member.type_name;
        let has_links = !link_members(selected).is_empty();
        let traversal = if has_links {
            "          ...(descriptor.traversal ? { traversal: descriptor.traversal } : {}),\n"
        } else {
            ""
        };
        let order_by = if member.fields.is_empty() {
            "          orderBy: \"\",\n"
        } else {
            "          orderBy: descriptor.orderBy ?? \"\",\n"
        };
        out.push_str(&format!(
            r#"
  async evaluate{type_name}Set(descriptor: {type_name}SetDescriptor, operationId: string): Promise<ObjectSetPage> {{
    const call = invoke({kind}, {id}, operationId, {{}});
    return invokeHttpJson<ObjectSetPage>(
      this.baseUrl,
      "sekai.SekaiService",
      "EvaluateObjectSet",
      {{
        descriptor: {{
          contractVersion: {contract},
          namespace: GENERATED_NAMESPACE,
          kind: {id},
          definitionDigest: GENERATED_REVISION_DIGEST,
          propertyFilters: descriptor.propertyFilters ?? [],
{order_by}          descending: descriptor.descending ?? false,
          limit: descriptor.limit ?? 0,
{traversal}        }},
        pageToken: descriptor.pageToken ?? "",
      }},
      this.authorization,
      httpHeaders(call),
    );
  }}

  async *page{type_name}Set(descriptor: {type_name}SetDescriptor, operationId: string): AsyncGenerator<ObjectSetPage, void, void> {{
    const call = invoke({kind}, {id}, operationId, {{}});
    yield* pageHttpJson<ObjectSetPage>(
      this.baseUrl,
      "sekai.SekaiService",
      "EvaluateObjectSet",
      {{
        descriptor: {{
          contractVersion: {contract},
          namespace: GENERATED_NAMESPACE,
          kind: {id},
          definitionDigest: GENERATED_REVISION_DIGEST,
          propertyFilters: descriptor.propertyFilters ?? [],
{order_by}          descending: descriptor.descending ?? false,
          limit: descriptor.limit ?? 0,
{traversal}        }},
        pageToken: descriptor.pageToken ?? "",
      }},
      this.authorization,
      httpHeaders(call),
    );
  }}
"#,
            type_name = type_name,
            kind = kind,
            id = id,
            contract = js_string(OBJECT_SET_CONTRACT),
            traversal = traversal,
            order_by = order_by,
        ));
    }
    for member in action_members(selected) {
        out.push_str(&format!(
            r#"
  async submit{type_name}(parameters: {type_name}, operationId: string): Promise<unknown> {{
    const call = invoke({kind}, {id}, operationId, parameters);
    return invokeHttpJson(
      this.baseUrl,
      "sekai.SekaiService",
      "SubmitActionInstance",
      {{
        namespace: GENERATED_NAMESPACE,
        typeId: {id},
        version: {version},
        parametersJson: JSON.stringify(call.input),
        idempotencyKey: operationId,
        requestId: operationId,
        ontologyDigest: GENERATED_REVISION_DIGEST,
      }},
      this.authorization,
      httpHeaders(call),
    );
  }}
"#,
            type_name = member.type_name,
            kind = js_string(&member.member_kind),
            id = js_string(&member.member_id),
            version = action_version_literal(member),
        ));
    }
    out
}

/// Native gRPC submits: each returns the `SubmitActionInstance` request, in
/// the camelCase field names of the protobuf JSON mapping, and its metadata.
/// The application sends both through its own gRPC stub.
fn typescript_native_submits(selected: &[RenderedMember]) -> String {
    let mut out = String::new();
    for member in action_members(selected) {
        out.push_str(&format!(
            r#"
  submit{type_name}(parameters: {type_name}, operationId: string) {{
    const call = invoke({kind}, {id}, operationId, parameters);
    return {{
      request: {{
        namespace: GENERATED_NAMESPACE,
        typeId: {id},
        version: {version},
        parametersJson: JSON.stringify(call.input),
        idempotencyKey: operationId,
        requestId: operationId,
        ontologyDigest: GENERATED_REVISION_DIGEST,
      }},
      metadata: nativeMetadata(call),
    }};
  }}
"#,
            type_name = member.type_name,
            kind = js_string(&member.member_kind),
            id = js_string(&member.member_id),
            version = action_version_literal(member),
        ));
    }
    out
}

/// The quoted version a generated submit sends for one Action Type.
fn action_version_literal(member: &RenderedMember) -> String {
    js_string(member.action_version.as_deref().unwrap_or_default())
}

/// The request metadata helper for one transport. Both validate the call
/// against the generated scope first and carry the revision pin.
fn typescript_metadata(transport: Transport) -> &'static str {
    match transport {
        Transport::NativeGrpc => {
            r#"export function nativeMetadata(call: OntologyInvocation): Record<string, string> {
  if (!scopeAllows(call.member_kind, call.member_id)) {
    throw new Error("member is not in generated scope");
  }
  if (call.namespace !== GENERATED_NAMESPACE
      || call.revision_digest !== GENERATED_REVISION_DIGEST
      || call.contract_version !== GENERATED_CONTRACT_VERSION) {
    throw new Error("invocation context does not match generated scope");
  }
  if (!call.operation_id.trim()) throw new Error("operation_id required");
  return {
    "x-sekai-namespace": call.namespace,
    "x-sekai-definition-revision": call.revision_digest,
    "x-sekai-member-kind": call.member_kind,
    "x-sekai-member-id": call.member_id,
    "x-sekai-operation-id": call.operation_id,
  };
}
"#
        }
        Transport::HttpProjection => {
            r#"// Headers for a POST to the HTTP projection. The application adds its own
// `authorization` header at call time; this package carries none.
// EvaluateObjectSet pins in the body: set the descriptor's
// definition_digest to GENERATED_REVISION_DIGEST.
export function httpHeaders(call: OntologyInvocation): Record<string, string> {
  if (!scopeAllows(call.member_kind, call.member_id)) {
    throw new Error("member is not in generated scope");
  }
  if (call.namespace !== GENERATED_NAMESPACE
      || call.revision_digest !== GENERATED_REVISION_DIGEST
      || call.contract_version !== GENERATED_CONTRACT_VERSION) {
    throw new Error("invocation context does not match generated scope");
  }
  if (!call.operation_id.trim()) throw new Error("operation_id required");
  return {
    "x-sekai-namespace": call.namespace,
    "x-sekai-definition-revision": call.revision_digest,
    "x-sekai-operation-id": call.operation_id,
  };
}
"#
        }
    }
}

fn render_interface(member: &RenderedMember) -> String {
    if member.fields.is_empty() {
        return format!("export interface {} {{}}\n\n", member.type_name);
    }
    let mut body = String::new();
    for field in &member.fields {
        let optional = if field.required { "" } else { "?" };
        body.push_str(&format!(
            "  {}{}: {};\n",
            render_ts_property_name(&field.name),
            optional,
            field.ts_type
        ));
    }
    format!("export interface {} {{\n{}}}\n\n", member.type_name, body)
}

fn render_python(
    selected: &[RenderedMember],
    scope: &OntologyClientScope,
    transport: Transport,
) -> Result<String, OntologyCodegenError> {
    let mut classes = String::new();
    let mut methods = String::new();
    for member in selected {
        classes.push_str(&render_typed_dict(member)?);
        methods.push_str(&format!(
            r#"
    def {method}(self, operation_id: str, input: {type_name}) -> OntologyInvocation:
        return invoke({kind}, {id}, operation_id, input)
"#,
            method = member.method_name,
            type_name = member.type_name,
            kind = js_string(&member.member_kind),
            id = js_string(&member.member_id),
        ));
    }
    match transport {
        Transport::NativeGrpc => methods.push_str(&python_native_submits(selected)),
        Transport::HttpProjection => methods.push_str(&python_http_methods(selected)),
    }

    let allowed = selected
        .iter()
        .map(|member| {
            js_string(
                &OntologyClientMemberRef::new(&member.member_kind, &member.member_id).scope_token(),
            )
        })
        .collect::<Vec<_>>()
        .join(", ");

    let rendered = format!(
        r#"# Generated by sekai-chisei ontology codegen. DO NOT EDIT.
# contract_version={contract_version}
# namespace={namespace}
# revision_digest={revision_digest}

from __future__ import annotations

{import_block}GENERATED_CONTRACT_VERSION = {contract_version}
GENERATED_NAMESPACE = {namespace}
GENERATED_REVISION_DIGEST = {revision_digest}
{transport_constant}ALLOWED_MEMBERS = [{allowed}]

{classes}{descriptors}class OntologyInvocation(TypedDict):
    contract_version: str
    namespace: str
    revision_digest: str
    member_kind: str
    member_id: str
    operation_id: str
    input: dict[str, object]


def scope_allows(member_kind: str, member_id: str) -> bool:
    return f"{{member_kind}}:{{member_id}}" in ALLOWED_MEMBERS


def bind_live_revision(live_revision_digest: str) -> None:
    if live_revision_digest != GENERATED_REVISION_DIGEST:
        raise ValueError("ontology client revision pin is stale")


def invoke(member_kind: str, member_id: str, operation_id: str, input: object) -> OntologyInvocation:
    if not scope_allows(member_kind, member_id):
        raise ValueError("member is not in generated scope")
    if not operation_id.strip():
        raise ValueError("operation_id required")
    payload = dict(input) if isinstance(input, dict) else {{}}
    return {{
        "contract_version": GENERATED_CONTRACT_VERSION,
        "namespace": GENERATED_NAMESPACE,
        "revision_digest": GENERATED_REVISION_DIGEST,
        "member_kind": member_kind,
        "member_id": member_id,
        "operation_id": operation_id,
        "input": payload,
    }}


{metadata}

class ScopedOntologyClient:
{constructor}{methods}"#,
        contract_version = js_string(&scope.contract_version),
        namespace = js_string(&scope.namespace),
        revision_digest = js_string(&scope.revision_digest),
        allowed = allowed,
        classes = classes,
        methods = methods,
        import_block = match transport {
            // `json` is imported only when a native submit serializes parameters,
            // so a package without Action Types is unchanged.
            Transport::NativeGrpc if action_members(selected).is_empty() => {
                "from typing import NotRequired, TypedDict\n\n".to_string()
            }
            Transport::NativeGrpc => {
                "import json\nfrom typing import NotRequired, TypedDict\n\n".to_string()
            }
            Transport::HttpProjection => {
                "import json\nfrom typing import Literal, NotRequired, TypedDict\n\nfrom sekai_http import invoke_http_json, page_http_json\n\n".to_string()
            }
        },
        descriptors = match transport {
            Transport::NativeGrpc => String::new(),
            Transport::HttpProjection => python_descriptor_types(selected),
        },
        constructor = match transport {
            Transport::NativeGrpc => String::new(),
            Transport::HttpProjection => {
                "    def __init__(self, base_url: str, authorization: str) -> None:\n        self._base_url = base_url\n        self._authorization = authorization\n".into()
            }
        },
        transport_constant = match transport {
            Transport::NativeGrpc => String::new(),
            Transport::HttpProjection => format!(
                "GENERATED_TRANSPORT = {}\nGENERATED_RUNTIME_PACKAGE = {}\nGENERATED_RUNTIME_RANGE = {}\n",
                js_string(HTTP_PROJECTION_CONTRACT),
                js_string(HTTP_RUNTIME_PY_PACKAGE),
                js_string(&format!(">={HTTP_RUNTIME_VERSION},<1")),
            ),
        },
        metadata = python_metadata(transport),
    );
    Ok(rendered)
}

fn python_descriptor_types(selected: &[RenderedMember]) -> String {
    let mut out = String::new();
    let relations = link_relation_literals(selected, ", ");
    if !relations.is_empty() {
        out.push_str(&format!(
            "class LinkTraversal(TypedDict):\n    relation: Literal[{relations}]\n    direction: NotRequired[str]\n    farKind: NotRequired[str]\n    joinProperty: NotRequired[str]\n\n"
        ));
    }
    out.push_str(
        "class ObjectSetPage(TypedDict):\n    members: NotRequired[list[object]]\n    total: NotRequired[int]\n    nextPageToken: NotRequired[str]\n\n",
    );
    for member in object_members(selected) {
        let properties = property_literals(member, ", ");
        if properties.is_empty() {
            out.push_str(&format!(
                "class {}PropertyFilter(TypedDict):\n    key: Literal[\"id\"]\n    op: Literal[\"in\"]\n    value: str\n\n",
                member.type_name
            ));
        } else {
            out.push_str(&format!(
                "{type}Property = Literal[{properties}]\n\nclass {type}PropertyFilter(TypedDict):\n    key: Literal[{properties}, \"id\"]\n    op: Literal[\"eq\", \"gt\", \"gte\", \"lt\", \"lte\", \"in\"]\n    value: str\n\n",
                type = member.type_name,
                properties = properties,
            ));
        }
        let mut descriptor = format!(
            "class {}SetDescriptor(TypedDict):\n    propertyFilters: NotRequired[list[{}PropertyFilter]]\n",
            member.type_name, member.type_name
        );
        if !relations.is_empty() {
            descriptor.push_str("    traversal: NotRequired[LinkTraversal]\n");
        }
        if !properties.is_empty() {
            descriptor.push_str(&format!(
                "    orderBy: NotRequired[{}Property]\n",
                member.type_name
            ));
        }
        descriptor.push_str(
            "    descending: NotRequired[bool]\n    limit: NotRequired[int]\n    pageToken: NotRequired[str]\n\n",
        );
        out.push_str(&descriptor);
    }
    out
}

fn python_http_methods(selected: &[RenderedMember]) -> String {
    let mut out = String::new();
    for member in object_members(selected) {
        let kind = js_string(&member.member_kind);
        let id = js_string(&member.member_id);
        let has_links = !link_members(selected).is_empty();
        let order_by = if member.fields.is_empty() {
            "                \"orderBy\": \"\",\n"
        } else {
            "                \"orderBy\": descriptor.get(\"orderBy\") or \"\",\n"
        };
        let traversal_eval = if has_links {
            "        if descriptor.get(\"traversal\"):\n            body[\"descriptor\"][\"traversal\"] = descriptor[\"traversal\"]\n"
        } else {
            ""
        };
        out.push_str(&format!(
            r#"
    def evaluate_{method}_set(self, descriptor: {type_name}SetDescriptor, operation_id: str) -> object:
        call = invoke({kind}, {id}, operation_id, {{}})
        body = {{
            "descriptor": {{
                "contractVersion": {contract},
                "namespace": GENERATED_NAMESPACE,
                "kind": {id},
                "definitionDigest": GENERATED_REVISION_DIGEST,
                "propertyFilters": descriptor.get("propertyFilters") or [],
{order_by}                "descending": bool(descriptor.get("descending")),
                "limit": descriptor.get("limit") or 0,
            }},
            "pageToken": descriptor.get("pageToken") or "",
        }}
{traversal}        return invoke_http_json(
            self._base_url,
            "sekai.SekaiService",
            "EvaluateObjectSet",
            body,
            self._authorization,
            http_headers(call),
        )

    def page_{method}_set(self, descriptor: {type_name}SetDescriptor, operation_id: str):
        call = invoke({kind}, {id}, operation_id, {{}})
        body = {{
            "descriptor": {{
                "contractVersion": {contract},
                "namespace": GENERATED_NAMESPACE,
                "kind": {id},
                "definitionDigest": GENERATED_REVISION_DIGEST,
                "propertyFilters": descriptor.get("propertyFilters") or [],
{order_by}                "descending": bool(descriptor.get("descending")),
                "limit": descriptor.get("limit") or 0,
            }},
            "pageToken": descriptor.get("pageToken") or "",
        }}
{traversal}        yield from page_http_json(
            self._base_url,
            "sekai.SekaiService",
            "EvaluateObjectSet",
            body,
            self._authorization,
            http_headers(call),
        )
"#,
            method = member.method_name,
            type_name = member.type_name,
            kind = kind,
            id = id,
            contract = js_string(OBJECT_SET_CONTRACT),
            order_by = order_by,
            traversal = traversal_eval,
        ));
    }
    for member in action_members(selected) {
        out.push_str(&format!(
            r#"
    def submit_{method}(self, parameters: {type_name}, operation_id: str) -> object:
        call = invoke({kind}, {id}, operation_id, parameters)
        return invoke_http_json(
            self._base_url,
            "sekai.SekaiService",
            "SubmitActionInstance",
            {{
                "namespace": GENERATED_NAMESPACE,
                "typeId": {id},
                "version": {version},
                "parametersJson": json.dumps(call["input"]),
                "idempotencyKey": operation_id,
                "requestId": operation_id,
                "ontologyDigest": GENERATED_REVISION_DIGEST,
            }},
            self._authorization,
            http_headers(call),
        )
"#,
            method = member.method_name,
            type_name = member.type_name,
            kind = js_string(&member.member_kind),
            id = js_string(&member.member_id),
            version = action_version_literal(member),
        ));
    }
    out
}

/// Python counterpart of [`typescript_native_submits`], with the snake_case
/// field names a generated protobuf message takes as keyword arguments.
fn python_native_submits(selected: &[RenderedMember]) -> String {
    let mut out = String::new();
    for member in action_members(selected) {
        out.push_str(&format!(
            r#"
    def submit_{method}(self, parameters: {type_name}, operation_id: str) -> dict[str, dict[str, str]]:
        call = invoke({kind}, {id}, operation_id, parameters)
        return {{
            "request": {{
                "namespace": GENERATED_NAMESPACE,
                "type_id": {id},
                "version": {version},
                "parameters_json": json.dumps(call["input"]),
                "idempotency_key": operation_id,
                "request_id": operation_id,
                "ontology_digest": GENERATED_REVISION_DIGEST,
            }},
            "metadata": native_metadata(call),
        }}
"#,
            method = member.method_name,
            type_name = member.type_name,
            kind = js_string(&member.member_kind),
            id = js_string(&member.member_id),
            version = action_version_literal(member),
        ));
    }
    out
}

/// Python counterpart of [`typescript_metadata`].
fn python_metadata(transport: Transport) -> &'static str {
    match transport {
        Transport::NativeGrpc => {
            r#"def native_metadata(call: OntologyInvocation) -> dict[str, str]:
    if not scope_allows(call["member_kind"], call["member_id"]):
        raise ValueError("member is not in generated scope")
    if (
        call["namespace"] != GENERATED_NAMESPACE
        or call["revision_digest"] != GENERATED_REVISION_DIGEST
        or call["contract_version"] != GENERATED_CONTRACT_VERSION
    ):
        raise ValueError("invocation context does not match generated scope")
    if not call["operation_id"].strip():
        raise ValueError("operation_id required")
    return {
        "x-sekai-namespace": call["namespace"],
        "x-sekai-definition-revision": call["revision_digest"],
        "x-sekai-member-kind": call["member_kind"],
        "x-sekai-member-id": call["member_id"],
        "x-sekai-operation-id": call["operation_id"],
    }
"#
        }
        Transport::HttpProjection => {
            r#"# Headers for a POST to the HTTP projection. The application adds its own
# `authorization` header at call time; this package carries none.
# EvaluateObjectSet pins in the body: set the descriptor's
# definition_digest to GENERATED_REVISION_DIGEST.
def http_headers(call: OntologyInvocation) -> dict[str, str]:
    if not scope_allows(call["member_kind"], call["member_id"]):
        raise ValueError("member is not in generated scope")
    if (
        call["namespace"] != GENERATED_NAMESPACE
        or call["revision_digest"] != GENERATED_REVISION_DIGEST
        or call["contract_version"] != GENERATED_CONTRACT_VERSION
    ):
        raise ValueError("invocation context does not match generated scope")
    if not call["operation_id"].strip():
        raise ValueError("operation_id required")
    return {
        "x-sekai-namespace": call["namespace"],
        "x-sekai-definition-revision": call["revision_digest"],
        "x-sekai-operation-id": call["operation_id"],
    }
"#
        }
    }
}

fn render_typed_dict(member: &RenderedMember) -> Result<String, OntologyCodegenError> {
    if member.fields.is_empty() {
        return Ok(format!(
            "class {}(TypedDict):\n    pass\n\n",
            member.type_name
        ));
    }
    if member
        .fields
        .iter()
        .any(|field| !is_safe_py_identifier(&field.name))
    {
        let mut entries = String::new();
        for field in &member.fields {
            let annotation = if field.required {
                python_type(&field.ts_type)
            } else {
                format!("NotRequired[{}]", python_type(&field.ts_type))
            };
            entries.push_str(&format!(
                "    {}: {},\n",
                js_string(&field.name),
                annotation
            ));
        }
        return Ok(format!(
            "{} = TypedDict({}, {{\n{}}})\n\n",
            member.type_name,
            js_string(&member.type_name),
            entries
        ));
    }
    let mut body = String::new();
    for field in &member.fields {
        let annotation = if field.required {
            python_type(&field.ts_type)
        } else {
            format!("NotRequired[{}]", python_type(&field.ts_type))
        };
        body.push_str(&format!("    {}: {}\n", field.name, annotation));
    }
    Ok(format!(
        "class {}(TypedDict):\n{}\n",
        member.type_name, body
    ))
}

fn python_type(ts_type: &str) -> String {
    match ts_type {
        "string" => "str".into(),
        "number" => "float".into(),
        "boolean" => "bool".into(),
        "unknown[]" => "list[object]".into(),
        "Record<string, unknown>" => "dict[str, object]".into(),
        "unknown" => "object".into(),
        _ => "object".into(),
    }
}

fn python_package_digest(
    python: &str,
    scope: &OntologyClientScope,
) -> Result<String, OntologyCodegenError> {
    #[derive(Serialize)]
    struct PackageIdentity<'a> {
        contract_version: &'a str,
        python: &'a str,
        scope: &'a OntologyClientScope,
    }
    let canonical = crate::shomei::canonical_json_with_finite_numbers(&PackageIdentity {
        contract_version: GENERATOR_CONTRACT_VERSION,
        python,
        scope,
    })
    .map_err(|_| OntologyCodegenError::UnsupportedProtocol)?;
    let mut hasher = Sha256::new();
    hasher.update(GENERATOR_CONTRACT_VERSION.as_bytes());
    hasher.update(b"\n");
    hasher.update(b"ontology_client_python_package\n");
    hasher.update(canonical);
    Ok(format!("sha256:{:x}", hasher.finalize()))
}

fn package_digest(
    typescript: &str,
    scope: &OntologyClientScope,
) -> Result<String, OntologyCodegenError> {
    #[derive(Serialize)]
    struct PackageIdentity<'a> {
        contract_version: &'a str,
        typescript: &'a str,
        scope: &'a OntologyClientScope,
    }
    let canonical = crate::shomei::canonical_json_with_finite_numbers(&PackageIdentity {
        contract_version: GENERATOR_CONTRACT_VERSION,
        typescript,
        scope,
    })
    .map_err(|_| OntologyCodegenError::UnsupportedProtocol)?;
    let mut hasher = Sha256::new();
    hasher.update(GENERATOR_CONTRACT_VERSION.as_bytes());
    hasher.update(b"\n");
    hasher.update(b"ontology_client_package\n");
    hasher.update(canonical);
    Ok(format!("sha256:{:x}", hasher.finalize()))
}

fn js_string(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".into())
}

fn sanitize_type_name(name: &str) -> String {
    let camel = sanitize_identifier(name, true);
    if camel.is_empty() {
        "OntologyType".into()
    } else {
        camel
    }
}

fn sanitize_py_type_name(name: &str) -> String {
    let mut type_name = sanitize_type_name(name);
    if PYTHON_KEYWORDS.contains(&type_name.as_str()) {
        type_name = format!("Ontology{type_name}");
    }
    type_name
}

fn sanitize_py_method_name(name: &str) -> String {
    let mut out = String::new();
    let mut previous_underscore = true;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase() && !previous_underscore && !out.is_empty() {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
            previous_underscore = false;
        } else if !previous_underscore && !out.is_empty() {
            out.push('_');
            previous_underscore = true;
        }
    }
    if out.is_empty() {
        out = "member".into();
    }
    if out.chars().next().is_some_and(|ch| ch.is_ascii_digit()) {
        out = format!("n{out}");
    }
    if PYTHON_KEYWORDS.contains(&out.as_str()) || out == "self" {
        out = format!("member_{out}");
    }
    out
}

fn is_safe_py_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    if !chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
        return false;
    }
    if PYTHON_KEYWORDS.contains(&name) || name == "self" {
        return false;
    }
    // Class-body names starting with `__` and not ending with `__` are
    // mangled (`__etag` becomes `_Ticket__etag`). Keep those keys on the
    // wire via functional TypedDict syntax.
    if name.starts_with("__") && !name.ends_with("__") {
        return false;
    }
    true
}

fn sanitize_method_name(name: &str) -> String {
    let mut out = sanitize_identifier(name, false);
    if out.is_empty() {
        out = "member".into();
    }
    if matches!(out.as_str(), "constructor" | "prototype") {
        out = format!("member{out}");
    }
    out
}

fn render_ts_property_name(name: &str) -> String {
    if is_safe_ts_identifier(name) {
        name.to_string()
    } else {
        js_string(name)
    }
}

pub(crate) fn is_metadata_safe(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|ch| ch.is_ascii() && !ch.is_ascii_control())
}

fn is_safe_ts_identifier(name: &str) -> bool {
    if matches!(
        name,
        "break"
            | "case"
            | "catch"
            | "class"
            | "const"
            | "continue"
            | "debugger"
            | "default"
            | "delete"
            | "do"
            | "else"
            | "enum"
            | "export"
            | "extends"
            | "false"
            | "finally"
            | "for"
            | "function"
            | "if"
            | "import"
            | "in"
            | "instanceof"
            | "new"
            | "null"
            | "return"
            | "super"
            | "switch"
            | "this"
            | "throw"
            | "true"
            | "try"
            | "typeof"
            | "var"
            | "void"
            | "while"
            | "with"
            | "yield"
            | "let"
            | "static"
            | "implements"
            | "interface"
            | "package"
            | "private"
            | "protected"
            | "public"
            | "await"
            | "constructor"
            | "prototype"
    ) {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '$')
}

fn sanitize_identifier(name: &str, pascal: bool) -> String {
    let mut out = String::new();
    let mut capitalize = pascal;
    for (index, ch) in name.chars().enumerate() {
        if ch.is_ascii_alphanumeric() {
            if capitalize {
                out.extend(ch.to_uppercase());
                capitalize = false;
            } else if index == 0 && !pascal {
                out.extend(ch.to_lowercase());
            } else {
                out.push(ch);
            }
        } else {
            capitalize = true;
        }
    }
    if out.chars().next().is_some_and(|ch| ch.is_ascii_digit()) {
        out = format!("n{out}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sekai::definition_branch::{
        DefinitionMemberInput, DefinitionRevisionMember, prepare_revision,
    };
    use std::path::PathBuf;
    use std::process::Command;

    fn member(kind: &str, id: &str, json: &str) -> DefinitionMember {
        DefinitionMemberInput {
            member_kind: kind.into(),
            member_id: id.into(),
            definition_json: json.into(),
            member_digest: String::new(),
        }
        .prepare("demo")
        .unwrap()
    }

    fn published(members: &[DefinitionMember]) -> (DefinitionRevision, Vec<DefinitionMember>) {
        let refs = members.iter().map(|item| DefinitionRevisionMember {
            member_kind: item.member_kind.clone(),
            member_id: item.member_id.clone(),
            member_digest: item.member_digest.clone(),
        });
        let revision = prepare_revision("demo", "", refs, true, "author", 1).unwrap();
        (revision, members.to_vec())
    }

    fn fixture_catalog() -> (DefinitionRevision, Vec<DefinitionMember>) {
        published(&[
            member(
                "object_type",
                "Ticket",
                r#"{"name":"Ticket","properties":{"title":{"type":"string"}},"required":["title"]}"#,
            ),
            member("link_type", "AssignedTo", r#"{"name":"AssignedTo"}"#),
            member(
                "action_type",
                "Assign",
                r#"{"name":"Assign","properties":{"assignee":{"type":"string"}}}"#,
            ),
            member(
                "function",
                "CountOpen",
                r#"{"name":"CountOpen","properties":{"status":{"type":"string"}},"required":["status"]}"#,
            ),
            member("object_type", "Hidden", r#"{"name":"Hidden"}"#),
        ])
    }

    /// The registry the fixture catalog generates against: `Assign` at
    /// version 1, enabled.
    fn registered() -> Vec<GovernedActionType> {
        vec![GovernedActionType {
            namespace: "demo".into(),
            type_id: "Assign".into(),
            version: "1".into(),
            enabled: true,
            ..Default::default()
        }]
    }

    /// A selection that names version 1 for each selected Action Type.
    fn selected(
        revision: &DefinitionRevision,
        members: impl IntoIterator<Item = OntologyClientMemberRef>,
    ) -> OntologyClientSelection {
        let members: BTreeSet<_> = members.into_iter().collect();
        let action_type_versions = members
            .iter()
            .filter(|member| member.member_kind == "action_type")
            .map(|member| (member.member_id.clone(), "1".to_string()))
            .collect();
        OntologyClientSelection {
            namespace: "demo".into(),
            revision_digest_pin: revision.revision_digest.clone(),
            members,
            max_scope: None,
            action_type_versions,
        }
    }

    /// #3576: the Action Type version is an additive v1 field. A selection
    /// without Action Types must keep the exact package it generated before
    /// the field existed; these digests were generated by the earlier
    /// generator and cover each source byte and the scope.
    #[test]
    fn action_free_selection_keeps_its_earlier_v1_package() {
        let (revision, members) = fixture_catalog();
        let selection = selected(
            &revision,
            [
                OntologyClientMemberRef::new("object_type", "Ticket"),
                OntologyClientMemberRef::new("link_type", "AssignedTo"),
                OntologyClientMemberRef::new("function", "CountOpen"),
            ],
        );
        let none = &[];
        let digests = [
            generate_ontology_typescript_client(&revision, &members, none, &selection)
                .unwrap()
                .package_digest,
            generate_ontology_typescript_http_client(&revision, &members, none, &selection)
                .unwrap()
                .package_digest,
            generate_ontology_python_client(&revision, &members, none, &selection)
                .unwrap()
                .package_digest,
            generate_ontology_python_http_client(&revision, &members, none, &selection)
                .unwrap()
                .package_digest,
        ];
        assert_eq!(
            digests,
            [
                "sha256:42a009f5fe760155f58d3ad377cac11069bdbbb749db099be58f94ca21603f76",
                "sha256:83de7fe4a44ae77a2b31670b97dc09eeec6318e1ac81d9c6bb7d8fc11c5cee1a",
                "sha256:a8b9cfc8bc6378ceeac0e63a951d59899cbd73d701e973d230f0a51d906cc411",
                "sha256:280aacd6928103b3e1c5f5e38e23c53acd6eddac0e37d05ffb96bde88ce21a23",
            ]
        );
    }

    /// #3576: a selected Action Type generates only with a version the
    /// registry holds enabled in the namespace, and the scope carries it.
    #[test]
    fn action_type_version_is_required_and_registered() {
        let (revision, members) = fixture_catalog();
        let assign = || {
            selected(
                &revision,
                [OntologyClientMemberRef::new("action_type", "Assign")],
            )
        };
        let generate = |action_types: &[GovernedActionType],
                        selection: &OntologyClientSelection| {
            generate_ontology_typescript_client(&revision, &members, action_types, selection)
                .map(|generated| generated.scope.action_type_versions)
        };

        assert_eq!(
            generate(&registered(), &assign()).unwrap(),
            BTreeMap::from([("Assign".to_string(), "1".to_string())])
        );

        let mut missing = assign();
        missing.action_type_versions.clear();
        assert_eq!(
            generate(&registered(), &missing),
            Err(OntologyCodegenError::InvalidContext("action_type version"))
        );

        let mut unselected = selected(
            &revision,
            [OntologyClientMemberRef::new("object_type", "Ticket")],
        );
        unselected
            .action_type_versions
            .insert("Assign".into(), "1".into());
        assert_eq!(
            generate(&registered(), &unselected),
            Err(OntologyCodegenError::InvalidContext("action_type version"))
        );

        let mut unregistered = assign();
        unregistered
            .action_type_versions
            .insert("Assign".into(), "2".into());
        assert_eq!(
            generate(&registered(), &unregistered),
            Err(OntologyCodegenError::UnknownMember)
        );

        let mut disabled = registered();
        disabled[0].enabled = false;
        assert_eq!(
            generate(&disabled, &assign()),
            Err(OntologyCodegenError::UnknownMember)
        );

        let mut elsewhere = registered();
        elsewhere[0].namespace = "other".into();
        assert_eq!(
            generate(&elsewhere, &assign()),
            Err(OntologyCodegenError::UnknownMember)
        );
    }

    /// A definition with a series property used to fail generation as an
    /// unsupported type; its value is the series id (ADR 0161).
    #[test]
    fn series_properties_generate_as_their_string_id() {
        assert_eq!(map_json_schema_type("series").unwrap(), "string");
    }

    #[test]
    fn generates_stable_typescript_for_selection() {
        let (revision, members) = fixture_catalog();
        let selection = selected(
            &revision,
            [
                OntologyClientMemberRef::new("object_type", "Ticket"),
                OntologyClientMemberRef::new("link_type", "AssignedTo"),
                OntologyClientMemberRef::new("action_type", "Assign"),
                OntologyClientMemberRef::new("function", "CountOpen"),
            ],
        );
        let generated =
            generate_ontology_typescript_client(&revision, &members, &registered(), &selection)
                .unwrap();
        verify_ontology_client_package(&generated, &generated.package_digest).unwrap();
        assert!(scope_allows(&generated.scope, "object_type", "Ticket"));
        assert!(!scope_allows(&generated.scope, "object_type", "Hidden"));
        assert!(generated.typescript.contains("export interface Ticket"));
        assert!(generated.typescript.contains("countOpen("));
        assert!(!generated.typescript.contains("Hidden"));
        assert!(!generated.typescript.contains("credential"));
        assert!(!generated.typescript.contains("token"));

        let golden = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/ontology_codegen/scoped_client.v1.ts");
        if std::env::var_os("ONTOLOGY_CODEGEN_UPDATE").is_some() {
            std::fs::write(&golden, &generated.typescript).unwrap();
        }
        let expected = std::fs::read_to_string(&golden).expect("golden typescript fixture");
        assert_eq!(
            generated.typescript, expected,
            "generated client drifted from golden fixture"
        );
    }

    #[test]
    fn generates_stable_python_with_typescript_scope_parity() {
        let (revision, members) = fixture_catalog();
        let selection = selected(
            &revision,
            [
                OntologyClientMemberRef::new("object_type", "Ticket"),
                OntologyClientMemberRef::new("link_type", "AssignedTo"),
                OntologyClientMemberRef::new("action_type", "Assign"),
                OntologyClientMemberRef::new("function", "CountOpen"),
            ],
        );
        let typescript =
            generate_ontology_typescript_client(&revision, &members, &registered(), &selection)
                .unwrap();
        let python =
            generate_ontology_python_client(&revision, &members, &registered(), &selection)
                .unwrap();
        verify_ontology_python_client_package(&python, &python.package_digest).unwrap();
        assert_eq!(python.scope, typescript.scope);
        assert!(scope_allows(&python.scope, "object_type", "Ticket"));
        assert!(!scope_allows(&python.scope, "object_type", "Hidden"));
        assert!(python.python.contains("class Ticket(TypedDict)"));
        assert!(python.python.contains("def count_open("));
        assert!(!python.python.contains("Hidden"));
        assert!(!python.python.contains("credential"));
        assert!(!python.python.contains("token"));

        let golden = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/ontology_codegen/scoped_client.v1.py");
        if std::env::var_os("ONTOLOGY_CODEGEN_UPDATE").is_some() {
            std::fs::write(&golden, &python.python).unwrap();
        }
        let expected = std::fs::read_to_string(&golden).expect("golden python fixture");
        assert_eq!(
            python.python, expected,
            "generated python client drifted from golden fixture"
        );
    }

    /// The HTTP target keeps the native typed members and adds a runtime
    /// import plus typed object-set / Action calls. Goldens pin the HTTP output.
    #[test]
    fn http_target_keeps_the_native_typed_surface() {
        let (revision, members) = fixture_catalog();
        let selection = selected(
            &revision,
            [
                OntologyClientMemberRef::new("object_type", "Ticket"),
                OntologyClientMemberRef::new("link_type", "AssignedTo"),
                OntologyClientMemberRef::new("action_type", "Assign"),
                OntologyClientMemberRef::new("function", "CountOpen"),
            ],
        );
        let native_ts =
            generate_ontology_typescript_client(&revision, &members, &registered(), &selection)
                .unwrap();
        let http_ts = generate_ontology_typescript_http_client(
            &revision,
            &members,
            &registered(),
            &selection,
        )
        .unwrap();
        let native_py =
            generate_ontology_python_client(&revision, &members, &registered(), &selection)
                .unwrap();
        let http_py =
            generate_ontology_python_http_client(&revision, &members, &registered(), &selection)
                .unwrap();
        verify_ontology_client_package(&http_ts, &http_ts.package_digest).unwrap();
        verify_ontology_python_client_package(&http_py, &http_py.package_digest).unwrap();
        assert_eq!(http_ts.scope, native_ts.scope);
        assert_eq!(http_py.scope, native_py.scope);
        assert_ne!(http_ts.package_digest, native_ts.package_digest);

        assert!(http_ts.typescript.contains("export interface Ticket"));
        assert!(http_ts.typescript.contains("export interface Assign"));
        assert!(http_ts.typescript.contains("evaluateTicketSet"));
        assert!(http_ts.typescript.contains("submitAssign"));
        assert!(http_ts.typescript.contains("TicketSetDescriptor"));
        assert!(http_ts.typescript.contains("LinkTraversal"));
        assert!(http_ts.typescript.contains(HTTP_RUNTIME_TS_PACKAGE));
        assert!(http_py.python.contains("class Ticket(TypedDict)"));
        assert!(http_py.python.contains("class Assign(TypedDict)"));
        assert!(http_py.python.contains("def evaluate_ticket_set"));
        assert!(http_py.python.contains("def submit_assign"));
        assert!(http_py.python.contains("class TicketSetDescriptor"));
        assert!(http_py.python.contains("from sekai_http import"));
        for source in [&http_ts.typescript, &http_py.python] {
            assert!(!source.contains("credential"));
            assert!(!source.contains("token"));
        }
        assert!(!http_ts.typescript.contains("nativeMetadata"));
        assert!(!http_py.python.contains("native_metadata"));

        let fixtures =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ontology_codegen");
        if std::env::var_os("ONTOLOGY_CODEGEN_UPDATE").is_some() {
            std::fs::write(
                fixtures.join("scoped_http_client.v1.ts"),
                &http_ts.typescript,
            )
            .unwrap();
            std::fs::write(fixtures.join("scoped_http_client.v1.py"), &http_py.python).unwrap();
        }
        for (generated, golden) in [
            (&http_ts.typescript, "scoped_http_client.v1.ts"),
            (&http_py.python, "scoped_http_client.v1.py"),
        ] {
            let expected = std::fs::read_to_string(fixtures.join(golden)).expect(golden);
            assert_eq!(generated, &expected, "{golden} drifted");
        }
    }

    #[test]
    fn http_runtime_package_matches_published_sdk() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let ts: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(root.join("sdk/typescript/package.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(ts["name"], HTTP_RUNTIME_TS_PACKAGE);
        assert_eq!(ts["version"], HTTP_RUNTIME_VERSION);
        let py = std::fs::read_to_string(root.join("sdk/python/pyproject.toml")).unwrap();
        assert!(py.contains(&format!("name = \"{HTTP_RUNTIME_PY_PACKAGE}\"")));
        assert!(py.contains(&format!("version = \"{HTTP_RUNTIME_VERSION}\"")));
        let manifest = ontology_http_package_json();
        assert!(manifest.contains(HTTP_RUNTIME_TS_PACKAGE));
        assert!(manifest.contains(&format!("^{HTTP_RUNTIME_VERSION}")));
        let pyproject = ontology_http_pyproject();
        assert!(pyproject.contains(HTTP_RUNTIME_PY_PACKAGE));
        assert!(pyproject.contains(&format!(">={HTTP_RUNTIME_VERSION},<1")));
    }

    /// An application that depends only on the generated HTTP package must
    /// evaluate a filtered object set and submit an Action. Regression: the
    /// generated client still only built an invocation object and left the
    /// request to a sibling helper.
    #[test]
    fn generated_http_python_client_evaluates_and_submits() {
        let (revision, members) = fixture_catalog();
        let selection = selected(
            &revision,
            [
                OntologyClientMemberRef::new("object_type", "Ticket"),
                OntologyClientMemberRef::new("link_type", "AssignedTo"),
                OntologyClientMemberRef::new("action_type", "Assign"),
            ],
        );
        let generated =
            generate_ontology_python_http_client(&revision, &members, &registered(), &selection)
                .unwrap();
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("sekai_http.py"),
            crate::http_codegen::generate_python_client(),
        )
        .unwrap();
        std::fs::write(dir.path().join("client.py"), &generated.python).unwrap();
        std::fs::write(dir.path().join("pyproject.toml"), ontology_http_pyproject()).unwrap();
        std::fs::write(
            dir.path().join("probe.py"),
            r#"
import http.server
import json
import threading
import typing

if not hasattr(typing, "NotRequired"):
    typing.NotRequired = typing.Optional

from client import ScopedOntologyClient, GENERATED_REVISION_DIGEST, GENERATED_NAMESPACE

seen = []

class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("content-length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        seen.append({
            "path": self.path,
            "authorization": self.headers.get("authorization"),
            "revision": self.headers.get("x-sekai-definition-revision"),
            "namespace": self.headers.get("x-sekai-namespace"),
            "body": body,
        })
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        if self.path.endswith("EvaluateObjectSet"):
            self.wfile.write(b'{"members":[{"id":"t1"}],"nextPageToken":""}')
        else:
            self.wfile.write(b'{"instance":{"id":"a1"}}')

    def log_message(self, *_args):
        pass

httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
port = httpd.server_address[1]
threading.Thread(target=httpd.serve_forever, daemon=True).start()
client = ScopedOntologyClient(f"http://127.0.0.1:{port}", "Bearer app-token")
page = client.evaluate_ticket_set(
    {"propertyFilters": [{"key": "title", "op": "eq", "value": "urgent"}], "traversal": {"relation": "AssignedTo"}},
    "op-eval",
)
submitted = client.submit_assign({"assignee": "ada"}, "op-submit")
httpd.shutdown()
if page["members"][0]["id"] != "t1":
    raise SystemExit(f"evaluate page: {page!r}")
if submitted["instance"]["id"] != "a1":
    raise SystemExit(f"submit: {submitted!r}")
if len(seen) != 2:
    raise SystemExit(f"calls: {seen!r}")
evaluate, submit = seen
if not evaluate["path"].endswith("/sekai.SekaiService/EvaluateObjectSet"):
    raise SystemExit(evaluate["path"])
if evaluate["authorization"] != "Bearer app-token":
    raise SystemExit(evaluate["authorization"])
if evaluate["revision"] != GENERATED_REVISION_DIGEST or evaluate["namespace"] != GENERATED_NAMESPACE:
    raise SystemExit("pin headers missing")
descriptor = evaluate["body"]["descriptor"]
if descriptor["kind"] != "Ticket" or descriptor["definitionDigest"] != GENERATED_REVISION_DIGEST:
    raise SystemExit(descriptor)
if descriptor["propertyFilters"] != [{"key": "title", "op": "eq", "value": "urgent"}]:
    raise SystemExit(descriptor["propertyFilters"])
if descriptor["traversal"]["relation"] != "AssignedTo":
    raise SystemExit(descriptor["traversal"])
if not submit["path"].endswith("/sekai.SekaiService/SubmitActionInstance"):
    raise SystemExit(submit["path"])
if submit["body"]["typeId"] != "Assign" or submit["body"]["version"] != "1":
    raise SystemExit(submit["body"])
if submit["body"]["idempotencyKey"] != "op-submit":
    raise SystemExit(submit["body"])
if json.loads(submit["body"]["parametersJson"]) != {"assignee": "ada"}:
    raise SystemExit(submit["body"]["parametersJson"])
"#,
        )
        .unwrap();
        let checked = Command::new("python3")
            .arg("probe.py")
            .current_dir(dir.path())
            .output();
        let Ok(checked) = checked else {
            return;
        };
        if !checked.status.success()
            && String::from_utf8_lossy(&checked.stderr).contains("No such file")
        {
            return;
        }
        assert!(
            checked.status.success(),
            "generated HTTP client probe failed: stdout={} stderr={}",
            String::from_utf8_lossy(&checked.stdout),
            String::from_utf8_lossy(&checked.stderr),
        );
    }

    #[test]
    fn python_shares_typescript_fail_closed_errors() {
        let (revision, members) = fixture_catalog();
        let missing = selected(
            &revision,
            [OntologyClientMemberRef::new("object_type", "Missing")],
        );
        let ts_err =
            generate_ontology_typescript_client(&revision, &members, &registered(), &missing)
                .unwrap_err();
        let py_err = generate_ontology_python_client(&revision, &members, &registered(), &missing)
            .unwrap_err();
        assert!(matches!(ts_err, OntologyCodegenError::UnknownMember));
        assert!(matches!(py_err, OntologyCodegenError::UnknownMember));
        assert_eq!(ts_err.to_string(), py_err.to_string());
        assert!(!py_err.to_string().contains("Hidden"));
        assert!(!py_err.to_string().contains("Ticket"));
    }

    #[test]
    fn golden_python_package_compiles_when_python_is_available() {
        let fixture =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ontology_codegen");
        for golden in ["scoped_client.v1.py", "scoped_http_client.v1.py"] {
            let fixture = fixture.join(golden);
            let checked = Command::new("python3")
            .args([
                "-c",
                "import pathlib,sys; p=pathlib.Path(sys.argv[1]); compile(p.read_text(), str(p), 'exec')",
                fixture.to_str().expect("utf-8 fixture path"),
            ])
            .output();
            let Ok(checked) = checked else {
                return;
            };
            if !checked.status.success()
                && String::from_utf8_lossy(&checked.stderr).contains("No such file")
            {
                return;
            }
            assert!(
                checked.status.success(),
                "golden Python package {golden} failed to compile: {}\n{}",
                String::from_utf8_lossy(&checked.stdout),
                String::from_utf8_lossy(&checked.stderr)
            );
        }
    }

    #[test]
    fn golden_package_typechecks_when_tsc_is_available() {
        let fixture_dir =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ontology_codegen");
        let tsc = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("sdk/typescript/node_modules/typescript/bin/tsc");
        if !tsc.is_file() {
            return;
        }
        let checked = Command::new(&tsc)
            .arg("-p")
            .arg(fixture_dir.join("tsconfig.json"))
            .output()
            .expect("tsc --noEmit");
        assert!(
            checked.status.success(),
            "golden TypeScript package failed to typecheck: {}\n{}",
            String::from_utf8_lossy(&checked.stdout),
            String::from_utf8_lossy(&checked.stderr)
        );
    }

    #[test]
    fn stale_revision_pin_fails_closed() {
        let (revision, members) = fixture_catalog();
        let mut selection = selected(
            &revision,
            [OntologyClientMemberRef::new("object_type", "Ticket")],
        );
        selection.revision_digest_pin =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into();
        assert!(matches!(
            generate_ontology_typescript_client(&revision, &members, &registered(), &selection),
            Err(OntologyCodegenError::RevisionPinMismatch)
        ));
        assert!(matches!(
            generate_ontology_python_client(&revision, &members, &registered(), &selection),
            Err(OntologyCodegenError::RevisionPinMismatch)
        ));
        assert!(matches!(
            bind_live_revision(
                &OntologyClientScope {
                    contract_version: GENERATOR_CONTRACT_VERSION.into(),
                    namespace: "demo".into(),
                    revision_digest: revision.revision_digest,
                    selected_members: BTreeSet::new(),
                    action_type_versions: BTreeMap::new(),
                },
                "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            ),
            Err(OntologyCodegenError::RevisionPinMismatch)
        ));
    }

    #[test]
    fn unknown_and_hidden_members_fail_without_catalog_disclosure() {
        let (revision, members) = fixture_catalog();
        let selection = selected(
            &revision,
            [OntologyClientMemberRef::new("object_type", "Missing")],
        );
        for err in [
            generate_ontology_typescript_client(&revision, &members, &registered(), &selection)
                .unwrap_err(),
            generate_ontology_python_client(&revision, &members, &registered(), &selection)
                .unwrap_err(),
            generate_ontology_typescript_http_client(
                &revision,
                &members,
                &registered(),
                &selection,
            )
            .unwrap_err(),
            generate_ontology_python_http_client(&revision, &members, &registered(), &selection)
                .unwrap_err(),
        ] {
            assert!(matches!(err, OntologyCodegenError::UnknownMember));
            let message = err.to_string();
            assert!(!message.contains("Hidden"));
            assert!(!message.contains("Ticket"));
            assert!(!message.contains(&revision.members[0].member_id));
        }
    }

    #[test]
    fn excessive_scope_fails_closed() {
        let (revision, members) = fixture_catalog();
        let mut selection = selected(
            &revision,
            [
                OntologyClientMemberRef::new("object_type", "Ticket"),
                OntologyClientMemberRef::new("object_type", "Hidden"),
            ],
        );
        selection.max_scope = Some(BTreeSet::from([OntologyClientMemberRef::new(
            "object_type",
            "Ticket",
        )]));
        let err =
            generate_ontology_typescript_client(&revision, &members, &registered(), &selection)
                .unwrap_err();
        let py_err =
            generate_ontology_python_client(&revision, &members, &registered(), &selection)
                .unwrap_err();
        assert!(matches!(err, OntologyCodegenError::ExcessiveScope));
        assert!(matches!(py_err, OntologyCodegenError::ExcessiveScope));
        assert_eq!(err.to_string(), py_err.to_string());
        assert!(!err.to_string().contains("Hidden"));
        assert!(!py_err.to_string().contains("Hidden"));
    }

    #[test]
    fn unpublished_revision_fails_closed() {
        let (mut revision, members) = fixture_catalog();
        revision.published = false;
        let selection = selected(
            &revision,
            [OntologyClientMemberRef::new("object_type", "Ticket")],
        );
        assert!(matches!(
            generate_ontology_typescript_client(&revision, &members, &registered(), &selection),
            Err(OntologyCodegenError::UnpublishedRevision)
        ));
        assert!(matches!(
            generate_ontology_python_client(&revision, &members, &registered(), &selection),
            Err(OntologyCodegenError::UnpublishedRevision)
        ));
    }

    #[test]
    fn tampered_package_fails_closed() {
        let (revision, members) = fixture_catalog();
        let mut generated = generate_ontology_typescript_client(
            &revision,
            &members,
            &registered(),
            &selected(
                &revision,
                [OntologyClientMemberRef::new("object_type", "Ticket")],
            ),
        )
        .unwrap();
        let expected = generated.package_digest.clone();
        generated
            .typescript
            .push_str("\nexport const leaked = true;\n");
        assert!(matches!(
            verify_ontology_client_package(&generated, &expected),
            Err(OntologyCodegenError::TamperedPackage)
        ));
        generated.package_digest = package_digest(&generated.typescript, &generated.scope).unwrap();
        assert!(matches!(
            verify_ontology_client_package(&generated, &expected),
            Err(OntologyCodegenError::TamperedPackage)
        ));

        let mut python = generate_ontology_python_client(
            &revision,
            &members,
            &registered(),
            &selected(
                &revision,
                [OntologyClientMemberRef::new("object_type", "Ticket")],
            ),
        )
        .unwrap();
        let python_expected = python.package_digest.clone();
        python.python.push_str("\nleaked = True\n");
        assert!(matches!(
            verify_ontology_python_client_package(&python, &python_expected),
            Err(OntologyCodegenError::TamperedPackage)
        ));
        python.package_digest = python_package_digest(&python.python, &python.scope).unwrap();
        assert!(matches!(
            verify_ontology_python_client_package(&python, &python_expected),
            Err(OntologyCodegenError::TamperedPackage)
        ));
        assert_ne!(expected, python_expected);
    }

    #[test]
    fn empty_selection_fails_closed() {
        let (revision, members) = fixture_catalog();
        let selection = selected(&revision, []);
        assert!(matches!(
            generate_ontology_typescript_client(&revision, &members, &registered(), &selection),
            Err(OntologyCodegenError::EmptySelection)
        ));
        assert!(matches!(
            generate_ontology_python_client(&revision, &members, &registered(), &selection),
            Err(OntologyCodegenError::EmptySelection)
        ));
    }

    #[test]
    fn selected_bodies_do_not_require_the_full_catalog() {
        let (revision, members) = fixture_catalog();
        let selected_only = members
            .into_iter()
            .filter(|member| member.member_id == "Ticket")
            .collect::<Vec<_>>();
        let generated = generate_ontology_typescript_client(
            &revision,
            &selected_only,
            &registered(),
            &selected(
                &revision,
                [OntologyClientMemberRef::new("object_type", "Ticket")],
            ),
        )
        .unwrap();
        assert!(generated.typescript.contains("export interface Ticket"));
        assert!(!generated.typescript.contains("Hidden"));
        let python = generate_ontology_python_client(
            &revision,
            &selected_only,
            &registered(),
            &selected(
                &revision,
                [OntologyClientMemberRef::new("object_type", "Ticket")],
            ),
        )
        .unwrap();
        assert!(python.python.contains("class Ticket(TypedDict)"));
        assert!(!python.python.contains("Hidden"));
    }

    #[test]
    fn required_fields_without_properties_remain_required() {
        let (revision, members) = published(&[member(
            "object_type",
            "Ticket",
            r#"{"name":"Ticket","required":["title"]}"#,
        )]);
        let generated = generate_ontology_typescript_client(
            &revision,
            &members,
            &registered(),
            &selected(
                &revision,
                [OntologyClientMemberRef::new("object_type", "Ticket")],
            ),
        )
        .unwrap();
        assert!(generated.typescript.contains("  title: unknown;"));
        assert!(!generated.typescript.contains("title?:"));
        let python = generate_ontology_python_client(
            &revision,
            &members,
            &registered(),
            &selected(
                &revision,
                [OntologyClientMemberRef::new("object_type", "Ticket")],
            ),
        )
        .unwrap();
        assert!(python.python.contains("    title: object"));
        assert!(!python.python.contains("title: NotRequired"));
    }

    #[test]
    fn original_property_keys_are_preserved() {
        let (revision, members) = published(&[member(
            "object_type",
            "Ticket",
            r#"{"name":"Ticket","properties":{"foo-bar":{"type":"string"},"URL":{"type":"string"}},"required":["foo-bar"]}"#,
        )]);
        let generated = generate_ontology_typescript_client(
            &revision,
            &members,
            &registered(),
            &selected(
                &revision,
                [OntologyClientMemberRef::new("object_type", "Ticket")],
            ),
        )
        .unwrap();
        assert!(generated.typescript.contains("\"foo-bar\": string"));
        assert!(generated.typescript.contains("  URL?: string;"));
        assert!(!generated.typescript.contains("fooBar"));
        assert!(!generated.typescript.contains("uRL"));
        let python = generate_ontology_python_client(
            &revision,
            &members,
            &registered(),
            &selected(
                &revision,
                [OntologyClientMemberRef::new("object_type", "Ticket")],
            ),
        )
        .unwrap();
        assert!(python.python.contains("\"foo-bar\": str"));
        assert!(python.python.contains("\"URL\": NotRequired[str]"));
        assert!(!python.python.contains("fooBar"));
        assert!(!python.python.contains("uRL"));
    }

    #[test]
    fn python_digit_member_ids_emit_valid_identifiers() {
        let (revision, members) = published(&[member(
            "object_type",
            "123Ticket",
            r#"{"name":"123Ticket","properties":{"title":{"type":"string"}}}"#,
        )]);
        let python = generate_ontology_python_client(
            &revision,
            &members,
            &registered(),
            &selected(
                &revision,
                [OntologyClientMemberRef::new("object_type", "123Ticket")],
            ),
        )
        .unwrap();
        assert!(python.python.contains("class n123Ticket(TypedDict)"));
        assert!(
            python
                .python
                .contains("def n123_ticket(self, operation_id: str, input: n123Ticket)")
        );
        assert!(!python.python.contains("def 123"));
    }

    #[test]
    fn python_keyword_property_keys_use_functional_typed_dict() {
        let (revision, members) = published(&[member(
            "object_type",
            "Ticket",
            r#"{"name":"Ticket","properties":{"for":{"type":"string"},"async":{"type":"boolean"}},"required":["for"]}"#,
        )]);
        let python = generate_ontology_python_client(
            &revision,
            &members,
            &registered(),
            &selected(
                &revision,
                [OntologyClientMemberRef::new("object_type", "Ticket")],
            ),
        )
        .unwrap();
        assert!(python.python.contains("Ticket = TypedDict(\"Ticket\""));
        assert!(python.python.contains("\"for\": str"));
        assert!(python.python.contains("\"async\": NotRequired[bool]"));
        assert!(!python.python.contains("    for: str"));
        assert!(!python.python.contains("    async: "));
    }

    #[test]
    fn python_keyword_type_names_are_prefixed() {
        let (revision, members) = published(&[member(
            "object_type",
            "None",
            r#"{"name":"None","properties":{"title":{"type":"string"}}}"#,
        )]);
        let python = generate_ontology_python_client(
            &revision,
            &members,
            &registered(),
            &selected(
                &revision,
                [OntologyClientMemberRef::new("object_type", "None")],
            ),
        )
        .unwrap();
        assert!(python.python.contains("class OntologyNone(TypedDict)"));
        assert!(
            python
                .python
                .contains("def none(self, operation_id: str, input: OntologyNone)")
        );
        assert!(!python.python.contains("class None("));
    }

    #[test]
    fn python_reserved_typing_names_fail_closed() {
        let (revision, members) = published(&[member(
            "object_type",
            "TypedDict",
            r#"{"name":"TypedDict"}"#,
        )]);
        assert!(matches!(
            generate_ontology_python_client(
                &revision,
                &members,
                &registered(),
                &selected(
                    &revision,
                    [OntologyClientMemberRef::new("object_type", "TypedDict")]
                )
            ),
            Err(OntologyCodegenError::InvalidDefinition)
        ));
        let (revision, members) = published(&[member(
            "object_type",
            "ValueError",
            r#"{"name":"ValueError"}"#,
        )]);
        assert!(matches!(
            generate_ontology_python_client(
                &revision,
                &members,
                &registered(),
                &selected(
                    &revision,
                    [OntologyClientMemberRef::new("object_type", "ValueError")]
                )
            ),
            Err(OntologyCodegenError::InvalidDefinition)
        ));
    }

    #[test]
    fn python_dunder_property_keys_use_functional_typed_dict() {
        let (revision, members) = published(&[member(
            "object_type",
            "Ticket",
            r#"{"name":"Ticket","properties":{"__meta":{"type":"string"}},"required":["__meta"]}"#,
        )]);
        let python = generate_ontology_python_client(
            &revision,
            &members,
            &registered(),
            &selected(
                &revision,
                [OntologyClientMemberRef::new("object_type", "Ticket")],
            ),
        )
        .unwrap();
        assert!(python.python.contains("Ticket = TypedDict(\"Ticket\""));
        assert!(python.python.contains("\"__meta\": str"));
        assert!(!python.python.contains("    __meta: str"));
    }

    #[test]
    fn python_keyword_member_ids_prefix_methods() {
        let (revision, members) = published(&[member(
            "object_type",
            "if",
            r#"{"name":"if","properties":{"title":{"type":"string"}}}"#,
        )]);
        let python = generate_ontology_python_client(
            &revision,
            &members,
            &registered(),
            &selected(
                &revision,
                [OntologyClientMemberRef::new("object_type", "if")],
            ),
        )
        .unwrap();
        assert!(python.python.contains("class If(TypedDict)"));
        assert!(
            python
                .python
                .contains("def member_if(self, operation_id: str, input: If)")
        );
        assert!(python.python.contains("invoke(\"object_type\", \"if\""));
        assert!(!python.python.contains("    def if("));
    }

    #[test]
    fn non_ascii_identities_fail_closed() {
        let cafe = member("object_type", "Café", r#"{"name":"Cafe"}"#);
        let (revision, members) = published(&[cafe]);
        let selection = selected(
            &revision,
            [OntologyClientMemberRef::new("object_type", "Café")],
        );
        assert!(matches!(
            generate_ontology_typescript_client(&revision, &members, &registered(), &selection),
            Err(OntologyCodegenError::InvalidContext(_))
                | Err(OntologyCodegenError::UnsupportedProtocol)
        ));
        assert!(matches!(
            generate_ontology_python_client(&revision, &members, &registered(), &selection),
            Err(OntologyCodegenError::InvalidContext(_))
                | Err(OntologyCodegenError::UnsupportedProtocol)
        ));
    }

    #[test]
    fn reserved_generated_names_fail_closed() {
        let (revision, members) = published(&[member(
            "object_type",
            "OntologyInvocation",
            r#"{"name":"OntologyInvocation"}"#,
        )]);
        let selection = selected(
            &revision,
            [OntologyClientMemberRef::new(
                "object_type",
                "OntologyInvocation",
            )],
        );
        assert!(matches!(
            generate_ontology_typescript_client(&revision, &members, &registered(), &selection),
            Err(OntologyCodegenError::InvalidDefinition)
        ));
        assert!(matches!(
            generate_ontology_python_client(&revision, &members, &registered(), &selection),
            Err(OntologyCodegenError::InvalidDefinition)
        ));
        let (revision, members) = published(&[member(
            "object_type",
            "native_metadata",
            r#"{"name":"native_metadata"}"#,
        )]);
        assert!(matches!(
            generate_ontology_python_client(
                &revision,
                &members,
                &registered(),
                &selected(
                    &revision,
                    [OntologyClientMemberRef::new(
                        "object_type",
                        "native_metadata"
                    )]
                )
            ),
            Err(OntologyCodegenError::InvalidDefinition)
        ));
    }

    #[test]
    fn control_members_are_not_selectable() {
        let control = member(
            "control",
            "retention",
            r#"{"name":"retention","mode":"strict"}"#,
        );
        let (revision, members) = published(&[control]);
        assert!(matches!(
            generate_ontology_typescript_client(
                &revision,
                &members,
                &registered(),
                &selected(
                    &revision,
                    [OntologyClientMemberRef::new("control", "retention")]
                )
            ),
            Err(OntologyCodegenError::UnsupportedMemberKind)
        ));
        assert!(matches!(
            generate_ontology_python_client(
                &revision,
                &members,
                &registered(),
                &selected(
                    &revision,
                    [OntologyClientMemberRef::new("control", "retention")]
                )
            ),
            Err(OntologyCodegenError::UnsupportedMemberKind)
        ));
    }
}

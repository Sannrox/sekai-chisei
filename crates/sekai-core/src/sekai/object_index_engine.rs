//! Pluggable object-index engines for EvaluateObjectSet hops (#889).
//!
//! `hop-projection` is the shipping default: a rebuildable join-key
//! projection from the #889 envelope. `nested-loop` is the original
//! in-process scan, also used for bounded joins over authorized members.
//! `object-log` answers count, sum, breakdown, and member-page evaluates
//! from the configured object-log host (#2290, #3510). The SQL engines are not object
//! authority. Switching engines is a rebuild of the join projection.

use crate::sekai::object_set::{CostMeter, ObjectSetError};
use crate::sekai::object_type_index::ObjectTypeIndexMember;
use std::collections::{HashMap, HashSet};
use std::env;

pub const NESTED_LOOP: &str = "nested-loop";
pub const HOP_PROJECTION: &str = "hop-projection";
pub const OBJECT_LOG: &str = "object-log";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectIndexEngineKind {
    NestedLoop,
    HopProjection,
    /// Namespace-scoped aggregates and member pages from the object-log host (#2290, #3510).
    ObjectLog,
}

impl ObjectIndexEngineKind {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            NESTED_LOOP => Ok(Self::NestedLoop),
            HOP_PROJECTION | "" => Ok(Self::HopProjection),
            OBJECT_LOG => Ok(Self::ObjectLog),
            other => Err(format!(
                "unsupported SEKAI_OBJECT_INDEX_ENGINE {other:?}; expected {NESTED_LOOP}, {HOP_PROJECTION}, or {OBJECT_LOG}"
            )),
        }
    }

    pub fn from_env() -> Self {
        match env::var("SEKAI_OBJECT_INDEX_ENGINE") {
            Ok(value) if !value.trim().is_empty() => Self::parse(&value).unwrap_or_else(|error| {
                tracing::warn!(
                    error = %error,
                    "invalid object index engine; using hop-projection"
                );
                Self::HopProjection
            }),
            _ => Self::HopProjection,
        }
    }

    pub fn dual_read_from_env() -> bool {
        env::var("SEKAI_OBJECT_INDEX_DUAL_READ").unwrap_or_default() == "1"
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::NestedLoop => NESTED_LOOP,
            Self::HopProjection => HOP_PROJECTION,
            Self::ObjectLog => OBJECT_LOG,
        }
    }
}

pub fn join_paths_nested<'a>(
    paths: Vec<Vec<&'a ObjectTypeIndexMember>>,
    children: &'a [ObjectTypeIndexMember],
    join_property: &str,
    meter: &mut CostMeter,
) -> Result<Vec<Vec<&'a ObjectTypeIndexMember>>, ObjectSetError> {
    if join_property.is_empty() {
        return Ok(Vec::new());
    }
    let mut next = Vec::new();
    for path in &paths {
        let parent = path[path.len() - 1];
        for child in children {
            meter.charge(1)?;
            let matched = child.properties.get(join_property).is_some_and(|value| {
                value.as_cell() == parent.source_key || value.as_cell() == parent.object_id
            });
            if matched {
                meter.charge(1)?;
                let mut joined = path.clone();
                joined.push(child);
                next.push(joined);
            }
        }
    }
    Ok(next)
}

/// [`join_paths_nested`] for an incoming hop: a path extends to each child
/// whose source key the parent's `join_property` holds (#2412). Like the
/// object log, the far side matches on its key only.
pub fn join_paths_nested_incoming<'a>(
    paths: Vec<Vec<&'a ObjectTypeIndexMember>>,
    children: &'a [ObjectTypeIndexMember],
    join_property: &str,
    meter: &mut CostMeter,
) -> Result<Vec<Vec<&'a ObjectTypeIndexMember>>, ObjectSetError> {
    if join_property.is_empty() {
        return Ok(Vec::new());
    }
    let mut next = Vec::new();
    for path in &paths {
        let parent = path[path.len() - 1];
        let target = parent
            .properties
            .get(join_property)
            .map(|value| value.as_cell());
        for child in children {
            meter.charge(1)?;
            if target.as_deref() == Some(child.source_key.as_str()) {
                meter.charge(1)?;
                let mut joined = path.clone();
                joined.push(child);
                next.push(joined);
            }
        }
    }
    Ok(next)
}

pub fn join_paths_hash<'a>(
    paths: Vec<Vec<&'a ObjectTypeIndexMember>>,
    children: &'a [ObjectTypeIndexMember],
    join_property: &str,
) -> Vec<Vec<&'a ObjectTypeIndexMember>> {
    if join_property.is_empty() {
        return Vec::new();
    }
    let mut by_value: HashMap<String, Vec<&ObjectTypeIndexMember>> = HashMap::new();
    for child in children {
        if let Some(value) = child.properties.get(join_property) {
            by_value.entry(value.as_cell()).or_default().push(child);
        }
    }
    let mut next = Vec::new();
    for path in &paths {
        let parent = path[path.len() - 1];
        let mut seen_keys = HashSet::new();
        for key in [&parent.source_key, &parent.object_id] {
            if !seen_keys.insert(key.as_str()) {
                continue;
            }
            if let Some(matched) = by_value.get(key.as_str()) {
                for child in matched {
                    let mut joined = path.clone();
                    joined.push(*child);
                    next.push(joined);
                }
            }
        }
    }
    next
}

/// Parent/child identity used to walk the join-key projection without
/// inspecting child property maps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HopKey {
    pub kind: String,
    pub source_key: String,
    pub object_id: String,
}

impl HopKey {
    pub fn from_member(member: &ObjectTypeIndexMember) -> Self {
        Self {
            kind: member.kind.clone(),
            source_key: member.source_key.clone(),
            object_id: member.object_id.clone(),
        }
    }

    pub fn stub_member(&self) -> ObjectTypeIndexMember {
        ObjectTypeIndexMember {
            kind: self.kind.clone(),
            source_key: self.source_key.clone(),
            object_id: self.object_id.clone(),
            ..ObjectTypeIndexMember::default()
        }
    }
}

/// Extend key paths from join-table edges `(parent_value, child_source_key)`.
/// Child identity comes from `child_by_key`; child properties are not read.
/// A parent matches an edge by its source key or its object id.
pub fn join_key_paths(
    paths: Vec<Vec<HopKey>>,
    edges: &[(String, String)],
    child_by_key: &HashMap<String, HopKey>,
) -> Vec<Vec<HopKey>> {
    extend_key_paths(paths, edges, child_by_key, true)
}

/// [`join_key_paths`] for an incoming hop's edges
/// `(parent_source_key, child_source_key)`: a parent matches by its source
/// key only, so a parent whose object id equals another's key never takes
/// that parent's edges (#2412).
pub fn join_key_paths_incoming(
    paths: Vec<Vec<HopKey>>,
    edges: &[(String, String)],
    child_by_key: &HashMap<String, HopKey>,
) -> Vec<Vec<HopKey>> {
    extend_key_paths(paths, edges, child_by_key, false)
}

fn extend_key_paths(
    paths: Vec<Vec<HopKey>>,
    edges: &[(String, String)],
    child_by_key: &HashMap<String, HopKey>,
    by_object_id: bool,
) -> Vec<Vec<HopKey>> {
    if edges.is_empty() || child_by_key.is_empty() {
        return Vec::new();
    }
    let mut children_by_parent: HashMap<&str, Vec<&str>> = HashMap::new();
    for (parent, child) in edges {
        children_by_parent
            .entry(parent.as_str())
            .or_default()
            .push(child.as_str());
    }
    let mut next = Vec::new();
    for path in paths {
        let Some(parent) = path.last() else {
            continue;
        };
        let mut seen_keys = HashSet::new();
        let keys = [&parent.source_key, &parent.object_id];
        for key in &keys[..if by_object_id { 2 } else { 1 }] {
            if !seen_keys.insert(key.as_str()) {
                continue;
            }
            if let Some(child_keys) = children_by_parent.get(key.as_str()) {
                for child_key in child_keys {
                    if let Some(child) = child_by_key.get(*child_key) {
                        let mut joined = path.clone();
                        joined.push(child.clone());
                        next.push(joined);
                    }
                }
            }
        }
    }
    next
}

pub fn path_signature(paths: &[Vec<&ObjectTypeIndexMember>]) -> Vec<Vec<String>> {
    let mut rows: Vec<Vec<String>> = paths
        .iter()
        .map(|path| {
            path.iter()
                .map(|member| format!("{}:{}", member.kind, member.source_key))
                .collect()
        })
        .collect();
    rows.sort();
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn member(kind: &str, key: &str, property: &str, value: &str) -> ObjectTypeIndexMember {
        ObjectTypeIndexMember {
            kind: kind.into(),
            source_key: key.into(),
            object_id: format!("{kind}:{key}"),
            properties: BTreeMap::from([(property.into(), value.into())]),
            ..ObjectTypeIndexMember::default()
        }
    }

    #[test]
    fn hash_join_matches_nested_loop_and_skips_empty_join_property() {
        let customers = [member("Customer", "c1", "region", "eu")];
        let orders = [
            member("Order", "o1", "customer_id", "c1"),
            member("Order", "o-other", "customer_id", "c2"),
        ];
        let roots: Vec<Vec<&ObjectTypeIndexMember>> =
            customers.iter().map(|member| vec![member]).collect();
        let nested = join_paths_nested(
            roots.clone(),
            &orders,
            "customer_id",
            &mut CostMeter::new(Default::default()),
        )
        .unwrap();
        let hashed = join_paths_hash(roots, &orders, "customer_id");
        assert_eq!(path_signature(&nested), path_signature(&hashed));
        assert_eq!(nested.len(), 1);
        assert!(join_paths_hash(vec![vec![&customers[0]]], &orders, "").is_empty());
    }

    #[test]
    fn an_incoming_join_follows_the_parent_property_to_the_child_key() {
        let orders = [
            member("Order", "o1", "customer_id", "c1"),
            member("Order", "o2", "customer_id", "c-missing"),
        ];
        let customers = [
            member("Customer", "c1", "region", "eu"),
            // Holds the parent's value as a property, not as its key.
            member("Customer", "c2", "customer_id", "c1"),
        ];
        let joined = join_paths_nested_incoming(
            orders.iter().map(|member| vec![member]).collect(),
            &customers,
            "customer_id",
            &mut CostMeter::new(Default::default()),
        )
        .unwrap();
        assert_eq!(
            path_signature(&joined),
            vec![vec!["Order:o1".to_string(), "Customer:c1".into()]]
        );
    }

    #[test]
    fn incoming_key_paths_match_the_parent_source_key_only() {
        let parent = |key: &str, object_id: &str| HopKey {
            kind: "Order".into(),
            source_key: key.into(),
            object_id: object_id.into(),
        };
        let customer = |key: &str| HopKey {
            kind: "Customer".into(),
            source_key: key.into(),
            object_id: format!("Customer:{key}"),
        };
        // Order a's object id is order b's source key.
        let paths = vec![vec![parent("a", "b")], vec![parent("b", "Order:b")]];
        let edges = vec![("a".into(), "c1".into()), ("b".into(), "c2".into())];
        let child_by_key =
            HashMap::from([("c1".into(), customer("c1")), ("c2".into(), customer("c2"))]);
        let joined = join_key_paths_incoming(paths.clone(), &edges, &child_by_key);
        let pairs: Vec<(&str, &str)> = joined
            .iter()
            .map(|path| (path[0].source_key.as_str(), path[1].source_key.as_str()))
            .collect();
        assert_eq!(pairs, vec![("a", "c1"), ("b", "c2")]);
        // Outgoing edges still match by object id too.
        assert_eq!(join_key_paths(paths, &edges, &child_by_key).len(), 3);
    }

    #[test]
    fn join_key_paths_follows_edges_without_child_properties() {
        let customers = [member("Customer", "c1", "region", "eu")];
        let orders = [
            member("Order", "o1", "customer_id", "c1"),
            member("Order", "o-other", "customer_id", "c2"),
        ];
        let roots = vec![vec![HopKey::from_member(&customers[0])]];
        let edges = vec![("c1".into(), "o1".into())];
        let child_by_key = HashMap::from([(
            "o1".into(),
            HopKey {
                kind: "Order".into(),
                source_key: "o1".into(),
                object_id: "Order:o1".into(),
            },
        )]);
        let joined = join_key_paths(roots, &edges, &child_by_key);
        assert_eq!(joined.len(), 1);
        assert_eq!(joined[0][1].source_key, "o1");
        let hashed = join_paths_hash(
            customers.iter().map(|member| vec![member]).collect(),
            &orders,
            "customer_id",
        );
        assert_eq!(joined[0][1].source_key, hashed[0][1].source_key);
        assert!(orders[0].properties.contains_key("customer_id"));
    }

    #[test]
    fn parse_engine_names() {
        assert_eq!(
            ObjectIndexEngineKind::parse(NESTED_LOOP).unwrap(),
            ObjectIndexEngineKind::NestedLoop
        );
        assert_eq!(
            ObjectIndexEngineKind::parse(HOP_PROJECTION).unwrap(),
            ObjectIndexEngineKind::HopProjection
        );
        assert_eq!(
            ObjectIndexEngineKind::parse(OBJECT_LOG).unwrap(),
            ObjectIndexEngineKind::ObjectLog
        );
        assert!(ObjectIndexEngineKind::parse("lucene").is_err());
        assert_eq!(
            ObjectIndexEngineKind::parse("").unwrap(),
            ObjectIndexEngineKind::HopProjection
        );
    }

    #[test]
    fn unset_engine_defaults_to_hop_projection() {
        if env::var("SEKAI_OBJECT_INDEX_ENGINE")
            .ok()
            .is_none_or(|value| value.trim().is_empty())
        {
            assert_eq!(
                ObjectIndexEngineKind::from_env(),
                ObjectIndexEngineKind::HopProjection
            );
        }
    }
}

use crate::db::sekai::SekaiDb;
use crate::domain::Object;
use rusqlite::{OptionalExtension, params};
use std::collections::HashMap;
use std::sync::RwLock;

pub use sekai_types::security::{Grant, GrantTerm, GrantTermError, NamespaceGrantPolicy, Role};

const DEFAULT_OPEN_ENDED_MIGRATION_MS: i64 = 90 * 24 * 60 * 60 * 1000;

pub fn unix_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn grant_live(not_after_ms: i64) -> bool {
    not_after_ms == 0 || unix_now_ms() < not_after_ms
}

pub fn grant_is_live_admin(grant: &Grant) -> bool {
    matches!(grant.role, Role::Admin) && grant_live(grant.not_after_ms)
}

/// SQLite unix-epoch milliseconds, including the current second's fraction.
pub const SQLITE_UNIX_NOW_MS: &str = "CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)";

pub fn policy_namespace_for_object(kind: &str, namespace: &str, external_id: &str) -> String {
    if kind == "namespace" {
        let from_external = external_id
            .strip_prefix("namespace:")
            .unwrap_or(external_id);
        if !from_external.is_empty() {
            return from_external.to_string();
        }
    }
    namespace.to_string()
}

type CachedGrants = HashMap<String, HashMap<String, (Role, i64)>>;

pub struct SecurityChecker {
    grants: RwLock<CachedGrants>,
}

impl Default for SecurityChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityChecker {
    pub fn new() -> Self {
        Self {
            grants: RwLock::new(HashMap::new()),
        }
    }

    pub fn load(&self, grants: &[Grant]) {
        let mut map = sekai_types::locks::write(&self.grants);
        Self::replace_locked(&mut map, grants);
    }

    /// Replace the cache from `load` while holding the write lock so a
    /// concurrent `add_grant` cannot land between the snapshot and the swap.
    pub fn reload<F>(&self, load: F) -> Result<(), String>
    where
        F: FnOnce() -> Result<Vec<Grant>, String>,
    {
        let mut map = sekai_types::locks::write(&self.grants);
        let grants = load()?;
        Self::replace_locked(&mut map, &grants);
        Ok(())
    }

    fn replace_locked(map: &mut CachedGrants, grants: &[Grant]) {
        map.clear();
        for g in grants {
            map.entry(g.object_id.clone())
                .or_default()
                .insert(g.principal.clone(), (g.role.clone(), g.not_after_ms));
        }
    }

    pub fn add_grant(&self, g: &Grant) {
        let mut map = sekai_types::locks::write(&self.grants);
        map.entry(g.object_id.clone())
            .or_default()
            .insert(g.principal.clone(), (g.role.clone(), g.not_after_ms));
    }

    pub fn remove_grant(&self, object_id: &str, principal: &str) {
        let mut map = sekai_types::locks::write(&self.grants);
        if let Some(m) = map.get_mut(object_id) {
            m.remove(principal);
            if m.is_empty() {
                map.remove(object_id);
            }
        }
    }

    pub fn can_access(&self, object_id: &str, principals: &[&str]) -> bool {
        let map = sekai_types::locks::read(&self.grants);
        let m = match map.get(object_id) {
            Some(m) => m,
            // No ACL is world-readable, except a scratch output (ADR 0138):
            // another plane may hold its grant, so this cache fails closed.
            None => return !crate::sekai::adhoc_transform::is_scratch_object_id(object_id),
        };
        principals
            .iter()
            .any(|p| m.get(*p).is_some_and(|(_, until)| grant_live(*until)))
    }

    pub fn can_write(&self, object_id: &str, principals: &[&str]) -> bool {
        let map = sekai_types::locks::read(&self.grants);
        let m = match map.get(object_id) {
            Some(m) => m,
            None => return !crate::sekai::adhoc_transform::is_scratch_object_id(object_id),
        };
        principals.iter().any(|p| {
            matches!(
                m.get(*p),
                Some((Role::Editor | Role::Admin, until)) if grant_live(*until)
            )
        })
    }

    pub fn can_admin(&self, object_id: &str, principals: &[&str]) -> bool {
        let map = sekai_types::locks::read(&self.grants);
        let m = match map.get(object_id) {
            Some(m) => m,
            None => return false,
        };
        principals.iter().any(|p| {
            matches!(
                m.get(*p),
                Some((Role::Admin, until)) if grant_live(*until)
            )
        })
    }

    pub fn filter_objects<'a>(
        &self,
        objects: &'a [Object],
        principals: &[&str],
    ) -> Vec<&'a Object> {
        objects
            .iter()
            .filter(|o| self.can_access(&o.id, principals))
            .collect()
    }
}

/// Reads a persisted role, refusing an unknown name instead of defaulting to
/// a role the row never named.
fn role_from_column(index: usize, role: &str) -> rusqlite::Result<Role> {
    Role::parse(role).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Text,
            format!("unsupported grant role {role:?}").into(),
        )
    })
}

fn grant_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Grant> {
    let role: String = row.get(3)?;
    Ok(Grant {
        id: row.get(0)?,
        object_id: row.get(1)?,
        principal: row.get(2)?,
        role: role_from_column(3, &role)?,
        created: row.get(4)?,
        purpose: row.get(5)?,
        not_after_ms: row.get(6)?,
        exception_reason: row.get(7)?,
    })
}

impl SekaiDb {
    pub fn migrate_grants(&self) -> Result<(), String> {
        let conn = self.conn();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS sekai_grants (
                id TEXT PRIMARY KEY,
                object_id TEXT NOT NULL,
                principal TEXT NOT NULL,
                role TEXT NOT NULL,
                created INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_grants_object ON sekai_grants(object_id);
            DELETE FROM sekai_grants
            WHERE rowid NOT IN (
                SELECT MAX(rowid) FROM sekai_grants GROUP BY object_id, principal
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_grants_object_principal
                ON sekai_grants(object_id, principal);
            CREATE TABLE IF NOT EXISTS sekai_team_principals (
                principal TEXT PRIMARY KEY,
                created INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sekai_namespace_grant_policy (
                namespace TEXT PRIMARY KEY,
                max_duration_ms INTEGER NOT NULL,
                require_terms INTEGER NOT NULL
            );",
        )
        .map_err(|e| e.to_string())?;
        let _ = conn.execute(
            "ALTER TABLE sekai_grants ADD COLUMN purpose TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE sekai_grants ADD COLUMN not_after_ms INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE sekai_grants ADD COLUMN exception_reason TEXT NOT NULL DEFAULT ''",
            [],
        );
        Ok(())
    }

    pub fn create_grant(&self, grant: &Grant) -> Result<(), String> {
        let conn = self.conn();
        insert_grant(&conn, grant)
    }

    pub fn create_grant_with_decision(
        &self,
        grant: &Grant,
        decision: &crate::sekai::audit::Decision,
    ) -> Result<(), String> {
        crate::sekai::audit::validate_decision(decision)?;
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        insert_grant(&tx, grant)?;
        crate::sekai::ledger::insert_chained_decision(&tx, decision)?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn delete_grant(&self, id: &str) -> Result<Option<Grant>, String> {
        let existing = self.get_grant(id)?;
        if existing.is_some() {
            let conn = self.conn();
            conn.execute("DELETE FROM sekai_grants WHERE id = ?1", params![id])
                .map_err(|e| e.to_string())?;
        }
        Ok(existing)
    }

    pub fn get_grant(&self, id: &str) -> Result<Option<Grant>, String> {
        let conn = self.conn();
        conn.query_row(
            "SELECT id,object_id,principal,role,created,purpose,not_after_ms,exception_reason FROM sekai_grants WHERE id=?1",
            params![id],
            grant_from_row,
        )
        .optional()
        .map_err(|e| e.to_string())
    }

    pub fn list_grants(&self, object_id: &str) -> Result<Vec<Grant>, String> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare(
                "SELECT id,object_id,principal,role,created,purpose,not_after_ms,exception_reason FROM sekai_grants WHERE object_id=?1 ORDER BY created, id",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![object_id], grant_from_row)
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// Keyed grant load (`object_id IN (...)`) for a page of members.
    pub fn list_grants_for_object_ids(&self, object_ids: &[String]) -> Result<Vec<Grant>, String> {
        const MAX_IDS_PER_QUERY: usize = 500;
        let mut object_ids = object_ids
            .iter()
            .filter(|id| !id.trim().is_empty())
            .cloned()
            .collect::<Vec<_>>();
        object_ids.sort_unstable();
        object_ids.dedup();
        if object_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut grants = Vec::new();
        let conn = self.conn();
        for batch in object_ids.chunks(MAX_IDS_PER_QUERY) {
            let placeholders = (1..=batch.len())
                .map(|index| format!("?{index}"))
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!(
                "SELECT id,object_id,principal,role,created,purpose,not_after_ms,exception_reason
                 FROM sekai_grants WHERE object_id IN ({placeholders})
                 ORDER BY object_id, created, id"
            );
            let params = batch
                .iter()
                .map(|id| id as &dyn rusqlite::ToSql)
                .collect::<Vec<_>>();
            let mut statement = conn.prepare(&sql).map_err(|error| error.to_string())?;
            let rows = statement
                .query_map(params.as_slice(), grant_from_row)
                .map_err(|error| error.to_string())?;
            for row in rows {
                grants.push(row.map_err(|error| error.to_string())?);
            }
        }
        Ok(grants)
    }

    pub fn list_all_grants(&self) -> Result<Vec<Grant>, String> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare(
                "SELECT id,object_id,principal,role,created,purpose,not_after_ms,exception_reason FROM sekai_grants ORDER BY object_id, principal",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], grant_from_row)
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    pub fn set_namespace_grant_policy(
        &self,
        policy: &sekai_types::security::NamespaceGrantPolicy,
    ) -> Result<(), String> {
        let mut conn = self.conn();
        // The policy and the expiry it gives open-ended grants commit together,
        // so a failed migration never leaves `require_terms` over open access.
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO sekai_namespace_grant_policy (namespace, max_duration_ms, require_terms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(namespace) DO UPDATE SET
                max_duration_ms=excluded.max_duration_ms,
                require_terms=excluded.require_terms",
            params![
                policy.namespace,
                policy.max_duration_ms,
                policy.require_terms as i64
            ],
        )
        .map_err(|e| e.to_string())?;
        if policy.require_terms {
            let duration = if policy.max_duration_ms > 0 {
                policy.max_duration_ms
            } else {
                DEFAULT_OPEN_ENDED_MIGRATION_MS
            };
            let end = unix_now_ms().saturating_add(duration);
            tx.execute(
                "UPDATE sekai_grants
                 SET not_after_ms = ?1
                 WHERE not_after_ms = 0
                   AND exception_reason = ''
                   AND object_id IN (
                     SELECT id FROM sekai_objects
                     WHERE namespace = ?2
                        OR (kind = 'namespace'
                            AND (external_id = 'namespace:' || ?2
                                 OR external_id = ?2
                                 OR name = ?2))
                   )",
                params![end, policy.namespace],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())
    }

    pub fn namespace_grant_policy(
        &self,
        namespace: &str,
    ) -> Result<Option<sekai_types::security::NamespaceGrantPolicy>, String> {
        let conn = self.conn();
        conn.query_row(
            "SELECT namespace, max_duration_ms, require_terms
             FROM sekai_namespace_grant_policy WHERE namespace=?1",
            params![namespace],
            |row| {
                Ok(sekai_types::security::NamespaceGrantPolicy {
                    namespace: row.get(0)?,
                    max_duration_ms: row.get(1)?,
                    require_terms: row.get::<_, i64>(2)? != 0,
                })
            },
        )
        .optional()
        .map_err(|e| e.to_string())
    }

    pub fn list_namespace_roles_for_principal(
        &self,
        principal: &str,
    ) -> Result<Vec<(String, Role)>, String> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT o.external_id, g.role
                 FROM sekai_grants g
                 JOIN sekai_objects o ON o.id = g.object_id
                 WHERE g.principal = ?1 AND o.kind = 'namespace'
                   AND (g.not_after_ms = 0 OR g.not_after_ms > {SQLITE_UNIX_NOW_MS})
                 ORDER BY o.external_id"
            ))
            .map_err(|error| error.to_string())?;
        let rows = stmt
            .query_map(params![principal], |row| {
                let external_id: String = row.get(0)?;
                let role: String = row.get(1)?;
                Ok((
                    external_id
                        .strip_prefix("namespace:")
                        .unwrap_or(&external_id)
                        .to_string(),
                    role_from_column(1, &role)?,
                ))
            })
            .map_err(|error| error.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())
    }
}

pub fn insert_grant(conn: &rusqlite::Connection, grant: &Grant) -> Result<(), String> {
    conn.execute(
        "INSERT INTO sekai_grants (id,object_id,principal,role,created,purpose,not_after_ms,exception_reason)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
         ON CONFLICT(object_id,principal) DO UPDATE SET
            id=excluded.id, role=excluded.role, created=excluded.created,
            purpose=excluded.purpose, not_after_ms=excluded.not_after_ms,
            exception_reason=excluded.exception_reason",
        params![
            grant.id,
            grant.object_id,
            grant.principal,
            grant.role.as_str(),
            grant.created,
            grant.purpose,
            grant.not_after_ms,
            grant.exception_reason
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

impl SekaiDb {
    pub fn is_team_principal(&self, principal: &str) -> Result<bool, String> {
        let conn = self.conn();
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sekai_team_principals WHERE principal = ?1)",
            params![principal],
            |row| row.get(0),
        )
        .map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn an_uncached_scratch_output_fails_closed() {
        let checker = SecurityChecker::new();
        let scratch = format!("scratch-{}-object", "a".repeat(32));
        assert!(!checker.can_access(&scratch, &["anyone"]));
        assert!(!checker.can_write(&scratch, &["anyone"]));
        assert!(
            checker.can_access("ordinary", &["anyone"]),
            "no ACL stays open"
        );
        checker.add_grant(&Grant {
            id: "g".into(),
            object_id: scratch.clone(),
            principal: "ana".into(),
            role: Role::Admin,
            created: 0,
            ..Default::default()
        });
        assert!(checker.can_access(&scratch, &["ana"]));
        assert!(!checker.can_access(&scratch, &["bo"]));
    }

    use super::*;

    #[test]
    fn test_world_readable_when_no_acl() {
        let sc = SecurityChecker::new();
        assert!(sc.can_access("obj-1", &["user-a"]));
        assert!(sc.can_write("obj-1", &["user-a"]));
    }

    #[test]
    fn test_acl_enforcement() {
        let sc = SecurityChecker::new();
        sc.add_grant(&Grant {
            id: "g1".into(),
            object_id: "obj-1".into(),
            principal: "alice".into(),
            role: Role::Viewer,
            created: 0,
            ..Default::default()
        });
        assert!(sc.can_access("obj-1", &["alice"]));
        assert!(!sc.can_access("obj-1", &["bob"]));
        assert!(!sc.can_write("obj-1", &["alice"])); // viewer can't write
    }

    #[test]
    fn test_editor_can_write() {
        let sc = SecurityChecker::new();
        sc.add_grant(&Grant {
            id: "g1".into(),
            object_id: "obj-1".into(),
            principal: "alice".into(),
            role: Role::Editor,
            created: 0,
            ..Default::default()
        });
        assert!(sc.can_write("obj-1", &["alice"]));
    }

    #[test]
    fn expired_grant_denies_access_until_renewed() {
        let sc = SecurityChecker::new();
        let expired = Grant {
            id: "g1".into(),
            object_id: "obj-1".into(),
            principal: "alice".into(),
            role: Role::Editor,
            created: 0,
            purpose: "audit".into(),
            not_after_ms: 1,
            ..Default::default()
        };
        sc.add_grant(&expired);
        assert!(!sc.can_access("obj-1", &["alice"]));
        assert!(!sc.can_write("obj-1", &["alice"]));
        let renewed = Grant {
            not_after_ms: i64::MAX,
            ..expired
        };
        sc.add_grant(&renewed);
        assert!(sc.can_access("obj-1", &["alice"]));
        assert!(sc.can_write("obj-1", &["alice"]));
    }

    #[test]
    fn test_remove_grant_restores_world_readable() {
        let sc = SecurityChecker::new();
        sc.add_grant(&Grant {
            id: "g1".into(),
            object_id: "obj-1".into(),
            principal: "alice".into(),
            role: Role::Admin,
            created: 0,
            ..Default::default()
        });
        assert!(!sc.can_access("obj-1", &["bob"]));
        sc.remove_grant("obj-1", "alice");
        assert!(sc.can_access("obj-1", &["bob"])); // back to world-readable
    }

    #[test]
    fn test_grant_persistence() {
        let db = SekaiDb::new(":memory:").unwrap();
        let grant = Grant {
            id: "g1".into(),
            object_id: "obj-1".into(),
            principal: "alice".into(),
            role: Role::Editor,
            created: 10,
            ..Default::default()
        };
        db.create_grant(&grant).unwrap();
        let listed = db.list_grants("obj-1").unwrap();
        assert_eq!(listed.len(), 1);
        let deleted = db.delete_grant("g1").unwrap().unwrap();
        assert_eq!(deleted.principal, "alice");
        assert!(db.list_grants("obj-1").unwrap().is_empty());
    }

    #[test]
    fn grant_reload_applies_latest_role_last() {
        let db = SekaiDb::new(":memory:").unwrap();
        db.create_grant(&Grant {
            id: "older-admin".into(),
            object_id: "obj-1".into(),
            principal: "alice".into(),
            role: Role::Admin,
            created: 10,
            ..Default::default()
        })
        .unwrap();
        db.create_grant(&Grant {
            id: "newer-viewer".into(),
            object_id: "obj-1".into(),
            principal: "alice".into(),
            role: Role::Viewer,
            created: 5,
            ..Default::default()
        })
        .unwrap();

        let checker = SecurityChecker::new();
        checker.load(&db.list_all_grants().unwrap());
        assert!(checker.can_access("obj-1", &["alice"]));
        assert!(!checker.can_write("obj-1", &["alice"]));
        assert!(db.get_grant("older-admin").unwrap().is_none());
        assert_eq!(db.list_all_grants().unwrap().len(), 1);
    }

    fn widget(id: &str, namespace: &str) -> crate::domain::Object {
        crate::domain::Object {
            id: id.into(),
            kind: "widget".into(),
            name: id.into(),
            namespace: namespace.into(),
            external_id: String::new(),
            properties: Default::default(),
            created: 1,
            updated: 1,
        }
    }

    #[test]
    fn a_grant_row_with_an_unknown_role_is_refused_not_read_as_viewer() {
        let db = SekaiDb::new(":memory:").unwrap();
        db.create_object(&crate::domain::Object {
            id: "ns-ops".into(),
            kind: "namespace".into(),
            name: "ops".into(),
            namespace: "ops".into(),
            external_id: "namespace:ops".into(),
            properties: Default::default(),
            created: 1,
            updated: 1,
        })
        .unwrap();
        db.create_grant(&Grant {
            id: "g1".into(),
            object_id: "ns-ops".into(),
            principal: "alice".into(),
            role: Role::Editor,
            created: 10,
            ..Default::default()
        })
        .unwrap();
        db.conn()
            .execute("UPDATE sekai_grants SET role = 'owner' WHERE id = 'g1'", [])
            .unwrap();
        assert!(db.get_grant("g1").is_err());
        assert!(db.list_namespace_roles_for_principal("alice").is_err());
        // Listings must fail, not return an empty ACL that reads as "no restrictions".
        assert!(db.list_grants("ns-ops").is_err());
        assert!(db.list_grants_for_object_ids(&["ns-ops".into()]).is_err());
        assert!(db.list_all_grants().is_err());
    }

    #[test]
    fn grant_terms_persist_and_expired_namespace_role_is_hidden() {
        let db = SekaiDb::new(":memory:").unwrap();
        db.create_object(&crate::domain::Object {
            id: "ns-ops".into(),
            kind: "namespace".into(),
            name: "ops".into(),
            namespace: "ops".into(),
            external_id: "namespace:ops".into(),
            properties: Default::default(),
            created: 1,
            updated: 1,
        })
        .unwrap();
        db.create_grant(&Grant {
            id: "g1".into(),
            object_id: "ns-ops".into(),
            principal: "alice".into(),
            role: Role::Editor,
            created: 10,
            purpose: "audit".into(),
            not_after_ms: 1,
            ..Default::default()
        })
        .unwrap();
        let stored = db.get_grant("g1").unwrap().unwrap();
        assert_eq!(stored.purpose, "audit");
        assert_eq!(stored.not_after_ms, 1);
        assert!(
            db.list_namespace_roles_for_principal("alice")
                .unwrap()
                .is_empty()
        );
        db.create_grant(&Grant {
            id: "g1".into(),
            object_id: "ns-ops".into(),
            principal: "alice".into(),
            role: Role::Editor,
            created: 10,
            purpose: "audit".into(),
            not_after_ms: i64::MAX,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            db.list_namespace_roles_for_principal("alice").unwrap(),
            vec![("ops".into(), Role::Editor)]
        );
    }

    #[test]
    fn opt_in_policy_stamps_a_default_end_date_on_open_ended_grants() {
        let db = SekaiDb::new(":memory:").unwrap();
        db.create_object(&widget("widget-1", "ops")).unwrap();
        db.create_grant(&Grant {
            id: "g1".into(),
            object_id: "widget-1".into(),
            principal: "alice".into(),
            role: Role::Viewer,
            created: 10,
            ..Default::default()
        })
        .unwrap();
        db.set_namespace_grant_policy(&NamespaceGrantPolicy {
            namespace: "ops".into(),
            max_duration_ms: 10_000,
            require_terms: true,
        })
        .unwrap();
        let stored = db.get_grant("g1").unwrap().unwrap();
        let now = unix_now_ms();
        assert!(stored.not_after_ms > now);
        assert!(stored.not_after_ms <= now + 10_000);
    }

    /// A failed expiry migration rolls back the policy with it (#2823), so
    /// `require_terms` never stands over a grant that stayed open-ended.
    fn policy_and_migration_commit_together(db: &crate::db::runtime_db::RuntimeDb, prefix: &str) {
        use crate::db::runtime_db::RuntimeDb;
        let namespace = format!("{prefix}-ops");
        let object_id = format!("{prefix}-widget");
        let trigger = format!("refuse_{}", prefix.replace('-', "_"));
        db.create_object(&widget(&object_id, &namespace)).unwrap();
        db.create_grant(&Grant {
            id: format!("{prefix}-g1"),
            object_id: object_id.clone(),
            principal: "alice".into(),
            role: Role::Viewer,
            created: 10,
            ..Default::default()
        })
        .unwrap();
        let before = NamespaceGrantPolicy {
            namespace: namespace.clone(),
            max_duration_ms: 5,
            require_terms: false,
        };
        db.set_namespace_grant_policy(&before).unwrap();
        let refuse = format!("CREATE TRIGGER {trigger} BEFORE UPDATE ON sekai_grants FOR EACH ROW");
        match db {
            RuntimeDb::Sqlite(sqlite) => sqlite
                .conn()
                .execute_batch(&format!(
                    "{refuse} WHEN NEW.object_id = '{object_id}'
                     BEGIN SELECT RAISE(ABORT, 'grant migration refused'); END;"
                ))
                .unwrap(),
            RuntimeDb::Postgres(postgres) => postgres
                .connection()
                .unwrap()
                .batch_execute(&format!(
                    "CREATE FUNCTION {trigger}() RETURNS trigger LANGUAGE plpgsql AS $$
                     BEGIN RAISE EXCEPTION 'grant migration refused'; END $$;
                     {refuse} WHEN (NEW.object_id = '{object_id}') EXECUTE FUNCTION {trigger}();"
                ))
                .unwrap(),
        }
        db.set_namespace_grant_policy(&NamespaceGrantPolicy {
            namespace: namespace.clone(),
            max_duration_ms: 10_000,
            require_terms: true,
        })
        .expect_err("the refused migration fails the policy write");
        assert_eq!(db.namespace_grant_policy(&namespace).unwrap(), Some(before));
        let grant = db.get_grant(&format!("{prefix}-g1")).unwrap().unwrap();
        assert_eq!(grant.not_after_ms, 0);
        match db {
            RuntimeDb::Sqlite(sqlite) => sqlite
                .conn()
                .execute_batch(&format!("DROP TRIGGER {trigger};"))
                .unwrap(),
            RuntimeDb::Postgres(postgres) => postgres
                .connection()
                .unwrap()
                .batch_execute(&format!(
                    "DROP TRIGGER {trigger} ON sekai_grants; DROP FUNCTION {trigger}();"
                ))
                .unwrap(),
        }
    }

    #[test]
    fn sqlite_policy_and_grant_migration_commit_together() {
        policy_and_migration_commit_together(&crate::db::runtime_db::RuntimeDb::memory(), "sqlite");
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL"]
    fn postgres_policy_and_grant_migration_commit_together() {
        policy_and_migration_commit_together(
            &crate::sekai::work_claim_conformance::postgres(),
            &format!("pg{}-{}", std::process::id(), uuid::Uuid::new_v4().simple()),
        );
    }

    #[test]
    fn policy_opt_in_reloads_cached_grant_expiry() {
        let db = SekaiDb::new(":memory:").unwrap();
        db.create_object(&widget("obj-1", "ops")).unwrap();
        db.create_grant(&Grant {
            id: "g1".into(),
            object_id: "obj-1".into(),
            principal: "alice".into(),
            role: Role::Viewer,
            created: 10,
            ..Default::default()
        })
        .unwrap();
        let checker = SecurityChecker::new();
        checker.load(&db.list_all_grants().unwrap());
        assert!(checker.can_access("obj-1", &["alice"]));
        db.set_namespace_grant_policy(&NamespaceGrantPolicy {
            namespace: "ops".into(),
            max_duration_ms: 1,
            require_terms: true,
        })
        .unwrap();
        checker.load(&db.list_all_grants().unwrap());
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert!(!checker.can_access("obj-1", &["alice"]));
    }

    #[test]
    fn sqlite_access_denies_expired_grants() {
        use crate::db::graph::GraphBackend;
        let db = SekaiDb::new(":memory:").unwrap();
        db.create_object(&widget("obj-1", "")).unwrap();
        db.create_grant(&Grant {
            id: "g1".into(),
            object_id: "obj-1".into(),
            principal: "alice".into(),
            role: Role::Editor,
            created: 1,
            purpose: "audit".into(),
            not_after_ms: 1,
            ..Default::default()
        })
        .unwrap();
        assert!(!db.can_access("obj-1", &["alice"]).unwrap());
        db.create_grant(&Grant {
            id: "g1".into(),
            object_id: "obj-1".into(),
            principal: "alice".into(),
            role: Role::Editor,
            created: 1,
            purpose: "audit".into(),
            not_after_ms: i64::MAX,
            ..Default::default()
        })
        .unwrap();
        assert!(db.can_access("obj-1", &["alice"]).unwrap());
    }
}

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::chisei_store::chisei_eval_backend::{EVAL_GATE_MAX_CASES, EVAL_GATE_MAX_RESULTS};
use crate::chisei_store::{ChiseiEvalStore, ChiseiStore};

const SUPPORTED_ASSERTION_TYPES: [&str; 4] = ["status", "contains", "not_contains", "min_score"];
const MAX_REPORTED_ASSERTION_TYPE_CHARS: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VarianceCaseResult {
    pub case_id: String,
    pub run_count: i32,
    pub pass_rate: f64,
    pub mean_score: f64,
    pub min_score: f64,
    pub max_score: f64,
    pub std_dev: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VarianceRun {
    pub suite_id: String,
    pub config_ref: String,
    pub run_count: i32,
    pub mean_score: f64,
    pub std_dev: f64,
    pub min_score: f64,
    pub max_score: f64,
    pub cases: Vec<VarianceCaseResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelVarianceResult {
    pub model_id: String,
    pub variance: VarianceRun,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelComparison {
    pub suite_id: String,
    pub models: Vec<ModelVarianceResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Assertion {
    pub assert_type: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Case {
    pub id: String,
    pub name: String,
    pub namespace: String,
    pub spec: String,
    pub assertions: Vec<Assertion>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Suite {
    pub id: String,
    pub name: String,
    pub description: String,
    pub cases: Vec<Case>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaseResult {
    pub case_id: String,
    pub passed: bool,
    pub status: String,
    pub result: String,
    pub score: i32,
    pub reason: String,
    pub elapsed: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Run {
    pub id: String,
    pub suite_id: String,
    pub config_ref: String,
    pub results: Vec<CaseResult>,
    pub timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Iteration {
    pub id: String,
    pub run_id: String,
    pub suite_id: String,
    pub namespace: String,
    pub changed_file: String,
    pub diff_hash: String,
    pub parent_iteration_id: String,
    pub baseline_run_id: String,
    pub candidate_run_id: String,
    pub delta: f64,
    pub regressed: bool,
    pub created: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateDecision {
    pub verdict: String,
    pub reason: String,
    pub baseline_score: f64,
    pub candidate_score: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ContextExpansionGate {
    pub profile_key: String,
    pub allowed: bool,
    pub verdict: String,
    pub reason: String,
    pub iteration_id: String,
    pub baseline_run_id: String,
    pub candidate_run_id: String,
}

pub struct EvalStore {
    db: Option<ChiseiStore>,
    suites: Mutex<HashMap<String, Suite>>,
    runs: Mutex<HashMap<String, Run>>,
    iterations: Mutex<HashMap<String, Iteration>>,
    sequence: AtomicU64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NamespaceRegressionSignal {
    pub regressed: bool,
    pub reason: String,
    pub iteration: Option<Iteration>,
}

impl Default for EvalStore {
    fn default() -> Self {
        Self::new()
    }
}

impl EvalStore {
    /// Process-local, non-authoritative store for single-process batches and unit
    /// tests. **Not** multi-replica authority — use [`Self::with_db`] for any
    /// shared control-plane eval evidence (see `docs/replica-safety.md`).
    pub fn new() -> Self {
        Self {
            db: None,
            suites: Mutex::new(HashMap::new()),
            runs: Mutex::new(HashMap::new()),
            iterations: Mutex::new(HashMap::new()),
            sequence: AtomicU64::new(sequence_seed()),
        }
    }

    /// Database-backed eval store shared across replicas via `ChiseiStore`.
    pub fn with_db(db: impl Into<ChiseiStore>) -> Self {
        Self {
            db: Some(db.into()),
            suites: Mutex::new(HashMap::new()),
            runs: Mutex::new(HashMap::new()),
            iterations: Mutex::new(HashMap::new()),
            sequence: AtomicU64::new(sequence_seed()),
        }
    }

    /// True when this store reads and writes shared durable state.
    pub fn is_shared(&self) -> bool {
        self.db.is_some()
    }

    /// A process-wide monotonically increasing counter, used to guarantee unique run/iteration
    /// ids even when two are minted within the same millisecond (wall-clock timestamps alone
    /// are not fine-grained enough for fast, in-memory batches). Colliding ids previously caused
    /// `INSERT OR REPLACE` to silently overwrite an earlier run, corrupting the baseline lookup
    /// used for regression detection.
    pub fn next_sequence(&self) -> u64 {
        self.sequence.fetch_add(1, Ordering::Relaxed)
    }

    pub fn create_suite(&self, s: Suite) {
        if let Err(error) = self.put_suite(s) {
            tracing::error!(%error, "failed to store eval suite");
        }
    }
    pub fn put_suite(&self, suite: Suite) -> Result<(), String> {
        if let Some(db) = &self.db {
            return db.put_eval_suite(&suite);
        }
        let mut suites = sekai_types::locks::lock(&self.suites);
        match suites.get(&suite.id) {
            Some(existing) if existing == &suite => Ok(()),
            Some(_) if suite.id.starts_with("sampling-") => {
                suites.insert(suite.id.clone(), suite);
                Ok(())
            }
            Some(_) => Err(format!("eval suite {:?} is immutable", suite.id)),
            None => {
                suites.insert(suite.id.clone(), suite);
                Ok(())
            }
        }
    }
    pub fn get_suite(&self, id: &str) -> Option<Suite> {
        if let Some(db) = &self.db {
            return db.get_eval_suite_record(id).unwrap_or_else(|error| {
                tracing::error!(%error, suite_id = id, "failed to read shared eval suite");
                None
            });
        }
        sekai_types::locks::lock(&self.suites).get(id).cloned()
    }
    pub fn list_suites(&self) -> Vec<Suite> {
        if let Some(db) = &self.db {
            return db.list_eval_suite_records().unwrap_or_else(|error| {
                tracing::error!(%error, "failed to list shared eval suites");
                Vec::new()
            });
        }
        sekai_types::locks::lock(&self.suites)
            .values()
            .cloned()
            .collect()
    }

    pub fn create_run(&self, r: Run) {
        if let Err(error) = self.put_run(r) {
            tracing::error!(%error, "failed to store eval run");
        }
    }
    pub fn put_run(&self, run: Run) -> Result<(), String> {
        if let Some(db) = &self.db {
            return db.put_eval_run(&run);
        }
        let mut runs = sekai_types::locks::lock(&self.runs);
        match runs.get(&run.id) {
            Some(existing) if existing == &run => Ok(()),
            Some(_) => Err(format!("eval run {:?} is immutable", run.id)),
            None => {
                runs.insert(run.id.clone(), run);
                Ok(())
            }
        }
    }
    pub fn get_run(&self, id: &str) -> Option<Run> {
        if let Some(db) = &self.db {
            return db.get_eval_run_record(id).unwrap_or_else(|error| {
                tracing::error!(%error, run_id = id, "failed to read shared eval run");
                None
            });
        }
        sekai_types::locks::lock(&self.runs).get(id).cloned()
    }
    pub fn list_runs(&self, suite_id: &str) -> Vec<Run> {
        if let Some(db) = &self.db {
            return db.list_eval_run_records(suite_id).unwrap_or_else(|error| {
                tracing::error!(%error, suite_id, "failed to list shared eval runs");
                Vec::new()
            });
        }
        sekai_types::locks::lock(&self.runs)
            .values()
            .filter(|r| r.suite_id == suite_id)
            .cloned()
            .collect()
    }

    /// Read one suite without converting storage failures or malformed payloads
    /// into an empty result. Gate projections must distinguish an absent suite
    /// from an unavailable evaluation plane.
    pub fn read_suite_for_gate(&self, suite_id: &str) -> Result<Option<Suite>, String> {
        if let Some(db) = &self.db {
            return db.get_eval_suite_record_for_gate(suite_id);
        }
        let suite = sekai_types::locks::lock(&self.suites)
            .get(suite_id)
            .cloned();
        if suite
            .as_ref()
            .is_some_and(|suite| suite.cases.len() > EVAL_GATE_MAX_CASES)
        {
            return Err(format!(
                "eval suite contains more than {EVAL_GATE_MAX_CASES} gate cases"
            ));
        }
        Ok(suite)
    }

    /// Read only the latest matching run for a gate binding. The shared
    /// backends perform this selection in SQL and decode the bounded payload
    /// strictly; the in-memory store mirrors those limits.
    pub fn read_latest_run_for_gate(
        &self,
        suite_id: &str,
        config_ref: &str,
        max_timestamp_ms: i64,
    ) -> Result<Option<Run>, String> {
        if let Some(db) = &self.db {
            return db.get_latest_eval_run_record_for_gate(suite_id, config_ref, max_timestamp_ms);
        }
        let run = sekai_types::locks::lock(&self.runs)
            .values()
            .filter(|run| {
                run.suite_id == suite_id
                    && run.config_ref == config_ref
                    && run.timestamp > 0
                    && run.timestamp <= max_timestamp_ms
            })
            .max_by(|left, right| {
                left.timestamp
                    .cmp(&right.timestamp)
                    .then_with(|| left.id.cmp(&right.id))
            })
            .cloned();
        if run
            .as_ref()
            .is_some_and(|run| run.results.len() > EVAL_GATE_MAX_RESULTS)
        {
            return Err(format!(
                "eval run contains more than {EVAL_GATE_MAX_RESULTS} gate results"
            ));
        }
        Ok(run)
    }

    pub fn create_iteration(&self, iteration: Iteration) {
        if let Err(error) = self.put_iteration(iteration) {
            tracing::error!(%error, "failed to store eval iteration");
        }
    }
    pub fn put_iteration(&self, iteration: Iteration) -> Result<(), String> {
        if let Some(db) = &self.db {
            return db.put_eval_iteration(&iteration);
        }
        let mut iterations = sekai_types::locks::lock(&self.iterations);
        match iterations.get(&iteration.id) {
            Some(existing) if existing == &iteration => Ok(()),
            Some(_) => Err(format!("eval iteration {:?} is immutable", iteration.id)),
            None => {
                iterations.insert(iteration.id.clone(), iteration);
                Ok(())
            }
        }
    }

    /// Drop all but the newest `keep` runs for a suite from memory (newest by timestamp). Used to
    /// bound the runs a continuous producer (the scoring job) accumulates for its synthetic suites.
    pub fn retain_recent_runs(&self, suite_id: &str, keep: usize) {
        let mut runs = sekai_types::locks::lock(&self.runs);
        let mut ordered: Vec<(String, i64)> = runs
            .values()
            .filter(|r| r.suite_id == suite_id)
            .map(|r| (r.id.clone(), r.timestamp))
            .collect();
        if ordered.len() <= keep {
            return;
        }
        ordered.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
        for (id, _) in ordered.into_iter().skip(keep) {
            runs.remove(&id);
        }
    }

    /// Drop all but the newest `keep` iterations for a suite from memory (newest by `created`).
    pub fn retain_recent_iterations(&self, suite_id: &str, keep: usize) {
        let mut iterations = sekai_types::locks::lock(&self.iterations);
        let mut ordered: Vec<(String, i64)> = iterations
            .values()
            .filter(|i| i.suite_id == suite_id)
            .map(|i| (i.id.clone(), i.created))
            .collect();
        if ordered.len() <= keep {
            return;
        }
        ordered.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
        for (id, _) in ordered.into_iter().skip(keep) {
            iterations.remove(&id);
        }
    }

    pub fn list_iterations(&self, suite_id: &str) -> Vec<Iteration> {
        let mut iterations: Vec<_> = if let Some(db) = &self.db {
            if suite_id.is_empty() {
                db.list_all_eval_iteration_records()
                    .unwrap_or_else(|error| {
                        tracing::error!(%error, "failed to list shared eval iterations");
                        Vec::new()
                    })
            } else {
                db.list_eval_iteration_records(suite_id)
                    .unwrap_or_else(|error| {
                        tracing::error!(%error, suite_id, "failed to list shared eval iterations");
                        Vec::new()
                    })
            }
        } else {
            sekai_types::locks::lock(&self.iterations)
                .values()
                .filter(|iteration| suite_id.is_empty() || iteration.suite_id == suite_id)
                .cloned()
                .collect()
        };
        iterations.sort_by(|a, b| a.created.cmp(&b.created).then_with(|| a.id.cmp(&b.id)));
        iterations
    }

    pub fn list_iterations_for_file(&self, changed_file: &str) -> Vec<Iteration> {
        let mut iterations: Vec<_> = self
            .list_iterations("")
            .into_iter()
            .filter(|iteration| iteration.changed_file == changed_file)
            .collect();
        iterations.sort_by(|a, b| a.created.cmp(&b.created).then_with(|| a.id.cmp(&b.id)));
        iterations
    }

    pub fn latest_iteration_for_file(&self, changed_file: &str) -> Option<Iteration> {
        self.list_iterations_for_file(changed_file)
            .into_iter()
            .next_back()
    }

    pub fn latest_iteration_for_suite_file(
        &self,
        suite_id: &str,
        changed_file: &str,
    ) -> Option<Iteration> {
        self.list_iterations_for_file(changed_file)
            .into_iter()
            .rfind(|iteration| iteration.suite_id == suite_id)
    }

    pub fn track_iteration(
        &self,
        suite_id: &str,
        run_id: &str,
        changed_file: &str,
        diff_hash: &str,
    ) -> Result<Iteration, String> {
        self.track_iteration_at(
            suite_id,
            run_id,
            changed_file,
            diff_hash,
            chrono::Utc::now().timestamp_millis(),
        )
    }

    /// `track_iteration` at an explicit creation millisecond, so tests can
    /// create two iterations in the same millisecond without racing the clock.
    fn track_iteration_at(
        &self,
        suite_id: &str,
        run_id: &str,
        changed_file: &str,
        diff_hash: &str,
        now: i64,
    ) -> Result<Iteration, String> {
        let run = self
            .get_run(run_id)
            .ok_or_else(|| format!("eval run not found: {run_id}"))?;
        if run.suite_id != suite_id {
            return Err(format!(
                "eval run {} belongs to suite {}, not {}",
                run.id, run.suite_id, suite_id
            ));
        }
        let namespace = self.infer_iteration_namespace(suite_id, &run, changed_file)?;
        let previous = self.latest_iteration_for_suite_file(suite_id, changed_file);
        let seq = self.next_sequence();
        let mut iteration = Iteration {
            id: format!("iter-{}-{now}-{seq}", run.id),
            run_id: run.id.clone(),
            suite_id: suite_id.to_string(),
            namespace,
            changed_file: changed_file.to_string(),
            diff_hash: diff_hash.to_string(),
            parent_iteration_id: String::new(),
            baseline_run_id: run.id.clone(),
            candidate_run_id: run.id.clone(),
            delta: 0.0,
            regressed: false,
            created: now,
        };
        if let Some(previous) = previous {
            let baseline = self
                .get_run(&previous.candidate_run_id)
                .ok_or_else(|| format!("eval run not found: {}", previous.candidate_run_id))?;
            let baseline_score = aggregate_run_score(&baseline);
            let candidate_score = aggregate_run_score(&run);
            iteration.parent_iteration_id = previous.id;
            iteration.baseline_run_id = baseline.id;
            iteration.delta = candidate_score - baseline_score;
            iteration.regressed = iteration.delta < -DEFAULT_REGRESSION_THRESHOLD;
        }
        self.put_iteration(iteration.clone())?;
        Ok(iteration)
    }

    pub fn namespace_regression_signal(
        &self,
        namespace: &str,
    ) -> Option<NamespaceRegressionSignal> {
        if namespace.is_empty() {
            return None;
        }
        let iterations = self.list_iterations("");
        let latest = self
            .iterations_for_namespace(&iterations, namespace)
            .into_iter()
            .max_by(|a, b| a.created.cmp(&b.created).then_with(|| a.id.cmp(&b.id)))?;
        let reason = if latest.regressed {
            format!(
                "latest eval iteration regressed for namespace {} on {} (delta {:.1})",
                namespace, latest.changed_file, latest.delta
            )
        } else {
            format!(
                "latest eval iteration is stable for namespace {} on {} (delta {:.1})",
                namespace, latest.changed_file, latest.delta
            )
        };
        Some(NamespaceRegressionSignal {
            regressed: latest.regressed,
            reason,
            iteration: Some(latest),
        })
    }

    fn iterations_for_namespace(
        &self,
        iterations: &[Iteration],
        namespace: &str,
    ) -> Vec<Iteration> {
        iterations
            .iter()
            .filter(|iteration| self.iteration_matches_namespace(iteration, namespace))
            .cloned()
            .collect()
    }

    fn iteration_matches_namespace(&self, iteration: &Iteration, namespace: &str) -> bool {
        if iteration.namespace == namespace {
            return true;
        }
        if !iteration.namespace.is_empty() {
            return false;
        }
        let run = match self.get_run(&iteration.run_id) {
            Some(run) => run,
            None => return false,
        };
        self.infer_iteration_namespace(&iteration.suite_id, &run, &iteration.changed_file)
            .map(|inferred_namespace| inferred_namespace == namespace)
            .unwrap_or(false)
    }

    fn infer_iteration_namespace(
        &self,
        suite_id: &str,
        run: &Run,
        changed_file: &str,
    ) -> Result<String, String> {
        let suite = self
            .get_suite(suite_id)
            .ok_or_else(|| format!("eval suite not found: {suite_id}"))?;
        let mut namespaces: Vec<String> = run
            .results
            .iter()
            .filter_map(|result| {
                suite
                    .cases
                    .iter()
                    .find(|case| case.id == result.case_id)
                    .map(|case| case.namespace.clone())
            })
            .collect();
        namespaces.sort();
        namespaces.dedup();
        if namespaces.len() == 1 {
            return Ok(namespaces[0].clone());
        }
        let matching: Vec<String> = namespaces
            .into_iter()
            .filter(|namespace| changed_file.contains(namespace))
            .collect();
        if matching.len() == 1 {
            Ok(matching[0].clone())
        } else {
            Err(format!(
                "unable to infer namespace for iteration in suite {} from file {}",
                suite_id, changed_file
            ))
        }
    }

    pub fn compare_runs(&self, baseline_id: &str, candidate_id: &str) -> Option<GateDecision> {
        let baseline = self.get_run(baseline_id)?;
        let candidate = self.get_run(candidate_id)?;
        let b_score = pass_rate(&baseline);
        let c_score = pass_rate(&candidate);
        let verdict = if c_score >= b_score { "pass" } else { "fail" };
        Some(GateDecision {
            verdict: verdict.into(),
            reason: format!(
                "candidate {:.0}% vs baseline {:.0}%",
                c_score * 100.0,
                b_score * 100.0
            ),
            baseline_score: b_score,
            candidate_score: c_score,
        })
    }

    pub fn context_expansion_gate(&self, profile_key: &str) -> ContextExpansionGate {
        let denied = |verdict: &str, reason: &str| ContextExpansionGate {
            profile_key: profile_key.to_string(),
            allowed: false,
            verdict: verdict.to_string(),
            reason: reason.to_string(),
            iteration_id: String::new(),
            baseline_run_id: String::new(),
            candidate_run_id: String::new(),
        };
        let Some(iteration) = self.latest_iteration_for_file(profile_key) else {
            return denied(
                "missing",
                "no eval iteration exists for the context profile",
            );
        };
        let mut gate = ContextExpansionGate {
            profile_key: profile_key.to_string(),
            allowed: false,
            verdict: String::new(),
            reason: String::new(),
            iteration_id: iteration.id.clone(),
            baseline_run_id: iteration.baseline_run_id.clone(),
            candidate_run_id: iteration.candidate_run_id.clone(),
        };
        if iteration.parent_iteration_id.is_empty()
            || iteration.baseline_run_id == iteration.candidate_run_id
        {
            gate.verdict = "baseline_only".into();
            gate.reason = "a candidate iteration is required before context expansion".into();
            return gate;
        }
        if iteration.regressed {
            gate.verdict = "regressed".into();
            gate.reason = "the latest context-profile iteration regressed".into();
            return gate;
        }
        let Some(decision) =
            self.compare_runs(&iteration.baseline_run_id, &iteration.candidate_run_id)
        else {
            gate.verdict = "unavailable".into();
            gate.reason = "the context-profile eval runs are unavailable".into();
            return gate;
        };
        gate.allowed = decision.verdict == "pass";
        gate.verdict = decision.verdict;
        gate.reason = decision.reason;
        gate
    }

    pub fn variance(&self, suite_id: &str, config_ref: &str) -> VarianceRun {
        let runs = self.list_runs(suite_id);
        analyze_variance(suite_id, config_ref, &runs)
    }

    pub fn model_compare(&self, suite_id: &str) -> ModelComparison {
        let runs = self.list_runs(suite_id);
        compare_models(suite_id, &runs)
    }
}

fn sequence_seed() -> u64 {
    (uuid::Uuid::new_v4().as_u128() >> 64) as u64
}

const DEFAULT_REGRESSION_THRESHOLD: f64 = 10.0;

fn pass_rate(r: &Run) -> f64 {
    if r.results.is_empty() {
        return 0.0;
    }
    let passed = r.results.iter().filter(|c| c.passed).count() as f64;
    passed / r.results.len() as f64
}

fn aggregate_run_score(r: &Run) -> f64 {
    if r.results.is_empty() {
        return 0.0;
    }
    r.results
        .iter()
        .map(|result| result.score as f64)
        .sum::<f64>()
        / r.results.len() as f64
}

pub fn analyze_variance(suite_id: &str, config_ref: &str, runs: &[Run]) -> VarianceRun {
    let filtered: Vec<&Run> = runs
        .iter()
        .filter(|run| config_ref.is_empty() || run.config_ref == config_ref)
        .collect();
    if filtered.is_empty() {
        return VarianceRun {
            suite_id: suite_id.into(),
            config_ref: config_ref.into(),
            run_count: 0,
            mean_score: 0.0,
            std_dev: 0.0,
            min_score: 0.0,
            max_score: 0.0,
            cases: vec![],
        };
    }

    let mut total_score = 0.0;
    let mut min_score = aggregate_run_score(filtered[0]);
    let mut max_score = min_score;
    let mut case_scores: HashMap<String, Vec<f64>> = HashMap::new();
    let mut case_passes: HashMap<String, i32> = HashMap::new();

    for run in &filtered {
        let run_score = aggregate_run_score(run);
        total_score += run_score;
        min_score = min_score.min(run_score);
        max_score = max_score.max(run_score);
        for result in &run.results {
            case_scores
                .entry(result.case_id.clone())
                .or_default()
                .push(result.score as f64);
            if result.passed {
                *case_passes.entry(result.case_id.clone()).or_default() += 1;
            }
        }
    }

    let run_count = filtered.len() as i32;
    let mean_score = total_score / filtered.len() as f64;
    let std_dev = stddev(
        filtered
            .iter()
            .map(|run| aggregate_run_score(run))
            .collect(),
    );

    let mut cases: Vec<VarianceCaseResult> = case_scores
        .into_iter()
        .map(|(case_id, scores)| {
            let run_count = scores.len() as i32;
            let mean_score = scores.iter().sum::<f64>() / scores.len() as f64;
            let min_score = scores.iter().copied().fold(f64::INFINITY, f64::min);
            let max_score = scores.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            VarianceCaseResult {
                case_id: case_id.clone(),
                run_count,
                pass_rate: case_passes.get(&case_id).copied().unwrap_or_default() as f64
                    / scores.len() as f64,
                mean_score,
                min_score,
                max_score,
                std_dev: stddev(scores),
            }
        })
        .collect();
    cases.sort_by(|a, b| a.case_id.cmp(&b.case_id));

    VarianceRun {
        suite_id: suite_id.into(),
        config_ref: config_ref.into(),
        run_count,
        mean_score,
        std_dev,
        min_score,
        max_score,
        cases,
    }
}

pub fn compare_models(suite_id: &str, runs: &[Run]) -> ModelComparison {
    let mut by_model: HashMap<&str, Vec<Run>> = HashMap::new();
    for run in runs {
        by_model
            .entry(&run.config_ref)
            .or_default()
            .push(run.clone());
    }
    let mut models: Vec<ModelVarianceResult> = by_model
        .into_iter()
        .map(|(model_id, model_runs)| ModelVarianceResult {
            model_id: model_id.to_string(),
            variance: analyze_variance(suite_id, model_id, &model_runs),
        })
        .collect();
    models.sort_by(|a, b| a.model_id.cmp(&b.model_id));
    ModelComparison {
        suite_id: suite_id.into(),
        models,
    }
}

fn stddev(values: Vec<f64>) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mean = values.iter().sum::<f64>() / values.len() as f64;
    let variance = values
        .iter()
        .map(|value| {
            let diff = *value - mean;
            diff * diff
        })
        .sum::<f64>()
        / values.len() as f64;
    variance.sqrt()
}

fn unsupported_assertion_type_error(assert_type: &str) -> String {
    let mut chars = assert_type.chars();
    let mut reported: String = chars
        .by_ref()
        .take(MAX_REPORTED_ASSERTION_TYPE_CHARS)
        .map(|character| {
            if character.is_control() {
                '?'
            } else {
                character
            }
        })
        .collect();
    if chars.next().is_some() {
        reported.push('…');
    }
    format!("unsupported eval assertion type \"{reported}\"")
}

fn validate_assertion_type(assert_type: &str) -> Result<(), String> {
    if SUPPORTED_ASSERTION_TYPES.contains(&assert_type) {
        Ok(())
    } else {
        Err(unsupported_assertion_type_error(assert_type))
    }
}

pub fn validate_builtin_suite_assertions(suite: &Suite) -> Result<(), String> {
    for case in &suite.cases {
        for assertion in &case.assertions {
            validate_assertion_type(&assertion.assert_type)?;
        }
    }
    Ok(())
}

pub fn check_assertions(
    assertions: &[Assertion],
    status: &str,
    result: &str,
    score: i32,
) -> (bool, String) {
    for a in assertions {
        let ok = match a.assert_type.as_str() {
            "status" => status == a.value,
            "contains" => result.contains(&a.value),
            "not_contains" => !result.contains(&a.value),
            "min_score" => score >= a.value.parse().unwrap_or(0),
            _ => return (false, unsupported_assertion_type_error(&a.assert_type)),
        };
        if !ok {
            return (
                false,
                format!("assertion {} failed: expected {:?}", a.assert_type, a.value),
            );
        }
    }
    (true, String::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_backed_store_observes_writes_from_another_replica() {
        let path = std::env::temp_dir().join(format!("sekai-eval-{}.db", uuid::Uuid::new_v4()));
        let writer = ChiseiStore::open_sqlite(path.to_str().unwrap());
        let reader = ChiseiStore::open_sqlite(path.to_str().unwrap());
        let store = EvalStore::with_db(reader);
        let suite = Suite {
            id: "shared-suite".into(),
            name: "shared".into(),
            description: String::new(),
            cases: Vec::new(),
        };
        writer.put_eval_suite(&suite).unwrap();
        assert_eq!(store.get_suite("shared-suite").unwrap().name, "shared");

        let run = Run {
            id: "shared-run".into(),
            suite_id: suite.id,
            config_ref: "v1".into(),
            results: Vec::new(),
            timestamp: 1,
        };
        writer.put_eval_run(&run).unwrap();
        assert_eq!(store.get_run("shared-run").unwrap().config_ref, "v1");
        assert_eq!(store.list_runs("shared-suite").len(), 1);

        drop((store, writer));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
    }

    #[test]
    fn database_eval_evidence_is_append_only_across_connections() {
        let path = std::env::temp_dir().join(format!("sekai-eval-{}.db", uuid::Uuid::new_v4()));
        let first = ChiseiStore::open_sqlite(path.to_str().unwrap());
        let second = ChiseiStore::open_sqlite(path.to_str().unwrap());
        let mut promotion = Suite {
            id: "promotion-suite".into(),
            name: "a".into(),
            description: String::new(),
            cases: Vec::new(),
        };
        first.put_eval_suite(&promotion).unwrap();
        promotion.name = "b".into();
        assert!(second.put_eval_suite(&promotion).is_err());

        let sampling = Suite {
            id: "sampling-live".into(),
            name: "first".into(),
            description: String::new(),
            cases: Vec::new(),
        };
        first.put_eval_suite(&sampling).unwrap();
        let mut updated = sampling.clone();
        updated.name = "second".into();
        second.put_eval_suite(&updated).unwrap();

        let mut uppercase = sampling.clone();
        uppercase.id = "Sampling-locked".into();
        first.put_eval_suite(&uppercase).unwrap();
        uppercase.name = "changed".into();
        assert!(second.put_eval_suite(&uppercase).is_err());

        let run = Run {
            id: "immutable-run".into(),
            suite_id: "promotion-suite".into(),
            config_ref: "v1".into(),
            results: Vec::new(),
            timestamp: 1,
        };
        let mut changed = run.clone();
        changed.config_ref = "v2".into();
        first.put_eval_run(&run).unwrap();
        let error = second.put_eval_run(&changed).unwrap_err();
        assert!(error.contains("immutable-run") && error.contains("immutable"));

        drop((first, second));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
    }

    #[test]
    fn test_eval_lifecycle() {
        let store = EvalStore::new();
        store.create_suite(Suite {
            id: "s1".into(),
            name: "test".into(),
            description: "".into(),
            cases: vec![Case {
                id: "c1".into(),
                name: "case1".into(),
                namespace: "r".into(),
                spec: "s".into(),
                assertions: vec![],
            }],
        });
        assert_eq!(store.list_suites().len(), 1);

        store.create_run(Run {
            id: "r1".into(),
            suite_id: "s1".into(),
            config_ref: "v1".into(),
            results: vec![CaseResult {
                case_id: "c1".into(),
                passed: true,
                status: "done".into(),
                result: "ok".into(),
                score: 80,
                reason: "".into(),
                elapsed: 100,
            }],
            timestamp: 100,
        });
        store.create_run(Run {
            id: "r2".into(),
            suite_id: "s1".into(),
            config_ref: "v2".into(),
            results: vec![CaseResult {
                case_id: "c1".into(),
                passed: false,
                status: "failed".into(),
                result: "err".into(),
                score: 30,
                reason: "broke".into(),
                elapsed: 50,
            }],
            timestamp: 200,
        });

        let gate = store.compare_runs("r1", "r2").unwrap();
        assert_eq!(gate.verdict, "fail");
    }

    #[test]
    fn context_expansion_requires_a_passing_candidate_and_rolls_back_on_regression() {
        let store = EvalStore::new();
        let run = |id: &str, passed: bool, score: i32| Run {
            id: id.into(),
            suite_id: "context-suite".into(),
            config_ref: id.into(),
            results: vec![CaseResult {
                case_id: "context-case".into(),
                passed,
                status: "done".into(),
                result: String::new(),
                score,
                reason: String::new(),
                elapsed: 1,
            }],
            timestamp: i64::from(score),
        };
        store.create_run(run("baseline", true, 80));
        store.create_run(run("candidate", true, 90));
        store.create_run(run("regressed", false, 10));

        let profile = "context-expansion:pipeline-v1:acme";
        assert_eq!(store.context_expansion_gate(profile).verdict, "missing");
        store.create_iteration(Iteration {
            id: "iteration-1".into(),
            run_id: "baseline".into(),
            suite_id: "context-suite".into(),
            namespace: "acme".into(),
            changed_file: profile.into(),
            diff_hash: "baseline".into(),
            parent_iteration_id: String::new(),
            baseline_run_id: "baseline".into(),
            candidate_run_id: "baseline".into(),
            delta: 0.0,
            regressed: false,
            created: 1,
        });
        assert_eq!(
            store.context_expansion_gate(profile).verdict,
            "baseline_only"
        );

        store.create_iteration(Iteration {
            id: "iteration-2".into(),
            run_id: "candidate".into(),
            suite_id: "context-suite".into(),
            namespace: "acme".into(),
            changed_file: profile.into(),
            diff_hash: "candidate".into(),
            parent_iteration_id: "iteration-1".into(),
            baseline_run_id: "baseline".into(),
            candidate_run_id: "candidate".into(),
            delta: 10.0,
            regressed: false,
            created: 2,
        });
        let passing = store.context_expansion_gate(profile);
        assert!(passing.allowed);
        assert_eq!(passing.verdict, "pass");
        assert_eq!(passing.baseline_run_id, "baseline");
        assert_eq!(passing.candidate_run_id, "candidate");

        store.create_iteration(Iteration {
            id: "iteration-3".into(),
            run_id: "regressed".into(),
            suite_id: "context-suite".into(),
            namespace: "acme".into(),
            changed_file: profile.into(),
            diff_hash: "regressed".into(),
            parent_iteration_id: "iteration-2".into(),
            baseline_run_id: "candidate".into(),
            candidate_run_id: "regressed".into(),
            delta: -80.0,
            regressed: true,
            created: 3,
        });
        let rolled_back = store.context_expansion_gate(profile);
        assert!(!rolled_back.allowed);
        assert_eq!(rolled_back.verdict, "regressed");
        assert_eq!(rolled_back.iteration_id, "iteration-3");
    }

    #[test]
    fn supported_assertions_keep_their_existing_behavior() {
        let (ok, _) = check_assertions(
            &[Assertion {
                assert_type: "status".into(),
                value: "done".into(),
            }],
            "done",
            "",
            0,
        );
        assert!(ok);
        let (ok, _) = check_assertions(
            &[Assertion {
                assert_type: "contains".into(),
                value: "success".into(),
            }],
            "",
            "task success",
            0,
        );
        assert!(ok);
        let (ok, _) = check_assertions(
            &[Assertion {
                assert_type: "min_score".into(),
                value: "80".into(),
            }],
            "",
            "",
            50,
        );
        assert!(!ok);

        let (ok, _) = check_assertions(
            &[Assertion {
                assert_type: "not_contains".into(),
                value: "failure".into(),
            }],
            "",
            "task success",
            0,
        );
        assert!(ok);
    }

    #[test]
    fn unsupported_assertions_and_supported_type_typos_fail_closed() {
        for assert_type in ["unknown", "statu", "contain", "not_contain", "min_socre"] {
            let (ok, reason) = check_assertions(
                &[Assertion {
                    assert_type: assert_type.into(),
                    value: "sensitive-expected-value".into(),
                }],
                "done",
                "sensitive-result-content",
                100,
            );

            assert!(!ok, "{assert_type} passed");
            assert_eq!(
                reason,
                format!("unsupported eval assertion type \"{assert_type}\"")
            );
            assert!(!reason.contains("sensitive-expected-value"));
            assert!(!reason.contains("sensitive-result-content"));
        }
    }

    #[test]
    fn suite_validation_rejects_unknown_assertions_with_a_bounded_reason() {
        let assert_type = format!("unknown\n{}", "x".repeat(1_000));
        let suite = Suite {
            id: "invalid-suite".into(),
            name: "invalid".into(),
            description: String::new(),
            cases: vec![Case {
                id: "case-1".into(),
                name: "case".into(),
                namespace: "acme".into(),
                spec: String::new(),
                assertions: vec![Assertion {
                    assert_type,
                    value: "sensitive-expected-value".into(),
                }],
            }],
        };

        let error = validate_builtin_suite_assertions(&suite).unwrap_err();
        assert!(error.starts_with("unsupported eval assertion type \"unknown?"));
        assert!(error.len() <= 300, "{error}");
        assert!(!error.contains("sensitive-expected-value"));
    }

    #[test]
    fn legacy_persisted_unknown_assertions_fail_closed_when_evaluated() {
        let path =
            std::env::temp_dir().join(format!("sekai-legacy-eval-{}.db", uuid::Uuid::new_v4()));
        let db = ChiseiStore::open_sqlite(path.to_str().unwrap());
        let cases = vec![Case {
            id: "legacy-case".into(),
            name: "legacy".into(),
            namespace: "acme".into(),
            spec: String::new(),
            assertions: vec![Assertion {
                assert_type: "min_socre".into(),
                value: "sensitive-expected-value".into(),
            }],
        }];
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute(
                "INSERT INTO chisei_eval_suites (id, name, description, cases_json)
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![
                    "legacy-invalid-suite",
                    "legacy",
                    "",
                    serde_json::to_string(&cases).unwrap()
                ],
            )
            .unwrap();

        let store = EvalStore::with_db(db);
        let suite = store.get_suite("legacy-invalid-suite").unwrap();
        let (ok, reason) = check_assertions(
            &suite.cases[0].assertions,
            "done",
            "sensitive-result-content",
            100,
        );

        assert!(!ok);
        assert_eq!(reason, "unsupported eval assertion type \"min_socre\"");
        assert!(!reason.contains("sensitive-expected-value"));
        assert!(!reason.contains("sensitive-result-content"));
    }

    #[test]
    fn test_variance() {
        let store = EvalStore::new();
        store.create_run(Run {
            id: "r1".into(),
            suite_id: "s1".into(),
            config_ref: "m1".into(),
            results: vec![
                CaseResult {
                    case_id: "c1".into(),
                    passed: true,
                    status: "done".into(),
                    result: "ok".into(),
                    score: 100,
                    reason: "".into(),
                    elapsed: 10,
                },
                CaseResult {
                    case_id: "c2".into(),
                    passed: false,
                    status: "failed".into(),
                    result: "bad".into(),
                    score: 0,
                    reason: "err".into(),
                    elapsed: 10,
                },
            ],
            timestamp: 100,
        });
        store.create_run(Run {
            id: "r2".into(),
            suite_id: "s1".into(),
            config_ref: "m1".into(),
            results: vec![
                CaseResult {
                    case_id: "c1".into(),
                    passed: true,
                    status: "done".into(),
                    result: "ok".into(),
                    score: 80,
                    reason: "".into(),
                    elapsed: 10,
                },
                CaseResult {
                    case_id: "c2".into(),
                    passed: true,
                    status: "done".into(),
                    result: "ok".into(),
                    score: 60,
                    reason: "".into(),
                    elapsed: 10,
                },
            ],
            timestamp: 200,
        });

        let variance = store.variance("s1", "m1");
        assert_eq!(variance.run_count, 2);
        assert_eq!(variance.cases.len(), 2);
        assert!((variance.mean_score - 60.0).abs() < 0.0001);
        assert!((variance.std_dev - 10.0).abs() < 0.0001);
    }

    #[test]
    fn test_model_compare() {
        let store = EvalStore::new();
        for (id, model, passed) in [("r1", "m1", true), ("r2", "m2", false)] {
            store.create_run(Run {
                id: id.into(),
                suite_id: "s1".into(),
                config_ref: model.into(),
                results: vec![CaseResult {
                    case_id: "c1".into(),
                    passed,
                    status: if passed {
                        "done".into()
                    } else {
                        "failed".into()
                    },
                    result: String::new(),
                    score: if passed { 100 } else { 0 },
                    reason: String::new(),
                    elapsed: 10,
                }],
                timestamp: 100,
            });
        }
        let comparison = store.model_compare("s1");
        assert_eq!(comparison.models.len(), 2);
        assert_eq!(comparison.models[0].model_id, "m1");
        assert_eq!(comparison.models[1].model_id, "m2");
    }

    #[test]
    fn test_track_iteration_links_history_and_delta() {
        let store = EvalStore::new();
        store.create_suite(Suite {
            id: "s1".into(),
            name: "suite".into(),
            description: String::new(),
            cases: vec![Case {
                id: "c1".into(),
                name: "case".into(),
                namespace: "namespace-a".into(),
                spec: "spec".into(),
                assertions: vec![],
            }],
        });
        store.create_run(Run {
            id: "r1".into(),
            suite_id: "s1".into(),
            config_ref: "m1".into(),
            results: vec![CaseResult {
                case_id: "c1".into(),
                passed: true,
                status: "done".into(),
                result: "ok".into(),
                score: 80,
                reason: String::new(),
                elapsed: 10,
            }],
            timestamp: 100,
        });
        store.create_run(Run {
            id: "r2".into(),
            suite_id: "s1".into(),
            config_ref: "m1".into(),
            results: vec![CaseResult {
                case_id: "c1".into(),
                passed: true,
                status: "done".into(),
                result: "ok".into(),
                score: 95,
                reason: String::new(),
                elapsed: 10,
            }],
            timestamp: 200,
        });

        let first = store
            .track_iteration("s1", "r1", "skills/foo.md", "hash-a")
            .expect("track first iteration");
        assert_eq!(first.baseline_run_id, "r1");
        assert_eq!(first.candidate_run_id, "r1");
        assert_eq!(first.delta, 0.0);
        assert!(!first.regressed);

        let second = store
            .track_iteration("s1", "r2", "skills/foo.md", "hash-b")
            .expect("track second iteration");
        assert_eq!(second.parent_iteration_id, first.id);
        assert_eq!(second.baseline_run_id, "r1");
        assert_eq!(second.candidate_run_id, "r2");
        assert_eq!(second.delta, 15.0);
        assert!(!second.regressed);

        let latest = store
            .latest_iteration_for_file("skills/foo.md")
            .expect("latest iteration");
        assert_eq!(latest.id, second.id);
        assert_eq!(store.list_iterations("s1").len(), 2);
    }

    #[test]
    fn test_track_iteration_marks_regression() {
        let store = EvalStore::new();
        store.create_suite(Suite {
            id: "s1".into(),
            name: "suite".into(),
            description: String::new(),
            cases: vec![Case {
                id: "c1".into(),
                name: "case".into(),
                namespace: "namespace-a".into(),
                spec: "spec".into(),
                assertions: vec![],
            }],
        });
        store.create_run(Run {
            id: "r1".into(),
            suite_id: "s1".into(),
            config_ref: "m1".into(),
            results: vec![CaseResult {
                case_id: "c1".into(),
                passed: true,
                status: "done".into(),
                result: "ok".into(),
                score: 90,
                reason: String::new(),
                elapsed: 10,
            }],
            timestamp: 100,
        });
        store.create_run(Run {
            id: "r2".into(),
            suite_id: "s1".into(),
            config_ref: "m1".into(),
            results: vec![CaseResult {
                case_id: "c1".into(),
                passed: true,
                status: "done".into(),
                result: "ok".into(),
                score: 75,
                reason: String::new(),
                elapsed: 10,
            }],
            timestamp: 200,
        });

        store
            .track_iteration("s1", "r1", "skills/bar.md", "hash-a")
            .expect("track baseline");
        let second = store
            .track_iteration("s1", "r2", "skills/bar.md", "hash-b")
            .expect("track candidate");
        assert_eq!(second.delta, -15.0);
        assert!(second.regressed);
    }

    #[test]
    fn test_track_iteration_keeps_file_history_within_suite() {
        let store = EvalStore::new();
        for (suite_id, namespace) in [("suite-a", "namespace-a"), ("suite-b", "namespace-b")] {
            store.create_suite(Suite {
                id: suite_id.into(),
                name: format!("suite {suite_id}"),
                description: String::new(),
                cases: vec![Case {
                    id: "c1".into(),
                    name: "case".into(),
                    namespace: namespace.into(),
                    spec: "spec".into(),
                    assertions: vec![],
                }],
            });
        }
        for (id, suite_id, score, timestamp) in [
            ("suite-a-run-1", "suite-a", 80, 100),
            ("suite-b-run-1", "suite-b", 60, 200),
            ("suite-b-run-2", "suite-b", 90, 300),
        ] {
            store.create_run(Run {
                id: id.into(),
                suite_id: suite_id.into(),
                config_ref: "m1".into(),
                results: vec![CaseResult {
                    case_id: "c1".into(),
                    passed: true,
                    status: "done".into(),
                    result: "ok".into(),
                    score,
                    reason: String::new(),
                    elapsed: 10,
                }],
                timestamp,
            });
        }

        store
            .track_iteration("suite-a", "suite-a-run-1", "skills/shared.md", "hash-a")
            .expect("track suite a");
        let first_suite_b = store
            .track_iteration("suite-b", "suite-b-run-1", "skills/shared.md", "hash-b")
            .expect("track suite b baseline");
        let second_suite_b = store
            .track_iteration("suite-b", "suite-b-run-2", "skills/shared.md", "hash-c")
            .expect("track suite b candidate");

        assert_eq!(first_suite_b.baseline_run_id, "suite-b-run-1");
        assert_eq!(second_suite_b.parent_iteration_id, first_suite_b.id);
        assert_eq!(second_suite_b.baseline_run_id, "suite-b-run-1");
        assert_eq!(second_suite_b.delta, 30.0);
    }

    #[test]
    fn test_namespace_regression_signal_uses_latest_namespace_suite_iteration() {
        let store = EvalStore::new();
        store.create_suite(Suite {
            id: "suite-a".into(),
            name: "namespace suite".into(),
            description: String::new(),
            cases: vec![Case {
                id: "c1".into(),
                name: "case".into(),
                namespace: "namespace-a".into(),
                spec: "spec".into(),
                assertions: vec![],
            }],
        });
        for (id, score, timestamp) in [("r1", 90, 100), ("r2", 70, 200)] {
            store.create_run(Run {
                id: id.into(),
                suite_id: "suite-a".into(),
                config_ref: "m1".into(),
                results: vec![CaseResult {
                    case_id: "c1".into(),
                    passed: true,
                    status: "done".into(),
                    result: "ok".into(),
                    score,
                    reason: String::new(),
                    elapsed: 10,
                }],
                timestamp,
            });
        }
        store
            .track_iteration("suite-a", "r1", "skills/namespace-a.md", "hash-a")
            .expect("baseline");
        store
            .track_iteration("suite-a", "r2", "skills/namespace-a.md", "hash-b")
            .expect("candidate");

        let signal = store
            .namespace_regression_signal("namespace-a")
            .expect("namespace signal");
        assert!(signal.regressed);
        assert!(signal.reason.contains("regressed"));
        assert!(signal.reason.contains("namespace-a"));
    }

    #[test]
    fn test_namespace_regression_signal_ignores_other_namespace_iterations_in_shared_suite() {
        let store = EvalStore::new();
        store.create_suite(Suite {
            id: "shared-suite".into(),
            name: "shared".into(),
            description: String::new(),
            cases: vec![
                Case {
                    id: "case-a".into(),
                    name: "namespace a".into(),
                    namespace: "namespace-a".into(),
                    spec: "spec-a".into(),
                    assertions: vec![],
                },
                Case {
                    id: "case-b".into(),
                    name: "namespace b".into(),
                    namespace: "namespace-b".into(),
                    spec: "spec-b".into(),
                    assertions: vec![],
                },
            ],
        });
        store.create_run(Run {
            id: "run-a1".into(),
            suite_id: "shared-suite".into(),
            config_ref: "m1".into(),
            results: vec![CaseResult {
                case_id: "case-a".into(),
                passed: true,
                status: "done".into(),
                result: "ok".into(),
                score: 90,
                reason: String::new(),
                elapsed: 10,
            }],
            timestamp: 100,
        });
        store.create_run(Run {
            id: "run-a2".into(),
            suite_id: "shared-suite".into(),
            config_ref: "m1".into(),
            results: vec![CaseResult {
                case_id: "case-a".into(),
                passed: true,
                status: "done".into(),
                result: "ok".into(),
                score: 85,
                reason: String::new(),
                elapsed: 10,
            }],
            timestamp: 200,
        });
        store.create_run(Run {
            id: "run-b1".into(),
            suite_id: "shared-suite".into(),
            config_ref: "m1".into(),
            results: vec![CaseResult {
                case_id: "case-b".into(),
                passed: true,
                status: "done".into(),
                result: "ok".into(),
                score: 95,
                reason: String::new(),
                elapsed: 10,
            }],
            timestamp: 300,
        });
        store.create_run(Run {
            id: "run-b2".into(),
            suite_id: "shared-suite".into(),
            config_ref: "m1".into(),
            results: vec![CaseResult {
                case_id: "case-b".into(),
                passed: true,
                status: "done".into(),
                result: "ok".into(),
                score: 60,
                reason: String::new(),
                elapsed: 10,
            }],
            timestamp: 400,
        });

        store
            .track_iteration("shared-suite", "run-a1", "skills/namespace-a.md", "hash-a1")
            .expect("namespace a baseline");
        store
            .track_iteration("shared-suite", "run-a2", "skills/namespace-a.md", "hash-a2")
            .expect("namespace a candidate");
        store
            .track_iteration("shared-suite", "run-b1", "skills/namespace-b.md", "hash-b1")
            .expect("namespace b baseline");
        store
            .track_iteration("shared-suite", "run-b2", "skills/namespace-b.md", "hash-b2")
            .expect("namespace b candidate");

        let signal = store
            .namespace_regression_signal("namespace-a")
            .expect("namespace a signal");
        assert!(!signal.regressed);
        assert!(signal.reason.contains("stable"));
        assert!(
            signal
                .iteration
                .as_ref()
                .expect("iteration")
                .changed_file
                .contains("namespace-a")
        );
    }

    #[test]
    fn test_namespace_regression_signal_falls_back_for_legacy_iterations_without_namespace() {
        let store = EvalStore::new();
        store.create_suite(Suite {
            id: "suite-a".into(),
            name: "suite".into(),
            description: String::new(),
            cases: vec![Case {
                id: "case-a".into(),
                name: "namespace a".into(),
                namespace: "namespace-a".into(),
                spec: "spec-a".into(),
                assertions: vec![],
            }],
        });
        store.create_run(Run {
            id: "run-a1".into(),
            suite_id: "suite-a".into(),
            config_ref: "m1".into(),
            results: vec![CaseResult {
                case_id: "case-a".into(),
                passed: true,
                status: "done".into(),
                result: "ok".into(),
                score: 90,
                reason: String::new(),
                elapsed: 10,
            }],
            timestamp: 100,
        });
        store.create_iteration(Iteration {
            id: "legacy-1".into(),
            run_id: "run-a1".into(),
            suite_id: "suite-a".into(),
            namespace: String::new(),
            changed_file: "skills/namespace-a.md".into(),
            diff_hash: "hash-a".into(),
            parent_iteration_id: String::new(),
            baseline_run_id: "run-a1".into(),
            candidate_run_id: "run-a1".into(),
            delta: -15.0,
            regressed: true,
            created: 100,
        });

        let signal = store
            .namespace_regression_signal("namespace-a")
            .expect("namespace a signal");
        assert!(signal.regressed);
        assert!(signal.reason.contains("regressed"));
    }

    fn suite_with_run(store: &EvalStore, suite_id: &str, run_id: &str) {
        store.create_suite(Suite {
            id: suite_id.into(),
            name: "suite".into(),
            description: String::new(),
            cases: vec![Case {
                id: "c1".into(),
                name: "case".into(),
                namespace: "namespace-a".into(),
                spec: "spec".into(),
                assertions: vec![],
            }],
        });
        store.create_run(Run {
            id: run_id.into(),
            suite_id: suite_id.into(),
            config_ref: "m1".into(),
            results: vec![CaseResult {
                case_id: "c1".into(),
                passed: true,
                status: "done".into(),
                result: "ok".into(),
                score: 80,
                reason: String::new(),
                elapsed: 10,
            }],
            timestamp: 100,
        });
    }

    fn assert_iteration_id_uses_created(iteration: &Iteration, run_id: &str) {
        let prefix = format!("iter-{run_id}-");
        assert!(
            iteration.id.starts_with(&prefix),
            "iteration id {} should start with {prefix}",
            iteration.id
        );
        let rest = iteration
            .id
            .strip_prefix(&prefix)
            .expect("iteration id prefix");
        let created = rest.split_once('-').expect("sequence suffix").0;
        assert_eq!(created, iteration.created.to_string());
    }

    fn assert_same_millisecond_iterations_persist(store: &EvalStore, suite_id: &str, run_id: &str) {
        const CREATED: i64 = 1_700_000_000_000;
        let first = store
            .track_iteration_at(suite_id, run_id, "skills/same-ms.md", "hash-a", CREATED)
            .expect("first iteration");
        let second = store
            .track_iteration_at(suite_id, run_id, "skills/same-ms.md", "hash-b", CREATED)
            .expect("second iteration");
        assert_eq!(first.created, second.created);
        assert_ne!(first.id, second.id);
        assert_iteration_id_uses_created(&first, run_id);
        assert_iteration_id_uses_created(&second, run_id);
        let listed = store.list_iterations(suite_id);
        assert!(listed.iter().any(|item| item.id == first.id));
        assert!(listed.iter().any(|item| item.id == second.id));
    }

    fn sample_iteration(id: &str, run_id: &str, suite_id: &str, diff_hash: &str) -> Iteration {
        Iteration {
            id: id.into(),
            run_id: run_id.into(),
            suite_id: suite_id.into(),
            namespace: "namespace-a".into(),
            changed_file: "skills/foo.md".into(),
            diff_hash: diff_hash.into(),
            parent_iteration_id: String::new(),
            baseline_run_id: run_id.into(),
            candidate_run_id: run_id.into(),
            delta: 0.0,
            regressed: false,
            created: 200,
        }
    }

    fn assert_put_iteration_refuses_mutation(store: &EvalStore, suite_id: &str, run_id: &str) {
        let iteration = sample_iteration(
            &format!("iter-immutable-{suite_id}"),
            run_id,
            suite_id,
            "hash-a",
        );
        store.put_iteration(iteration.clone()).expect("first put");
        store
            .put_iteration(iteration.clone())
            .expect("identical replay");
        let mut mutated = iteration.clone();
        mutated.diff_hash = "hash-b".into();
        let error = store.put_iteration(mutated).expect_err("mutated replay");
        assert!(error.contains("immutable"), "{error}");
        let stored = store
            .list_iterations(suite_id)
            .into_iter()
            .find(|item| item.id == iteration.id)
            .expect("stored iteration");
        assert_eq!(stored.diff_hash, "hash-a");
    }

    #[test]
    fn same_millisecond_track_iteration_persists_both_in_memory() {
        let store = EvalStore::new();
        suite_with_run(&store, "s1", "r1");
        assert_same_millisecond_iterations_persist(&store, "s1", "r1");
    }

    #[test]
    fn same_millisecond_track_iteration_persists_both_on_sqlite() {
        let store = EvalStore::with_db(ChiseiStore::memory());
        suite_with_run(&store, "s1", "r1");
        assert_same_millisecond_iterations_persist(&store, "s1", "r1");
    }

    #[test]
    fn put_iteration_refuses_a_different_body_in_memory() {
        let store = EvalStore::new();
        suite_with_run(&store, "s1", "r1");
        assert_put_iteration_refuses_mutation(&store, "s1", "r1");
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated PostgreSQL database"]
    fn same_millisecond_track_iteration_persists_both_on_postgres() {
        let url = std::env::var("SEKAI_TEST_POSTGRES_URL")
            .expect("SEKAI_TEST_POSTGRES_URL must identify an isolated PostgreSQL database");
        let db = if let Ok(path) = std::env::var("SEKAI_TEST_POSTGRES_CA_CERT") {
            sekai_core::db::postgres::PostgresDb::connect_with_ca_certificate(
                &url,
                4,
                &std::fs::read(path).unwrap(),
            )
            .unwrap()
        } else {
            sekai_core::db::postgres::PostgresDb::connect(&url, 4).unwrap()
        };
        let store = EvalStore::with_db(ChiseiStore::postgres(db));
        let suffix = format!("{}-{}", std::process::id(), uuid::Uuid::new_v4().simple());
        let suite_id = format!("s-{suffix}");
        let run_id = format!("r-{suffix}");
        suite_with_run(&store, &suite_id, &run_id);
        assert_same_millisecond_iterations_persist(&store, &suite_id, &run_id);
        assert_put_iteration_refuses_mutation(&store, &suite_id, &run_id);
    }
}

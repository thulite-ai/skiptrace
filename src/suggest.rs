//! Replay-verified literal rule suggestions and optional ghost-probe rule tiers.

use crate::html::plural;
use crate::{GhostWitness, Observation, Repository, Rules, Witness, audit};
use std::collections::{BTreeMap, BTreeSet};

/// A missed path that could not be faithfully expressed as a literal rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedSuggestion {
    pub job_id: String,
    pub path: String,
    pub reason: String,
}

/// Replay-verified literal rule additions for witnessed selector misses,
/// plus optional ghost-probe coverage metadata when `--ghosts` is active.
#[derive(Debug, Clone)]
pub struct Suggestion {
    pub additions: BTreeMap<String, Vec<String>>,
    pub before_misses: usize,
    pub after_misses: usize,
    pub additional_tracked_paths: usize,
    pub collateral_tracked_paths: usize,
    pub refused: Vec<RefusedSuggestion>,
    /// True when ghost probes were audited alongside tracked inputs.
    pub ghosts_checked: bool,
    /// Number of ghost misses that remain uncovered after applying `additions`.
    pub uncovered_ghosts_after: usize,
    /// Separate optional rule tier covering remaining ENOENT ghost probes.
    pub ghost_additions: BTreeMap<String, Vec<String>>,
    /// Ghost probes that could not be faithfully expressed as rules.
    pub ghost_refused: Vec<RefusedSuggestion>,
}

/// Compute replay-verified minimal literal additions for `misses`, and when
/// `check_ghosts` is true, also measure remaining uncovered ghosts and propose
/// a separate optional ghost-rule tier (e.g., `.cargo/**`, `build.rs`).
pub(crate) fn compute_suggestion(
    repo: &Repository,
    observations: &[Observation],
    rules: &Rules,
    misses: &[Witness],
    check_ghosts: bool,
    ghost_misses: &[GhostWitness],
) -> Suggestion {
    let before_misses = misses.len();
    let mut missed_by_job: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for w in misses {
        missed_by_job
            .entry(w.job_id.clone())
            .or_default()
            .insert(w.path.clone());
    }

    let mut additions: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut refused = Vec::new();
    for (job, paths) in &missed_by_job {
        for path in paths {
            let pattern = if rules.is_sealed(job) {
                Err("every pattern of this filter must match (predicate-quantifier 'every'), so adding one narrows it".into())
            } else {
                rules.literal_pattern(path)
            };
            match pattern {
                Ok(pattern) => {
                    additions.entry(job.clone()).or_default().push(pattern);
                }
                Err(reason) => {
                    refused.push(RefusedSuggestion {
                        job_id: job.clone(),
                        path: path.clone(),
                        reason,
                    });
                }
            }
        }
    }

    if !refused.is_empty() {
        let (uncovered_ghosts_after, ghost_additions, ghost_refused) = if check_ghosts {
            compute_ghost_tier(repo, rules, ghost_misses)
        } else {
            (0, BTreeMap::new(), Vec::new())
        };
        return Suggestion {
            additions: BTreeMap::new(),
            before_misses,
            after_misses: before_misses,
            additional_tracked_paths: 0,
            collateral_tracked_paths: 0,
            refused,
            ghosts_checked: check_ghosts,
            uncovered_ghosts_after,
            ghost_additions,
            ghost_refused,
        };
    }

    let patched = if additions.is_empty() {
        rules.clone()
    } else {
        match rules.with_appended_rules(&additions) {
            Ok(patched) => patched,
            Err(reason) => {
                let (uncovered_ghosts_after, ghost_additions, ghost_refused) = if check_ghosts {
                    compute_ghost_tier(repo, rules, ghost_misses)
                } else {
                    (0, BTreeMap::new(), Vec::new())
                };
                return Suggestion {
                    additions: BTreeMap::new(),
                    before_misses,
                    after_misses: before_misses,
                    additional_tracked_paths: 0,
                    collateral_tracked_paths: 0,
                    refused: vec![RefusedSuggestion {
                        job_id: String::from("*"),
                        path: String::from("*"),
                        reason,
                    }],
                    ghosts_checked: check_ghosts,
                    uncovered_ghosts_after,
                    ghost_additions,
                    ghost_refused,
                };
            }
        }
    };

    // Replay against all observations to prove misses drop to zero.
    let after_misses = if before_misses == 0 {
        0
    } else {
        let replayed = audit(repo, observations, &patched);
        if !replayed.misses.is_empty() {
            let residual: Vec<RefusedSuggestion> = replayed
                .misses
                .into_iter()
                .map(|w| RefusedSuggestion {
                    job_id: w.job_id,
                    path: w.path,
                    reason: "replayed literal suggestion did not cover path".into(),
                })
                .collect();
            let after_misses = residual.len();
            let (uncovered_ghosts_after, ghost_additions, ghost_refused) = if check_ghosts {
                compute_ghost_tier(repo, rules, ghost_misses)
            } else {
                (0, BTreeMap::new(), Vec::new())
            };
            return Suggestion {
                additions: BTreeMap::new(),
                before_misses,
                after_misses,
                additional_tracked_paths: 0,
                collateral_tracked_paths: 0,
                refused: residual,
                ghosts_checked: check_ghosts,
                uncovered_ghosts_after,
                ghost_additions,
                ghost_refused,
            };
        }
        0
    };

    // Replay against the entire tracked manifest to measure exact blast radius.
    let mut additional_tracked_paths = 0;
    let mut collateral_tracked_paths = 0;
    for (job, missed_set) in &missed_by_job {
        for tracked_path in repo.tracked_paths() {
            let before_sel = rules.explain_job(job, tracked_path).0;
            let after_sel = patched.explain_job(job, tracked_path).0;
            if !before_sel && after_sel {
                additional_tracked_paths += 1;
                if !missed_set.contains(tracked_path) {
                    collateral_tracked_paths += 1;
                }
            }
        }
    }

    if collateral_tracked_paths > 0 {
        let (uncovered_ghosts_after, ghost_additions, ghost_refused) = if check_ghosts {
            compute_ghost_tier(repo, rules, ghost_misses)
        } else {
            (0, BTreeMap::new(), Vec::new())
        };
        return Suggestion {
            additions: BTreeMap::new(),
            before_misses,
            after_misses: before_misses,
            additional_tracked_paths,
            collateral_tracked_paths,
            refused: vec![RefusedSuggestion {
                job_id: String::from("*"),
                path: String::from("*"),
                reason: format!(
                    "literal suggestion unexpectedly selected {}",
                    plural(
                        collateral_tracked_paths,
                        "collateral tracked path",
                        "collateral tracked paths"
                    )
                ),
            }],
            ghosts_checked: check_ghosts,
            uncovered_ghosts_after,
            ghost_additions,
            ghost_refused,
        };
    }

    let (uncovered_ghosts_after, ghost_additions, ghost_refused) = if check_ghosts {
        compute_ghost_tier(repo, &patched, ghost_misses)
    } else {
        (0, BTreeMap::new(), Vec::new())
    };

    Suggestion {
        additions,
        before_misses,
        after_misses,
        additional_tracked_paths,
        collateral_tracked_paths,
        refused: Vec::new(),
        ghosts_checked: check_ghosts,
        uncovered_ghosts_after,
        ghost_additions,
        ghost_refused,
    }
}

/// Measure remaining uncovered ghost probes under `base_rules` and propose a
/// separate optional rule tier (grouping safe zero-collateral ghost directories
/// such as `.cargo/**` while keeping other ghost paths literal).
fn compute_ghost_tier(
    repo: &Repository,
    base_rules: &Rules,
    ghost_misses: &[GhostWitness],
) -> (usize, BTreeMap<String, Vec<String>>, Vec<RefusedSuggestion>) {
    let mut remaining_by_job: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut uncovered_count = 0;
    for g in ghost_misses {
        if !base_rules.explain_job(&g.job_id, &g.path).0 {
            uncovered_count += 1;
            remaining_by_job
                .entry(g.job_id.clone())
                .or_default()
                .insert(g.path.clone());
        }
    }

    let mut ghost_additions: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut ghost_refused = Vec::new();

    for (job, paths) in &remaining_by_job {
        if base_rules.is_sealed(job) {
            for path in paths {
                ghost_refused.push(RefusedSuggestion {
                    job_id: job.clone(),
                    path: path.clone(),
                    reason: "every pattern of this filter must match (predicate-quantifier 'every'), so adding one narrows it".into(),
                });
            }
            continue;
        }

        // Count ghost probes per top-level directory to spot safe directory globs like `.cargo/**`.
        let mut by_top_dir: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for path in paths {
            if let Some((top, _)) = path.split_once('/') {
                by_top_dir.entry(top).or_default().push(path.as_str());
            }
        }

        let mut dir_globs: BTreeMap<&str, String> = BTreeMap::new();
        for (top, members) in &by_top_dir {
            // Collapse to `<dir>/**` when multiple ghosts share the directory or it is a
            // hidden config directory (like `.cargo`), ONLY if `<dir>/**` selects zero
            // collateral tracked paths that aren't already selected by `job`.
            // The name of the directory has to be literal too: `!a/**` leaves `a` out.
            if (members.len() >= 2 || top.starts_with('.'))
                && let Ok(literal) = base_rules.literal_pattern(top)
            {
                let candidate = format!("{literal}/**");
                let candidate_map = BTreeMap::from([(job.clone(), vec![candidate.clone()])]);
                if let Ok(test_rules) = base_rules.with_appended_rules(&candidate_map) {
                    let has_collateral = repo.tracked_paths().iter().any(|tracked| {
                        !base_rules.explain_job(job, tracked).0
                            && test_rules.explain_job(job, tracked).0
                    });
                    let covers_all = members
                        .iter()
                        .all(|member| test_rules.explain_job(job, member).0);
                    if !has_collateral && covers_all {
                        dir_globs.insert(top, candidate);
                    }
                }
            }
        }

        let mut patterns: BTreeSet<String> = dir_globs.values().cloned().collect();
        for path in paths {
            if let Some((top, _)) = path.split_once('/')
                && dir_globs.contains_key(top)
            {
                continue;
            }
            match base_rules.literal_pattern(path) {
                Ok(pat) => {
                    patterns.insert(pat);
                }
                Err(reason) => {
                    ghost_refused.push(RefusedSuggestion {
                        job_id: job.clone(),
                        path: path.clone(),
                        reason,
                    });
                }
            }
        }

        if !patterns.is_empty() {
            ghost_additions.insert(job.clone(), patterns.into_iter().collect());
        }
    }

    // Replay ghost additions to ensure every non-refused ghost is covered.
    if !ghost_additions.is_empty()
        && let Ok(patched) = base_rules.with_appended_rules(&ghost_additions)
    {
        for (job, paths) in &remaining_by_job {
            for path in paths {
                let already_refused = ghost_refused
                    .iter()
                    .any(|r| r.job_id == *job && r.path == *path);
                if !already_refused && !patched.explain_job(job, path).0 {
                    ghost_refused.push(RefusedSuggestion {
                        job_id: job.clone(),
                        path: path.clone(),
                        reason: "replayed ghost rule did not cover path".into(),
                    });
                }
            }
        }
    }

    (uncovered_count, ghost_additions, ghost_refused)
}

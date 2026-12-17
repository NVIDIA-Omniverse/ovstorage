// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Pin one pass or concrete skip reason for every registered scenario.

use crate::{ConformanceReport, ScenarioOutcome, ScenarioRegistry};
use std::collections::BTreeMap;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum OutcomePin<'a> {
    Pass,
    Skip(&'a str),
}

pub struct ScenarioOutcomeMap<'a>(BTreeMap<&'static str, OutcomePin<'a>>);
impl<'a> ScenarioOutcomeMap<'a> {
    pub fn from_report(report: &'a ConformanceReport) -> Self {
        let mut map = BTreeMap::new();
        for entry in &report.entries {
            let outcome = match &entry.outcome {
                ScenarioOutcome::Passed => OutcomePin::Pass,
                ScenarioOutcome::Skipped { reason } => OutcomePin::Skip(reason),
                ScenarioOutcome::Failed { reason } => panic!("{} failed: {reason}", entry.name),
            };
            assert!(
                map.insert(entry.name, outcome).is_none(),
                "duplicate result: {}",
                entry.name
            );
        }
        Self(map)
    }
    pub fn assert_pinned(&self, registry: &ScenarioRegistry, pins: &[(&str, OutcomePin)]) {
        assert_eq!(registry.len(), self.0.len(), "missing or extra results");
        assert_eq!(registry.len(), pins.len(), "update the whole outcome pin");
        let expected: BTreeMap<_, _> = pins.iter().copied().collect();
        for scenario in registry.iter() {
            let actual = self.0.get(scenario.name).expect("missing scenario result");
            assert_eq!(
                Some(actual),
                expected.get(scenario.name),
                "outcome for {}",
                scenario.name
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Scenario, ScenarioReport};

    fn registry() -> ScenarioRegistry {
        let defaults = ScenarioRegistry::with_defaults();
        let mut registry = ScenarioRegistry::new();
        for name in ["pinned-read", "byte-cache-outcome"] {
            registry.insert(defaults.get(name).unwrap().clone());
        }
        registry
    }

    fn report(
        registry: &ScenarioRegistry,
        outcome: impl Fn(&Scenario) -> ScenarioReport,
    ) -> ConformanceReport {
        let mut report = ConformanceReport::new();
        for scenario in registry.iter() {
            report.push(outcome(scenario));
        }
        report
    }

    const PINS: &[(&str, OutcomePin)] = &[
        ("byte-cache-outcome", OutcomePin::Skip("no_etag")),
        ("pinned-read", OutcomePin::Pass),
    ];

    fn normal(scenario: &Scenario) -> ScenarioReport {
        if scenario.name == "byte-cache-outcome" {
            ScenarioReport::skipped(scenario, "no_etag".into())
        } else {
            ScenarioReport::passed(scenario, vec![])
        }
    }

    #[test]
    fn whole_outcome_map_matches() {
        let registry = registry();
        ScenarioOutcomeMap::from_report(&report(&registry, normal)).assert_pinned(&registry, PINS);
    }

    #[test]
    #[should_panic(expected = "update the whole outcome pin")]
    fn added_scenario_requires_a_pin_even_when_catch_all_skips_it() {
        let mut registry = registry();
        registry.insert(
            ScenarioRegistry::with_defaults()
                .get("strong-etag-content")
                .unwrap()
                .clone(),
        );
        let report = report(&registry, |s| {
            if s.name == "strong-etag-content" {
                ScenarioReport::skipped(s, "no driver".into())
            } else {
                normal(s)
            }
        });
        ScenarioOutcomeMap::from_report(&report).assert_pinned(&registry, PINS);
    }

    #[test]
    #[should_panic(expected = "outcome for pinned-read")]
    fn equally_sized_pin_list_cannot_substitute_an_unknown_scenario() {
        let registry = registry();
        ScenarioOutcomeMap::from_report(&report(&registry, normal))
            .assert_pinned(&registry, &[PINS[0], ("unknown", OutcomePin::Pass)]);
    }

    #[test]
    #[should_panic(expected = "outcome for byte-cache-outcome")]
    fn changed_skip_reason_is_rejected() {
        let registry = registry();
        ScenarioOutcomeMap::from_report(&report(&registry, normal)).assert_pinned(
            &registry,
            &[
                ("byte-cache-outcome", OutcomePin::Skip("different reason")),
                PINS[1],
            ],
        );
    }

    #[test]
    #[should_panic(expected = "outcome for pinned-read")]
    fn lost_driver_cannot_turn_pass_into_skip() {
        let registry = registry();
        let report = report(&registry, |s| {
            if s.name == "pinned-read" {
                ScenarioReport::skipped(s, "no driver".into())
            } else {
                normal(s)
            }
        });
        ScenarioOutcomeMap::from_report(&report).assert_pinned(&registry, PINS);
    }

    #[test]
    #[should_panic(expected = "pinned-read failed: stale pin accepted")]
    fn failed_scenario_cannot_be_pinned() {
        let registry = registry();
        ScenarioOutcomeMap::from_report(&report(&registry, |s| {
            if s.name == "pinned-read" {
                ScenarioReport::failed(s, "stale pin accepted".into(), vec![])
            } else {
                normal(s)
            }
        }));
    }

    #[test]
    #[should_panic(expected = "outcome for pinned-read")]
    fn duplicate_pin_cannot_stand_in_for_missing_scenario() {
        let registry = registry();
        ScenarioOutcomeMap::from_report(&report(&registry, normal))
            .assert_pinned(&registry, &[PINS[0], PINS[0]]);
    }

    #[test]
    #[should_panic(expected = "missing or extra results")]
    fn missing_result_is_rejected() {
        let registry = registry();
        let mut report = ConformanceReport::new();
        report.push(normal(registry.get("pinned-read").unwrap()));
        ScenarioOutcomeMap::from_report(&report).assert_pinned(&registry, PINS);
    }

    #[test]
    #[should_panic(expected = "duplicate result: pinned-read")]
    fn duplicate_result_is_rejected() {
        let registry = registry();
        let mut report = report(&registry, normal);
        report.push(normal(registry.get("pinned-read").unwrap()));
        ScenarioOutcomeMap::from_report(&report);
    }
}

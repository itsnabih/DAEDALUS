//! Decisions of the operator that apply until they expire or the process restarts.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{PoisonError, RwLock};

use chrono::{DateTime, Utc};
use daedalus_core::config::Enforcement;
use daedalus_core::types::{ActorId, ManualRule};

const MAX_RULES: usize = 1000;
const LEVELS: [Enforcement; 3] = [
    Enforcement::Monitor,
    Enforcement::Challenge,
    Enforcement::Full,
];

pub struct Controls {
    level: AtomicU8,
    /// Number of `rules`, so that requests need no lock while there are none.
    count: AtomicUsize,
    rules: RwLock<HashMap<ActorId, (ManualRule, DateTime<Utc>)>>,
}

impl Controls {
    pub fn new(level: Enforcement) -> Self {
        Self {
            level: AtomicU8::new(level as u8),
            count: AtomicUsize::new(0),
            rules: RwLock::default(),
        }
    }

    pub fn level(&self) -> Enforcement {
        LEVELS[usize::from(self.level.load(Ordering::Relaxed))]
    }

    pub fn set_level(&self, level: Enforcement) {
        self.level.store(level as u8, Ordering::Relaxed);
    }

    /// The rule in force for an actor.
    pub fn rule(&self, actor: &ActorId) -> Option<ManualRule> {
        if self.count.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let rules = self.rules.read().unwrap_or_else(PoisonError::into_inner);
        let (rule, until) = rules.get(actor)?;
        (*until > Utc::now()).then_some(*rule)
    }

    /// Set or remove the rule for an actor. False if there are too many rules.
    pub fn set_rule(&self, actor: ActorId, rule: Option<(ManualRule, DateTime<Utc>)>) -> bool {
        let now = Utc::now();
        let mut rules = self.rules.write().unwrap_or_else(PoisonError::into_inner);
        rules.retain(|_, (_, until)| *until > now);
        rules.remove(&actor);
        let accepted = rule.is_none() || rules.len() < MAX_RULES;
        if let Some(rule) = rule.filter(|_| accepted) {
            rules.insert(actor, rule);
        }
        self.count.store(rules.len(), Ordering::Relaxed);
        accepted
    }

    pub fn rules(&self) -> Vec<(ActorId, ManualRule, DateTime<Utc>)> {
        let now = Utc::now();
        let rules = self.rules.read().unwrap_or_else(PoisonError::into_inner);
        let active = rules.iter().filter(|(_, (_, until))| *until > now);
        active
            .map(|(actor, (rule, until))| (actor.clone(), *rule, *until))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;

    use super::*;

    #[test]
    fn rules_expire_and_are_limited() {
        let controls = Controls::new(Enforcement::Challenge);
        assert_eq!(controls.level(), Enforcement::Challenge);
        controls.set_level(Enforcement::Full);
        assert_eq!(controls.level(), Enforcement::Full);

        let actor = |i: usize| ActorId::from_key(&format!("192.0.2.0/24|a|{i}|-")).unwrap();
        let hour = TimeDelta::hours(1);
        let (past, future) = (Utc::now() - hour, Utc::now() + hour);
        assert!(controls.set_rule(actor(0), Some((ManualRule::Trap, past))));
        assert_eq!(controls.rule(&actor(0)), None);
        for i in 0..MAX_RULES {
            assert!(controls.set_rule(actor(i), Some((ManualRule::Allow, future))));
        }
        assert!(!controls.set_rule(actor(MAX_RULES), Some((ManualRule::Allow, future))));
        assert!(controls.set_rule(actor(1), Some((ManualRule::Trap, future))));
        assert_eq!(controls.rule(&actor(1)), Some(ManualRule::Trap));
        assert!(controls.set_rule(actor(1), None));
        assert_eq!(controls.rule(&actor(1)), None);
        assert_eq!(controls.rules().len(), MAX_RULES - 1);
    }
}

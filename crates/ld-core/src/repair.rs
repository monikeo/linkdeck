// SPDX-License-Identifier: GPL-3.0-only
//! The repair loop: gentlest step first, and a step that does not help is undone.

use serde::{Deserialize, Serialize};

use crate::rules::StepKind;

pub trait Step {
    fn kind(&self) -> StepKind;
    fn run(&mut self) -> Result<(), String>;
    fn undo(&mut self);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    NotApplicable,
    Fixed,
    StillBroken,
    /// The next step needs the user's yes, and it was not given.
    NeedsConsent,
}

/// Runs the least invasive step first. A step that does not fix the fault is undone.
/// Steps that ask first run only when `consent` returns true for them.
pub fn repair(
    steps: &mut [Box<dyn Step + '_>],
    healthy: &mut dyn FnMut() -> bool,
    consent: &mut dyn FnMut(StepKind) -> bool,
    log: &mut Vec<String>,
) -> Outcome {
    if healthy() {
        return Outcome::NotApplicable;
    }
    let mut skipped = false;
    for step in steps {
        let kind = step.kind();
        if kind.asks_first() && !consent(kind) {
            log.push(format!("{}: not run, it needs your OK", kind.label()));
            skipped = true;
            continue;
        }
        let undone = if kind.undoable() { "undone" } else { "cannot be undone" };
        match step.run() {
            Ok(()) if healthy() => {
                log.push(format!("{}: fixed", kind.label()));
                return Outcome::Fixed;
            }
            Ok(()) => log.push(format!("{}: no effect, {undone}", kind.label())),
            Err(e) => log.push(format!("{}: failed ({e}), {undone}", kind.label())),
        }
        if kind.undoable() {
            step.undo();
        }
    }
    if skipped { Outcome::NeedsConsent } else { Outcome::StillBroken }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    type Trace = Rc<RefCell<Vec<String>>>;

    struct Fake {
        kind: StepKind,
        fixes: bool,
        fails: bool,
        health: Rc<RefCell<bool>>,
        trace: Trace,
    }

    impl Step for Fake {
        fn kind(&self) -> StepKind {
            self.kind
        }
        fn run(&mut self) -> Result<(), String> {
            self.trace.borrow_mut().push(format!("run {:?}", self.kind));
            if self.fails {
                return Err("no".into());
            }
            *self.health.borrow_mut() |= self.fixes;
            Ok(())
        }
        fn undo(&mut self) {
            self.trace.borrow_mut().push(format!("undo {:?}", self.kind));
        }
    }

    fn setup(plan: &[(StepKind, bool, bool)], consent: bool) -> (Outcome, Vec<String>, Vec<String>) {
        let (health, trace) = (Rc::new(RefCell::new(false)), Trace::default());
        let mut steps: Vec<Box<dyn Step>> = plan
            .iter()
            .map(|&(kind, fixes, fails)| {
                Box::new(Fake { kind, fixes, fails, health: health.clone(), trace: trace.clone() }) as Box<dyn Step>
            })
            .collect();
        let mut log = Vec::new();
        let out = repair(&mut steps, &mut || *health.borrow(), &mut |_| consent, &mut log);
        let trace = trace.borrow().clone();
        (out, trace, log)
    }

    #[test]
    fn stops_at_the_first_step_that_helps() {
        let (out, trace, _) =
            setup(&[(StepKind::LowLatencyOn, false, false), (StepKind::Reconnect, true, false), (StepKind::RestartAdapter, true, false)], true);
        assert_eq!(out, Outcome::Fixed);
        assert_eq!(trace, ["run LowLatencyOn", "undo LowLatencyOn", "run Reconnect"]);
    }

    #[test]
    fn a_failed_step_is_undone_and_reported() {
        let (out, trace, log) = setup(&[(StepKind::LowLatencyOn, false, true)], true);
        assert_eq!(out, Outcome::StillBroken);
        assert_eq!(trace, ["run LowLatencyOn", "undo LowLatencyOn"]);
        assert!(log[0].contains("failed (no), undone"));
    }

    #[test]
    fn a_step_that_cannot_be_undone_says_so() {
        let (_, trace, log) = setup(&[(StepKind::ClearNameCache, false, false)], true);
        assert_eq!(trace, ["run ClearNameCache"]);
        assert!(log[0].contains("cannot be undone"));
    }

    #[test]
    fn disruptive_steps_wait_for_consent() {
        let (out, trace, _) = setup(&[(StepKind::RestartAdapter, true, false)], false);
        assert_eq!(out, Outcome::NeedsConsent);
        assert!(trace.is_empty());
    }

    #[test]
    fn a_healthy_system_is_left_alone() {
        let mut log = Vec::new();
        assert_eq!(repair(&mut [], &mut || true, &mut |_| true, &mut log), Outcome::NotApplicable);
        assert!(log.is_empty());
    }
}

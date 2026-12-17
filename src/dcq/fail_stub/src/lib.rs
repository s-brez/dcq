use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

fn registry() -> &'static Mutex<HashSet<String>> {
    static REGISTRY: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashSet::new()))
}

fn lock_registry() -> std::sync::MutexGuard<'static, HashSet<String>> {
    registry().lock().expect("failpoint registry poisoned")
}

pub fn cfg(name: &str, action: &str) -> Result<(), &'static str> {
    if action != "return" {
        return Err("unsupported failpoint action");
    }
    lock_registry().insert(name.to_string());
    Ok(())
}

pub fn remove(name: &str) {
    lock_registry().remove(name);
}

pub fn is_enabled(name: &str) -> bool {
    lock_registry().contains(name)
}

pub struct FailScenario;

impl FailScenario {
    pub fn setup() -> Self {
        lock_registry().clear();
        Self
    }
}

impl Drop for FailScenario {
    fn drop(&mut self) {
        lock_registry().clear();
    }
}

#[macro_export]
macro_rules! fail_point {
    ($name:expr, |_| $body:block) => {{
        if $crate::is_enabled($name) {
            return $body;
        }
    }};
    ($name:expr, |$_ignored:pat_param| $body:block) => {{
        if $crate::is_enabled($name) {
            return $body;
        }
    }};
}

type PhaseCallback = dyn Fn(&str, &'static std::panic::Location<'static>) + Send + Sync;
static PHASE: OnceLock<Box<PhaseCallback>> = OnceLock::new();

/// Arm one observer in a dedicated crash-test child after setup completes.
pub fn on_hit(
    callback: impl Fn(&str, &'static std::panic::Location<'static>) + Send + Sync + 'static,
) {
    assert!(PHASE.set(Box::new(callback)).is_ok());
}

#[track_caller]
pub fn observe(name: &str) {
    if let Some(callback) = PHASE.get() {
        callback(name, std::panic::Location::caller());
    }
}

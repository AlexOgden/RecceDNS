use anyhow::Result;
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};

static INTERRUPT_INIT_LOCK: Mutex<()> = Mutex::new(());
static INTERRUPTED_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();

pub fn initialize_interrupt_handler() -> Result<Arc<AtomicBool>> {
    let _guard = INTERRUPT_INIT_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    if let Some(existing) = INTERRUPTED_FLAG.get() {
        existing.store(false, Ordering::SeqCst);
        return Ok(Arc::clone(existing));
    }

    let interrupted = Arc::new(AtomicBool::new(false));
    let interrupted_clone = Arc::clone(&interrupted);
    ctrlc::set_handler(move || {
        interrupted_clone.store(true, Ordering::SeqCst);
    })?;
    let _ = INTERRUPTED_FLAG.set(Arc::clone(&interrupted));
    Ok(interrupted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_initialize_interrupt_handler_reusable_across_calls() {
        let first = initialize_interrupt_handler().unwrap();
        first.store(true, Ordering::SeqCst);
        let second = initialize_interrupt_handler().unwrap();
        assert!(!second.load(Ordering::SeqCst));
        assert!(Arc::ptr_eq(&first, &second));
    }
}

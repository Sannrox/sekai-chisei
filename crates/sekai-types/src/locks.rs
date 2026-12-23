//! Lock access for in-memory state that must stay whole.
//!
//! A poisoned lock means a thread panicked while changing the state, so it may
//! be half updated. Serving it can fail open: a grant cache cleared halfway
//! allows objects it should refuse. These helpers panic instead, at the
//! caller's line. State that is replaced whole, or can be rebuilt, may recover
//! with `PoisonError::into_inner` where it is locked.

use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

#[track_caller]
#[expect(clippy::expect_used, reason = "poisoned state must not be served")]
pub fn lock<T: ?Sized>(state: &Mutex<T>) -> MutexGuard<'_, T> {
    state.lock().expect("lock is poisoned")
}

#[track_caller]
#[expect(clippy::expect_used, reason = "poisoned state must not be served")]
pub fn read<T: ?Sized>(state: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    state.read().expect("lock is poisoned")
}

#[track_caller]
#[expect(clippy::expect_used, reason = "poisoned state must not be served")]
pub fn write<T: ?Sized>(state: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    state.write().expect("lock is poisoned")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    #[test]
    fn half_updated_state_is_not_served() {
        let grants = RwLock::new(vec!["owner"]);
        let _ = catch_unwind(AssertUnwindSafe(|| {
            write(&grants).clear();
            let _held = write(&grants);
            panic!("the refill failed");
        }));
        assert!(catch_unwind(AssertUnwindSafe(|| read(&grants).len())).is_err());
        assert!(catch_unwind(AssertUnwindSafe(|| write(&grants).len())).is_err());
    }
}

use tokio::sync::watch;

/// Cooperative cancellation signal driven by OS `Ctrl+C` (`SIGINT`).
///
/// The first `Ctrl+C` notifies all cloned handles; a second `Ctrl+C`
/// force-exits the process immediately so hung I/O cannot trap the user.
#[derive(Clone, Debug)]
pub struct InterruptHandle {
    rx: watch::Receiver<bool>,
}

impl InterruptHandle {
    /// Returns `true` if an interrupt signal has already been observed.
    #[must_use]
    pub fn is_interrupted(&self) -> bool {
        *self.rx.borrow()
    }

    /// Resolves immediately once an interrupt signal is triggered (or if the signal channel closes).
    pub async fn cancelled(&mut self) {
        if *self.rx.borrow() {
            return;
        }
        while self.rx.changed().await.is_ok() {
            if *self.rx.borrow() {
                return;
            }
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn triggered(initial: bool) -> (watch::Sender<bool>, Self) {
        let (tx, rx) = watch::channel(initial);
        (tx, Self { rx })
    }
}

/// Spawns a background Tokio `ctrl_c` listener and returns an [`InterruptHandle`].
///
/// First `Ctrl+C` triggers graceful shutdown via the handle; a second `Ctrl+C`
/// terminates the process with exit code 130.
#[must_use]
pub fn initialize_interrupt_handler() -> InterruptHandle {
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        tokio::select! {
            () = tx.closed() => return,
            res = tokio::signal::ctrl_c() => {
                if res.is_err() {
                    return;
                }
                let _ = tx.send(true);
            }
        }

        tokio::select! {
            () = tx.closed() => {}
            res = tokio::signal::ctrl_c() => {
                if res.is_ok() {
                    std::process::exit(130);
                }
            }
        }
    });
    InterruptHandle { rx }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_interrupt_handle_wakes_on_trigger_and_reports_state() {
        let (tx, handle) = InterruptHandle::triggered(false);
        assert!(!handle.is_interrupted());

        let mut waiter = handle.clone();
        let wait_task = tokio::spawn(async move {
            waiter.cancelled().await;
            waiter.is_interrupted()
        });

        tokio::task::yield_now().await;
        tx.send(true).unwrap();

        assert!(handle.is_interrupted());
        assert!(wait_task.await.unwrap());
    }
}

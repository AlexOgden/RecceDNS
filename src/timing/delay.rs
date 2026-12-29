use rand::RngExt;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone)]
enum DelayKind {
    Fixed(u64),
    Range(u64, u64),
    Adaptive(Arc<AdaptiveDelayState>),
}

#[derive(Debug, Clone)]
pub struct Delay(DelayKind);

#[repr(align(64))]
#[derive(Debug)]
struct CachePadded<T>(T);

#[derive(Debug)]
struct AdaptiveDelayState {
    min_delay: u64,
    max_delay: u64,
    current_delay: CachePadded<AtomicU64>,
    window_state: CachePadded<AtomicU64>,
}

impl AdaptiveDelayState {
    const WINDOW_SIZE: u32 = 20;

    const fn new(min_delay: u64, max_delay: u64) -> Self {
        let (min_delay, max_delay) = if min_delay <= max_delay {
            (min_delay, max_delay)
        } else {
            (max_delay, min_delay)
        };
        Self {
            min_delay,
            max_delay,
            current_delay: CachePadded(AtomicU64::new(min_delay)),
            window_state: CachePadded(AtomicU64::new(0)),
        }
    }

    fn record_window_sample(&self, success: bool) -> Option<(u32, u32)> {
        let inc = (1u64 << 32) | u64::from(success);
        let prev = self.window_state.0.fetch_add(inc, Ordering::Relaxed);
        let new_total = u32::try_from(prev.wrapping_add(inc) >> 32).unwrap_or(u32::MAX);

        if new_total < Self::WINDOW_SIZE {
            return None;
        }

        // Only the thread winning the drain CAS acts on the completed window.
        let mut cur = self.window_state.0.load(Ordering::Relaxed);
        loop {
            let total = u32::try_from(cur >> 32).unwrap_or(u32::MAX);
            if total < Self::WINDOW_SIZE {
                return None;
            }
            match self.window_state.0.compare_exchange_weak(
                cur,
                0,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    let successes = u32::try_from(cur & 0xFFFF_FFFF).unwrap_or(0);
                    return Some((successes, total));
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Reports a successful query and adjusts delay downward
    pub fn report_success(&self) {
        if let Some((successes, total)) = self.record_window_sample(true)
            && u64::from(successes) * 5 > u64::from(total) * 4
        {
            let _ =
                self.current_delay
                    .0
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                        let reduced = u64::try_from((u128::from(current) * 85) / 100)
                            .unwrap_or(self.max_delay);
                        Some(reduced.max(self.min_delay))
                    });
        }
    }

    /// Reports a failed query and adjusts delay upward
    pub fn report_failure(&self) {
        let _ = self.record_window_sample(false);
        let _ = self
            .current_delay
            .0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                let increased = if current <= 1 {
                    current.saturating_add(5)
                } else {
                    u64::try_from((u128::from(current) * 115).div_ceil(100))
                        .unwrap_or(self.max_delay)
                };
                Some(increased.min(self.max_delay))
            });
    }
}

impl Delay {
    #[must_use]
    pub const fn fixed(ms: u64) -> Self {
        Self(DelayKind::Fixed(ms))
    }

    #[must_use]
    pub const fn range(min: u64, max: u64) -> Self {
        let (lo, hi) = if min <= max { (min, max) } else { (max, min) };
        Self(DelayKind::Range(lo, hi))
    }

    /// Create a new adaptive delay with the given millisecond bounds.
    #[must_use]
    pub fn adaptive(min_ms: u64, max_ms: u64) -> Self {
        Self(DelayKind::Adaptive(Arc::new(AdaptiveDelayState::new(
            min_ms, max_ms,
        ))))
    }

    #[must_use]
    pub fn get_delay(&self) -> u64 {
        match &self.0 {
            DelayKind::Fixed(value) => *value,
            DelayKind::Range(min, max) if min == max => *min,
            DelayKind::Range(min, max) => {
                let mut rng = rand::rng();
                rng.random_range(*min..=*max)
            }
            DelayKind::Adaptive(state) => state.current_delay.0.load(Ordering::Relaxed),
        }
    }

    /// Report the success status of a query to adjust adaptive delay
    pub fn report_query_result(&self, success: bool) {
        if let DelayKind::Adaptive(state) = &self.0 {
            if success {
                state.report_success();
            } else {
                state.report_failure();
            }
        }
    }
}

impl FromStr for Delay {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == "A" {
            return Ok(Self::adaptive(10, 500));
        }

        if let Some(range) = s.strip_prefix("A:") {
            let Some((min, max)) = range.split_once('-') else {
                return Err("Invalid adaptive format. Use 'A' or 'A:min-max'".into());
            };
            let min = min
                .parse::<u64>()
                .map_err(|_| "Invalid min in adaptive range")?;
            let max = max
                .parse::<u64>()
                .map_err(|_| "Invalid max in adaptive range")?;
            if min > max {
                return Err("Invalid adaptive range: min is greater than max".into());
            }
            return Ok(Self::adaptive(min, max));
        }

        if s.starts_with('A') {
            return Err("Invalid adaptive format. Use 'A' or 'A:min-max'".into());
        }

        if let Some((min, max)) = s.split_once('-') {
            let min = min.parse::<u64>().map_err(|_| "Invalid number in range")?;
            let max = max.parse::<u64>().map_err(|_| "Invalid number in range")?;
            if min > max {
                return Err("Invalid range: min is greater than max".into());
            }
            Ok(Self::range(min, max))
        } else {
            let value = s
                .parse::<u64>()
                .map_err(|_| "Invalid number for fixed delay")?;
            Ok(Self::fixed(value))
        }
    }
}

impl fmt::Display for Delay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            DelayKind::Fixed(value) => write!(f, "Fixed [{value}ms]"),
            DelayKind::Range(min, max) => write!(f, "Range [{min}-{max}ms]"),
            DelayKind::Adaptive(state) => {
                write!(f, "Adaptive [{}-{}ms]", state.min_delay, state.max_delay)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_delay_from_str_valid() {
        assert!(matches!(
            Delay::from_str("50").map(|d| d.0),
            Ok(DelayKind::Fixed(50))
        ));
        assert!(matches!(
            Delay::from_str("10-100").map(|d| d.0),
            Ok(DelayKind::Range(10, 100))
        ));
        match Delay::from_str("A").unwrap().0 {
            DelayKind::Adaptive(state) => {
                assert_eq!(state.min_delay, 10);
                assert_eq!(state.max_delay, 500);
            }
            _ => panic!("Expected Adaptive delay"),
        }
        match Delay::from_str("A:5-250").unwrap().0 {
            DelayKind::Adaptive(state) => {
                assert_eq!(state.min_delay, 5);
                assert_eq!(state.max_delay, 250);
            }
            _ => panic!("Expected Adaptive delay"),
        }
    }

    #[test]
    fn test_delay_range_constructors() {
        let normalized = Delay::range(500, 100);
        assert!(matches!(normalized.0, DelayKind::Range(100, 500)));
        let d = normalized.get_delay();
        assert!((100..=500).contains(&d));

        let equal = Delay::range(50, 50);
        assert_eq!(equal.get_delay(), 50);

        let fixed = Delay::fixed(42);
        assert_eq!(fixed.get_delay(), 42);
    }

    #[test]
    fn test_delay_from_str_rejects_invalid() {
        for invalid in [
            "Afoo",
            "A:",
            "A:10",
            "A:200-10",
            "A:10-200:300",
            "200-10",
            "abc",
        ] {
            assert!(
                Delay::from_str(invalid).is_err(),
                "Expected '{invalid}' to be rejected"
            );
        }
    }

    #[test]
    fn test_adaptive_delay_windowed_recovery() {
        let delay = Delay::adaptive(10, 500);
        for _ in 0..100 {
            delay.report_query_result(false);
        }
        assert_eq!(delay.get_delay(), 500);

        // 10 clean windows of 20 queries should decay delay toward min_delay
        for _ in 0..200 {
            delay.report_query_result(true);
        }
        let recovered = delay.get_delay();
        assert!(
            (10..150).contains(&recovered),
            "Expected recovered delay < 150ms, got {recovered}ms"
        );
    }

    #[test]
    fn test_adaptive_delay_concurrent_bounds() {
        use std::thread;

        let delay = Delay::adaptive(10, 200);
        let mut handles = Vec::new();

        for i in 0..8 {
            let d = delay.clone();
            handles.push(thread::spawn(move || {
                for j in 0..250 {
                    d.report_query_result((i + j) % 2 == 0);
                    let cur = d.get_delay();
                    assert!((10..=200).contains(&cur), "Delay out of bounds: {cur}");
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }
    }

    #[test]
    fn test_adaptive_delay_large_values_no_overflow_inversion() {
        let near_max = u64::MAX - 10;
        let delay = Delay::adaptive(near_max / 2, near_max);
        let DelayKind::Adaptive(state) = &delay.0 else {
            panic!("Expected Adaptive delay");
        };
        state.current_delay.0.store(near_max - 1, Ordering::Relaxed);
        delay.report_query_result(false);
        assert_eq!(delay.get_delay(), near_max);

        for _ in 0..AdaptiveDelayState::WINDOW_SIZE {
            delay.report_query_result(true);
        }
        assert!(delay.get_delay() < near_max);
        assert!(delay.get_delay() >= near_max / 2);
    }

    #[test]
    fn test_adaptive_delay_swaps_inverted_bounds() {
        let delay = Delay::adaptive(200, 10);
        let DelayKind::Adaptive(state) = &delay.0 else {
            panic!("Expected Adaptive delay");
        };
        assert_eq!(state.min_delay, 10);
        assert_eq!(state.max_delay, 200);
        assert_eq!(delay.get_delay(), 10);
    }

    #[test]
    fn test_adaptive_delay_concurrent_successes_decay_to_min() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let delay = Delay::adaptive(10, 500);
        let DelayKind::Adaptive(state) = &delay.0 else {
            panic!("Expected Adaptive delay");
        };
        state.current_delay.0.store(500, Ordering::Relaxed);

        let workers = 8;
        let samples_per_worker = 100;
        let barrier = Arc::new(Barrier::new(workers));
        let mut handles = Vec::with_capacity(workers);

        for _ in 0..workers {
            let d = delay.clone();
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                for _ in 0..samples_per_worker {
                    d.report_query_result(true);
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        assert!(
            delay.get_delay() < 100,
            "Concurrent successes must drain windows and decay delay, got {}",
            delay.get_delay()
        );
    }
}

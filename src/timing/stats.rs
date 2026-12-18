use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct QueryTimer {
    enabled: bool,
    total_time: Duration,
    count: u64,
    start_time: Option<Instant>,
}

impl QueryTimer {
    #[must_use]
    pub const fn new(enabled: bool) -> Self {
        Self {
            enabled,
            total_time: Duration::ZERO,
            count: 0,
            start_time: None,
        }
    }

    pub fn start(&mut self) {
        if self.enabled {
            self.start_time = Some(Instant::now());
        }
    }

    pub fn stop(&mut self) {
        if let (true, Some(start)) = (self.enabled, self.start_time.take()) {
            self.total_time = self.total_time.saturating_add(start.elapsed());
            self.count = self.count.saturating_add(1);
        }
    }

    #[must_use]
    pub fn average(&self) -> Option<Duration> {
        if self.enabled && self.count > 0 {
            let avg_nanos = self.total_time.as_nanos() / u128::from(self.count);
            Some(Duration::from_nanos(
                u64::try_from(avg_nanos).unwrap_or(u64::MAX),
            ))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_query_timer_preserves_sub_millisecond_precision() {
        let mut timer = QueryTimer::new(true);
        assert_eq!(timer.average(), None);

        timer.total_time = Duration::from_micros(500);
        timer.count = 2;
        assert_eq!(timer.average(), Some(Duration::from_micros(250)));

        let disabled = QueryTimer::new(false);
        assert_eq!(disabled.average(), None);
    }
}

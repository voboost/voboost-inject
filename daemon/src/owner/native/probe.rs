//! Bounded cadence of passive diagnostic probes. Every method takes the caller's
//! monotonic `now`, so a regression can drive a long event stream without sleeping.
use std::time::{Duration, Instant};

/// Admission state of one diagnostic stream in one owner process.
#[derive(Debug, Default)]
pub(crate) struct Cadence<K> {
    key: Option<K>,
    next_at: Option<Instant>,
    emitted: usize,
}

impl<K: PartialEq> Cadence<K> {
    /// Records only what differs from the last recorded key, never sooner than
    /// `interval` after it, and at most `budget` records in this process. A key
    /// seen inside the interval stays unrecorded and is compared again next time.
    pub(crate) fn on_change(
        &mut self,
        now: Instant,
        key: K,
        interval: Duration,
        budget: usize,
    ) -> bool {
        if self.key.as_ref() == Some(&key)
            || self.next_at.is_some_and(|at| now < at)
            || self.emitted >= budget
        {
            return false;
        }
        self.key = Some(key);
        self.next_at = Some(now + interval);
        self.emitted = self.emitted.saturating_add(1);
        true
    }
}

impl Cadence<()> {
    /// The first `burst` records pass at once; later ones at most once per `interval`.
    pub(crate) fn burst(&mut self, now: Instant, burst: usize, interval: Duration) -> bool {
        if self.emitted >= burst && self.next_at.is_some_and(|at| now < at) {
            return false;
        }
        self.next_at = Some(now + interval);
        self.emitted = self.emitted.saturating_add(1);
        true
    }
}

#[cfg(test)]
impl<K> Cadence<K> {
    pub(crate) fn emitted(&self) -> usize {
        self.emitted
    }

    /// Emulates the passage of the interval without sleeping.
    pub(crate) fn elapsed(&mut self) {
        self.next_at = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);
    const UNBOUNDED: usize = usize::MAX;

    fn admitted(events: usize, step: Duration, mut admit: impl FnMut(Instant) -> bool) -> usize {
        let start = Instant::now();
        (0..events)
            .filter(|index| admit(start + step * (*index as u32)))
            .count()
    }

    #[test]
    fn a_steady_event_stream_never_exceeds_one_record_per_interval() {
        // One thousand frames in ten seconds; the first passes, then one per second.
        let mut steady = Cadence::<()>::default();
        assert_eq!(
            admitted(1000, Duration::from_millis(10), |now| steady
                .burst(now, 1, SECOND)),
            10
        );
        // A stream without any burst allowance stays at one record per second.
        let mut rare = Cadence::<()>::default();
        assert_eq!(
            admitted(100_000, Duration::from_millis(1), |now| rare
                .burst(now, 0, SECOND)),
            100
        );
    }

    #[test]
    fn a_burst_passes_at_once_then_waits_for_its_interval() {
        // Three refusals at once, then one per five seconds across a hundred seconds.
        let mut rejected = Cadence::<()>::default();
        assert_eq!(
            admitted(1000, Duration::from_millis(100), |now| rejected.burst(
                now,
                3,
                5 * SECOND
            )),
            3 + 19
        );
        // A stream shorter than its burst never reaches the interval.
        let mut short = Cadence::<()>::default();
        assert_eq!(admitted(2, SECOND, |now| short.burst(now, 3, SECOND)), 2);
    }

    #[test]
    fn a_changed_key_is_spaced_and_only_the_recorded_key_counts_as_known() {
        // A persistent identical refusal is one record, whatever the scan rate.
        let mut failures = Cadence::default();
        assert_eq!(
            admitted(100_000, Duration::from_millis(1), |now| failures.on_change(
                now,
                ("proc inventory", Some(13)),
                5 * SECOND,
                UNBOUNDED
            )),
            1
        );
        // Two refusals alternating every 100 ms stay near one record per five
        // seconds across ten thousand seconds, far below the event count.
        let mut alternating = Cadence::default();
        let mut key = 0;
        let recorded = admitted(100_000, Duration::from_millis(100), |now| {
            key ^= 1;
            alternating.on_change(
                now,
                (
                    if key == 0 {
                        "proc inventory"
                    } else {
                        "process label"
                    },
                    Some(13),
                ),
                5 * SECOND,
                UNBOUNDED,
            )
        });
        assert!((1900..=2000).contains(&recorded), "{recorded} records");
        let start = Instant::now();
        let mut failures = Cadence::default();
        assert!(failures.on_change(start, ("proc inventory", Some(13)), 5 * SECOND, UNBOUNDED));
        // A different refusal is a new fact, yet never inside the interval.
        assert!(!failures.on_change(
            start + Duration::from_millis(100),
            ("process label", Some(13)),
            5 * SECOND,
            UNBOUNDED
        ));
        assert!(!failures.on_change(
            start + Duration::from_millis(200),
            ("proc inventory", Some(13)),
            5 * SECOND,
            UNBOUNDED
        ));
        assert!(failures.on_change(
            start + 5 * SECOND,
            ("process label", Some(13)),
            5 * SECOND,
            UNBOUNDED
        ));
        // The recorded refusal is not repeated; a new errno is a new fact.
        assert!(!failures.on_change(
            start + 6 * SECOND,
            ("process label", Some(13)),
            5 * SECOND,
            UNBOUNDED
        ));
        assert!(failures.on_change(
            start + 10 * SECOND,
            ("process label", Some(61)),
            5 * SECOND,
            UNBOUNDED
        ));
    }

    #[test]
    fn a_changed_set_is_spaced_capped_and_rechecked_after_the_interval() {
        // Twenty thousand distinct values in a thousand seconds: forty records at most.
        let mut settings = Cadence::default();
        let mut value = 0;
        assert_eq!(
            admitted(20_000, Duration::from_millis(50), |now| {
                value += 1;
                settings.on_change(now, value, SECOND, 40)
            }),
            40
        );
        // The budget is exhausted even for a value nobody has recorded.
        assert!(!settings.on_change(Instant::now() + 4000 * SECOND, 1_000_000, SECOND, 40));

        // A value seen inside the interval is not recorded and is compared again.
        let start = Instant::now();
        let mut settings = Cadence::default();
        assert!(settings.on_change(start, 1, SECOND, 40));
        assert!(!settings.on_change(start + Duration::from_millis(100), 2, SECOND, 40));
        assert!(!settings.on_change(start + Duration::from_millis(200), 2, SECOND, 40));
        assert!(settings.on_change(start + SECOND, 2, SECOND, 40));
        // The last recorded value is not repeated after the interval.
        assert!(!settings.on_change(start + 2 * SECOND, 2, SECOND, 40));
    }
}

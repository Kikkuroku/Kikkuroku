use kc_model::authz::{Interval, TimeWindow};

use super::Policy;
use crate::decision::Decision;
use crate::identity::Identity;

/// Permits requests inside the window, in UTC.
#[derive(Debug)]
pub(super) struct TimeRule(TimeWindow);

impl TimeRule {
    pub(super) const fn new(window: TimeWindow) -> Self {
        Self(window)
    }
}

fn within<T: PartialOrd>(interval: Option<&Interval<T>>, value: &T) -> bool {
    interval.is_none_or(|interval| interval.contains(value))
}

impl Policy for TimeRule {
    fn decide(&self, identity: &Identity) -> Decision {
        let at = identity.at();
        let (date, time) = (at.date(), at.time());
        let window = &self.0;
        Decision::of(
            window.not_before.is_none_or(|start| start <= at)
                && window.not_on_or_after.is_none_or(|end| at < end)
                && within(window.years.as_ref(), &date.year())
                && within(window.months.as_ref(), &u32::from(u8::from(date.month())))
                && within(window.days_of_month.as_ref(), &u32::from(date.day()))
                && within(window.hours.as_ref(), &u32::from(time.hour()))
                && within(window.minutes.as_ref(), &u32::from(time.minute())),
        )
    }
}

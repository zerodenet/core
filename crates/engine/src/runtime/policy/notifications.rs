//! Notifications retained until the caller releases its publication guards.
use std::task::Waker;

#[derive(Default)]
#[must_use = "release publication guards, then call notify"]
pub struct UrlTestNotifications {
    waiters: Vec<Waker>,
    activity: Vec<tokio::sync::watch::Sender<()>>,
    health_changes: Vec<(String, String, String)>,
}

#[cfg(test)]
mod tests;

impl UrlTestNotifications {
    pub(super) fn selection(&mut self, waiters: Vec<Waker>) {
        self.waiters.extend(waiters);
    }

    pub(super) fn activity(&mut self, activity: Option<tokio::sync::watch::Sender<()>>) {
        self.activity.extend(activity);
    }

    pub(super) fn health_change(&mut self, group: &str, previous: &str, selected: &str) {
        self.health_changes
            .push((group.to_owned(), previous.to_owned(), selected.to_owned()));
    }

    /// State and events are already published. Callbacks may synchronously
    /// reenter network/configuration control, so no publication guard may remain.
    pub fn notify(self) {
        for waiter in self.waiters {
            waiter.wake();
        }
        for activity in self.activity {
            activity.send_replace(());
        }
        for (group, previous, selected) in self.health_changes {
            tracing::info!(
                group_tag = group,
                previous,
                selected,
                selection_reason = "current_unhealthy",
                "urltest outbound health changed selected target"
            );
        }
    }
}

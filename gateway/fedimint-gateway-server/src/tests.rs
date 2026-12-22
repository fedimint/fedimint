use std::time::Duration;

use fedimint_core::time::UnixTimestamp;

use super::backup_is_due;

#[test]
fn test_backup_due_near_epoch() {
    let now = UnixTimestamp::from_duration_since_epoch(Duration::from_hours(1));
    let last_backup = UnixTimestamp::from_duration_since_epoch(Duration::from_mins(30));

    assert!(backup_is_due(now, None));
    assert!(!backup_is_due(now, Some(last_backup)));
}

#[test]
fn test_backup_due_after_interval() {
    let last_backup = UnixTimestamp::UNIX_EPOCH;
    let interval = Duration::from_hours(24);
    let threshold = last_backup.saturating_add(interval);

    assert!(!backup_is_due(last_backup, Some(threshold)));
    assert!(!backup_is_due(threshold, Some(last_backup)));
    assert!(backup_is_due(
        threshold.saturating_add(Duration::from_nanos(1)),
        Some(last_backup)
    ));
}

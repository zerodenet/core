use super::*;

#[test]
fn disk_index_keeps_exact_identity_order_and_removes_empty_sink_labels() {
    let mut index = PendingIndex::new(Path::new("test-journal")).unwrap();
    index.begin_batch().unwrap();
    // No delimiter concatenation or identity hashes: arbitrary UTF-8 keys
    // and the same event ID assigned to two sinks remain distinct.
    for (sink, event, offset) in [("a\0b", "c", 1), ("a", "b\0c", 2), ("另一个", "c", 3)] {
        index.insert(sink, event, offset).unwrap();
    }
    index.insert("a\0b", "c", 4).unwrap();
    index.remove("a", "b\0c").unwrap();
    index.remove("a", "b\0c").unwrap();
    index.finish_batch().unwrap();
    assert_eq!(index.len(), 2);
    assert!(!index.counts().unwrap().contains_key("a"));
    let mut offsets = Vec::new();
    index
        .visit(|offset, key| {
            offsets.push((offset, key));
            Ok(true)
        })
        .unwrap();
    assert_eq!(
        offsets,
        [
            (3, ("另一个".into(), "c".into())),
            (4, ("a\0b".into(), "c".into()))
        ]
    );
    assert!(matches!(
        index.insert("overflow", "offset", u64::MAX),
        Err(ConnectorError::OutboxIndex { .. })
    ));
    assert_eq!(index.len(), 2);
    // An unexpected duplicate offset is an index failure, never permission
    // to replace a different unconfirmed identity.
    assert!(matches!(
        index.insert("different", "identity", 3),
        Err(ConnectorError::OutboxIndex { .. })
    ));
    assert_eq!(index.len(), 2);
}

#[test]
fn disk_index_spills_pages_uses_offset_index_and_explicitly_closes_original() {
    let mut index = PendingIndex::new(Path::new("test-journal")).unwrap();
    let scratch = index
        .db
        .lock()
        .unwrap()
        .scratch
        .as_ref()
        .unwrap()
        .path()
        .to_owned();
    let cache: i64 = index
        .db
        .lock()
        .unwrap()
        .connection
        .as_ref()
        .unwrap()
        .query_row("PRAGMA cache_size", [], |r| r.get(0))
        .unwrap();
    assert_eq!(cache, -256);
    index.begin_batch().unwrap();
    for id in 0..10000 {
        index
            .insert(&format!("sink-{id:08}"), &format!("{id:08}"), id)
            .unwrap();
    }
    index.finish_batch().unwrap();
    assert!(
        std::fs::metadata(scratch.join("index.sqlite"))
            .unwrap()
            .len()
            > 256 * 1024
    );
    assert_eq!(
        index.counts_for(["sink-00000001", "absent"]).unwrap(),
        BTreeMap::from([("sink-00000001".into(), 1)])
    );
    let plan: String = index
        .db
        .lock()
        .unwrap()
        .connection
        .as_ref()
        .unwrap()
        .query_row(
            "EXPLAIN QUERY PLAN SELECT offset,sink,event FROM pending ORDER BY offset",
            [],
            |r| r.get(3),
        )
        .unwrap();
    assert!(plan.contains("pending_offset"), "{plan}");
    let oldest_plan: String = index
        .db
        .lock()
        .unwrap()
        .connection
        .as_ref()
        .unwrap()
        .query_row(
            "EXPLAIN QUERY PLAN SELECT MIN(occurred_at) FROM pending WHERE sink=?1",
            ["sink-00000001"],
            |r| r.get(3),
        )
        .unwrap();
    assert!(
        oldest_plan.contains("pending_sink_occurred"),
        "{oldest_plan}"
    );
    let resources = index.resources.clone();
    drop(index); // view retirement only
    resources.close().unwrap(); // real SQLite Connection.close first
    assert!(!scratch.exists());
}

#[test]
fn disk_index_tracks_oldest_occurred_at_per_sink_and_preserves_original_on_retry_update() {
    let mut index = PendingIndex::new(Path::new("test-oldest")).unwrap();
    index.insert_with_timestamp("s1", "e2", 20, 2_000).unwrap();
    index.insert_with_timestamp("s1", "e1", 10, 1_000).unwrap();
    index.insert_with_timestamp("s2", "e3", 30, 5_000).unwrap();
    // Retry PUT updates offset only and must preserve the original event timestamp.
    index.insert_with_timestamp("s1", "e1", 40, 9_999).unwrap();

    assert_eq!(
        index.oldest_timestamps_for(["s1", "s2", "empty"]).unwrap(),
        BTreeMap::from([("s1".into(), 1_000), ("s2".into(), 5_000)])
    );

    index.remove("s1", "e1").unwrap();
    assert_eq!(
        index.oldest_timestamps_for(["s1", "s2"]).unwrap(),
        BTreeMap::from([("s1".into(), 2_000), ("s2".into(), 5_000)])
    );

    index.remove("s1", "e2").unwrap();
    assert_eq!(
        index.oldest_timestamps_for(["s1", "s2"]).unwrap(),
        BTreeMap::from([("s2".into(), 5_000)])
    );
}

use super::Tail;

const GOAWAY: [u8; 17] = [0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const CANCEL: [u8; 13] = [0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 8];

#[test]
fn both_control_orders_survive_every_write_split_but_not_a_partial_final_frame() {
    for (first, second) in [(&GOAWAY[..], &CANCEL[..]), (&CANCEL[..], &GOAWAY[..])] {
        let bytes = [first, second].concat();
        for split in 0..=bytes.len() {
            let mut tail = Tail::default();
            assert!(!tail.empty_after_flush());
            tail.flushed();
            assert!(tail.empty_after_flush());
            tail.accepted(&bytes[..split], true);
            assert_eq!(
                tail.closing_only(),
                split == bytes.len() || (split == first.len() && first == GOAWAY)
            );
            tail.accepted(&bytes[split..], true);
            assert!(tail.closing_only());
            assert!(!tail.empty_after_flush());
        }
    }
}

#[test]
fn invalid_control_epochs_need_a_new_real_flush() {
    let mut length = GOAWAY;
    length[2] = 9;
    let mut unknown = GOAWAY;
    unknown[3] = 0xee;
    for frame in [length, unknown, GOAWAY] {
        let mut tail = Tail::default();
        tail.flushed();
        tail.accepted(&frame, true);
        tail.accepted(&GOAWAY, true);
        assert!(!tail.closing_only());
        assert!(!tail.empty_after_flush());
        tail.flushed();
        assert!(tail.empty_after_flush());
    }
}

#[test]
fn only_complete_close_frames_after_a_real_flush_prove_a_control_tail() {
    let mut tail = Tail::default();
    tail.accepted(&GOAWAY, true);
    assert!(!tail.closing_only(), "no preceding successful flush");

    tail.flushed();
    // A pending flush can include an implicit reset from returning a response
    // body, followed by the connection's GOAWAY in a later write.
    tail.accepted(&CANCEL, false);
    assert!(
        !tail.closing_only(),
        "a reset on its own is not a close tail"
    );
    for byte in GOAWAY {
        assert!(!tail.closing_only(), "incomplete GOAWAY");
        tail.accepted(&[byte], true);
    }
    assert!(tail.closing_only());
    tail.flushed();
    assert!(
        !tail.closing_only(),
        "a successful flush consumes the evidence"
    );

    tail.accepted(&GOAWAY[..1], false);
    tail.accepted(&GOAWAY[1..], true);
    assert!(
        !tail.closing_only(),
        "GOAWAY began before this driver's return"
    );
}

#[test]
fn a_later_goaway_does_not_reclassify_an_unflushed_business_or_error_frame() {
    let mut data = CANCEL;
    data[3] = 0;
    let mut headers = CANCEL;
    headers[3] = 1;
    let mut error_reset = CANCEL;
    error_reset[12] = 2;
    for frame in [data, headers, error_reset] {
        let mut tail = Tail::default();
        tail.flushed();
        tail.accepted(&frame, true);
        tail.accepted(&GOAWAY, true);
        assert!(!tail.closing_only());
    }
    let mut error_goaway = GOAWAY;
    error_goaway[16] = 2;
    let mut tail = Tail::default();
    tail.flushed();
    tail.accepted(&error_goaway, true);
    assert!(!tail.closing_only());
}

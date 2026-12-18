//! The relay's allocator setting. It holds for the whole process, so this
//! test has one of its own.
#![cfg(all(target_os = "linux", target_env = "gnu"))]

/// The bytes of small blocks given back and not yet joined with their
/// neighbours, after 100,000 were.
fn left_for_later() -> usize {
    let blocks: Vec<Box<[u8; 24]>> = (0..100_000).map(|_| Box::new([1; 24])).collect();
    // Keeps its large list until the end: giving that back joins them all.
    let mut blocks = std::mem::ManuallyDrop::new(blocks);
    blocks.clear();
    // SAFETY: the call only reads the allocator's counts.
    unsafe { libc::mallinfo2() }.fsmblks
}

/// Small blocks given back are joined at once, not all together at some
/// later call, for which voice on that thread would wait.
#[test]
fn small_blocks_given_back_are_not_left_for_later() {
    assert!(left_for_later() > 1_000_000, "nothing to turn off");
    moqt_relay::join_free_blocks_at_once();
    assert_eq!(left_for_later(), 0);
}

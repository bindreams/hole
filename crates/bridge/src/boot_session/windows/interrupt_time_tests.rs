use super::*;

/// The computer does not sleep while a test runs, and the clocks it is read from go on meanwhile.
#[skuld::test]
fn the_time_asleep_stands_still_while_the_computer_runs() {
    let (asleep, from) = (time_asleep(), unbiased());
    let mut ticks = 0;
    let mut last = from;
    while ticks < 20 {
        assert_eq!(time_asleep(), asleep);
        let now = unbiased();
        ticks += u32::from(now != last);
        last = now;
    }
}

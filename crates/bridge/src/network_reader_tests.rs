use super::*;

impl<R: Routing> NetworkReader<R> {
    /// Whether somebody waits for a read.
    pub(crate) fn is_waited_for(&self) -> bool {
        self.reads.is_waited_for()
    }

    /// [`Measurements::is_under_way`]
    pub(crate) fn is_under_way(&self) -> bool {
        self.reads.is_under_way()
    }

    /// [`Measurements::ended`]
    pub(crate) async fn ended(&self) {
        self.reads.ended().await;
    }

    /// [`Measurements::keep_a_paused_clock`]
    pub(crate) async fn keep_a_paused_clock(&self) {
        self.reads.keep_a_paused_clock().await;
    }
}

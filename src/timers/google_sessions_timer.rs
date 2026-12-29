use rust_extensions::{MyTimerTick, RepeatTimerIteration};

use crate::app::APP_CTX;

/// Takes away the sessions of the sign-ins with Google which let nobody in any more, and writes
/// down when the others were used last.
pub struct GoogleSessionsTimer;

#[async_trait::async_trait]
impl MyTimerTick for GoogleSessionsTimer {
    async fn tick(&self) -> RepeatTimerIteration {
        APP_CTX.secure.clean_up_google_sessions().await;

        RepeatTimerIteration::WithInterval
    }
}

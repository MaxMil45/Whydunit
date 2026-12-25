//! Shows that a long step is still going, and for how long. There is no percentage, because
//! how many experiments are needed is not known until they are done.

use std::{
    collections::BTreeSet,
    io::{IsTerminal, Write},
    sync::{Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

/// A terminal line is redrawn in place. A log keeps every line, so it gets few.
const TERMINAL_EVERY: Duration = Duration::from_secs(1);
const LOG_EVERY: Duration = Duration::from_secs(300);

pub struct Progress {
    began: Instant,
    terminal: bool,
    state: Mutex<State>,
}

struct State {
    out: Box<dyn Write + Send>,
    stage: &'static str,
    seen: BTreeSet<&'static str>,
    experiments: usize,
    /// How much of the terminal line is in use.
    width: usize,
}

impl State {
    /// Progress is only a courtesy, so failing to show it must not stop the work.
    fn write(&mut self, text: &str) {
        let _ = self.out.write_all(text.as_bytes()).and_then(|()| self.out.flush());
    }

    fn line(&self, time: Duration) -> String {
        let count = if self.experiments == 0 { String::new() } else { format!(", {}", counted(self.experiments)) };
        format!("{}{count}, {}", self.stage, elapsed(time))
    }

    fn redraw(&mut self, time: Duration) {
        let line = self.line(time);
        self.write(&format!("\r{line:<width$}", width = self.width));
        self.width = line.len();
    }
}

impl Progress {
    pub fn new(stage: &'static str) -> Self {
        Self::to(Box::new(std::io::stderr()), std::io::stderr().is_terminal(), stage)
    }

    fn to(out: Box<dyn Write + Send>, terminal: bool, stage: &'static str) -> Self {
        let state = State { out, stage, seen: BTreeSet::new(), experiments: 0, width: 0 };
        let progress = Self { began: Instant::now(), terminal, state: Mutex::new(state) };
        progress.stage(stage);
        progress
    }

    pub fn stage(&self, stage: &'static str) {
        let mut state = self.state.lock().unwrap();
        state.stage = stage;
        // Stages alternate, and a log that said so every time would be hard to read.
        if state.seen.insert(stage) && !self.terminal {
            state.write(&format!("{stage}...\n"));
        }
    }

    /// Counts one finished experiment.
    pub fn count(&self) {
        let mut state = self.state.lock().unwrap();
        state.experiments += 1;
        if self.terminal {
            state.redraw(self.began.elapsed());
        }
    }

    /// Prints a line of its own.
    pub fn say(&self, line: &str) {
        let mut state = self.state.lock().unwrap();
        let clear = if state.width == 0 { String::new() } else { format!("\r{}\r", " ".repeat(state.width)) };
        state.width = 0;
        state.write(&format!("{clear}{line}\n"));
    }

    /// Does the work while showing how long it has taken.
    pub fn during<T>(&self, work: impl FnOnce() -> T) -> T {
        let every = if self.terminal { TERMINAL_EVERY } else { LOG_EVERY };
        let result = thread::scope(|scope| {
            // Dropping the sender ends the thread, even if the work panics.
            let (_working, done) = mpsc::channel::<()>();
            scope.spawn(move || {
                while done.recv_timeout(every) == Err(mpsc::RecvTimeoutError::Timeout) {
                    self.show(self.began.elapsed());
                }
            });
            work()
        });
        self.finish(self.began.elapsed());
        result
    }

    fn show(&self, time: Duration) {
        let mut state = self.state.lock().unwrap();
        if self.terminal {
            state.redraw(time);
        } else {
            let line = state.line(time);
            state.write(&format!("Still going: {line}\n"));
        }
    }

    fn finish(&self, time: Duration) {
        let mut state = self.state.lock().unwrap();
        if self.terminal {
            state.redraw(time);
            state.write("\n");
            state.width = 0;
        } else if state.experiments > 0 {
            let line = format!("{} in {}\n", counted(state.experiments), elapsed(time));
            state.write(&line);
        }
    }
}

fn counted(experiments: usize) -> String {
    format!("{experiments} {}", if experiments == 1 { "experiment" } else { "experiments" })
}

fn elapsed(time: Duration) -> String {
    let seconds = time.as_secs();
    let (hours, minutes, rest) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    match (hours, minutes) {
        (0, 0) => format!("{rest}s"),
        (0, _) => format!("{minutes}m {rest:02}s"),
        _ => format!("{hours}h {minutes:02}m {rest:02}s"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[derive(Clone, Default)]
    struct Page(Arc<Mutex<Vec<u8>>>);

    impl Write for Page {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Page {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    fn progress(terminal: bool) -> (Page, Progress) {
        let page = Page::default();
        (page.clone(), Progress::to(Box::new(page), terminal, "Downloading packages"))
    }

    #[test]
    fn times_read_plainly() {
        for (seconds, text) in [(0, "0s"), (59, "59s"), (60, "1m 00s"), (754, "12m 34s"), (3725, "1h 02m 05s")] {
            assert_eq!(elapsed(Duration::from_secs(seconds)), text);
        }
    }

    #[test]
    fn a_log_says_each_stage_once_and_then_only_now_and_then() {
        let (page, progress) = progress(false);
        progress.stage("Looking for causes");
        progress.count();
        progress.stage("Confirming causes");
        progress.stage("Looking for causes");
        progress.show(Duration::from_secs(300));
        progress.say("Downloading https://x.test/a");
        progress.finish(Duration::from_secs(301));
        assert_eq!(
            page.text(),
            "Downloading packages...\nLooking for causes...\nConfirming causes...\n\
             Still going: Looking for causes, 1 experiment, 5m 00s\nDownloading https://x.test/a\n1 experiment in 5m 01s\n"
        );
    }

    #[test]
    fn a_terminal_keeps_one_line_up_to_date() {
        let (page, progress) = progress(true);
        progress.show(Duration::from_secs(61));
        progress.stage("Short");
        progress.show(Duration::from_secs(62));
        progress.say("A line");
        progress.show(Duration::from_secs(63));
        progress.finish(Duration::from_secs(64));
        let text = page.text();
        assert!(text.contains("\rDownloading packages, 1m 01s"), "{text:?}");
        // Whatever was longer before is wiped, and other lines never share this one.
        assert!(text.contains(&format!("\rShort, 1m 02s{}", " ".repeat(15))), "{text:?}");
        assert!(text.contains(&format!("\r{}\rA line\n", " ".repeat(13))), "{text:?}");
        assert!(text.ends_with("\rShort, 1m 04s\n"), "{text:?}");
    }

    #[test]
    fn work_is_watched_and_its_result_or_panic_comes_through() {
        let (page, progress) = progress(true);
        assert_eq!(progress.during(|| 7), 7);
        assert!(page.text().ends_with(", 0s\n"));
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| progress.during(|| panic!("expected"))));
        assert!(panicked.is_err());
    }
}

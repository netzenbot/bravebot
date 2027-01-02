//! Scheduled runs managed from the desktop window (SCHEDULE-8, SCHEDULE-12, SCHEDULE-15).
//!
//! The bridge cannot serve `schedule run-now` itself, so what a job names and what a run starts is
//! the `bravebot` beside it. Each test runs a copy of the built bridge in a directory of its own,
//! with a scratch home and a stand-in `crontab`, so nothing reaches the account's own schedules.
#![cfg(unix)]
#![allow(clippy::disallowed_methods, reason = "the test names its program")]
#![allow(clippy::unwrap_used, reason = "a test target")]
#![allow(clippy::expect_used, reason = "a test fails by panicking")]
#![allow(clippy::panic, reason = "a test fails by panicking")]

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const PATIENCE: Duration = Duration::from_secs(60);

/// The stand-in for `crontab`, which keeps the table in the file the test names.
const CRONTAB: &str = "#!/bin/sh\ncase \"$1\" in\n  -l) [ -f \"$CRONTAB_FILE\" ] && /bin/cat \"$CRONTAB_FILE\" || exit 1 ;;\n  -) /bin/cat > \"$CRONTAB_FILE\" ;;\nesac\n";

/// The stand-in for `bravebot`, which writes the words it was started with, one to a line.
const PROGRAM: &str = "#!/bin/sh\nfor word in \"$@\"; do printf '%s\\n' \"$word\"; done >> \"$STARTED_FILE\"\nprintf 'end\\n' >> \"$STARTED_FILE\"\n";

fn executable(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A copy of the bridge, with a chat open in a project, over a scratch home.
struct Window {
    scratch: tempfile::TempDir,
    child: Child,
    said: mpsc::Receiver<Value>,
    session: String,
    next: u64,
}

impl Window {
    /// `beside` is whether a stand-in `bravebot` is in the bridge's own directory.
    fn open(beside: bool) -> Self {
        let scratch = tempfile::tempdir().unwrap();
        for name in ["app", "bin", "home", "work", "tmp"] {
            std::fs::create_dir(scratch.path().join(name)).unwrap();
        }
        let bridge = scratch.path().join("app/bravebot-rpc");
        std::fs::copy(env!("CARGO_BIN_EXE_bravebot-rpc"), &bridge).unwrap();
        if beside {
            executable(&scratch.path().join("app/bravebot"), PROGRAM);
        }
        executable(&scratch.path().join("bin/crontab"), CRONTAB);
        let mut child = Command::new(&bridge)
            .env_clear()
            .env("HOME", scratch.path().join("home"))
            .env("BRAVEBOT_LOCALE", "en-US")
            // The only directory on the path holds the stand-in, so a lookup that fails reaches
            // no real `crontab`. The temporary directory is never searched, and the scratch
            // directory is under the system's, so the bridge is given another one.
            .env("PATH", scratch.path().join("bin"))
            .env("TMPDIR", scratch.path().join("tmp"))
            .env("CRONTAB_FILE", scratch.path().join("table"))
            .env("STARTED_FILE", scratch.path().join("started"))
            .current_dir(scratch.path().join("work"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("the built bridge runs");
        let stdout = child.stdout.take().expect("the bridge answers");
        let (sender, said) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Ok(value) = serde_json::from_str::<Value>(&line)
                    && sender.send(value).is_err()
                {
                    break;
                }
            }
        });
        let mut window = Self {
            scratch,
            child,
            said,
            session: String::new(),
            next: 0,
        };
        let project = window.path("work").display().to_string();
        let opened = window.ask("session.new", &json!({ "directory": project }));
        window.session = opened["ok"]["session"]
            .as_str()
            .unwrap_or_else(|| panic!("no session was opened: {opened}"))
            .to_string();
        let session = window.session.clone();
        window.ask(
            "trust.reply",
            &json!({ "session": session, "trusted": false }),
        );
        window
    }

    fn path(&self, name: &str) -> PathBuf {
        self.scratch.path().join(name)
    }

    fn until(&self, wanted: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + PATIENCE;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match self.said.recv_timeout(left) {
                Ok(message) if wanted(&message) => return message,
                Ok(_) => continue,
                Err(_) => break,
            }
        }
        panic!("the bridge never said what the test was waiting for");
    }

    fn ask(&mut self, method: &str, params: &Value) -> Value {
        self.next += 1;
        let id = self.next;
        let line = json!({ "id": id, "method": method, "params": params }).to_string();
        let stdin = self
            .child
            .stdin
            .as_mut()
            .expect("the bridge reads requests");
        writeln!(stdin, "{line}").expect("the request is written");
        stdin.flush().expect("the request is sent");
        self.until(|message| message["id"] == id)
    }

    /// `/schedule <argument>` typed into the chat's composer.
    fn typed(&mut self, argument: &str) -> Value {
        let session = self.session.clone();
        let answer = self.ask(
            "schedule.command",
            &json!({ "session": session, "argument": argument }),
        );
        assert!(answer["ok"].is_object(), "{argument}: {answer}");
        answer["ok"].clone()
    }

    fn table(&self) -> String {
        std::fs::read_to_string(self.path("table")).unwrap_or_default()
    }

    /// The words the stand-in `bravebot` was started with, a run to an element.
    fn runs(&self) -> Vec<Vec<String>> {
        let text = std::fs::read_to_string(self.path("started")).unwrap_or_default();
        let lines: Vec<String> = text.lines().map(str::to_string).collect();
        lines
            .split(|line| line == "end")
            .filter(|words| !words.is_empty())
            .map(<[String]>::to_vec)
            .collect()
    }

    /// The program the one crontab line starts, which has to be the `bravebot` beside the bridge.
    fn assert_the_job_names_the_program_beside(&self, expression: &str) {
        let table = self.table();
        let line = table
            .lines()
            .next()
            .unwrap_or_else(|| panic!("no crontab line was written"));
        assert!(line.starts_with(&format!("{expression} '")), "{line}");
        let program = line.split('\'').nth(1).expect("a quoted program");
        assert_eq!(
            Path::new(program).canonicalize().unwrap(),
            self.path("app/bravebot").canonicalize().unwrap(),
            "{line}"
        );
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

/// SCHEDULE-8, SCHEDULE-12, SCHEDULE-15: an entry added or given a new expression in the window
/// has a job that starts the `bravebot` beside the bridge, and both ways of running one from the
/// window start it. Rejects the bridge naming or starting itself at any of the four, which exits
/// with an argument error in place of the run.
#[test]
fn the_window_names_and_starts_the_bravebot_beside_the_bridge() {
    let mut window = Window::open(true);

    let added = window.typed("add --cron \"0 9 * * 1-5\" --prompt x --scheduler crontab");
    assert_eq!(added["refused"], false, "{added}");
    window.assert_the_job_names_the_program_beside("0 9 * * 1-5");

    let edited = window.typed("edit 1 --cron \"30 17 * * *\"");
    assert_eq!(edited["refused"], false, "{edited}");
    window.assert_the_job_names_the_program_beside("30 17 * * *");

    let started = window.typed("run-now 1");
    assert_eq!(started["running"], true, "{started}");
    let ran = window.until(|message| message["event"] == "schedule.ran");
    assert_eq!(ran["data"]["refused"], false, "{ran}");

    let pressed = window.ask("schedule.run", &json!({ "id": "1" }));
    assert_eq!(pressed["ok"]["running"], true, "{pressed}");
    let finished = window.until(|message| message["event"] == "schedule.finished");
    assert_eq!(finished["data"]["refused"], false, "{finished}");

    let run = ["--json", "-p", "x"].map(str::to_string).to_vec();
    assert_eq!(window.runs(), [run.clone(), run]);
}

/// SCHEDULE-8, SCHEDULE-12, SCHEDULE-15: with no `bravebot` beside the bridge, everything that
/// would write a job or start a run is refused with a sentence and leaves the entry, the crontab
/// and the history as they were, while the rest still works. Rejects falling back on the bridge's
/// own executable, and a run that is recorded as failed, which three presses would turn into a
/// failing entry.
#[test]
fn without_a_bravebot_beside_the_bridge_the_window_writes_no_job_and_starts_no_run() {
    let mut window = Window::open(false);
    let store = window.path("home/.bravebot/schedules");
    std::fs::create_dir_all(&store).unwrap();
    let entry = format!(
        "cron=0 9 * * *\ndir={}\nmode=read\nscheduler=crontab\n",
        window.path("work").display()
    );
    std::fs::write(store.join("1.entry"), &entry).unwrap();
    std::fs::write(store.join("1.prompt"), "x").unwrap();
    let table = "0 9 * * * 'kept' schedule run-now 1\n";
    std::fs::write(window.path("table"), table).unwrap();

    let sentence = "bravebot command-line program installed beside the desktop app";
    for argument in [
        "add --cron \"0 9 * * 1-5\" --prompt y --scheduler crontab",
        "edit 1 --cron \"30 17 * * *\"",
        "run-now 1",
    ] {
        let answer = window.typed(argument);
        assert_eq!(answer["refused"], true, "{argument}: {answer}");
        assert_eq!(answer["running"], false, "{argument}: {answer}");
        assert!(
            answer["lines"].to_string().contains(sentence),
            "{argument}: {answer}"
        );
    }
    let pressed = window.ask("schedule.run", &json!({ "id": "1" }));
    assert!(
        pressed["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains(sentence)),
        "{pressed}"
    );

    assert_eq!(
        std::fs::read_to_string(store.join("1.entry")).unwrap(),
        entry
    );
    assert!(!store.join("2.entry").exists() && !store.join("2.prompt").exists());
    assert!(!store.join("1.history").exists(), "a run was recorded");
    assert_eq!(window.table(), table);

    for argument in [
        "list",
        "pause 1",
        "resume 1",
        "history 1",
        "edit 1 --prompt z",
    ] {
        let answer = window.typed(argument);
        assert_eq!(answer["refused"], false, "{argument}: {answer}");
    }
    assert_eq!(
        std::fs::read_to_string(store.join("1.prompt")).unwrap(),
        "z"
    );
}

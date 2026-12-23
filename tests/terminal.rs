//! lsnet in a terminal, end to end: the demo network, browsed in a
//! pseudo-terminal.
#![cfg(unix)]

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long to wait for lsnet to do something.
const PATIENCE: Duration = Duration::from_secs(15);

struct Terminal {
    child: Child,
    keys: File,
    /// Everything lsnet has written.
    out: Arc<Mutex<Vec<u8>>>,
}

impl Terminal {
    fn open() -> Terminal {
        let (mut master, mut slave) = (0, 0);
        let mut size = libc::winsize {
            ws_row: 30,
            ws_col: 120,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: the pointers are to live variables, or null where allowed.
        let made = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut size,
            )
        };
        assert_eq!(made, 0, "openpty: {}", std::io::Error::last_os_error());
        // SAFETY: openpty has just made both, and nothing else has them.
        let (master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        for fd in [&master, &slave] {
            // SAFETY: it's open, and this only sets a flag.
            unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
        }
        let mut command = Command::new(env!("CARGO_BIN_EXE_lsnet"));
        command
            .arg("--demo")
            // Nothing of the terminal or settings the tests are run with.
            .env_clear()
            .env("HOME", std::env::temp_dir().join("lsnet-no-home"))
            .env("TERM", "xterm-256color")
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave));
        // SAFETY: both calls are allowed between fork and exec.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().unwrap();
        // The slave's copies go with it, so reading ends when lsnet does.
        drop(command);

        let keys = File::from(master);
        let out = Arc::new(Mutex::new(Vec::new()));
        let (mut from, written) = (keys.try_clone().unwrap(), out.clone());
        std::thread::spawn(move || {
            let mut bytes = [0; 65536];
            while let Ok(n @ 1..) = from.read(&mut bytes) {
                written.lock().unwrap().extend(&bytes[..n]);
            }
        });
        Terminal { child, keys, out }
    }

    fn mark(&self) -> usize {
        self.out.lock().unwrap().len()
    }

    /// Waits for `text` in the output since `from`. Only the cells that
    /// change are written, so it has to be somewhere nothing like it was.
    fn wait(&self, from: usize, text: &str) {
        let start = Instant::now();
        loop {
            let out = String::from_utf8_lossy(&self.out.lock().unwrap()[from..]).into_owned();
            if out.contains(text) {
                return;
            }
            assert!(start.elapsed() < PATIENCE, "no {text:?} in {out:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn press(&mut self, keys: &str) {
        self.keys.write_all(keys.as_bytes()).unwrap();
    }

    /// How much is written over `time`.
    fn writes(&self, time: Duration) -> usize {
        let from = self.mark();
        std::thread::sleep(time);
        self.mark() - from
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// With nothing going on, nothing's written; keys and messages still show,
/// and a message goes away by itself.
#[test]
fn draws_only_when_something_has_changed() {
    let mut term = Terminal::open();
    term.wait(0, "Living Room");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(term.writes(Duration::from_secs(1)), 0, "while idle");
    // The mouse moving over it is nothing either.
    term.press("\x1b[<35;5;5M\x1b[<35;6;5M");
    assert_eq!(term.writes(Duration::from_millis(500)), 0, "mouse moving");

    let from = term.mark();
    term.press("s");
    term.wait(from, "Sorted by");
    std::thread::sleep(Duration::from_millis(300));
    // The message is up for two seconds.
    assert!(
        term.writes(Duration::from_millis(2500)) > 0,
        "message stays"
    );
    assert_eq!(term.writes(Duration::from_secs(1)), 0, "idle again");
}

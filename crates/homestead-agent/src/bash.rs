//! Run bash scripts for `exec` on Linux.

use std::os::unix::process::ExitStatusExt;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use homestead_common::protocol::{AgentMessage, OutputStream};
use rustix::process::{Pid, Signal, kill_process_group};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::Command;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;

/// Variables a systemd service lacks but ordinary commands expect.
pub fn login_env() -> impl Iterator<Item = (&'static str, &'static str)> {
    [
        ("HOME", "/root"),
        ("USER", "root"),
        ("LOGNAME", "root"),
        ("SHELL", "/bin/bash"),
        ("LANG", "C.UTF-8"),
    ]
    .into_iter()
    .filter(|(k, _)| std::env::var_os(k).is_none())
}

/// Run a bash script, streaming output and returning `(exit_code, stdout, stderr)`.
///
/// On timeout the script and everything it started are killed.
pub async fn run_bash_script(
    job_id: &str,
    script: &str,
    args: &[&str],
    timeout: Duration,
    out_tx: &mpsc::UnboundedSender<AgentMessage>,
) -> Result<(i32, String, String)> {
    let mut child = Command::new("/bin/bash")
        .args(["-c", script, "bash"])
        .args(args)
        .envs(login_env())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
        .context("failed to start /bin/bash")?;
    let group = child.id().and_then(|id| Pid::from_raw(id as i32));

    let stop = Arc::new(Notify::new());
    let (stdout, out_task) = stream_output(
        child.stdout.take().context("missing stdout pipe")?,
        OutputStream::Stdout,
        job_id,
        out_tx,
        &stop,
    );
    let (stderr, err_task) = stream_output(
        child.stderr.take().context("missing stderr pipe")?,
        OutputStream::Stderr,
        job_id,
        out_tx,
        &stop,
    );

    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(res) => res.context("failed waiting for bash")?,
        Err(_) => {
            if let Some(group) = group {
                let _ = kill_process_group(group, Signal::KILL);
            }
            let _ = child.wait().await;
            bail!("bash script timed out after {}s", timeout.as_secs());
        }
    };

    // A background process the script left behind can hold the pipes open. Do not wait for it.
    let mut all_read = std::pin::pin!(async { tokio::join!(out_task, err_task) });
    if tokio::time::timeout(Duration::from_secs(2), &mut all_read).await.is_err() {
        stop.notify_waiters();
        let _ = all_read.await;
    }

    let code = status
        .code()
        .or_else(|| status.signal().map(|s| 128 + s))
        .unwrap_or(-1);
    let take = |s: Arc<Mutex<String>>| std::mem::take(&mut *s.lock().unwrap());
    Ok((code, take(stdout), take(stderr)))
}

fn stream_output(
    pipe: impl AsyncRead + Unpin + Send + 'static,
    stream: OutputStream,
    job_id: &str,
    out_tx: &mpsc::UnboundedSender<AgentMessage>,
    stop: &Arc<Notify>,
) -> (Arc<Mutex<String>>, JoinHandle<()>) {
    let collected = Arc::new(Mutex::new(String::new()));
    let acc = collected.clone();
    let job_id = job_id.to_string();
    let out_tx = out_tx.clone();
    let stopped = stop.clone().notified_owned();
    let task = tokio::spawn(async move {
        let mut stopped = std::pin::pin!(stopped);
        let mut reader = BufReader::new(pipe);
        let mut line = Vec::new();
        let mut more = true;
        while more {
            tokio::select! {
                biased;
                // What was read of an unfinished line is in `line`, and is still passed on.
                _ = &mut stopped => more = false,
                read = reader.read_until(b'\n', &mut line) => more = matches!(read, Ok(n) if n > 0),
            }
            if line.is_empty() {
                continue;
            }
            let chunk = String::from_utf8_lossy(&line).into_owned();
            line.clear();
            acc.lock().unwrap().push_str(&chunk);
            let _ = out_tx.send(AgentMessage::JobOutput {
                job_id: job_id.clone(),
                stream,
                chunk,
            });
        }
    });
    (collected, task)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    async fn run(script: &str, args: &[&str], secs: u64) -> Result<(i32, String, String)> {
        let (tx, _rx) = mpsc::unbounded_channel();
        run_bash_script("j", script, args, Duration::from_secs(secs), &tx).await
    }

    #[tokio::test]
    async fn returns_output_exit_code_and_arguments() {
        let (code, out, err) = run("echo \"$1\"; printf '\\377 ok'; echo bad >&2; exit 3", &["a b"], 10)
            .await
            .unwrap();
        assert_eq!((code, err.as_str()), (3, "bad\n"));
        assert_eq!(out, "a b\n\u{fffd} ok");
        assert_eq!(run("kill -9 $$", &[], 10).await.unwrap().0, 137);
    }

    #[tokio::test]
    async fn timeout_kills_child_processes_too() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("survived");
        let script = "(sleep 2; touch \"$1\") & wait";
        let err = run(script, &[marker.to_str().unwrap()], 1).await.unwrap_err();
        assert!(err.to_string().contains("timed out"));
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(!marker.exists());
    }

    #[tokio::test]
    async fn a_background_process_does_not_hold_up_the_result() {
        let started = Instant::now();
        let (code, out, _) = run("echo done; printf 'last line'; sleep 30 & disown", &[], 20)
            .await
            .unwrap();
        assert_eq!((code, out.as_str()), (0, "done\nlast line"));
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}

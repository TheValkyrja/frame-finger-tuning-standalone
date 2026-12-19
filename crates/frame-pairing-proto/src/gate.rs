use super::*;
use std::sync::{Condvar, Mutex, MutexGuard};

#[derive(Clone)]
pub struct Prompt {
    pub session_id: String,
    pub pc_name: String,
    pub peer_id: String,
    pub sas: String,
}
#[derive(Default)]
struct State {
    until: Option<Instant>,
    replace: bool,
    active: Option<String>,
    prompt: Option<Prompt>,
    accepted: Option<bool>,
}
#[derive(Default)]
pub struct PairingGate {
    inner: Mutex<State>,
    changed: Condvar,
}

impl PairingGate {
    fn lock(&self) -> PairResult<MutexGuard<'_, State>> {
        self.inner.lock().map_err(|_| "closed")
    }
    pub fn open(&self, ttl: Duration, allow_replace: bool) -> PairResult<()> {
        let mut state = self.lock()?;
        if state.active.is_some() {
            return Err("busy");
        }
        state.until = Some(Instant::now().checked_add(ttl).ok_or("timeout")?);
        state.replace = allow_replace;
        Ok(())
    }
    pub fn close(&self) -> PairResult<()> {
        let mut s = self.lock()?;
        s.until = None;
        s.prompt = None;
        self.changed.notify_all();
        Ok(())
    }
    pub fn is_open(&self) -> bool {
        self.lock()
            .is_ok_and(|s| s.until.is_some_and(|t| t > Instant::now()))
    }
    pub fn pending(&self) -> Option<Prompt> {
        let s = self.lock().ok()?;
        if s.until? <= Instant::now() || s.accepted.is_some() {
            return None;
        }
        s.prompt.clone()
    }
    pub fn confirm(&self, id: &str, accept: bool) -> PairResult<()> {
        let mut s = self.lock()?;
        if s.until.ok_or("closed")? <= Instant::now() {
            return Err("timeout");
        }
        if s.prompt.as_ref().is_none_or(|p| p.session_id != id) || s.accepted.is_some() {
            return Err("session");
        }
        s.accepted = Some(accept);
        self.changed.notify_all();
        Ok(())
    }
    pub(super) fn claim(&self, id: String) -> PairResult<Session<'_>> {
        let mut s = self.lock()?;
        let until = s.until.ok_or("closed")?;
        if until <= Instant::now() {
            return Err("timeout");
        }
        if s.active.is_some() {
            return Err("busy");
        }
        s.active = Some(id);
        Ok(Session {
            gate: self,
            replace: s.replace,
            deadline: until.min(Instant::now() + Duration::from_secs(60)),
        })
    }
}
pub(super) struct Session<'a> {
    gate: &'a PairingGate,
    pub replace: bool,
    deadline: Instant,
}
impl Drop for Session<'_> {
    fn drop(&mut self) {
        if let Ok(mut s) = self.gate.lock() {
            s.active = None;
            s.prompt = None;
            s.accepted = None;
        }
    }
}
impl Session<'_> {
    fn checked(&self) -> PairResult<MutexGuard<'_, State>> {
        let state = self.gate.lock()?;
        if state.until.is_none() {
            return Err("closed");
        }
        if Instant::now() >= self.deadline {
            return Err("timeout");
        }
        if state.accepted == Some(false) {
            return Err("rejected");
        }
        Ok(state)
    }
    pub fn check(&self) -> PairResult<()> {
        self.checked().map(drop)
    }
    pub fn show(&self, p: Prompt) -> PairResult<()> {
        self.checked()?.prompt = Some(p);
        Ok(())
    }
    pub fn wait(&self) -> PairResult<()> {
        loop {
            let state = self.checked()?;
            if state.accepted == Some(true) {
                return Ok(());
            }
            drop(
                self.gate
                    .changed
                    .wait_timeout(
                        state,
                        self.deadline.saturating_duration_since(Instant::now()),
                    )
                    .map_err(|_| "closed")?,
            );
        }
    }
    // Linearize cancellation against atomic storage. Store must not reenter this gate.
    pub fn commit(&self, f: impl FnOnce() -> PairResult<()>) -> PairResult<()> {
        let mut state = self.checked()?;
        f()?;
        state.until = None;
        state.prompt = None;
        Ok(())
    }
}

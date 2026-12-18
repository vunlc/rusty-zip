//! Thread primitives used by the multithreaded match finder (port of the subset of
//! 7z2606-src/C/Threads.c that LzFindMt.c uses): counting semaphore, auto-reset event and a
//! lock that can be entered and left in different functions (CCriticalSection).
//!
//! The semaphore also implements the "read pump": the hash thread cannot call the caller's
//! `Read` (it is not `Send`), so it posts a read request that the LZ thread services while it
//! waits on (or polls) the BT-thread "filled" semaphore.

use std::io::{self, Read};
use std::sync::{Condvar, Mutex};

struct PumpReq {
    dest: usize,
    len: usize,
}

struct SemState {
    count: u32,
    pump_req: Option<PumpReq>,
    pump_resp: Option<io::Result<usize>>,
    pump_closed: bool,
}

pub struct Semaphore {
    m: Mutex<SemState>,
    cv: Condvar,
    cv_pump: Condvar,
}

impl Default for Semaphore {
    fn default() -> Self {
        Self::new()
    }
}

impl Semaphore {
    pub fn new() -> Self {
        Semaphore {
            m: Mutex::new(SemState { count: 0, pump_req: None, pump_resp: None, pump_closed: false }),
            cv: Condvar::new(),
            cv_pump: Condvar::new(),
        }
    }

    /// Semaphore_OptCreateInit: sets the counter (and reopens the pump).
    pub fn reinit(&self, count: u32) {
        let mut g = self.m.lock().unwrap();
        g.count = count;
        g.pump_req = None;
        g.pump_resp = None;
        g.pump_closed = false;
    }

    pub fn release1(&self) {
        let mut g = self.m.lock().unwrap();
        g.count += 1;
        drop(g);
        self.cv.notify_one();
    }

    pub fn wait(&self) {
        let mut g = self.m.lock().unwrap();
        while g.count == 0 {
            g = self.cv.wait(g).unwrap();
        }
        g.count -= 1;
    }

    /// Waits; while waiting, services pump read requests from `stream`.
    pub fn wait_servicing(&self, stream: Option<*mut (dyn Read + 'static)>, err: &mut Option<io::Error>) {
        let mut g = self.m.lock().unwrap();
        loop {
            if g.count != 0 {
                g.count -= 1;
                return;
            }
            if let Some(s) = stream {
                if let Some(req) = g.pump_req.take() {
                    drop(g);
                    let r = Self::do_read(s, req, err);
                    g = self.m.lock().unwrap();
                    g.pump_resp = Some(r);
                    self.cv_pump.notify_all();
                    continue;
                }
            }
            g = self.cv.wait(g).unwrap();
        }
    }

    /// Services a pending pump request without blocking.
    pub fn service(&self, stream: *mut (dyn Read + 'static), err: &mut Option<io::Error>) {
        let mut g = self.m.lock().unwrap();
        if let Some(req) = g.pump_req.take() {
            drop(g);
            let r = Self::do_read(stream, req, err);
            g = self.m.lock().unwrap();
            g.pump_resp = Some(r);
            self.cv_pump.notify_all();
        }
    }

    fn do_read(s: *mut (dyn Read + 'static), req: PumpReq, err: &mut Option<io::Error>) -> io::Result<usize> {
        // SAFETY: `dest..dest+len` is the free tail of the match-finder window; the hash thread
        // that owns the window is blocked until we answer. Stream validity is the
        // `MatchFinderMt::set_stream` contract.
        let buf = unsafe { std::slice::from_raw_parts_mut(req.dest as *mut u8, req.len) };
        let s = unsafe { &mut *s };
        loop {
            match s.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    let ret = io::Error::new(e.kind(), e.to_string());
                    *err = Some(e);
                    return Err(ret);
                }
                Ok(n) => return Ok(n),
            }
        }
    }

    /// Hash-thread side: asks the LZ thread to read into `dest[..len]`.
    pub fn pump_read(&self, dest: *mut u8, len: usize) -> io::Result<usize> {
        let mut g = self.m.lock().unwrap();
        if g.pump_closed {
            return Ok(0);
        }
        g.pump_resp = None;
        g.pump_req = Some(PumpReq { dest: dest as usize, len });
        self.cv.notify_all();
        loop {
            if let Some(r) = g.pump_resp.take() {
                return r;
            }
            if g.pump_closed {
                g.pump_req = None;
                return Ok(0);
            }
            g = self.cv_pump.wait(g).unwrap();
        }
    }

    /// Makes pending and future pump reads return end of stream.
    pub fn pump_close(&self) {
        let mut g = self.m.lock().unwrap();
        g.pump_closed = true;
        g.pump_req = None;
        drop(g);
        self.cv_pump.notify_all();
    }
}

/// Auto-reset event.
pub struct Event {
    m: Mutex<bool>,
    cv: Condvar,
}

impl Default for Event {
    fn default() -> Self {
        Self::new()
    }
}

impl Event {
    pub fn new() -> Self {
        Event { m: Mutex::new(false), cv: Condvar::new() }
    }
    pub fn set(&self) {
        *self.m.lock().unwrap() = true;
        self.cv.notify_one();
    }
    pub fn reset(&self) {
        *self.m.lock().unwrap() = false;
    }
    pub fn wait(&self) {
        let mut g = self.m.lock().unwrap();
        while !*g {
            g = self.cv.wait(g).unwrap();
        }
        *g = false;
    }
}

/// Lock that can be entered and left from different call sites (CCriticalSection).
pub struct RawLock {
    m: Mutex<bool>,
    cv: Condvar,
}

impl Default for RawLock {
    fn default() -> Self {
        Self::new()
    }
}

impl RawLock {
    pub fn new() -> Self {
        RawLock { m: Mutex::new(false), cv: Condvar::new() }
    }
    pub fn enter(&self) {
        let mut g = self.m.lock().unwrap();
        while *g {
            g = self.cv.wait(g).unwrap();
        }
        *g = true;
    }
    pub fn leave(&self) {
        *self.m.lock().unwrap() = false;
        self.cv.notify_one();
    }
}

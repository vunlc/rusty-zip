//! Multithreaded block decoding driver (role of 7z2606-src/C/MtDec.c).
//!
//! MtDec.c runs a chain of threads that read input, call the codec's `Parse` callback to split
//! the stream into independent blocks, decode blocks in parallel (`Code`) and write the results
//! in order (`Write`). This port keeps that structure with std threads: the caller's thread reads
//! and parses blocks (parsing only walks chunk headers, so it is cheap and lets us consume exactly
//! the bytes of the stream from a `BufRead`), worker threads decode blocks, and results are
//! handed back in submission order.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, mpsc};

type Job<T> = Box<dyn FnOnce() -> T + Send + 'static>;

/// A pool of worker threads returning job results in submission order.
pub struct OrderedPool<T: Send + 'static> {
    tx: Option<mpsc::Sender<(Job<T>, mpsc::SyncSender<T>)>>,
    pending: VecDeque<mpsc::Receiver<T>>,
}

impl<T: Send + 'static> OrderedPool<T> {
    /// Queues a job.
    pub fn submit(&mut self, job: impl FnOnce() -> T + Send + 'static) {
        let (rtx, rrx) = mpsc::sync_channel(1);
        self.tx.as_ref().expect("pool alive").send((Box::new(job), rtx)).expect("workers alive");
        self.pending.push_back(rrx);
    }

    /// Number of submitted jobs whose results were not taken yet.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Waits for the oldest submitted job and returns its result.
    pub fn next_result(&mut self) -> Option<T> {
        let rx = self.pending.pop_front()?;
        Some(rx.recv().expect("worker panicked"))
    }
}

/// Runs `f` with an [`OrderedPool`] of `num_threads` workers; joins the workers afterwards.
pub fn with_ordered_pool<T: Send + 'static, R>(num_threads: usize, f: impl FnOnce(&mut OrderedPool<T>) -> R) -> R {
    let (tx, rx) = mpsc::channel::<(Job<T>, mpsc::SyncSender<T>)>();
    let rx = Arc::new(Mutex::new(rx));
    std::thread::scope(|s| {
        for _ in 0..num_threads.max(1) {
            let rx = Arc::clone(&rx);
            s.spawn(move || {
                loop {
                    let msg = rx.lock().unwrap().recv();
                    let Ok((job, rtx)) = msg else { break };
                    let _ = rtx.send(job());
                }
            });
        }
        let mut pool = OrderedPool { tx: Some(tx), pending: VecDeque::new() };
        let r = f(&mut pool);
        // drain outstanding jobs so workers finish, then close the queue
        while pool.next_result().is_some() {}
        pool.tx = None;
        r
    })
}

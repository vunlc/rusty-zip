//! Benchmark dialog. Port of 7z2606-src/CPP/7zip/UI/GUI/BenchmarkDialog.rc /
//! BenchmarkDialog.cpp (dictionary size, threads, memory usage, compressing / decompressing
//! current and resulting rows, total rating, elapsed time, passes, log on the right,
//! Restart / Stop / Help / Cancel). The benchmark itself runs in the engine
//! (`ArchiveOps::benchmark`) on a worker thread.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use egui::{Align2, Context, Id};

use super::{BXS, BYS, DlgWin, M, client, show, value_text};
use crate::ops::{BenchProgress, BenchRequest, BenchRow, BenchUi};
use crate::theme::*;
use crate::widgets::{button, combo, dlu, group_box, label, label_raw};

const XC: f32 = 332.0;
const YC: f32 = 248.0;
const S_LOG: f32 = 140.0;

struct BenchShared {
    ctx: Context,
    progress: Mutex<BenchProgress>,
    cancel: AtomicBool,
    done: AtomicBool,
}

impl BenchUi for BenchShared {
    fn update(&self, progress: BenchProgress) {
        *self.progress.lock().unwrap_or_else(|e| e.into_inner()) = progress;
        self.ctx.request_repaint();
    }
    fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }
}

pub struct BenchmarkDialog {
    pub win: DlgWin,
    dicts: Vec<(String, u64)>,
    dict_sel: usize,
    threads: Vec<(String, u32)>,
    thread_sel: usize,
    passes: Vec<(String, u32)>,
    pass_sel: usize,
    hw_threads: u32,
    shared: Option<Arc<BenchShared>>,
    start: Instant,
    stopped_elapsed: Option<Duration>,
}

/// GetBenchMemoryUsage (approximation of the LZMA encoder + decoder memory).
fn bench_memory(dict: u64, threads: u32) -> u64 {
    let enc_threads = threads.div_ceil(2).max(1) as u64;
    let enc = (dict / 2 * 23 + (6 << 20)) * enc_threads;
    let dec = (dict + (2 << 20)) * threads.max(1) as u64;
    enc.max(dec)
}

fn row_texts(r: &Option<BenchRow>) -> [String; 5] {
    match r {
        None => Default::default(),
        Some(r) => [
            format!("{} MB", r.size >> 20),
            format!("{}%", r.usage),
            format!("{} KB/s", r.speed >> 10),
            format!("{} MIPS", r.rpu),
            format!("{} MIPS", r.rating),
        ],
    }
}

impl BenchmarkDialog {
    pub fn new() -> BenchmarkDialog {
        let (xs, ys) = client(XC, YC);
        let hw = std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1);
        let mut dicts = Vec::new();
        for log in 18..=30u32 {
            let v = 1u64 << log;
            let s = if v >= 1 << 20 { format!("{} MB", v >> 20) } else { format!("{} KB", v >> 10) };
            dicts.push((s, v));
        }
        let dict_sel = dicts.iter().position(|d| d.1 == 32 << 20).unwrap_or(0);
        let threads: Vec<(String, u32)> = (1..=(hw * 2).max(1)).map(|t| (t.to_string(), t)).collect();
        let thread_sel = (hw as usize).saturating_sub(1);
        let passes: Vec<(String, u32)> = [1u32, 2, 3, 4, 5, 10, 20, 50, 100, 200, 500, 1000].iter().map(|&p| (p.to_string(), p)).collect();
        let pass_sel = 5;
        let mut d = BenchmarkDialog {
            win: DlgWin::new("bench", "Benchmark", xs + S_LOG, ys).resizable(egui::vec2(500.0, 380.0)),
            dicts,
            dict_sel,
            threads,
            thread_sel,
            passes,
            pass_sel,
            hw_threads: hw,
            shared: None,
            start: Instant::now(),
            stopped_elapsed: None,
        };
        d.win.size.x = (xs + S_LOG) * DLU_X;
        d
    }

    fn request(&self) -> BenchRequest {
        BenchRequest {
            dict_size: self.dicts[self.dict_sel].1,
            threads: self.threads[self.thread_sel].1,
            passes: self.passes[self.pass_sel].1,
        }
    }

    /// Starts (or restarts) the benchmark in the engine.
    pub fn start(&mut self, ctx: &Context) {
        if let Some(s) = &self.shared {
            s.cancel.store(true, Ordering::SeqCst);
        }
        let shared = Arc::new(BenchShared {
            ctx: ctx.clone(),
            progress: Mutex::new(BenchProgress::default()),
            cancel: AtomicBool::new(false),
            done: AtomicBool::new(false),
        });
        self.shared = Some(shared.clone());
        self.start = Instant::now();
        self.stopped_elapsed = None;
        let req = self.request();
        std::thread::spawn(move || {
            let ui: Arc<dyn BenchUi> = shared.clone();
            let r = match crate::ops::archive_ops() {
                Some(ops) => ops.benchmark(req, ui),
                None => Err(sz_core::SzError::Other(crate::ops::NO_ENGINE_MESSAGE.into())),
            };
            if let Err(e) = r
                && !matches!(e, sz_core::SzError::Aborted)
            {
                shared.progress.lock().unwrap_or_else(|e| e.into_inner()).error = Some(e.to_string());
            }
            shared.done.store(true, Ordering::SeqCst);
            shared.ctx.request_repaint();
        });
    }

    fn stop(&mut self) {
        if let Some(s) = &self.shared {
            s.cancel.store(true, Ordering::SeqCst);
        }
        if self.stopped_elapsed.is_none() {
            self.stopped_elapsed = Some(self.start.elapsed());
        }
    }

    pub fn show(&mut self, ctx: &Context, enabled: bool) -> Option<()> {
        let (xs, ys) = client(XC, YC);
        let running = self.shared.as_ref().is_some_and(|s| !s.done.load(Ordering::SeqCst));
        if running {
            ctx.request_repaint_after(Duration::from_millis(500));
        } else if self.stopped_elapsed.is_none() && self.shared.is_some() {
            self.stopped_elapsed = Some(self.start.elapsed());
        }
        let prog = self.shared.as_ref().map(|s| s.progress.lock().unwrap_or_else(|e| e.into_inner()).clone()).unwrap_or_default();
        let elapsed = self.stopped_elapsed.unwrap_or_else(|| self.start.elapsed());
        let mut action = None;
        let mut win = self.win.clone();
        let me = &mut *self;
        let r = show(ctx, &mut win, enabled, (), |ui, full| {
            let o = full.min;
            let bx1 = xs - M - BXS;
            let bx2 = bx1 - M - BXS;
            let by = ys - M - BYS;
            if button(ui, dlu(o, bx1, M, BXS, BYS), "&Restart", true, false).clicked() {
                action = Some(0);
            }
            if button(ui, dlu(o, bx1, M + BYS + 6.0, BXS, BYS), "&Stop", running, false).clicked() {
                action = Some(1);
            }
            button(ui, dlu(o, bx2, by, BXS, BYS), "&Help", false, false);
            if button(ui, dlu(o, bx1, by, BXS, BYS), "Cancel", true, false).clicked() || super::escape_pressed(ui) {
                return Some(());
            }
            let g0xs = 90.0;
            let g1xs = 48.0;
            let g1x = M + g0xs;
            let gc2x = g1x + g1xs + M;
            let g7xs = bx1 - M - g0xs - g1xs - M;
            label(ui, dlu(o, M, M + 1.0, g0xs, 8.0), "&Dictionary size:", egui::Align::Min, true);
            let dn: Vec<String> = me.dicts.iter().map(|d| d.0.clone()).collect();
            if let Some(i) = combo(ui, dlu(o, g1x, M, g1xs, 14.0), Id::unique("b_dict"), &dn, Some(me.dict_sel), true) {
                me.dict_sel = i;
                action = Some(0);
            }
            label(ui, dlu(o, gc2x, M - 2.0, g7xs, 8.0), "Memory usage:", egui::Align::Min, true);
            let mem = bench_memory(me.dicts[me.dict_sel].1, me.threads[me.thread_sel].1);
            value_text(ui, dlu(o, gc2x, M + 8.0, g7xs, 8.0), &format!("{} MB", mem.div_ceil(1 << 20)), Align2::LEFT_CENTER);
            label(ui, dlu(o, M, 30.0, g0xs, 8.0), "&Number of CPU threads:", egui::Align::Min, true);
            let tn: Vec<String> = me.threads.iter().map(|d| d.0.clone()).collect();
            if let Some(i) = combo(ui, dlu(o, g1x, 29.0, g1xs, 14.0), Id::unique("b_thr"), &tn, Some(me.thread_sel), true) {
                me.thread_sel = i;
                action = Some(0);
            }
            value_text(ui, dlu(o, gc2x, 30.0, g7xs, 8.0), &format!("/ {}", me.hw_threads), Align2::LEFT_CENTER);
            // columns
            let (s_rating, s_speed, s_usage, s_rpu, s_size) = (58.0, 60.0, 46.0, 58.0, 52.0);
            let x_rating = xs - M - M - s_rating;
            let x_rpu = x_rating - s_rpu;
            let x_usage = x_rpu - s_usage;
            let x_speed = x_usage - s_speed;
            let x_size = x_speed - s_size;
            let g4x = M + M;
            let cols = [(x_size, s_size), (x_usage, s_usage), (x_speed, s_speed), (x_rpu, s_rpu), (x_rating, s_rating)];
            for (k, t) in ["Size", "CPU Usage", "Speed", "Rating / Usage", "Rating"].iter().enumerate() {
                value_text(ui, dlu(o, cols[k].0, 54.0, cols[k].1, 8.0), t, Align2::RIGHT_CENTER);
            }
            let row = |ui: &egui::Ui, y: f32, lbl: &str, r: &Option<BenchRow>| {
                value_text(ui, dlu(o, g4x, y, x_size - g4x, 8.0), lbl, Align2::LEFT_CENTER);
                let t = row_texts(r);
                // order of the texts: size, usage, speed, rpu, rating
                for k in 0..5 {
                    value_text(ui, dlu(o, cols[k].0, y, cols[k].1, 8.0), &t[k], Align2::RIGHT_CENTER);
                }
            };
            group_box(ui, dlu(o, M, 64.0, XC, 40.0), "Compressing", true);
            row(ui, 76.0, "Current", &prog.comp_current);
            row(ui, 89.0, "Resulting", &prog.comp_result);
            group_box(ui, dlu(o, M, 111.0, XC, 40.0), "Decompressing", true);
            row(ui, 123.0, "Current", &prog.decomp_current);
            row(ui, 136.0, "Resulting", &prog.decomp_result);
            if let Some(e) = &prog.error {
                value_text(ui, dlu(o, M, 155.0, XC, 8.0), e, Align2::RIGHT_CENTER);
            }
            let s_total = s_usage + s_rpu + s_rating + M + M;
            group_box(ui, dlu(o, xs - M - s_total, 163.0, s_total, 32.0), "Total Rating", true);
            if prog.total_rating > 0 {
                value_text(ui, dlu(o, x_usage, 176.0, s_usage, 8.0), &format!("{}%", prog.total_usage), Align2::RIGHT_CENTER);
                value_text(ui, dlu(o, x_rpu, 176.0, s_rpu, 8.0), &format!("{} MIPS", prog.total_rpu), Align2::RIGHT_CENTER);
                value_text(ui, dlu(o, x_rating, 176.0, s_rating, 8.0), &format!("{} MIPS", prog.total_rating), Align2::RIGHT_CENTER);
            }
            label(ui, dlu(o, M, 163.0, 60.0, 8.0), "Elapsed time:", egui::Align::Min, true);
            value_text(ui, dlu(o, M + 60.0, 163.0, 64.0, 8.0), &format!("{} s", elapsed.as_secs()), Align2::RIGHT_CENTER);
            label(ui, dlu(o, M, 176.0, 60.0, 8.0), "Passes:", egui::Align::Min, true);
            value_text(ui, dlu(o, M + 60.0, 176.0, 64.0, 8.0), &format!("{} /", prog.passes_done), Align2::RIGHT_CENTER);
            let pn: Vec<String> = me.passes.iter().map(|d| d.0.clone()).collect();
            if let Some(i) = combo(ui, dlu(o, M, 187.0, 60.0, 14.0), Id::unique("b_pass"), &pn, Some(me.pass_sel), true) {
                me.pass_sel = i;
            }
            let cpu = cpu_name();
            value_text(ui, dlu(o, M, 202.0, XC, 8.0), &cpu, Align2::RIGHT_CENTER);
            value_text(
                ui,
                dlu(o, M + XC - 100.0, 222.0, 100.0, 8.0),
                &format!("RustyZip {}", env!("CARGO_PKG_VERSION")),
                Align2::RIGHT_CENTER,
            );
            value_text(
                ui,
                dlu(o, M, 238.0, XC - 140.0, 8.0),
                &format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
                Align2::LEFT_CENTER,
            );
            // log on the right
            let log: String = prog.log.join("\n");
            label_raw(ui, dlu(o, M + XC + M, M, S_LOG - M, YC), &log, egui::Align::Min);
            None
        });
        self.win = win;
        match action {
            Some(0) => self.start(ctx),
            Some(1) => self.stop(),
            _ => {}
        }
        if r.is_some() {
            self.stop();
        }
        r
    }
}

/// CPU brand string (sysctl machdep.cpu.brand_string).
fn cpu_name() -> String {
    static NAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    NAME.get_or_init(|| {
        std::process::Command::new("sysctl")
            .args(["-n", "machdep.cpu.brand_string"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    })
    .clone()
}

// ---------------------------------------------------------------------------
// "Benchmark 2" (TotalMode): IDD_BENCH_TOTAL with the text of Bench() (`-mm=*`).
// ---------------------------------------------------------------------------

/// CBenchProgressSync for TotalMode: Text / TextWasChanged under the lock, Exit.
struct Bench2Shared {
    ctx: Context,
    text: Mutex<String>,
    exit: AtomicBool,
    done: AtomicBool,
}

/// CBenchCallback2 (TotalMode = true).
impl sz_ui_common::bench_print::BenchPrintCallback for Bench2Shared {
    fn print(&self, s: &str) {
        self.text.lock().unwrap_or_else(|e| e.into_inner()).push_str(s);
        self.ctx.request_repaint();
    }
    // NewLine prints "\r\n" for the Windows edit control; egui wants "\n".
    fn check_break(&self) -> sz_core::Result<()> {
        if self.exit.load(Ordering::SeqCst) { Err(sz_core::SzError::Aborted) } else { Ok(()) }
    }
}

const B2_XC: f32 = 332.0;
const B2_YC: f32 = 228.0;

/// CBenchmarkDialog with TotalMode = true.
pub struct Bench2Dialog {
    pub win: DlgWin,
    shared: Arc<Bench2Shared>,
    start: Instant,
    finish: Option<Duration>,
}

impl Bench2Dialog {
    /// Benchmark(true) (CompressCall2.cpp): props = { m=* }, one pass; the thread runs
    /// Bench(callback2, props, 1, false) once and stops (TotalMode breaks after the first pass).
    pub fn new(ctx: &Context) -> Bench2Dialog {
        let (xs, ys) = client(B2_XC, B2_YC);
        // bd.Bench2Text = "7-Zip " MY_VERSION_CPU; Add_LF()
        let cpu = if cfg!(target_arch = "aarch64") { "arm64" } else { std::env::consts::ARCH };
        let head = format!("RustyZip {} ({cpu})\n", env!("CARGO_PKG_VERSION"));
        let shared =
            Arc::new(Bench2Shared { ctx: ctx.clone(), text: Mutex::new(head), exit: AtomicBool::new(false), done: AtomicBool::new(false) });
        let s2 = shared.clone();
        std::thread::spawn(move || {
            let props = [sz_ui_common::bench_print::BenchProperty { name: "m".into(), value: "*".into() }];
            let r = sz_ui_common::bench_print::run_total_benchmark(&props, &*s2);
            if let Err(e) = r
                && !matches!(e, sz_core::SzError::Aborted)
            {
                // MessageBoxError_Status: "ERROR: " + message
                let mut t = s2.text.lock().unwrap_or_else(|e| e.into_inner());
                t.push_str(&format!("\nERROR: {e}\n"));
            }
            s2.done.store(true, Ordering::SeqCst);
            s2.ctx.request_repaint();
        });
        Bench2Dialog {
            win: DlgWin::new("bench2", "Benchmark", xs, ys).resizable(egui::vec2(300.0, 200.0)),
            shared,
            start: Instant::now(),
            finish: None,
        }
    }

    fn stop(&mut self) {
        self.shared.exit.store(true, Ordering::SeqCst);
    }

    pub fn show(&mut self, ctx: &Context, enabled: bool) -> Option<()> {
        let done = self.shared.done.load(Ordering::SeqCst);
        if done && self.finish.is_none() {
            self.finish = Some(self.start.elapsed());
        }
        if !done {
            ctx.request_repaint_after(Duration::from_millis(500));
        }
        // PrintTime: seconds while running, seconds.milliseconds after the finish.
        let elapsed = match self.finish {
            Some(d) => format!("{}.{:03} s", d.as_secs(), d.subsec_millis()),
            None => format!("{} s", self.start.elapsed().as_secs()),
        };
        let text = self.shared.text.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let mut win = self.win.clone();
        let r = show(ctx, &mut win, enabled, (), |ui, full| {
            let o = full.min;
            let xc = full.width() / DLU_X - 2.0 * M;
            let ys = full.height() / DLU_Y;
            let bx1 = M + xc - BXS;
            let bx2 = bx1 - M - BXS;
            let by = ys - M - BYS;
            label(ui, dlu(o, M, M, 58.0, 8.0), "Elapsed time:", egui::Align::Min, true);
            value_text(ui, dlu(o, M + 58.0, M, 38.0, 8.0), &elapsed, Align2::RIGHT_CENTER);
            // IDE_BENCH2_EDIT: ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL | WS_HSCROLL
            let edit = dlu(o, M, M + 14.0, xc, (ys - 2.0 * M) - BYS - M - 14.0);
            super::white_box(ui, edit);
            ui.scope_builder(egui::UiBuilder::new().max_rect(edit.shrink(2.0)), |ui| {
                egui::ScrollArea::both().auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
                    ui.add(egui::Label::new(egui::RichText::new(&text).monospace().color(TEXT)).extend());
                });
            });
            button(ui, dlu(o, bx2, by, BXS, BYS), "&Help", false, false);
            if button(ui, dlu(o, bx1, by, BXS, BYS), "Cancel", true, false).clicked() || super::escape_pressed(ui) {
                return Some(());
            }
            None
        });
        self.win = win;
        if r.is_some() {
            self.stop();
        }
        r
    }
}

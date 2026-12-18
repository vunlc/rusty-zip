//! Progress dialog. Port of 7z2606-src/CPP/7zip/UI/FileManager/ProgressDialog2.cpp /
//! ProgressDialog2a.rc (elapsed / remaining time, files, errors, total size, speed,
//! processed, compressed size, compression ratio, status, current file, progress bar,
//! messages list; Background / Pause / Cancel buttons; "Close" when finished with messages;
//! title "NN% Title file").

use std::time::Duration;

use egui::{Align2, Context, Rect, Stroke, pos2};
use sz_core::{Result, SzError};

use super::overwrite::OverwriteDialog;
use super::password::PasswordDialog;
use super::{BYS, DlgWin, M, MsgBox, MsgButtons, MsgResult, show, value_text, white_box};
use crate::format;
use crate::icons::MsgIcon;
use crate::progress::{Job, JobOutput, UiReply, UiRequest};
use crate::theme::*;
use crate::widgets::{button, dlu, label, progress_bar};

const XC: f32 = 360.0;
const K: f32 = 11.0;
const BXS_P: f32 = 80.0;

enum Sub {
    Password(PasswordDialog),
    Overwrite(OverwriteDialog),
    AskCancel(MsgBox),
}

pub struct ProgressDialog {
    pub win: DlgWin,
    pub job: Job,
    sub: Option<Sub>,
    result: Option<Result<JobOutput>>,
    show_password: bool,
    was_paused_before_ask: bool,
    /// Elapsed time frozen when the operation finished.
    final_elapsed: Option<Duration>,
    /// The window was shown (WaitMode delay passed).
    shown: bool,
}

fn layout() -> (f32, f32) {
    let y4 = M + 4.0 * K;
    let z3 = y4 + K + 1.0;
    let z2 = z3 + K + 1.0;
    let z1 = z2 + 24.0;
    let z0 = z1 + 16.0 + M;
    let yc = z0 + 48.0 + BYS;
    (XC + 2.0 * M, yc + 2.0 * M)
}

impl ProgressDialog {
    pub fn new(job: Job, show_password: bool) -> ProgressDialog {
        let (xs, ys) = layout();
        let title = job.shared.snapshot().title;
        let win = DlgWin::new("progress", &title, xs, ys);
        ProgressDialog { win, job, sub: None, result: None, show_password, was_paused_before_ask: false, final_elapsed: None, shown: false }
    }

    /// The window is on screen (not hidden by the WaitMode delay).
    pub fn is_visible(&self) -> bool {
        self.shown
    }

    /// Returns the job result once the dialog is closed.
    pub fn show(&mut self, ctx: &Context, enabled: bool) -> Option<Result<JobOutput>> {
        // Finished?
        if self.result.is_none()
            && self.job.is_finished()
            && let Some(r) = self.job.take_result()
        {
            self.final_elapsed = Some(self.job.shared.elapsed());
            let d = self.job.shared.snapshot();
            let keep_open = !self.job.auto_close
                && (!d.errors.is_empty()
                    || d.final_message.is_some()
                    || self.job.ok_message.is_some()
                    || matches!(r, Err(ref e) if !matches!(e, SzError::Aborted)));
            if !keep_open {
                return Some(r);
            }
            self.result = Some(r);
        }
        if self.result.is_none() {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
        // WaitMode: no window during the first moments of the operation.
        if self.job.wait_mode
            && self.result.is_none()
            && self.sub.is_none()
            && !self.shown
            && self.job.shared.pending_request().is_none()
            && self.job.shared.elapsed() < crate::progress::WAIT_MODE_DELAY
        {
            ctx.request_repaint_after(Duration::from_millis(30));
            return None;
        }
        self.shown = true;
        // Questions from the worker.
        if self.sub.is_none() {
            match self.job.shared.pending_request() {
                Some(UiRequest::Password) => self.sub = Some(Sub::Password(PasswordDialog::new(self.show_password))),
                Some(UiRequest::Overwrite(a, b)) => self.sub = Some(Sub::Overwrite(OverwriteDialog::new(a, b))),
                None => {}
            }
        }
        let mut close_sub = false;
        let mut cancel_job = false;
        match &mut self.sub {
            Some(Sub::Password(d)) => {
                if let Some(r) = d.show(ctx, enabled) {
                    self.show_password = d.show_password;
                    self.job.shared.reply(UiReply::Password(r));
                    close_sub = true;
                }
            }
            Some(Sub::Overwrite(d)) => {
                if let Some(a) = d.show(ctx, enabled) {
                    self.job.shared.reply(UiReply::Overwrite(a));
                    close_sub = true;
                }
            }
            Some(Sub::AskCancel(m)) => {
                if let Some(r) = m.show(ctx, enabled) {
                    if r == MsgResult::Yes {
                        cancel_job = true;
                    }
                    if !self.was_paused_before_ask {
                        self.job.shared.set_paused(false);
                    }
                    close_sub = true;
                }
            }
            None => {}
        }
        if close_sub {
            self.sub = None;
        }
        if cancel_job {
            self.job.shared.cancel();
        }

        let d = self.job.shared.snapshot();
        let paused = self.job.shared.is_paused();
        let compressing = self.job.compressing;
        let elapsed = self.final_elapsed.unwrap_or_else(|| self.job.shared.elapsed());
        let finished = self.result.is_some();
        // UpdateStatInfo: in files progress mode the bar follows the file counters.
        let (progress_total, progress_completed) =
            if d.files_progress_mode { (d.files_total, d.files_done) } else { (d.total, d.completed) };
        let percent = if progress_total != u64::MAX && progress_total != 0 {
            Some((progress_completed.min(progress_total) * 100) / progress_total)
        } else if finished {
            Some(100)
        } else {
            None
        };
        // SetTitleText
        let mut title = String::new();
        if paused {
            title.push_str("Paused ");
        }
        if let Some(p) = percent {
            title.push_str(&format!("{p}%"));
        }
        if self.job.background {
            title.push_str(" Background");
        }
        title.push(' ');
        title.push_str(&d.title);
        self.win.title = title.trim().to_string();

        let sub_open = self.sub.is_some();
        let result_text: Option<String> = match &self.result {
            Some(Err(e)) if !matches!(e, SzError::Aborted) && d.errors.is_empty() => {
                let t = e.to_string();
                if t.is_empty() { None } else { Some(t) }
            }
            _ => None,
        };
        let ok_message = self.job.ok_message.clone();
        let mut out = None;
        let shared = self.job.shared.clone();
        let mut toggle_bg = false;
        let mut ask_cancel = false;
        let (xs, ys) = layout();
        let closed = show(ctx, &mut self.win, enabled && !sub_open, (), |ui, full| {
            let o = full.min;
            let x0s = 90.0;
            let x1s = 72.0;
            let x1 = M + x0s;
            let x3 = xs - M - x1s;
            let x2 = x3 - 90.0;
            let ys_row = |i: f32| M + i * K;
            let labels_l = ["Elapsed time:", "Remaining time:", "Files:", "", "Errors:"];
            let labels_r = ["Total size:", "Speed:", "Processed:", "Compressed size:", "Compression ratio:"];
            let num_errors = d.errors.len();
            for (i, l) in labels_l.iter().enumerate() {
                if i == 4 && num_errors == 0 {
                    continue;
                }
                label(ui, dlu(o, M, ys_row(i as f32), x0s, 8.0), l, egui::Align::Min, true);
            }
            for (i, l) in labels_r.iter().enumerate() {
                label(ui, dlu(o, x2, ys_row(i as f32), 90.0, 8.0), l, egui::Align::Min, true);
            }
            let secs = elapsed.as_secs();
            let mut vals_l = [format::time_span_string(secs), String::new(), String::new(), String::new(), String::new()];
            if progress_completed != 0 && progress_total != u64::MAX {
                let rem = if progress_completed < progress_total {
                    (elapsed.as_millis() * (progress_total - progress_completed) as u128 / progress_completed as u128 / 1000) as u64
                } else {
                    0
                };
                vals_l[1] = format::time_span_string(rem);
            }
            vals_l[2] = d.files_done.to_string();
            if d.files_total != u64::MAX {
                vals_l[3] = format!(" / {}", d.files_total);
            }
            if num_errors > 0 {
                vals_l[4] = num_errors.to_string();
            }
            for (i, v) in vals_l.iter().enumerate() {
                value_text(ui, dlu(o, x1, ys_row(i as f32), x1s, 8.0), v, Align2::RIGHT_CENTER);
            }
            let size_or_empty = |v: u64| {
                if v == u64::MAX { String::new() } else { format::progress_size_string(v) }
            };
            let mut vals_r = [size_or_empty(d.total), String::new(), String::new(), String::new(), String::new()];
            if d.completed != 0 {
                let ms = elapsed.as_millis().max(1) as u64;
                vals_r[1] = format::speed_string(((d.completed as u128 * 1000) / ms as u128) as u64);
            }
            let (pack, unpack) = if compressing { (d.out_size, d.in_size) } else { (d.in_size, d.out_size) };
            if unpack == u64::MAX && pack == u64::MAX {
                vals_r[2] = format::progress_size_string(d.completed);
            } else {
                vals_r[2] = size_or_empty(unpack);
                vals_r[3] = size_or_empty(pack);
                if pack != u64::MAX && unpack != u64::MAX && unpack != 0 {
                    vals_r[4] = format!("{}%", pack as u128 * 100 / unpack as u128);
                }
            }
            for (i, v) in vals_r.iter().enumerate() {
                value_text(ui, dlu(o, x3, ys_row(i as f32), x1s, 8.0), v, Align2::RIGHT_CENTER);
            }
            let z3 = ys_row(4.0) + K + 1.0;
            let z2 = z3 + K + 1.0;
            let z1 = z2 + 24.0;
            let z0 = z1 + 16.0 + M;
            value_text(ui, dlu(o, M, z3, XC, 8.0), &format::reduce_string(&d.status, 70), Align2::LEFT_CENTER);
            // current file: directory on the first line, name on the second
            let (s1, s2) = match d.current_file.rfind('/') {
                Some(p) => (&d.current_file[..p + 1], &d.current_file[p + 1..]),
                None => ("", d.current_file.as_str()),
            };
            let fr = dlu(o, M, z2, XC, 24.0);
            ui.painter().with_clip_rect(fr).text(fr.min, Align2::LEFT_TOP, format::reduce_string(s1, 70), font(), TEXT);
            ui.painter().with_clip_rect(fr).text(
                fr.min + egui::vec2(0.0, 14.0),
                Align2::LEFT_TOP,
                format::reduce_string(s2, 70),
                font(),
                TEXT,
            );
            let frac = match percent {
                Some(_) if progress_total != u64::MAX && progress_total != 0 => {
                    progress_completed.min(progress_total) as f32 / progress_total as f32
                }
                _ if finished => 1.0,
                _ => 0.0,
            };
            progress_bar(ui, dlu(o, M, z1, XC, 16.0), frac);
            // Messages list
            let mut lines: Vec<String> = d.errors.clone();
            if let Some(m) = &result_text {
                lines.push(m.clone());
            }
            if let Some(m) = &d.final_message {
                lines.push(m.clone());
            }
            if finished
                && lines.is_empty()
                && let Some(m) = &ok_message
            {
                lines.push(m.clone());
            }
            if !lines.is_empty() {
                let lr = dlu(o, M, z0, XC, 48.0);
                white_box(ui, lr);
                ui.scope_builder(egui::UiBuilder::new().max_rect(lr.shrink(2.0)), |ui| {
                    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                        for (i, l) in lines.iter().enumerate() {
                            let text = if lines.len() > 1 { format!("{}  {}", i + 1, l) } else { l.clone() };
                            ui.add(egui::Label::new(egui::RichText::new(text).font(font()).color(TEXT)).wrap());
                        }
                    });
                });
            }
            let bx1 = xs - M - BXS_P;
            let bx2 = bx1 - M - BXS_P;
            let bx3 = bx2 - M - BXS_P;
            let by = ys - M - BYS;
            if finished {
                if button(ui, dlu(o, bx1, by, BXS_P, BYS), "&Close", true, true).clicked()
                    || super::enter_pressed(ui)
                    || super::escape_pressed(ui)
                {
                    out = Some(());
                }
            } else {
                if button(ui, dlu(o, bx3, by, BXS_P, BYS), if self_bg(&shared) { "&Foreground" } else { "&Background" }, true, true)
                    .clicked()
                {
                    toggle_bg = true;
                }
                if button(ui, dlu(o, bx2, by, BXS_P, BYS), if paused { "&Continue" } else { "&Pause" }, true, false).clicked() {
                    shared.set_paused(!paused);
                }
                if button(ui, dlu(o, bx1, by, BXS_P, BYS), "Cancel", true, false).clicked() || super::escape_pressed(ui) {
                    ask_cancel = true;
                }
            }
            let _ = Rect::NOTHING;
            let _ = Stroke::NONE;
            let _ = pos2(0.0, 0.0);
            None::<()>
        });
        // The window close button acts like Cancel / Close.
        if closed.is_some() {
            if finished {
                out = Some(());
            } else {
                ask_cancel = true;
            }
        }
        if toggle_bg {
            self.job.background = !self.job.background;
            BG.store(self.job.background, std::sync::atomic::Ordering::Relaxed);
        }
        if ask_cancel && self.sub.is_none() {
            self.was_paused_before_ask = paused;
            self.job.shared.set_paused(true);
            self.sub = Some(Sub::AskCancel(MsgBox::new(
                "RustyZip",
                "Are you sure you want to cancel?",
                Some(MsgIcon::Question),
                MsgButtons::YesNoCancel,
            )));
        }
        if out.is_some() {
            return self.result.take();
        }
        None
    }
}

static BG: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
fn self_bg(_s: &std::sync::Arc<crate::progress::ProgressShared>) -> bool {
    BG.load(std::sync::atomic::Ordering::Relaxed)
}

use super::*;
use crate::history::{Archive, MB, Store};

pub(super) struct HistoryUi {
    pub store: Option<Store>,
    pub limit: Entity<InputState>,
    pub saved: Option<CaptureRollbackSnapshot>,
    pub range: Option<(u64, u64)>,
    pub busy: bool,
    pub message: String,
    pub confirm: bool,
}
impl HistoryUi {
    pub fn new(mb: u32, enabled: bool, window: &mut Window, cx: &mut Context<WirefinApp>) -> Self {
        let limit = cx.new(|cx| {
            let mut s = InputState::new(window, cx);
            s.set_value(mb.to_string(), window, cx);
            s
        });
        Self {
            store: enabled.then(|| Archive::local(mb).ok()).flatten(),
            limit,
            saved: None,
            range: None,
            busy: false,
            message: String::new(),
            confirm: false,
        }
    }
}
impl WirefinApp {
    pub(super) fn leave_history(&mut self) {
        if let Some(old) = self.history.saved.take() {
            self.flows = old.flows;
            self.pinned_flows = old.pinned_flows;
            self.flow_sslkeylogs = old.flow_sslkeylogs;
            self.embedded_keylog = old.embedded_keylog;
            self.selection = old.selection;
            self.source_label = old.source_label;
            self.history.range = None;
            self.history.message.clear();
            self.refresh_expert_counts();
            self.invalidate_deep_flow_cache();
            self.reconcile_selection();
        }
    }
    pub(super) fn browse_history(
        &mut self,
        from: Option<u64>,
        older: bool,
        target: Option<PathBuf>,
        cx: &mut Context<Self>,
    ) {
        if self.history.busy {
            return;
        }
        let Some(store) = self.history.store.clone() else {
            self.history.message = self.t("history.error").into();
            cx.notify();
            return;
        };
        let mut filter = self.filter.clone();
        let expr = match evaluate_combined_filter(&self.applied_filter_chips, &filter.search_text) {
            CombinedFilterPlan::Expr {
                expr,
                extra_plain_text,
                ..
            } => {
                filter.search_text = extra_plain_text.unwrap_or_default();
                Some(expr)
            }
            CombinedFilterPlan::Invalid(_) => return,
            CombinedFilterPlan::PlainText(q) => {
                filter.search_text = q;
                None
            }
            CombinedFilterPlan::Empty => None,
        };
        let filtered =
            expr.is_some() || filter.has_active_chips() || !filter.search_text.trim().is_empty();
        let export = target.is_some();
        let generation = self.capture_generation;
        self.history.busy = true;
        self.history.message = self.t("history.busy").into();
        cx.notify();
        let job = cx.background_executor().spawn(async move {
            crate::history::scan(
                &store,
                from,
                older,
                target.as_deref(),
                |f| filter.matches(f) && expr.as_ref().is_none_or(|e| e.matches(f)),
                filtered,
            )
        });
        cx.spawn(async move |this, cx| {
            let result = job.await;
            let _ = this.update(cx, |app, cx| {
                app.history.busy = false;
                app.history.message.clear();
                cx.notify();
                if generation != app.capture_generation {
                    return;
                }
                match result {
                    Ok(Some(page)) => {
                        if app.history.saved.is_none() {
                            app.history.saved = Some(CaptureRollbackSnapshot {
                                // History replaces only the visible flows. Acquisition stays live.
                                live: Default::default(),
                                live_node_workers: Vec::new(),
                                loaded_raw_packets: Vec::new(),
                                primary_capture_node_hint: None,
                                node_clock_offsets: Default::default(),
                                flows: std::mem::take(&mut app.flows),
                                source_label: app.source_label.clone(),
                                active_capture_label: app.active_capture_label.clone(),
                                selection: app.selection.clone(),
                                embedded_keylog: app.embedded_keylog.take(),
                                flow_sslkeylogs: std::mem::take(&mut app.flow_sslkeylogs),
                                pinned_flows: std::mem::take(&mut app.pinned_flows),
                            });
                        }
                        app.history.range = Some((page.start, page.end));
                        app.flows = page.flows;
                        app.pinned_flows.clear();
                        app.flow_sslkeylogs.clear();
                        app.selection = SelectionState::new();
                        app.selection.selected_flow = app.flows.first().map(|f| f.id);
                        app.source_label = app.t("history.title").into();
                        app.collapsed_stages.clear();
                        app.flows_render_limit = 120;
                        app.refresh_expert_counts();
                        app.invalidate_deep_flow_cache();
                        app.reconcile_selection();
                    }
                    Ok(None) => {
                        app.history.message = app
                            .t(if export {
                                "history.done"
                            } else {
                                "history.empty"
                            })
                            .into()
                    }
                    Err(e) => {
                        app.history.message = app
                            .t(if e.kind() == std::io::ErrorKind::NotFound {
                                "history.empty"
                            } else {
                                "history.error"
                            })
                            .into()
                    }
                }
            });
        })
        .detach();
    }
    fn export_history(&mut self, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_new_path(&default_dialog_directory(), Some("history.pcapng"));
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(path))) = rx.await {
                let _ = this.update(cx, |app, cx| {
                    app.browse_history(None, false, Some(ensure_pcapng_extension(path)), cx)
                });
            }
        })
        .detach();
    }
    pub(super) fn history_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let pal = ui_palette(cx.theme().mode.is_dark());
        h_flex()
            .bg(pal.shell)
            .px_3()
            .gap_2()
            .items_center()
            .child(
                div()
                    .text_size(tokens::FONT_COMPACT)
                    .text_color(pal.primary)
                    .child(self.t("history.title")),
            )
            .when_some(self.history.range, |row, (start, end)| {
                row.child(
                    action_btn_ghost("history-back", self.t("history.older"), pal).on_click(
                        cx.listener(move |app, _, _, cx| {
                            app.browse_history(Some(start), true, None, cx)
                        }),
                    ),
                )
                .child(
                    action_btn_ghost("history-next", self.t("history.newer"), pal).on_click(
                        cx.listener(move |app, _, _, cx| {
                            app.browse_history(Some(end), false, None, cx)
                        }),
                    ),
                )
                .child(
                    action_btn_ghost("history-latest", self.t("history.latest"), pal).on_click(
                        cx.listener(|app, _, _, cx| app.browse_history(None, true, None, cx)),
                    ),
                )
            })
            .child(
                action_btn_ghost("history-export", self.t("history.export"), pal)
                    .on_click(cx.listener(|app, _, _, cx| app.export_history(cx))),
            )
            .child(
                div()
                    .flex_1()
                    .truncate()
                    .text_size(tokens::FONT_CAPTION)
                    .child(self.history.message.clone()),
            )
            .child(
                action_btn_ghost("history-return", self.t("history.return"), pal).on_click(
                    cx.listener(|app, _, _, cx| {
                        if !app.history.busy {
                            app.leave_history();
                            app.history.message.clear();
                            cx.notify()
                        }
                    }),
                ),
            )
    }
    fn change_history(&mut self, clear: bool, cx: &mut Context<Self>) {
        if self.history.busy || self.capture_running {
            return;
        }
        let Some(store) = self.history.store.clone() else {
            self.settings_status = Some(self.t("history.error").into());
            cx.notify();
            return;
        };
        let mb = if clear {
            self.app_settings.history_mb
        } else {
            let Some(n) = self
                .history
                .limit
                .read(cx)
                .value()
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|n| (1..=2048).contains(n))
            else {
                self.settings_status = Some(self.t("history.invalid").into());
                cx.notify();
                return;
            };
            n
        };
        self.leave_history();
        self.history.confirm = false;
        self.history.busy = true;
        self.settings_status = Some(self.t("history.busy").into());
        cx.notify();
        let job = cx.background_executor().spawn(async move {
            let mut archive = store.lock().unwrap();
            if clear {
                archive.clear()
            } else {
                archive.resize(mb as u64 * MB)
            }
        });
        cx.spawn(async move |this, cx| {
            let result = job.await;
            let _ = this.update(cx, |app, cx| {
                app.history.busy = false;
                if result.is_ok() {
                    if let Some(store) = &app.history.store
                        && let Ok(archive) = store.try_lock()
                    {
                        app.live.metrics.disk = archive.used_mb();
                        app.live.metrics.rotated = false;
                    }
                    app.app_settings.history_mb = mb;
                    app.settings_status = Some(
                        if app.app_settings.save().is_ok() {
                            app.t("history.done")
                        } else {
                            app.t("history.error")
                        }
                        .into(),
                    );
                } else {
                    app.settings_status = Some(app.t("history.error").into())
                }
                cx.notify();
            });
        })
        .detach();
    }
    fn toggle_history(&mut self, cx: &mut Context<Self>) {
        if self.capture_running || self.history.busy {
            return;
        }
        let enable = !self.app_settings.history_enabled;
        let store = if enable {
            match Archive::local(self.app_settings.history_mb) {
                Ok(store) => Some(store),
                Err(_) => {
                    self.settings_status = Some(self.t("history.error").into());
                    cx.notify();
                    return;
                }
            }
        } else {
            None
        };
        self.app_settings.history_enabled = enable;
        if self.app_settings.save().is_err() {
            self.app_settings.history_enabled = !enable;
            self.settings_status = Some(self.t("history.error").into());
        } else {
            self.leave_history();
            self.history.store = store;
            self.history.confirm = false;
            self.history.message.clear();
            self.settings_status = None;
        }
        cx.notify();
    }
    pub(super) fn history_settings(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let pal = ui_palette(cx.theme().mode.is_dark());
        let locked = self.capture_running || self.history.busy;
        v_flex()
            .gap_2()
            .when_some(self.settings_status.clone(), |el, msg| {
                el.child(
                    div()
                        .text_size(tokens::FONT_CAPTION)
                        .text_color(pal.muted)
                        .child(msg),
                )
            })
            .child(
                div()
                    .text_size(tokens::FONT_SUBHEAD)
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(format!(
                        "{} · {} MB",
                        self.t("history.title"),
                        self.app_settings.history_mb
                    )),
            )
            .child(
                div()
                    .text_size(tokens::FONT_CAPTION)
                    .text_color(pal.muted)
                    .child(self.t("history.help")),
            )
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(
                        action_btn_ghost(
                            "history-eco",
                            self.t(if self.app_settings.capture_eco {
                                "history.eco_on"
                            } else {
                                "history.eco_off"
                            }),
                            pal,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            let old = this.app_settings.capture_eco;
                            this.app_settings.capture_eco = !old;
                            if this.app_settings.save().is_err() {
                                this.app_settings.capture_eco = old;
                                this.settings_status = Some(this.t("history.error").into());
                            } else {
                                this.settings_status = None;
                                this.update_live_activity();
                            }
                            cx.notify();
                        })),
                    )
                    .child(
                        div()
                            .flex_1()
                            .text_size(tokens::FONT_CAPTION)
                            .text_color(pal.muted)
                            .child(self.t("history.eco_hint")),
                    ),
            )
            .child(
                div()
                    .text_size(tokens::FONT_CAPTION)
                    .child(self.t("history.notice")),
            )
            .when(locked, |el| el.child(self.t("history.locked")))
            .when(!locked, |el| {
                el.child(
                    action_btn_ghost(
                        "history-toggle",
                        self.t(if self.app_settings.history_enabled {
                            "history.disable"
                        } else {
                            "history.enable"
                        }),
                        pal,
                    )
                    .on_click(cx.listener(|app, _, _, cx| app.toggle_history(cx))),
                )
            })
            .when(
                self.app_settings.history_enabled && self.history.store.is_none(),
                |el| el.child(self.t("history.error")),
            )
            .when(self.history.store.is_some() && !locked, |el| {
                el.child(h_flex().gap_1().children(
                    [50, 100, 250, 500, 1024, 2048].into_iter().map(|n| {
                        action_btn_ghost(
                            ("size", n as usize),
                            if n >= 1024 {
                                format!("{} GB", n / 1024)
                            } else {
                                format!("{n} MB")
                            },
                            pal,
                        )
                        .on_click(cx.listener(
                            move |this, _, window, cx| {
                                this.history
                                    .limit
                                    .update(cx, |s, cx| s.set_value(n.to_string(), window, cx));
                            },
                        ))
                    }),
                ))
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(div().w(px(96.)).child(wf_input(&self.history.limit)))
                        .child("MB")
                        .when(!locked, |row| {
                            row.child(
                                action_btn_ghost("history-save", self.t("history.apply"), pal)
                                    .on_click(
                                        cx.listener(|this, _, _, cx| {
                                            this.change_history(false, cx)
                                        }),
                                    ),
                            )
                            .child(
                                action_btn_ghost(
                                    "history-delete",
                                    self.t(if self.history.confirm {
                                        "history.confirm"
                                    } else {
                                        "history.clear"
                                    }),
                                    pal,
                                )
                                .on_click(cx.listener(
                                    |app, _, _, cx| {
                                        if app.history.confirm {
                                            app.change_history(true, cx)
                                        } else {
                                            app.history.confirm = true;
                                            cx.notify()
                                        }
                                    },
                                )),
                            )
                        }),
                )
            })
    }
}

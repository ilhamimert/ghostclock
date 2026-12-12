//! Metrik dışa aktarım — Prometheus `/metrics`.
//!
//! Metrik isimleri mimari §12.1 ile birebir. Kardinalite: per-stream YOK;
//! essence-sınıfı özet.

use anyhow::Result;
use ghostclock_core::abi::{GC_ESS_ANC, GC_ESS_AUDIO, GC_ESS_VIDEO};
use ghostclock_core::config::Leg;
use ghostclock_core::pipeline::{LegPipeline, Report};
use ghostclock_core::rtp::RtpWindow;
use metrics::{counter, gauge, Label};
use metrics_exporter_prometheus::PrometheusBuilder;

pub struct Exporter;

fn essence_name(essence: u8) -> &'static str {
    match essence {
        GC_ESS_VIDEO => "video",
        GC_ESS_AUDIO => "audio",
        GC_ESS_ANC => "anc",
        _ => "unknown",
    }
}

impl Exporter {
    pub fn start(listen: &str) -> Result<Self> {
        let addr: std::net::SocketAddr = listen.parse()?;
        PrometheusBuilder::new()
            .with_http_listener(addr)
            .install()
            .map_err(|e| anyhow::anyhow!("prometheus exporter: {e}"))?;
        gauge!("ghostclock_agent_up").set(1.0);
        Ok(Self)
    }

    pub fn publish(&self, node: &str, lane: &LegPipeline, report: &Report) {
        let leg = match lane.leg {
            Leg::A => "A",
            Leg::B => "B",
            Leg::Unknown => "unknown",
        };
        let labels = vec![
            Label::new("node", node.to_owned()),
            Label::new("iface", lane.iface.clone()),
            Label::new("leg", leg),
        ];
        let set = |name: &'static str, v: f64| gauge!(name, labels.clone()).set(v);
        let out = &report.out;
        set("ghostclock_offset_from_master_ns", out.offset_ns as f64);
        set("ghostclock_offset_confidence_ns", out.offset_conf_ns as f64);
        set("ghostclock_mean_path_delay_ns", out.mean_path_delay_ns);
        set("ghostclock_health_score", out.health);
        set("ghostclock_state", lane.state() as u8 as f64);
        set("ghostclock_anomaly_score", out.anomaly_score);
        set("ghostclock_confidence", out.confidence);
        set(
            "ghostclock_tier_disagreement_ns",
            report.inputs.tier_disagreement_ns as f64,
        );
        set(
            "ghostclock_correction_field_ns",
            lane.last_correction_ns() as f64,
        );
        if let Some(p) = report.sync_pdv_ns {
            set("ghostclock_ptp_sync_pdv_ns", p as f64);
        }
        if let Some(p) = report.rtp.pdv_ns {
            set("ghostclock_rtp_pdv_p999_ns", p as f64);
        }
        if let Some(s) = report.rtp.leg_skew_ns {
            set("ghostclock_st2022_7_leg_skew_ns", s as f64);
        }
        counter!("ghostclock_ptp_seq_gap_total", labels.clone())
            .absolute(lane.engine().msg_health().gaps_total());
        counter!("ghostclock_gm_identity_changes_total", labels)
            .absolute(lane.engine().gm().identity_changes());
    }

    pub fn count_rtp(&self, node: &str, w: &RtpWindow) {
        let labels = vec![
            Label::new("node", node.to_owned()),
            Label::new("essence_class", essence_name(w.essence)),
        ];
        counter!("ghostclock_rtp_packets_total", labels.clone()).increment(w.recv.into());
        counter!("ghostclock_rtp_loss_total", labels.clone()).increment(w.lost.into());
        counter!("ghostclock_rtp_reorder_total", labels).increment(w.reorder.into());
    }

    pub fn publish_gm(
        &self,
        node: &str,
        gm_identity: u64,
        clock_class: u8,
        variance: u16,
        time_traceable: bool,
    ) {
        let labels = vec![
            Label::new("node", node.to_owned()),
            Label::new("gm_identity", format!("{gm_identity:016x}")),
        ];
        gauge!("ghostclock_gm_clock_class", labels.clone()).set(f64::from(clock_class));
        gauge!("ghostclock_gm_offset_scaled_log_variance", labels.clone()).set(f64::from(variance));
        gauge!("ghostclock_gm_time_traceable", labels).set(f64::from(u8::from(time_traceable)));
    }
}

//! Metrik dışa aktarım — Prometheus `/metrics`.
//!
//! Metrik isimleri mimari §12.1 ile birebir. Kardinalite: per-stream YOK;
//! essence-sınıfı özet.

use std::time::Duration;

use anyhow::Result;
use ghostclock_core::abi::{GC_ESS_ANC, GC_ESS_AUDIO, GC_ESS_VIDEO};
use ghostclock_core::config::Leg;
use ghostclock_core::pipeline::{LegPipeline, Report};
use ghostclock_core::ptp4l::{msg_type_name, PortServiceStatsNp, Ptp4lSnapshot};
use ghostclock_core::rtp::RtpWindow;
use metrics::{counter, gauge, Label};
use metrics_exporter_prometheus::PrometheusBuilder;
use metrics_util::MetricKindMask;

/// Bu süre güncellenmeyen gauge serisi silinir (ör. GM değişince eski GM'inki).
const GAUGE_IDLE: Duration = Duration::from_secs(120);
const MSG_TYPES: usize = 16;
const TIMEOUT_KINDS: [&str; 8] = [
    "announce",
    "sync",
    "delay",
    "unicast_grant",
    "unicast_request",
    "master_announce",
    "master_sync",
    "qualification",
];

/// ptp4l sayaçlarının son görülen değerleri (bacak başına).
#[derive(Default)]
pub struct Ptp4lCounters {
    rx: [u64; MSG_TYPES],
    tx: [u64; MSG_TYPES],
    timeouts: [u64; TIMEOUT_KINDS.len()],
}

/// ptp4l yeniden başlayınca sayaçları sıfırlanır; Prometheus sayacı ise yalnız
/// artabilir. Bu yüzden mutlak değer değil FARK eklenir.
fn counter_delta(previous: &mut u64, current: u64) -> u64 {
    let delta = current.checked_sub(*previous).unwrap_or(current);
    *previous = current;
    delta
}

fn timeout_values(s: &PortServiceStatsNp) -> [u64; TIMEOUT_KINDS.len()] {
    [
        s.announce_timeout,
        s.sync_timeout,
        s.delay_timeout,
        s.unicast_service_grant_timeout,
        s.unicast_request_timeout,
        s.master_announce_timeout,
        s.master_sync_timeout,
        s.qualification_timeout,
    ]
}

fn iface_labels(node: &str, iface: &str) -> Vec<Label> {
    vec![
        Label::new("node", node.to_owned()),
        Label::new("iface", iface.to_owned()),
    ]
}

fn with_label(mut labels: Vec<Label>, key: &'static str, value: &'static str) -> Vec<Label> {
    labels.push(Label::new(key, value));
    labels
}

pub struct Exporter {
    bpf_info: Vec<Label>,
}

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
            .idle_timeout(MetricKindMask::GAUGE, Some(GAUGE_IDLE))
            .install()
            .map_err(|e| anyhow::anyhow!("prometheus exporter: {e}"))?;
        gauge!("ghostclock_agent_up").set(1.0);
        Ok(Self {
            bpf_info: Vec::new(),
        })
    }

    /// Yüklenen eBPF programının kimliği; `bpftool prog show` ile karşılaştırılır.
    pub fn set_bpf_info(&mut self, node: &str, sha256: &str, program: Option<(u32, String)>) {
        let (id, tag) = program.map_or_else(
            || ("unknown".to_owned(), "unknown".to_owned()),
            |(id, tag)| (id.to_string(), tag),
        );
        self.bpf_info = vec![
            Label::new("node", node.to_owned()),
            Label::new("sha256", sha256.to_owned()),
            Label::new("prog_tag", tag),
            Label::new("prog_id", id),
        ];
        self.heartbeat();
    }

    /// Bir kez ayarlanan gauge'lar boşta kalma süresiyle silinmesin diye yinelenir.
    pub fn heartbeat(&self) {
        gauge!("ghostclock_agent_up").set(1.0);
        if !self.bpf_info.is_empty() {
            gauge!("ghostclock_bpf_info", self.bpf_info.clone()).set(1.0);
        }
    }

    pub fn publish_ptp4l(
        &self,
        node: &str,
        iface: &str,
        snapshot: &Ptp4lSnapshot,
        last: &mut Ptp4lCounters,
    ) {
        let base = iface_labels(node, iface);
        if let Some(stats) = &snapshot.port_stats {
            let previous = last.rx.iter_mut().zip(last.tx.iter_mut());
            let current = stats.rx.iter().zip(stats.tx.iter());
            for (i, ((last_rx, last_tx), (&rx, &tx))) in previous.zip(current).enumerate() {
                let Some(name) = msg_type_name(i) else {
                    continue;
                };
                let labels = with_label(base.clone(), "msg_type", name);
                counter!("ghostclock_ptp4l_rx_msgs_total", labels.clone())
                    .increment(counter_delta(last_rx, rx));
                counter!("ghostclock_ptp4l_tx_msgs_total", labels)
                    .increment(counter_delta(last_tx, tx));
            }
        }
        if let Some(stats) = &snapshot.service_stats {
            let values = timeout_values(stats);
            for ((kind, value), previous) in
                TIMEOUT_KINDS.iter().zip(values).zip(&mut last.timeouts)
            {
                let labels = with_label(base.clone(), "kind", kind);
                counter!("ghostclock_ptp4l_timeouts_total", labels)
                    .increment(counter_delta(previous, value));
            }
        }
    }

    pub fn publish_phc(&self, node: &str, iface: &str, offset_ns: i64, delay_ns: i64) {
        let labels = iface_labels(node, iface);
        gauge!("ghostclock_phc2sys_offset_ns", labels.clone()).set(offset_ns as f64);
        gauge!("ghostclock_phc_read_delay_ns", labels).set(delay_ns as f64);
    }

    pub fn publish_recalibration_samples(&self, node: &str, iface: &str, samples: u64) {
        gauge!(
            "ghostclock_recalibration_samples",
            iface_labels(node, iface)
        )
        .set(samples as f64);
    }

    pub fn publish_storage_errors(&self, node: &str, total: u64) {
        let labels = vec![Label::new("node", node.to_owned())];
        counter!("ghostclock_storage_write_errors_total", labels).absolute(total);
    }

    /// Geçerli offset eşikleri ve unicast sayaçları.
    fn publish_lane_extras(&self, node: &str, lane: &LegPipeline) {
        let base = iface_labels(node, &lane.iface);
        let t = lane.thresholds();
        for (kind, value) in [
            ("suspect", t.suspect_offset_ns),
            ("degraded", t.degraded_offset_ns),
            ("critical", t.critical_offset_ns),
        ] {
            let labels = with_label(base.clone(), "kind", kind);
            gauge!("ghostclock_threshold_ns", labels).set(value as f64);
        }
        let u = lane.engine().msg_health().unicast();
        counter!("ghostclock_ptp_unicast_msgs_total", base.clone()).absolute(u.unicast_msgs);
        counter!("ghostclock_ptp_unicast_requests_total", base.clone()).absolute(u.requests);
        counter!("ghostclock_ptp_unicast_grants_total", base.clone()).absolute(u.grants);
        counter!("ghostclock_ptp_unicast_denials_total", base.clone()).absolute(u.denials);
        counter!("ghostclock_ptp_unicast_cancels_total", base).absolute(u.cancels);
    }

    pub fn publish(&self, node: &str, lane: &LegPipeline, report: &Report) {
        self.publish_lane_extras(node, lane);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_delta_survives_a_source_restart() {
        let mut last = 0;
        assert_eq!(counter_delta(&mut last, 5), 5);
        assert_eq!(counter_delta(&mut last, 7), 2);
        assert_eq!(counter_delta(&mut last, 7), 0);
        assert_eq!(counter_delta(&mut last, 1), 1);
    }
}

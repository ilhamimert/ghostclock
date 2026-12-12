//! linuxptp yönetim protokolü — mesaj kurma + parse (platform-bağımsız).
//!
//! `ptp4l` salt-okunur UDS'e (`uds_ro_address` / `/var/run/ptp4lro`) gönderilecek
//! MANAGEMENT GET mesajlarını kurar ve yanıt TLV'lerini parse eder.
//! Datasetler: TIME_STATUS_NP, CURRENT_DATA_SET, PARENT_DATA_SET, PORT_DATA_SET,
//! PORT_STATS_NP, PORT_SERVICE_STATS_NP (mimari §5.2).
//!
//! **Bu dosyadaki her sabit ve byte-offset, gerçek `ptp4l` (linuxptp 4.0,
//! Ubuntu 24.04) trafiğine karşı `strace` ile yakalanıp doğrulanmıştır** —
//! IEEE 1588 spesifikasyonundan tahmin edilmemiştir. (linuxptp tuhaflığı:
//! `_NP` istatistik sayaçları little-endian, portIdentity ise big-endian.)
//! Aşağıdaki testler o ham
//! baytları fixture olarak kullanır (bkz `tests` modülü).
//!
//! Soket I/O (AF_UNIX) bilerek burada YOK — `daemon/src/ptp4l_client.rs`'te
//! (Linux'a özgü, `core`'un platform-bağımsızlığını bozmamak için).

#![allow(dead_code)]

use anyhow::{anyhow, bail, Result};

// --- IEEE 1588 management ID'leri (gerçek ptp4l trafiğinden doğrulandı) ----
pub const MID_DEFAULT_DATA_SET: u16 = 0x2000;
pub const MID_CURRENT_DATA_SET: u16 = 0x2001; // DİKKAT: 0x2000 DEĞİL (DEFAULT_DATA_SET'in ID'si o)
pub const MID_PARENT_DATA_SET: u16 = 0x2002;
pub const MID_PORT_DATA_SET: u16 = 0x2004;
// linuxptp _NP (non-portable) uzantıları
pub const MID_TIME_STATUS_NP: u16 = 0xC000;
pub const MID_PORT_STATS_NP: u16 = 0xC005;
pub const MID_PORT_SERVICE_STATS_NP: u16 = 0xC007;

const HEADER_LEN: usize = 34;
const BODY_PREFIX_LEN: usize = 14; // targetPortIdentity(10)+startingBoundaryHops(1)+boundaryHops(1)+action(1)+reserved(1)
const TLV_HDR_LEN: usize = 6; // tlvType(2)+lengthField(2)+managementId(2)
const MANAGEMENT_TLV_TYPE: u16 = 0x0001;
const MANAGEMENT_ERROR_STATUS_TLV_TYPE: u16 = 0x0002;

const PORT_IDENTITY_LEN: usize = 10; // clockIdentity(8)+portNumber(2)
const MSG_TYPE_COUNT: usize = 16;
const SERVICE_COUNTERS: usize = 10;
const PORT_STATS_LEN: usize = PORT_IDENTITY_LEN + 2 * MSG_TYPE_COUNT * 8; // = 266
const SERVICE_STATS_LEN: usize = PORT_IDENTITY_LEN + SERVICE_COUNTERS * 8; // = 90

/// managementId -> dataField boyutu. Gerçek `pmc` bir GET isteğinde bile
/// dataField'i RESPONSE ile aynı boyutta sıfır-doldurulmuş gönderiyor
/// (linuxptp'nin kendi implementasyon detayı — strace ile doğrulandı,
/// spekülasyon değil). Bilinmeyen ID için `None` -> boş dataField denenir.
pub fn expected_data_len(mgmt_id: u16) -> Option<usize> {
    match mgmt_id {
        MID_DEFAULT_DATA_SET => Some(20),
        MID_CURRENT_DATA_SET => Some(18),
        MID_PARENT_DATA_SET => Some(32),
        MID_PORT_DATA_SET => Some(26),
        MID_TIME_STATUS_NP => Some(50),
        MID_PORT_STATS_NP => Some(PORT_STATS_LEN),
        MID_PORT_SERVICE_STATS_NP => Some(SERVICE_STATS_LEN),
        _ => None,
    }
}

/// Bir MANAGEMENT GET isteği kur (ham bayt, gönderilmeye hazır).
/// `domain`: PTP domainNumber. `seq`: bu bağlantı için artan sequenceId.
pub fn build_get_request(domain: u8, seq: u16, mgmt_id: u16) -> Vec<u8> {
    let data_len = expected_data_len(mgmt_id).unwrap_or(0);
    let mut m = vec![0u8; HEADER_LEN + BODY_PREFIX_LEN + TLV_HDR_LEN + data_len];

    m[0] = 0x0D; // messageType = MANAGEMENT(0xD), majorSdoId = 0
    m[1] = 0x12; // versionPTP=2, minorVersionPTP=1 (gerçek ptp4l/pmc trafiğinden)
    let total_len = m.len() as u16;
    m[2..4].copy_from_slice(&total_len.to_be_bytes());
    m[4] = domain;
    // reserved1=0, flagField=0, correctionField=0, reserved2=0 (zaten sıfır)
    // sourcePortIdentity = 0 (ptp4l bunu yanıt yönlendirmesi için kullanmıyor;
    // yönlendirme AF_UNIX'in kendi soket adresiyle oluyor)
    m[30..32].copy_from_slice(&seq.to_be_bytes());
    // controlField (m[32]) = 0: 1588-2019'da kullanım dışı; pmc 4.0 da 0 gönderiyor
    m[33] = 0x7F; // logMessageInterval = management için sabit

    let body = &mut m[HEADER_LEN..];
    body[0..8].fill(0xFF); // targetPortIdentity.clockIdentity = tüm saatler (all-1)
    body[8..10].copy_from_slice(&0xFFFFu16.to_be_bytes()); // .portNumber = tümü
                                                           // startingBoundaryHops=0, boundaryHops=0 (pmc'nin "-b 0"una eşdeğer)
    body[12] = 0x00; // actionField = GET(0)
                     // reserved = 0

    let tlv = &mut body[BODY_PREFIX_LEN..];
    tlv[0..2].copy_from_slice(&MANAGEMENT_TLV_TYPE.to_be_bytes());
    let length_field = (2 + data_len) as u16;
    tlv[2..4].copy_from_slice(&length_field.to_be_bytes());
    tlv[4..6].copy_from_slice(&mgmt_id.to_be_bytes());
    // dataField zaten sıfır (Vec::from init)

    m
}

/// Gelen yönetim mesajını doğrula (messageType, sequenceId, actionField,
/// managementId, MANAGEMENT_ERROR_STATUS) ve dataField'i döndür.
pub fn parse_management_response(
    buf: &[u8],
    expected_seq: u16,
    expected_mgmt_id: u16,
) -> Result<Vec<u8>> {
    if buf.len() < HEADER_LEN + BODY_PREFIX_LEN + TLV_HDR_LEN {
        bail!("yanıt çok kısa: {} bayt", buf.len());
    }
    let msg_type = buf[0] & 0x0F;
    if msg_type != 0x0D {
        bail!(
            "beklenmeyen messageType: {:#x} (0xD bekleniyordu)",
            msg_type
        );
    }
    let seq = u16::from_be_bytes([buf[30], buf[31]]);
    if seq != expected_seq {
        bail!("sequenceId uyuşmuyor: beklenen {expected_seq}, gelen {seq}");
    }

    let body = &buf[HEADER_LEN..];
    let action = body[12] & 0x0F;
    let tlv = &body[BODY_PREFIX_LEN..];
    if tlv.len() < TLV_HDR_LEN {
        bail!("TLV başlığı eksik");
    }
    let tlv_type = u16::from_be_bytes([tlv[0], tlv[1]]);
    let length_field = u16::from_be_bytes([tlv[2], tlv[3]]) as usize;
    let mgmt_id = u16::from_be_bytes([tlv[4], tlv[5]]);

    if tlv_type == MANAGEMENT_ERROR_STATUS_TLV_TYPE {
        bail!("MANAGEMENT_ERROR_STATUS alındı (managementId={mgmt_id:#06x})");
    }
    if tlv_type != MANAGEMENT_TLV_TYPE {
        bail!("beklenmeyen tlvType: {tlv_type:#06x}");
    }
    if action != 2 {
        bail!("beklenmeyen actionField: {action} (2=RESPONSE bekleniyordu)");
    }
    if mgmt_id != expected_mgmt_id {
        bail!("managementId uyuşmuyor: beklenen {expected_mgmt_id:#06x}, gelen {mgmt_id:#06x}");
    }
    if length_field < 2 {
        bail!("geçersiz lengthField: {length_field}");
    }
    let data_len = length_field - 2;
    if tlv.len() < TLV_HDR_LEN + data_len {
        bail!(
            "TLV veri alanı eksik: {} < {}",
            tlv.len(),
            TLV_HDR_LEN + data_len
        );
    }
    Ok(tlv[TLV_HDR_LEN..TLV_HDR_LEN + data_len].to_vec())
}

/// TIME_STATUS_NP — üretim (Tier 0) ve monitor-only (Tier 2) offset kaynağı.
#[derive(Debug, Clone, Copy, Default)]
pub struct TimeStatusNp {
    pub master_offset_ns: i64,
    pub ingress_time_ns: i64,
    pub cumulative_scaled_rate_offset: i32,
    pub scaled_last_gm_phase_change: i32,
    pub gm_present: bool,
    pub gm_identity: u64,
}

/// CURRENT_DATA_SET — offsetFromMaster / meanPathDelay (fixed-point ns * 2^16).
#[derive(Debug, Clone, Copy, Default)]
pub struct CurrentDs {
    pub steps_removed: u16,
    pub offset_from_master_ns: f64,
    pub mean_path_delay_ns: f64,
}

/// PORT_STATS_NP — port başına mesaj tipi sayaçları (indeks = messageType).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PortStatsNp {
    pub port_number: u16,
    pub rx: [u64; MSG_TYPE_COUNT],
    pub tx: [u64; MSG_TYPE_COUNT],
}

/// PORT_SERVICE_STATS_NP — zaman aşımı ve uyuşmazlık sayaçları.
/// `unicast_service_grant_timeout`, pmc çıktısında `unicast_service_timeout`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PortServiceStatsNp {
    pub port_number: u16,
    pub announce_timeout: u64,
    pub sync_timeout: u64,
    pub delay_timeout: u64,
    pub unicast_service_grant_timeout: u64,
    pub unicast_request_timeout: u64,
    pub master_announce_timeout: u64,
    pub master_sync_timeout: u64,
    pub qualification_timeout: u64,
    pub sync_mismatch: u64,
    pub followup_mismatch: u64,
}

/// PARENT_DATA_SET — GM kalite alanları (Announce ile çapraz doğrulama).
#[derive(Debug, Clone, Copy, Default)]
pub struct ParentDs {
    pub gm_identity: u64,
    pub gm_clock_class: u8,
    pub gm_clock_accuracy: u8,
    pub gm_offset_scaled_log_variance: u16,
    pub gm_priority1: u8,
    pub gm_priority2: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortState {
    Initializing,
    Faulty,
    Disabled,
    Listening,
    PreMaster,
    Master,
    Passive,
    Uncalibrated,
    Slave,
    Unknown,
}

impl From<u8> for PortState {
    fn from(v: u8) -> Self {
        match v {
            1 => Self::Initializing,
            2 => Self::Faulty,
            3 => Self::Disabled,
            4 => Self::Listening,
            5 => Self::PreMaster,
            6 => Self::Master,
            7 => Self::Passive,
            8 => Self::Uncalibrated,
            9 => Self::Slave,
            _ => Self::Unknown,
        }
    }
}

/// Bir tur poll'un birleşik çıktısı.
#[derive(Debug, Clone, Default)]
pub struct Ptp4lSnapshot {
    pub time_status: Option<TimeStatusNp>,
    pub current: Option<CurrentDs>,
    pub parent: Option<ParentDs>,
    pub port_state: Option<PortState>,
    pub port_stats: Option<PortStatsNp>,
    pub service_stats: Option<PortServiceStatsNp>,
    /// servo: linuxptp state machine değil; basit türetme: port SLAVE ve
    /// GM mevcutsa "locked" say. Gerçek servo durumu (s0/s1/s2) için
    /// `PORT_DATA_SET`'in ötesinde ek telemetri gerekir (TODO).
    pub servo_locked: bool,
}

// --- wire parse yardımcıları -------------------------------------------------

/// `off` konumundan `N` baytlık alan; veri kısaysa hata (panik yok).
fn field<const N: usize>(b: &[u8], off: usize) -> Result<[u8; N]> {
    b.get(off..off.saturating_add(N))
        .and_then(|s| <[u8; N]>::try_from(s).ok())
        .ok_or_else(|| anyhow!("alan veri sınırının dışında: konum {off}, {N} bayt"))
}
fn be_i64(b: &[u8], off: usize) -> Result<i64> {
    field(b, off).map(i64::from_be_bytes)
}
fn be_u64(b: &[u8], off: usize) -> Result<u64> {
    field(b, off).map(u64::from_be_bytes)
}
fn be_i32(b: &[u8], off: usize) -> Result<i32> {
    field(b, off).map(i32::from_be_bytes)
}
fn be_u32(b: &[u8], off: usize) -> Result<u32> {
    field(b, off).map(u32::from_be_bytes)
}
fn be_u16(b: &[u8], off: usize) -> Result<u16> {
    field(b, off).map(u16::from_be_bytes)
}
fn byte(b: &[u8], off: usize) -> Result<u8> {
    field::<1>(b, off).map(|[v]| v)
}
/// linuxptp `_NP` sayaçları little-endian (yakalamayla doğrulandı).
fn le_counters<const N: usize>(b: &[u8], off: usize) -> Result<[u64; N]> {
    let mut out = [0u64; N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u64::from_le_bytes(field(b, off + i * 8)?);
    }
    Ok(out)
}

/// 1588 TimeInterval: işaretli, ns * 2^16.
fn time_interval_ns(b: &[u8], off: usize) -> Result<f64> {
    Ok(be_i64(b, off)? as f64 / 65536.0)
}

/// dataField layout (50 bayt, gerçek ptp4l'e karşı doğrulandı):
///   master_offset(8) ingress_time(8) cumulativeScaledRateOffset(4)
///   scaledLastGmPhaseChange(4) gmTimeBaseIndicator(2) lastGmPhaseChange(12)
///   gmPresent(4, Integer32 — 1 bayt DEĞİL, bu yüzden toplam 50 bayt tutuyor)
///   gmIdentity(8)
pub fn parse_time_status_np(data: &[u8]) -> Result<TimeStatusNp> {
    const LEN: usize = 8 + 8 + 4 + 4 + 2 + 12 + 4 + 8; // = 50
    if data.len() < LEN {
        bail!("TIME_STATUS_NP dataField kısa: {} < {LEN}", data.len());
    }
    // konumlar: 24..26 gmTimeBaseIndicator, 26..38 lastGmPhaseChange
    Ok(TimeStatusNp {
        master_offset_ns: be_i64(data, 0)?,
        ingress_time_ns: be_i64(data, 8)?,
        cumulative_scaled_rate_offset: be_i32(data, 16)?,
        scaled_last_gm_phase_change: be_i32(data, 20)?,
        gm_present: be_u32(data, 38)? != 0,
        gm_identity: be_u64(data, 42)?,
    })
}

/// dataField layout (18 bayt): stepsRemoved(2) offsetFromMaster(8) meanPathDelay(8)
pub fn parse_current_ds(data: &[u8]) -> Result<CurrentDs> {
    if data.len() < 18 {
        bail!("CURRENT_DATA_SET dataField kısa: {}", data.len());
    }
    Ok(CurrentDs {
        steps_removed: be_u16(data, 0)?,
        offset_from_master_ns: time_interval_ns(data, 2)?,
        mean_path_delay_ns: time_interval_ns(data, 10)?,
    })
}

/// dataField layout (32 bayt, gerçek ptp4l'e karşı doğrulandı):
///   parentPortIdentity.clockIdentity(8) .portNumber(2)
///   parentStats(1) reserved(1)
///   observedParentOffsetScaledLogVariance(2) observedParentClockPhaseChangeRate(4)
///   grandmasterPriority1(1)
///   grandmasterClockClass(1) grandmasterClockAccuracy(1) grandmasterOffsetScaledLogVariance(2)
///   grandmasterPriority2(1)
///   grandmasterIdentity(8)   <-- EN SONDA, quality'den ÖNCE DEĞİL
pub fn parse_parent_ds(data: &[u8]) -> Result<ParentDs> {
    const LEN: usize = 8 + 2 + 1 + 1 + 2 + 4 + 1 + 1 + 1 + 2 + 1 + 8; // = 32
    if data.len() < LEN {
        bail!("PARENT_DATA_SET dataField kısa: {} < {LEN}", data.len());
    }
    Ok(ParentDs {
        gm_priority1: byte(data, 18)?,
        gm_clock_class: byte(data, 19)?,
        gm_clock_accuracy: byte(data, 20)?,
        gm_offset_scaled_log_variance: be_u16(data, 21)?,
        gm_priority2: byte(data, 23)?,
        gm_identity: be_u64(data, 24)?,
    })
}

/// dataField layout (26 bayt): portIdentity(10) portState(1) logMinDelayReqInterval(1)
///   peerMeanPathDelay(8) logAnnounceInterval(1) announceReceiptTimeout(1)
///   logSyncInterval(1) delayMechanism(1) logMinPdelayReqInterval(1) versionNumber(1)
pub fn parse_port_state(data: &[u8]) -> Result<PortState> {
    if data.len() < 11 {
        bail!("PORT_DATA_SET dataField kısa: {}", data.len());
    }
    Ok(PortState::from(byte(data, 10)? & 0x0F))
}

/// dataField (266 bayt): portIdentity(10) rxMsgType[16]×u64 txMsgType[16]×u64
pub fn parse_port_stats_np(data: &[u8]) -> Result<PortStatsNp> {
    if data.len() < PORT_STATS_LEN {
        bail!(
            "PORT_STATS_NP dataField kısa: {} < {PORT_STATS_LEN}",
            data.len()
        );
    }
    Ok(PortStatsNp {
        port_number: be_u16(data, 8)?,
        rx: le_counters(data, PORT_IDENTITY_LEN)?,
        tx: le_counters(data, PORT_IDENTITY_LEN + MSG_TYPE_COUNT * 8)?,
    })
}

/// dataField (90 bayt): portIdentity(10) + 10×u64 (yapıdaki alan sırasıyla)
pub fn parse_port_service_stats_np(data: &[u8]) -> Result<PortServiceStatsNp> {
    if data.len() < SERVICE_STATS_LEN {
        bail!(
            "PORT_SERVICE_STATS_NP dataField kısa: {} < {SERVICE_STATS_LEN}",
            data.len()
        );
    }
    // sabit boylu dizi + sabit indeks: derleme zamanında sınır denetimli
    let c: [u64; SERVICE_COUNTERS] = le_counters(data, PORT_IDENTITY_LEN)?;
    Ok(PortServiceStatsNp {
        port_number: be_u16(data, 8)?,
        announce_timeout: c[0],
        sync_timeout: c[1],
        delay_timeout: c[2],
        unicast_service_grant_timeout: c[3],
        unicast_request_timeout: c[4],
        master_announce_timeout: c[5],
        master_sync_timeout: c[6],
        qualification_timeout: c[7],
        sync_mismatch: c[8],
        followup_mismatch: c[9],
    })
}

/// PORT_STATS_NP dizin numarasının (messageType) adı.
pub fn msg_type_name(i: usize) -> Option<&'static str> {
    Some(match i {
        0 => "sync",
        1 => "delay_req",
        2 => "pdelay_req",
        3 => "pdelay_resp",
        8 => "follow_up",
        9 => "delay_resp",
        10 => "pdelay_resp_fup",
        11 => "announce",
        12 => "signaling",
        13 => "management",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `scripts/wsl-ptp-protocol-test.sh` / `dev-capture-pmc-proto.sh` ile gerçek
    /// `ptp4l` (linuxptp 4.0, Ubuntu 24.04, WSL2) trafiğinden `strace -x` ile
    /// yakalanan ham baytlar. Spekülasyon değil — bu testler gerçek fixture.
    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn parses_real_time_status_np_response() {
        // sequenceId=0 (gerçek pmc her zaman 0 gönderiyor tek-atım sorguda)
        let raw = hex("0d120068000000000000000000000000000000004ef451fffec6528300000000007f000000000000000000430000020000010034c0000000000000000000000000000000000000000000000000000000000000000000000000000000000000004ef451fffec65283");
        let data = parse_management_response(&raw, 0, MID_TIME_STATUS_NP).unwrap();
        let ts = parse_time_status_np(&data).unwrap();
        assert_eq!(ts.master_offset_ns, 0);
        assert!(!ts.gm_present); // bu GM kendi kendinin master'ı; gmPresent=false gözlemlendi
        assert_eq!(ts.gm_identity, 0x4ef451fffec65283);
    }

    #[test]
    fn parses_real_current_data_set_response() {
        let raw = hex("0d120048000000000000000000000000000000004ef451fffec6528300000000007f0000000000000000005800000200000100142001000000000000000000000000000000000000");
        let data = parse_management_response(&raw, 0, MID_CURRENT_DATA_SET).unwrap();
        let cur = parse_current_ds(&data).unwrap();
        assert_eq!(cur.steps_removed, 0);
        assert_eq!(cur.offset_from_master_ns, 0.0);
        assert_eq!(cur.mean_path_delay_ns, 0.0);
    }

    #[test]
    fn parses_real_parent_data_set_response() {
        let raw = hex("0d120056000000000000000000000000000000004ef451fffec6528300000000007f0000000000000000006d000002000001002220024ef451fffec6528300000000ffff7fffffff80f8feffff804ef451fffec65283");
        let data = parse_management_response(&raw, 0, MID_PARENT_DATA_SET).unwrap();
        let p = parse_parent_ds(&data).unwrap();
        assert_eq!(p.gm_priority1, 128);
        assert_eq!(p.gm_clock_class, 248);
        assert_eq!(p.gm_clock_accuracy, 0xfe);
        assert_eq!(p.gm_offset_scaled_log_variance, 0xffff);
        assert_eq!(p.gm_priority2, 128);
        assert_eq!(p.gm_identity, 0x4ef451fffec65283);
    }

    #[test]
    fn parses_real_port_data_set_response() {
        let raw = hex("0d120050000000000000000000000000000000004ef451fffec6528300010000007f00000000000000000082000002000001001c20044ef451fffec65283000104000000000000000000010300010002");
        let data = parse_management_response(&raw, 0, MID_PORT_DATA_SET).unwrap();
        let state = parse_port_state(&data).unwrap();
        assert_eq!(state, PortState::Listening); // gerçek pmc çıktısı: "portState LISTENING"
    }

    #[test]
    fn rejects_mismatched_sequence_id() {
        let raw = hex("0d120048000000000000000000000000000000004ef451fffec6528300000000007f0000000000000000005800000200000100142001000000000000000000000000000000000000");
        assert!(parse_management_response(&raw, 0x9999, MID_CURRENT_DATA_SET).is_err());
    }

    #[test]
    fn build_get_request_has_correct_wire_shape() {
        let req = build_get_request(0, 1, MID_PARENT_DATA_SET);
        // gerçek pmc isteğiyle birebir aynı boy: 34+14+6+32 = 86
        assert_eq!(req.len(), 86);
        assert_eq!(req[0] & 0x0F, 0x0D); // messageType=MANAGEMENT
        assert_eq!(u16::from_be_bytes([req[2], req[3]]), 86); // messageLength
        assert_eq!(u16::from_be_bytes([req[30], req[31]]), 1); // sequenceId
        assert_eq!(req[HEADER_LEN + 12] & 0x0F, 0); // actionField=GET
        let tlv = &req[HEADER_LEN + BODY_PREFIX_LEN..];
        assert_eq!(u16::from_be_bytes([tlv[4], tlv[5]]), MID_PARENT_DATA_SET);
    }

    // --- PORT_STATS_NP / PORT_SERVICE_STATS_NP -------------------------------
    // `scripts/dev-capture-pmc-proto.sh` ile yalnız GM olan ptp4l 4.0'dan
    // yakalandı; okunur pmc çıktısı AYNI alışverişten gelir.
    // İstek fixture'larında tek değişiklik: pmc, sourcePortIdentity.portNumber
    // alanına (bayt 28..30) kendi süreç kimliğinden türeyen bir sayı yazıyor;
    // biz sıfır gönderdiğimiz için o iki bayt sıfırlandı.
    const PORT_STATS_REQ: &str = "0d12014000000000000000000000000000000000000000000000000000000000007fffffffffffffffffffff000000000001010cc0050000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
    const PORT_STATS_RESP: &str = "0d12014000000000000000000000000000000000c60062fffe19b4ec00010000007f000000000000000000c4000002000001010cc005c60062fffe19b4ec000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000700000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000007000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000000000000000000";
    const SERVICE_STATS_REQ: &str = "0d12009000000000000000000000000000000000000000000000000000000000007fffffffffffffffffffff000000000001005cc007000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
    const SERVICE_STATS_RESP: &str = "0d12009000000000000000000000000000000000c60062fffe19b4ec00010000007f000000000000000000d9000002000001005cc007c60062fffe19b4ec00010100000000000000000000000000000000000000000000000000000000000000000000000000000004000000000000000700000000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn get_requests_match_captured_pmc_bytes() {
        assert_eq!(
            build_get_request(0, 0, MID_PORT_STATS_NP),
            hex(PORT_STATS_REQ)
        );
        assert_eq!(
            build_get_request(0, 0, MID_PORT_SERVICE_STATS_NP),
            hex(SERVICE_STATS_REQ)
        );
    }

    #[test]
    fn parses_real_port_stats_np_response() {
        let raw = hex(PORT_STATS_RESP);
        let data = parse_management_response(&raw, 0, MID_PORT_STATS_NP).unwrap();
        let s = parse_port_stats_np(&data).unwrap();
        // pmc: tx_Sync 7, tx_Follow_Up 7, tx_Announce 4, geri kalan 0
        let mut tx = [0u64; 16];
        tx[0] = 7;
        tx[8] = 7;
        tx[11] = 4;
        assert_eq!(s.port_number, 1);
        assert_eq!(s.rx, [0u64; 16]);
        assert_eq!(s.tx, tx);
    }

    #[test]
    fn parses_real_port_service_stats_np_response() {
        let raw = hex(SERVICE_STATS_RESP);
        let data = parse_management_response(&raw, 0, MID_PORT_SERVICE_STATS_NP).unwrap();
        let s = parse_port_service_stats_np(&data).unwrap();
        let expected = PortServiceStatsNp {
            port_number: 1,
            announce_timeout: 1,
            master_announce_timeout: 4,
            master_sync_timeout: 7,
            ..Default::default()
        };
        assert_eq!(s, expected);
    }

    #[test]
    fn rejects_short_stats_data_field() {
        assert!(parse_port_stats_np(&[0u8; 265]).is_err());
        assert!(parse_port_service_stats_np(&[0u8; 89]).is_err());
    }

    #[test]
    fn msg_type_names_follow_ptp_message_types() {
        assert_eq!(msg_type_name(0), Some("sync"));
        assert_eq!(msg_type_name(1), Some("delay_req"));
        assert_eq!(msg_type_name(8), Some("follow_up"));
        assert_eq!(msg_type_name(11), Some("announce"));
        assert_eq!(msg_type_name(13), Some("management"));
        assert_eq!(msg_type_name(4), None);
        assert_eq!(msg_type_name(16), None);
    }
}

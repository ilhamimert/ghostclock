//! linuxptp yönetim protokolü — mesaj kurma + parse (platform-bağımsız).
//!
//! `ptp4l` salt-okunur UDS'e (`uds_ro_address` / `/var/run/ptp4lro`) gönderilecek
//! MANAGEMENT GET mesajlarını kurar ve yanıt TLV'lerini parse eder.
//! Datasetler: TIME_STATUS_NP, CURRENT_DATA_SET, PARENT_DATA_SET, PORT_DATA_SET
//! (mimari §5.2).
//!
//! **Bu dosyadaki her sabit ve byte-offset, gerçek `ptp4l` (linuxptp 4.0,
//! Ubuntu 24.04) trafiğine karşı `strace` ile yakalanıp doğrulanmıştır** —
//! IEEE 1588 spesifikasyonundan tahmin edilmemiştir. Aşağıdaki testler o ham
//! baytları fixture olarak kullanır (bkz `tests` modülü).
//!
//! Soket I/O (AF_UNIX) bilerek burada YOK — `daemon/src/ptp4l_client.rs`'te
//! (Linux'a özgü, `core`'un platform-bağımsızlığını bozmamak için).

#![allow(dead_code)]

use anyhow::{bail, Result};

// --- IEEE 1588 management ID'leri (gerçek ptp4l trafiğinden doğrulandı) ----
pub const MID_DEFAULT_DATA_SET: u16 = 0x2000;
pub const MID_CURRENT_DATA_SET: u16 = 0x2001; // DİKKAT: 0x2000 DEĞİL (DEFAULT_DATA_SET'in ID'si o)
pub const MID_PARENT_DATA_SET: u16 = 0x2002;
pub const MID_PORT_DATA_SET: u16 = 0x2004;
// linuxptp _NP (non-portable) uzantıları
pub const MID_TIME_STATUS_NP: u16 = 0xC000;
pub const MID_PORT_STATS_NP: u16 = 0xC005;
pub const MID_PORT_SERVICE_STATS_NP: u16 = 0xC00A;

const HEADER_LEN: usize = 34;
const BODY_PREFIX_LEN: usize = 14; // targetPortIdentity(10)+startingBoundaryHops(1)+boundaryHops(1)+action(1)+reserved(1)
const TLV_HDR_LEN: usize = 6; // tlvType(2)+lengthField(2)+managementId(2)
const MANAGEMENT_TLV_TYPE: u16 = 0x0001;
const MANAGEMENT_ERROR_STATUS_TLV_TYPE: u16 = 0x0002;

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
    m[32] = 0x04; // controlField = MANAGEMENT (IEEE1588 Tablo 24)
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
    /// servo: linuxptp state machine değil; basit türetme: port SLAVE ve
    /// GM mevcutsa "locked" say. Gerçek servo durumu (s0/s1/s2) için
    /// `PORT_DATA_SET`'in ötesinde ek telemetri gerekir (TODO).
    pub servo_locked: bool,
}

// --- wire parse yardımcıları -------------------------------------------------

fn be_i64(b: &[u8]) -> i64 {
    i64::from_be_bytes(b[..8].try_into().unwrap())
}
fn be_u64(b: &[u8]) -> u64 {
    u64::from_be_bytes(b[..8].try_into().unwrap())
}
fn be_i32(b: &[u8]) -> i32 {
    i32::from_be_bytes(b[..4].try_into().unwrap())
}
fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b[..4].try_into().unwrap())
}
fn be_u16(b: &[u8]) -> u16 {
    u16::from_be_bytes(b[..2].try_into().unwrap())
}

/// 1588 TimeInterval: işaretli, ns * 2^16.
fn time_interval_ns(b: &[u8]) -> f64 {
    be_i64(b) as f64 / 65536.0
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
    let mut o = 0;
    let master_offset_ns = be_i64(&data[o..]);
    o += 8;
    let ingress_time_ns = be_i64(&data[o..]);
    o += 8;
    let cumulative_scaled_rate_offset = be_i32(&data[o..]);
    o += 4;
    let scaled_last_gm_phase_change = be_i32(&data[o..]);
    o += 4;
    o += 2; // gmTimeBaseIndicator
    o += 12; // lastGmPhaseChange (scaledNanoseconds)
    let gm_present = be_u32(&data[o..]) != 0;
    o += 4;
    let gm_identity = be_u64(&data[o..]);
    Ok(TimeStatusNp {
        master_offset_ns,
        ingress_time_ns,
        cumulative_scaled_rate_offset,
        scaled_last_gm_phase_change,
        gm_present,
        gm_identity,
    })
}

/// dataField layout (18 bayt): stepsRemoved(2) offsetFromMaster(8) meanPathDelay(8)
pub fn parse_current_ds(data: &[u8]) -> Result<CurrentDs> {
    if data.len() < 18 {
        bail!("CURRENT_DATA_SET dataField kısa: {}", data.len());
    }
    Ok(CurrentDs {
        steps_removed: be_u16(&data[0..]),
        offset_from_master_ns: time_interval_ns(&data[2..]),
        mean_path_delay_ns: time_interval_ns(&data[10..]),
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
        gm_priority1: data[18],
        gm_clock_class: data[19],
        gm_clock_accuracy: data[20],
        gm_offset_scaled_log_variance: be_u16(&data[21..]),
        gm_priority2: data[23],
        gm_identity: be_u64(&data[24..]),
    })
}

/// dataField layout (26 bayt): portIdentity(10) portState(1) logMinDelayReqInterval(1)
///   peerMeanPathDelay(8) logAnnounceInterval(1) announceReceiptTimeout(1)
///   logSyncInterval(1) delayMechanism(1) logMinPdelayReqInterval(1) versionNumber(1)
pub fn parse_port_state(data: &[u8]) -> Result<PortState> {
    if data.len() < 11 {
        bail!("PORT_DATA_SET dataField kısa: {}", data.len());
    }
    Ok(PortState::from(data[10] & 0x0F))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `scripts/wsl-ptp-protocol-test.sh` / `_capture_pmc_proto.sh` ile gerçek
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
}

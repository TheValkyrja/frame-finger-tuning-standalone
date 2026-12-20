use crate::state::*;
use frame_protocol::{
    ipc::RelayStatusSnapshot,
    peer::{HeadsetPeerEntry, PairedVia},
    stream::{pack_version, DriverState, Fct1Telemetry},
    task::GenerationState,
};

fn installed_runner() -> RunnerStatus {
    RunnerStatus {
        installed: true,
        registered: true,
        driver_present: true,
        steamvr_active: true,
        mode: Some(13),
        ..RunnerStatus::default()
    }
}

#[test]
fn derives_all_five_honest_local_health_states() {
    // 1. NotLoaded
    let mut r = installed_runner();
    r.steamvr_active = false;
    assert_eq!(derive_local_health(&r, None), LocalHealth::NotLoaded);

    // 2. NativeFallback when disabled
    let mut r = installed_runner();
    r.disabled = true;
    assert_eq!(derive_local_health(&r, None), LocalHealth::NativeFallback);

    // 3. RefsPending
    let mut r = installed_runner();
    r.refs_pending = true;
    assert_eq!(derive_local_health(&r, None), LocalHealth::RefsPending);

    // 4. Active (fresh + linked + live + mode != 0 + refs_ready)
    let r = installed_runner();
    let curl = CurlRuntimeStatus::parse(
        "pid=1234 mode=13 relay=direct native4=false hands=3 refs_ready=true live=true linked=true smoothing=40",
        true,
    );
    assert_eq!(derive_local_health(&r, Some(&curl)), LocalHealth::Active);
    assert_eq!(curl.smoothing, Some(40));

    // 5. AttachedIdle when curl status is stale (not fresh) or not live yet
    let stale_curl = CurlRuntimeStatus::parse(
        "pid=1234 mode=13 refs_ready=true live=true linked=true",
        false,
    );
    assert_eq!(
        derive_local_health(&r, Some(&stale_curl)),
        LocalHealth::AttachedIdle
    );

    // Explicit mode=0 -> NativeFallback
    let off_curl = CurlRuntimeStatus::parse(
        "pid=1234 mode=0 refs_ready=true live=true linked=true",
        true,
    );
    assert_eq!(
        derive_local_health(&r, Some(&off_curl)),
        LocalHealth::NativeFallback
    );
}

#[test]
fn local_first_hides_pc_card_when_unpaired_and_idle() {
    let empty_relay = RelayStatusSnapshot {
        streaming: false,
        peer_id: None,
        pc_name: None,
        paused: false,
        pairing_open: false,
        remaining_secs: 0,
        pending: None,
        telemetry: None,
        telemetry_age_ms: None,
        telemetry_stale: true,
    };
    assert!(!should_show_pc_card(&[], Some(&empty_relay)));

    let peer = HeadsetPeerEntry {
        peer_id: "a1".repeat(16),
        pc_name: "GamingPC".into(),
        paired_via: PairedVia::WirelessSas,
        created_unix_ms: 1,
        protocol_ver: 2,
    };
    assert!(should_show_pc_card(&[peer], Some(&empty_relay)));

    let mut open_relay = empty_relay;
    open_relay.pairing_open = true;
    assert!(should_show_pc_card(&[], Some(&open_relay)));
}

#[test]
fn telemetry_view_marks_stale_over_1500ms_and_keeps_rates_separate() {
    let sample = Fct1Telemetry {
        driver_state: DriverState::Ready,
        received_mask: 3,
        synced_mask: 1,
        direct_relay: true,
        paused_ack: false,
        input_hz_x10: 885,
        output_hz_x10: 1000,
        left_submit_hz_x10: 890,
        right_submit_hz_x10: 0,
        missed_window: 2,
        pc_addon_ver: pack_version(0, 7, 0),
        steamvr_ver: "2.9.6".into(),
    };
    let mut snap = RelayStatusSnapshot {
        streaming: true,
        peer_id: Some("a1".repeat(16)),
        pc_name: Some("PC".into()),
        paused: false,
        pairing_open: false,
        remaining_secs: 0,
        pending: None,
        telemetry: None,
        telemetry_age_ms: None,
        telemetry_stale: true,
    };
    snap.set_telemetry(Some((sample.clone(), 400)));
    match build_telemetry_view(&snap) {
        TelemetryView::Live {
            input_hz,
            output_hz,
            left_submit_hz,
            right_submit_hz,
            pc_addon_ver,
            ..
        } => {
            assert_eq!(input_hz, "88.5 Hz");
            assert_eq!(output_hz, "100.0 Hz");
            assert_eq!(left_submit_hz, "89.0 Hz");
            assert_eq!(right_submit_hz, "0.0 Hz");
            assert_eq!(pc_addon_ver, "0.7.0");
        }
        other => panic!("expected Live telemetry, got {other:?}"),
    }

    assert!(matches!(
        aged_view(&snap, std::time::Duration::from_secs(2)),
        TelemetryView::Stale { .. }
    ));
    snap.set_telemetry(Some((sample, 1600)));
    assert_eq!(
        build_telemetry_view(&snap),
        TelemetryView::Stale { age_ms: Some(1600) }
    );
}

#[test]
fn rollback_availability_and_sas_formatting() {
    assert_eq!(format_sas_grouped("042819"), "042 819");

    let mut r = installed_runner();
    r.generation = Some(GenerationState {
        current: "a".repeat(64),
        previous: None,
        first_install: true,
    });
    assert_eq!(
        rollback_availability(&r),
        RollbackAvailability::FirstInstallOnly
    );

    r.can_rollback = true;
    r.generation = Some(GenerationState {
        current: "b".repeat(64),
        previous: Some("1234567890abcdef".repeat(4)),
        first_install: false,
    });
    assert_eq!(
        rollback_availability(&r),
        RollbackAvailability::CanRollback {
            previous_short: "1234567890ab".into()
        }
    );
}
#[test]
fn fresh_driver_overrides_old_pending_but_not_disable() {
    let mut r = installed_runner();
    r.refs_pending = true;
    let c = CurlRuntimeStatus::parse("linked=true live=true refs_ready=true mode=13", true);
    assert_eq!(derive_local_health(&r, Some(&c)), LocalHealth::Active);
    r.disabled = true;
    assert_eq!(
        derive_local_health(&r, Some(&c)),
        LocalHealth::NativeFallback
    );
}

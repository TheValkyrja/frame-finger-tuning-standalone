use frame_protocol::stream::*;

#[test]
fn legacy_and_negotiated_hello() {
    let old = Fca1Hello {
        peer_id: [1; 16],
        key: [2; 32],
    };
    let b = old.encode();
    assert_eq!(b.len(), 52);
    assert_eq!(&b[..4], b"FCA1");
    assert!(old == Fca1Hello::decode(&b).unwrap());
    assert!(Fca2Hello::decode(&b).is_err());
    assert!(Fca1Hello::decode(&b[..51]).is_err());
    assert_eq!(FCA1_ACK, b"FrameCurl-1\n");
    let hello = Fca2Hello {
        peer_id: [1; 16],
        key: [2; 32],
        caps: 7,
    };
    let b = hello.encode();
    assert_eq!(&b[..4], b"FCA2");
    assert!(b[4..20] == [1; 16] && b[20..52] == [2; 32]);
    assert_eq!(&b[52..], &[2, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert!(hello == Fca2Hello::decode(&b).unwrap());
    for i in [0, 52, 53, 58, 63] {
        let mut bad = b;
        bad[i] ^= 1;
        assert!(Fca2Hello::decode(&bad).is_err());
    }
    let ack = hello.negotiate(CAP_CONTROL_FCC1 | CAP_TELEMETRY_FCT1);
    let b = ack.encode();
    assert_eq!(&b, b"FC2ACK\0\0\x02\0\x03\0\0\0\0\0");
    assert_eq!(ack, Fca2Ack::decode(&b).unwrap());
    for i in [0, 7, 8, 14, 15] {
        let mut bad = b;
        bad[i] ^= 1;
        assert!(Fca2Ack::decode(&bad).is_err());
    }
    assert_eq!(ack.downstream_len(b"FC01").unwrap(), 1992);
    assert_eq!(ack.downstream_len(b"FCC1").unwrap(), 16);
    assert!(ack.downstream_len(b"FC02").is_err());
    assert!(hello
        .negotiate(CAP_DIRECT_RELAY)
        .downstream_len(b"FCC1")
        .is_err());
}

#[test]
fn controls() {
    use ControlOpcode::*;
    for opcode in [PauseSync, ResumeSync, Keepalive] {
        let ctrl = Fcc1Control {
            opcode,
            seq: 0x3412,
            sent_monotonic_ms: 0x0807060504030201,
        };
        let b = ctrl.encode();
        assert_eq!(&b[..4], b"FCC1");
        assert_eq!(
            &b[4..],
            &[opcode as u8, 0, 0x12, 0x34, 1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert_eq!(ctrl, Fcc1Control::decode(&b).unwrap());
        assert!(Fcc1Control::decode(&b[..15]).is_err());
        for i in [3, 4, 5] {
            let mut bad = b;
            bad[i] = 4;
            assert!(Fcc1Control::decode(&bad).is_err());
        }
    }
}

#[test]
fn fct1_golden() {
    let mut telemetry = Fct1Telemetry {
        driver_state: DriverState::Ready,
        received_mask: 3,
        synced_mask: 2,
        direct_relay: true,
        paused_ack: false,
        input_hz_x10: 900,
        output_hz_x10: 1000,
        left_submit_hz_x10: 0,
        right_submit_hz_x10: 720,
        missed_window: 0x11223344,
        pc_addon_ver: pack_version(0, 7, 0),
        steamvr_ver: "2.9.6".into(),
    };
    let golden: [u8; 36] = [
        70, 67, 84, 49, 1, 3, 2, 1, 132, 3, 232, 3, 0, 0, 208, 2, 68, 51, 34, 17, 0, 7, 0, 0, 50,
        46, 57, 46, 54, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert_eq!(telemetry.encode().unwrap(), golden);
    assert_eq!(Fct1Telemetry::decode(&golden).unwrap(), telemetry);
    assert_eq!(unpack_version(pack_version(500, 15, 255)), (500, 15, 255));
    assert!(Fct1Telemetry::decode(&golden[..35]).is_err());
    for i in [0, 4, 5, 6, 7, 24, 35] {
        let mut bad = golden;
        bad[i] = 255;
        assert!(Fct1Telemetry::decode(&bad).is_err());
    }
    let mut bad = golden;
    bad[35] = b'a';
    assert!(Fct1Telemetry::decode(&bad).is_err());
    telemetry.steamvr_ver = "12345678901234".into();
    let t = Fct1Telemetry::decode(&telemetry.encode().unwrap()).unwrap();
    assert_eq!(t.steamvr_ver, "123456789012");
    assert_eq!(steamvr_version("").unwrap(), [0; 12]);
    assert!(steamvr_version("12345678901测").is_err());
}

#[test]
fn udp_checks_session_and_nested_header() {
    assert_eq!(Fc01Header::timestamp_from_ms(65534), 65535);
    assert_eq!(Fc01Header::timestamp_from_ms(65535), 1);
    let mut payload = [0; FC01_LEN];
    let header = Fc01Header {
        mode: 14,
        flags: 3,
        timestamp: 0x1234,
    };
    payload[..8].copy_from_slice(&header.encode().unwrap());
    payload[1991] = 48;
    assert_eq!(validate_fc01(&payload).unwrap(), header);
    let token = [5; 16];
    let env = Fcs2UdpEnvelope {
        session_token: token,
        payload,
    };
    let b = env.encode().unwrap();
    assert_eq!(b.len(), 2012);
    assert_eq!(&b[..4], b"FCS2");
    assert_eq!(&b[20..28], b"FC01\x0e\x03\x34\x12");
    assert!(env == Fcs2UdpEnvelope::decode(&b, &token).unwrap());
    assert!(Fcs2UdpEnvelope::decode(&b[..2011], &token).is_err());
    for i in 4..20 {
        let mut bad = b;
        bad[i] ^= 1;
        assert!(Fcs2UdpEnvelope::decode(&bad, &token).is_err());
    }
    for (i, v) in [(1, 0), (20, 1), (24, 3), (24, 15), (25, 4)] {
        let mut bad = b;
        bad[i] = v;
        assert!(Fcs2UdpEnvelope::decode(&bad, &token).is_err());
    }
    assert!(Fc01Header {
        mode: 0,
        flags: 0,
        timestamp: 0
    }
    .encode()
    .is_ok());
}

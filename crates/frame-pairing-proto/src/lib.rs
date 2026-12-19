//! Blocking FCP1-v2. Run each connection on a worker thread.
//! Pairing callbacks must bound UI waits and commit atomically before returning.
mod crypto;
mod gate;
mod tls;
use crypto::*;
use frame_protocol::{
    pairing::{Fcp1Message as Msg, *},
    peer::{PairedVia, PeerConfigV2, ProtocolHint},
};
pub use gate::{PairingGate, Prompt};
use std::{
    net::TcpStream,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tls::Channel;
pub use tls::Identity;
use zeroize::Zeroizing;

pub type PairResult<T> = Result<T, &'static str>;
pub trait ClientPairingCallbacks {
    fn confirm_sas(&self, frame_name: &str, sas: &str) -> bool;
    fn persist_peer(&self, config: PeerConfigV2) -> PairResult<()>;
}
pub trait ServerPairingStore {
    fn contains(&self, peer_id: &str) -> PairResult<bool>;
    /// Enforce replace policy again inside the storage transaction.
    fn commit_peer(
        &self,
        peer_id: &str,
        pc_name: &str,
        key: &[u8; 32],
        allow_replace: bool,
    ) -> PairResult<()>;
}
pub struct Server<'a> {
    pub identity: &'a Identity,
    pub gate: &'a PairingGate,
    pub store: &'a dyn ServerPairingStore,
    pub frame_name: &'a str,
    pub hostname: &'a str,
    pub stream_port: u16,
}
impl Server<'_> {
    pub fn accept(&self, socket: TcpStream) -> PairResult<()> {
        Channel::server(socket, self.identity)?.run(|ch| self.exchange(ch))
    }
    fn exchange(&self, ch: &mut Channel) -> PairResult<()> {
        let Msg::Start {
            pc_name, peer_id, ..
        } = &ch.recv(|| Ok(()))?
        else {
            return Err("protocol");
        };
        let peer = parse(peer_id)?;
        let sid = random()?;
        let id = hex(&*sid);
        let session = self.gate.claim(id.clone())?;
        if self.store.contains(peer_id).map_err(|_| "store")? && !session.replace {
            return Err("already_paired");
        }
        let frame = random()?;
        let commit =
            compute_commit(&sid, &ch.leaf, &frame, &peer, pc_name).map_err(|_| "protocol")?;
        ch.send(Msg::Commit {
            proto_ver: 2,
            role: "frame".into(),
            session_id: id.clone(),
            frame_name: self.frame_name.into(),
            commit: hex(&commit),
        })?;
        let Msg::PcNonce {
            session_id,
            pc_nonce,
        } = &ch.recv(|| session.check())?
        else {
            return Err("protocol");
        };
        if session_id != &id {
            return Err("session");
        }
        let pc = parse(pc_nonce)?;
        ch.send(Msg::Reveal {
            session_id: id.clone(),
            frame_nonce: hex(&*frame),
        })?;
        let digest =
            compute_transcript(&sid, &ch.leaf, &peer, pc_name, self.frame_name, &frame, &pc)
                .map_err(|_| "protocol")?;
        let keys = Keys::derive(&ch.conn, digest)?;
        session.show(Prompt {
            session_id: id.clone(),
            pc_name: pc_name.clone(),
            peer_id: peer_id.clone(),
            sas: keys.sas.to_string(),
        })?;
        let Msg::PcConfirm { session_id, mac_pc } = &ch.recv(|| session.check())? else {
            return Err("protocol");
        };
        if session_id != &id {
            return Err("session");
        }
        keys.verify(PC_CONFIRM_LABEL, &[], mac_pc)?;
        session.wait()?;
        let key = random::<32>()?;
        let host = self.hostname;
        let mac_frame = keys.sign(
            GRANT_LABEL,
            &[
                &*key,
                &self.stream_port.to_be_bytes(),
                &(host.len() as u32).to_be_bytes(),
                host.as_bytes(),
            ],
        );
        ch.send(Msg::Grant {
            session_id: id.clone(),
            key: hex(&*key),
            stream_port: self.stream_port,
            hostname: host.into(),
            mac_frame,
        })?;
        let Msg::Persisted {
            session_id,
            mac_ack,
        } = &ch.recv(|| session.check())?
        else {
            return Err("protocol");
        };
        if session_id != &id {
            return Err("session");
        }
        keys.verify(PERSISTED_LABEL, &[&*key], mac_ack)?;
        session.commit(|| {
            self.store
                .commit_peer(peer_id, pc_name, &key, session.replace)
                .map_err(|_| "commit_failed")
        })?;
        ch.send(Msg::Done { session_id: id })
    }
}

pub fn pair(
    socket: TcpStream,
    peer_id: &str,
    pc_name: &str,
    callbacks: &dyn ClientPairingCallbacks,
) -> PairResult<()> {
    Channel::client(socket)?.run(|ch| client(ch, peer_id, pc_name, callbacks))
}
fn client(
    ch: &mut Channel,
    peer_id: &str,
    pc_name: &str,
    callbacks: &dyn ClientPairingCallbacks,
) -> PairResult<()> {
    ch.send(Msg::Start {
        proto_ver: 2,
        role: "pc".into(),
        pc_name: pc_name.into(),
        peer_id: peer_id.into(),
    })?;
    let peer = parse(peer_id)?;
    let Msg::Commit {
        session_id: id,
        frame_name,
        commit,
        ..
    } = &ch.recv(|| Ok(()))?
    else {
        return Err("protocol");
    };
    let sid = parse(id)?;
    let pc = random()?;
    ch.send(Msg::PcNonce {
        session_id: id.clone(),
        pc_nonce: hex(&*pc),
    })?;
    let Msg::Reveal {
        session_id,
        frame_nonce,
    } = &ch.recv(|| Ok(()))?
    else {
        return Err("protocol");
    };
    if session_id != id {
        return Err("session");
    }
    let frame = parse(frame_nonce)?;
    let expected =
        compute_commit(&sid, &ch.leaf, &frame, &peer, pc_name).map_err(|_| "protocol")?;
    if !bool::from(expected.ct_eq(&*parse::<32>(commit)?)) {
        return Err("commit_mismatch");
    }
    let digest = compute_transcript(&sid, &ch.leaf, &peer, pc_name, frame_name, &frame, &pc)
        .map_err(|_| "protocol")?;
    let keys = Keys::derive(&ch.conn, digest)?;
    if !callbacks.confirm_sas(frame_name, &keys.sas) {
        return Err("rejected");
    }
    ch.send(Msg::PcConfirm {
        session_id: id.clone(),
        mac_pc: keys.sign(PC_CONFIRM_LABEL, &[]),
    })?;
    let Msg::Grant {
        session_id,
        key,
        stream_port,
        hostname,
        mac_frame,
    } = &ch.recv(|| Ok(()))?
    else {
        return Err("protocol");
    };
    if session_id != id {
        return Err("session");
    }
    let key = parse::<32>(key)?;
    keys.verify(
        GRANT_LABEL,
        &[
            &*key,
            &stream_port.to_be_bytes(),
            &(hostname.len() as u32).to_be_bytes(),
            hostname.as_bytes(),
        ],
        mac_frame,
    )?;
    callbacks
        .persist_peer(PeerConfigV2 {
            version: 2,
            id: peer_id.into(),
            key: *key,
            cert_der: ch.leaf.clone(),
            port: *stream_port,
            hostname: (!hostname.is_empty()).then(|| hostname.clone()),
            host_cache: None,
            protocol_hint: ProtocolHint::Fca2,
            paired_via: PairedVia::WirelessSas,
        })
        .map_err(|_| "persist_failed")?;
    ch.send(Msg::Persisted {
        session_id: id.clone(),
        mac_ack: keys.sign(PERSISTED_LABEL, &[&*key]),
    })?;
    match &ch.recv(|| Ok(()))? {
        Msg::Done { session_id } if session_id == id => Ok(()),
        _ => Err("protocol"),
    }
}

#[cfg(test)]
mod tests;

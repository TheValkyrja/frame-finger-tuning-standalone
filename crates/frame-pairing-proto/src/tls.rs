use super::*;
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    ClientConfig, ClientConnection, DigitallySignedStruct, ServerConfig, ServerConnection,
    SignatureScheme,
};
use std::io::{self, Read, Write};

/// Only used on fresh, non-resumed FCP1 connections. Trust is established
/// by checking the SAS over the leaf DER and this connection's exporter.
#[derive(Debug)]
struct FirstContact;
impl ServerCertVerifier for FirstContact {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !(1..=8192).contains(&leaf.len()) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 required".into()))
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            msg,
            cert,
            sig,
            &default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub struct Identity {
    config: std::sync::Arc<ServerConfig>,
    leaf: Vec<u8>,
}
impl Identity {
    pub fn new(leaf: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> PairResult<Self> {
        if !(1..=8192).contains(&leaf.len()) {
            return Err("certificate");
        }
        let mut config = ServerConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| "tls")?
            .with_no_client_auth()
            .with_single_cert(vec![leaf.clone()], key)
            .map_err(|_| "certificate")?;
        config.send_tls13_tickets = 0;
        Ok(Self {
            config: config.into(),
            leaf: leaf.to_vec(),
        })
    }
}

pub(super) struct Channel {
    pub conn: rustls::Connection,
    socket: TcpStream,
    pub leaf: Vec<u8>,
    deadline: Instant,
    #[cfg(test)]
    pub edit: Option<fn(&mut Msg)>,
}
impl Channel {
    pub fn client(socket: TcpStream) -> PairResult<Self> {
        let cfg = ClientConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| "tls")?
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(FirstContact))
            .with_no_client_auth();
        let name = ServerName::try_from("frame.local").map_err(|_| "name")?;
        let conn = ClientConnection::new(cfg.into(), name).map_err(|_| "tls")?;
        let mut channel = Self::start(socket, conn.into(), vec![])?;
        channel.leaf = channel
            .conn
            .peer_certificates()
            .and_then(|v| v.first())
            .ok_or("certificate")?
            .to_vec();
        Ok(channel)
    }
    pub fn server(socket: TcpStream, id: &Identity) -> PairResult<Self> {
        let conn = ServerConnection::new(id.config.clone()).map_err(|_| "tls")?;
        Self::start(socket, conn.into(), id.leaf.clone())
    }
    fn start(socket: TcpStream, conn: rustls::Connection, leaf: Vec<u8>) -> PairResult<Self> {
        socket
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|_| "io")?;
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .map_err(|_| "io")?;
        let mut s = Self {
            socket,
            conn,
            leaf,
            deadline: Instant::now() + Duration::from_secs(10),
            #[cfg(test)]
            edit: None,
        };
        while s.conn.is_handshaking() {
            s.pump()?;
        }
        s.deadline = Instant::now() + Duration::from_secs(90);
        Ok(s)
    }
    fn flush(&mut self) -> PairResult<()> {
        while self.conn.wants_write() {
            if self.conn.write_tls(&mut self.socket).map_err(|_| "io")? == 0 {
                return Err("io");
            }
        }
        Ok(())
    }
    fn pump(&mut self) -> PairResult<()> {
        if Instant::now() >= self.deadline {
            return Err("timeout");
        }
        self.flush()?;
        match self.conn.read_tls(&mut self.socket) {
            Ok(0) => return Err("disconnected"),
            Ok(_) => {
                self.conn.process_new_packets().map_err(|_| "tls")?;
                self.flush()?;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return Err("io"),
        }
        Ok(())
    }
    pub fn send(&mut self, msg: Msg) -> PairResult<()> {
        #[cfg(test)]
        let msg = {
            let mut m = msg;
            if let Some(edit) = self.edit {
                edit(&mut m)
            }
            m
        };
        let bytes = encode_frame(&msg).map_err(|_| "protocol")?;
        self.conn.writer().write_all(&bytes).map_err(|_| "io")?;
        self.flush()
    }
    pub fn recv(&mut self, check: impl Fn() -> PairResult<()>) -> PairResult<Msg> {
        let mut buf = Zeroizing::new(vec![0; 4 + MAX_FRAME_LEN]);
        let mut target = 4;
        let mut pos = 0;
        loop {
            check()?;
            if Instant::now() >= self.deadline {
                return Err("timeout");
            }
            match self.conn.reader().read(&mut buf[pos..target]) {
                Ok(0) => return Err("disconnected"),
                Ok(n) => pos += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.pump()?;
                    continue;
                }
                Err(_) => return Err("io"),
            }
            if pos == target {
                if target == 4 {
                    target += payload_len(buf[..4].try_into().map_err(|_| "protocol")?)
                        .map_err(|_| "protocol")?;
                } else {
                    break;
                }
            }
        }
        let m = decode_frame(&buf[..target]).map_err(|_| "protocol")?;
        if let Msg::Abort { reason } = &m {
            return Err(match reason.as_str() {
                "busy" => "busy",
                "already_paired" => "already_paired",
                "persist_failed" => "persist_failed",
                "commit_failed" => "commit_failed",
                "timeout" => "timeout",
                "rejected" => "rejected",
                "closed" => "closed",
                "commit_mismatch" => "commit_mismatch",
                "bad_mac" => "bad_mac",
                _ => "aborted",
            });
        }
        Ok(m)
    }
    pub fn run(&mut self, f: impl FnOnce(&mut Self) -> PairResult<()>) -> PairResult<()> {
        let result = f(self);
        if let Err(reason) = result {
            let _ = self.send(Msg::Abort {
                reason: reason.into(),
            });
        }
        self.conn.send_close_notify();
        let _ = self.flush();
        result
    }
}

// FCP1 pins the same ring provider as the rest of the workspace.
#[allow(deprecated)]
fn default_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

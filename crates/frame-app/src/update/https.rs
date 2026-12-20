use super::{Error, Fetch};
use frame_http::{left, read_response, Timed};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, ServerName},
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
};
use std::{
    io::{self, Write},
    net::ToSocketAddrs,
    sync::{mpsc, Arc},
    time::Instant,
};
use url::Url;
pub(super) struct Https(Arc<ClientConfig>);
const HOSTS: [&str; 4] = [
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

pub(super) fn validate(url: &Url) -> Result<&str, Error> {
    let host = url.domain().ok_or(Error::Origin)?;
    if url.scheme() != "https"
        || !HOSTS.contains(&host)
        || url.port_or_known_default() != Some(443)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(Error::Origin);
    }
    if host == "api.github.com" && url.as_str() != super::LATEST {
        return Err(Error::Origin);
    }
    if host == "github.com" && !url.path().starts_with(super::DOWNLOAD) {
        return Err(Error::Origin);
    }
    Ok(host)
}
impl Https {
    pub(super) fn system() -> Result<Self, Error> {
        let mut roots = RootCertStore::empty();
        for path in [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/ssl/cert.pem",
            "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
            "/etc/pki/tls/certs/ca-bundle.crt",
        ] {
            if let Ok(iter) = CertificateDer::pem_file_iter(path) {
                roots.add_parsable_certificates(iter.filter_map(Result::ok));
                if !roots.is_empty() {
                    break;
                }
            }
        }
        if roots.is_empty() {
            return Err(Error::Roots);
        }
        #[allow(deprecated)]
        let config =
            ClientConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|_| Error::Roots)?
                .with_root_certificates(roots)
                .with_no_client_auth();
        Ok(Self(config.into()))
    }
    fn connect(
        &self,
        host: &str,
        deadline: Instant,
    ) -> io::Result<StreamOwned<ClientConnection, Timed>> {
        let name = host.to_owned();
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::Builder::new().spawn(move || {
            let _ = tx.send(
                (name, 443)
                    .to_socket_addrs()
                    .map(|addrs| addrs.take(16).collect::<Vec<_>>()),
            );
        })?;
        let addrs = rx
            .recv_timeout(left(deadline)?)
            .map_err(|_| io::ErrorKind::TimedOut)??;
        for addr in addrs {
            if let Ok(sock) = Timed::connect(addr, deadline) {
                let sni = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
                return Ok(StreamOwned::new(
                    ClientConnection::new(self.0.clone(), sni).map_err(io::Error::other)?,
                    sock,
                ));
            }
        }
        Err(io::ErrorKind::NotConnected.into())
    }
}
impl Fetch for Https {
    fn get(
        &self,
        url: &str,
        limit: usize,
        prefix: bool,
        deadline: Instant,
    ) -> Result<Vec<u8>, Error> {
        let mut url = Url::parse(url).map_err(|_| Error::Origin)?;
        let api = url.as_str() == super::LATEST;
        for _ in 0..=4 {
            let host = validate(&url)?;
            if api != (host == "api.github.com") {
                return Err(Error::Origin);
            }
            let mut stream = self.connect(host, deadline)?;
            let range = if prefix {
                format!("Range: bytes=0-{}\r\n", limit - 1)
            } else {
                String::new()
            };
            write!(stream,"GET {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: FrameFingerTuning\r\nAccept-Encoding: identity\r\n{range}Connection: close\r\n\r\n",&url[url::Position::BeforePath..])?;
            stream.flush()?;
            let response = read_response(stream, limit)?;
            left(deadline)?;
            match response.status {
                200 => return Ok(response.body),
                206 if prefix => return Ok(response.body),
                301 | 302 | 303 | 307 | 308 if !api => {
                    url = url
                        .join(response.location.as_deref().ok_or(Error::Origin)?)
                        .map_err(|_| Error::Origin)?;
                    validate(&url)?;
                }
                code => return Err(Error::Http(code)),
            }
        }
        Err(Error::Origin)
    }
}

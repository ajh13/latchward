#![allow(clippy::unwrap_used)]
use super::*;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection,
    pki_types::{PrivatePkcs8KeyDer, UnixTime},
    server::WebPkiClientVerifier,
    time_provider::TimeProvider,
};
#[derive(Debug)]
struct Fixed;
impl TimeProvider for Fixed {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(std::time::Duration::from_secs(
            1_800_000_000,
        )))
    }
}
pub fn peer() -> Peer {
    let key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut roots = RootCertStore::empty();
    roots
        .add(ca.self_signed(&key).unwrap().der().clone())
        .unwrap();
    let issuer = Issuer::from_params(&ca, &key);
    let cert = |name: &str| {
        let k = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![name.into()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let c = params.signed_by(&k, &issuer).unwrap();
        (
            vec![c.der().clone()],
            PrivatePkcs8KeyDer::from(k.serialize_der()).into(),
        )
    };
    let (chain, k) = cert("service.test");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verify =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots.clone()), provider.clone())
            .build()
            .unwrap();
    let server = ServerConfig::builder_with_details(provider.clone(), Arc::new(Fixed))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verify)
        .with_single_cert(chain, k)
        .unwrap();
    let (chain, k) = cert("workload.test");
    let client = ClientConfig::builder_with_details(provider, Arc::new(Fixed))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, k)
        .unwrap();
    let mut s = ServerConnection::new(Arc::new(server)).unwrap();
    let mut c =
        ClientConnection::new(Arc::new(client), "service.test".try_into().unwrap()).unwrap();
    assert!(Peer::verified(&s).is_err());
    for _ in 0..8 {
        let mut buf = Vec::new();
        c.write_tls(&mut buf).unwrap();
        if !buf.is_empty() {
            s.read_tls(&mut buf.as_slice()).unwrap();
            s.process_new_packets().unwrap();
        }
        buf.clear();
        s.write_tls(&mut buf).unwrap();
        if !buf.is_empty() {
            c.read_tls(&mut buf.as_slice()).unwrap();
            c.process_new_packets().unwrap();
        }
        if !s.is_handshaking() && !c.is_handshaking() {
            break;
        }
    }
    Peer::verified(&s).unwrap()
}

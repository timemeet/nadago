//! Pure-Rust TLS 1.2/1.3 Identity & Transport Layer for Native Apple AirDrop (`sharingd`) HTTPS.
//!
//! Uses `rustls` + `rustls-rustcrypto` (100% pure Rust, Apache-2.0/MIT, cross-compiles cleanly to
//! iOS, Android, HarmonyOS, macOS, and Windows with zero C/ASM dependencies) + `rcgen` for
//! ephemeral per-session X.509 v3 certificates.

use std::sync::Arc;

use rcgen::{CertificateParams, DistinguishedName, DnType, SignatureAlgorithm};
use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::pkcs8::EncodePrivateKey;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::RsaPrivateKey;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, ServerConfig, SignatureScheme};
use sha2::Sha256;

use crate::types::{CoreError, CoreResult};

struct RsaRcgenKey {
    priv_key: RsaPrivateKey,
    spki_der: Vec<u8>,
}

impl rcgen::PublicKeyData for RsaRcgenKey {
    fn der_bytes(&self) -> &[u8] {
        &self.spki_der
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &rcgen::PKCS_RSA_SHA256
    }
}

impl rcgen::SigningKey for RsaRcgenKey {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let signer = RsaSigningKey::<Sha256>::new(self.priv_key.clone());
        Ok(signer.sign(msg).to_vec())
    }
}

/// Generate a pure-Rust ephemeral RSA-2048 self-signed X.509 v3 certificate & `rustls::ServerConfig`
/// compatible with Apple AirDrop HTTPS (`/Discover`, `/Ask`, `/Upload`).
pub fn build_airdrop_server_config(device_name: &str) -> CoreResult<Arc<ServerConfig>> {
    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048)
        .map_err(|e| CoreError::Crypto(format!("AirDrop TLS RSA keygen failed: {e}")))?;
    let pkcs8 = priv_key
        .to_pkcs8_der()
        .map_err(|e| CoreError::Crypto(format!("AirDrop TLS PKCS8 encode failed: {e}")))?;
    let spki = priv_key
        .to_public_key()
        .to_pkcs1_der()
        .map_err(|e| CoreError::Crypto(format!("AirDrop TLS PKCS1 pubkey encode failed: {e}")))?;

    let mut params = CertificateParams::new(vec!["localhost".into(), "airdrop.local".into()])
        .map_err(|e| CoreError::Crypto(format!("rcgen params error: {e}")))?;
    params.serial_number = Some(rcgen::SerialNumber::from(rand::random::<u64>().max(1)));
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, device_name);
    params.distinguished_name = dn;

    let key = RsaRcgenKey {
        priv_key,
        spki_der: spki.as_bytes().to_vec(),
    };
    let cert = params
        .self_signed(&key)
        .map_err(|e| CoreError::Crypto(format!("AirDrop self-signed cert failed: {e}")))?;

    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_bytes().to_vec()));

    let provider = Arc::new(rustls_rustcrypto::provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| CoreError::Crypto(format!("rustls server version error: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| CoreError::Crypto(format!("rustls server cert error: {e}")))?;
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct AirDropPeerCertVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

/// Apple AirDrop uses self-signed / Apple-ID-issued peer certificates over local AWDL link-local IPv6;
/// authenticity is confirmed via user consent UI / iOS 26.2+ AirDrop Code while TLS guarantees
/// forward-secret encrypted transport on the wire.
impl ServerCertVerifier for AirDropPeerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Build a pure-Rust `rustls::ClientConfig` for connecting to Apple AirDrop / Nadago HTTPS peers.
pub fn build_airdrop_client_config() -> CoreResult<Arc<ClientConfig>> {
    let provider = Arc::new(rustls_rustcrypto::provider());
    let verifier = Arc::new(AirDropPeerCertVerifier {
        provider: provider.clone(),
    });
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| CoreError::Crypto(format!("rustls client version error: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

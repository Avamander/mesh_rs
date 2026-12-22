use crate::TlsError;
use crate::config::{Certificate, TlsCipherSuite, TlsClock, TlsVerifier};
use crate::der_certificate::{DecodedCertificate, ECDSA_SHA256, ECDSA_SHA384, ED25519, Time};
use crate::extensions::extension_data::signature_algorithms::SignatureScheme;
use crate::handshake::{
    certificate::{
        Certificate as OwnedCertificate, CertificateEntryRef, CertificateRef as ServerCertificate,
    },
    certificate_verify::CertificateVerifyRef,
};
use crate::parse_buffer::ParseError;
use const_oid::ObjectIdentifier;
use core::marker::PhantomData;
use der::{AnyRef, Decode};
use digest::Digest;
use heapless::{String, Vec};

const HOSTNAME_MAXLEN: usize = 64;
const COMMON_NAME_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const SUBJECT_ALT_NAME_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
const BASIC_CONSTRAINTS_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const KEY_USAGE_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
/// The `keyCertSign` bit in the first octet of `KeyUsage`
const KEY_CERT_SIGN: u8 = 0x04;
/// The `dNSName` choice of `GeneralName`
const DNS_NAME_TAG: der::Tag = der::Tag::ContextSpecific {
    constructed: false,
    number: der::TagNumber(2),
};

pub struct CertificateChain<'a> {
    prev: Option<&'a CertificateEntryRef<'a>>,
    chain: &'a ServerCertificate<'a>,
    idx: isize,
}

impl<'a> CertificateChain<'a> {
    /// The walk starts below the server's copy of `ca`, because the certificates a server sends above its issuing CA
    /// are not signed by that CA.
    pub fn new(ca: &'a CertificateEntryRef, chain: &'a ServerCertificate<'a>) -> Self {
        let top = match ca {
            CertificateEntryRef::X509(anchor) => chain.entries.iter().position(
                |entry| matches!(entry, CertificateEntryRef::X509(der) if der == anchor),
            ),
            CertificateEntryRef::RawPublicKey(_) => None,
        };
        Self {
            prev: Some(ca),
            chain,
            idx: top.unwrap_or(chain.entries.len()) as isize - 1,
        }
    }
}

impl<'a> Iterator for CertificateChain<'a> {
    type Item = (&'a CertificateEntryRef<'a>, &'a CertificateEntryRef<'a>);

    fn next(&mut self) -> Option<Self::Item> {
        if self.idx < 0 {
            return None;
        }

        let cur = &self.chain.entries[self.idx as usize];
        let out = (self.prev.unwrap(), cur);

        self.prev = Some(cur);
        self.idx -= 1;

        Some(out)
    }
}

pub struct CertVerifier<CipherSuite, Clock, const CERT_SIZE: usize>
where
    Clock: TlsClock,
    CipherSuite: TlsCipherSuite,
{
    host: Option<heapless::String<64>>,
    certificate_transcript: Option<CipherSuite::Hash>,
    certificate: Option<OwnedCertificate<CERT_SIZE>>,
    _clock: PhantomData<Clock>,
}

impl<Cs, C, const CERT_SIZE: usize> Default for CertVerifier<Cs, C, CERT_SIZE>
where
    C: TlsClock,
    Cs: TlsCipherSuite,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<CipherSuite, Clock, const CERT_SIZE: usize> CertVerifier<CipherSuite, Clock, CERT_SIZE>
where
    Clock: TlsClock,
    CipherSuite: TlsCipherSuite,
{
    #[must_use]
    pub fn new() -> Self {
        Self {
            host: None,
            certificate_transcript: None,
            certificate: None,
            _clock: PhantomData,
        }
    }
}

impl<CipherSuite, Clock, const CERT_SIZE: usize> TlsVerifier<CipherSuite>
    for CertVerifier<CipherSuite, Clock, CERT_SIZE>
where
    CipherSuite: TlsCipherSuite,
    Clock: TlsClock,
{
    fn set_hostname_verification(&mut self, hostname: &str) -> Result<(), TlsError> {
        self.host.replace(
            heapless::String::try_from(hostname).map_err(|_| TlsError::InsufficientSpace)?,
        );
        Ok(())
    }

    fn verify_certificate(
        &mut self,
        transcript: &CipherSuite::Hash,
        ca: &Option<Certificate>,
        cert: ServerCertificate,
    ) -> Result<(), TlsError> {
        let ca = if let Some(ca) = ca {
            ca
        } else {
            error!("Verifying a certificate chain without ca is not implemented");
            return Err(TlsError::Unimplemented);
        };

        // The chain ends at the leaf, so the last certificate verified is the one that names the host
        let anchor = ca.into();
        let mut leaf = None;
        for (p, q) in CertificateChain::new(&anchor, &cert) {
            // Every issuer below the configured CA comes from the server, and a leaf certificate's key must not issue
            if leaf.is_some() && !may_issue(p)? {
                error!("A certificate in the chain was issued by one that is not a CA");
                return Err(TlsError::InvalidCertificate);
            }
            let cn = verify_certificate(p, q, Clock::now())?;
            leaf = Some((q, cn));
        }
        let (Some(host), Some((CertificateEntryRef::X509(leaf), cn))) = (&self.host, leaf) else {
            error!("No hostname or no verified certificate to match it against");
            return Err(TlsError::InvalidCertificate);
        };
        if !names_host(leaf, cn.as_deref(), host)? {
            error!(
                "Hostname ({:?}) is not in the certificate (CommonName {:?})",
                host, cn
            );
            return Err(TlsError::InvalidCertificate);
        }

        self.certificate.replace(cert.try_into()?);
        self.certificate_transcript.replace(transcript.clone());
        Ok(())
    }

    fn verify_signature(&mut self, verify: CertificateVerifyRef) -> Result<(), TlsError> {
        let handshake_hash = unwrap!(self.certificate_transcript.take());
        let ctx_str = b"TLS 1.3, server CertificateVerify\x00";
        let mut msg: Vec<u8, 146> = Vec::new();
        msg.resize(64, 0x20).map_err(|_| TlsError::EncodeError)?;
        msg.extend_from_slice(ctx_str)
            .map_err(|_| TlsError::EncodeError)?;
        msg.extend_from_slice(&handshake_hash.finalize())
            .map_err(|_| TlsError::EncodeError)?;

        let certificate = unwrap!(self.certificate.as_ref()).try_into()?;
        verify_signature(&msg[..], &certificate, &verify)?;
        Ok(())
    }
}

fn verify_signature(
    message: &[u8],
    certificate: &ServerCertificate,
    verify: &CertificateVerifyRef,
) -> Result<(), TlsError> {
    let verified;

    let certificate =
        if let Some(CertificateEntryRef::X509(certificate)) = certificate.entries.first() {
            certificate
        } else {
            return Err(TlsError::DecodeError);
        };

    let certificate =
        DecodedCertificate::from_der(certificate).map_err(|_| TlsError::DecodeError)?;

    let public_key = certificate
        .tbs_certificate
        .subject_public_key_info
        .public_key
        .as_bytes()
        .ok_or(TlsError::DecodeError)?;

    match verify.signature_scheme {
        SignatureScheme::EcdsaSecp256r1Sha256 => {
            use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
            let verifying_key =
                VerifyingKey::from_sec1_bytes(public_key).map_err(|_| TlsError::DecodeError)?;
            let signature =
                Signature::from_der(&verify.signature).map_err(|_| TlsError::DecodeError)?;
            verified = verifying_key.verify(message, &signature).is_ok();
        }
        SignatureScheme::EcdsaSecp384r1Sha384 => {
            use p384::ecdsa::{Signature, VerifyingKey, signature::Verifier};
            let verifying_key =
                VerifyingKey::from_sec1_bytes(public_key).map_err(|_| TlsError::DecodeError)?;
            let signature =
                Signature::from_der(&verify.signature).map_err(|_| TlsError::DecodeError)?;
            verified = verifying_key.verify(message, &signature).is_ok();
        }
        SignatureScheme::Ed25519 => {
            use ed25519_dalek::{Signature, Verifier, VerifyingKey};
            let verifying_key: VerifyingKey =
                VerifyingKey::from_bytes(public_key.try_into().unwrap())
                    .map_err(|_| TlsError::DecodeError)?;
            let signature =
                Signature::try_from(verify.signature).map_err(|_| TlsError::DecodeError)?;
            verified = verifying_key.verify(message, &signature).is_ok();
        }
        _ => {
            error!("InvalidSignatureScheme: {:?}", verify.signature_scheme);
            return Err(TlsError::InvalidSignatureScheme);
        }
    }

    if !verified {
        return Err(TlsError::InvalidSignature);
    }
    Ok(())
}

fn get_certificate_tlv_bytes<'a>(input: &[u8]) -> der::Result<&[u8]> {
    use der::{Decode, Reader, SliceReader};

    let mut reader = SliceReader::new(input)?;
    let top_header = der::Header::decode(&mut reader)?;
    top_header.tag().assert_eq(der::Tag::Sequence)?;

    let header = der::Header::peek(&mut reader)?;
    header.tag().assert_eq(der::Tag::Sequence)?;

    // Should we read the remaining two fields and call reader.finish() just be certain here?
    reader.tlv_bytes()
}

/// Whether the certificate names `host`.
/// The DNS names of the Subject Alternative Name extension decide, and the CommonName only counts where there are none
/// (RFC 6125 section 6.4.4).
fn names_host(certificate: &[u8], common_name: Option<&str>, host: &str) -> Result<bool, TlsError> {
    let parsed = DecodedCertificate::from_der(certificate).map_err(|_| TlsError::DecodeError)?;
    let alt_name = parsed
        .tbs_certificate
        .extensions
        .map_or(Ok(None), |extensions| alt_name_match(extensions, host))
        .map_err(|_| TlsError::DecodeError)?;
    Ok(alt_name
        .unwrap_or_else(|| common_name.is_some_and(|name| dns_name_matches(name.as_bytes(), host))))
}

/// Whether the certificate is a CA whose key may sign certificates: `cA` is set in its Basic Constraints, and its Key
/// Usage, where it has one, includes `keyCertSign` (RFC 5280 section 6.1.4)
fn may_issue(certificate: &CertificateEntryRef) -> Result<bool, TlsError> {
    let CertificateEntryRef::X509(certificate) = certificate else {
        return Err(TlsError::DecodeError);
    };
    let parsed = DecodedCertificate::from_der(certificate).map_err(|_| TlsError::DecodeError)?;
    parsed
        .tbs_certificate
        .extensions
        .map_or(Ok(false), is_ca)
        .map_err(|_| TlsError::DecodeError)
}

fn is_ca(extensions: AnyRef<'_>) -> der::Result<bool> {
    use der::{Reader, SliceReader, Tag, Tagged, asn1::BitStringRef};

    let Some(constraints) = extension_value(extensions, BASIC_CONSTRAINTS_OID)? else {
        return Ok(false);
    };
    let constraints = AnyRef::from_der(constraints)?;
    constraints.tag().assert_eq(Tag::Sequence)?;
    let mut fields = SliceReader::new(constraints.value())?;
    // `cA` defaults to false, and only the path length can stand in its place
    if fields.is_finished() {
        return Ok(false);
    }
    let first = AnyRef::decode(&mut fields)?;
    if first.tag() != Tag::Boolean || !first.decode_as::<bool>()? {
        return Ok(false);
    }
    let Some(usage) = extension_value(extensions, KEY_USAGE_OID)? else {
        return Ok(true);
    };
    let usage = BitStringRef::from_der(usage)?;
    Ok(usage.raw_bytes().first().is_some_and(|bits| bits & KEY_CERT_SIGN != 0))
}

/// The DER value of the extension `oid`, `None` where the certificate does not have it
fn extension_value(extensions: AnyRef<'_>, oid: ObjectIdentifier) -> der::Result<Option<&[u8]>> {
    use der::{Reader, SliceReader, Tag, Tagged};

    extensions.tag().assert_eq(Tag::Sequence)?;
    let mut list = SliceReader::new(extensions.value())?;
    while !list.is_finished() {
        let extension = AnyRef::decode(&mut list)?;
        extension.tag().assert_eq(Tag::Sequence)?;
        let mut fields = SliceReader::new(extension.value())?;
        if ObjectIdentifier::decode(&mut fields)? != oid {
            continue;
        }
        let mut value = AnyRef::decode(&mut fields)?;
        // The optional `critical` flag precedes the value
        if value.tag() == Tag::Boolean {
            value = AnyRef::decode(&mut fields)?;
        }
        value.tag().assert_eq(Tag::OctetString)?;
        return Ok(Some(value.value()));
    }
    Ok(None)
}

/// Whether a DNS name of the Subject Alternative Name extension matches `host`, `None` where the extensions have no DNS
/// name
fn alt_name_match(extensions: AnyRef<'_>, host: &str) -> der::Result<Option<bool>> {
    use der::{Reader, SliceReader, Tag, Tagged};

    let Some(names) = extension_value(extensions, SUBJECT_ALT_NAME_OID)? else {
        return Ok(None);
    };
    let names = AnyRef::from_der(names)?;
    names.tag().assert_eq(Tag::Sequence)?;
    let mut found = None;
    let mut names = SliceReader::new(names.value())?;
    while !names.is_finished() {
        let name = AnyRef::decode(&mut names)?;
        if name.tag() == DNS_NAME_TAG {
            found = Some(found == Some(true) || dns_name_matches(name.value(), host));
        }
    }
    Ok(found)
}

/// Match a certificate's DNS name against `host` without regard to ASCII case.
/// A leading `*.` stands for exactly one label, and the rest of such a name must have at least two labels.
fn dns_name_matches(name: &[u8], host: &str) -> bool {
    let host = host.as_bytes();
    let Some(parent) = name.strip_prefix(b"*.") else {
        return !name.is_empty() && name.eq_ignore_ascii_case(host);
    };
    let Some(dot) = host.iter().position(|&b| b == b'.') else {
        return false;
    };
    dot > 0 && parent.contains(&b'.') && parent.eq_ignore_ascii_case(&host[dot + 1..])
}

fn get_cert_time(time: Time) -> u64 {
    match time {
        Time::UtcTime(utc_time) => utc_time.to_unix_duration().as_secs(),
        Time::GeneralTime(generalized_time) => generalized_time.to_unix_duration().as_secs(),
    }
}

fn verify_certificate(
    verifier: &CertificateEntryRef,
    certificate: &CertificateEntryRef,
    now: Option<u64>,
) -> Result<Option<heapless::String<HOSTNAME_MAXLEN>>, TlsError> {
    let mut verified = false;
    let mut common_name = None;

    let ca_certificate = if let CertificateEntryRef::X509(verifier) = verifier {
        DecodedCertificate::from_der(verifier).map_err(|_| TlsError::DecodeError)?
    } else {
        return Err(TlsError::DecodeError);
    };

    if let CertificateEntryRef::X509(certificate) = certificate {
        let parsed_certificate =
            DecodedCertificate::from_der(certificate).map_err(|_| TlsError::DecodeError)?;

        let ca_public_key = ca_certificate
            .tbs_certificate
            .subject_public_key_info
            .public_key
            .as_bytes()
            .ok_or(TlsError::DecodeError)?;

        for elems in parsed_certificate.tbs_certificate.subject.iter() {
            let attrs = elems
                .get(0)
                .ok_or(TlsError::ParseError(ParseError::InvalidData))?;
            if attrs.oid == COMMON_NAME_OID {
                let mut v: Vec<u8, HOSTNAME_MAXLEN> = Vec::new();
                v.extend_from_slice(attrs.value.value())
                    .map_err(|_| TlsError::ParseError(ParseError::InvalidData))?;
                common_name = String::from_utf8(v).ok();
                debug!("CommonName: {:?}", common_name);
            }
        }

        if let Some(now) = now {
            if get_cert_time(parsed_certificate.tbs_certificate.validity.not_before) > now
                || get_cert_time(parsed_certificate.tbs_certificate.validity.not_after) < now
            {
                return Err(TlsError::InvalidCertificate);
            }
            debug!("Epoch is {} and certificate is valid!", now)
        }

        let certificate_data =
            get_certificate_tlv_bytes(certificate).map_err(|_| TlsError::DecodeError)?;

        match parsed_certificate.signature_algorithm {
            ECDSA_SHA256 => {
                use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
                let verifying_key = VerifyingKey::from_sec1_bytes(ca_public_key)
                    .map_err(|_| TlsError::DecodeError)?;

                let signature = Signature::from_der(
                    parsed_certificate
                        .signature
                        .as_bytes()
                        .ok_or(TlsError::ParseError(ParseError::InvalidData))?,
                )
                .map_err(|_| TlsError::ParseError(ParseError::InvalidData))?;

                verified = verifying_key.verify(&certificate_data, &signature).is_ok();
            }
            ECDSA_SHA384 => {
                use p384::ecdsa::{Signature, VerifyingKey, signature::Verifier};
                let verifying_key = VerifyingKey::from_sec1_bytes(ca_public_key)
                    .map_err(|_| TlsError::DecodeError)?;

                let signature = Signature::from_der(
                    parsed_certificate
                        .signature
                        .as_bytes()
                        .ok_or(TlsError::ParseError(ParseError::InvalidData))?,
                )
                .map_err(|_| TlsError::ParseError(ParseError::InvalidData))?;

                verified = verifying_key.verify(&certificate_data, &signature).is_ok();
            }
            ED25519 => {
                use ed25519_dalek::{Signature, Verifier, VerifyingKey};
                let verifying_key: VerifyingKey =
                    VerifyingKey::from_bytes(ca_public_key.try_into().unwrap())
                        .map_err(|_| TlsError::DecodeError)?;

                let signature = Signature::try_from(
                    parsed_certificate
                        .signature
                        .as_bytes()
                        .ok_or(TlsError::ParseError(ParseError::InvalidData))?,
                )
                .map_err(|_| TlsError::ParseError(ParseError::InvalidData))?;

                verified = verifying_key.verify(certificate_data, &signature).is_ok();
            }
            _ => {
                error!(
                    "Unsupported signature alg: {:?}",
                    parsed_certificate.signature_algorithm
                );
                return Err(TlsError::InvalidSignatureScheme);
            }
        }
    }

    if !verified {
        return Err(TlsError::InvalidCertificate);
    }

    Ok(common_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Aes128GcmSha256;

    const CA: &[u8] = include_bytes!("testdata/ca.der");
    /// CommonName `example.test`, DNS names `example.test`, `mqtt.example.test` and `*.wild.example.test`
    const ALT_NAMES: &[u8] = include_bytes!("testdata/alt-names.der");
    /// CommonName `example.test` and no Subject Alternative Name
    const COMMON_NAME: &[u8] = include_bytes!("testdata/common-name.der");
    /// CommonName `example.test` and the one DNS name `other.test`
    const OTHER_NAME: &[u8] = include_bytes!("testdata/other-name.der");

    /// Names `example.test`, issued by the key that each `ISSUER_*` certificate holds
    const ISSUED: &[u8] = include_bytes!("testdata/issued.der");
    /// CA with `keyCertSign`
    const ISSUER_CA: &[u8] = include_bytes!("testdata/issuer-ca.der");
    /// CA without a Key Usage
    const ISSUER_CA_ANY_USAGE: &[u8] = include_bytes!("testdata/issuer-ca-any-usage.der");
    /// `cA` is false, as in a server's own certificate
    const ISSUER_LEAF: &[u8] = include_bytes!("testdata/issuer-leaf.der");
    /// No extensions
    const ISSUER_BARE: &[u8] = include_bytes!("testdata/issuer-bare.der");
    /// CA whose Key Usage is `digitalSignature` alone
    const ISSUER_NO_CERT_SIGN: &[u8] = include_bytes!("testdata/issuer-no-cert-sign.der");

    struct NoClock;
    impl TlsClock for NoClock {
        fn now() -> Option<u64> {
            None
        }
    }

    fn verify(chain: &[&[u8]], host: &str) -> Result<(), TlsError> {
        let mut verifier = CertVerifier::<Aes128GcmSha256, NoClock, 4096>::new();
        verifier.set_hostname_verification(host)?;
        let mut cert = ServerCertificate::with_context(&[]);
        for entry in chain {
            cert.add(CertificateEntryRef::X509(entry))?;
        }
        verifier.verify_certificate(&Digest::new(), &Some(Certificate::X509(CA)), cert)
    }

    #[test]
    fn alt_names_decide() {
        for host in ["example.test", "mqtt.example.test", "MQTT.Example.Test", "a.wild.example.test"] {
            assert!(verify(&[ALT_NAMES, CA], host).is_ok(), "{host}");
            assert!(verify(&[ALT_NAMES], host).is_ok(), "{host}");
        }
        for host in ["www.example.test", "wild.example.test", "a.b.wild.example.test", "xexample.test", "test", ""] {
            assert!(matches!(verify(&[ALT_NAMES, CA], host), Err(TlsError::InvalidCertificate)), "{host}");
        }
    }

    #[test]
    fn common_name_only_without_alt_names() {
        assert!(verify(&[COMMON_NAME], "example.test").is_ok());
        assert!(verify(&[COMMON_NAME], "mqtt.example.test").is_err());
        assert!(verify(&[OTHER_NAME], "other.test").is_ok());
        assert!(verify(&[OTHER_NAME], "example.test").is_err());
    }

    #[test]
    fn untrusted_chains_are_refused() {
        // The CA alone leaves no certificate below the anchor to verify
        assert!(verify(&[CA], "example.test").is_err());
        assert!(verify(&[], "example.test").is_err());
        let mut forged = ALT_NAMES.to_vec();
        *forged.last_mut().unwrap() ^= 1;
        assert!(verify(&[&forged], "example.test").is_err());
    }

    #[test]
    fn only_a_ca_issues() {
        for issuer in [ISSUER_CA, ISSUER_CA_ANY_USAGE] {
            assert!(verify(&[ISSUED, issuer, CA], "example.test").is_ok());
            assert!(verify(&[ISSUED, issuer], "example.test").is_ok());
        }
        for (what, issuer) in [("leaf", ISSUER_LEAF), ("bare", ISSUER_BARE), ("no cert sign", ISSUER_NO_CERT_SIGN)] {
            for chain in [&[ISSUED, issuer, CA][..], &[ISSUED, issuer][..]] {
                assert!(matches!(verify(chain, "example.test"), Err(TlsError::InvalidCertificate)), "{what}");
            }
        }
    }

    #[test]
    fn wildcard_covers_one_label() {
        assert!(dns_name_matches(b"*.letsmesh.net", "mqtt-us-v1.letsmesh.net"));
        assert!(!dns_name_matches(b"*.letsmesh.net", "letsmesh.net"));
        assert!(!dns_name_matches(b"*.letsmesh.net", ".letsmesh.net"));
        assert!(!dns_name_matches(b"*.net", "letsmesh.net"));
        assert!(!dns_name_matches(b"*", "letsmesh"));
        assert!(!dns_name_matches(b"", ""));
    }
}

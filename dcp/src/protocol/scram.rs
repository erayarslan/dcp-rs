use crate::config::AuthMechanism;
use crate::error::{DcpError, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use hmac::{Hmac, KeyInit, Mac};
use pbkdf2::pbkdf2_hmac;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;

/// Concrete SASL mechanism chosen for authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectedMechanism {
    ScramSha512,
    ScramSha256,
    ScramSha1,
    Plain,
}

impl SelectedMechanism {
    pub const fn sasl_name(self) -> &'static str {
        match self {
            Self::ScramSha512 => "SCRAM-SHA512",
            Self::ScramSha256 => "SCRAM-SHA256",
            Self::ScramSha1 => "SCRAM-SHA1",
            Self::Plain => "PLAIN",
        }
    }

    /// Selects the authentication mechanism given user preference and server-advertised SASL list.
    pub fn select(preferred: AuthMechanism, server_mechs: &str) -> Result<Self> {
        let advertised: Vec<&str> = server_mechs.split_whitespace().collect();
        let has = |name: &str| advertised.iter().any(|m| m.eq_ignore_ascii_case(name));

        match preferred {
            AuthMechanism::Auto => {
                if has("SCRAM-SHA512") {
                    Ok(Self::ScramSha512)
                } else if has("SCRAM-SHA256") {
                    Ok(Self::ScramSha256)
                } else if has("SCRAM-SHA1") {
                    Ok(Self::ScramSha1)
                } else if has("PLAIN") {
                    Ok(Self::Plain)
                } else {
                    Err(DcpError::Authentication(format!(
                        "no supported SASL mechanism in server list: {server_mechs:?}"
                    )))
                }
            }
            AuthMechanism::ScramSha512 => {
                require_mech(has("SCRAM-SHA512"), Self::ScramSha512, server_mechs)
            }
            AuthMechanism::ScramSha256 => {
                require_mech(has("SCRAM-SHA256"), Self::ScramSha256, server_mechs)
            }
            AuthMechanism::ScramSha1 => {
                require_mech(has("SCRAM-SHA1"), Self::ScramSha1, server_mechs)
            }
            AuthMechanism::Plain => require_mech(has("PLAIN"), Self::Plain, server_mechs),
        }
    }
}

fn require_mech(
    present: bool,
    mech: SelectedMechanism,
    server_mechs: &str,
) -> Result<SelectedMechanism> {
    if present {
        Ok(mech)
    } else {
        Err(DcpError::Authentication(format!(
            "requested SASL mechanism {} not offered by server ({server_mechs:?})",
            mech.sasl_name()
        )))
    }
}

/// Encodes a SASL PLAIN payload (`\0username\0password`).
pub fn encode_plain_payload(username: &str, password: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(2 + username.len() + password.len());
    payload.push(0);
    payload.extend_from_slice(username.as_bytes());
    payload.push(0);
    payload.extend_from_slice(password.as_bytes());
    payload
}

/// Generates a random 18-byte (24 base64 chars) cryptographic nonce for SCRAM.
pub fn generate_nonce() -> Result<String> {
    let mut bytes = [0u8; 18];
    getrandom::fill(&mut bytes)
        .map_err(|e| DcpError::Authentication(format!("failed to generate SCRAM nonce: {e}")))?;
    Ok(BASE64.encode(bytes))
}

/// RFC 5802 SCRAM client state machine supporting SHA-512, SHA-256, and SHA-1.
pub struct ScramClient {
    mechanism: SelectedMechanism,
    password: String,
    client_nonce: String,
    client_first_bare: String,
    expected_server_sig: Option<Vec<u8>>,
}

impl std::fmt::Debug for ScramClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScramClient")
            .field("mechanism", &self.mechanism)
            .finish_non_exhaustive()
    }
}

impl ScramClient {
    /// Creates a new SCRAM client with a freshly generated cryptographic nonce.
    pub fn new(mechanism: SelectedMechanism, username: &str, password: &str) -> Result<Self> {
        let nonce = generate_nonce()?;
        Self::with_nonce(mechanism, username, password, nonce)
    }

    /// Creates a SCRAM client with an explicit nonce (useful for deterministic RFC vector tests).
    pub fn with_nonce(
        mechanism: SelectedMechanism,
        username: &str,
        password: &str,
        client_nonce: String,
    ) -> Result<Self> {
        if mechanism == SelectedMechanism::Plain {
            return Err(DcpError::Authentication(
                "ScramClient cannot be initialized with PLAIN mechanism".to_owned(),
            ));
        }
        let escaped_user = escape_sasl_username(username);
        let client_first_bare = format!("n={escaped_user},r={client_nonce}");
        Ok(Self {
            mechanism,
            password: password.to_owned(),
            client_nonce,
            client_first_bare,
            expected_server_sig: None,
        })
    }

    /// Returns the `client-first-message` payload (`n,,n=<user>,r=<nonce>`).
    pub fn client_first_message(&self) -> String {
        format!("n,,{}", self.client_first_bare)
    }

    /// Processes `server-first-message` and produces `client-final-message`.
    pub fn process_server_first(&mut self, server_first: &str) -> Result<String> {
        let mut server_nonce: Option<&str> = None;
        let mut salt_b64: Option<&str> = None;
        let mut iterations: Option<u32> = None;

        for part in server_first.split(',') {
            if let Some(r) = part.strip_prefix("r=") {
                server_nonce = Some(r);
            } else if let Some(s) = part.strip_prefix("s=") {
                salt_b64 = Some(s);
            } else if let Some(i) = part.strip_prefix("i=") {
                iterations = Some(i.parse::<u32>().map_err(|_| {
                    DcpError::Authentication(format!("invalid SCRAM iteration count: {i:?}"))
                })?);
            }
        }

        let server_nonce = server_nonce.ok_or_else(|| {
            DcpError::Authentication("SCRAM server-first missing nonce (r=)".to_owned())
        })?;
        if !server_nonce.starts_with(&self.client_nonce) {
            return Err(DcpError::Authentication(
                "SCRAM server nonce does not begin with client nonce".to_owned(),
            ));
        }

        let salt_b64 = salt_b64.ok_or_else(|| {
            DcpError::Authentication("SCRAM server-first missing salt (s=)".to_owned())
        })?;
        let salt = BASE64
            .decode(salt_b64)
            .map_err(|e| DcpError::Authentication(format!("invalid SCRAM base64 salt: {e}")))?;

        let iterations = iterations.ok_or_else(|| {
            DcpError::Authentication("SCRAM server-first missing iteration count (i=)".to_owned())
        })?;
        if iterations == 0 {
            return Err(DcpError::Authentication(
                "SCRAM iteration count must be positive".to_owned(),
            ));
        }

        // GS2 header "n,," base64-encoded is "biws".
        let client_final_without_proof = format!("c=biws,r={server_nonce}");
        let auth_message = format!(
            "{},{server_first},{client_final_without_proof}",
            self.client_first_bare
        );

        let (client_proof, server_sig) = self.compute_proofs(&salt, iterations, &auth_message)?;
        self.expected_server_sig = Some(server_sig);

        let proof_b64 = BASE64.encode(client_proof);
        Ok(format!("{client_final_without_proof},p={proof_b64}"))
    }

    /// Verifies `server-final-message` (`v=<server_signature>`) using constant-time comparison.
    pub fn verify_server_final(&self, server_final: &str) -> Result<()> {
        let expected = self.expected_server_sig.as_ref().ok_or_else(|| {
            DcpError::Authentication(
                "verify_server_final called before process_server_first".to_owned(),
            )
        })?;

        for part in server_final.split(',') {
            if let Some(err) = part.strip_prefix("e=") {
                return Err(DcpError::Authentication(format!(
                    "SCRAM server rejected authentication: {err}"
                )));
            }
            if let Some(v_b64) = part.strip_prefix("v=") {
                let got = BASE64.decode(v_b64).map_err(|e| {
                    DcpError::Authentication(format!("invalid SCRAM server signature base64: {e}"))
                })?;
                if got.len() == expected.len() && bool::from(got.ct_eq(expected)) {
                    return Ok(());
                }
                return Err(DcpError::Authentication(
                    "SCRAM server signature mismatch".to_owned(),
                ));
            }
        }

        Err(DcpError::Authentication(
            "SCRAM server-final missing verifier (v=)".to_owned(),
        ))
    }

    fn compute_proofs(
        &self,
        salt: &[u8],
        iterations: u32,
        auth_message: &str,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let pwd = self.password.as_bytes();
        let auth = auth_message.as_bytes();

        match self.mechanism {
            SelectedMechanism::ScramSha512 => {
                let mut salted = [0u8; 64];
                pbkdf2_hmac::<Sha512>(pwd, salt, iterations, &mut salted);
                let client_key = hmac_sha512(&salted, b"Client Key")?;
                let stored_key = Sha512::digest(client_key);
                let client_sig = hmac_sha512(&stored_key, auth)?;
                let proof: Vec<u8> = client_key
                    .iter()
                    .zip(client_sig.iter())
                    .map(|(a, b)| a ^ b)
                    .collect();
                let server_key = hmac_sha512(&salted, b"Server Key")?;
                let server_sig = hmac_sha512(&server_key, auth)?;
                Ok((proof, server_sig.to_vec()))
            }
            SelectedMechanism::ScramSha256 => {
                let mut salted = [0u8; 32];
                pbkdf2_hmac::<Sha256>(pwd, salt, iterations, &mut salted);
                let client_key = hmac_sha256(&salted, b"Client Key")?;
                let stored_key = Sha256::digest(client_key);
                let client_sig = hmac_sha256(&stored_key, auth)?;
                let proof: Vec<u8> = client_key
                    .iter()
                    .zip(client_sig.iter())
                    .map(|(a, b)| a ^ b)
                    .collect();
                let server_key = hmac_sha256(&salted, b"Server Key")?;
                let server_sig = hmac_sha256(&server_key, auth)?;
                Ok((proof, server_sig.to_vec()))
            }
            SelectedMechanism::ScramSha1 => {
                let mut salted = [0u8; 20];
                pbkdf2_hmac::<Sha1>(pwd, salt, iterations, &mut salted);
                let client_key = hmac_sha1(&salted, b"Client Key")?;
                let stored_key = Sha1::digest(client_key);
                let client_sig = hmac_sha1(&stored_key, auth)?;
                let proof: Vec<u8> = client_key
                    .iter()
                    .zip(client_sig.iter())
                    .map(|(a, b)| a ^ b)
                    .collect();
                let server_key = hmac_sha1(&salted, b"Server Key")?;
                let server_sig = hmac_sha1(&server_key, auth)?;
                Ok((proof, server_sig.to_vec()))
            }
            SelectedMechanism::Plain => Err(DcpError::Authentication(
                "compute_proofs called for PLAIN mechanism".to_owned(),
            )),
        }
    }
}

fn escape_sasl_username(username: &str) -> String {
    let mut out = String::with_capacity(username.len());
    for ch in username.chars() {
        match ch {
            '=' => out.push_str("=3D"),
            ',' => out.push_str("=2C"),
            other => out.push(other),
        }
    }
    out
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> Result<[u8; 64]> {
    let mut mac = Hmac::<Sha512>::new_from_slice(key)
        .map_err(|e| DcpError::Authentication(format!("HMAC-SHA512 init failed: {e}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32]> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .map_err(|e| DcpError::Authentication(format!("HMAC-SHA256 init failed: {e}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> Result<[u8; 20]> {
    let mut mac = Hmac::<Sha1>::new_from_slice(key)
        .map_err(|e| DcpError::Authentication(format!("HMAC-SHA1 init failed: {e}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_omits_credentials() {
        let client = ScramClient::new(SelectedMechanism::ScramSha256, "alice", "private").unwrap();
        let debug = format!("{client:?}");
        assert!(!debug.contains("private"));
        assert!(!debug.contains("alice"));
    }

    #[test]
    fn mechanism_selection_prefers_strongest() {
        assert_eq!(
            SelectedMechanism::select(
                AuthMechanism::Auto,
                "PLAIN SCRAM-SHA1 SCRAM-SHA256 SCRAM-SHA512"
            )
            .unwrap(),
            SelectedMechanism::ScramSha512
        );
        assert_eq!(
            SelectedMechanism::select(AuthMechanism::Auto, "PLAIN SCRAM-SHA256").unwrap(),
            SelectedMechanism::ScramSha256
        );
        assert_eq!(
            SelectedMechanism::select(AuthMechanism::Plain, "PLAIN SCRAM-SHA512").unwrap(),
            SelectedMechanism::Plain
        );
        assert!(SelectedMechanism::select(AuthMechanism::ScramSha512, "PLAIN").is_err());
        assert!(SelectedMechanism::select(AuthMechanism::Auto, "CRAM-MD5").is_err());
    }

    #[test]
    fn rfc5802_scram_sha1_vector() {
        // RFC 5802 Section 5 canonical test vector.
        let mut client = ScramClient::with_nonce(
            SelectedMechanism::ScramSha1,
            "user",
            "pencil",
            "fyko+d2lbbFgONRv9qkxdawL".to_owned(),
        )
        .unwrap();
        assert_eq!(
            client.client_first_message(),
            "n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL"
        );

        let server_first = "r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096";
        let client_final = client.process_server_first(server_first).unwrap();
        assert_eq!(
            client_final,
            "c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts="
        );

        client
            .verify_server_final("v=rmF9pqV8S7suAoZWja4dJRkFsKQ=")
            .unwrap();
        assert!(
            client
                .verify_server_final("v=AAAAAAAAAAAAAAAAAAAAAAAAAAA=")
                .is_err()
        );
    }

    #[test]
    fn rfc7677_scram_sha256_vector() {
        // RFC 7677 Section 3 canonical test vector.
        let mut client = ScramClient::with_nonce(
            SelectedMechanism::ScramSha256,
            "user",
            "pencil",
            "rOprNGfwEbeRWgbNEkqO".to_owned(),
        )
        .unwrap();
        assert_eq!(
            client.client_first_message(),
            "n,,n=user,r=rOprNGfwEbeRWgbNEkqO"
        );

        let server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        let client_final = client.process_server_first(server_first).unwrap();
        assert_eq!(
            client_final,
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );

        client
            .verify_server_final("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")
            .unwrap();
    }

    #[test]
    fn scram_sha512_roundtrip_and_escaping() {
        let mut client = ScramClient::with_nonce(
            SelectedMechanism::ScramSha512,
            "a=b,c",
            "s3cr3t",
            "clientNonce123".to_owned(),
        )
        .unwrap();
        assert_eq!(
            client.client_first_message(),
            "n,,n=a=3Db=2Cc,r=clientNonce123"
        );

        let salt = b"0123456789abcdef";
        let server_first = format!(
            "r=clientNonce123serverNonce,s={},i=1024",
            BASE64.encode(salt)
        );
        let client_final = client.process_server_first(&server_first).unwrap();
        assert!(client_final.starts_with("c=biws,r=clientNonce123serverNonce,p="));

        // Reject mismatched nonce prefix.
        let mut bad = ScramClient::with_nonce(
            SelectedMechanism::ScramSha512,
            "u",
            "p",
            "expected".to_owned(),
        )
        .unwrap();
        assert!(
            bad.process_server_first("r=wrongprefix,s=AAAA,i=10")
                .is_err()
        );
    }
}

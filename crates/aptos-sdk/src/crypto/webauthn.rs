//! The `WebAuthn` signature payload used for secp256r1 keys.
//!
//! On chain, variant 2 of `AnySignature` holds a
//! `PartialAuthenticatorAssertionResponse`, never a bare ECDSA signature:
//!
//! ```text
//! 0x00 || ULEB128(64) || r || s           AssertionSignature::Secp256r1Ecdsa
//! ULEB128(n) || authenticator_data
//! ULEB128(n) || client_data_json
//! ```
//!
//! The struct has no length prefix of its own, so finding where it ends means
//! parsing it.

use crate::crypto::multi_key::{uleb128_decode, uleb128_encode};

/// Variant tag of `AssertionSignature::Secp256r1Ecdsa`, the only one defined.
const ASSERTION_SIGNATURE_SECP256R1_TAG: u8 = 0x00;
/// Length of a secp256r1 signature (`r || s`).
const SECP256R1_SIGNATURE_LENGTH: usize = 64;
/// Length of `authenticator_data` without extensions.
pub(crate) const AUTHENTICATOR_DATA_LENGTH: usize = 37;

/// A borrowed view of an encoded assertion.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Assertion<'a> {
    pub(crate) signature: &'a [u8],
    pub(crate) authenticator_data: &'a [u8],
    pub(crate) client_data_json: &'a [u8],
}

impl<'a> Assertion<'a> {
    /// Parses an assertion from the start of `bytes`, returning it and the number
    /// of bytes it takes up. Returns `None` if the bytes are malformed.
    pub(crate) fn parse_prefix(bytes: &'a [u8]) -> Option<(Self, usize)> {
        fn take<'a>(bytes: &'a [u8], offset: &mut usize) -> Option<&'a [u8]> {
            let (len, len_bytes) = uleb128_decode(bytes.get(*offset..)?)?;
            let start = *offset + len_bytes;
            let end = start.checked_add(len)?;
            let field = bytes.get(start..end)?;
            *offset = end;
            Some(field)
        }

        if bytes.first() != Some(&ASSERTION_SIGNATURE_SECP256R1_TAG) {
            return None;
        }
        let mut offset = 1;
        let signature = take(bytes, &mut offset)?;
        if signature.len() != SECP256R1_SIGNATURE_LENGTH {
            return None;
        }
        let assertion = Self {
            signature,
            authenticator_data: take(bytes, &mut offset)?,
            client_data_json: take(bytes, &mut offset)?,
        };
        Some((assertion, offset))
    }

    /// Encodes the assertion as the payload of an `AnySignature`.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = vec![ASSERTION_SIGNATURE_SECP256R1_TAG];
        for field in [
            self.signature,
            self.authenticator_data,
            self.client_data_json,
        ] {
            out.extend(uleb128_encode(field.len()));
            out.extend_from_slice(field);
        }
        out
    }

    /// Encodes the assertion with its signature zeroed, for simulation.
    pub(crate) fn encode_zeroed(&self) -> Vec<u8> {
        Self {
            signature: &[0u8; SECP256R1_SIGNATURE_LENGTH],
            ..*self
        }
        .encode()
    }
}

/// An assertion with a zero signature, about as large as the ones
/// [`WebAuthnAccount`](crate::account::WebAuthnAccount) produces.
pub(crate) fn placeholder_assertion() -> Vec<u8> {
    /// Size of the `clientDataJSON` written by `WebAuthnAccount` by default.
    const CLIENT_DATA_JSON_LENGTH: usize = 141;
    Assertion {
        signature: &[0u8; SECP256R1_SIGNATURE_LENGTH],
        authenticator_data: &[0u8; AUTHENTICATOR_DATA_LENGTH],
        client_data_json: &[0u8; CLIENT_DATA_JSON_LENGTH],
    }
    .encode()
}

/// Verifies an encoded assertion over `message`.
///
/// The authenticator signs `authenticator_data || SHA-256(client_data_json)`, and
/// `client_data_json` commits to the message through its `challenge`, which has to
/// be the base64url encoding of `SHA3-256(message)`.
///
/// # Errors
///
/// Returns an error if the assertion is malformed, was made for another message, or
/// has an invalid signature.
#[cfg(feature = "secp256r1")]
pub(crate) fn verify_assertion(
    public_key: &crate::crypto::Secp256r1PublicKey,
    message: &[u8],
    assertion: &[u8],
) -> crate::error::AptosResult<()> {
    use crate::error::AptosError;

    #[derive(serde::Deserialize)]
    struct ClientData {
        challenge: String,
    }

    let assertion = match Assertion::parse_prefix(assertion) {
        Some((parsed, len)) if len == assertion.len() => parsed,
        _ => {
            return Err(AptosError::InvalidSignature(
                "malformed WebAuthn signature".into(),
            ));
        }
    };

    let client_data: ClientData = serde_json::from_slice(assertion.client_data_json)
        .map_err(|e| AptosError::InvalidSignature(format!("invalid clientDataJSON: {e}")))?;
    if client_data.challenge != base64url_no_pad(&crate::crypto::sha3_256(message)) {
        return Err(AptosError::SignatureVerificationFailed);
    }

    let signature = crate::crypto::Secp256r1Signature::from_bytes(assertion.signature)?;
    let mut signed = assertion.authenticator_data.to_vec();
    signed.extend_from_slice(&crate::crypto::sha2_256(assertion.client_data_json));
    public_key.verify(&signed, &signature)
}

#[cfg(feature = "secp256r1")]
/// Base64url (RFC 4648 §5) without padding. Pure ASCII output.
pub(crate) fn base64url_no_pad(input: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let b0 = input[i];
        let b1 = input[i + 1];
        let b2 = input[i + 2];
        out.push(ALPHABET[(b0 >> 2) as usize] as char);
        out.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(ALPHABET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        out.push(ALPHABET[(b2 & 0x3f) as usize] as char);
        i += 3;
    }
    match input.len() - i {
        1 => {
            let b0 = input[i];
            out.push(ALPHABET[(b0 >> 2) as usize] as char);
            out.push(ALPHABET[((b0 & 0x03) << 4) as usize] as char);
        }
        2 => {
            let b0 = input[i];
            let b1 = input[i + 1];
            out.push(ALPHABET[(b0 >> 2) as usize] as char);
            out.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            out.push(ALPHABET[((b1 & 0x0f) << 2) as usize] as char);
        }
        _ => {}
    }
    out
}

#[cfg(all(test, feature = "secp256r1"))]
mod tests {
    use super::*;
    use crate::account::{Account, WebAuthnAccount};
    use crate::crypto::{AnySignature, Secp256r1PrivateKey};

    #[test]
    fn test_base64url_known_values() {
        // RFC 4648 examples (no padding) plus the "f" sequence.
        assert_eq!(base64url_no_pad(b""), "");
        assert_eq!(base64url_no_pad(b"f"), "Zg");
        assert_eq!(base64url_no_pad(b"fo"), "Zm8");
        assert_eq!(base64url_no_pad(b"foo"), "Zm9v");
        assert_eq!(base64url_no_pad(b"foob"), "Zm9vYg");
        assert_eq!(base64url_no_pad(b"fooba"), "Zm9vYmE");
        assert_eq!(base64url_no_pad(b"foobar"), "Zm9vYmFy");
        // Distinguishing - and _ from + and / (base64 vs base64url).
        // 0xFB is `1111_1011`, with one byte of input we get the high-6
        // bits `111110 = 62` (the 63rd alphabet char => '-' in url-safe).
        let one_byte_fb = base64url_no_pad(&[0xFBu8]);
        assert!(one_byte_fb.starts_with('-'));
    }

    fn signed(message: &[u8]) -> (crate::crypto::Secp256r1PublicKey, Vec<u8>) {
        let account =
            WebAuthnAccount::from_private_key(Secp256r1PrivateKey::from_bytes(&[3u8; 32]).unwrap());
        let signature = AnySignature::from_bcs_bytes(&account.sign(message).unwrap()).unwrap();
        (*account.public_key(), signature.bytes)
    }

    #[test]
    fn test_verify_assertion() {
        let (public_key, assertion) = signed(b"message");
        verify_assertion(&public_key, b"message", &assertion).unwrap();
        assert!(verify_assertion(&public_key, b"other", &assertion).is_err());

        let other = Secp256r1PrivateKey::from_bytes(&[4u8; 32])
            .unwrap()
            .public_key();
        assert!(verify_assertion(&other, b"message", &assertion).is_err());
    }

    #[test]
    fn test_verify_assertion_rejects_tampering() {
        let (public_key, assertion) = signed(b"message");
        // Every byte is covered by the signature, the challenge or the framing.
        for i in 0..assertion.len() {
            let mut tampered = assertion.clone();
            tampered[i] ^= 1;
            assert!(
                verify_assertion(&public_key, b"message", &tampered).is_err(),
                "byte {i}"
            );
        }
        for len in 0..assertion.len() {
            assert!(verify_assertion(&public_key, b"message", &assertion[..len]).is_err());
        }
        let mut trailing = assertion;
        trailing.push(0);
        assert!(verify_assertion(&public_key, b"message", &trailing).is_err());
    }

    #[test]
    fn test_placeholder_matches_real_size() {
        let (_, assertion) = signed(b"message");
        assert_eq!(placeholder_assertion().len(), assertion.len());
        let (parsed, _) = Assertion::parse_prefix(&assertion).unwrap();
        assert_eq!(parsed.encode(), assertion);
        assert_eq!(parsed.encode_zeroed().len(), assertion.len());
    }
}

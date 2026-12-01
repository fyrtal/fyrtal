//! Codes from an authenticator app: time-based one-time passwords (RFC 6238),
//! with the settings every such app assumes: SHA-1, six digits, thirty seconds.

use ring::hmac;

/// How long one code is shown.
pub const STEP_SECS: u64 = 30;
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// The code for one step of time.
pub fn code(secret: &[u8], step: u64) -> u32 {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let mac = hmac::sign(&key, &step.to_be_bytes());
    let mac = mac.as_ref();
    let at = (mac[mac.len() - 1] & 0x0f) as usize;
    let number = u32::from_be_bytes([mac[at] & 0x7f, mac[at + 1], mac[at + 2], mac[at + 3]]);
    number % 1_000_000
}

/// The step `given` is the code of, if it is one of now's, the one before or the one after: clocks differ a little.
/// A step at or before `used` is not accepted again, so a code that was seen cannot be used twice.
pub fn step_of(secret: &[u8], given: &str, now_secs: u64, used: u64) -> Option<u64> {
    let given: u32 = given.parse().ok().filter(|_| given.len() == 6 && given.bytes().all(|b| b.is_ascii_digit()))?;
    let now = now_secs / STEP_SECS;
    (now.saturating_sub(1)..=now + 1).filter(|step| *step > used).find(|step| code(secret, *step) == given)
}

/// The secret as authenticator apps take it when typed in: base32 without padding.
pub fn base32(bytes: &[u8]) -> String {
    let mut out = String::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// What a QR code holds for an authenticator app. `issuer` is the name the app shows above the account.
pub fn uri(issuer: &str, account: &str, secret: &[u8]) -> String {
    let escape = |text: &str| -> String {
        text.bytes()
            .map(|b| if b.is_ascii_alphanumeric() || b"-._~@".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
            .collect()
    };
    format!("otpauth://totp/{}:{}?secret={}&issuer={}", escape(issuer), escape(account), base32(secret), escape(issuer))
}

/// The QR code for a text, as rows of `1` for dark and `0` for light, for the console to draw.
pub fn qr(text: &str) -> Vec<String> {
    let Ok(code) = qrcode::QrCode::new(text.as_bytes()) else { return Vec::new() };
    let width = code.width();
    code.to_colors().chunks(width).map(|row| row.iter().map(|c| if *c == qrcode::Color::Dark { '1' } else { '0' }).collect()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test values of RFC 6238, appendix B, for SHA-1, shortened to six digits.
    #[test]
    fn gives_the_codes_of_the_standard() {
        let secret = b"12345678901234567890";
        for (time, expected) in [(59u64, 287082), (1111111109, 81804), (1111111111, 50471), (1234567890, 5924), (2000000000, 279037), (20000000000, 353130)] {
            assert_eq!(code(secret, time / STEP_SECS), expected, "at {time}");
        }
    }

    #[test]
    fn accepts_a_code_once_and_only_near_its_time() {
        let secret = b"12345678901234567890";
        let now = 1111111109;
        let step = now / STEP_SECS;
        let text = |step: u64| format!("{:06}", code(secret, step));
        assert_eq!(step_of(secret, &text(step), now, 0), Some(step));
        assert_eq!(step_of(secret, &text(step - 1), now, 0), Some(step - 1), "a clock half a minute behind");
        assert_eq!(step_of(secret, &text(step + 1), now, 0), Some(step + 1));
        assert_eq!(step_of(secret, &text(step - 2), now, 0), None, "a minute old");
        assert_eq!(step_of(secret, &text(step), now, step), None, "used already");
        assert_eq!(step_of(secret, &text(step + 1), now, step), Some(step + 1));
        assert_eq!(step_of(secret, "081804", now, 0), Some(step), "leading zeros count");
        for odd in ["81804", "0818040", "08180a", "", " 81804"] {
            assert_eq!(step_of(secret, odd, now, 0), None, "{odd:?}");
        }
        assert_eq!(step_of(b"another secret here!", &text(step), now, 0), None);
    }

    #[test]
    fn writes_the_secret_and_the_address_apps_read() {
        assert_eq!(base32(b"12345678901234567890"), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(base32(b"f"), "MY");
        assert_eq!(base32(b"fooba"), "MZXW6YTB");
        assert_eq!(
            uri("Example Cloud", "ada@example.com", b"12345678901234567890"),
            "otpauth://totp/Example%20Cloud:ada@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example%20Cloud"
        );
        let rows = qr("otpauth://totp/x:y?secret=GEZDGNBVGY3TQOJQ");
        assert!(rows.len() >= 21 && rows.iter().all(|row| row.len() == rows.len()), "a square");
        // The finder pattern in the corner: seven dark, then light.
        assert!(rows[0].starts_with("11111110"));
    }
}

//! How a terminal's bytes travel between the control plane and a host.
//!
//! One connection carries both directions. Each side sends frames: one byte
//! saying what the frame is, four bytes of length, then that many bytes.

/// What was typed (towards the host) or printed (towards the control plane).
pub const DATA: u8 = 0;
/// Towards the host: the window is now this many columns and rows, two bytes each.
pub const RESIZE: u8 = 1;
/// Towards the control plane, last: how the shell ended, as JSON with `code` and `message`.
pub const EXIT: u8 = 2;

/// No frame is larger than this; a longer one means the other side is confused.
pub const MAX_FRAME: usize = 64 * 1024;
pub const HEADER: usize = 5;
/// The name both sides give the protocol when the connection is switched to it.
pub const PROTOCOL: &str = "fyrtal-terminal";

pub const DEFAULT_SIZE: (u16, u16) = (80, 24);

pub fn header(kind: u8, len: usize) -> [u8; HEADER] {
    let n = (len as u32).to_be_bytes();
    [kind, n[0], n[1], n[2], n[3]]
}

/// The kind and length a header announces, unless the length is out of bounds.
pub fn parse_header(header: [u8; HEADER]) -> Option<(u8, usize)> {
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    (len <= MAX_FRAME).then_some((header[0], len))
}

pub fn resize(cols: u16, rows: u16) -> [u8; 4] {
    let (c, r) = (cols.to_be_bytes(), rows.to_be_bytes());
    [c[0], c[1], r[0], r[1]]
}

pub fn parse_resize(payload: &[u8]) -> Option<(u16, u16)> {
    let p: [u8; 4] = payload.try_into().ok()?;
    Some(clamp_size(u16::from_be_bytes([p[0], p[1]]), u16::from_be_bytes([p[2], p[3]])))
}

/// A window no program would misbehave in: at least 2 by 2, at most 500 by 200.
pub fn clamp_size(cols: u16, rows: u16) -> (u16, u16) {
    (cols.clamp(2, 500), rows.clamp(2, 200))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_header_survives_the_trip() {
        assert_eq!(parse_header(header(DATA, 0)), Some((DATA, 0)));
        assert_eq!(parse_header(header(EXIT, MAX_FRAME)), Some((EXIT, MAX_FRAME)));
        assert_eq!(parse_header(header(DATA, MAX_FRAME + 1)), None);
    }

    #[test]
    fn a_window_size_survives_the_trip_and_stays_sane() {
        assert_eq!(parse_resize(&resize(132, 43)), Some((132, 43)));
        assert_eq!(parse_resize(&resize(0, 9999)), Some((2, 200)));
        assert_eq!(parse_resize(&[1, 2, 3]), None);
    }
}

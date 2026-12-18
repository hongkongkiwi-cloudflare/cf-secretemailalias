use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};

pub const B62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

pub fn now_secs() -> i64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).expect("os random source available");
    buf
}

pub fn random_urlsafe_token(nbytes: usize) -> String {
    URL_SAFE_NO_PAD.encode(random_bytes(nbytes))
}

pub fn random_alphanumeric(len: usize) -> String {
    let mut out = String::with_capacity(len);
    let mut rng = random_bytes(len * 2);
    let mut idx = 0usize;
    while out.len() < len {
        if idx >= rng.len() {
            rng = random_bytes(len * 2);
            idx = 0;
        }
        let b = rng[idx];
        idx += 1;
        if b < 248 {
            out.push(B62[(b as usize) % 62] as char);
        }
    }
    out
}

pub fn random_uuid_v4() -> String {
    let mut b = random_bytes(16);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

pub fn new_id() -> String {
    random_uuid_v4()
}

pub fn sha256_hex(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

pub fn hash_api_key(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

pub fn format_datetime(ts: i64, with_offset: bool) -> String {
    let days = ts.div_euclid(86400);
    let secs = ts.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    let h = secs / 3600;
    let mi = (secs % 3600) / 60;
    let s = secs % 60;
    if with_offset {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}+00:00",
            y, m, d, h, mi, s
        )
    } else {
        format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", y, m, d, h, mi, s)
    }
}

pub fn format_datetime_opt(ts: Option<i64>, with_offset: bool) -> Option<String> {
    ts.map(|t| format_datetime(t, with_offset))
}

pub fn format_iso8601(ts: i64) -> String {
    let base = format_datetime(ts, false);
    format!("{}Z", base.replace(' ', "T"))
}

pub fn scoped_id(prefix: &str, id: &str) -> String {
    format!("{}{}", prefix, id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_epoch_and_known_date() {
        assert_eq!(format_datetime(0, true), "1970-01-01 00:00:00+00:00");
        assert_eq!(format_datetime(0, false), "1970-01-01 00:00:00");
        assert_eq!(
            format_datetime(1586195834, true),
            "2020-04-06 17:57:14+00:00"
        );
    }

    #[test]
    fn uuid_shape_and_unique() {
        let a = random_uuid_v4();
        let b = random_uuid_v4();
        assert_ne!(a, b);
        assert_eq!(a.len(), 36);
        assert_eq!(a.chars().filter(|c| *c == '-').count(), 4);
    }

    #[test]
    fn hashing_stable() {
        assert_eq!(
            hash_api_key("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}

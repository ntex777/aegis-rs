//! Read-only access to Aegis Authenticator vault backups.
//!
//! Implements the vault format documented in the Aegis repository
//! (`docs/vault.md`): scrypt-derived key -> AES-256-GCM key slot -> AES-256-GCM
//! vault contents, plus RFC 4226 (HOTP), RFC 6238 (TOTP) and Steam Guard codes.
//!
//! This crate never writes a vault, never touches the network and keeps secrets
//! in zeroize-on-drop buffers (best effort: it cannot control copies the OS or
//! the allocator may have made).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Slot type id of password-protected slots in the vault header.
const SLOT_PASSWORD: u32 = 1;
/// Upper bound for scrypt's log2(N). Aegis uses 15; this stops a hostile file
/// from asking for gigabytes of memory.
const MAX_LOG_N: u8 = 20;
const STEAM_ALPHABET: &[u8; 26] = b"23456789BCDFGHJKMNPQRTVWXY";

#[derive(Debug, Error)]
pub enum Error {
    #[error("not a valid Aegis vault file: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("unsupported vault version {0}")]
    UnsupportedVersion(u32),
    #[error("vault has no password slot (it may be unlocked only by biometrics)")]
    NoPasswordSlot,
    #[error("wrong password or corrupted vault")]
    WrongPassword,
    #[error("corrupted vault: {0}")]
    Corrupt(&'static str),
    #[error("unsupported key derivation parameters")]
    BadKdfParams,
    #[error("unsupported token: {0}")]
    Unsupported(String),
}

// ---------------------------------------------------------------- file format

#[derive(Deserialize)]
struct VaultFile {
    version: u32,
    header: Header,
    db: serde_json::Value,
}

#[derive(Deserialize)]
struct Header {
    slots: Option<Vec<Slot>>,
    params: Option<CryptParams>,
}

#[derive(Deserialize)]
struct CryptParams {
    nonce: String,
    tag: String,
}

#[derive(Deserialize)]
struct Slot {
    #[serde(rename = "type")]
    kind: u32,
    key: String,
    key_params: CryptParams,
    n: Option<u32>,
    r: Option<u32>,
    p: Option<u32>,
    salt: Option<String>,
}

#[derive(Deserialize)]
struct Content {
    entries: Vec<RawEntry>,
    #[serde(default)]
    groups: Vec<Group>,
}

#[derive(Deserialize)]
struct RawEntry {
    #[serde(rename = "type")]
    kind: String,
    uuid: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    issuer: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    favorite: bool,
    info: RawInfo,
    #[serde(default)]
    groups: Vec<String>,
}

#[derive(Deserialize)]
struct RawInfo {
    secret: String,
    #[serde(default)]
    algo: Option<String>,
    #[serde(default)]
    digits: Option<u32>,
    #[serde(default)]
    period: Option<u64>,
    #[serde(default)]
    counter: Option<u64>,
}

// ------------------------------------------------------------------ public API

#[derive(Debug, Clone, Deserialize)]
pub struct Group {
    pub uuid: String,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algo {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OtpKind {
    Totp,
    Hotp,
    Steam,
    /// MOTP, Yandex, invalid secrets, unknown algorithms. The string says why.
    Unsupported(String),
}

pub struct Entry {
    pub uuid: String,
    pub name: String,
    pub issuer: String,
    pub note: String,
    pub favorite: bool,
    pub groups: Vec<String>,
    pub kind: OtpKind,
    pub digits: u32,
    pub period: u64,
    pub counter: u64,
    algo: Algo,
    secret: Zeroizing<Vec<u8>>,
}

pub struct Vault {
    pub entries: Vec<Entry>,
    pub groups: Vec<Group>,
}

/// A generated token.
#[derive(Debug, Clone)]
pub struct Code {
    pub text: String,
    /// Seconds until a TOTP/Steam code changes. `None` for HOTP.
    pub remaining: Option<u64>,
    /// Step length in seconds. `None` for HOTP.
    pub period: Option<u64>,
}

impl Code {
    /// Human friendly form: "123 456" / "1234 5678"; other lengths unchanged.
    pub fn grouped(&self) -> String {
        let t = &self.text;
        match t.len() {
            6 => format!("{} {}", &t[..3], &t[3..]),
            8 => format!("{} {}", &t[..4], &t[4..]),
            _ => t.clone(),
        }
    }
}

impl Entry {
    /// "Issuer (name)" or whichever part exists.
    pub fn title(&self) -> String {
        match (self.issuer.is_empty(), self.name.is_empty()) {
            (false, false) => format!("{} ({})", self.issuer, self.name),
            (false, true) => self.issuer.clone(),
            (true, false) => self.name.clone(),
            (true, true) => self.uuid.clone(),
        }
    }

    /// Generate the token for `unix_secs` (seconds since the Unix epoch).
    ///
    /// HOTP tokens are shown for the stored counter. Because this crate is
    /// read-only the counter is never incremented, so the code will not match a
    /// counter your phone has advanced since the backup was made.
    pub fn code(&self, unix_secs: u64) -> Result<Code, Error> {
        match &self.kind {
            OtpKind::Unsupported(why) => Err(Error::Unsupported(why.clone())),
            OtpKind::Hotp => Ok(Code {
                text: hotp(self.algo, &self.secret, self.counter, self.digits)?,
                remaining: None,
                period: None,
            }),
            OtpKind::Totp | OtpKind::Steam => {
                if self.period == 0 {
                    return Err(Error::Corrupt("period is zero"));
                }
                let counter = unix_secs / self.period;
                let text = if self.kind == OtpKind::Steam {
                    steam(&self.secret, counter)
                } else {
                    hotp(self.algo, &self.secret, counter, self.digits)?
                };
                Ok(Code {
                    text,
                    remaining: Some(self.period - unix_secs % self.period),
                    period: Some(self.period),
                })
            }
        }
    }
}

impl Vault {
    pub fn group_name(&self, uuid: &str) -> Option<&str> {
        self.groups.iter().find(|g| g.uuid == uuid).map(|g| g.name.as_str())
    }

    /// Case-insensitive substring match on issuer, name and group names.
    pub fn search(&self, query: &str) -> Vec<&Entry> {
        let q = query.trim().to_lowercase();
        self.entries
            .iter()
            .filter(|e| {
                q.is_empty()
                    || e.issuer.to_lowercase().contains(&q)
                    || e.name.to_lowercase().contains(&q)
                    || e.groups
                        .iter()
                        .filter_map(|g| self.group_name(g))
                        .any(|g| g.to_lowercase().contains(&q))
            })
            .collect()
    }
}

/// Parse and, if needed, decrypt a vault file's text.
pub fn open(file_text: &str, password: &str) -> Result<Vault, Error> {
    let file: VaultFile = serde_json::from_str(file_text)?;
    if file.version != 1 {
        return Err(Error::UnsupportedVersion(file.version));
    }

    let plaintext: Zeroizing<Vec<u8>> = match (&file.header.slots, &file.header.params, &file.db) {
        (Some(slots), Some(params), serde_json::Value::String(db_b64)) => {
            let master = unwrap_master_key(slots, password)?;
            let ciphertext = base64::engine::general_purpose::STANDARD
                .decode(db_b64)
                .map_err(|_| Error::Corrupt("db is not valid base64"))?;
            Zeroizing::new(aes_open(&master, params, &ciphertext)?)
        }
        // Unencrypted vault: header.slots/params are null and db is an object.
        (None, None, serde_json::Value::Object(_)) => {
            Zeroizing::new(serde_json::to_vec(&file.db).map_err(Error::Parse)?)
        }
        _ => return Err(Error::Corrupt("inconsistent header")),
    };

    let mut content: Content = serde_json::from_slice(&plaintext)?;
    let entries = content.entries.drain(..).map(convert_entry).collect();
    Ok(Vault { entries, groups: content.groups })
}

// ---------------------------------------------------------------- crypto parts

fn unwrap_master_key(slots: &[Slot], password: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut saw_password_slot = false;
    for slot in slots.iter().filter(|s| s.kind == SLOT_PASSWORD) {
        saw_password_slot = true;
        let salt = hex::decode(slot.salt.as_deref().ok_or(Error::Corrupt("slot has no salt"))?)
            .map_err(|_| Error::Corrupt("slot salt is not hex"))?;
        let (n, r, p) = (
            slot.n.ok_or(Error::BadKdfParams)?,
            slot.r.ok_or(Error::BadKdfParams)?,
            slot.p.ok_or(Error::BadKdfParams)?,
        );
        if n < 2 || !n.is_power_of_two() {
            return Err(Error::BadKdfParams);
        }
        let log_n = n.trailing_zeros() as u8;
        if log_n > MAX_LOG_N || r == 0 || r > 32 || p == 0 || p > 16 {
            return Err(Error::BadKdfParams);
        }
        let params = scrypt::Params::new(log_n, r, p, 32).map_err(|_| Error::BadKdfParams)?;
        let mut key = Zeroizing::new([0u8; 32]);
        scrypt::scrypt(password.as_bytes(), &salt, &params, key.as_mut())
            .map_err(|_| Error::BadKdfParams)?;

        let wrapped = hex::decode(&slot.key).map_err(|_| Error::Corrupt("slot key is not hex"))?;
        if let Ok(master) = aes_open(key.as_ref(), &slot.key_params, &wrapped) {
            if master.len() == 32 {
                return Ok(Zeroizing::new(master));
            }
            return Err(Error::Corrupt("master key has wrong length"));
        }
    }
    if saw_password_slot { Err(Error::WrongPassword) } else { Err(Error::NoPasswordSlot) }
}

/// AES-256-GCM decrypt where the tag is stored separately (hex) from the data.
fn aes_open(key: &[u8], params: &CryptParams, data: &[u8]) -> Result<Vec<u8>, Error> {
    let nonce = hex::decode(&params.nonce).map_err(|_| Error::Corrupt("nonce is not hex"))?;
    let tag = hex::decode(&params.tag).map_err(|_| Error::Corrupt("tag is not hex"))?;
    if nonce.len() != 12 || tag.len() != 16 {
        return Err(Error::Corrupt("bad nonce or tag length"));
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::Corrupt("bad key length"))?;
    let mut msg = Vec::with_capacity(data.len() + tag.len());
    msg.extend_from_slice(data);
    msg.extend_from_slice(&tag);
    let out = cipher
        .decrypt(Nonce::from_slice(&nonce), Payload { msg: &msg, aad: b"" })
        .map_err(|_| Error::WrongPassword);
    msg.zeroize();
    out
}

// ------------------------------------------------------------------ OTP parts

fn convert_entry(mut raw: RawEntry) -> Entry {
    let kind_str = raw.kind.to_ascii_lowercase();
    let mut secret = Zeroizing::new(Vec::new());
    let mut kind = match kind_str.as_str() {
        "totp" => OtpKind::Totp,
        "hotp" => OtpKind::Hotp,
        "steam" => OtpKind::Steam,
        other => OtpKind::Unsupported(format!("{other} tokens are not supported")),
    };

    let mut algo = match raw.info.algo.as_deref().map(str::to_ascii_uppercase).as_deref() {
        None | Some("SHA1") => Algo::Sha1,
        Some("SHA256") => Algo::Sha256,
        Some("SHA512") => Algo::Sha512,
        Some(other) => {
            if kind != OtpKind::Steam && !matches!(kind, OtpKind::Unsupported(_)) {
                kind = OtpKind::Unsupported(format!("algorithm {other} is not supported"));
            }
            Algo::Sha1
        }
    };
    let mut digits = raw.info.digits.unwrap_or(6);
    let mut period = raw.info.period.unwrap_or(30);
    if kind == OtpKind::Steam {
        algo = Algo::Sha1;
        digits = 5;
        period = 30;
    }
    if !(1..=9).contains(&digits) && !matches!(kind, OtpKind::Unsupported(_)) {
        kind = OtpKind::Unsupported(format!("{digits} digits is not supported"));
    }

    if !matches!(kind, OtpKind::Unsupported(_)) {
        match decode_secret(&raw.info.secret) {
            Some(bytes) if !bytes.is_empty() => *secret = bytes,
            _ => kind = OtpKind::Unsupported("secret is not valid Base32".into()),
        }
    }
    raw.info.secret.zeroize();

    Entry {
        uuid: raw.uuid,
        name: raw.name,
        issuer: raw.issuer,
        note: raw.note,
        favorite: raw.favorite,
        groups: raw.groups,
        kind,
        digits,
        period,
        counter: raw.info.counter.unwrap_or(0),
        algo,
        secret,
    }
}

fn decode_secret(s: &str) -> Option<Vec<u8>> {
    let mut cleaned: String =
        s.chars().filter(|c| !c.is_whitespace() && *c != '=' && *c != '-').collect();
    cleaned.make_ascii_uppercase();
    let out = data_encoding::BASE32_NOPAD.decode(cleaned.as_bytes()).ok();
    cleaned.zeroize();
    out
}

fn hmac(algo: Algo, key: &[u8], msg: &[u8]) -> Vec<u8> {
    macro_rules! run {
        ($h:ty) => {{
            let mut m = <Hmac<$h> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        }};
    }
    match algo {
        Algo::Sha1 => run!(Sha1),
        Algo::Sha256 => run!(Sha256),
        Algo::Sha512 => run!(Sha512),
    }
}

/// RFC 4226 dynamic truncation, returning the 31-bit integer.
fn truncate(mac: &[u8]) -> u32 {
    let off = (mac[mac.len() - 1] & 0x0f) as usize;
    u32::from_be_bytes([mac[off] & 0x7f, mac[off + 1], mac[off + 2], mac[off + 3]])
}

fn hotp(algo: Algo, key: &[u8], counter: u64, digits: u32) -> Result<String, Error> {
    if !(1..=9).contains(&digits) {
        return Err(Error::Unsupported(format!("{digits} digits")));
    }
    let mac = hmac(algo, key, &counter.to_be_bytes());
    let n = truncate(&mac) % 10u32.pow(digits);
    Ok(format!("{:0width$}", n, width = digits as usize))
}

/// Steam Guard: same as TOTP/SHA-1 but the 31-bit value is written as five
/// characters from a 26-symbol alphabet instead of decimal digits.
fn steam(key: &[u8], counter: u64) -> String {
    let mut n = truncate(&hmac(Algo::Sha1, key, &counter.to_be_bytes()));
    let mut out = String::with_capacity(5);
    for _ in 0..5 {
        out.push(STEAM_ALPHABET[(n % 26) as usize] as char);
        n /= 26;
    }
    out
}

// ------------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    fn totp(algo: Algo, secret: &[u8], t: u64, digits: u32) -> String {
        hotp(algo, secret, t / 30, digits).unwrap()
    }

    // RFC 4226, appendix D.
    #[test]
    fn hotp_rfc4226_vectors() {
        let expected = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"];
        for (counter, want) in expected.iter().enumerate() {
            assert_eq!(&hotp(Algo::Sha1, b"12345678901234567890", counter as u64, 6).unwrap(), want);
        }
    }

    // RFC 6238, appendix B (8 digits; each hash uses a different secret length).
    #[test]
    fn totp_rfc6238_vectors() {
        let s1 = b"12345678901234567890";
        let s256 = b"12345678901234567890123456789012";
        let s512 = b"1234567890123456789012345678901234567890123456789012345678901234";
        for (t, a, b, c) in [
            (59u64, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ] {
            assert_eq!(totp(Algo::Sha1, s1, t, 8), a, "sha1 t={t}");
            assert_eq!(totp(Algo::Sha256, s256, t, 8), b, "sha256 t={t}");
            assert_eq!(totp(Algo::Sha512, s512, t, 8), c, "sha512 t={t}");
        }
    }

    #[test]
    fn steam_codes_use_the_alphabet() {
        let c = steam(b"12345678901234567890", 1);
        assert_eq!(c.len(), 5);
        assert!(c.bytes().all(|b| STEAM_ALPHABET.contains(&b)));
        assert_eq!(c, steam(b"12345678901234567890", 1)); // deterministic
    }

    #[test]
    fn base32_secrets_are_normalised() {
        let plain = decode_secret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!(plain, b"12345678901234567890");
        assert_eq!(decode_secret("gezd gnbv-gy3t qojq gezd gnbv gy3t qojq==").unwrap(), plain);
    }

    #[test]
    fn grouping() {
        let c = |t: &str| Code { text: t.into(), remaining: None, period: None }.grouped();
        assert_eq!(c("123456"), "123 456");
        assert_eq!(c("12345678"), "1234 5678");
        assert_eq!(c("AB3CD"), "AB3CD");
    }

    /// Build a vault exactly as the spec describes (small scrypt cost for speed)
    /// and make sure `open` reads it back, and rejects a wrong password.
    #[test]
    fn encrypted_roundtrip() {
        let password = "correct horse";
        let content = serde_json::json!({
            "version": 3,
            "groups": [{"uuid": "g1", "name": "Work"}],
            "entries": [
                {"type":"totp","uuid":"e1","name":"bob","issuer":"Example","note":"","favorite":false,
                 "info":{"secret":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ","algo":"SHA1","digits":8,"period":30},
                 "groups":["g1"]},
                {"type":"motp","uuid":"e2","name":"x","issuer":"Y","note":"","favorite":false,
                 "info":{"secret":"GEZDGNBVGY3TQOJQ","algo":"MD5","digits":6,"period":10,"pin":"1234"},"groups":[]}
            ]
        });
        let master = [7u8; 32];
        let (salt, n_nonce, db_nonce) = ([9u8; 32], [1u8; 12], [2u8; 12]);

        let mut kek = [0u8; 32];
        scrypt::scrypt(password.as_bytes(), &salt, &scrypt::Params::new(10, 8, 1, 32).unwrap(), &mut kek).unwrap();
        let seal = |key: &[u8], nonce: &[u8; 12], data: &[u8]| {
            let ct = Aes256Gcm::new_from_slice(key).unwrap()
                .encrypt(Nonce::from_slice(nonce), Payload { msg: data, aad: b"" }).unwrap();
            let (body, tag) = ct.split_at(ct.len() - 16);
            (body.to_vec(), tag.to_vec())
        };
        let (wrapped, wrap_tag) = seal(&kek, &n_nonce, &master);
        let (db, db_tag) = seal(&master, &db_nonce, content.to_string().as_bytes());

        let file = serde_json::json!({
            "version": 1,
            "header": {
                "slots": [{"type":1,"uuid":"s","key":hex::encode(wrapped),
                    "key_params":{"nonce":hex::encode(n_nonce),"tag":hex::encode(wrap_tag)},
                    "n":1024,"r":8,"p":1,"salt":hex::encode(salt)}],
                "params": {"nonce":hex::encode(db_nonce),"tag":hex::encode(db_tag)}
            },
            "db": base64::engine::general_purpose::STANDARD.encode(db)
        }).to_string();

        let vault = open(&file, password).unwrap();
        assert_eq!(vault.entries.len(), 2);
        let e = &vault.entries[0];
        assert_eq!(e.title(), "Example (bob)");
        assert_eq!(e.code(59).unwrap().text, "94287082");
        assert_eq!(e.code(59).unwrap().remaining, Some(1));
        assert_eq!(vault.search("work").len(), 1);
        assert!(matches!(vault.entries[1].code(0), Err(Error::Unsupported(_))));

        assert!(matches!(open(&file, "wrong"), Err(Error::WrongPassword)));
    }

    #[test]
    fn hostile_kdf_parameters_are_rejected() {
        let file = r#"{"version":1,"header":{"slots":[{"type":1,"uuid":"s","key":"00",
            "key_params":{"nonce":"000000000000000000000000","tag":"00000000000000000000000000000000"},
            "n":1073741824,"r":8,"p":1,"salt":"00"}],
            "params":{"nonce":"000000000000000000000000","tag":"00000000000000000000000000000000"}},"db":"AA=="}"#;
        assert!(matches!(open(file, "x"), Err(Error::BadKdfParams)));
    }

    #[test]
    fn plain_vault_is_readable() {
        let file = r#"{"version":1,"header":{"slots":null,"params":null},"db":{"version":3,"groups":[],
            "entries":[{"type":"totp","uuid":"u","name":"a","issuer":"b","info":{"secret":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ","algo":"SHA1","digits":6,"period":30}}]}}"#;
        let v = open(file, "").unwrap();
        assert_eq!(v.entries[0].code(59).unwrap().text, "287082");
    }
}

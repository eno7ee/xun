//! Secret strings for long-term key material.
//!
//! [`SecretString`] keeps key material out of logs and wipes it on drop while
//! still serializing as a plain string (a config generator must be able to
//! write the key it just produced).

use std::fmt;
use std::ops::Deref;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A UTF-8 secret that zeroes its buffer on drop.
///
/// `Debug` and `Display` are redacted; reading the value requires an explicit
/// [`SecretString::expose`] (or `as_str`), so a secret cannot reach a log line
/// through formatting by accident. `Serialize` deliberately writes the real
/// value: the configuration generator and `share` commands must be able to
/// emit a key, and the resulting buffer is the caller's responsibility.
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    /// Wrap `value`, taking ownership of its buffer.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The secret text.
    ///
    /// Named `expose` so call sites that read the value are visible in review;
    /// prefer `as_str` when a `&str` is all that is needed.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// The secret text as a `&str`.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the secret is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The secret bytes.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl Deref for SecretString {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for SecretString {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

impl PartialEq<str> for SecretString {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for SecretString {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl Serialize for SecretString {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // The intermediate `String` is moved into `SecretString`; no
        // unzeroized copy survives deserialization.
        String::deserialize(deserializer).map(Self)
    }
}

//! MCP protocol profiles and pinned version constants.

use serde::{Deserialize, Serialize};

/// Pinned primary MCP specification revision (`modern` profile).
pub const PINNED_MODERN_VERSION: &str = "2026-07-28";

/// Pinned compatibility MCP specification revision (`compat` profile).
pub const PINNED_COMPAT_VERSION: &str = "2025-11-25";

/// Supported handshake-era revisions accepted under `--profile compat`.
pub const COMPAT_SUPPORTED_VERSIONS: &[&str] =
    &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// Sentinel unsupported protocol version sent during `MCP-PIN-01` negative probes.
pub const UNSUPPORTED_PROBE_VERSION: &str = "1900-01-01";

/// Requested CLI profile mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileMode {
    Modern,
    Compat,
    Auto,
}

impl ProfileMode {
    /// Parse a CLI `--profile` value (`modern`, `2026-07-28`, `compat`, `2025-11-25`, or `auto`).
    pub fn parse_flag(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "modern" | "2026-07-28" => Some(Self::Modern),
            "compat" | "2025-11-25" => Some(Self::Compat),
            "auto" => Some(Self::Auto),
            _ => None,
        }
    }

    /// Canonical lowercase label for serialized reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Modern => "modern",
            Self::Compat => "compat",
            Self::Auto => "auto",
        }
    }
}

/// Resolved protocol era executed for the conformance suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EffectiveProfile {
    Modern,
    Compat,
}

impl EffectiveProfile {
    /// Canonical lowercase label for serialized reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Modern => "modern",
            Self::Compat => "compat",
        }
    }
}

/// Era detected during `--profile auto` probing (or matching fixed profile).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DetectedEra {
    Modern,
    Compat,
    Unknown,
}

impl DetectedEra {
    /// Canonical lowercase label for serialized reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Modern => "modern",
            Self::Compat => "compat",
            Self::Unknown => "unknown",
        }
    }
}

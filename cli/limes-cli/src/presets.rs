//! Embedded, pre-verified Zero-Trust policy presets (`limes proxy --preset ...` — M7.1).

/// Metadata and `.limes` source for a built-in preset.
pub(crate) struct PresetSpec {
    pub name: &'static str,
    pub summary: &'static str,
    pub source: &'static str,
}

/// Built-in presets embedded directly in the `limes` binary.
pub(crate) const PRESETS: &[PresetSpec] = &[
    PresetSpec {
        name: "coding-safe",
        summary: "Workspace sandbox + no force-push + safe shell AST + auto-secret vaulting",
        source: include_str!("../../../policies/presets/coding_safe.limes"),
    },
    PresetSpec {
        name: "readonly-research",
        summary: "Read-only workspace + HTTPS-only web fetch with SSRF block + untrusted compartment",
        source: include_str!("../../../policies/presets/readonly_research.limes"),
    },
    PresetSpec {
        name: "pii-guard",
        summary: "PII confidentiality lattice + IBAN/PAN/auto-secret vaulting + internal mail fence",
        source: include_str!("../../../policies/presets/pii_guard.limes"),
    },
];

/// Looks up an embedded preset by canonical name.
pub(crate) fn find_preset(name: &str) -> Option<&'static PresetSpec> {
    PRESETS.iter().find(|p| p.name == name)
}

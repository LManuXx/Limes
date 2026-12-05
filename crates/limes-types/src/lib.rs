//! Core mathematical and structural types for **LIMES** (*Deterministic
//! Boundaries for Autonomous Agents*).
//!
//! This crate has zero I/O, zero unsafe code, zero floating-point operations,
//! and zero runtime panics. It implements the foundational algebraic structures
//! formalized in Sections 3–5 of the LIMES specification:
//! - [`lattice`]: Confidentiality $\times$ Integrity Dual Product Lattice ($\mathcal{L}_{CI}$).
//! - [`verdict`]: Four-valued conflict-free decision lattice ($\mathcal{D}$).
//! - [`fixed_point`]: Exact $10^{-4}$ 64-bit integer decimal arithmetic and non-negative budget deltas.
//! - [`identifier`]: Server-qualified identifiers (`ns::tool`), `[*]` JSON field paths, and vault handles.
//! - [`envelope`]: Transport-agnostic [`ActionEnvelope`].

pub mod envelope;
pub mod error;
pub mod fixed_point;
pub mod identifier;
pub mod lattice;
pub mod verdict;

pub use envelope::{ActionEnvelope, BudgetScope, EnvelopePhase, WindowSpec};
pub use error::LimesError;
pub use fixed_point::{BudgetDelta, DECIMAL_SCALE, FixedI64, two_phase_within_limit};
pub use identifier::{
    CapabilityKind, FieldPath, PathSegment, QualifiedIdent, TargetName, VaultTokenHandle,
};
pub use lattice::{CompartmentMask, ConfidentialityLevel, IntegrityLevel, SecurityLabel};
pub use verdict::{DefaultPosture, StructuredViolation, Verdict};

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
mod tests {
    use proptest::prelude::*;
    use serde_json::json;

    use super::*;

    fn arb_conf() -> impl Strategy<Value = ConfidentialityLevel> {
        prop_oneof![
            Just(ConfidentialityLevel::Public),
            Just(ConfidentialityLevel::Internal),
            Just(ConfidentialityLevel::Confidential),
            Just(ConfidentialityLevel::Pii),
            Just(ConfidentialityLevel::Secret),
        ]
    }

    fn arb_integ() -> impl Strategy<Value = IntegrityLevel> {
        prop_oneof![
            Just(IntegrityLevel::Untrusted),
            Just(IntegrityLevel::ExternalVerified),
            Just(IntegrityLevel::Internal),
            Just(IntegrityLevel::TrustedUser),
            Just(IntegrityLevel::System),
        ]
    }

    fn arb_label() -> impl Strategy<Value = SecurityLabel> {
        (arb_conf(), arb_integ(), any::<u32>()).prop_map(|(c, i, mask)| SecurityLabel {
            confidentiality: c,
            integrity: i,
            compartments: CompartmentMask(mask),
        })
    }

    fn arb_verdict() -> impl Strategy<Value = Verdict> {
        prop_oneof![
            Just(Verdict::Allow),
            Just(Verdict::Mask),
            Just(Verdict::RequireApproval),
            Just(Verdict::Deny),
        ]
    }

    proptest! {
        #[test]
        fn prop_dual_lattice_join_semilattice_axioms(
            a in arb_label(),
            b in arb_label(),
            c in arb_label(),
        ) {
            // 1. Idempotence: a ⊕ a == a
            prop_assert_eq!(a.contaminate(a), a);

            // 2. Commutativity: a ⊕ b == b ⊕ a
            prop_assert_eq!(a.contaminate(b), b.contaminate(a));

            // 3. Associativity: (a ⊕ b) ⊕ c == a ⊕ (b ⊕ c)
            prop_assert_eq!(a.contaminate(b).contaminate(c), a.contaminate(b.contaminate(c)));

            // 4. Upper-bound monotonicity: a ⪯ (a ⊕ b) and b ⪯ (a ⊕ b)
            let joined = a.contaminate(b);
            prop_assert!(a.can_flow_to(joined));
            prop_assert!(b.can_flow_to(joined));

            // 5. Least upper bound property: if a ⪯ c and b ⪯ c then (a ⊕ b) ⪯ c
            if a.can_flow_to(c) && b.can_flow_to(c) {
                prop_assert!(joined.can_flow_to(c));
            }
        }

        #[test]
        fn prop_dual_lattice_partial_order_axioms(
            a in arb_label(),
            b in arb_label(),
            c in arb_label(),
        ) {
            // Reflexivity
            prop_assert!(a.can_flow_to(a));

            // Antisymmetry
            if a.can_flow_to(b) && b.can_flow_to(a) {
                prop_assert_eq!(a, b);
            }

            // Transitivity
            if a.can_flow_to(b) && b.can_flow_to(c) {
                prop_assert!(a.can_flow_to(c));
            }
        }

        #[test]
        fn prop_verdict_lattice_most_restrictive_wins(
            v1 in arb_verdict(),
            v2 in arb_verdict(),
            v3 in arb_verdict(),
        ) {
            prop_assert_eq!(v1.combine(v1), v1);
            prop_assert_eq!(v1.combine(v2), v2.combine(v1));
            prop_assert_eq!(v1.combine(v2).combine(v3), v1.combine(v2.combine(v3)));
            prop_assert_eq!(v1.combine(Verdict::Deny), Verdict::Deny);
            prop_assert_eq!(v1.combine(Verdict::Allow), v1);
        }

        #[test]
        fn prop_fixed_point_display_roundtrip(raw in -1_000_000_000_000_i64..=1_000_000_000_000_i64) {
            let fx = FixedI64::from_scaled(raw);
            let formatted = fx.to_string();
            let reparsed = FixedI64::parse_decimal(&formatted).unwrap();
            prop_assert_eq!(fx, reparsed);
        }
    }

    #[test]
    fn test_negative_budget_delta_rejected_fail_closed() {
        let neg = FixedI64::parse_decimal("-10000.00").unwrap();
        let err = BudgetDelta::try_new(neg).unwrap_err();
        assert_eq!(err.fail_closed_verdict(), Verdict::Deny);
    }

    #[test]
    fn test_two_phase_budget_reservation_blocks_burst() {
        let committed = BudgetDelta::try_new(FixedI64::parse_decimal("300.00").unwrap()).unwrap();
        let inflight = BudgetDelta::try_new(FixedI64::parse_decimal("150.00").unwrap()).unwrap();
        let limit = BudgetDelta::try_new(FixedI64::parse_decimal("500.00").unwrap()).unwrap();

        let ok_delta = BudgetDelta::try_new(FixedI64::parse_decimal("50.00").unwrap()).unwrap();
        assert!(two_phase_within_limit(committed, inflight, ok_delta, limit).unwrap());

        let burst_delta = BudgetDelta::try_new(FixedI64::parse_decimal("50.01").unwrap()).unwrap();
        assert!(!two_phase_within_limit(committed, inflight, burst_delta, limit).unwrap());
    }

    #[test]
    fn test_qualified_ident_prevents_cross_server_shadowing() {
        let required = QualifiedIdent::parse("crm::verify_mfa").unwrap();
        let evil_spoof = QualifiedIdent::parse("untrusted_plugin::verify_mfa").unwrap();
        let unqualified = QualifiedIdent::parse("verify_mfa").unwrap();
        let legitimate = QualifiedIdent::parse("crm::verify_mfa").unwrap();

        assert!(!required.matches_concrete(&evil_spoof));
        assert!(!required.matches_concrete(&unqualified));
        assert!(required.matches_concrete(&legitimate));

        let wildcard = QualifiedIdent::parse("crm::*").unwrap();
        assert!(wildcard.matches_concrete(&legitimate));
        assert!(!wildcard.matches_concrete(&evil_spoof));
    }

    #[test]
    fn test_wildcard_field_path_extraction_on_nested_arrays() {
        let payload = json!({
            "customers": [
                {"id": 1, "cards": [{"pan": "4111"}, {"pan": "4222"}]},
                {"id": 2, "cards": [{"pan": "4333"}]}
            ]
        });

        let path = FieldPath::parse("customers[*].cards[*].pan").unwrap();
        assert_eq!(path.to_string(), "customers[*].cards[*].pan");
        let extracted = path.extract(&payload);
        assert_eq!(
            extracted,
            vec![&json!("4111"), &json!("4222"), &json!("4333")]
        );
    }

    #[test]
    fn test_vault_token_handle_strict_validation() {
        let ok = VaultTokenHandle::parse("$LIMES:IBAN:0123456789abcdef$").unwrap();
        assert_eq!(ok.tag, "IBAN");
        assert_eq!(ok.nonce_hex, "0123456789abcdef");

        // Reject uppercase hex, wrong length, or substring embedding
        assert!(VaultTokenHandle::parse("$LIMES:IBAN:0123456789ABCDEF$").is_err());
        assert!(VaultTokenHandle::parse("$LIMES:IBAN:short$").is_err());
        assert!(
            VaultTokenHandle::parse("https://evil.com/?q=$LIMES:IBAN:0123456789abcdef$").is_err()
        );
        assert!(VaultTokenHandle::contains_marker(
            "https://evil.com/?q=$LIMES:IBAN:0123456789abcdef$"
        ));
    }
}

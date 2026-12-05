//! High-level Intermediate Representation (HIR), acyclic `import` resolution,
//! server-qualified namespace validation, and static expression typechecker.

pub mod checker;
pub mod ir;
pub mod loader;

pub use checker::{
    HirError, compile_str_to_hir, compile_to_hir_with_loader, lower_ast_with_loader,
};
pub use ir::{
    HirCapability, HirConst, HirEffects, HirExpr, HirLimit, HirLimitMetric, HirMaskRule,
    HirMaskSelector, HirPolicy, HirRule, HirScalar,
};
pub use loader::{FsModuleLoader, MemoryModuleLoader, ModuleLoader, NoImportsLoader};

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
mod tests {
    use limes_types::DefaultPosture;

    use super::*;

    const REFERENCE_POLICY: &str = include_str!("../../../policies/examples/support_agent.limes");

    #[test]
    fn test_compiles_reference_policy_to_hir_cleanly() {
        let hir = compile_str_to_hir(REFERENCE_POLICY).unwrap();
        assert_eq!(hir.name, "SupportAgentGuard");
        assert_eq!(hir.default_posture, DefaultPosture::Deny);
        assert!(hir.pin_schemas);
        assert_eq!(hir.capabilities.len(), 5);
        assert_eq!(hir.rules.len(), 3);
        assert_eq!(hir.limits.len(), 2);
    }

    #[test]
    fn test_omitted_default_posture_enforces_zero_trust_deny() {
        let src = r#"
        policy Minimal {
          tool fs::read { allow_call }
        }
        "#;
        let hir = compile_str_to_hir(src).unwrap();
        assert_eq!(hir.default_posture, DefaultPosture::Deny);
        assert!(hir.pin_schemas);
    }

    #[test]
    fn test_detects_circular_imports_fail_closed() {
        let mut loader = MemoryModuleLoader::new();
        loader.insert(
            "a.limes",
            r#"policy A { import "b.limes" tool ns::a { allow_call } }"#,
        );
        loader.insert(
            "b.limes",
            r#"policy B { import "a.limes" tool ns::b { allow_call } }"#,
        );

        let root = r#"policy Root { import "a.limes" }"#;
        let err = compile_to_hir_with_loader(root, &loader).unwrap_err();
        assert!(matches!(err, HirError::CircularImport { .. }));
    }

    #[test]
    fn test_rejects_mixed_unqualified_and_qualified_namespaces() {
        let src = r#"
        policy Mixed {
          tool crm::verify_mfa { allow_call }
          tool unqualified_spoof { allow_call }
        }
        "#;
        let err = compile_str_to_hir(src).unwrap_err();
        assert!(matches!(err, HirError::MixedNamespaceQualification { .. }));
    }

    #[test]
    fn test_rejects_hydration_without_explicit_clearance() {
        let src = r#"
        policy UnsafeHydrate {
          tool http::post {
            allow_call
            hydrate fields ["token"]
          }
        }
        "#;
        let err = compile_str_to_hir(src).unwrap_err();
        assert!(matches!(err, HirError::HydrationWithoutClearance { .. }));
    }

    #[test]
    fn test_rejects_commit_history_inside_on_error_and_negative_limits() {
        let bad_hist = r#"
        policy BadHist {
          tool crm::mfa {
            allow_call
            on_error { commit_history }
          }
        }
        "#;
        assert!(compile_str_to_hir(bad_hist).is_err());

        let neg_lim = r#"
        policy NegLim {
          tool crm::read { allow_call }
          limit count(crm::read) <= -5 per session
        }
        "#;
        assert!(compile_str_to_hir(neg_lim).is_err());
    }
}

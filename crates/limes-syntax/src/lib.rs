//! LL(1) lexical scanner, recursive-descent parser, Abstract Syntax Tree (AST),
//! and canonical formatter (`limes fmt`) for `.limes` v1.0 specifications.

pub mod ast;
pub mod formatter;
pub mod lexer;
pub mod parser;

pub use ast::{
    BuiltinFn, CapabilityClause, CapabilityDecl, CompOp, DeclStmt, EffectStmt, Expr, HeaderStmt,
    LatticeSpec, LimitDecl, LimitMetric, Literal, LogicalOp, MaskSelector, PolicyFile, RuleDecl,
    RuleVerdict, Span,
};
pub use formatter::format_policy;
pub use lexer::{DurationUnit, SyntaxError, Token, TokenKind, tokenize};
pub use parser::{MAX_EXPR_DEPTH, parse_policy};

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    const REFERENCE_POLICY: &str = include_str!("../../../policies/examples/support_agent.limes");

    #[test]
    fn test_parses_reference_support_agent_policy_and_roundtrips_formatter() {
        let ast1 = parse_policy(REFERENCE_POLICY).unwrap();
        assert_eq!(ast1.name, "SupportAgentGuard");
        assert_eq!(ast1.version.as_deref(), Some("1.0"));
        assert_eq!(ast1.headers.len(), 2);
        assert_eq!(ast1.declarations.len(), 10);

        let formatted1 = format_policy(&ast1);
        let ast2 = parse_policy(&formatted1).unwrap();
        let formatted2 = format_policy(&ast2);
        assert_eq!(formatted1, formatted2);
    }

    #[test]
    fn test_disambiguates_internal_level_between_confidentiality_and_integrity() {
        let src = r#"
        policy DisambigTest {
          tool a::b {
            clearance confidentiality = INTERNAL, integrity = INTERNAL
          }
          rule CheckBoth {
            deny tool a::b()
              when session.confidentiality == INTERNAL and session.integrity == INTERNAL
          }
        }
        "#;
        let ast = parse_policy(src).unwrap();
        let formatted = format_policy(&ast);
        assert!(formatted.contains("confidentiality = INTERNAL, integrity = INTERNAL"));
    }

    #[test]
    fn test_rejects_deeply_nested_expressions_fail_closed() {
        let open = "(".repeat(80);
        let close = ")".repeat(80);
        let src = format!("policy Deep {{ rule R {{ deny tool x::y() when {open}true{close} }} }}");
        let err = parse_policy(&src).unwrap_err();
        assert!(err.message.contains("maximum nesting depth"));
    }

    #[test]
    fn test_rich_syntax_error_line_and_column_reporting() {
        let bad = "policy Broken {\n  default maybe\n}\n";
        let err = parse_policy(bad).unwrap_err();
        assert_eq!(err.line, 2);
        assert!(err.to_string().contains("default maybe"));
    }
}

//! Pure-Rust decidable static policy verification engine (`limes verify`,
//! Milestone M3).
//!
//! Implements zero-C++ formal verification over Extended Finite Automata:
//! - [`domain`]: Interval, boolean, vault-label, and canonical string/regex theories.
//! - [`solver`]: DPLL($\mathcal{T}$) decision procedure with concrete JSON witness synthesis.
//! - [`verifier`]: Three-pass static analyzer (dead/shadowed rules, vacuous authorizations,
//!   and BFS multi-step leak counterexample synthesis).

pub mod domain;
pub mod solver;
pub mod verifier;

pub use solver::{AbstractSessionState, PayloadWitness, solve_in_state};
pub use verifier::{
    FindingKind, FindingSeverity, SafetyInvariant, TraceStep, VerificationFinding,
    VerificationReport, verify_efa_program,
};

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
mod tests {
    use limes_efa::{
        EfaSessionState, EmptyVaultLookup, evaluate_after_call, evaluate_before_call,
        lower_hir_to_efa,
    };
    use limes_hir::compile_str_to_hir;
    use limes_types::{
        ActionEnvelope, CapabilityKind, ConfidentialityLevel, EnvelopePhase, IntegrityLevel,
        QualifiedIdent, Verdict,
    };
    use proptest::prelude::*;

    use super::*;

    const REFERENCE_POLICY: &str = include_str!("../../../policies/examples/support_agent.limes");

    fn compile_and_verify(src: &str, invariants: &[SafetyInvariant]) -> VerificationReport {
        let hir = compile_str_to_hir(src).unwrap();
        let efa = lower_hir_to_efa(&hir).unwrap();
        verify_efa_program(&efa, invariants)
    }

    #[test]
    fn test_reference_support_agent_policy_passes_all_static_verification_passes() {
        let hir = compile_str_to_hir(REFERENCE_POLICY).unwrap();
        let efa = lower_hir_to_efa(&hir).unwrap();

        // Also assert explicit Lethal-Trifecta & MFA invariants on SupportAgentGuard!
        let invariants = vec![SafetyInvariant {
            name: "NoInlinePayoutWhenUntrusted".to_owned(),
            kind: CapabilityKind::Tool,
            target: QualifiedIdent::parse("banking::sepa_payout").unwrap(),
            forbidden_min_conf: None,
            forbidden_max_integ: Some(IntegrityLevel::Untrusted),
            unsafe_arg_condition: None,
        }];

        let report = verify_efa_program(&efa, &invariants);
        assert!(
            report.is_strictly_clean(),
            "Expected zero findings on reference policy, got: {:?}",
            report.findings
        );
        assert!(report.reachable_states_count >= 4);
    }

    #[test]
    fn test_pass1_detects_shadowed_rule_and_capability_typo() {
        // 1. Broad `deny` rule completely shadows a narrower `require_approval` rule:
        let shadowed_src = r#"
        policy ShadowTest {
          tool pay::send { allow_call }
          rule HardBlockOver50 {
            deny tool pay::send(amount)
              when amount > 50.00
          }
          ruleDeadAskOver100 {
            require_approval tool pay::send(amount)
              when amount > 100.00
          }
        }
        "#
        .replace("ruleDeadAskOver100", "rule DeadAskOver100");

        let rep1 = compile_and_verify(&shadowed_src, &[]);
        assert!(rep1.findings.iter().any(|f| matches!(
            &f.kind,
            FindingKind::ShadowedRule { rule_name, shadowed_by }
            if rule_name == "DeadAskOver100" && shadowed_by.contains(&"HardBlockOver50".to_owned())
        )));

        // 2. Typo in `deny` rule target (`mail::sned` instead of `mail::send`) under `default deny`:
        let typo_src = r#"
        policy TypoTest {
          default deny
          tool mail::send { allow_call }
          rule TypoRule {
            deny tool mail::sned(to)
              when not (email_domains(to) in ["miempresa.com"])
          }
        }
        "#;
        let rep2 = compile_and_verify(typo_src, &[]);
        assert!(rep2.findings.iter().any(|f| matches!(
            &f.kind,
            FindingKind::UnreachableRule { rule_name } if rule_name == "TypoRule"
        )));
    }

    #[test]
    fn test_pass2_detects_vacuous_capability_with_unauthorised_prerequisite() {
        // `banking::wire` requires `called_before(auth::mfa)`, but `auth::mfa` has NO `allow_call`!
        let vacuous_src = r#"
        policy VacuousTest {
          default deny
          tool banking::wire { allow_call }
          rule NeedMfa {
            deny tool banking::wire()
              when not called_before(auth::mfa)
          }
        }
        "#;
        let rep = compile_and_verify(vacuous_src, &[]);
        assert!(rep.findings.iter().any(|f| matches!(
            &f.kind,
            FindingKind::VacuousCapability { capability } if capability == "banking::wire"
        )));
    }

    #[test]
    fn test_pass3_synthesizes_concrete_multistep_pii_leak_trace_and_replays_on_efa() {
        // Exact scenario from Paper Section 6.2: `slack::post_webhook` forgets `clearance`!
        let leaky_src = r#"
        policy LeakyWebhookPolicy {
          default deny
          tool crm::get_customer {
            allow_call
            on_result {
              taint confidentiality = PII, integrity = INTERNAL
            }
          }
          tool slack::post_webhook {
            allow_call
          }
        }
        "#;
        let hir = compile_str_to_hir(leaky_src).unwrap();
        let efa = lower_hir_to_efa(&hir).unwrap();
        let rep = verify_efa_program(&efa, &[]);

        let leak = rep
            .findings
            .iter()
            .find_map(|f| match &f.kind {
                FindingKind::MultiStepLeak {
                    sink,
                    counterexample,
                } if sink == "slack::post_webhook" => Some(counterexample),
                _ => None,
            })
            .expect("Expected Pass 3 to synthesize a multi-step PII leak trace");

        assert_eq!(leak.len(), 2);

        // Differential Soundness Proof: Replay the synthesized witness trace on `EfaSessionState`
        // and verify every step actually executes inline (`Verdict::Allow`) and reaches PII!
        let mut sim_state = EfaSessionState::new(&efa);
        for (idx, step) in leak.iter().enumerate() {
            let seq = u64::try_from(idx + 1).unwrap();
            let before_env = ActionEnvelope {
                session_id: "replay".to_owned(),
                principal_id: "tester".to_owned(),
                sequence_no: seq,
                timestamp_ms: seq * 1_000,
                kind: step.kind,
                target: step.target.clone(),
                phase: EnvelopePhase::BeforeCall,
                payload: step.call_args.clone(),
                is_error: false,
                trusted_text: String::new(),
            };
            let out = evaluate_before_call(&efa, &mut sim_state, &before_env, &EmptyVaultLookup);
            assert_eq!(out.verdict, Verdict::Allow);

            if idx + 1 < leak.len() {
                let after_env = ActionEnvelope {
                    phase: EnvelopePhase::AfterCall,
                    payload: step.result_payload.clone(),
                    ..before_env
                };
                evaluate_after_call(
                    &efa,
                    &mut sim_state,
                    &after_env,
                    &out.receipt,
                    &EmptyVaultLookup,
                );
            }
        }
        assert_eq!(
            sim_state.ambient_label.confidentiality,
            ConfidentialityLevel::Pii
        );
    }

    proptest! {
        #[test]
        fn prop_differential_numeric_interval_solver_matches_efa_runtime(
            low in -500_i64..500_i64,
            high in -500_i64..500_i64,
        ) {
            let src = format!(
                "policy PropTest {{
                   tool t::op {{ allow_call }}
                   rule BlockOutside {{
                     deny tool t::op(x)
                       when x < {low} or x > {high}
                   }}
                 }}"
            );
            let hir = compile_str_to_hir(&src).unwrap();
            let efa = lower_hir_to_efa(&hir).unwrap();
            let rep = verify_efa_program(&efa, &[]);

            let is_vacuous = rep.findings.iter().any(|f| matches!(f.kind, FindingKind::VacuousCapability { .. }));
            // `t::op` is usable iff `low <= high`!
            prop_assert_eq!(is_vacuous, low > high);
        }
    }

    #[test]
    fn solver_synthesizes_positive_and_negative_witnesses_for_h1_h2_builtins() {
        // 1. Clean policy combining all four new H1/H2 builtins verifies with 0 findings:
        let clean = r#"
            policy H12Clean version "1.0" {
              default deny
              tool fs::read { allow_call }
              tool pg::query { allow_call }
              tool web::fetch { allow_call }
              rule FsGuard {
                deny tool fs::read(path)
                  when not path_within(path, "/workspace") or path_is_secret(path) or path_is_control_plane(path)
                  message "blocked"
              }
              rule SqlGuard {
                deny tool pg::query(sql)
                  when not sql_is_readonly(sql)
                  message "blocked"
              }
              rule WebGuard {
                deny tool web::fetch(url)
                  when url_scheme(url) != "https" or not url_is_public_host(url)
                  message "blocked"
              }
            }
        "#;
        let hir = compile_str_to_hir(clean).unwrap();
        let prog = lower_hir_to_efa(&hir).unwrap();
        let rep = verify_efa_program(&prog, &[]);
        assert!(
            rep.findings.is_empty(),
            "expected clean H1/H2 verification, got: {:?}",
            rep.findings
        );

        // 2. Contradictory SQL/SSRF/secret rules are caught as VacuousCapability / ShadowedRule:
        let vacuous_sql = r#"
            policy VacuousSql version "1.0" {
              default deny
              tool pg::query { allow_call }
              rule BlockReadOnly {
                deny tool pg::query(sql) when sql_is_readonly(sql) message "a"
              }
              rule BlockNonReadOnly {
                deny tool pg::query(sql) when not sql_is_readonly(sql) message "b"
              }
            }
        "#;
        let hir2 = compile_str_to_hir(vacuous_sql).unwrap();
        let prog2 = lower_hir_to_efa(&hir2).unwrap();
        let rep2 = verify_efa_program(&prog2, &[]);
        assert!(
            rep2.findings
                .iter()
                .any(|f| matches!(f.kind, FindingKind::VacuousCapability { .. })),
            "expected VacuousCapability on contradictory sql_is_readonly rules: {:?}",
            rep2.findings
        );
    }
}

//! Shadow mode: observe calls without blocking, then emit a least-privilege
//! draft that a fixed meta-policy will not let send PII or secrets off-box.
//! The draft is refused unless `verify_efa_program` is clean.

use limes_efa::lower_hir_to_efa;
use limes_hir::compile_str_to_hir;
use limes_types::CapabilityKind;
use limes_verify::verify_efa_program;

use crate::GatewayError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Observation {
    pub kind: CapabilityKind,
    pub target: String,
}

/// Renders a `.limes` draft from observed capabilities and verifies it.
///
/// # Errors
/// Returns [`GatewayError`] when the draft does not parse or static verification
/// reports any finding. Verification is never skipped.
pub(crate) fn render_shadow_draft(
    observed: &[Observation],
    allowed_mail_domains: &[String],
) -> Result<String, GatewayError> {
    let mut tools: Vec<String> = Vec::new();
    let mut resources: Vec<String> = Vec::new();
    let mut prompts: Vec<String> = Vec::new();
    let mut saw_mail = false;
    for obs in observed {
        if obs.target == "sampling::createMessage" {
            continue;
        }
        match obs.kind {
            CapabilityKind::Sampling => {}
            CapabilityKind::Tool => {
                if obs.target == "mail::send" {
                    saw_mail = true;
                }
                push_unique(&mut tools, &obs.target);
            }
            CapabilityKind::Resource => push_unique(&mut resources, &obs.target),
            CapabilityKind::Prompt => push_unique(&mut prompts, &obs.target),
        }
    }
    let mut src = String::from(
        "policy ShadowDraft version \"0.0.0-shadow\" {\n  default deny\n  pin_schemas true\n",
    );
    for tool in &tools {
        src.push_str("  tool ");
        src.push_str(tool);
        src.push_str(" {\n    allow_call\n  }\n");
    }
    for resource in &resources {
        src.push_str("  resource ");
        src.push_str(resource);
        src.push_str(" {\n    allow_call\n  }\n");
    }
    for prompt in &prompts {
        src.push_str("  prompt ");
        src.push_str(prompt);
        src.push_str(" {\n    allow_call\n  }\n");
    }
    if saw_mail {
        let domains = format_domain_list(allowed_mail_domains);
        src.push_str(
            "  rule MetaNoExternalPii {\n    \
             deny tool mail::send(to)\n      \
             when not (email_domains(to) in [",
        );
        src.push_str(&domains);
        src.push_str(
            "])\n      \
             message \"LIMES shadow meta-policy: external mail is forbidden.\"\n  }\n",
        );
    }
    src.push_str("}\n");
    let hir = compile_str_to_hir(&src).map_err(|err| GatewayError::Shadow(err.to_string()))?;
    let program = lower_hir_to_efa(&hir).map_err(|err| GatewayError::Shadow(err.to_string()))?;
    let report = verify_efa_program(&program, &[]);
    if !report.is_strictly_clean() {
        let mut text = String::from("shadow draft failed static verification:\n");
        for finding in &report.findings {
            text.push_str(&finding.to_string());
        }
        return Err(GatewayError::Shadow(text));
    }
    Ok(src)
}

fn push_unique(items: &mut Vec<String>, target: &str) {
    if !items.iter().any(|existing| existing == target) {
        items.push(target.to_owned());
    }
}

fn format_domain_list(allowed_mail_domains: &[String]) -> String {
    let mut clean: Vec<String> = Vec::new();
    for dom in allowed_mail_domains {
        let trimmed = dom.trim();
        if !trimmed.is_empty() && !clean.iter().any(|existing| existing == trimmed) {
            clean.push(trimmed.to_owned());
        }
    }
    if clean.is_empty() {
        clean.push("miempresa.com".to_owned());
    }
    let quoted: Vec<String> = clean
        .iter()
        .map(|dom| serde_json::to_string(dom).unwrap_or_else(|_| "\"miempresa.com\"".to_owned()))
        .collect();
    quoted.join(", ")
}

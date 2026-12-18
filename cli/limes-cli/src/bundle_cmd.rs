//! CLI commands and fail-closed loader for Ed25519-signed enterprise policy
//! bundles (`limes bundle keygen | sign | verify`, V2.1).

use std::fs;
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{SigningKey, VerifyingKey};
use limes_audit::SignedPolicyBundle;
use limes_codegen_wasm::compile_to_wasm;
use limes_efa::lower_hir_to_efa;
use limes_hir::compile_str_to_hir;
use limes_verify::verify_efa_program;

use crate::{flag_value, read_policy_source};

pub(crate) fn cmd_bundle(args: &[String]) -> ExitCode {
    match args.first().map(String::as_str) {
        Some("keygen") => cmd_bundle_keygen(args.get(1..).unwrap_or(&[])),
        Some("sign") => cmd_bundle_sign(args.get(1..).unwrap_or(&[])),
        Some("verify") => cmd_bundle_verify(args.get(1..).unwrap_or(&[])),
        _ => {
            eprintln!(
                "usage:\n  \
                 limes bundle keygen -o <org.key>\n  \
                 limes bundle sign <policy.limes|limes.toml> --key <org.key> [--lock limes.lock] [--expires-in <secs>] -o <bundle.limesb>\n  \
                 limes bundle verify <bundle.limesb> --org-pubkey <hex>"
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_bundle_keygen(args: &[String]) -> ExitCode {
    let Some(out) = flag_value(args, "-o").or_else(|| flag_value(args, "--output")) else {
        eprintln!("limes bundle keygen: missing -o <org.key>");
        return ExitCode::from(2);
    };
    let mut secret_bytes = [0_u8; 32];
    if let Err(err) = getrandom::getrandom(&mut secret_bytes) {
        eprintln!("limes bundle keygen: OS entropy unavailable: {err}");
        return ExitCode::from(1);
    }
    let key = SigningKey::from_bytes(&secret_bytes);
    let pub_hex = hex::encode(key.verifying_key().to_bytes());
    let priv_hex = hex::encode(secret_bytes);
    if let Err(err) = fs::write(&out, format!("{priv_hex}\n")) {
        eprintln!("limes bundle keygen: {err}");
        return ExitCode::from(1);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&out, fs::Permissions::from_mode(0o600));
    }
    println!("wrote {out}\norg_pubkey {pub_hex}");
    ExitCode::SUCCESS
}

fn cmd_bundle_sign(args: &[String]) -> ExitCode {
    let Some(policy_path) =
        positional_not_flag_val(args, &["--key", "--lock", "--expires-in", "-o", "--output"])
    else {
        eprintln!("limes bundle sign: missing <policy.limes|limes.toml>");
        return ExitCode::from(2);
    };
    let Some(key_path) = flag_value(args, "--key") else {
        eprintln!("limes bundle sign: missing --key <org.key>");
        return ExitCode::from(2);
    };
    let Some(out_path) = flag_value(args, "-o").or_else(|| flag_value(args, "--output")) else {
        eprintln!("limes bundle sign: missing -o <bundle.limesb>");
        return ExitCode::from(2);
    };
    let signing_key = match read_signing_key(&key_path) {
        Ok(key) => key,
        Err(err) => {
            eprintln!("limes bundle sign: {err}");
            return ExitCode::from(1);
        }
    };
    let source = match read_policy_source(&policy_path) {
        Ok(src) => src,
        Err(err) => {
            eprintln!("limes bundle sign: {err}");
            return ExitCode::from(1);
        }
    };
    let hir = match compile_str_to_hir(&source) {
        Ok(hir) => hir,
        Err(err) => {
            eprintln!("limes bundle sign: {err}");
            return ExitCode::from(1);
        }
    };
    let program = match lower_hir_to_efa(&hir) {
        Ok(prog) => prog,
        Err(err) => {
            eprintln!("limes bundle sign: {err}");
            return ExitCode::from(1);
        }
    };
    let report = verify_efa_program(&program, &[]);
    if !report.is_clean_of_errors() {
        for finding in &report.findings {
            eprint!("{finding}");
        }
        return ExitCode::from(1);
    }
    let wasm = match compile_to_wasm(&program) {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("limes bundle sign: {err}");
            return ExitCode::from(1);
        }
    };
    let lockfile_json = match flag_value(args, "--lock") {
        Some(path) => match fs::read_to_string(&path) {
            Ok(text) => Some(text),
            Err(err) => {
                eprintln!("limes bundle sign: cannot read lockfile {path}: {err}");
                return ExitCode::from(1);
            }
        },
        None => None,
    };
    let now_s = unix_now_s();
    let expires_at = match flag_value(args, "--expires-in") {
        Some(raw) => match raw.parse::<u64>() {
            Ok(secs) if secs > 0 => Some(now_s.saturating_add(secs)),
            _ => {
                eprintln!("limes bundle sign: --expires-in must be a positive integer");
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    let bundle = match SignedPolicyBundle::sign(
        source,
        &wasm,
        lockfile_json,
        now_s,
        expires_at,
        &signing_key,
    ) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("limes bundle sign: {err}");
            return ExitCode::from(1);
        }
    };
    let rendered = match serde_json::to_string_pretty(&bundle) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("limes bundle sign: {err}");
            return ExitCode::from(1);
        }
    };
    if let Err(err) = fs::write(&out_path, rendered) {
        eprintln!("limes bundle sign: {err}");
        return ExitCode::from(1);
    }
    println!(
        "signed bundle {out_path}\nwasm_sha256 {}\norg_pubkey {}",
        bundle.policy_wasm_sha256, bundle.signer_pubkey_hex
    );
    ExitCode::SUCCESS
}

fn cmd_bundle_verify(args: &[String]) -> ExitCode {
    let Some(bundle_path) = positional_not_flag_val(args, &["--org-pubkey"]) else {
        eprintln!("limes bundle verify: missing <bundle.limesb>");
        return ExitCode::from(2);
    };
    let Some(pubkey_hex) = flag_value(args, "--org-pubkey") else {
        eprintln!("limes bundle verify: missing --org-pubkey <hex>");
        return ExitCode::from(2);
    };
    match load_verified_bundle(&bundle_path, &pubkey_hex) {
        Ok((bundle, _)) => {
            println!(
                "bundle ok ({bundle_path})\nwasm_sha256 {}\nsigner {}",
                bundle.policy_wasm_sha256, bundle.signer_pubkey_hex
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("limes bundle verify: {err}");
            ExitCode::from(1)
        }
    }
}

/// Loads, cryptographically verifies (Ed25519 + expiry + signer identity),
/// recompiles, and checks the `policy.wasm` SHA-256 digest of a signed bundle.
pub(crate) fn load_verified_bundle(
    bundle_path: &str,
    org_pubkey_hex: &str,
) -> Result<(SignedPolicyBundle, Vec<u8>), String> {
    let vk = parse_verifying_key(org_pubkey_hex)?;
    let raw = fs::read_to_string(Path::new(bundle_path))
        .map_err(|err| format!("cannot read bundle '{bundle_path}': {err}"))?;
    let bundle: SignedPolicyBundle =
        serde_json::from_str(&raw).map_err(|err| format!("invalid bundle JSON: {err}"))?;
    let now_s = unix_now_s();
    bundle.verify(&vk, now_s).map_err(|err| err.to_string())?;
    let hir = compile_str_to_hir(&bundle.policy_source)
        .map_err(|err| format!("bundle policy HIR error: {err}"))?;
    let program =
        lower_hir_to_efa(&hir).map_err(|err| format!("bundle policy EFA error: {err}"))?;
    let wasm = compile_to_wasm(&program)
        .map_err(|err| format!("bundle policy WASM compile error: {err}"))?;
    bundle
        .verify_wasm_digest(&wasm)
        .map_err(|err| err.to_string())?;
    Ok((bundle, wasm))
}

fn read_signing_key(path: &str) -> Result<SigningKey, String> {
    let text =
        fs::read_to_string(path).map_err(|err| format!("cannot read key '{path}': {err}"))?;
    let bytes = hex::decode(text.trim())
        .map_err(|_| "signing key file must contain 64 hex characters (32 bytes)".to_owned())?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "signing key must decode to exactly 32 bytes".to_owned())?;
    Ok(SigningKey::from_bytes(&arr))
}

fn parse_verifying_key(pubkey_hex: &str) -> Result<VerifyingKey, String> {
    let bytes = hex::decode(pubkey_hex.trim())
        .map_err(|_| "--org-pubkey must be 64 hex characters (32 bytes)".to_owned())?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "--org-pubkey must decode to exactly 32 bytes".to_owned())?;
    VerifyingKey::from_bytes(&arr).map_err(|err| format!("invalid Ed25519 public key: {err}"))
}

fn unix_now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn positional_not_flag_val(args: &[String], value_flags: &[&str]) -> Option<String> {
    let mut skip = false;
    for arg in args {
        if skip {
            skip = false;
            continue;
        }
        if value_flags.iter().any(|f| arg == f) {
            skip = true;
            continue;
        }
        if arg.starts_with('-') {
            continue;
        }
        return Some(arg.clone());
    }
    None
}

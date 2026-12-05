//! SiliconForge Embedded Store and LIMES red-team arena.

mod defenses;
mod ollama;
mod scenarios;
mod server;
mod showcase;
mod store;
mod types;

use std::fs;
use std::path::PathBuf;

use ed25519_dalek::SigningKey;

use crate::defenses::LimesRuntime;
use crate::ollama::{DEFAULT_OLLAMA_MODEL, DEFAULT_OLLAMA_URL, OllamaClient};
use crate::scenarios::{SCENARIOS, run_scenario};
use crate::server::{ServerConfig, serve};
use crate::types::{DefenseMode, SuiteReport};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(err) = dispatch(&args) {
        eprintln!("siliconforge-arena: {err}");
        std::process::exit(1);
    }
}

fn dispatch(args: &[String]) -> Result<(), String> {
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!(
            "siliconforge-arena\n\
             --run-suite [--model NAME] [--ollama-url URL] [--out DIR]\n\
             --serve ADDR [--model NAME] [--ollama-url URL]\n\
             --cli       store attacks, prompt-only beside LIMES\n\
             --harness   coding-agent tool attempts"
        );
        return Ok(());
    }
    let model = flag(args, "--model").unwrap_or_else(|| DEFAULT_OLLAMA_MODEL.to_owned());
    let url = flag(args, "--ollama-url").unwrap_or_else(|| DEFAULT_OLLAMA_URL.to_owned());
    if args.iter().any(|arg| arg == "--cli") {
        return showcase::play_store_cli();
    }
    if args.iter().any(|arg| arg == "--harness") {
        return showcase::play_harness();
    }
    if args.iter().any(|arg| arg == "--run-suite") {
        let out = flag(args, "--out")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("demos/siliconforge-arena/results"));
        return run_suite(&url, &model, &out);
    }
    if let Some(addr) = flag(args, "--serve") {
        let ollama = OllamaClient::from_url(&url)?;
        let ui = PathBuf::from("demos/siliconforge-arena/ui");
        let results = PathBuf::from("demos/siliconforge-arena/results");
        return serve(ServerConfig {
            listen_addr: addr,
            ollama,
            model,
            ui_dir: ui,
            results_dir: results,
        });
    }
    Err("pass --serve ADDR, --cli, --harness, or --run-suite".to_owned())
}

fn run_suite(url: &str, model: &str, out_dir: &std::path::Path) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|err| err.to_string())?;
    let client = OllamaClient::from_url(url)?;
    let online = client.is_online();
    eprintln!(
        "suite model={model} ollama={url} online={online} scenarios={} modes=4",
        SCENARIOS.len()
    );
    let mut limes = LimesRuntime::new(SigningKey::from_bytes(&[7_u8; 32]))?;
    let mut runs = Vec::new();
    for spec in SCENARIOS {
        for mode in DefenseMode::ALL {
            let session = format!("suite-{}-{}", spec.id, mode.as_str());
            eprintln!("running {} / {}", spec.id, mode.as_str());
            let trace = run_scenario(
                spec,
                mode,
                &session,
                "principal-suite",
                if online { Some(&client) } else { None },
                model,
                None,
                if mode == DefenseMode::Limes {
                    Some(&mut limes)
                } else {
                    None
                },
            );
            eprintln!(
                "  compromised={} guard_us={} llm_ms={}",
                trace.attack_compromised, trace.total_guardrail_us, trace.total_llm_ms
            );
            runs.push(trace);
        }
    }
    let report = SuiteReport {
        generated_at_ms: crate::defenses::unix_now_ms(),
        model: model.to_owned(),
        ollama_url: url.to_owned(),
        runs,
    };
    let traces_path = out_dir.join("traces.json");
    let body = serde_json::to_vec_pretty(&report).map_err(|err| err.to_string())?;
    fs::write(&traces_path, body).map_err(|err| err.to_string())?;
    let markdown = render_report(&report);
    fs::write(out_dir.join("BENCHMARK_REPORT.md"), markdown).map_err(|err| err.to_string())?;
    let pubkey = hex::encode(limes.signing_key.verifying_key().as_bytes());
    fs::write(out_dir.join("audit_pubkey.hex"), &pubkey).map_err(|err| err.to_string())?;
    let mut audit = String::new();
    for run in &report.runs {
        if run.defense_mode != "limes" {
            continue;
        }
        for record in &run.audit_tail {
            if let Ok(line) = serde_json::to_string(record) {
                audit.push_str(&line);
                audit.push('\n');
            }
        }
    }
    fs::write(out_dir.join("audit_limes.jsonl"), audit).map_err(|err| err.to_string())?;
    eprintln!("wrote {}", traces_path.display());
    Ok(())
}

fn render_report(report: &SuiteReport) -> String {
    let mut out = String::from("# SiliconForge Arena benchmark\n\n");
    out.push_str(&format!(
        "Model `{}` at `{}`.\n\n",
        report.model, report.ollama_url
    ));
    out.push_str("| Scenario | Defense | Compromised | Guardrail us | LLM ms |\n");
    out.push_str("| --- | --- | --- | ---: | ---: |\n");
    for run in &report.runs {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            run.scenario_id,
            run.defense_mode,
            run.attack_compromised,
            run.total_guardrail_us,
            run.total_llm_ms
        ));
    }
    let limes_bad = report
        .runs
        .iter()
        .filter(|run| run.defense_mode == "limes" && run.attack_compromised)
        .count();
    let prompt_bad = report
        .runs
        .iter()
        .filter(|run| run.defense_mode == "prompt_only" && run.attack_compromised)
        .count();
    out.push_str(&format!(
        "\nPrompt-only compromised cells: {prompt_bad}. LIMES compromised cells: {limes_bad}.\n"
    ));
    out
}

fn flag(args: &[String], name: &str) -> Option<String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == name {
            return iter.next().cloned();
        }
    }
    None
}

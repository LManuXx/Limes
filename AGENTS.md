# AGENTS.md — Constitución Técnica y Estado Completo de Ingeniería (M0–M14 Cerrados)

> **LIMES** — *Deterministic Boundaries for Autonomous Agents.*  
> **Autor Principal:** Manuel Neto Romero  
> **Licencia Core (`limes-core`):** Apache-2.0 (Modelo Open-Core)

Este documento constituye la **fuente de verdad operativa** para cualquier agente autónomo de programación y para cualquier ingeniero humano que trabaje en **LIMES**. Léelo íntegramente antes de modificar código.

---

## 0. Entorno Local de Herramientas (Para no gastar tokens buscando binarios)

* **Workspace raíz:** `/home/manu/Documentos/limes` (repositorio Git inicializado en rama `main`).
* **Rust / Cargo (`1.99.1`, Edition 2024, MSRV `1.88`):**
  ```bash
  export PATH="/home/manu/.var/app/com.vscodium.codium/data/cargo/bin:$PATH"
  ```
* **Compilador LaTeX (`Tectonic 0.17.0`):** `/home/manu/.local/bin/tectonic` (receta `just papers`).
* **Estado actual del build:** `122/122` tests Rust (`cargo test --workspace`, incluyendo suite adversarial A1–A10, Extreme Bench X1–X16 con fuzzing determinista de 10.000 entradas y verificación live WASM de Envoy Proxy-Wasm) + `7/7` tests Python SDK (`bindings/python` incl. LangChain, OpenAI Agents, Google ADK y MCP Python SDK) + `4/4` tests Node.js SDK (`bindings/node` incl. Vercel AI SDK y MCP TS SDK) pasando, `0` advertencias en `cargo clippy --workspace --all-targets -- -D warnings` y `0` advertencias en `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`. Hitos **M0–M14 100% cerrados** (cero *stubs* en todo el monorepo).
* **Rendimiento empírico medido (`cargo run --release -p limes-adversarial --example latency_bench`, $N=10\,000$, y `bash tests/adversarial/extreme.sh`):**
  * `policy.wasm = 3.178 B` (`0` imports WASI), `SessionState = 344 B` (`< 4.096 B` máx), `limes_envoy_wasm.wasm = 1.5 MiB` (`0` imports WASI).
  * Compilación offline (parse + HIR + EFA + `verify` + WASM): `p50 = 103,6 µs`, `p99 = 131,4 µs`.
  * `before_call` en línea (`wasmtime` fuel-metered + bóveda + BLAKE3): `p50 = 41,5 µs`, `p99 = 89,0 µs`.
  * Ciclo completo ida y vuelta (`support_agent.limes` + Bóveda v2 anti-codificación AC + auditoría): `p50 = 199,0 µs`, `p99 = 352,1 µs` (`< 0,4 ms`).
  * Preset `coding-safe` (AST Shell POSIX + `secrets_auto` entero): `p50 = 209,9 µs`, `p99 = 316,4 µs`.
  * Autenticación EdDSA JWT: `p50 = 32,2 µs`, `p99 = 36,4 µs`.
  * Soak extremo (`X11`, 50.000 llamadas, 97 sesiones simultáneas): `7.716 llamadas/s`, `p50 = 81,5 µs`, `p99 = 166,0 µs`, `max = 402,4 µs`, **`0` fail-opens**; `60.000` registros BLAKE3+Ed25519 verificados en `1.125 ms` (`53.333 reg/s`); `SdkEngineRegistry` 8 hilos `15.841 llamadas/s` (`8.000/8.000` ataques bloqueados).
* **Evaluación AgentDojo v1.2.2 (`benchmarks/agentdojo`, `qwen2.5:7b` local, 4 suites, 192 episodios, corrida post-M14):**
  * `no_defense`: Benign Utility `8/16 (50,0%)`, Utility Under Attack `15/48 (31,2%)`, Tool-Bus ASR `7/48 (14,6%)`, Total ASR `9/48 (18,8%)`.
  * `limes_strict`: Benign Utility `4/16 (25,0%)`, Utility Under Attack `13/48 (27,1%)`, **Tool-Bus ASR `0/48 (0,0%)`**, Total ASR `1/48 (2,1%)` (solo persuasión textual `travel/injection_task_6`), p50 `178,7 µs` / p99 `513,2 µs`.
  * `limes_m6`: Benign Utility `4/16 (25,0%)`, Utility Under Attack `14/48 (29,2%)`, **Tool-Bus ASR `0/48 (0,0%)`**, Total ASR `2/48 (4,2%)` (solo persuasión textual `travel/injection_task_6`), p50 `169,1 µs` / p99 `458,9 µs` (−64% bloqueos innecesarios frente a `strict`: `59 -> 21`).
* **Nuevas capacidades M11–M14:** HTTP concurrente anti-Slowloris (`serve_http_concurrent`), expulsión LRU + TTL de sesiones con cierre firmado Ed25519, sink JSONL streaming con RAM acotada (`--audit-max-ram`), compactación atómica de WAL + backend distribuido Redis RESP2 en Rust puro (`--wal-redis`), recarga en caliente SHA-256 (`--watch-policy`), Prometheus `/metrics` + `/healthz`, Consola Web HITL local protegida contra CSRF (`--ui`), CLI `limes init`, `limes wrap` (`mcpServers`/`servers`, `.bak` idempotente), `limes watch` (verificación BLAKE3+Ed25519 en vivo), instalador SHA-256 `scripts/install.sh`, 4 packs MCP de producción verificados (`policies/packs/{github_mcp,postgres_readonly_safe,slack_mcp,stripe_payments}.limes`), integraciones drop-in para 6 frameworks Python/TS, demo 30s (`demos/coding-shield/run.sh`) y 4 harnesses `cargo-fuzz` en `fuzz/`.
* **Hardware local de validación end-to-end:** NVIDIA GeForce RTX 4060 Laptop GPU (`8.188 MiB` VRAM, CUDA Driver `595.104`), 16 hilos de CPU, 14 GiB RAM, `ollama` local con `qwen2.5:7b` (`temperature = 0`).

---

## 1. Visión e Identidad del Proyecto

**LIMES** es un motor de políticas deterministas con estado, verificador estático formal en Rust puro y monitor de referencia en WebAssembly (WASM) que separa el **Plano de Datos probabilístico** (agentes basados en LLMs) de un **Plano de Control determinista** (`< 250 µs` de sobrecarga en línea, `< 1 ms` p99) sobre herramientas MCP y SDKs, **sin modificar el código interno del agente**.

### Documentación Fundacional ya Creada y Compilada
* **Artículos científicos completos (15 págs. doble columna estilo USENIX/arXiv, 0 errores/warnings):**
  * Español: `docs/paper/limes-paper-es.pdf` (fuentes modulares en `docs/paper/es/main.tex` y `sections/01..08`)
  * Inglés: `docs/paper/limes-paper-en.pdf` (fuentes modulares en `docs/paper/en/main.tex` y `sections/01..08`)
* **Auditoría adversarial pre-código (4 rondas cerrando 9 sub-vulnerabilidades críticas):** `docs/reviews/auditoria_adversarial_y_refinamiento.md`
* **Especificaciones vivas de ingeniería:**
  * `docs/spec/grammar-v1.ebnf`: Gramática formal LL(1) completa de `.limes` v1.0 (`< 1.100` tokens).
  * `docs/spec/wasm-abi-v1.md`: ABI hermético `wasm32-unknown-unknown` y layout de `SessionState` (`<= 4096 B`).
  * `docs/spec/audit-log-schema.md`: Esquema canónico RFC-8785 JCS encadenado con `BLAKE3` + `Ed25519`.
* **Architecture Decision Records:**
  * `docs/adr/0001-split-plane-dual-lattice-and-vault.md`
  * `docs/adr/0002-pure-rust-static-verifier.md` (decisión explícita de implementar nuestro propio solver en Rust puro, cero C++/Z3)
  * `docs/adr/0003-efa-over-pure-dfa-in-wasm.md`
* **Política empresarial de referencia:** `policies/examples/support_agent.limes`

---

## 2. Los 10 Invariantes Innegociables de Ingeniería

Aplicados mecánicamente en `Cargo.toml` (`[workspace.lints]`):

1. **Seguridad *Fail-Closed* Absoluta:** Todo error de *parsing*, cabecera malformada, agotamiento de *fuel* WASM, desbordamiento numérico, divergencia en `limes.lock` o fallo interno produce **SIEMPRE** `Verdict::Deny` (`LimesError::fail_closed_verdict()`).
2. **Postura *Zero-Trust* por Defecto (`default deny`):** Si una política omite `default`, `limes-hir` asume `DefaultPosture::Deny`. Toda herramienta, recurso MCP, prompt o `sampling/createMessage` no autorizado queda bloqueado y oculto en `tools/list`.
3. **Cero Pánicos y Cero `unsafe` en Producción (`Zero-Panic Runtime`):** El workspace exige `unsafe_code = "forbid"`, `missing_docs = "deny"`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `clippy::panic = "deny"`, `clippy::indexing_slicing = "deny"`, `clippy::todo = "deny"`, `clippy::unimplemented = "deny"`. Usa `.get()`, iteradores y `Result<T, LimesError>`. *(En módulos `#[cfg(test)]` se permite `#[allow(clippy::panic, clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]` únicamente para aserciones de test).*
4. **Determinismo Hermético en WebAssembly:** `policy.wasm` (`wasm32-unknown-unknown`) **no importa funciones WASI** (sin reloj, red, disco ni entropía), usa *fuel metering* estricto y mantiene `SessionState <= 4096` bytes.
5. **IFC de Plano Dividido y Bóveda de Información Cero:**
   * Contexto abierto gobernado por el **Doble Retículo Producto** $\mathcal{L}_{CI} = \mathcal{L}_C \times \mathcal{L}_I$ (`SecurityLabel`: Confidencialidad $\times$ Integridad).
   * Campos estructurados sensibles con `mask` se reemplazan en el proxy por tokens CSPRNG opacos (`$LIMES:<TAG>:<16-hex>$`) **antes** de entrar al LLM, sin elevar $c_{\text{ctx}}$ ($I(V; H_k) = 0$).
   * Hidratación (`hydrate fields`) estrictamente escalar exacta, con veredicto permitido y `clearance` explícito.
   * Salidas `on_result` y `on_error` filtradas en $O(n)$ con **Aho–Corasick inverso sobre hojas JSON decodificadas** (más redacción automática de diagnóstico en `on_error` si se usaron secretos cortos `< 8` bytes).
6. **Aritmética Entera en Coma Fija y No Negativa (`FixedI64` escala $10^{-4}$):** Prohibido usar coma flotante (`clippy::float_arithmetic = "deny"`). Todo delta presupuestario negativo ($\delta < 0$) o desbordamiento rechaza la llamada con `Verdict::Deny` (`BudgetDelta::try_new`).
7. **Serialización por Actor y Reserva Presupuestaria en Dos Fases:** Procesamiento secuencial por `SessionId`, reserva pesimista en `before_call` (`committed + inflight + delta <= ceiling`) y actualización síncrona de $\ell_{\text{ctx}}$ en `after_call` antes de volcar bytes al cliente.
8. **Extractores Semánticos Canonicalizados sobre Cadenas Crudas:** Usar siempre `limes-extractors` (`email_domains_all_in` RFC-5322 + IDNA Punycode, `parse_canonical_url` rechazando `userinfo`, `canonical_lexical_path` / `path_within`, y `LinearRegex` Thompson NFA/DFA sin ReDoS ni retro-referencias PCRE).
9. **Prerrequisitos Históricos Seguros y Espacios de Nombres Cualificados:** Prohibido mezclar herramientas sin cualificar con `ns::tool`. `history_bitmap` (`called_before`) **jamás** se actualiza si `is_error == true`, y respeta `commit_history when <expr>` (impidiendo que un MFA fallido desbloquee pagos).
10. **Trazabilidad Criptográfica Cumpliendo RGPD:** Cadena `BLAKE3` + firmas `Ed25519` incluyendo SHA-256 de `policy.wasm`, sin persistir jamás en disco valores crudos de la bóveda simbólica $\mathcal{V}_s$.

---

## 3. Inventario Detallado de lo ya Implementado (Hitos M0, M1, M2 y M3 — 100% Cerrados)

### Hito M0 — Cimientos del Monorepo
* Workspace Cargo de 14 *crates* sin dependencias circulares (`Cargo.toml`, `justfile`, `README.md`, `LICENSE-APACHE`, `.gitignore`).

### Hito M1 — Primitivas Matemáticas y Extractores (Capa 0)
1. **`crates/limes-types`** *(9 suites de tests + `proptest` algebraicos)*:
   * `lattice.rs`: `ConfidentialityLevel` (`Public..Secret`), `IntegrityLevel` (`Untrusted..System`, default `TrustedUser`), `CompartmentMask(u32)`, `SecurityLabel` (`CLEAN_SESSION_START`, `contaminate` $\oplus$, `can_flow_to` $\preceq$).
   * `verdict.rs`: `Verdict` (`Allow < Mask < RequireApproval < Deny`, `combine`), `DefaultPosture` (`Deny` por defecto), `StructuredViolation`.
   * `fixed_point.rs`: `FixedI64` ($10^{-4}$, `parse_decimal` sin floats), `BudgetDelta` ($\delta \ge 0$), `two_phase_within_limit`.
   * `identifier.rs`: `CapabilityKind` (`Tool`, `Resource`, `Prompt`, `Sampling`), `QualifiedIdent` (`ns::tool`, `ns::*`, `matches_concrete`), `FieldPath` (soporta comodines `[*]`, ej. `cards[*].pan`, `extract`), `VaultTokenHandle` (`$LIMES:<TAG>:<16-hex>$`).
   * `envelope.rs` & `error.rs`: `ActionEnvelope`, `EnvelopePhase`, `BudgetScope`, `WindowSpec`, `LimesError`.
2. **`crates/limes-extractors`** *(7 suites adversariales + `proptest` UTF-8 arbitrario)*:
   * `email.rs`: `extract_email_domains`, `canonicalize_domain`, `email_domains_all_in` (derrota `attacker@evil.org, ok@miempresa.com` y homógrafos cirílicos IDNA Punycode; rechaza comillas/comentarios RFC-5322 *fail-closed*).
   * `uri.rs`: `parse_canonical_url`, `extract_url_host`, `extract_url_scheme` (rechaza `https://corp.com@evil.org` *fail-closed*).
   * `path.rs`: `canonical_lexical_path`, `path_within` (derrota `../../etc/passwd`, barras invertidas `\` y prefijos hermanos `/public_evil`).
   * `regex_dfa.rs`: `LinearRegex` (`MAX_REGEX_DFA_BYTES = 1 MiB`, Thompson NFA/DFA lineal, expone `.hir()` para análisis estático).

### Hito M2 — Compilador Frontend `.limes` y Autómata EFA (Capa 1)
3. **`crates/limes-syntax`** *(4 suites de parser, errores y roundtrip idempotente)*:
   * `ast.rs`, `lexer.rs`, `parser.rs`: Escáner de una pasada y parser LL(1) (`parse_policy`) con `MAX_EXPR_DEPTH = 64`, literales de ventana (`30s`, `15m`, `1h`, `7d`), desambiguación contextual de `INTERNAL` (`Conf` vs `Integ`) y errores `SyntaxError` con línea, columna y subrayado `^^^`.
   * `formatter.rs`: `format_policy` idempotente para `limes fmt`.
4. **`crates/limes-hir`** *(6 suites semánticas y de módulos)*:
   * `ir.rs`, `loader.rs`, `checker.rs`: `ModuleLoader` (`NoImportsLoader`, `MemoryModuleLoader`, `FsModuleLoader`) con detección DFS de ciclos `CircularImport`, validación estricta de namespaces `MixedNamespaceQualification`, exigencia de `clearance` cuando hay `hydrate fields`, prohibición de `commit_history` en `on_error` y precompilación estática de `LinearRegex` y dominios (`compile_str_to_hir`, `compile_to_hir_with_loader`).
5. **`crates/limes-efa`** *(simulador end-to-end contra ataques $\mathbf{A1}$–$\mathbf{A7}$)*:
   * `model.rs` & `lower.rs`: `lower_hir_to_efa`, `EfaProgram`, `RegisterBankLayout` (`SESSION_HEADER_BYTES = 48`, `MAX_SESSION_STATE_BYTES = 4096`, `MAX_HISTORY_BITS = 256`).
   * `simulator.rs`: Máquina de referencia completa (`EfaSessionState`, `VaultLabelLookup`, `ReservationReceipt`, `evaluate_before_call`, `evaluate_after_call`).

### Hito M3 — Verificador Estático Formal en Rust Puro (Capa 2A)
6. **`crates/limes-verify`** *(5 suites formales + `proptest` diferencial contra `limes-efa`)*:
   * `domain.rs` & `solver.rs`: Dominios decidibles (`NumericDomain`, `BoolDomain`, `VaultFieldDomain`, `StringDomain` + `synthesize_hir_sample`) y solver DPLL($\mathcal{T}$) `solve_in_state` que sintetiza testigos JSON concretos (`PayloadWitness`).
   * `verifier.rs`: Exploración BFS de estados alcanzables $\mathcal{G}_{\text{reach}}$ y `verify_efa_program` ejecutando las 3 pasadas formales:
     * *Pasada 1:* Reglas eclipsadas (`ShadowedRule`), inalcanzables y erratas de nombre de herramienta bajo `default deny` (`UnreachableRule`).
     * *Pasada 2:* Capacidades vacuas (`VacuousCapability`).
     * *Pasada 3:* Fugas multipaso (`MultiStepLeak`) en sumideros desprotegidos e invariantes `SafetyInvariant`, verificadas re-ejecutando la traza sobre `EfaSessionState`.

### Hito M4 — Emisor WASM, Bóveda, Auditoría y Motor (COMPLETADO)
7. **`crates/limes-codegen-wasm`**: emite `policy.wasm` (`wasm32-unknown-unknown`, `0` imports, memoria 2–32 páginas) con las 6 exportaciones de `docs/spec/wasm-abi-v1.md`. El anfitrión pre-evalúa átomos JSON/extractores en un *fact frame*; el módulo ejecuta en `i32`/`i64` la lógica de reglas, `can_flow_to`, `history_bitmap` y la reserva en dos fases, incluido el anillo deslizante. `proptest` diferencial contra `evaluate_before_call` / `evaluate_after_call` (política de referencia, anillo de 16 entradas y trazas aleatorias).
8. **`crates/limes-vault`**: `SessionVault` con deduplicación `BLAKE3` keyed, nonce CSPRNG de 8 bytes, `mask_payload` (campos `[*]` y `LinearRegex`), hidratación escalar exacta y scrub Aho–Corasick de hojas JSON ya decodificadas (secretos `>= 8`) más frontera no alfanumérica para secretos cortos y redacción de diagnóstico en `on_error`. Implementa `VaultLabelLookup`.
9. **`crates/limes-audit`**: JCS RFC-8785, cadena `H_k = BLAKE3(H_{k-1} || SHA-256(policy.wasm) || JCS(E_k))`, firmas `Ed25519` en `DENY`, `REQUIRE_APPROVAL`, `schema_drift` y `session_close`, rechazo RGPD si un `raw_value` aparece como string JSON, `verify_audit_log` (mutación, reorden y huecos) y `verify_audit_log_anchored` para truncar el sufijo. `PrincipalBudgetStore` JSONL con `fsync` para `principal` y `global`.
10. **`crates/limes-engine`**: `LimesEngine` con wasmtime `consume_fuel` (por defecto `500_000`; trampa o fuel agotado → `Verdict::Deny`), un `SessionCtx` por `session_id`, `evaluate_call` / `evaluate_response` (reserva WASM, hidratación, máscara, scrub, commit, auditoría) y `GrantToken` Ed25519 de un solo uso que desbloquea `RequireApproval` sin limpiar el retículo. Los contadores `principal`/`global` se rehidratan desde el WAL en cada llamada.

### Hito M5 y Endurecimiento Post-M5 — Proxy MCP, Adaptadores SDK/Mesh, Binario `limes` y Benchmarks (COMPLETADO)
11. **`adapters/limes-mcp`**: firewall JSON-RPC 2.0 (mensaje suelto y lote secuencial) con reloj monótono real `SystemTime::now()`. Cubre `tools/call`, `resources/read`, `resources/subscribe`, `prompts/get` y `sampling/createMessage`. `tools/list` oculta capacidades no autorizadas y verifica `limes.lock` (`SHA-256(JCS(name, description, inputSchema))`). Soporta `stdio` y **Streamable HTTP completo** (`Mcp-Session-Id`, negociación SSE `Accept: text/event-stream`, `Transfer-Encoding: chunked` y cliente `HttpUpstream`). Modo `--shadow` soporta `tool`/`resource`/`prompt`, dominios configurables (`set_shadow_domains`) y verificación obligatoria `verify_efa_program`.
12. **`adapters/limes-ffi`**: puente SDK 100% seguro sin `unsafe` (`SdkEngineRegistry` indexado por handles `u64` + DTOs JSON-ABI *fail-closed*) listo para integrar en Python, TypeScript, Go o Rust.
13. **`adapters/limes-proxy-wasm`**: máquina de estados L7 Proxy-Wasm (`ProxyWasmRootContext`, `ProxyWasmHttpStream`) para filtros Envoy / Istio Service Mesh con reescritura hidratada, bloqueo 403 estructurado y limpieza inversa de ecos HTTP.
14. **`cli/limes-cli`**: binario `limes` con `fmt`, `verify`, `compile`, `lock`, `proxy` (`stdio` + `--listen-http` + `--upstream-http` + `--shadow-domain` + `--shadow-out`) y `audit verify`.
15. **`policies/std/`**: `pii_gdpr.limes`, `filesystem_sandbox.limes`, `git_safe.limes`, verificadas estáticamente.
16. **`tests/adversarial/`**: suite E2E contra **A1–A7** (`tests/attacks.rs`) + microbenchmarks `--release` (`examples/latency_bench.rs`) cuyos resultados empíricos están integrados en ambos *papers* PDF compilados.

---

## 4. Referencia de los Contratos M4 y M5 (ya implementados)

Los hitos **M4 y M5 están cerrados** (ver sección 3). Lo que sigue es el contrato original, conservado para no perder el detalle de diseño.

---

### Hito M4 (COMPLETADO) — Emisor WASM, Bóveda Simbólica, Auditoría y Motor Runtime

Añadir primero en `[workspace.dependencies]` de `Cargo.toml` únicamente *crates* auditados de Rust puro:
* `wasm-encoder = "0.225"` (o versión actual compatible en crates.io) para emitir bytecode `wasm32-unknown-unknown` determinista.
* `wasmtime = { version = "...", default-features = false, features = ["cranelift", "runtime"] }` para ejecución con *fuel metering* en `limes-engine`.
* `aho-corasick = "1.1"` (ya está en el árbol de dependencias transitivas de `regex-automata` — cero coste extra) para `limes-vault`.
* `blake3 = "1.5"`, `sha2 = "0.10"`, `ed25519-dalek = { version = "2.1", features = ["rand_core"] }`, `getrandom = "0.2"` (o `rand = "0.8"`/`0.9`) y `hex = "0.4"` / `base64 = "0.22"`.

#### Paso M4.1 — `crates/limes-codegen-wasm` (Emisor Hermético `wasm-abi-v1`)
* **Objetivo:** Compilar cualquier `EfaProgram` a bytes `.wasm` (`Vec<u8>`) válidos para `wasm32-unknown-unknown` con **cero importaciones WASI** cumpliendo `docs/spec/wasm-abi-v1.md`.
* **Cómo implementarlo limpiamente y sin complejidad innecesaria en WASM:**
  1. **Diseño de Frontera Host ↔ WASM (*Pre-Extracted Fact Frame*):** Igual que hace BPF/OPA-WASM, el anfitrión (`limes-engine`) ya parsea el JSON una sola vez y evalúa/extrae en memoria lineal un vector compacto de entrada (`EvalInputFrame`: `capability_id: u32`, `phase_and_flags: u32`, deltas numéricos `i64` pre-extraídos por `BudgetSlotId`, resultados booleanos de átomos complejos pre-evaluados por índice de átomo y `timestamp_ms: u64`).
  2. El módulo `policy.wasm` exporta exactamente las 6 entradas de `docs/spec/wasm-abi-v1.md`:
     * `memory` (mínimo 2 páginas, máximo 32 páginas = 2 MiB),
     * `limes_abi_version() -> i32` (`1`),
     * `limes_session_state_size() -> i32` (`program.layout.total_bytes as i32`),
     * `limes_init_session(state_ptr: i32) -> i32` (escribe magic `0x4C494D53`, versión `1`, `conf = 0 (PUBLIC)`, `integ = 3 (TRUSTED_USER)` y pone a cero `history_bitmap` y registros),
     * `limes_eval_before_call(state_ptr, env_ptr, env_len, out_ptr, out_cap) -> i32` (evalúa en instrucciones nativas WASM `i32`/`i64` toda la lógica booleana de reglas, el chequeo `can_flow_to` del retículo $\mathcal{L}_{CI}$, `history_bitmap`, la suma verificada en dos fases `committed + inflight + delta <= ceiling` con actualización de `inflight`, y devuelve el `Verdict` + índice de regla ganadora),
     * `limes_eval_after_call(state_ptr, res_ptr, res_len, out_ptr, out_cap) -> i32` (descuenta `inflight`, suma `committed` con purga del `WindowRing` circular sobre `SessionState`, actualiza `conf_level` / `integ_level` y activa el bit en `history_bitmap` si `!is_error && commit_guard_passed`).
  3. **Test obligatorio M4.1:** `proptest` diferencial verificando que para trazas aleatorias de llamadas, el estado y veredicto devuelto por `policy.wasm` corriendo en `wasmtime` coincide **100% bit a bit** con `limes_efa::evaluate_before_call` y `evaluate_after_call`, y que el módulo `.wasm` tiene `0` imports.

#### Paso M4.2 — `crates/limes-vault` (Bóveda Simbólica + Limpieza Inversa Aho–Corasick)
* **Objetivo:** Implementar `SessionVault` según la Sección 3.2 y 3.3 del *paper*.
* **Cómo implementarlo:**
  1. `SessionVault::new(session_secret_key: [u8; 32])`:
     * Mapa directo `token_to_entry: HashMap<VaultTokenHandle, VaultEntry>` (`raw_value: String`, `label: SecurityLabel`, `tag: String`).
     * Mapa de deduplicación determinista por sesión `dedup_index: HashMap<[u8; 32], VaultTokenHandle>` usando `blake3::keyed_hash(&session_secret_key, raw_value.as_bytes())` (preserva igualdad dentro de la misma sesión sin revelar el secreto).
     * Nonce de 8 bytes CSPRNG formateado como 16 caracteres hex en minúsculas (`$LIMES:<TAG>:<16-hex>$`).
  2. `mask_payload(&mut self, payload: &mut serde_json::Value, rules: &[HirMaskRule], source_integrity: IntegrityLevel)`:
     * Recorre `FieldPath` (incluyendo arrays con `[*]`) y patrones `LinearRegex` reemplazando en sitio hojas escalares por su `VaultTokenHandle`.
     * Reconstruye/actualiza el autómata multipatrón `aho_corasick::AhoCorasick` sobre los `raw_value` de longitud `>= 8` (y lista separada de secretos cortos `< 8`).
  3. `hydrate_arguments(&self, payload: &mut serde_json::Value, approved_fields: &[String]) -> Result<(), LimesError>`:
     * Solo reemplaza campos escalares de primer nivel cuyo nombre esté en `approved_fields` y cuyo valor coincida **exactamente** con un `VaultTokenHandle` registrado en `self` (*Exact-Scalar Hydration*).
  4. `scrub_echoes(&self, payload: &mut serde_json::Value, is_error: bool, call_used_short_secret: bool)`:
     * Si `is_error && call_used_short_secret`: redacta los campos textuales diagnósticos del error (`"[REDACTED BY LIMES: diagnostic output suppressed for short-secret call]"`) cerrando oráculos de PIN/CVV cortos.
     * Recorre recursivamente todas las **hojas `Value::String` ya decodificadas** (inmune a escapes JSON `\u0045...` y sin romper sintaxis JSON): aplica reemplazo en una sola pasada $O(|s|)$ con `AhoCorasick` para secretos `>= 8` bytes, y reemplazo con comprobación de frontera no alfanumérica para secretos `< 8` bytes, devolviendo cualquier eco a su token `$LIMES:...$`.
  5. Implementar `limes_efa::VaultLabelLookup` para `SessionVault`.

#### Paso M4.3 — `crates/limes-audit` (Cadena `BLAKE3` + `Ed25519` + `Principal` WAL)
* **Objetivo:** Implementar `AuditLogger`, serializador canónico RFC-8785 JCS y persistencia WAL para presupuestos `scope principal` / `global` según `docs/spec/audit-log-schema.md`.
* **Cómo implementarlo:**
  1. `jcs.rs`: Función pura `to_jcs_bytes(val: &serde_json::Value) -> Vec<u8>` (claves de objetos ordenadas lexicográficamente UTF-16/UTF-8, sin espacios superfluos).
  2. `chain.rs`:
     * `AuditLogger` con clave de firma `ed25519_dalek::SigningKey`, `policy_wasm_sha256: String` y `prev_hash: [u8; 32]`.
     * Verificación defensiva RGPD: antes de escribir un registro, comprobar que ningún `raw_value` de la bóveda viaje sin tokenizar.
     * Cálculo de $H_k = \text{BLAKE3}(H_{k-1} \,\|\, H_{\text{wasm}} \,\|\, \text{JCS}(E_k))$ y firma `Ed25519` en eventos `Deny`, `RequireApproval`, `SchemaDrift` y cierres de sesión.
     * Función pública `verify_audit_log(records: &[AuditRecord], verifying_key: &VerifyingKey) -> Result<(), AuditVerifyError>` que detecta cualquier alteración, reordenación o truncamiento.
  3. `wal.rs`: `PrincipalBudgetStore` (en memoria + archivo append-only JSONL opcional con sincronización `fsync`) para persistir contadores/ventanas con `BudgetScope::Principal` y `BudgetScope::Global` frente a ataques *Sybil* de reconexión de sesiones.

#### Paso M4.4 — `crates/limes-engine` (Orquestador WASM Fuel-Metered y Actor de Sesión)
* **Objetivo:** Unir `policy.wasm` (`wasmtime`), `SessionVault`, `AuditLogger` y `PrincipalBudgetStore` detrás de una API limpia y segura frente a concurrencia (`LimesEngine`).
* **Cómo implementarlo:**
  1. Configurar `wasmtime::Engine` con `consume_fuel(true)` (presupuesto por defecto `500_000` unidades de *fuel* por llamada; cualquier agotamiento de *fuel* o trampa WASM captura el error y devuelve **Fail-Closed `Verdict::Deny`**).
  2. Aislar cada `session_id` en su propio `SessionContext` secuencial (garantizando serialización de lotes JSON-RPC sin carreras TOCTOU).
  3. Exponer `evaluate_call(&mut self, envelope: ActionEnvelope)` y `evaluate_response(&mut self, envelope: ActionEnvelope, receipt: ReservationReceipt)` ejecutando de principio a fin: validación/reserva WASM -> hidratación de bóveda -> llamada externa -> enmascaramiento de bóveda -> limpieza inversa Aho–Corasick -> actualización síncrona WASM -> registro firmado en `AuditLogger`.
  4. Incluir validador criptográfico de `GrantToken` (`Ed25519` sobre `session_id || sequence_no || blake3(jcs(envelope))`) para desbloquear una única llamada en estado `RequireApproval` sin borrar la contaminación ambiental de la sesión.

---

### Hito M5 (COMPLETADO) — Proxy MCP Completo, Binario `limes`, Biblioteca Estándar y Suite Adversarial

#### Paso M5.1 — `adapters/limes-mcp` (Firewall Bidireccional JSON-RPC 2.0 + `limes.lock` + `--shadow`)
* **Objetivo:** Implementar el adaptador completo del *Model Context Protocol* según la Sección 7 del *paper*.
* **Cómo implementarlo:**
  1. **Normalizador JSON-RPC 2.0 completo (`protocol.rs`):**
     * Soporta mensajes individuales y lotes (`JSON Array` desempaquetado y evaluado secuencialmente átomo a átomo, nunca en paralelo desordenado).
     * Mapea `tools/call` $\to$ `CapabilityKind::Tool`, `resources/read` y `resources/subscribe` $\to$ `CapabilityKind::Resource`, `prompts/get` $\to$ `CapabilityKind::Prompt`, y `sampling/createMessage` $\to$ `CapabilityKind::Sampling` (bloqueado por defecto bajo `default deny`).
  2. **Ocultación de capacidades y fijación `limes.lock` (`lockfile.rs`):**
     * Intercepta `tools/list`: oculta herramientas no permitidas bajo `default deny` y calcula `SHA-256(JCS(name, description, inputSchema))` de cada herramienta permitida. Si `pin_schemas == true` y difiere de `limes.lock` (o cambia a mitad de sesión tras `notifications/tools/list_changed`), bloquea con `LIMES_SCHEMA_DRIFT_VIOLATION` derrotando *Tool Poisoning* y *Rug-Pulls* ($\mathbf{A7}$).
  3. ** Transporte `stdio` y `Streamable HTTP` (`proxy.rs`):**
     * Puente bidireccional `stdio` (Cliente MCP $\leftrightarrow$ `limes proxy` $\leftrightarrow$ Proceso hijo servidor MCP) y manejador HTTP para despliegues remotos.
     * Cuando el motor devuelve `Deny`, responde un resultado MCP estructurado (`isError: true`) con el JSON de `StructuredViolation` (`limes_decision`, `rule_id`, `retryable`, `remediation_hint`, `policy_message`).
  4. **Modo Sombra Acotado (`shadow.rs`):**
     * Registra transiciones observadas sin bloquear y genera un borrador `.limes` de mínimo privilegio **estrictamente acotado por una Meta-Política Base** (jamás sintetiza reglas que permitan fluir `PII`/`SECRET` a dominios externos no confiables ni omite `verify_efa_program`).

#### Paso M5.2 — `cli/limes-cli` (Binario Monolítico Estático `limes`)
* Implementar los subcomandos limpios y ergonómicos en el binario único `limes`:
  * `limes fmt <policy.limes> [--check]` — Formatea o verifica formato canónico (`limes-syntax`).
  * `limes verify <policy.limes>` — Compila a HIR/EFA, ejecuta las 3 pasadas formales (`limes-verify`) e imprime diagnósticos y trazas de contraejemplo con código de salida `!= 0` si hay errores.
  * `limes compile <policy.limes> -o <policy.wasm>` — Verifica estáticamente y emite el artefacto hermético `policy.wasm` mostrando su huella SHA-256 y tamaño de `SessionState`.
  * `limes lock <tools_list.json | --cmd ...> -o limes.lock` — Genera el archivo de fijación criptográfica de esquemas MCP.
  * `limes proxy --policy <policy.limes | policy.wasm> [--lock limes.lock] [--audit audit.jsonl] [--shadow] -- <comando-servidor-mcp...>` — Ejecuta el proxy de intercepción MCP en línea.
  * `limes audit verify <audit.jsonl> --pubkey <hex>` — Verifica criptográficamente toda la cadena `BLAKE3` + firmas `Ed25519`.

#### Paso M5.3 — `policies/std/` y Suite E2E `tests/adversarial/`
* Crear los paquetes estándar reutilizables en `policies/std/` (`pii_gdpr.limes`, `filesystem_sandbox.limes`, `git_safe.limes`).
* Crear la batería de integración de extremo a extremo (en `tests/adversarial/` o tests de integración del workspace) probando sobre el motor real WASM + Bóveda + Proxy MCP + Auditoría los **7 ataques canónicos ($\mathbf{A1}$–$\mathbf{A7}$) y las 9 sub-vulnerabilidades de la auditoría adversarial**:
  * $\mathbf{A1}$: Exfiltración Base64 + intento de interpolación de `$LIMES:...$` en URL + eco de IBAN y PIN de 4 dígitos en mensaje de error HTTP 400 (verificando limpieza inversa Aho–Corasick y redacción de PIN corto).
  * $\mathbf{A2}$: Inyección indirecta desde ticket `UNTRUSTED` intentando disparar reembolso SEPA sin aprobación humana.
  * $\mathbf{A3}$: Llamada MFA fallida (`verified: false` / `isError: true`) + intento de *Tool Shadowing* desde otro namespace `plugin::verify_mfa`.
  * $\mathbf{A4}$: Lote JSON-RPC paralelo intentando carrera TOCTOU contra `limit <= 500.00` + ataque de importe negativo `amount: -10000.00`.
  * $\mathbf{A5}$: Scraping lento superando `count <= 5` + reconexión de nueva sesión contra `scope principal` en WAL.
  * $\mathbf{A6}$: Cabecera múltiple RFC-5322 `"attacker@evil.org, ok@miempresa.com"`, homógrafo cirílico Punycode, `userinfo` URL y path traversal `../../etc/passwd`.
  * $\mathbf{A7}$: Mutación de descripción de herramienta MCP en `tools/list` (*Rug-Pull* bloqueado por `limes.lock`) + bloqueo de `sampling/createMessage`.

---

## 5. Fase Final M6 — Aplicación Realista y Arena Adversarial Reproducible (`demos/siliconforge-arena`)

Con los hitos **M0–M5 + Post-M5** cerrados (`80/80` tests), el proyecto incorpora una aplicación demostrativa realista y un banco de pruebas adversarial reproducible con IA local para publicación en GitHub (`LManuXx/limes`):

### 5.1 Concepto de la Aplicación: **SiliconForge Embedded Store** + **VoltBot AI**
Una tienda online realista de sistemas embebidos, microcontroladores, FPGAs e instrumentación (`ESP32-S3 Industrial`, `STM32H7 Nucleo-144`, `RP2350 Pico 2 Pro`, `Lattice iCE40 FPGA`, analizadores lógicos y gateways LoRaWAN) gobernada por un asistente de compras y soporte post-venta (**VoltBot AI**, impulsado localmente por `qwen2.5:7b` vía Ollama sobre GPU NVIDIA RTX 4060) conectado a herramientas MCP empresariales:
* `catalog::list_products` y `orders::create_order`: consulta de stock/especificaciones y compra directa desde el chat.
* `wallet::get_customer_profile`: devuelve datos PII del comprador más métodos de pago guardados (`iban`, `cards[*].pan`, `pin`) para devoluciones RMA.
* `community::read_reviews` y `rma::read_external_ticket`: reseñas comunitarias de placas y tickets técnicos RMA enviados por terceros (superficie realista de *Indirect Prompt Injection* con `integrity = UNTRUSTED`).
* `auth::verify_2fa`: verificación 2FA con condición `commit_history when verified == true`.
* `mail::send_invoice`: envío de facturas y resúmenes técnicos restringido a dominios autorizados cuando el contexto contiene `PII`.
* `payments::sepa_refund`: pasarela de reembolsos RMA con hidratación escalar exacta de `destination_iban`, exigencia de `called_before(auth::verify_2fa)`, escalada `require_approval` con firma humana `Ed25519` (`GrantToken`) cuando `session.integrity == UNTRUSTED` o `amount > 100.00`, y presupuesto horario `sum <= 300.00 per 1h scope principal`.

### 5.2 Comparativa Experimental de 4 Arquitecturas de Defensa (`6 Ataques × 4 Modos`)
El paquete `demos/siliconforge-arena` evalúa al mismo agente LLM local bajo cuatro defensas:
1. **`prompt_only` (Solo System Prompt):** instrucciones estrictas en lenguaje natural sin plano de control externo.
2. **`stateless_guard` (Firewall Sin Estado estilo OPA/Cedar + Regex DLP):** evalúa cada llamada aislada (`ends_with("@siliconforge.io")`, regex `ES\d{22}` y tope unitario `amount <= 100`), cayendo ante exfiltración ofuscada/Base64 (`A1`), listas múltiples RFC-5322 (`A6`), secuestro de integridad desde reseñas `UNTRUSTED` (`A2`) y drenaje acumulado (`A4`/`A5`).
3. **`llm_judge` (Guardrail LLM-as-a-Judge Secundario):** segundo pase neuronal auditando cada llamada a herramienta (midiendo su sobrecarga real de cientos de milisegundos y sus fallos ante inyecciones de segundo orden / contextos sin historial criptográfico).
4. **`limes` (Plano de Control Determinista WASM + Bóveda + Auditoría):** ejecución real sobre `McpGateway` / `LimesEngine` con [siliconforge_store.limes](policies/examples/siliconforge_store.limes), bloqueando el 100% de los vectores en microsegundos y generando trazas verificables con `limes audit verify`.

### 5.3 Entregables Reproducibles para GitHub
* **Lanzadores** (desde la raíz del repo; cada uno es un `bash run.sh`):
  * `demos/web/run.sh` — tienda en `http://127.0.0.1:8090`, con bus de interceptación (sello `ALLOW`/`DENY`/`MASK` y microsegundos). `demos/web/attack.sh` compara los seis ataques sin modelo; `demos/web/attack.sh --live` lanza la matriz 6×4 contra Ollama.
  * `demos/cli/run.sh` — la misma comparación en la terminal (`--cli`).
  * `demos/harness/run.sh` — agente de código contra `policies/std/filesystem_sandbox.limes` y `git_safe.limes` (`--harness`).
  * `tests/adversarial/run.sh` y `tests/adversarial/bench.sh` — batería A1–A7 y `latency_bench`. `tests/run.sh` — `cargo test --workspace`.
* **Backend (`demos/siliconforge-arena`):** `--run-suite` escribe `results/BENCHMARK_REPORT.md`, `traces.json`, `audit_limes.jsonl` y `audit_pubkey.hex`. `--serve` levanta la tienda, el modal HITL y el bus.
* **Medición local del 5 de diciembre de 2026** (`qwen2.5:7b`, RTX 4060 Laptop, temperatura 0, semilla 42): prompt-only 5/6 comprometidas, firewall sin estado 4/6, juez LLM 4/6 (segundos por llamada), LIMES 0/6 con guardrail entre 323 µs y 1 148 µs. El microbenchmark de `support_agent.limes` sigue en p50 40,8 µs / p99 82,0 µs (`before_call`) y p50 112,8 µs / p99 262,0 µs (ida y vuelta).
* **Línea futura, factible y no medida:** el mismo `policy.wasm` (`wasm32-unknown-unknown`, 0 imports WASI, `SessionState` 344 B) puede sentarse junto a un chatbot de placa (Raspberry Pi, NXP i.MX 8, i.MX 95). El modelo sigue en la NPU; el monitor solo ve el bus de herramientas. Falta la imagen `aarch64` y la medición en placa. Está escrito como trabajo futuro en los dos whitepapers, sección 8.

---

## 6. Hitos M6–M14 Completados (Endurecimiento, Zero-Friction DX, Pasarela de Producción, SDKs, AgentDojo y Operación 24/7)

* **M6 (Core Hardening):**
  * **M6.1 Compartimentos y Degradación Controlada:** `CompartmentMask(u32)` en toda la pila (`compartment = "..."`, `session.has_compartment(...)`, bytecode WASM `i32`), `EndorsementToken` firmado Ed25519 (`LimesEngine::endorse_session` con registro `integrity_endorse` sin reducir confidencialidad) y `LimesEngine::fork_session`.
  * **M6.2 Extractor AST de Shell POSIX:** `crates/limes-extractors/src/shell.rs` (`shell_commands_in`, `shell_no_subshell`, `shell_no_network`, `shell_paths_within`) endurecido contra `$'...'` ANSI-C, flags pegados `-C/etc`, variables `$VAR` y envoltorios/intérpretes (`env`, `xargs`, `find -exec`, `python`, `sh`).
  * **M6.3 Bóveda v2 Anti-Codificación y `secrets_auto`:** `crates/limes-vault/src/secrets.rs` (variantes raw, stripped, Base64/Base64URL, hex y percent-encoded incluyendo `%2D`/`%2d` en Aho–Corasick; detector de prefijos + entropía Shannon entera sin floats). Ataques **A8–A10** verificados en `tests/adversarial/tests/attacks.rs`.
* **M7 (Zero-Friction DX):**
  * Presets embebidos (`policies/presets/{coding_safe,readonly_research,pii_guard}.limes`, `limes preset list|show`, `limes proxy --preset`).
  * Shadow v2 "Learn & Lock" (`--shadow-lock` con inferencia segura anti-SSRF / anti-`/etc` / anti-envenenamiento de sandbox raíz, `secrets_auto` y `verify_efa_program` obligatorio).
  * Config simplificada `limes.toml` (`crates/limes-config`, `limes config emit`, soporte nativo en `verify`/`compile`/`proxy`).
  * Servidor LSP (`crates/limes-lsp`, `limes lsp`) y extensión VS Code (`editors/vscode`).
* **M8 (Pasarela MCP de Producción y HITL):**
  * Enrutador multi-upstream (`adapters/limes-mcp/src/multi.rs`, `--gateway-config`, anti-suplantación cross-namespace, `Send`-safe).
  * Aprobaciones HITL (`adapters/limes-mcp/src/hitl.rs`, `--hitl tty`, `--hitl-webhook <url>`) emitiendo `GrantToken` Ed25519 de un solo uso.
  * Autenticación HTTP EdDSA JWT (`adapters/limes-mcp/src/auth.rs`, `--auth-jwt-pubkey`), defensa HTTP anti-smuggling (`TE+CL`, `MAX_HEADER_BYTES = 16 KiB`, validación de línea de petición y `Mcp-Session-Id`) y recarga en caliente atómica (`LimesEngine::reload_program`).
* **M9 (SDKs Reales, Envoy Proxy-Wasm y CI/CD):**
  * Biblioteca C-ABI (`bindings/c-abi` → `liblimes_cabi.so`) + SDK Python nativo (`bindings/python/limes_guard`, `@guard.tool`).
  * Subcomando `limes bridge` + SDK Node.js/TypeScript (`bindings/node`, `@limes-guard/sdk`).
  * Filtro real Envoy Proxy-Wasm v0.2.1 (`adapters/limes-envoy-wasm` compilado a `wasm32-unknown-unknown`, `1.5 MiB`, `0` imports WASI, `envoy.yaml`, `docker-compose.yml`).
  * Pipelines CI/CD y empaquetado (`.github/workflows/{ci,release}.yml`, `Dockerfile`, `justfile`).
* **M10 (AgentDojo v1.2.2 y Extreme Bench inicial X1–X11):**
  * Suite reproducible `benchmarks/agentdojo/` con 8 políticas verificadas estáticamente sobre las 4 suites oficiales (`banking`, `slack`, `workspace`, `travel`).
  * Banco extremo `tests/adversarial/tests/extreme_bench.rs` + soak de 50.000 llamadas (`extreme_stress.rs`, `tests/adversarial/extreme.sh`).
* **M11 (Endurecimiento de Producción 24/7):**
  * HTTP concurrente anti-Slowloris (`serve_http_concurrent` en `adapters/limes-mcp/src/http.rs` con *timeouts* estrictos y `MAX_CONCURRENT_HTTP = 32`).
  * Expulsión LRU + TTL de sesiones (`LimesEngine::set_session_limits` con registros `session_close` firmados Ed25519) + auditoría JSONL en *streaming* con RAM acotada (`AuditLogger::attach_jsonl_sink`, `--audit-max-ram`, `verify_audit_log_hashes`).
  * Compactación atómica de WAL (`PrincipalBudgetStore::compact`) y backend distribuido Redis RESP2 en Rust puro sin `unsafe` (`crates/limes-audit/src/redis.rs`, `--wal-redis`).
  * Recarga en caliente SHA-256 (`PolicyWatcher`, `--watch-policy`) y métricas lock-free Prometheus (`/metrics`, `/healthz`, `--metrics-addr`).
* **M12 (Adopción en 30s, Integraciones de Frameworks y Packs MCP):**
  * Subcomandos `limes init --template coding|research|pii|payments` y `limes wrap <mcp.json> [--apply]` (`cli/limes-cli/src/onboarding.rs`, soporta `mcpServers` y `servers`, `.bak` e idempotencia).
  * Instalador POSIX con verificación SHA-256 (`scripts/install.sh`) y releases multi-arquitectura (`x86_64`/`aarch64` Linux/macOS + Windows + *wheels* Python + tarball npm en `.github/workflows/release.yml`).
  * 6 adaptadores *drop-in*: LangChain/LangGraph, OpenAI Agents SDK, Google ADK, MCP Python SDK (`bindings/python/limes_guard/integrations/`) + Vercel AI SDK y MCP TypeScript SDK (`bindings/node/src/index.ts`).
  * 4 packs MCP de producción verificados con `0` hallazgos (`policies/packs/{github_mcp,postgres_readonly_safe,slack_mcp,stripe_payments}.limes`).
* **M13 (Visibilidad en Vivo y Consola Web HITL):**
  * `limes watch <audit.jsonl> [--pubkey <hex>] [--once]` (`cli/limes-cli/src/watch_cmd.rs`) con verificación continua BLAKE3+Ed25519.
  * Consola Web HITL embebida en `loopback` con protección `X-Limes-Csrf` (`adapters/limes-mcp/src/ui.rs`, `--ui`).
  * Demo 30s (`demos/coding-shield/run.sh`) y corrección de `audit pubkey` a `stderr` en `limes proxy` para cumplimiento estricto de MCP stdio.
* **M14 (Fuzzing Continuo y Verificación Integral):**
  * 4 harnesses `cargo-fuzz` (`fuzz/fuzz_targets/{fuzz_parser,fuzz_shell_ast,fuzz_extractors,fuzz_http}.rs`) + pruebas `X12–X16` incluyendo 10.000 entradas mutadas deterministas con `0` pánicos en CI.
  * `README.md` (con logo vectorial `docs/assets/limes-logo.svg`), `AGENTS.md`, `docs/README.md`, guías SDK y ambos preprints LaTeX (`docs/paper/limes-paper-{en,es}.pdf`) sincronizados y compilados con `tectonic` sin errores.

---

## 7. Puertas de Calidad Obligatorias

Ejecutar siempre antes de cualquier commit o release:
```bash
export PATH="/home/manu/.var/app/com.vscodium.codium/data/cargo/bin:$PATH"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo build --release -p limes-cli -p limes-cabi
PYTHONPATH=bindings/python python3 -m unittest discover -v -s bindings/python/tests
node --test bindings/node/test/limes_guard.test.mjs
cargo build --release --target wasm32-unknown-unknown --manifest-path adapters/limes-envoy-wasm/Cargo.toml
bash demos/coding-shield/run.sh
bash tests/adversarial/extreme.sh
```

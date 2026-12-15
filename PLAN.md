# PLAN.md — Hoja de Ruta Operativa de LIMES (Estabilización Total + `v0.1.0` → `v0.2`)

> **Principio rector:** No añadir ninguna funcionalidad nueva hasta verificar que **100% de las funcionalidades que ya existen** funcionan sin fallos, sin fugas de memoria/conexiones y en escenarios reales fuera de los tests unitarios.

Estado base a **15 dic 2026**:
- **Tests:** `159/159` pasando (`145` Rust + `1` Envoy nativo + `8` Python + `5` Node), `0` warnings en Clippy/Rustdoc, `0` *fail-opens* en soak de 50.000 llamadas.
- **Web oficial:** publicada en vivo en `https://lmanuxx.github.io/Limes/`.
- **CI:** 100% en verde; **Release dry-run:** Linux x64, Linux ARM64, Windows x64, Envoy WASM y npm tarball en verde (macOS en verificación).

---

## Bloque A — Esta Semana: Garantizar que Todo lo Existente Funciona a la Perfección (Fases V1–V3)

### Fase V1 (Días 1–2) — Parchear los 4 Fallos Reales Detectados en Funcionalidades Existentes

Auditoría directa del código actual reveló 4 puntos concretos donde una funcionalidad ya implementada puede fallar bajo uso real:

- [ ] **V1.1 — `limes watch` en $O(1)$ de memoria y CPU (`cli/limes-cli/src/watch_cmd.rs`)**
  - **Problema actual:** acumula cada `AuditRecord` en `Vec<AuditRecord>` en RAM y re-verifica toda la cadena `0..N` por cada línea nueva (`O(N²)`). En un proxy 24/7 con decenas de miles de eventos, consume RAM sin tope y se vuelve lento; además falla si `audit.jsonl` todavía no existe o si lee una línea a medias mientras el proxy escribe.
  - **Solución:** verificación incremental línea a línea (`expected_seq`, `prev_hash`, `Ed25519` del registro actual, `O(1)` memoria y tiempo), manejo de buffer parcial hasta `\n` y flag `--wait` opcional si el fichero aún no existe.
  - **Test obligatorio:** test CLI con 2.000 registros escritos en streaming detectando manipulación en el registro #1.999 y verificando salida limpia con `--once` y `--pubkey`.

- [ ] **V1.2 — Lector HTTP completo en `limes openai` (`cli/limes-cli/src/main.rs` + `adapters/limes-mcp/src/openai.rs`)**
  - **Problema actual:** `cmd_openai` hace un único `stream.read(&mut [0; 65_536])`. Cualquier petición real de un cliente OpenAI (`openai` Python SDK, Cursor, Cline, OpenWebUI) con historial largo (`> 64 KiB`) o dividida en 2 paquetes TCP (cabeceras + JSON) se trunca y falla.
  - **Solución:** leer cabeceras hasta `\r\n\r\n` y cuerpo completo según `Content-Length` o `Transfer-Encoding: chunked` (con límite estricto `1 MiB` y *timeout* anti-Slowloris), igual que `adapters/limes-mcp/src/http.rs`, más soporte de múltiples peticiones concurrentes (o hilo por conexión con límite `MAX_CONCURRENT_HTTP`).
  - **Test obligatorio:** test E2E enviando una petición `/v1/chat/completions` de `> 80 KiB` dividida en múltiples escrituras TCP con pausa intermedia.

- [ ] **V1.3 — Paridad operativa en `limes proxy` (`adapters/limes-mcp/src/http.rs`, `cli/limes-cli/src/main.rs`)**
  - **Problema actual:** `LimesMetrics::record_timeout()` existe en `metrics.rs` pero falta confirmar que `serve_http_concurrent` lo incrementa en cada timeout Slowloris; además `--watch-policy` hoy solo se activa con `--listen-http` y no en modo `stdio`.
  - **Solución:** incrementar `slowloris_timeouts` en los caminos de timeout HTTP y asegurar comportamiento documentado/consistente de `--watch-policy` (o recarga en `stdio` entre peticiones JSON-RPC).
  - **Test obligatorio:** test comprobando `limes_slowloris_timeouts_total >= 1` en `/metrics` tras un cliente lento y recarga en caliente en `stdio`.

- [ ] **V1.4 — Cierre del Dry-Run Multiplataforma y Corte Real de `v0.1.0`**
  - Verificar que los 2 targets de macOS (`aarch64-apple-darwin`, `x86_64-apple-darwin`) y `Publish GitHub Release` terminan en verde en `.github/workflows/release.yml`.
  - Cortar el tag anotado `v0.1.0` (`git tag -a v0.1.0 -m "LIMES v0.1.0" && git push origin v0.1.0`).
  - Ejecutar la prueba real de usuario externo:
    ```bash
    curl -fsSL https://raw.githubusercontent.com/LManuXx/Limes/main/scripts/install.sh | sh -s -- --prefix /tmp/limes-real-test
    ```
    comprobando descarga desde GitHub Releases, verificación `SHA256SUMS.txt` y ejecución de `limes --version` + `limes doctor`.

---

### Fase V2 (Días 3–4) — Dogfooding Real End-to-End en Todas las Superficies

Probar cada adaptador contra clientes/servidores reales (no solo mocks de tests):

- [ ] **V2.1 — Agentes de código reales (Cursor y Claude Code)**
  - Ejecutar `limes hooks .` y `limes doctor .` en un repositorio de trabajo real (distinto de `/workspace`).
  - Hacer sesiones reales de desarrollo (lectura, edición, `git`, `rg`, `cargo test`, `npm test`, `pytest`) anotando cualquier falso positivo o mensaje confuso y ajustando `coding_safe.limes` / `remediation_hint` sin relajar ninguna garantía de seguridad.

- [ ] **V2.2 — Servidores MCP reales (`stdio` + `http://`) y Consola Web HITL**
  - Envolver con `limes wrap` un servidor MCP real (ej. `@modelcontextprotocol/server-filesystem`) y verificar `tools/list`, fijación `limes.lock`, bloqueo de `.env`, `limes watch` en otra terminal y reversión limpia con `limes unwrap`.
  - Levantar `deploy/compose.yaml` (`mcp` + perfil `openai`), abrir la Consola Web HITL en `http://127.0.0.1:8091/`, aprobar y rechazar una llamada `REQUIRE_APPROVAL` real desde el navegador y verificar los registros `BLAKE3 + Ed25519` con `limes audit verify`.

- [ ] **V2.3 — SDKs Empaquetados, Envoy Proxy-Wasm y Extensión VS Code**
  - Instalar el `.whl` de `limes-guard` descargado del Release `v0.1.0` en un `venv` Python limpio (sin compilador Rust ni `target/`) y correr un agente mínimo con LangChain / MCP SDK.
  - Instalar el `.tgz` de `@limes-guard/sdk` en un directorio Node limpio con `limes` en `~/.limes/bin` y verificar `wrapVercelAiTools` y `wrapMcpToolHandler`.
  - Probar la extensión de VS Code (`editors/vscode/`) conectada a `limes lsp` verificando subrayado de errores `.limes`, hover y formateo.
  - Verificar `adapters/limes-envoy-wasm/docker-compose.yml` con Envoy real cargando `limes_envoy_wasm.wasm`.

---

### Fase V3 (Día 5) — Verificación Final `v0.1.0` y Publicación Controlada

- [ ] **V3.1 — Batería completa de calidad** (todas las puertas de `AGENTS.md` §8 + `bash tests/adversarial/extreme.sh`).
- [ ] **V3.2 — Revisión visual en vivo de `https://lmanuxx.github.io/Limes/`** en escritorio y móvil (simulador 6 escenarios, pestañas copiar, gráficos, selector `EN/ES`, descarga de ambos PDFs).
- [ ] **V3.3 — Publicación en registros (opcional según decisión):**
  - Configurar Trusted Publisher OIDC en PyPI (`limes-guard`) y npm (`@limes-guard/sdk`), activar `ENABLE_PYPI_PUBLISH=true` / `ENABLE_NPM_PUBLISH=true` y validar `pip install limes-guard` + `npm install @limes-guard/sdk`.
- [ ] **V3.4 — Lanzamiento controlado:** publicar anuncio técnico honesto (Show HN / `r/rust` / `r/LocalLLaMA` / `r/netsec`) apoyado en la web, el Quickstart de 60s y las cifras reales de AgentDojo + microbenchmarks.

---

## Bloque B — Siguientes Fases (`v0.2`): Nuevas Capacidades (Solo tras Cerrar V1–V3)

Una vez que el 100% de `v0.1.0` esté probado en campo y sin fallos, avanzar en este orden de mayor impacto práctico:

### Fase N1 — Red Real y MCP Remoto (`https://` + Anti-SSRF Completo)
- [ ] **TLS nativo en Rust puro (`rustls` + `webpki-roots`):** añadir soporte `https://` a `HttpUpstream` (`adapters/limes-mcp/src/http.rs`) y habilitar `limes wrap` para servidores MCP remotos HTTPS reales (**cierra F16 al 100%**).
- [ ] **Anti-SSRF de red (`F22`):** validación de resolución DNS (rechazando cualquier IP resuelta en `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `::1`, `fc00::/7`, `fe80::/10`) y control de redirecciones `3xx` en proxy/extractores de red.

### Fase N2 — Escalado Multi-Core y Hooks con Estado
- [ ] **Concurrencia particionada por sesión (`F12`):** sustituir el `Mutex<McpGateway>` único en `serve_http_concurrent` por bloqueos particionados por `SessionId` (manteniendo serialización estricta dentro de cada sesión para preservar la inmunidad TOCTOU, pero permitiendo paralelismo real multi-core entre sesiones distintas).
- [ ] **Estado persistente opcional en `limes guard --state-dir`:** permitir que los hooks nativos de Cursor y Claude Code mantengan contadores de sesión (`limit count(shell::bash) <= 50`) y taint IFC entre invocaciones sucesivas del script `.limes/check-tool.sh`.

### Fase N3 — Bóveda v3 y Profundidad de Protocolo MCP/Envoy
- [ ] **Bóveda profunda (`F9`):** soporte opcional para enmascarado de objetos anidados arbitrarios sin `[*]` e hidratación declarada en rutas anidadas (`FieldPath`) manteniendo el invariante de información cero.
- [ ] **Protocolo MCP completo (`F10`) y paridad Envoy (`F13`):** manejo explícito de peticiones inversas servidor→cliente (`sampling`/`elicitation`) y evolución del filtro Envoy Proxy-Wasm para soportar políticas multi-paso y bóveda por sesión.

### Fase N4 — Expansión Multiplataforma (Windows + Edge `aarch64`)
- [ ] **Soporte nativo Windows:** extractor de rutas Windows (`C:\...`, rechazo de UNC/ADS/traversal) y analizador seguro de comandos PowerShell para `coding-safe` nativo en Windows.
- [ ] **Port de borde (`aarch64-unknown-linux-musl`):** compilación estática reproducible en CI + medición empírica real de latencia y RAM en placa física (Raspberry Pi / NXP i.MX) y actualización de la sección 8 de ambos *papers*.

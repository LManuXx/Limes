# Especificación Binaria ABI WebAssembly de LIMES (`wasm-abi-v1`)

## 1. Contrato Hermético (`Zero-WASI`)
Todo artefacto `policy.wasm` generado por `limes-codegen-wasm` se compila para el objetivo puro `wasm32-unknown-unknown` y cumple estrictamente:
- **Cero importaciones de reloj, red, archivos o entropía.**
- La totalidad del tiempo monótono (`timestamp_ms: u64`) y de los predicados semánticos pre-canonicalizados es suministrada explícitamente por el anfitrión (`limes-engine`) dentro del búfer de entrada de memoria lineal.
- Ejecución acotada por **combustible de instrucciones (*fuel metering*)** (por defecto `500_000` instrucciones WASM por invocación) y memoria lineal máxima de `2 MiB` (32 páginas WASM). Cualquier trampa (*trap*) o agotamiento de *fuel* produce **Fail-Closed `Verdict::Deny`**.

## 2. Exportaciones Obligatorias del Módulo `policy.wasm`

| Símbolo Exportado | Firma WASM | Descripción |
| :--- | :--- | :--- |
| `memory` | `memory (min: 2, max: 32)` | Memoria lineal aislada de la instancia. |
| `limes_abi_version` | `() -> i32` | Devuelve `1` para `wasm-abi-v1`. |
| `limes_session_state_size` | `() -> i32` | Tamaño exacto en bytes de `SessionState` (`<= 4096`). |
| `limes_init_session` | `(state_ptr: i32) -> i32` | Inicializa `SessionState` en $\bot_{CI} = (\texttt{PUBLIC}, \texttt{TRUSTED\_USER})$ y registros a `0`. |
| `limes_eval_before_call` | `(state_ptr: i32, env_ptr: i32, env_len: i32, out_ptr: i32, out_cap: i32) -> i32` | Evalúa guardas EFA, retículo efectivo y reserva presupuestaria en Fase 1 (`committed + inflight + delta <= L`). |
| `limes_eval_after_call` | `(state_ptr: i32, res_ptr: i32, res_len: i32, out_ptr: i32, out_cap: i32) -> i32` | Confirma/revierte Fase 2 de presupuesto, actualiza mapa de bits `called_before` (solo si `!is_error && commit_history`) y aplica $\ell_{\text{ctx}}' = \ell_{\text{ctx}} \oplus \ell_f^{\text{out}}$. |

## 3. Disposición de `SessionState` en Memoria Lineal (`repr(C, align(8))`)

| Offset | Campo | Tipo | Tamaño | Propósito |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | `magic` | `u32` | 4 B | Constante `0x4C494D53` (`"LIMS"`). |
| `0x04` | `abi_version` | `u16` | 2 B | Versión ABI (`1`). |
| `0x06` | `control_state` | `u16` | 2 B | Estado actual $q \in Q_{\text{ctrl}}$ del EFA. |
| `0x08` | `conf_level` | `u8` | 1 B | Nivel ambiental $c_{\text{ctx}} \in \mathcal{L}_C$. |
| `0x09` | `integ_level` | `u8` | 1 B | Nivel ambiental $i_{\text{ctx}} \in \mathcal{L}_I$. |
| `0x0A` | `reserved_flags` | `u16` | 2 B | Flags de marco jerárquico (`frame_depth`). |
| `0x0C` | `compartments` | `u32` | 4 B | Máscara opcional de compartimentos departamentales. |
| `0x10` | `history_bitmap` | `[u64; 4]` | 32 B | Hasta 256 prerrequisitos `called_before(ns::tool)`. |
| `0x30` | `registers_region` | `[u8; N]` | Variable | Contadores `[u32]`, sumas fijas `[i64]` ($10^{-4}$) y `WindowRing` acotados (`total <= 4096 B`). |

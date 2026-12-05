# Esquema del Registro Criptográfico de Auditoría (`audit-log-schema-v1`)

## 1. Cadena Hash Inmutable (`BLAKE3`) y Firmas (`Ed25519`)

Cada decisión tomada por `limes-engine` produce un evento de auditoría determinista serializado según **RFC-8785 JSON Canonicalization Scheme (JCS)** y encadenado mediante:

$$H_k = \text{BLAKE3}\big(H_{k-1} \,\|\, \text{SHA256}(\texttt{policy.wasm}) \,\|\, \text{JCS}(E_k)\big)$$

donde $H_0$ es el bloque génesis de la instancia o sesión.

## 2. Cumplimiento Estricto RGPD / Zero-Secret Persistence
Queda terminantemente prohibido persistir valores crudos almacenados en la bóveda simbólica $\mathcal{V}_s$. Los argumentos y resultados registrados contienen **únicamente**:
1. Los manejadores simbólicos opacos (`$LIMES:IBAN:...$`), y
2. Opcionalmente, compromisos criptográficos con clave rotatoria $\text{HMAC-BLAKE3}(K_{\text{audit}}, v_{\text{raw}})$ para correlación forense autorizada sin exposición en texto claro.

## 3. Estructura Canónica de `AuditRecord`

```json
{
  "schema_version": 1,
  "sequence": 42,
  "timestamp_ms": 1796320000125,
  "session_id": "sess_01938d7a...",
  "principal_id": "user:support-tier1",
  "policy_wasm_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "capability_kind": "tool",
  "target": "banking::sepa_payout",
  "phase": "before_call",
  "ambient_lattice": {
    "confidentiality": "PII",
    "integrity": "UNTRUSTED"
  },
  "verdict": "REQUIRE_APPROVAL",
  "triggered_rules": ["EscalateUntrustedOrHighValue"],
  "prev_hash_blake3": "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069",
  "record_hash_blake3": "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b",
  "ed25519_signature": "base64_sig_on_critical_events_and_checkpoints"
}
```

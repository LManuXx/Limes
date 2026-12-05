# ADR 0001: IFC de Plano Dividido sobre Doble Retículo y Bóveda Simbólica en el Proxy

* **Estado:** Aceptado
* **Fecha:** 2026-12-03
* **Autor:** Manuel Neto Romero

## Contexto
Los sistemas tradicionales de *taint tracking* sobre cadenas fallan frente a agentes basados en LLMs porque el modelo puede codificar secretos en Base64, traducirlos o resumirlos conceptualmente. Al mismo tiempo, etiquetar únicamente la confidencialidad (`SECRET`/`PII`) no impide que contenido público malicioso (`PUBLIC`, como un *issue* de GitHub) secuestre el flujo de control mediante *indirect prompt injection* para ejecutar acciones destructivas.

## Decisión
Adoptamos un modelo matemático de **Plano Dividido**:
1. **Doble Retículo Ambiental ($\mathcal{L}_C \times \mathcal{L}_I$):** Rastrea tanto Confidencialidad (`PUBLIC..SECRET`) como Integridad (`UNTRUSTED..SYSTEM`) para todo contenido abierto entregado al LLM.
2. **Bóveda Simbólica de Información Cero (`limes-vault`):** Los campos estructurados enmascarados con `mask` se reemplazan en el proxy por tokens CSPRNG opacos (`$LIMES:<TAG>:<NONCE>$`) antes de entrar al LLM (sin elevar $c_{\text{ctx}}$), hidratándose exclusivamente en sumideros autorizados y limpiando cualquier eco de errores en $O(n)$ mediante Aho–Corasick sobre hojas JSON decodificadas.

## Consecuencias
* **Positivas:** Garantía matemática exacta frente a ofuscación/Base64 en secretos estructurados ($I(V; H_k) = 0$) y protección nativa frente a la *Tríada Letal* sin contaminar innecesariamente toda la sesión.
* **Negativas / Mitigación:** Secretos inmersos en texto libre sin estructura requieren contaminación conservadora de sesión ($c_{\text{ctx}}$).

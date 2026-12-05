# ADR 0002: Motor Propio de Verificación Estática en Rust Puro (`limes-verify`)

* **Estado:** Aceptado
* **Fecha:** 2026-12-03
* **Autor:** Manuel Neto Romero

## Contexto
`limes verify` necesita demostrar estáticamente la ausencia de reglas eclipsadas (*shadowed rules*), contradicciones de autorización vacua y caminos multipaso de exfiltración sobre el autómata EFA. Enlazar un solver externo en C++ como `libz3` introduce pesadas dependencias de compilación cruzada, binarios de decenas de megabytes y superficie de memoria `unsafe`.

## Decisión
Implementamos **nuestro propio motor decidible de verificación formal en Rust 100% seguro (`limes-verify`)**, especializado exactamente en el fragmento lógico de LIMES v1.0:
1. Álgebra finita exacta sobre el retículo producto $\mathcal{L}_C \times \mathcal{L}_I$ y mapas de bits históricos `called_before`.
2. Resolución de restricciones lineales enteras en coma fija (`i64` escala $10^{-4}$) mediante propagación de intervalos acotados, eliminación de Fourier–Motzkin exacta / DPLL(T) ligero sobre predicados atómicos.
3. Álgebra de conjuntos finitos y autómatas deterministas producto (intersección y diferencia de DFAs de Thompson) para predicados regulares sobre dominios, prefijos, sufijos y patrones `matches`.
4. Búsqueda simbólica en anchura (BFS) sobre el grafo abstracto de alcanzabilidad para emitir el **contraejemplo más corto** de exfiltración en milisegundos.

## Consecuencias
* **Positivas:** Cero dependencias C/C++, compilación instantánea multiplataforma (incluido ejecutar el propio verificador en el navegador vía WASM), binario `limes` ultraligero y control total sobre mensajes diagnósticos y contraejemplos.
* **Negativas / Mitigación:** Requiere testear exhaustivamente la corrección (*soundness*) de nuestro solver mediante `proptest` contra evaluación concreta exhaustiva (*differential testing*).

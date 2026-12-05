# ADR 0003: Compilación a Autómatas Finitos Extendidos (EFA) con Aritmética Fija en WASM

* **Estado:** Aceptado
* **Fecha:** 2026-12-03
* **Autor:** Manuel Neto Romero

## Contexto
Aplanar contadores (`<= K`), presupuestos monetarios (`sum <= B`) y ventanas temporales dentro de los estados de un DFA clásico provoca una explosión exponencial de estados ($>10^{11}$ estados). Asimismo, usar coma flotante `f64` genera discrepancias de redondeo IEEE-754 entre el verificador estático y el runtime.

## Decisión
1. Compilar políticas `.limes` a **Autómatas Finitos Extendidos (EFA)** donde el estado mutable de cada sesión es un banco compacto de registros (`< 4 KB`) en memoria lineal WASM (`wasm32-unknown-unknown` sin WASI).
2. Representar todos los valores numéricos y presupuestos mediante **enteros de 64 bits con escala decimal fija $10^{-4}$ (`FixedI64`)**, rechazando cualquier incremento presupuestario negativo ($\delta < 0$) de forma *fail-closed*.

## Consecuencias
* **Positivas:** Latencia constante en microsegundos, más de `250.000` sesiones por GB de RAM, determinismo bit a bit entre arquitecturas y portabilidad universal del artefacto `policy.wasm`.

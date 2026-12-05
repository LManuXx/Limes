# Documentación Científica y Especificación Formal de LIMES

Bienvenido al directorio documental fundacional de **LIMES** (*Deterministic Boundaries for Autonomous Agents*). Toda decisión matemática, semántica, criptográfica y de protocolo de LIMES se especifica y verifica aquí antes de su codificación.

## Índice de Documentos

### 1. Artículos Científicos Fundacionales (v1.0 — LaTeX + PDF)
* **Edición en Inglés:**
  * PDF compilado (15 páginas, formato académico doble columna): [limes-paper-en.pdf](file:///home/manu/Documentos/limes/docs/paper/limes-paper-en.pdf)
  * Código fuente modular LaTeX: [docs/paper/en/main.tex](file:///home/manu/Documentos/limes/docs/paper/en/main.tex) y `docs/paper/en/sections/01..08`
* **Edición en Español:**
  * PDF compilado (15 páginas, formato académico doble columna): [limes-paper-es.pdf](file:///home/manu/Documentos/limes/docs/paper/limes-paper-es.pdf)
  * Código fuente modular LaTeX: [docs/paper/es/main.tex](file:///home/manu/Documentos/limes/docs/paper/es/main.tex) y `docs/paper/es/sections/01..08`

### 2. Auditoría Adversarial y Registro de Endurecimiento
* [auditoria_adversarial_y_refinamiento.md](file:///home/manu/Documentos/limes/docs/reviews/auditoria_adversarial_y_refinamiento.md): Registro exhaustivo de los 4 ciclos de *red-teaming* realizados sobre el diseño teórico y las 9 vulnerabilidades no obvias descubiertas y clausuradas en la versión 1.0.

---

## Compilación Reproducible de los Papers

Ambos artículos se compilan de manera determinista mediante [Tectonic](https://tectonic-typesetting.github.io/):

```bash
# Compilar edición en inglés
cd docs/paper/en && tectonic -o .. main.tex && mv ../main.pdf ../limes-paper-en.pdf

# Compilar edición en español
cd docs/paper/es && tectonic -o .. main.tex && mv ../main.pdf ../limes-paper-es.pdf
```

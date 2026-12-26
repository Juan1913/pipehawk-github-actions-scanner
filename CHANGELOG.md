# Cambios

## 0.2.0

- Cada hallazgo grave indica qué secretos, permisos e identidad de nube quedan expuestos.
- Informe de auditoría en Markdown con diagramas (`--format report`).

## 0.1.0

Primera versión.

- Quince reglas (GHA001 a GHA015).
- Análisis entre workflows, seguimiento de actions compuestas, lectura de condiciones `if:` y revisión de la configuración del repositorio.
- Escaneo local y de repositorios de GitHub sin clonarlos.
- Salida en texto, JSON y SARIF.
- GitHub Action para usarlo en CI.

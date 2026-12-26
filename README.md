# PipeHawk (auditor de seguridad para GitHub Actions)

**Encuentra por dónde entraría un atacante a tu pipeline de GitHub Actions.**

[![ci](https://github.com/Juan1913/pipehawk-github-actions-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Juan1913/pipehawk-github-actions-scanner/actions/workflows/ci.yml)

Audito workflows de GitHub Actions buscando los errores que un atacante aprovecharía para ejecutar código en tu pipeline o llevarse tus secretos.

Un pipeline de CI suele tener las llaves de todo: el token del repositorio, las credenciales de la nube, el registro de paquetes. Y muchas veces basta con abrir un pull request para llegar ahí. PipeHawk lee los archivos YAML, señala la línea exacta y explica cómo se abusaría y cómo se arregla. No ejecuta nada ni clona repositorios.

## Instalación

Con Go 1.25 o superior:

```bash
go install github.com/Juan1913/pipehawk-github-actions-scanner/cmd/pipehawk@latest
```

## Probarlo en un minuto

```bash
git clone https://github.com/Juan1913/pipehawk-github-actions-scanner.git
cd pipehawk-github-actions-scanner
go build -o pipehawk ./cmd/pipehawk
./pipehawk scan examples/vulnerable
```

Salida sobre el workflow vulnerable de ejemplo:

```text
MEDIUM    GHA003  Permisos del token demasiado amplios
          examples/vulnerable/.github/workflows/pr.yml:1
          sin bloque permissions

HIGH      GHA006  Runner propio expuesto a pull requests
          examples/vulnerable/.github/workflows/pr.yml:7
          runs-on: self-hosted

CRITICAL  GHA001  Código de un PR ejecutado con privilegios
          examples/vulnerable/.github/workflows/pr.yml:11
          ref: ${{ github.event.pull_request.head.sha }}

MEDIUM    GHA004  Action de terceros sin fijar por SHA
          examples/vulnerable/.github/workflows/pr.yml:12
          uses: un-tercero/comentar-pr@v2

CRITICAL  GHA002  Inyección de comandos por datos del evento
          examples/vulnerable/.github/workflows/pr.yml:14
          ${{ github.event.pull_request.title }}

Archivos revisados: 1. Hallazgos: 5 (critical 2, high 1, medium 2, low 0)
```

En [`examples/seguro`](examples/seguro/.github/workflows/pr.yml) está el mismo flujo corregido. Ese sale limpio.

## Cómo sería el ataque

El ejemplo vulnerable usa `pull_request_target`, que corre con los secretos del repositorio, y luego descarga el código del pull request:

1. El atacante hace un fork y cambia el `Makefile`.
2. Abre un pull request. No necesita que nadie lo apruebe.
3. El workflow baja su código y ejecuta `make test`.
4. Su código ya está dentro, con acceso al token y a los secretos.

Además, el título del PR se pega directamente en el script, así que ni siquiera hace falta tocar un archivo. Y como el runner es propio, lo que deje en la máquina sigue ahí en la siguiente ejecución.

## Uso

```bash
pipehawk scan                        # el proyecto actual
pipehawk scan ruta/al/proyecto
pipehawk repo dueño/nombre           # un repo de GitHub, sin clonarlo
pipehawk explain GHA002              # el ataque y la corrección
pipehawk scan --format sarif         # también json
pipehawk scan --format report        # informe de auditoría
pipehawk scan --fail-on medium       # para cortar el pipeline
pipehawk repo dueño/nombre --deep      # sigue también las actions de terceros
pipehawk repo dueño/nombre --settings  # revisa la configuración (admin)
```

Devuelve 0 si no hay nada grave, 1 si hay hallazgos desde el nivel que indiques (por defecto `high`) y 2 si algo falló. Un archivo que no se puede leer cuenta como error, para que no pase por limpio.

Para repositorios privados, o si GitHub te limita las peticiones, define `GITHUB_TOKEN`. Basta con permiso de lectura.

## En tu pipeline

PipeHawk también funciona como Action. Fíjala por SHA, que es justo lo que pide la regla GHA004:

```yaml
permissions:
  contents: read

jobs:
  pipehawk:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: Juan1913/pipehawk-github-actions-scanner@bd2e0fcaf0826582375bb642fcfe3f730bc87dde # v0.2.0
        with:
          fail-on: high
```

Para ver los hallazgos en la pestaña Security, usa `format: sarif` y súbelo con `codeql-action/upload-sarif`. El [CI de este repo](.github/workflows/ci.yml) lo hace así.

## Qué detecta

| Regla | Problema | Severidad |
|---|---|---|
| GHA001 | Código de un PR ejecutado con privilegios | critical |
| GHA002 | Inyección de comandos con títulos, ramas o comentarios | medium a critical |
| GHA003 | Permisos del token demasiado amplios | medium o high |
| GHA004 | Actions de terceros sin fijar por SHA | medium |
| GHA005 | `secrets: inherit` | medium |
| GHA006 | Runner propio expuesto a pull requests | high |
| GHA007 | `toJSON(secrets)` | high |
| GHA008 | Comandos inseguros del runner habilitados | high |
| GHA009 | `curl` o `wget` directo a una shell | low |
| GHA010 | Credenciales escritas en el archivo | critical |
| GHA011 | Artefacto de un PR usado en un workflow privilegiado | medium o critical |
| GHA012 | El token escribe por defecto | high |
| GHA013 | Actions puede aprobar pull requests | high |
| GHA014 | Aprobación de forks demasiado laxa | medium |
| GHA015 | Cualquier action permitida y sin exigir SHA | low |

De GHA012 a GHA015 salen de la configuración del repositorio y solo aparecen con `--settings`.

## Qué queda expuesto y cómo contarlo

Saber que hay una inyección es la mitad. Lo otro es qué tiene ese job a mano. En los hallazgos donde código ajeno llega a ejecutarse, PipeHawk añade los secretos que usa el job, los permisos de escritura del token, si puede pedir una identidad OIDC para la nube y a qué entorno despliega. En un `pull_request` desde un fork no lista nada, porque GitHub no entrega secretos ahí.

```bash
pipehawk scan --format report > auditoria.md
```

Eso genera un informe en Markdown ordenado por gravedad, con un diagrama por hallazgo (del evento al job y a lo que está en juego) y la corrección. GitHub dibuja los diagramas directamente.

## Más allá de un archivo

Muchos fallos no se ven leyendo un solo workflow, así que también:

- **Cruza workflows.** Si un `pull_request` sube un artefacto y un `workflow_run` con secretos lo ejecuta, lo marca.
- **Entra en las actions compuestas.** Un título de issue que pasas en `with:` y que la action pega en un script se detecta en la línea donde la llamas. Con `--deep` también sigue las de terceros.
- **Tiene en cuenta los `if:`.** Si el job solo corre para miembros del repositorio, el hallazgo baja a `medium` en lugar de desaparecer.
- **Revisa la configuración.** Con `--settings` mira los permisos por defecto del token y la aprobación de forks.

GHA002 también sigue el caso en que el dato pasa por `env` y luego se usa como `${{ env.TITLE }}`, que se interpola igual que el original.

La severidad de la inyección cambia según quién puede disparar el workflow. No es lo mismo un `push`, que exige acceso de escritura, que un comentario en un issue, que puede escribir cualquiera.

Si un hallazgo es intencional, se silencia en esa línea o en la anterior:

```yaml
- uses: alguien/action@v1 # pipehawk:ignore GHA004
```

## Desarrollo

```bash
make check   # pruebas, formato, vet y PipeHawk sobre sí mismo
```

Las reglas están en `internal/scan`. Cada una tiene al menos un caso que la dispara, y el lector de YAML tiene además una prueba de fuzzing. Los cambios quedan en el [CHANGELOG](CHANGELOG.md) y los fallos de seguridad se reportan como dice [SECURITY.md](SECURITY.md).

## Uso responsable

Úsalo en repositorios tuyos o donde tengas permiso. Si encuentras un problema en un proyecto ajeno, repórtalo en privado a quien lo mantiene.

## Licencia

MIT

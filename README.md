# PipeHawk (auditor de seguridad para GitHub Actions)

[![ci](https://github.com/Juan1913/pipehawk-github-actions-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Juan1913/pipehawk-github-actions-scanner/actions/workflows/ci.yml)

El pipeline de un proyecto suele tener las llaves de todo: el token del repo, las credenciales de la nube, el permiso para publicar. Y a veces basta un pull request para llegar ahí.

Hice PipeHawk para encontrar esos huecos. Lee los workflows, te dice en qué línea está el problema, qué se podría llevar alguien por ese camino y cómo arreglarlo. No ejecuta nada de lo que analiza.

## Instalarlo

Necesitas Go 1.25 o más nuevo.

```bash
go install github.com/Juan1913/pipehawk-github-actions-scanner/cmd/pipehawk@latest
```

Y para revisar algo:

```bash
pipehawk scan                  # la carpeta donde estás
pipehawk repo dueño/nombre     # un repo de GitHub, sin clonarlo
```

## Un ejemplo

En `examples/vulnerable` dejé un workflow mal hecho a propósito. Esto es lo que sale:

```text
MEDIUM    GHA003  Permisos del token demasiado amplios
          .github/workflows/pr.yml:1
          sin bloque permissions

HIGH      GHA006  Runner propio expuesto a pull requests
          .github/workflows/pr.yml:7
          runs-on: self-hosted
          en juego: token con los permisos por defecto del repo

CRITICAL  GHA001  Código de un PR ejecutado con privilegios
          .github/workflows/pr.yml:11
          ref: ${{ github.event.pull_request.head.sha }}
          en juego: token con los permisos por defecto del repo

MEDIUM    GHA004  Action de terceros sin fijar por SHA
          .github/workflows/pr.yml:12
          uses: un-tercero/comentar-pr@v2

CRITICAL  GHA002  Inyección de comandos por datos del evento
          .github/workflows/pr.yml:14
          ${{ github.event.pull_request.title }}
          en juego: token con los permisos por defecto del repo

Archivos revisados: 1. Hallazgos: 5 (critical 2, high 1, medium 2, low 0)
```

Lo grave es la combinación. `pull_request_target` corre con los secretos del repo, y este workflow además descarga el código del PR y le hace `make test`. O sea que cualquiera que abra un PR decide qué comandos se ejecutan ahí dentro. Para rematar, el título del PR va pegado directo en el script y el runner es una máquina propia que no se limpia.

La versión corregida está en [`examples/seguro`](examples/seguro/.github/workflows/pr.yml).

## Lo que revisa

| Regla | Qué busca |
|---|---|
| GHA001 | Código de un PR corriendo con privilegios |
| GHA002 | Títulos, ramas o comentarios que terminan dentro de un script |
| GHA003 | Un token con más permisos de los que necesita |
| GHA004 | Actions de terceros sin fijar por SHA |
| GHA005 | `secrets: inherit` |
| GHA006 | Runners propios abiertos a pull requests |
| GHA007 | `toJSON(secrets)` |
| GHA008 | Comandos inseguros del runner activados |
| GHA009 | `curl` directo a una shell |
| GHA010 | Credenciales escritas en el archivo |
| GHA011 | Artefactos de un PR usados por un workflow con secretos |
| GHA012 a 015 | Configuración floja del repositorio |

Con `pipehawk explain GHA002` te cuenta cómo se abusa esa regla y cómo se corrige.

Los problemas no siempre están en un solo archivo. Por eso PipeHawk cruza workflows entre sí, entra en las actions compuestas y en los workflows reutilizables, y mira los `if:`. Si un job solo corre para gente del equipo, el hallazgo baja de gravedad, pero sigue apareciendo.

## Otras opciones

```bash
pipehawk repo dueño/nombre --deep       # también entra en actions de terceros
pipehawk repo dueño/nombre --settings   # revisa la configuración (tienes que ser admin)
pipehawk scan --format report           # informe en Markdown con diagramas
pipehawk scan --format sarif            # para la pestaña Security (también hay json)
pipehawk scan --fail-on medium          # falla desde esa gravedad, por defecto high
```

Sale con 0 si no hay nada grave, 1 si lo hay y 2 si algo falló. Si no puede leer un archivo lo cuenta como error, porque prefiero eso a que parezca limpio.

Para repos privados usa la variable `GITHUB_TOKEN`. Con permiso de lectura alcanza, salvo para `--settings`.

Si un aviso es intencional, lo callas en la misma línea o en la de arriba:

```yaml
- uses: alguien/action@v1 # pipehawk:ignore GHA004
```

## En CI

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

## Si quieres tocar el código

Las reglas viven en `internal/scan`. Antes de mandar un cambio corre `make check`, que pasa las pruebas y de paso usa PipeHawk contra este mismo repo. Si agregas una regla, agrégale su prueba.

¿Encontraste un fallo de seguridad en la herramienta? Mira [SECURITY.md](SECURITY.md).

Úsalo en repos tuyos o donde te hayan dado permiso. Si ves algo en un proyecto ajeno, avísale en privado a quien lo mantiene.

Licencia MIT.

package scan

// Severity ordena los hallazgos de menor a mayor gravedad.
type Severity int

const (
	Low Severity = iota + 1
	Medium
	High
	Critical
)

var names = map[Severity]string{Low: "low", Medium: "medium", High: "high", Critical: "critical"}

func (s Severity) String() string               { return names[s] }
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// ParseSeverity convierte "high" en High.
func ParseSeverity(v string) (Severity, bool) {
	for s, n := range names {
		if n == v {
			return s, true
		}
	}
	return 0, false
}

// Rule describe un problema: qué es, cómo se abusa y cómo se corrige.
type Rule struct {
	ID, Title, Attack, Fix string
}

// Rules es el catálogo completo, en orden.
var Rules = []Rule{
	{"GHA001", "Código de un PR ejecutado con privilegios",
		"Alguien abre un PR desde un fork y modifica un script de build o de test. El workflow lo descarga y lo ejecuta con los secretos y el token del repositorio base.",
		"Usa el evento pull_request para compilar código externo. Si necesitas permisos, sepáralo en dos workflows y no ejecutes nada del PR en el privilegiado."},
	{"GHA002", "Inyección de comandos por datos del evento",
		"El texto que controla el atacante (título, rama, comentario) se pega dentro del script antes de ejecutarlo. Un título con comillas y punto y coma basta para correr comandos en el runner.",
		"Pasa el valor por una variable de entorno y úsala entre comillas: env: TITLE: ${{ github.event.issue.title }} y luego \"$TITLE\"."},
	{"GHA003", "Permisos del token demasiado amplios",
		"Si cualquier paso se ve comprometido, el GITHUB_TOKEN permite escribir en el repositorio, publicar paquetes o crear releases.",
		"Declara permissions: con lo mínimo, por ejemplo contents: read, y amplía solo en el job que lo necesite."},
	{"GHA004", "Action de terceros sin fijar por SHA",
		"Una etiqueta como v1 se puede mover. Si roban la cuenta del autor, tu pipeline ejecuta el código nuevo sin que cambies nada.",
		"Fija la action al SHA completo del commit y deja la versión en un comentario."},
	{"GHA005", "Todos los secretos heredados a otro workflow",
		"El workflow llamado recibe secretos que no necesita. Comprometerlo equivale a comprometerlos todos.",
		"Pasa uno por uno solo los secretos que el workflow usa."},
	{"GHA006", "Runner propio expuesto a pull requests",
		"Un PR puede ejecutar código en tu máquina, dejar persistencia y saltar a la red interna. El runner no se borra entre ejecuciones.",
		"Usa runners de GitHub para PRs externos, o runners efímeros y aislados."},
	{"GHA007", "Volcado del contexto de secretos",
		"toJSON(secrets) mete todos los secretos en el entorno de un paso. Cualquier dependencia de ese paso puede leerlos.",
		"Referencia únicamente los secretos que hagan falta, por su nombre."},
	{"GHA008", "Comandos inseguros del runner habilitados",
		"Con ACTIONS_ALLOW_UNSECURE_COMMANDS, texto impreso en los logs puede cambiar variables de entorno y el PATH.",
		"Quita la variable y usa los archivos GITHUB_ENV y GITHUB_PATH."},
	{"GHA009", "Script remoto ejecutado sin verificar",
		"Quien controle el servidor, o el camino hasta él, decide qué se ejecuta dentro del pipeline.",
		"Descarga una versión concreta y comprueba su checksum antes de ejecutarla."},
	{"GHA010", "Credencial escrita en el workflow",
		"Cualquiera que lea el repositorio o su historial puede usar la credencial.",
		"Revócala ya, guárdala en GitHub Secrets y limpia el historial."},
}

// Lookup busca una regla por su identificador.
func Lookup(id string) (Rule, bool) {
	for _, r := range Rules {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}

// internal/collector/sysvol/scripts.go
//
// Recherche d'identifiants écrits en clair dans les scripts des GPO et du
// partage NETLOGON. Ces scripts sont lisibles par tout utilisateur du domaine.
//
// L'analyse est ligne à ligne et ne retient qu'un relevé par ligne, la forme
// la plus précise d'abord :
//
//	net-use            net use Z: \\srv\partage MotDePasse /user:DOM\compte
//	net-user           net user compte MotDePasse
//	psexec             psexec \\hôte -u compte -p MotDePasse
//	cmdkey             cmdkey /add:hôte /user:compte /pass:MotDePasse
//	schtasks           schtasks /create … /ru compte /rp MotDePasse
//	mapnetworkdrive    objNet.MapNetworkDrive "Z:", "\\srv\p", False, "compte", "MotDePasse"
//	securestring       ConvertTo-SecureString "MotDePasse" -AsPlainText
//	password-param     -Password "MotDePasse" (ou -Pwd, -PlainPassword)
//	connection-string  …;User ID=compte;Password=MotDePasse;
//	set-variable       set ADMIN_PWD=MotDePasse (batch)
//	assignment         $AdminPassword = "MotDePasse" (PowerShell, VBScript, JScript…)
//
// Une valeur qui est une variable ($x, %x%, (…)), un joker (*) ou un
// gabarit (<…>, ****) n'est pas un secret. Le secret reconnu est remplacé par
// ******** dans l'extrait conservé.
package sysvol

import (
	"path"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/adham-baomar/rempart/internal/model"
)

// scriptExts : extensions des fichiers analysés comme scripts.
var scriptExts = map[string]bool{
	".bat": true, ".cmd": true, ".ps1": true, ".psm1": true, ".psd1": true,
	".vbs": true, ".js": true, ".wsf": true, ".kix": true,
}

// isScript indique si le fichier est un script à analyser. scripts.ini et
// psscripts.ini (paramètres des scripts de GPO) le sont aussi.
func isScript(p string) bool {
	base := strings.ToLower(path.Base(p))
	if base == "scripts.ini" || base == "psscripts.ini" {
		return true
	}
	return scriptExts[path.Ext(base)]
}

const masked = "********"

// maxExcerpt : longueur maximale (en caractères) de l'extrait conservé.
const maxExcerpt = 160

// pwName : identifiant qui se termine par un nom de mot de passe.
const pwName = `[\w$.]*(?:password|passwd|passwort|pwd|mdp|motdepasse|mot_de_passe|secret)\d*`

type secretPattern struct {
	kind string
	re   *regexp.Regexp
	// user : expression optionnelle qui extrait le compte de la ligne.
	user *regexp.Regexp
	// needs : mot (minuscules) qui doit figurer dans la ligne.
	needs string
}

// quoted : valeur entre guillemets doubles, simples, ou jeton nu.
const quoted = `(?:"([^"]*)"|'([^']*)'|([^\s"']+))`

var secretPatterns = []secretPattern{
	{kind: "psexec", needs: "psexec",
		re:   regexp.MustCompile(`(?i)\bpsexec(?:64)?(?:\.exe)?\b.*?\s-p\s+` + quoted),
		user: regexp.MustCompile(`(?i)\s-u\s+(?:"([^"]+)"|(\S+))`)},
	{kind: "cmdkey", needs: "cmdkey",
		re:   regexp.MustCompile(`(?i)\bcmdkey(?:\.exe)?\b.*?/pass:` + quoted),
		user: regexp.MustCompile(`(?i)/user:(?:"([^"]+)"|(\S+))`)},
	{kind: "schtasks", needs: "schtasks",
		re:   regexp.MustCompile(`(?i)\bschtasks(?:\.exe)?\b.*?/rp\s+` + quoted),
		user: regexp.MustCompile(`(?i)/ru\s+(?:"([^"]+)"|(\S+))`)},
	{kind: "mapnetworkdrive", needs: "mapnetworkdrive",
		re: regexp.MustCompile(`(?i)\.MapNetworkDrive\s*\(?\s*(?:"[^"]*"|[\w.]+)\s*,\s*(?:"[^"]*"|[\w.]+)\s*,\s*(?:"[^"]*"|[\w.]+)\s*,\s*(?:"([^"]*)"|[\w.]+)\s*,\s*"([^"]*)"`)},
	{kind: "securestring", needs: "asplaintext",
		re: regexp.MustCompile(`(?i)ConvertTo-SecureString\s+(?:-String\s+)?(?:"([^"]*)"|'([^']*)')`)},
	{kind: "password-param",
		re:   regexp.MustCompile(`(?i)(?:^|[\s=])-(?:password|pwd|plainpassword|pass)\s+` + quoted),
		user: regexp.MustCompile(`(?i)\s-(?:user(?:name)?|u)\s+(?:"([^"]+)"|'([^']+)'|([^\s$"'(]\S*))`)},
	{kind: "set-variable", needs: "set",
		re: regexp.MustCompile(`(?i)^\s*@?set\s+"?` + pwName + `=([^"\r\n]*)"?\s*$`)},
	{kind: "connection-string",
		re:   regexp.MustCompile(`(?i)(?:^|[;"'\s/])(?:password|pwd)\s*=\s*([^;"'\s]+)\s*(?:;|"|'|\s|$)`),
		user: regexp.MustCompile(`(?i)(?:user id|uid|user)\s*[=:]\s*([^;"'\s]+)`)},
	{kind: "assignment",
		re: regexp.MustCompile(`(?i)(?:^|[^\w$.])` + pwName + `\s*=\s*(?:"([^"]*)"|'([^']*)')`)},
}

// firstGroup renvoie le premier groupe non vide d'une correspondance.
func firstGroup(m []string) string {
	for _, g := range m[1:] {
		if g != "" {
			return g
		}
	}
	return ""
}

// notSecret écarte les variables, jokers et gabarits.
func notSecret(v string) bool {
	v = strings.TrimSpace(v)
	if utf8.RuneCountInString(v) < 3 {
		return true
	}
	switch v[0] {
	case '$', '%', '(', '[', '{', '@', '-', '/':
		return true
	}
	if strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">") {
		return true
	}
	if strings.Trim(v, string(v[0])) == "" { // ****, xxxx
		return true
	}
	if strings.HasPrefix(v, "!") && strings.HasSuffix(v, "!") { // !var! (batch)
		return true
	}
	return false
}

// netUse analyse « net use » : le mot de passe est l'argument positionnel qui
// suit le partage UNC (ni lettre de lecteur, ni option, ni « * »).
func netUse(line string) (secret, user string, ok bool) {
	f := strings.Fields(line)
	i := 0
	for ; i+1 < len(f); i++ {
		w := strings.ToLower(strings.TrimPrefix(f[i], "@"))
		if (w == "net" || w == "net.exe" || strings.HasSuffix(w, `\net.exe`)) && strings.EqualFold(f[i+1], "use") {
			break
		}
	}
	if i+1 >= len(f) {
		return "", "", false
	}
	seenShare := false
	for _, t := range f[i+2:] {
		lt := strings.ToLower(t)
		switch {
		case strings.HasPrefix(lt, "/user:") || strings.HasPrefix(lt, "/u:"):
			user = strings.Trim(t[strings.IndexByte(t, ':')+1:], `"`)
		case strings.HasPrefix(t, "/"):
		case strings.HasPrefix(t, `\\`) || strings.HasPrefix(t, `"\\`):
			seenShare = true
		case !seenShare:
			// lettre de lecteur ou « * » avant le partage
		case secret == "" && t != "*" && !notSecret(strings.Trim(t, `"`)):
			secret = strings.Trim(t, `"`)
		}
	}
	return secret, user, secret != ""
}

// netUser analyse « net user compte MotDePasse ».
var netUserRe = regexp.MustCompile(`(?i)(?:^|[\s@\\])net(?:\.exe)?\s+user\s+("[^"]+"|[^\s/"]+)\s+("[^"]+"|[^\s/"]+)`)

// scanLine renvoie le relevé d'une ligne, ou faux.
func scanLine(line string) (model.ScriptSecret, bool) {
	l := strings.ToLower(line)
	hit := func(kind, secret, user string) (model.ScriptSecret, bool) {
		ex := strings.TrimSpace(strings.ReplaceAll(line, secret, masked))
		if utf8.RuneCountInString(ex) > maxExcerpt {
			r := []rune(ex)
			ex = string(r[:maxExcerpt]) + "…"
		}
		return model.ScriptSecret{Kind: kind, UserName: user, Excerpt: ex}, true
	}
	if strings.Contains(l, "net") && strings.Contains(l, " use") {
		if s, u, ok := netUse(line); ok {
			return hit("net-use", s, u)
		}
	}
	if strings.Contains(l, "user") {
		if m := netUserRe.FindStringSubmatch(line); m != nil {
			if s := strings.Trim(m[2], `"`); !notSecret(s) {
				return hit("net-user", s, strings.Trim(m[1], `"`))
			}
		}
	}
	for _, p := range secretPatterns {
		if p.needs != "" && !strings.Contains(l, p.needs) {
			continue
		}
		m := p.re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		secret := firstGroup(m)
		user := ""
		if p.kind == "mapnetworkdrive" {
			secret, user = m[2], m[1]
		}
		if notSecret(secret) {
			continue
		}
		if p.user != nil {
			if um := p.user.FindStringSubmatch(line); um != nil {
				user = firstGroup(um)
			}
		}
		return hit(p.kind, secret, user)
	}
	return model.ScriptSecret{}, false
}

// scanScript relève les identifiants d'un script (texte déjà décodé).
func scanScript(text, file string) []model.ScriptSecret {
	var out []model.ScriptSecret
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if len(line) > 4096 { // ligne minifiée ou binaire : ignorée
			continue
		}
		if s, ok := scanLine(line); ok {
			s.File, s.Line = file, i+1
			out = append(out, s)
		}
	}
	return out
}

// internal/enrich/hygiene.go
//
// Hygiène de l'annuaire (v2.3) : fin de support des systèmes d'exploitation et
// mots de passe écrits dans l'attribut description. Aucune collecte nouvelle :
// operatingSystem, operatingSystemVersion et description sont déjà lus.
package enrich

import (
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Dates de fin de support Microsoft (dernier jour corrigé), vérifiées en
// décembre 2026 sur learn.microsoft.com (cycle de vie, « release health »).
// Les mises à jour de sécurité étendues (ESU) ne sont pas visibles dans
// l'annuaire : une machine couverte par une ESU se traite par une exception.

// Windows Server, par numéro de build (« version (build) » pour 5.x).
var serverSupportEnd = map[int]string{
	3790: "2015-07-14",                                         // 2003, 2003 R2
	6001: "2020-01-14", 6002: "2020-01-14", 6003: "2020-01-14", // 2008
	7600: "2020-01-14", 7601: "2020-01-14", // 2008 R2
	9200:  "2023-10-10", // 2012
	9600:  "2023-10-10", // 2012 R2
	14393: "2027-01-12", // 2016
	17763: "2029-01-09", // 2019
	20348: "2031-10-14", // 2022
	25398: "2025-10-24", // 23H2
	26100: "2034-11-14", // 2025
}

// Windows 10 et 11 hors LTSC : {Famille et Pro, Entreprise et Éducation}.
var clientSupportEnd = map[int][2]string{
	10240: {"2017-05-09", "2017-05-09"},
	10586: {"2017-10-10", "2017-10-10"},
	14393: {"2018-04-10", "2019-04-09"},
	15063: {"2018-10-09", "2019-10-08"},
	16299: {"2019-04-09", "2020-10-13"},
	17134: {"2019-11-12", "2021-05-11"},
	17763: {"2020-11-10", "2021-05-11"},
	18362: {"2020-12-08", "2020-12-08"},
	18363: {"2021-05-11", "2022-05-10"},
	19041: {"2021-12-14", "2021-12-14"},
	19042: {"2022-05-10", "2023-05-09"},
	19043: {"2022-12-13", "2022-12-13"},
	19044: {"2023-06-13", "2024-06-11"},
	19045: {"2025-10-14", "2025-10-14"},
	22000: {"2023-10-10", "2024-10-08"},
	22621: {"2024-10-08", "2025-10-14"},
	22631: {"2025-11-11", "2026-11-10"},
	26100: {"2026-10-13", "2027-10-12"},
	26200: {"2027-10-12", "2028-10-10"},
	26300: {"2028-10-10", "2029-10-09"},
	28000: {"2028-03-14", "2029-03-13"},
}

// Éditions LTSB et LTSC, par build : {Entreprise, IoT Entreprise}.
var ltscSupportEnd = map[int][2]string{
	10240: {"2025-10-14", "2025-10-14"},
	14393: {"2026-10-13", "2026-10-13"},
	17763: {"2029-01-09", "2029-01-09"},
	19044: {"2027-01-12", "2032-01-13"},
	26100: {"2029-10-09", "2034-10-10"},
}

var osVersionPattern = regexp.MustCompile(`^\s*(\d+)\.(\d+)(?:\s*\((\d+)\))?`)

// osSupportEnd renvoie la date de fin de support (AAAA-MM-JJ) d'un système
// Windows, ou vide si elle n'est pas connue (système non Windows, version
// absente ou build inconnu) : un ordinateur n'est jamais déclaré obsolète sur
// une supposition.
func osSupportEnd(name, version string) string {
	low := strings.ToLower(name)
	m := osVersionPattern.FindStringSubmatch(version)
	if !strings.Contains(low, "windows") || m == nil {
		return ""
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	build, _ := strconv.Atoi(m[3])
	if strings.Contains(low, "server") {
		if major == 5 {
			return serverSupportEnd[3790]
		}
		return serverSupportEnd[build]
	}
	switch {
	case major == 5:
		return "2014-04-08" // XP
	case major == 6 && minor == 0:
		return "2017-04-11" // Vista
	case major == 6 && minor == 1:
		return "2020-01-14" // 7
	case major == 6 && minor == 2:
		return "2016-01-12" // 8
	case major == 6 && minor == 3:
		return "2023-01-10" // 8.1
	}
	if strings.Contains(low, "ltsc") || strings.Contains(low, "ltsb") {
		if strings.Contains(low, "iot") {
			return ltscSupportEnd[build][1]
		}
		return ltscSupportEnd[build][0]
	}
	if strings.Contains(low, "enterprise") || strings.Contains(low, "entreprise") || strings.Contains(low, "education") || strings.Contains(low, "éducation") {
		return clientSupportEnd[build][1]
	}
	return clientSupportEnd[build][0]
}

// unsupportedAt indique si le support est terminé à la date de la collecte.
func unsupportedAt(end string, now time.Time) bool {
	t, err := time.Parse("2006-01-02", end)
	return err == nil && now.UTC().After(t.AddDate(0, 0, 1))
}

const secretWords = `(?:mot de passe|mdp|password|passwd|pwd|pass)`

var (
	// « mdp : Valeur », « password=Valeur », « mot de passe initial : Valeur ».
	secretAssigned = regexp.MustCompile(`(?i)(?:^|[^\p{L}])` + secretWords +
		`(?:\s+(?:initial|temporaire|provisoire|temporary|default|par d[ée]faut))?\s*(?::|=|->| is | est )\s*(\S+)`)
	// « mdp Valeur » sans séparateur : la valeur doit avoir l'allure d'un mot de passe.
	secretBare = regexp.MustCompile(`(?i)(?:^|[^\p{L}])(?:mot de passe|mdp|password|passwd|pwd)\s+(\S{6,})`)
	dateLike   = regexp.MustCompile(`^\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}$`)
)

// Mots qui suivent « password : » sans être un mot de passe.
var notSecret = map[string]bool{
	"never": true, "expires": true, "expire": true, "expired": true, "jamais": true, "changed": true, "changer": true,
	"change": true, "reset": true, "none": true, "aucun": true, "required": true, "requis": true, "voir": true,
	"see": true, "yes": true, "oui": true, "non": true, "n/a": true, "vault": true, "coffre": true, "keepass": true,
}

// descriptionHasSecret signale un texte qui paraît contenir un mot de passe. La
// valeur elle-même n'est ni conservée ni recopiée. C'est une heuristique : elle
// ne voit pas un mot de passe écrit sans aucun mot qui l'annonce.
func descriptionHasSecret(text string) bool {
	for _, m := range secretAssigned.FindAllStringSubmatch(text, -1) {
		v := strings.Trim(m[1], `"'«»()[].,;`)
		if len([]rune(v)) >= 4 && !notSecret[strings.ToLower(v)] && !dateLike.MatchString(v) {
			return true
		}
	}
	for _, m := range secretBare.FindAllStringSubmatch(text, -1) {
		v := strings.Trim(m[1], `"'«»()[].,;:`)
		if passwordShaped(v) && !dateLike.MatchString(v) {
			return true
		}
	}
	return false
}

// passwordShaped : au moins une lettre, un chiffre et un caractère spécial.
func passwordShaped(v string) bool {
	var letter, digit, other bool
	for _, r := range v {
		switch {
		case unicode.IsLetter(r):
			letter = true
		case unicode.IsDigit(r):
			digit = true
		default:
			other = true
		}
	}
	return len([]rune(v)) >= 6 && letter && digit && other
}

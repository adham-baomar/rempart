// internal/enrich/gpocontent.go
//
// Contenu des GPO (source smb_gpo_content) : mots de passe des préférences de
// stratégie de groupe (collection gpp_passwords) et identifiants écrits dans
// les scripts des GPO et du partage NETLOGON (collection script_secrets).
//
// Chaque cpassword relevé devient un objet, rattaché à sa GPO (liée ou non,
// partie active ou non) et au compte du domaine qu'il désigne lorsqu'on le
// reconnaît (sAMAccountName, avec ou sans « DOMAINE\ » ou « @domaine »). Un
// compte local (« Administrator (built-in) »…) n'est pas un compte du domaine :
// le même mot de passe est en général posé sur tous les postes visés.
package enrich

import (
	"fmt"
	"strings"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
)

// GPPPassword est un mot de passe de préférence lisible dans SYSVOL.
type GPPPassword struct {
	// Name : « GPO / élément », nom affiché dans les rapports.
	Name  string `json:"name" expr:"name"`
	GPO   string `json:"gpo" expr:"gpo"`
	GPODN string `json:"gpoDn" expr:"gpoDn"`
	// File : chemin relatif au dossier de la GPO ; Path : chemin complet lu.
	File        string `json:"file" expr:"file"`
	Path        string `json:"path" expr:"path"`
	Part        string `json:"part" expr:"part"` // machine ou user
	Kind        string `json:"kind" expr:"kind"` // Groups, Services, ScheduledTasks…
	Element     string `json:"element" expr:"element"`
	Item        string `json:"item" expr:"item"`
	UserName    string `json:"userName" expr:"userName"`
	Action      string `json:"action" expr:"action"`
	Changed     string `json:"changed" expr:"changed"`
	Disabled    bool   `json:"disabled" expr:"disabled"`
	Decryptable bool   `json:"decryptable" expr:"decryptable"`
	// ItemAgeDays : âge de l'élément (attribut changed), -1 si inconnu.
	ItemAgeDays int `json:"itemAgeDays" expr:"itemAgeDays"`
	// Linked : la GPO a au moins un lien actif ; PartEnabled : la partie
	// (ordinateur ou utilisateur) qui porte l'élément n'est pas désactivée.
	Linked      bool `json:"linked" expr:"linked"`
	PartEnabled bool `json:"partEnabled" expr:"partEnabled"`
	// Account : compte du domaine reconnu (sAMAccountName), vide sinon.
	Account        string `json:"account" expr:"account"`
	AccountEnabled bool   `json:"accountEnabled" expr:"accountEnabled"`
	// LocalAccount : aucun compte du domaine ne correspond (compte local).
	LocalAccount bool `json:"localAccount" expr:"localAccount"`
	// Privileged : le compte du domaine est privilégié (Tier 0).
	Privileged    bool     `json:"privileged" expr:"privileged"`
	PrivilegedVia []string `json:"privilegedVia" expr:"privilegedVia"`
	// PasswordChangedSince : le mot de passe du compte du domaine a changé
	// après la dernière modification de l'élément (la valeur stockée est
	// probablement périmée, mais peut encore servir ailleurs).
	PasswordChangedSince bool `json:"passwordChangedSince" expr:"passwordChangedSince"`
	// Status : résumé lisible (compte, état du lien) pour les messages.
	Status string `json:"status" expr:"status"`
}

// gppChangedLayout : format de l'attribut changed des préférences.
const gppChangedLayout = "2006-01-02 15:04:05"

// linkedGPOs renvoie les DN (minuscules) des GPO qui ont au moins un lien actif.
func linkedGPOs(cs *model.Containers) map[string]bool {
	out := map[string]bool{}
	for _, c := range cs.Items {
		for _, l := range model.ParseGPLink(c.GPLink) {
			if !l.Disabled {
				out[strings.ToLower(l.DN)] = true
			}
		}
	}
	return out
}

// accountKey ramène « DOMAINE\nom », « nom@domaine » ou « nom » à « nom » en
// minuscules.
func accountKey(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\\'); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.IndexByte(s, '@'); i > 0 {
		s = s[:i]
	}
	return strings.ToLower(s)
}

// enrichGPPPasswords construit la collection gpp_passwords.
func enrichGPPPasswords(snap *model.Snapshot, accounts []Account, now time.Time) []GPPPassword {
	out := []GPPPassword{}
	cs := snap.Containers
	if cs == nil {
		return out
	}
	byName := map[string]*Account{}
	for i := range accounts {
		byName[strings.ToLower(accounts[i].SAMAccountName)] = &accounts[i]
	}
	linked := linkedGPOs(cs)
	for _, g := range cs.GPOs {
		if g.Content == nil {
			continue
		}
		name := g.DisplayName
		if name == "" {
			name = g.Name
		}
		base := strings.TrimRight(g.FileSysPath, `\`)
		if g.Sysvol != nil && g.Sysvol.Path != "" {
			base = strings.TrimRight(g.Sysvol.Path, `\`)
		}
		for _, p := range g.Content.Passwords {
			e := GPPPassword{
				GPO: name, GPODN: g.DN, File: p.File, Path: base + `\` + strings.ReplaceAll(p.File, "/", `\`),
				Part: p.Part, Kind: p.Kind, Element: p.Element, Item: p.Item, UserName: p.UserName,
				Action: p.Action, Changed: p.Changed, Disabled: p.Disabled, Decryptable: p.Decryptable,
				ItemAgeDays: -1, Linked: linked[strings.ToLower(g.DN)], PrivilegedVia: []string{},
			}
			flag := model.GPOFlagComputerDisabled
			if p.Part == "user" {
				flag = model.GPOFlagUserDisabled
			}
			e.PartEnabled = g.Flags&flag == 0
			item := p.Item
			if item == "" {
				item = p.Element
			}
			e.Name = name + " / " + item
			if t, err := time.Parse(gppChangedLayout, p.Changed); err == nil && !now.Before(t) {
				e.ItemAgeDays = int(now.Sub(t).Hours() / 24)
			}
			if a := byName[accountKey(p.UserName)]; a != nil && p.UserName != "" {
				e.Account, e.AccountEnabled = a.SAMAccountName, a.Enabled
				e.Privileged, e.PrivilegedVia = a.Privileged, a.PrivilegedVia
				if e.PrivilegedVia == nil {
					e.PrivilegedVia = []string{}
				}
				e.PasswordChangedSince = e.ItemAgeDays >= 0 && a.PasswordAgeDays >= 0 && a.PasswordAgeDays < e.ItemAgeDays
			} else {
				e.LocalAccount = true
			}
			e.Status = gppStatus(&e)
			out = append(out, e)
		}
	}
	return out
}

func gppStatus(e *GPPPassword) string {
	var parts []string
	switch {
	case e.Privileged:
		parts = append(parts, "compte du domaine PRIVILÉGIÉ ("+strings.Join(e.PrivilegedVia, ", ")+")")
	case e.Account != "" && !e.AccountEnabled:
		parts = append(parts, "compte du domaine désactivé")
	case e.Account != "":
		parts = append(parts, "compte du domaine")
	default:
		parts = append(parts, "compte local")
	}
	if e.PasswordChangedSince {
		parts = append(parts, "mot de passe du compte changé depuis")
	}
	switch {
	case !e.Linked:
		parts = append(parts, "GPO non liée")
	case !e.PartEnabled:
		parts = append(parts, "partie "+e.Part+" désactivée")
	case e.Disabled:
		parts = append(parts, "élément désactivé")
	default:
		parts = append(parts, "GPO appliquée")
	}
	return strings.Join(parts, ", ")
}

// ScriptSecret est un identifiant écrit en clair dans un script de GPO ou du
// partage NETLOGON (collection script_secrets).
type ScriptSecret struct {
	// Name : « emplacement : fichier:ligne », nom affiché dans les rapports.
	Name string `json:"name" expr:"name"`
	// Location : « GPO » ou « NETLOGON » ; GPO et GPODN vides pour NETLOGON.
	Location string `json:"location" expr:"location"`
	GPO      string `json:"gpo" expr:"gpo"`
	GPODN    string `json:"gpoDn" expr:"gpoDn"`
	File     string `json:"file" expr:"file"`
	Path     string `json:"path" expr:"path"`
	Line     int    `json:"line" expr:"line"`
	Kind     string `json:"kind" expr:"kind"`
	UserName string `json:"userName" expr:"userName"`
	Excerpt  string `json:"excerpt" expr:"excerpt"`
	// Linked et PartEnabled : comme pour gpp_passwords (vrais pour NETLOGON).
	Linked      bool `json:"linked" expr:"linked"`
	PartEnabled bool `json:"partEnabled" expr:"partEnabled"`
	// Account, AccountEnabled, Privileged, PrivilegedVia : compte du domaine
	// reconnu dans la ligne, s'il y en a un.
	Account        string   `json:"account" expr:"account"`
	AccountEnabled bool     `json:"accountEnabled" expr:"accountEnabled"`
	Privileged     bool     `json:"privileged" expr:"privileged"`
	PrivilegedVia  []string `json:"privilegedVia" expr:"privilegedVia"`
	// Status : résumé lisible pour les messages.
	Status string `json:"status" expr:"status"`
}

// enrichScriptSecrets construit la collection script_secrets et renvoie le
// nombre de scripts analysés.
func enrichScriptSecrets(snap *model.Snapshot, accounts []Account) ([]ScriptSecret, int) {
	out := []ScriptSecret{}
	scripts := 0
	byName := map[string]*Account{}
	for i := range accounts {
		byName[strings.ToLower(accounts[i].SAMAccountName)] = &accounts[i]
	}
	add := func(e ScriptSecret, s model.ScriptSecret, base string) {
		e.File, e.Line, e.Kind, e.UserName, e.Excerpt = s.File, s.Line, s.Kind, s.UserName, s.Excerpt
		e.Path = base + `\` + strings.ReplaceAll(s.File, "/", `\`)
		e.PrivilegedVia = []string{}
		if a := byName[accountKey(s.UserName)]; a != nil && s.UserName != "" {
			e.Account, e.AccountEnabled, e.Privileged = a.SAMAccountName, a.Enabled, a.Privileged
			if a.PrivilegedVia != nil {
				e.PrivilegedVia = a.PrivilegedVia
			}
		}
		where := "NETLOGON"
		if e.Location == "GPO" {
			where = e.GPO
		}
		e.Name = fmt.Sprintf("%s : %s:%d", where, s.File, s.Line)
		var parts []string
		switch {
		case e.Privileged:
			parts = append(parts, "compte du domaine PRIVILÉGIÉ ("+strings.Join(e.PrivilegedVia, ", ")+")")
		case e.Account != "" && !e.AccountEnabled:
			parts = append(parts, "compte du domaine désactivé")
		case e.Account != "":
			parts = append(parts, "compte du domaine")
		case s.UserName != "":
			parts = append(parts, "compte non reconnu dans l'annuaire")
		default:
			parts = append(parts, "compte non nommé")
		}
		switch {
		case e.Location != "GPO":
			parts = append(parts, "partage NETLOGON")
		case !e.Linked:
			parts = append(parts, "GPO non liée")
		case !e.PartEnabled:
			parts = append(parts, "partie désactivée")
		default:
			parts = append(parts, "GPO appliquée")
		}
		e.Status = strings.Join(parts, ", ")
		out = append(out, e)
	}
	if cs := snap.Containers; cs != nil {
		linked := linkedGPOs(cs)
		for _, g := range cs.GPOs {
			if g.Content == nil {
				continue
			}
			scripts += g.Content.Scripts
			name := g.DisplayName
			if name == "" {
				name = g.Name
			}
			base := strings.TrimRight(g.FileSysPath, `\`)
			if g.Sysvol != nil && g.Sysvol.Path != "" {
				base = strings.TrimRight(g.Sysvol.Path, `\`)
			}
			for _, s := range g.Content.Secrets {
				flag := model.GPOFlagComputerDisabled
				if strings.HasPrefix(strings.ToLower(s.File), "user/") {
					flag = model.GPOFlagUserDisabled
				}
				add(ScriptSecret{Location: "GPO", GPO: name, GPODN: g.DN, Linked: linked[strings.ToLower(g.DN)],
					PartEnabled: g.Flags&flag == 0}, s, base)
			}
		}
	}
	if nl := snap.Netlogon; nl != nil {
		scripts += nl.Scripts
		for _, s := range nl.Secrets {
			add(ScriptSecret{Location: "NETLOGON", Linked: true, PartEnabled: true}, s, strings.TrimRight(nl.Path, `\`))
		}
	}
	return out, scripts
}

// gposRead compte les GPO dont le contenu a été lu (objets examinés par les
// règles de gpp_passwords, qui sinon afficheraient le nombre de relevés).
func gposRead(snap *model.Snapshot) int {
	n := 0
	if snap.Containers != nil {
		for _, g := range snap.Containers.GPOs {
			if g.Content != nil {
				n++
			}
		}
	}
	return n
}

// securityTemplatesRead compte les GPO dont le modèle de sécurité (GptTmpl.inf)
// a été lu : objets examinés par les règles de gpo_user_rights.
func securityTemplatesRead(snap *model.Snapshot) int {
	n := 0
	if snap.Containers != nil {
		for _, g := range snap.Containers.GPOs {
			if g.Content != nil && g.Content.SecurityTemplate {
				n++
			}
		}
	}
	return n
}

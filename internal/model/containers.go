// internal/model/containers.go
//
// Conteneurs de la partition du domaine (racine du domaine, UO, conteneurs,
// Builtin), objets GPO (groupPolicyContainer) et AdminSDHolder. Ils servent à
// l'analyse des chemins de contrôle : une ACL héritée d'une UO, une GPO liée à
// une UO qui contient un DC, ou une ACE ajoutée sur AdminSDHolder donnent le
// contrôle d'objets Tier 0 sans toucher à leurs propres ACL.
package model

import (
	"strings"
)

// SourceLDAPContainers : UO, conteneurs, GPO et AdminSDHolder lus.
const SourceLDAPContainers = "ldap_containers"

// Containers regroupe les objets structurels du domaine.
type Containers struct {
	// Items : racine du domaine (domainDNS), UO, conteneurs et Builtin.
	Items []Container `json:"items"`
	GPOs  []GPO       `json:"gpos"`
	// AdminSDHolder : modèle d'ACL que SDProp recopie toutes les 60 minutes
	// sur les comptes et groupes protégés (adminCount = 1). Nil s'il est illisible.
	AdminSDHolder *Object `json:"admin_sd_holder,omitempty"`
}

// Valeurs de gPOptions.
const GPOptionsBlockInheritance = 1

// Container est une UO, un conteneur ou la racine du domaine.
type Container struct {
	Object
	// GPLink : valeur brute de gPLink (voir ParseGPLink).
	GPLink    string `json:"gp_link,omitempty"`
	GPOptions int    `json:"gp_options,omitempty"`
}

// HasClass indique si l'objet appartient à la classe class.
func (o Object) HasClass(class string) bool {
	for _, c := range o.ObjectClass {
		if strings.EqualFold(c, class) {
			return true
		}
	}
	return false
}

// BlocksInheritance indique si l'UO bloque l'héritage des GPO.
func (c Container) BlocksInheritance() bool { return c.GPOptions&GPOptionsBlockInheritance != 0 }

// GPO est un objet groupPolicyContainer (CN={GUID},CN=Policies,CN=System,…).
type GPO struct {
	Object
	DisplayName string `json:"display_name,omitempty"`
	FileSysPath string `json:"file_sys_path,omitempty"` // gPCFileSysPath (SYSVOL)
	// Flags : 1 = partie utilisateur désactivée, 2 = partie ordinateur désactivée.
	Flags   int `json:"flags,omitempty"`
	Version int `json:"version,omitempty"`
	// Sysvol : ACL du dossier de la GPO dans SYSVOL (source smb_sysvol). Les
	// fichiers de la GPO s'y trouvent : pouvoir y écrire revient à modifier la
	// GPO, quels que soient les droits sur l'objet de l'annuaire.
	Sysvol *SysvolACL `json:"sysvol,omitempty"`
	// Content : contenu des fichiers de la GPO dans SYSVOL (source
	// smb_gpo_content) : mots de passe des préférences…
	Content *GPOContent `json:"content,omitempty"`
}

// SysvolACL décrit les permissions du dossier d'une GPO dans SYSVOL.
type SysvolACL struct {
	Path string `json:"path"` // chemin UNC lu (via le DC interrogé)
	// SecurityDescriptor : descripteur auto-relatif du dossier racine
	// (OWNER|GROUP|DACL). Vide si Error est renseigné.
	SecurityDescriptor []byte `json:"security_descriptor,omitempty"`
	// Entries : fichiers et sous-dossiers dont la DACL ne se résume pas à
	// l'héritage du dossier racine (ACE explicites ou héritage coupé).
	Entries []SysvolEntry `json:"entries,omitempty"`
	// Truncated : le parcours s'est arrêté à la limite d'entrées.
	Truncated bool   `json:"truncated,omitempty"`
	Error     string `json:"error,omitempty"`
}

// SysvolEntry est un fichier ou dossier de GPO aux permissions propres.
type SysvolEntry struct {
	Path               string `json:"path"` // relatif au dossier de la GPO
	Dir                bool   `json:"dir,omitempty"`
	SecurityDescriptor []byte `json:"security_descriptor"`
}

// Valeurs de GPO.Flags.
const (
	GPOFlagUserDisabled     = 1
	GPOFlagComputerDisabled = 2
)

// GPOLink est un lien de GPO lu dans gPLink.
type GPOLink struct {
	DN       string `json:"dn"` // DN de la GPO
	Disabled bool   `json:"disabled,omitempty"`
	Enforced bool   `json:"enforced,omitempty"` // « appliqué » : ignore le blocage d'héritage
}

// ParseGPLink décode la valeur de gPLink, de la forme
//
//	[LDAP://cn={GUID},cn=policies,cn=system,DC=corp,DC=local;0][LDAP://…;2]
//
// L'option est un masque : 1 = lien désactivé, 2 = lien appliqué. Les entrées
// mal formées sont ignorées (gPLink est souvent édité à la main par des scripts).
// Les liens sont renvoyés dans l'ordre de l'attribut.
func ParseGPLink(s string) []GPOLink {
	var out []GPOLink
	for {
		start := strings.IndexByte(s, '[')
		if start < 0 {
			return out
		}
		end := strings.IndexByte(s[start:], ']')
		if end < 0 {
			return out
		}
		entry := s[start+1 : start+end]
		s = s[start+end+1:]

		sep := strings.LastIndexByte(entry, ';')
		if sep < 0 {
			continue
		}
		path, opt := entry[:sep], strings.TrimSpace(entry[sep+1:])
		if len(path) < 7 || !strings.EqualFold(path[:7], "LDAP://") {
			continue
		}
		dn := strings.TrimSpace(path[7:])
		if dn == "" {
			continue
		}
		n := 0
		for _, r := range opt {
			if r < '0' || r > '9' {
				n = -1
				break
			}
			n = n*10 + int(r-'0')
			if n > 1<<16 {
				break
			}
		}
		if n < 0 {
			continue
		}
		out = append(out, GPOLink{DN: dn, Disabled: n&1 != 0, Enforced: n&2 != 0})
	}
}

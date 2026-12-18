// internal/model/forest.go
//
// Forêt Active Directory : liste des domaines lue dans la partition de
// configuration (objets crossRef de CN=Partitions) et contrôleurs de domaine
// connus (objets nTDSDSA de CN=Sites). Elle est recopiée dans chaque snapshot
// (champ forest, source ldap_forest).
//
// Une collecte de forêt (« rempart collect --forest ») écrit un fichier unique,
// ForestBundle, qui regroupe un snapshot complet par domaine. Chaque snapshot y
// reste identique à celui d'une collecte simple : l'analyse d'un domaine ne
// dépend pas de la façon dont il a été collecté.
package model

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

// SourceLDAPForest : domaines de la forêt lus dans la partition de configuration.
const SourceLDAPForest = "ldap_forest"

// KindForest identifie un fichier de collecte de forêt (champ kind).
const KindForest = "forest"

// Forest décrit la forêt telle que la voit la partition de configuration.
type Forest struct {
	// RootDomain : nom DNS du domaine racine de la forêt.
	RootDomain      string `json:"root_domain"`
	FunctionalLevel int    `json:"functional_level"`
	// Domains : domaines de la forêt, racine en premier puis par nom DNS.
	Domains []ForestDomain `json:"domains"`
	// RecycleBin : état de la corbeille Active Directory (fonctionnalité
	// facultative « Recycle Bin Feature », v1.8). Nil si illisible ou non lue.
	RecycleBin *RecycleBinState `json:"recycle_bin,omitempty"`
}

// RecycleBinState est l'état de la fonctionnalité facultative de la corbeille
// AD : msDS-EnabledFeatureBL de CN=Recycle Bin Feature,CN=Optional Features,
// CN=Directory Service,CN=Windows NT,CN=Services,<configuration>. Activée si
// elle l'est dans au moins un périmètre (la forêt). L'activation est
// irréversible.
type RecycleBinState struct {
	Present bool     `json:"present"`
	Enabled bool     `json:"enabled"`
	Scopes  []string `json:"scopes,omitempty"`
	// FunctionalLevelRequired : niveau fonctionnel de forêt exigé (msDS-RequiredForestBehaviorVersion).
	FunctionalLevelRequired int `json:"functional_level_required,omitempty"`
}

// ForestDomain est un domaine de la forêt (crossRef avec FLAG_CR_NTDS_DOMAIN).
type ForestDomain struct {
	DNSName     string `json:"dns_name"`
	NetBIOSName string `json:"netbios_name,omitempty"`
	// DN : partition du domaine (nCName).
	DN string `json:"dn"`
	// Parent : nom DNS du domaine parent (trustParent) ; vide pour une racine
	// d'arborescence.
	Parent string `json:"parent,omitempty"`
	// Root : domaine racine de la forêt.
	Root bool `json:"root,omitempty"`
	// TreeRoot : racine d'une arborescence (domaine racine compris).
	TreeRoot bool `json:"tree_root,omitempty"`
	// Disabled : crossRef désactivé (domaine pré-créé, pas encore promu).
	Disabled bool `json:"disabled,omitempty"`
	// DCs : contrôleurs de domaine enregistrés dans CN=Sites.
	DCs []ForestDC `json:"dcs,omitempty"`
}

// ForestDC est un contrôleur de domaine déclaré dans la configuration.
type ForestDC struct {
	Host string `json:"host"` // dNSHostName de l'objet server
	Site string `json:"site,omitempty"`
	RODC bool   `json:"rodc,omitempty"`
	GC   bool   `json:"gc,omitempty"`
}

// Domain renvoie le domaine de nom DNS name (insensible à la casse).
func (f *Forest) Domain(name string) *ForestDomain {
	if f == nil {
		return nil
	}
	for i := range f.Domains {
		if strings.EqualFold(f.Domains[i].DNSName, name) {
			return &f.Domains[i]
		}
	}
	return nil
}

// Sort range les domaines (racine, puis nom DNS) et les DC (nom).
func (f *Forest) Sort() {
	for i := range f.Domains {
		dcs := f.Domains[i].DCs
		sort.Slice(dcs, func(a, b int) bool { return dcs[a].Host < dcs[b].Host })
	}
	sort.SliceStable(f.Domains, func(a, b int) bool {
		da, db := f.Domains[a], f.Domains[b]
		if da.Root != db.Root {
			return da.Root
		}
		return da.DNSName < db.DNSName
	})
}

// WritableDCs renvoie les DC accessibles en écriture du domaine.
func (d ForestDomain) WritableDCs() []string {
	var out []string
	for _, dc := range d.DCs {
		if !dc.RODC && dc.Host != "" {
			out = append(out, dc.Host)
		}
	}
	return out
}

// ForestBundle est le fichier écrit par une collecte de forêt.
type ForestBundle struct {
	SchemaVersion int        `json:"schema_version"`
	Kind          string     `json:"kind"` // toujours KindForest
	Meta          ForestMeta `json:"meta"`
	Forest        Forest     `json:"forest"`
	// Domains : un snapshot complet par domaine collecté, dans l'ordre de
	// Forest.Domains. Un domaine en échec n'y figure pas (voir Meta.Errors).
	Domains []*Snapshot `json:"domains"`
}

// ForestMeta décrit la collecte de forêt.
type ForestMeta struct {
	ToolVersion string        `json:"tool_version"`
	StartedAt   time.Time     `json:"started_at"`
	Duration    time.Duration `json:"duration_ns"`
	// Errors : domaines non collectés (DC injoignable, refus d'accès…).
	Errors   []DomainError `json:"errors,omitempty"`
	Warnings []string      `json:"warnings,omitempty"`
}

// DomainError trace un domaine de la forêt qui n'a pas pu être collecté.
type DomainError struct {
	Domain  string `json:"domain"`
	Message string `json:"message"`
}

// Snapshot renvoie le snapshot du domaine name, ou nil.
func (b *ForestBundle) Snapshot(name string) *Snapshot {
	for _, s := range b.Domains {
		if strings.EqualFold(s.Domain.DNSName, name) {
			return s
		}
	}
	return nil
}

// DomainNames renvoie les noms des domaines collectés.
func (b *ForestBundle) DomainNames() []string {
	out := make([]string, 0, len(b.Domains))
	for _, s := range b.Domains {
		out = append(out, s.Domain.DNSName)
	}
	return out
}

// WriteJSON écrit le fichier de forêt (indenté si indent est vrai).
func (b *ForestBundle) WriteJSON(w io.Writer, indent bool) error {
	b.SchemaVersion = SchemaVersion
	b.Kind = KindForest
	for _, s := range b.Domains {
		if s.SchemaVersion == 0 {
			s.SchemaVersion = SchemaVersion
		}
	}
	bw := bufio.NewWriterSize(w, 1<<20)
	enc := json.NewEncoder(bw)
	if indent {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(b); err != nil {
		return fmt.Errorf("écriture du fichier de forêt : %w", err)
	}
	return bw.Flush()
}

// Input est le contenu d'un fichier lu par ReadInput : un snapshot de domaine
// ou une collecte de forêt (exactement l'un des deux).
type Input struct {
	Snapshot *Snapshot
	Forest   *ForestBundle
}

// Snapshots renvoie les snapshots contenus (un seul pour un domaine).
func (in Input) Snapshots() []*Snapshot {
	if in.Forest != nil {
		return in.Forest.Domains
	}
	return []*Snapshot{in.Snapshot}
}

// Select renvoie le snapshot du domaine name. Pour un snapshot de domaine,
// name doit être vide ou désigner ce domaine.
func (in Input) Select(name string) (*Snapshot, error) {
	if in.Forest == nil {
		if name != "" && !strings.EqualFold(name, in.Snapshot.Domain.DNSName) {
			return nil, fmt.Errorf("le snapshot porte sur %s, pas sur %s", in.Snapshot.Domain.DNSName, name)
		}
		return in.Snapshot, nil
	}
	if name == "" {
		return nil, fmt.Errorf("collecte de forêt (%s) : préciser le domaine avec --domain", strings.Join(in.Forest.DomainNames(), ", "))
	}
	if s := in.Forest.Snapshot(name); s != nil {
		return s, nil
	}
	return nil, fmt.Errorf("domaine %s absent de la collecte de forêt (domaines collectés : %s)", name, strings.Join(in.Forest.DomainNames(), ", "))
}

// ReadInput lit un snapshot de domaine ou un fichier de forêt et vérifie sa
// version (celle du fichier et celle de chaque snapshot).
func ReadInput(r io.Reader) (Input, error) {
	data, err := io.ReadAll(bufio.NewReaderSize(r, 1<<20))
	if err != nil {
		return Input{}, fmt.Errorf("lecture du snapshot : %w", err)
	}
	var probe struct {
		SchemaVersion int    `json:"schema_version"`
		Kind          string `json:"kind"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return Input{}, fmt.Errorf("lecture du snapshot : %w", err)
	}
	switch probe.Kind {
	case "":
		s, err := ReadSnapshot(bytes.NewReader(data))
		if err != nil {
			return Input{}, err
		}
		return Input{Snapshot: s}, nil
	case KindForest:
		if err := checkVersion(probe.SchemaVersion, "fichier de forêt"); err != nil {
			return Input{}, err
		}
		var b ForestBundle
		if err := json.Unmarshal(data, &b); err != nil {
			return Input{}, fmt.Errorf("lecture du fichier de forêt : %w", err)
		}
		if len(b.Domains) == 0 {
			return Input{}, errors.New("fichier de forêt sans aucun domaine collecté")
		}
		for _, s := range b.Domains {
			if s == nil {
				return Input{}, errors.New("fichier de forêt : snapshot de domaine vide")
			}
			if err := checkVersion(s.SchemaVersion, "snapshot de "+s.Domain.DNSName); err != nil {
				return Input{}, err
			}
		}
		return Input{Forest: &b}, nil
	default:
		return Input{}, fmt.Errorf("type de fichier %q inconnu : mettre rempart à jour", probe.Kind)
	}
}

func checkVersion(v int, what string) error {
	switch {
	case v == 0:
		return fmt.Errorf("%s sans schema_version : ce n'est pas un fichier rempart", what)
	case v > SchemaVersion:
		return fmt.Errorf("%s au format %d, plus récent que ce binaire (format %d) : mettre rempart à jour", what, v, SchemaVersion)
	case v < SchemaVersion:
		return fmt.Errorf("%s au format %d, plus pris en charge (format %d) : refaire la collecte", what, v, SchemaVersion)
	}
	return nil
}

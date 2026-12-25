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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"
	"time"
)

// SourceLDAPForest : domaines de la forêt lus dans la partition de configuration.
const SourceLDAPForest = "ldap_forest"

// Sources ajoutées en v2.2. Un snapshot antérieur ne les porte pas : les
// règles qui les exigent y sont « non évaluées », jamais « conformes ».
const (
	// SourceLDAPCertMap : altSecurityIdentities des comptes lu.
	SourceLDAPCertMap = "ldap_certmap"
	// SourceLDAPDSHeuristics : dSHeuristics de CN=Directory Service lu.
	SourceLDAPDSHeuristics = "ldap_dsheuristics"
	// SourceLDAPKDS : au moins une clé racine KDS lue avec son descripteur.
	SourceLDAPKDS = "ldap_kds"
	// SourceLegacyProtocols : SMBv1 et WDigest relevés (GPO et registre des DC).
	SourceLegacyProtocols = "legacy_protocols"
)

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
	// DSHeuristics : valeur de dSHeuristics ; nil = non lue, vide = non
	// définie (v2.2).
	DSHeuristics *string `json:"ds_heuristics,omitempty"`
	// KDSRootKeys : clés racine du service de distribution de clés (gMSA,
	// dMSA). Seuls le nom et le descripteur sont lus, jamais la clé (v2.2).
	KDSRootKeys []Object `json:"kds_root_keys,omitempty"`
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
	if err := writeStream(bw, b, indent); err != nil {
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
// version (celle du fichier et celle de chaque snapshot). Le fichier est décodé
// en flux : il n'est jamais chargé d'un bloc en mémoire.
func ReadInput(r io.Reader) (Input, error) {
	var (
		s              Snapshot
		b              ForestBundle
		kind           string
		meta, forest   json.RawMessage
		dec            = json.NewDecoder(bufio.NewReaderSize(r, 1<<20))
		snapshot       = reflect.ValueOf(&s).Elem()
		fields, stream = streamFields(snapshot.Type())
	)
	if !stream {
		return Input{}, errors.New("lecture du snapshot : format interne non pris en charge")
	}
	if err := expectDelim(dec, '{'); err != nil {
		return Input{}, fmt.Errorf("lecture du snapshot : %w", err)
	}
	// Le type du fichier n'est connu qu'à la lecture de « kind » : « meta » et
	// « forest », présents dans les deux formats avec des types différents ou
	// non, sont gardés bruts (ils sont petits) et décodés à la fin.
	err := readObject(dec, func(key string) error {
		switch {
		case strings.EqualFold(key, "kind"):
			return dec.Decode(&kind)
		case strings.EqualFold(key, "domains"):
			return readValue(dec, reflect.ValueOf(&b.Domains).Elem())
		case strings.EqualFold(key, "meta"):
			return dec.Decode(&meta)
		case strings.EqualFold(key, "forest"):
			return dec.Decode(&forest)
		}
		if f, ok := lookupField(fields, key); ok {
			return readValue(dec, snapshot.Field(f.index))
		}
		var skip json.RawMessage
		return dec.Decode(&skip)
	})
	if err == nil {
		switch _, e := dec.Token(); {
		case errors.Is(e, io.EOF):
		case e != nil: // lecture interrompue : fichier chiffré tronqué ou altéré
			err = e
		default:
			err = errors.New("données après la fin du document")
		}
	}
	if err != nil {
		return Input{}, fmt.Errorf("lecture du snapshot : %w", err)
	}
	decode := func(raw json.RawMessage, v any) error {
		if raw == nil {
			return nil
		}
		if err := json.Unmarshal(raw, v); err != nil {
			return fmt.Errorf("lecture du snapshot : %w", err)
		}
		return nil
	}
	switch kind {
	case "":
		if err := errors.Join(decode(meta, &s.Meta), decode(forest, &s.Forest)); err != nil {
			return Input{}, err
		}
		if err := checkSnapshotVersion(s.SchemaVersion); err != nil {
			return Input{}, err
		}
		return Input{Snapshot: &s}, nil
	case KindForest:
		if err := checkVersion(s.SchemaVersion, "fichier de forêt"); err != nil {
			return Input{}, err
		}
		if err := errors.Join(decode(meta, &b.Meta), decode(forest, &b.Forest)); err != nil {
			return Input{}, err
		}
		b.SchemaVersion, b.Kind = s.SchemaVersion, kind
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
		return Input{}, fmt.Errorf("type de fichier %q inconnu : mettre rempart à jour", kind)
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

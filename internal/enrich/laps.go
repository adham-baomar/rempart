// internal/enrich/laps.go
//
// Lecteurs des mots de passe LAPS (collection laps_readers).
//
// Le mot de passe de l'administrateur local géré par LAPS est stocké sur le
// compte ordinateur : ms-Mcs-AdmPwd (LAPS historique, extension de schéma),
// msLAPS-Password (Windows LAPS, en clair), msLAPS-EncryptedPassword (Windows
// LAPS, chiffré) et msLAPS-EncryptedDSRMPassword (mot de passe DSRM d'un
// contrôleur de domaine). Ces attributs sont confidentiels : les lire exige
// ReadProperty et ControlAccess, accordés par une ACE sur l'attribut, par
// « Tous les droits étendus » ou par le contrôle total de l'objet.
//
// Lire le mot de passe, c'est être administrateur local de l'ordinateur, donc
// en extraire les secrets : compte ordinateur, sessions ouvertes par les
// administrateurs. Dans les chemins de contrôle (controls.go), chaque lecteur
// non privilégié reçoit une arête ReadLAPSPassword vers l'ordinateur.
//
// Les GUID de ces attributs sont propres à la forêt (extension de schéma) :
// ils sont lus dans le schéma collecté (source ldap_schema). Sans schéma, ou
// si LAPS n'a jamais étendu le schéma, aucun lecteur n'est calculé.
//
// Pour un mot de passe chiffré, la lecture ne suffit pas : il faut aussi être
// le principal de déchiffrement fixé par la stratégie LAPS (Domain Admins par
// défaut). Les délégations usuelles (Set-LapsADReadPasswordPermission)
// accordent la lecture des attributs en clair et chiffrés : chaque lecteur est
// donc rapporté avec les attributs qu'il peut lire.
package enrich

import (
	"fmt"
	"sort"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// Attributs de mot de passe LAPS, par nature de LAPS (Computer.LAPS).
var lapsAttributeNames = map[string][]string{
	"legacy":  {"ms-Mcs-AdmPwd"},
	"windows": {"msLAPS-Password", "msLAPS-EncryptedPassword", "msLAPS-EncryptedDSRMPassword"},
}

type lapsAttr struct {
	name         string
	guid         winsec.GUID
	confidential bool
}

// lapsAttributes renvoie, pour une nature de LAPS, les attributs présents
// dans le schéma collecté.
func lapsAttributes(ix *model.SchemaIndex, kind string) []lapsAttr {
	var out []lapsAttr
	if ix == nil {
		return out
	}
	for _, n := range lapsAttributeNames[kind] {
		if a, ok := ix.Attribute(n); ok && !a.SchemaIDGUID.IsZero() {
			out = append(out, lapsAttr{name: a.Name, guid: a.SchemaIDGUID, confidential: a.Confidential()})
		}
	}
	return out
}

// lapsReader est un principal capable de lire au moins un attribut LAPS.
type lapsReader struct {
	p     *Principal
	attrs []string
}

// lapsReaders rejoue le contrôle d'accès de chaque principal cité par la DACL
// de l'ordinateur sur chaque attribut LAPS.
func (d *Directory) lapsReaders(raw []byte, attrs []lapsAttr, ix *model.SchemaIndex) ([]lapsReader, error) {
	if len(attrs) == 0 {
		return nil, nil
	}
	desc, err := winsec.ParseSecurityDescriptor(raw)
	if err != nil {
		return nil, fmt.Errorf("descripteur illisible : %w", err)
	}
	candidates := map[string]winsec.SID{}
	if desc.HasUnprotectiveDACL() {
		candidates[sidEveryone.String()] = sidEveryone
	} else {
		for _, a := range desc.DACL.ACEs {
			if a.Type.IsAllow() && !a.Type.IsCallback() && a.AppliesToObject() && !isPlaceholder(a.SID) {
				candidates[a.SID.String()] = a.SID
			}
		}
	}
	keys := make([]string, 0, len(candidates))
	for k := range candidates {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []lapsReader
	for _, k := range keys {
		sid := candidates[k]
		tok := d.Token(sid)
		holds := func(s winsec.SID) bool { return tok[s.String()] }
		var can []string
		for _, a := range attrs {
			want := winsec.RightDSReadProperty
			if a.confidential {
				want |= winsec.RightDSControlAccess
			}
			types := []winsec.GUID{a.guid}
			if ix != nil {
				types = ix.CoveringObjectTypes(a.guid)
			}
			if ok, _ := desc.EvaluateTypes(want, types, holds); ok {
				can = append(can, a.name)
			}
		}
		if len(can) > 0 {
			out = append(out, lapsReader{p: d.Lookup(sid), attrs: can})
		}
	}
	return out, nil
}

// LAPSReader est un principal autorisé à lire le mot de passe LAPS d'un ordinateur.
type LAPSReader struct {
	Name       string   `json:"name" expr:"name"`
	SID        string   `json:"sid" expr:"sid"`
	Kind       string   `json:"kind" expr:"kind"`
	Tier       string   `json:"tier" expr:"tier"`
	Privileged bool     `json:"privileged" expr:"privileged"`
	OpenToAll  bool     `json:"openToAll" expr:"openToAll"`
	Attributes []string `json:"attributes" expr:"attributes"` // attributs LAPS lisibles
}

// LAPSComputer est un ordinateur géré par LAPS avec les lecteurs de son mot de passe.
type LAPSComputer struct {
	SAMAccountName    string `json:"sAMAccountName" expr:"sAMAccountName"`
	DistinguishedName string `json:"distinguishedName" expr:"distinguishedName"`
	SID               string `json:"sid" expr:"sid"`
	Enabled           bool   `json:"enabled" expr:"enabled"`
	Role              string `json:"role" expr:"role"` // dc, server, workstation
	RoleLabel         string `json:"roleLabel" expr:"roleLabel"`
	Tier              string `json:"tier" expr:"tier"`
	Privileged        bool   `json:"privileged" expr:"privileged"`
	LAPS              string `json:"laps" expr:"laps"` // legacy ou windows
	// ACLRead : la DACL de l'ordinateur et les attributs LAPS du schéma ont été lus.
	ACLRead       bool         `json:"aclRead" expr:"aclRead"`
	ReaderDetails []LAPSReader `json:"readerDetails" expr:"readerDetails"`
	// Readers : noms de tous les lecteurs, privilégiés compris.
	Readers []string `json:"readers" expr:"readers"`
	// OpenReaders : lecteurs ouverts à tous.
	OpenReaders []string `json:"openReaders" expr:"openReaders"`
	// OutsideTier0Readers : lecteurs ni privilégiés ni Tier 0, ouverts à tous exclus.
	OutsideTier0Readers []string `json:"outsideTier0Readers" expr:"outsideTier0Readers"`
	// UntieredReaders : lecteurs sans tier (ni privilégiés, ni rangés sous une
	// UO de tiering), ouverts à tous exclus.
	UntieredReaders []string `json:"untieredReaders" expr:"untieredReaders"`
}

// enrichLAPSReaders construit la collection laps_readers : un élément par
// ordinateur actif ou non dont LAPS a publié un mot de passe. Les comptes,
// ordinateurs et groupes doivent déjà porter leur tier.
func enrichLAPSReaders(snap *model.Snapshot, d *Directory, ix *model.SchemaIndex, users []User, computers []Computer, groups []Group) []LAPSComputer {
	tiers := map[string]string{}
	kinds := map[string]string{}
	for _, u := range users {
		tiers[u.SID], kinds[u.SID] = u.Tier, u.Kind
	}
	for _, c := range computers {
		tiers[c.SID], kinds[c.SID] = c.Tier, c.Kind
	}
	for _, g := range groups {
		tiers[g.SID] = g.Tier
	}
	raw := map[string][]byte{}
	for _, c := range snap.Computers {
		raw[c.SID.String()] = c.SecurityDescriptor
	}

	out := []LAPSComputer{}
	for _, c := range computers {
		if c.LAPS == "" {
			continue
		}
		lc := LAPSComputer{
			SAMAccountName: c.SAMAccountName, DistinguishedName: c.DistinguishedName, SID: c.SID,
			Enabled: c.Enabled, Tier: c.Tier, Privileged: c.Privileged, LAPS: c.LAPS,
			ReaderDetails: []LAPSReader{}, Readers: []string{}, OpenReaders: []string{},
			OutsideTier0Readers: []string{}, UntieredReaders: []string{},
		}
		lc.Role, lc.RoleLabel = hostRole(c)
		attrs := lapsAttributes(ix, c.LAPS)
		if sd := raw[c.SID]; len(sd) > 0 && len(attrs) > 0 {
			if readers, err := d.lapsReaders(sd, attrs, ix); err == nil {
				lc.ACLRead = true
				for _, r := range readers {
					lr := LAPSReader{Name: r.p.Name, SID: r.p.SID, Kind: r.p.Kind, Tier: tiers[r.p.SID],
						Privileged: r.p.Privileged || forestTier0(r.p.sid), OpenToAll: r.p.LowPrivileged, Attributes: r.attrs}
					if k := kinds[r.p.SID]; k != "" {
						lr.Kind = k
					}
					if lr.Privileged {
						lr.Tier = Tier0
					}
					lc.ReaderDetails = append(lc.ReaderDetails, lr)
				}
			}
		}
		sort.Slice(lc.ReaderDetails, func(i, j int) bool { return lc.ReaderDetails[i].Name < lc.ReaderDetails[j].Name })
		for _, r := range lc.ReaderDetails {
			lc.Readers = append(lc.Readers, r.Name)
			switch {
			case r.OpenToAll:
				lc.OpenReaders = append(lc.OpenReaders, r.Name)
			case r.Tier != Tier0:
				lc.OutsideTier0Readers = append(lc.OutsideTier0Readers, r.Name)
				if r.Tier == TierNone {
					lc.UntieredReaders = append(lc.UntieredReaders, r.Name)
				}
			}
		}
		out = append(out, lc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SAMAccountName < out[j].SAMAccountName })
	return out
}

// lapsUnavailable explique pourquoi laps_readers ne peut pas être évaluée
// (vide si elle peut l'être ; un schéma sans LAPS donne une collection vide).
func lapsUnavailable(snap *model.Snapshot) string {
	switch {
	case !snap.Meta.HasSource(model.SourceLDAPSD):
		return "descripteurs de sécurité non collectés (--no-acl)"
	case !snap.Meta.HasSource(model.SourceLDAPSchema):
		return "schéma non collecté : GUID des attributs LAPS inconnus"
	}
	return ""
}

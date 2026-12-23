// internal/model/schema.go
//
// Schéma de la forêt et droits étendus, tels que lus dans la partition de schéma
// et dans CN=Extended-Rights de la partition de configuration.
//
// Ils servent à interpréter les ACE objet : un ObjectType désigne un attribut,
// une classe, un droit étendu, une écriture validée ou un jeu de propriétés.
// Les attributs ajoutés par une extension de schéma (ancien LAPS, Exchange…) ont
// un GUID propre à la forêt, que seule cette lecture permet de nommer.
//
// Un jeu de propriétés (property set, par exemple « Personal-Information ») est
// un controlAccessRight dont validAccesses vaut ReadProperty|WriteProperty. Ses
// membres sont les attributs dont attributeSecurityGUID est égal à son
// rightsGuid. Une ACE WriteProperty sur le jeu vaut sur chacun de ses membres.
package model

import "github.com/adham-baomar/rempart/internal/winsec"

// Schema regroupe le schéma utile à l'analyse des ACL.
type Schema struct {
	Attributes     []SchemaAttribute `json:"attributes"`
	Classes        []SchemaClass     `json:"classes"`
	ExtendedRights []ExtendedRight   `json:"extended_rights"`
}

// SchemaAttribute est un attributeSchema.
type SchemaAttribute struct {
	Name         string      `json:"name"` // lDAPDisplayName
	SchemaIDGUID winsec.GUID `json:"schema_id_guid"`
	// PropertySet est le rightsGuid du jeu de propriétés de l'attribut
	// (attributeSecurityGUID), nul s'il n'appartient à aucun jeu.
	PropertySet winsec.GUID `json:"property_set,omitzero"`
	SearchFlags uint32      `json:"search_flags,omitempty"`
}

// Bits de searchFlags utiles à l'audit ([MS-ADTS] §2.2.10).
const (
	SearchFlagIndexed      uint32 = 0x001
	SearchFlagConfidential uint32 = 0x080 // lecture soumise à ControlAccess
	SearchFlagRODCFiltered uint32 = 0x200 // jamais répliqué vers un RODC
)

// Confidential indique un attribut confidentiel : sa lecture exige ControlAccess
// en plus de ReadProperty.
func (a SchemaAttribute) Confidential() bool { return a.SearchFlags&SearchFlagConfidential != 0 }

// SchemaClass est un classSchema.
type SchemaClass struct {
	Name         string      `json:"name"`
	SchemaIDGUID winsec.GUID `json:"schema_id_guid"`
}

// ExtendedRight est un controlAccessRight.
type ExtendedRight struct {
	Name        string      `json:"name"` // cn
	DisplayName string      `json:"display_name,omitempty"`
	RightsGUID  winsec.GUID `json:"rights_guid"`
	// ValidAccesses indique la nature de l'objet : ControlAccess (droit étendu),
	// Self (écriture validée) ou ReadProperty|WriteProperty (jeu de propriétés).
	ValidAccesses winsec.AccessMask `json:"valid_accesses"`
	AppliesTo     []winsec.GUID     `json:"applies_to,omitempty"` // classes concernées
}

// Kind classe un droit étendu selon ValidAccesses.
func (r ExtendedRight) Kind() GUIDKind {
	switch {
	case r.ValidAccesses&(winsec.RightDSReadProperty|winsec.RightDSWriteProperty) != 0:
		return GUIDPropertySet
	case r.ValidAccesses&winsec.RightDSSelf != 0:
		return GUIDValidatedWrite
	default:
		return GUIDExtendedRight
	}
}

// GUIDKind est la nature de l'objet désigné par un GUID de schéma.
type GUIDKind string

// Natures possibles.
const (
	GUIDUnknown        GUIDKind = ""
	GUIDAttribute      GUIDKind = "attribute"
	GUIDClass          GUIDKind = "class"
	GUIDExtendedRight  GUIDKind = "extended_right"
	GUIDValidatedWrite GUIDKind = "validated_write"
	GUIDPropertySet    GUIDKind = "property_set"
)

// SchemaIndex permet les recherches rapides. Il se construit une fois par analyse
// avec Schema.Index ; un Schema nil donne un index vide mais utilisable.
type SchemaIndex struct {
	names       map[winsec.GUID]string
	kinds       map[winsec.GUID]GUIDKind
	attrByName  map[string]SchemaAttribute
	propertySet map[winsec.GUID]winsec.GUID // attribut → jeu
	setMembers  map[winsec.GUID][]winsec.GUID
}

// Index construit l'index. Pour un GUID partagé (l'attribut member et l'écriture
// validée Self-Membership, par exemple), le nom de l'attribut l'emporte et la
// nature reste « attribute » : c'est le bit du masque de l'ACE (WriteProperty ou
// Self) qui dit lequel des deux est visé.
func (s *Schema) Index() *SchemaIndex {
	ix := &SchemaIndex{
		names:       map[winsec.GUID]string{},
		kinds:       map[winsec.GUID]GUIDKind{},
		attrByName:  map[string]SchemaAttribute{},
		propertySet: map[winsec.GUID]winsec.GUID{},
		setMembers:  map[winsec.GUID][]winsec.GUID{},
	}
	if s == nil {
		return ix
	}
	for _, r := range s.ExtendedRights {
		ix.names[r.RightsGUID] = r.Name
		ix.kinds[r.RightsGUID] = r.Kind()
	}
	for _, c := range s.Classes {
		ix.names[c.SchemaIDGUID] = c.Name
		ix.kinds[c.SchemaIDGUID] = GUIDClass
	}
	for _, a := range s.Attributes {
		ix.names[a.SchemaIDGUID] = a.Name
		ix.kinds[a.SchemaIDGUID] = GUIDAttribute
		ix.attrByName[lowerASCII(a.Name)] = a
		if !a.PropertySet.IsZero() {
			ix.propertySet[a.SchemaIDGUID] = a.PropertySet
			ix.setMembers[a.PropertySet] = append(ix.setMembers[a.PropertySet], a.SchemaIDGUID)
		}
	}
	return ix
}

// Name renvoie le nom d'un GUID : schéma collecté d'abord, puis table intégrée
// de winsec, sinon la forme textuelle du GUID.
func (ix *SchemaIndex) Name(g winsec.GUID) string {
	if n, ok := ix.names[g]; ok {
		return n
	}
	if n := winsec.GUIDName(g); n != "" {
		return n
	}
	return g.String()
}

// Kind renvoie la nature d'un GUID (GUIDUnknown s'il est absent du schéma).
func (ix *SchemaIndex) Kind(g winsec.GUID) GUIDKind { return ix.kinds[g] }

// Attribute cherche un attribut par lDAPDisplayName, sans tenir compte de la casse.
func (ix *SchemaIndex) Attribute(name string) (SchemaAttribute, bool) {
	a, ok := ix.attrByName[lowerASCII(name)]
	return a, ok
}

// PropertySetOf renvoie le jeu de propriétés d'un attribut.
func (ix *SchemaIndex) PropertySetOf(attr winsec.GUID) (winsec.GUID, bool) {
	g, ok := ix.propertySet[attr]
	return g, ok
}

// PropertySetMembers renvoie les attributs d'un jeu de propriétés.
func (ix *SchemaIndex) PropertySetMembers(set winsec.GUID) []winsec.GUID {
	return ix.setMembers[set]
}

// CoveringObjectTypes renvoie les ObjectType d'ACE qui donnent accès à un
// attribut : l'attribut lui-même et, s'il en a un, son jeu de propriétés. Une
// ACE sans ObjectType couvre aussi l'attribut ; ACL.Evaluate le gère déjà.
func (ix *SchemaIndex) CoveringObjectTypes(attr winsec.GUID) []winsec.GUID {
	out := []winsec.GUID{attr}
	if set, ok := ix.propertySet[attr]; ok {
		out = append(out, set)
	}
	return out
}

func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

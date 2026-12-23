// internal/collector/ldap/schema_test.go
package ldap

import (
	"context"
	"strings"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

func TestCollectSchema(t *testing.T) {
	personalInfo := winsec.MustParseGUID("77b5b886-944a-11d1-aebd-0000f80367c1")
	phone := winsec.MustParseGUID("bf967a49-0de6-11d0-a285-00aa003049e2")
	lapsPwd := winsec.MustParseGUID("3e1f0b2a-6d4c-4b8e-9a51-0c2b7d1e8f40") // GUID propre à la forêt
	schemaDN := "CN=Schema," + testConfigDN

	srv := newFakeServer(t, listenLocal(t))
	srv.handler = func(req fakeRequest) ([]fakeEntry, []goldap.Control) {
		if goldap.FindControl(req.controls, goldap.ControlTypeMicrosoftSDFlags) != nil {
			t.Error("le schéma ne doit pas demander les descripteurs de sécurité")
		}
		switch {
		case req.base == schemaDN && strings.Contains(req.filter, "attributeSchema"):
			return []fakeEntry{
				{dn: "CN=Telephone-Number," + schemaDN, attrs: map[string][]string{
					"lDAPDisplayName": {"telephoneNumber"}, "schemaIDGUID": {string(phone[:])},
					"attributeSecurityGUID": {string(personalInfo[:])}, "searchFlags": {"0"},
				}},
				{dn: "CN=ms-Mcs-AdmPwd," + schemaDN, attrs: map[string][]string{
					"lDAPDisplayName": {"ms-Mcs-AdmPwd"}, "schemaIDGUID": {string(lapsPwd[:])},
					"searchFlags": {"904"}, // confidentiel | RODC filtré | …
				}},
				{dn: "CN=Broken," + schemaDN, attrs: map[string][]string{
					"lDAPDisplayName": {"broken"}, "schemaIDGUID": {"\x01\x02"},
				}},
			}, nil
		case req.base == schemaDN && strings.Contains(req.filter, "classSchema"):
			return []fakeEntry{{dn: "CN=User," + schemaDN, attrs: map[string][]string{
				"lDAPDisplayName": {"user"}, "schemaIDGUID": {string(winsec.ClassUser[:])},
			}}}, nil
		case req.base == "CN=Extended-Rights,"+testConfigDN:
			return []fakeEntry{
				{dn: "CN=Personal-Information,CN=Extended-Rights," + testConfigDN, attrs: map[string][]string{
					"cn": {"Personal-Information"}, "displayName": {"Personal Information"},
					"rightsGuid": {"77b5b886-944a-11d1-aebd-0000f80367c1"}, "validAccesses": {"48"},
					"appliesTo": {"bf967aba-0de6-11d0-a285-00aa003049e2", "pas-un-guid"},
				}},
				{dn: "CN=DS-Replication-Get-Changes-All,CN=Extended-Rights," + testConfigDN, attrs: map[string][]string{
					"cn": {"DS-Replication-Get-Changes-All"}, "rightsGuid": {"1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"},
					"validAccesses": {"256"},
				}},
				{dn: "CN=Validated-SPN,CN=Extended-Rights," + testConfigDN, attrs: map[string][]string{
					"cn": {"Validated-SPN"}, "rightsGuid": {"{f3a64788-5306-11d1-a9c5-0000f80367c1}"},
					"validAccesses": {"8"},
				}},
			}, nil
		}
		return nil, nil
	}
	conn := dialFake(t, srv)

	schema, warnings, err := conn.CollectSchema(context.Background(), testRootDSE(), CollectOptions{SecurityDescriptors: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(schema.Attributes) != 2 || len(schema.Classes) != 1 || len(schema.ExtendedRights) != 3 {
		t.Fatalf("schéma : %d attributs, %d classes, %d droits", len(schema.Attributes), len(schema.Classes), len(schema.ExtendedRights))
	}
	if len(warnings) != 2 {
		t.Errorf("deux valeurs illisibles attendues (schemaIDGUID, appliesTo) : %v", warnings)
	}
	if !schema.Attributes[1].Confidential() {
		t.Error("ms-Mcs-AdmPwd doit être confidentiel")
	}
	if got := schema.ExtendedRights[0].AppliesTo; len(got) != 1 || got[0] != winsec.ClassUser {
		t.Errorf("appliesTo : %v", got)
	}

	ix := schema.Index()
	if ix.Name(lapsPwd) != "ms-Mcs-AdmPwd" || ix.Kind(lapsPwd) != model.GUIDAttribute {
		t.Error("le GUID propre à la forêt doit être nommé par le schéma")
	}
	if ix.Kind(personalInfo) != model.GUIDPropertySet ||
		ix.Kind(winsec.RightDSReplicationGetChangesAll) != model.GUIDExtendedRight ||
		ix.Kind(winsec.ValidatedWriteSPN) != model.GUIDValidatedWrite {
		t.Error("natures des droits étendus")
	}
	if set, ok := ix.PropertySetOf(phone); !ok || set != personalInfo {
		t.Error("telephoneNumber appartient à Personal-Information")
	}
	if m := ix.PropertySetMembers(personalInfo); len(m) != 1 || m[0] != phone {
		t.Errorf("membres du jeu : %v", m)
	}
	if a, ok := ix.Attribute("TELEPHONENUMBER"); !ok || a.SchemaIDGUID != phone {
		t.Error("recherche d'attribut insensible à la casse")
	}
	if got := ix.CoveringObjectTypes(phone); len(got) != 2 || got[1] != personalInfo {
		t.Errorf("types couvrants : %v", got)
	}
}

func TestCollectSchemaNeedsNamingContexts(t *testing.T) {
	conn := dialFake(t, newFakeServer(t, listenLocal(t)))
	if _, _, err := conn.CollectSchema(context.Background(), &RootDSE{}, CollectOptions{}); err == nil {
		t.Fatal("erreur attendue sans contextes de nommage")
	}
}

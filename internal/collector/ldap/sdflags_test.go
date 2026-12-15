// internal/collector/ldap/sdflags_test.go
package ldap

import (
	"bytes"
	"context"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"
)

func TestSDFlagsControl(t *testing.T) {
	ctrl, err := SDFlagsControl(SDFlagsAudit)
	if err != nil {
		t.Fatal(err)
	}
	sd, ok := ctrl.(*goldap.ControlMicrosoftSDFlags)
	if !ok || sd.ControlValue != 7 || !sd.Criticality {
		t.Fatalf("contrôle inattendu : %#v", ctrl)
	}
	for _, bad := range []uint32{0, 0x10, SDFlagsAudit | 0x100} {
		if _, err := SDFlagsControl(bad); err == nil {
			t.Errorf("SD_FLAGS %#x accepté", bad)
		}
	}
}

func TestWithSDFlags(t *testing.T) {
	req := goldap.NewSearchRequest("DC=corp,DC=test", goldap.ScopeWholeSubtree, goldap.NeverDerefAliases,
		0, 0, false, "(objectClass=user)", []string{"sAMAccountName"}, nil)
	out, err := WithSDFlags(req, SDFlagsAudit)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Attributes) != 2 || out.Attributes[1] != AttrSecurityDescriptor {
		t.Errorf("attributs : %v", out.Attributes)
	}
	if len(req.Attributes) != 1 || len(req.Controls) != 0 {
		t.Error("la requête d'origine a été modifiée")
	}
	// Déjà présent (casse différente) : pas de doublon.
	req.Attributes = []string{"ntsecuritydescriptor"}
	if out, _ = WithSDFlags(req, SDFlagsAudit); len(out.Attributes) != 1 {
		t.Errorf("doublon : %v", out.Attributes)
	}
	// Liste vide = tous les attributs : inchangée.
	req.Attributes = nil
	if out, _ = WithSDFlags(req, SDFlagsAudit); len(out.Attributes) != 0 {
		t.Errorf("liste vide modifiée : %v", out.Attributes)
	}
}

func TestSecurityDescriptorRoundTrip(t *testing.T) {
	// Descripteur binaire minimal (en-tête self-relative, octets non UTF-8 inclus).
	raw := []byte{0x01, 0x00, 0x04, 0x8c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x14, 0, 0, 0, 0xff, 0xfe}
	srv := newFakeServer(t, listenLocal(t))
	srv.searchFn = func(_ string, controls []goldap.Control) ([]fakeEntry, []goldap.Control) {
		if goldap.FindControl(controls, goldap.ControlTypeMicrosoftSDFlags) == nil {
			return []fakeEntry{{dn: "CN=Alice,DC=corp,DC=test", attrs: map[string][]string{"cn": {"Alice"}}}}, nil
		}
		return []fakeEntry{{dn: "CN=Alice,DC=corp,DC=test", attrs: map[string][]string{"nTSecurityDescriptor": {string(raw)}}}}, nil
	}
	conn := dialFake(t, srv)

	// Sans le contrôle : attribut absent, comme sur un vrai DC pour un compte non privilégié.
	res, err := conn.Search(context.Background(), searchAll())
	if err != nil || SecurityDescriptor(res.Entries[0]) != nil {
		t.Fatalf("sans SD_FLAGS : %v, %x", err, SecurityDescriptor(res.Entries[0]))
	}
	req, _ := WithSDFlags(searchAll(), SDFlagsAudit)
	res, err = conn.Search(context.Background(), req)
	if err != nil || !bytes.Equal(SecurityDescriptor(res.Entries[0]), raw) {
		t.Fatalf("avec SD_FLAGS : %v, %x", err, SecurityDescriptor(res.Entries[0]))
	}
	if SecurityDescriptor(nil) != nil {
		t.Error("entrée nulle")
	}
}

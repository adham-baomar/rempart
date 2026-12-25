// internal/collector/collector_test.go
package collector

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/adham-baomar/rempart/internal/collector/collectortest"
	ldapc "github.com/adham-baomar/rempart/internal/collector/ldap"
	"github.com/adham-baomar/rempart/internal/model"
)

func runWith(t *testing.T, sess *collectortest.Session, mutate func(*Options)) (*model.Snapshot, error) {
	t.Helper()
	clock := time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)
	opts := Options{
		LDAP:        ldapc.Options{Server: sess.Host},
		Credentials: ldapc.Credentials{Method: ldapc.AuthKerberos},
		Collect:     ldapc.CollectOptions{SecurityDescriptors: true},
		ToolVersion: "v0.1.0-test",
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Dialer:      func(context.Context, ldapc.Options) (Session, error) { return sess, nil },
		now: func() time.Time {
			clock = clock.Add(time.Second)
			return clock
		},
	}
	if mutate != nil {
		mutate(&opts)
	}
	return Run(context.Background(), opts)
}

func TestRunComplete(t *testing.T) {
	sess := collectortest.New()
	snap, err := runWith(t, sess, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !sess.Closed {
		t.Error("la session doit être fermée")
	}
	m := snap.Meta
	if snap.SchemaVersion != model.SchemaVersion || m.ToolVersion != "v0.1.0-test" || m.Duration != time.Second {
		t.Errorf("méta : %+v", m)
	}
	if m.Connection.DC != "dc01.corp.test" || m.Connection.AuthMethod != "kerberos" || !m.Connection.ChannelBinding || m.Connection.Identity == "" {
		t.Errorf("connexion : %+v", m.Connection)
	}
	if strings.Join(m.Sources, ",") != "ldap,ldap_sd,ldap_schema,ldap_msa,ldap_dmsa,ldap_pwdmeta,ldap_adcs,ldap_cdp,ldap_containers,ldap_trusts,ldap_forest,ldap_authn,ldap_pso,ldap_sites,ldap_backup,ldap_rodc,ldap_dns,ldap_certmap" {
		t.Errorf("sources : %v", m.Sources)
	}
	if m.Stats["users"] != 2 || m.Stats["groups"] != 1 || m.Stats["computers"] != 1 ||
		m.Stats["schema_attributes"] != 1 || m.Stats["extended_rights"] != 2 ||
		m.Stats["cert_templates"] != 1 || m.Stats["enrollment_services"] != 1 || m.Stats["trusts"] != 1 || m.Stats["password_settings"] != 1 || len(m.Errors) != 0 {
		t.Errorf("statistiques : %v / %v", m.Stats, m.Errors)
	}
	if snap.Domain.DNSName != "corp.test" || len(m.Warnings) != 1 {
		t.Errorf("domaine / avertissements : %s %v", snap.Domain.DNSName, m.Warnings)
	}
}

func TestRunWithoutACL(t *testing.T) {
	snap, err := runWith(t, collectortest.New(), func(o *Options) { o.Collect.SecurityDescriptors = false })
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(snap.Meta.Sources, ",") != "ldap,ldap_schema,ldap_msa,ldap_dmsa,ldap_pwdmeta,ldap_adcs,ldap_cdp,ldap_containers,ldap_trusts,ldap_forest,ldap_authn,ldap_pso,ldap_sites,ldap_backup,ldap_rodc,ldap_dns,ldap_certmap" {
		t.Errorf("sans ACL, la source ldap_sd n'est pas déclarée : %v", snap.Meta.Sources)
	}
}

func TestRunSchemaFailure(t *testing.T) {
	sess := collectortest.New()
	sess.SchemaErr = errors.New("schéma illisible")
	snap, err := runWith(t, sess, nil)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Schema != nil || snap.Meta.HasSource(model.SourceLDAPSchema) || !snap.Meta.HasSource(model.SourceLDAPSD) {
		t.Errorf("sources : %v", snap.Meta.Sources)
	}
	if len(snap.Meta.Errors) != 1 || snap.Meta.Errors[0].Collection != "schema" {
		t.Errorf("erreurs : %v", snap.Meta.Errors)
	}
}

func TestRunADCSFailure(t *testing.T) {
	sess := collectortest.New()
	sess.ADCSErr = errors.New("accès refusé")
	snap, err := runWith(t, sess, nil)
	if err != nil {
		t.Fatal(err)
	}
	if snap.ADCS != nil || snap.Meta.HasSource(model.SourceLDAPADCS) || !snap.Meta.HasSource(model.SourceLDAPSchema) {
		t.Errorf("sources : %v", snap.Meta.Sources)
	}
	if len(snap.Meta.Errors) != 1 || snap.Meta.Errors[0].Collection != "adcs" {
		t.Errorf("erreurs : %v", snap.Meta.Errors)
	}
}

func TestRunContainersFailure(t *testing.T) {
	sess := collectortest.New()
	sess.ContErr = errors.New("accès refusé")
	snap, err := runWith(t, sess, nil)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Containers != nil || snap.Meta.HasSource(model.SourceLDAPContainers) || !snap.Meta.HasSource(model.SourceLDAPSD) {
		t.Errorf("sources : %v", snap.Meta.Sources)
	}
	if len(snap.Meta.Errors) != 1 || snap.Meta.Errors[0].Collection != "containers" {
		t.Errorf("erreurs : %v", snap.Meta.Errors)
	}
}

func TestRunTrustsFailure(t *testing.T) {
	sess := collectortest.New()
	sess.TrustErr = errors.New("accès refusé")
	snap, err := runWith(t, sess, nil)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Trusts != nil || snap.Meta.HasSource(model.SourceLDAPTrusts) || !snap.Meta.HasSource(model.SourceLDAPSD) {
		t.Errorf("sources : %v", snap.Meta.Sources)
	}
	if len(snap.Meta.Errors) != 1 || snap.Meta.Errors[0].Collection != "trusts" {
		t.Errorf("erreurs : %v", snap.Meta.Errors)
	}
}

func TestRunPSO(t *testing.T) {
	sess := collectortest.New()
	sess.PSOUnreadable = true
	snap, err := runWith(t, sess, nil)
	if err != nil {
		t.Fatal(err)
	}
	// PSO illisible : objet conservé, avertissement, mais source absente pour
	// que les règles PSO soient « non évaluées ».
	if len(snap.PasswordSettings) != 1 || snap.Meta.HasSource(model.SourceLDAPPSO) || len(snap.Meta.Warnings) == 0 {
		t.Errorf("PSO illisible : %v, sources %v, avertissements %v", snap.PasswordSettings, snap.Meta.Sources, snap.Meta.Warnings)
	}

	sess = collectortest.New()
	sess.PSOErr = errors.New("accès refusé")
	snap, err = runWith(t, sess, nil)
	if err != nil {
		t.Fatal(err)
	}
	if snap.PasswordSettings != nil || snap.Meta.HasSource(model.SourceLDAPPSO) || len(snap.Meta.Errors) != 1 || snap.Meta.Errors[0].Collection != "pso" {
		t.Errorf("échec PSO : sources %v, erreurs %v", snap.Meta.Sources, snap.Meta.Errors)
	}
}

func TestRunPartialFailure(t *testing.T) {
	sess := collectortest.New()
	sess.GroupsErr = errors.New("délai dépassé")
	snap, err := runWith(t, sess, nil)
	if err != nil {
		t.Fatalf("un échec partiel ne doit pas faire échouer la collecte : %v", err)
	}
	if len(snap.Meta.Errors) != 1 || snap.Meta.Errors[0].Collection != "groups" {
		t.Errorf("erreurs : %+v", snap.Meta.Errors)
	}
	if snap.Meta.HasSource(model.SourceLDAPSD) {
		t.Error("ACL incomplètes : la source ldap_sd ne doit pas être déclarée")
	}
	if len(snap.Users) != 2 || len(snap.Computers) != 1 {
		t.Error("les autres collections doivent être conservées")
	}
}

func TestRunAllCollectionsFail(t *testing.T) {
	sess := collectortest.New()
	sess.UsersErr, sess.GroupsErr, sess.CompErr = errors.New("a"), errors.New("b"), errors.New("c")
	snap, err := runWith(t, sess, nil)
	if err == nil || snap == nil || len(snap.Meta.Errors) != 3 {
		t.Fatalf("échec total : snapshot partiel + erreur attendus (%v)", err)
	}
}

func TestRunBlockingErrors(t *testing.T) {
	cases := map[string]func(*collectortest.Session){
		"RootDSE":      func(s *collectortest.Session) { s.RootDSEErr = errors.New("rootdse") },
		"bind":         func(s *collectortest.Session) { s.BindErr = errors.New("bind") },
		"domaine":      func(s *collectortest.Session) { s.DomainErr = errors.New("domaine") },
		"pas un AD DS": func(s *collectortest.Session) { s.RootDSE.SupportedCapabilities = nil },
	}
	for name, mutate := range cases {
		sess := collectortest.New()
		mutate(sess)
		if snap, err := runWith(t, sess, nil); err == nil || snap != nil {
			t.Errorf("%s : erreur bloquante attendue", name)
		}
	}
}

func TestRunDerivesSPNWhenConnectedByIP(t *testing.T) {
	sess := collectortest.New()
	sess.Host = "10.0.0.10"
	if _, err := runWith(t, sess, nil); err != nil {
		t.Fatal(err)
	}
	if sess.LastCred.SPN != "ldap/dc01.corp.test" {
		t.Errorf("SPN = %q", sess.LastCred.SPN)
	}
	// NTLM : pas de SPN.
	sess = collectortest.New()
	sess.Host = "10.0.0.10"
	if _, err := runWith(t, sess, func(o *Options) { o.Credentials.Method = ldapc.AuthNTLM }); err != nil {
		t.Fatal(err)
	}
	if sess.LastCred.SPN != "" {
		t.Errorf("SPN inattendu pour NTLM : %q", sess.LastCred.SPN)
	}
}

func TestRunCancelled(t *testing.T) {
	sess := collectortest.New()
	sess.UsersErr = context.Canceled
	if _, err := runWith(t, sess, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("annulation non propagée : %v", err)
	}
}

// sysvolReader simule SYSVOL : seul le dossier de la Default Domain Policy est lisible.
type sysvolReader struct{ read []string }

func (r *sysvolReader) Open(string) (fs.FS, error) { return fstest.MapFS{}, nil }

func (r *sysvolReader) SecurityDescriptor(unc, rel string) ([]byte, error) {
	r.read = append(r.read, unc)
	if strings.Contains(unc, "31B2F340") {
		return []byte{1, 0, 4, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, nil
	}
	return nil, errors.New("accès refusé")
}

func TestRunSysvol(t *testing.T) {
	r := &sysvolReader{}
	snap, err := runWith(t, collectortest.New(), func(o *Options) { o.Sysvol = SysvolOptions{Enabled: true, Reader: r} })
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Meta.HasSource(model.SourceSMBSysvol) || snap.Meta.Stats["sysvol_gpos"] != 1 {
		t.Errorf("sources %v, stats %v", snap.Meta.Sources, snap.Meta.Stats)
	}
	g := snap.Containers.GPOs
	if g[0].Sysvol == nil || g[0].Sysvol.Error != "" || g[1].Sysvol == nil || g[1].Sysvol.Error == "" {
		t.Errorf("GPO : %+v / %+v", g[0].Sysvol, g[1].Sysvol)
	}
	if len(r.read) == 0 || !strings.HasPrefix(r.read[0], `\\dc01.corp.test\SysVol\`) {
		t.Errorf("chemins lus : %v", r.read)
	}

	// Désactivé (par défaut) : pas de source.
	snap, err = runWith(t, collectortest.New(), nil)
	if err != nil || snap.Meta.HasSource(model.SourceSMBSysvol) {
		t.Errorf("SYSVOL lu sans être demandé : %v %v", snap.Meta.Sources, err)
	}
}

// contentReader sert un Groups.xml avec un cpassword dans chaque GPO.
type contentReader struct{}

func (contentReader) Open(string) (fs.FS, error) {
	return fstest.MapFS{"Machine/Preferences/Groups/Groups.xml": {Data: []byte(
		`<Groups><User name="adm"><Properties action="U" userName="adm" cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw"/></User></Groups>`)}}, nil
}

func (contentReader) SecurityDescriptor(string, string) ([]byte, error) {
	return nil, errors.New("non utilisé")
}

func TestRunGPOContent(t *testing.T) {
	snap, err := runWith(t, collectortest.New(), func(o *Options) { o.GPOContent = SysvolOptions{Enabled: true, Reader: contentReader{}} })
	if err != nil {
		t.Fatal(err)
	}
	n := len(snap.Containers.GPOs)
	if !snap.Meta.HasSource(model.SourceSMBGPOContent) || snap.Meta.Stats["gpo_content"] != n || snap.Meta.Stats["gpp_passwords"] != n {
		t.Errorf("sources %v, stats %v", snap.Meta.Sources, snap.Meta.Stats)
	}
	if c := snap.Containers.GPOs[0].Content; c == nil || len(c.Passwords) != 1 || !c.Passwords[0].Decryptable {
		t.Errorf("contenu : %+v", c)
	}
	if snap.Meta.HasSource(model.SourceSMBSysvol) {
		t.Error("ACL SYSVOL lues sans être demandées")
	}
	// Le lecteur simulé sert le même arbre pour NETLOGON : aucun script.
	if nl := snap.Netlogon; nl == nil || nl.Path != `\\dc01.corp.test\NETLOGON` || nl.Scripts != 0 || snap.Meta.Stats["script_secrets"] != 0 {
		t.Errorf("NETLOGON : %+v, stats %v", nl, snap.Meta.Stats)
	}
	snap, err = runWith(t, collectortest.New(), nil)
	if err != nil || snap.Meta.HasSource(model.SourceSMBGPOContent) {
		t.Errorf("contenu lu sans être demandé : %v %v", snap.Meta.Sources, err)
	}
}

type caRegReader struct{}

func (caRegReader) Read(host, ca string) (*model.CARegistry, error) {
	return &model.CARegistry{EditFlags: model.EditfAttributeSubjectAltName2, Security: []byte{1}}, nil
}

func TestRunCARegistry(t *testing.T) {
	snap, err := runWith(t, collectortest.New(), func(o *Options) { o.CARegistry = CARegistryOptions{Enabled: true, Reader: caRegReader{}} })
	if err != nil {
		t.Fatal(err)
	}
	reg := snap.ADCS.EnrollmentServices[0].Registry
	if !snap.Meta.HasSource(model.SourceRPCRegistry) || snap.Meta.Stats["ca_registry"] != 1 || reg == nil || reg.Host != "ca01.corp.test" {
		t.Errorf("sources %v, stats %v, registre %+v", snap.Meta.Sources, snap.Meta.Stats, reg)
	}
	snap, err = runWith(t, collectortest.New(), nil)
	if err != nil || snap.Meta.HasSource(model.SourceRPCRegistry) {
		t.Errorf("registre lu sans être demandé : %v %v", snap.Meta.Sources, err)
	}
}

type dcRegReader struct{}

func (dcRegReader) Read(host string) (*model.DCRegistry, error) {
	two := uint32(2)
	return &model.DCRegistry{LDAPServerIntegrity: &two, SpoolerStart: &two, SpoolerState: model.SpoolerStateRunning}, nil
}

func TestRunDCRegistry(t *testing.T) {
	snap, err := runWith(t, collectortest.New(), func(o *Options) { o.DCRegistry = DCRegistryOptions{Enabled: true, Reader: dcRegReader{}} })
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Meta.HasSource(model.SourceRPCDCRegistry) || snap.Meta.Stats["dc_registry"] != 1 || len(snap.DCRegistry) != 1 ||
		snap.DCRegistry[0].Host != "dc01.corp.test" || snap.DCRegistry[0].Account != "DC01$" {
		t.Errorf("sources %v, stats %v, registre %+v", snap.Meta.Sources, snap.Meta.Stats, snap.DCRegistry)
	}
	snap, err = runWith(t, collectortest.New(), nil)
	if err != nil || snap.Meta.HasSource(model.SourceRPCDCRegistry) || snap.DCRegistry != nil {
		t.Errorf("registre des DC lu sans être demandé : %v %v", snap.Meta.Sources, err)
	}
}

// rpcTransport accepte toute liaison.
type rpcTransport struct{}

func (rpcTransport) Exchange(_, _ string, req []byte) ([]byte, error) {
	// bind_ack minimal : en-tête, max_xmit/recv, groupe, adresse vide,
	// alignement, un résultat accepté.
	b := make([]byte, 16+8+2+2+4+24)
	b[0], b[2], b[3], b[4] = 5, 12, 3, 0x10
	b[8] = byte(len(b))
	copy(b[12:16], req[12:16])
	b[28] = 1
	return b, nil
}

func TestRunRPCCoercion(t *testing.T) {
	snap, err := runWith(t, collectortest.New(), func(o *Options) { o.RPCCoercion = RPCCoercionOptions{Enabled: true, Transport: rpcTransport{}} })
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Meta.HasSource(model.SourceRPCCoercion) || len(snap.RPCProbes) != 1 || snap.Meta.Stats["rpc_exposed"] != 3 || snap.Meta.Stats["rpc_reachable"] != 1 {
		t.Errorf("sources %v, stats %v, sondes %+v", snap.Meta.Sources, snap.Meta.Stats, snap.RPCProbes)
	}
	snap, err = runWith(t, collectortest.New(), nil)
	if err != nil || snap.Meta.HasSource(model.SourceRPCCoercion) || snap.RPCProbes != nil {
		t.Errorf("interfaces RPC testées sans être demandées : %v %v", snap.Meta.Sources, err)
	}
}

// Stratégies d'authentification illisibles : source ldap_authn absente,
// collecte poursuivie.
func TestRunAuthNFailure(t *testing.T) {
	sess := collectortest.New()
	sess.AuthNErr = errors.New("refus")
	snap, err := runWith(t, sess, nil)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Meta.HasSource(model.SourceLDAPAuthN) || snap.AuthN != nil {
		t.Errorf("sources : %v", snap.Meta.Sources)
	}
	sess = collectortest.New()
	sess.AuthN = &model.AuthNConfig{Policies: []model.AuthNPolicy{{Object: model.Object{Name: "P"}}}, Silos: []model.AuthNPolicySilo{}}
	if snap, err = runWith(t, sess, nil); err != nil || snap.Meta.Stats["authn_policies"] != 1 || !snap.Meta.HasSource(model.SourceLDAPAuthN) {
		t.Errorf("%v %v", snap.Meta.Stats, err)
	}
}

// SACL : lecture facultative. Sans --collect-sacl rien n'est demandé ; avec,
// la source n'est déclarée que si une SACL au moins a été lue.
func TestRunSACL(t *testing.T) {
	snap, err := runWith(t, collectortest.New(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if snap.SACL != nil || snap.Meta.HasSource(model.SourceLDAPSACL) {
		t.Errorf("SACL lue sans demande : %+v", snap.SACL)
	}

	// Compte sans SeSecurityPrivilege : rien de lisible, source absente, avertissements.
	snap, err = runWith(t, collectortest.New(), func(o *Options) { o.SACL.Enabled = true })
	if err != nil {
		t.Fatal(err)
	}
	if snap.SACL == nil || len(snap.SACL.Objects) < 2 || snap.Meta.HasSource(model.SourceLDAPSACL) || snap.Meta.Stats["sacl_objects"] != 0 {
		t.Fatalf("sans privilège : %+v", snap.SACL)
	}
	if !slices.ContainsFunc(snap.Meta.Warnings, func(w string) bool { return strings.Contains(w, "SeSecurityPrivilege") }) {
		t.Errorf("avertissements : %v", snap.Meta.Warnings)
	}

	// Avec le privilège : la racine du domaine et les objets demandés sont lus.
	sess := collectortest.New()
	sess.SACLs = map[string][]byte{"DC=corp,DC=test": {1, 2, 3}}
	snap, err = runWith(t, sess, func(o *Options) { o.SACL.Enabled = true })
	if err != nil {
		t.Fatal(err)
	}
	roles := map[string]bool{}
	for _, o := range snap.SACL.Objects {
		roles[o.Role] = o.Readable
	}
	if !snap.Meta.HasSource(model.SourceLDAPSACL) || snap.Meta.Stats["sacl_objects"] != 1 || !roles[model.SACLRoleDomainRoot] ||
		roles[model.SACLRoleAdminSDHold] {
		t.Errorf("avec privilège : sources %v, stats %v, rôles %v", snap.Meta.Sources, snap.Meta.Stats, roles)
	}
	if _, ok := roles[model.SACLRoleCA]; !ok {
		t.Errorf("l'autorité de certification n'est pas demandée : %v", roles)
	}

	// Erreur de connexion : non bloquante, enregistrée.
	sess = collectortest.New()
	sess.SACLErr = errors.New("boom")
	snap, err = runWith(t, sess, func(o *Options) { o.SACL.Enabled = true })
	if err != nil || snap.SACL != nil || snap.Meta.HasSource(model.SourceLDAPSACL) || len(snap.Meta.Errors) != 1 {
		t.Errorf("erreur : %v %+v %v", err, snap.SACL, snap.Meta.Errors)
	}
}

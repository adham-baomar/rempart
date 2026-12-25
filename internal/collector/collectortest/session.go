// internal/collector/collectortest/session.go
//
// Session LDAP simulée pour tester l'orchestration de la collecte et la ligne de
// commande sans contrôleur de domaine. Réservé aux tests.
package collectortest

import (
	"context"
	"time"

	ldapc "github.com/adham-baomar/rempart/internal/collector/ldap"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// DomainSID est le SID du faux domaine corp.test.
const DomainSID = "S-1-5-21-1004355036-1177252739-682049154"

// Session implémente collector.Session avec des données fixes et des erreurs injectables.
type Session struct {
	Host       string // hôte connecté (FQDN ou IP)
	RootDSE    *ldapc.RootDSE
	RootDSEErr error
	BindErr    error
	DomainErr  error
	UsersErr   error
	GroupsErr  error
	CompErr    error
	SchemaErr  error
	ADCSErr    error
	ContErr    error
	TrustErr   error
	PSOErr     error
	ForestErr  error
	AuthNErr   error
	// SACLs : objets renvoyés par ReadSACLs (défaut : tous illisibles) ;
	// SACLErr : erreur injectée.
	SACLs   map[string][]byte
	SACLErr error
	// AuthN : configuration renvoyée par CollectAuthN (défaut : vide).
	AuthN *model.AuthNConfig
	// Forest : forêt renvoyée par CollectForest (défaut : corp.test seul).
	Forest *model.Forest
	// SID : SID du domaine (défaut : DomainSID).
	SID string
	// PSOUnreadable : la PSO renvoyée est illisible (droits insuffisants).
	PSOUnreadable bool
	LastCred      ldapc.Credentials // identifiants reçus par Bind
	LastOptions   ldapc.CollectOptions
	Closed        bool
}

// New renvoie une session saine sur dc01.corp.test.
func New() *Session {
	return &Session{
		Host: "dc01.corp.test",
		RootDSE: &ldapc.RootDSE{
			DefaultNamingContext:       "DC=corp,DC=test",
			ConfigurationNamingContext: "CN=Configuration,DC=corp,DC=test",
			SchemaNamingContext:        "CN=Schema,CN=Configuration,DC=corp,DC=test",
			RootDomainNamingContext:    "DC=corp,DC=test",
			DNSHostName:                "dc01.corp.test",
			DomainFunctionality:        7,
			ForestFunctionality:        7,
			SupportedControls:          []string{"1.2.840.113556.1.4.319", "1.2.840.113556.1.4.801"},
			SupportedCapabilities:      []string{"1.2.840.113556.1.4.800"},
			IsSynchronized:             true,
			CurrentTime:                time.Now().UTC(),
		},
	}
}

func (s *Session) Info() ldapc.ConnInfo {
	return ldapc.ConnInfo{
		Target:      ldapc.Target{Host: s.Host, Port: 636, Source: "explicit"},
		RemoteAddr:  "10.0.0.10:636",
		Transport:   ldapc.TransportLDAPS,
		TLSVersion:  "TLS 1.3",
		TLSVerified: true,
		CertSHA256:  "ab",
	}
}

func (s *Session) ReadRootDSE(context.Context) (*ldapc.RootDSE, error) {
	return s.RootDSE, s.RootDSEErr
}

func (s *Session) Bind(_ context.Context, cred ldapc.Credentials) (ldapc.BindInfo, error) {
	s.LastCred = cred
	if s.BindErr != nil {
		return ldapc.BindInfo{}, s.BindErr
	}
	m := cred.Method
	if m == "" || m == ldapc.AuthAuto {
		m = ldapc.AuthKerberos
	}
	return ldapc.BindInfo{Method: m, Identity: `u:CORP\audit`, ChannelBinding: true, Encrypted: true}, nil
}

func (s *Session) domainSID() string {
	if s.SID != "" {
		return s.SID
	}
	return DomainSID
}

func sid(rid uint32) winsec.SID { return winsec.MustParseSIDString(DomainSID).WithRID(rid) }

func (s *Session) CollectDomain(_ context.Context, rd *ldapc.RootDSE, opts ldapc.CollectOptions) (model.Domain, []string, error) {
	s.LastOptions = opts
	if s.DomainErr != nil {
		return model.Domain{}, nil, s.DomainErr
	}
	d := model.Domain{
		Object:               model.Object{DN: rd.DefaultNamingContext},
		DNSName:              rd.DomainDNSName(),
		NetBIOSName:          "CORP",
		SID:                  winsec.MustParseSIDString(s.domainSID()),
		FunctionalLevelLabel: rd.DomainFunctionality.String(),
		MachineAccountQuota:  10,
	}
	if opts.SecurityDescriptors {
		d.SecurityDescriptor = []byte{1, 0, 4, 0x8c}
	}
	return d, []string{"avertissement domaine"}, nil
}

func (s *Session) CollectUsers(context.Context, *ldapc.RootDSE, ldapc.CollectOptions) ([]model.User, []string, error) {
	if s.UsersErr != nil {
		return nil, nil, s.UsersErr
	}
	return []model.User{
		{Principal: model.Principal{SID: sid(500), SAMAccountName: "Administrator"}, Account: model.Account{Enabled: true, PrimaryGroupID: 513}},
		{Principal: model.Principal{SID: sid(1104), SAMAccountName: "svc_sql"}, Account: model.Account{Enabled: true, PrimaryGroupID: 513, ServicePrincipalNames: []string{"MSSQLSvc/sql01"}}},
	}, nil, nil
}

func (s *Session) CollectGroups(context.Context, *ldapc.RootDSE, ldapc.CollectOptions) ([]model.Group, []string, error) {
	if s.GroupsErr != nil {
		return nil, nil, s.GroupsErr
	}
	return []model.Group{{Principal: model.Principal{SID: sid(512), SAMAccountName: "Domain Admins"}, Scope: "global", Security: true}}, nil, nil
}

func (s *Session) CollectComputers(context.Context, *ldapc.RootDSE, ldapc.CollectOptions) ([]model.Computer, []string, error) {
	if s.CompErr != nil {
		return nil, nil, s.CompErr
	}
	return []model.Computer{{Principal: model.Principal{SID: sid(1000), SAMAccountName: "DC01$"}, Account: model.Account{UserAccountControl: model.UACServerTrustAccount, PrimaryGroupID: 516, Enabled: true}, DNSHostName: "dc01.corp.test"}}, nil, nil
}

func (s *Session) Close() error {
	s.Closed = true
	return nil
}

// CollectSchema renvoie un schéma minimal : un attribut membre d'un jeu de
// propriétés, une classe et deux droits étendus.
func (s *Session) CollectSchema(context.Context, *ldapc.RootDSE, ldapc.CollectOptions) (*model.Schema, []string, error) {
	if s.SchemaErr != nil {
		return nil, nil, s.SchemaErr
	}
	personalInfo := winsec.MustParseGUID("77b5b886-944a-11d1-aebd-0000f80367c1")
	return &model.Schema{
		Attributes: []model.SchemaAttribute{
			{Name: "telephoneNumber", SchemaIDGUID: winsec.MustParseGUID("bf967a49-0de6-11d0-a285-00aa003049e2"), PropertySet: personalInfo},
		},
		Classes: []model.SchemaClass{{Name: "user", SchemaIDGUID: winsec.ClassUser}},
		ExtendedRights: []model.ExtendedRight{
			{Name: "Personal-Information", RightsGUID: personalInfo, ValidAccesses: winsec.RightDSReadProperty | winsec.RightDSWriteProperty},
			{Name: "DS-Replication-Get-Changes-All", RightsGUID: winsec.RightDSReplicationGetChangesAll, ValidAccesses: winsec.RightDSControlAccess},
		},
	}, nil, nil
}

// CollectADCS renvoie une PKI minimale : un modèle publié par une autorité.
func (s *Session) CollectADCS(context.Context, *ldapc.RootDSE, ldapc.CollectOptions) (*model.ADCS, []string, error) {
	if s.ADCSErr != nil {
		return nil, nil, s.ADCSErr
	}
	pks := "CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=test"
	return &model.ADCS{
		Installed: true,
		Templates: []model.CertTemplate{{
			Object:        model.Object{DN: "CN=User,CN=Certificate Templates," + pks, Name: "User"},
			SchemaVersion: 1, ExtendedKeyUsage: []string{model.EKUClientAuth},
		}},
		EnrollmentServices: []model.EnrollmentService{{
			Object: model.Object{DN: "CN=CORP-CA,CN=Enrollment Services," + pks, Name: "CORP-CA"},
			CAName: "CORP-CA", DNSHostName: "ca01.corp.test", Templates: []string{"User"},
		}},
		CDPRead: true, CRLs: []model.CRL{},
	}, nil, nil
}

// CollectContainers renvoie la racine du domaine (liée à la Default Domain
// Policy), l'UO des contrôleurs de domaine, CN=Users, deux GPO et AdminSDHolder.
// Les descripteurs ne sont pas simulés : les tests d'ACL passent par enrich.
func (s *Session) CollectContainers(context.Context, *ldapc.RootDSE, ldapc.CollectOptions) (*model.Containers, []string, error) {
	if s.ContErr != nil {
		return nil, nil, s.ContErr
	}
	const base = "DC=corp,DC=test"
	pol := "CN=Policies,CN=System," + base
	ddp := "CN={31B2F340-016D-11D2-945F-00C04FB984F9}," + pol
	ddcp := "CN={6AC1786C-016F-11D2-945F-00C04FB984F9}," + pol
	obj := func(dn, name string, classes ...string) model.Object {
		return model.Object{DN: dn, Name: name, ObjectClass: append([]string{"top"}, classes...)}
	}
	holder := obj("CN=AdminSDHolder,CN=System,"+base, "AdminSDHolder", "container")
	return &model.Containers{
		Items: []model.Container{
			{Object: obj(base, "corp", "domain", "domainDNS"), GPLink: "[LDAP://" + ddp + ";0]"},
			{Object: obj("OU=Domain Controllers,"+base, "Domain Controllers", "organizationalUnit"), GPLink: "[LDAP://" + ddcp + ";0]"},
			{Object: obj("CN=Users,"+base, "Users", "container")},
		},
		GPOs: []model.GPO{
			{Object: obj(ddp, "{31B2F340-016D-11D2-945F-00C04FB984F9}", "container", "groupPolicyContainer"), DisplayName: "Default Domain Policy",
				FileSysPath: `\\corp.test\SysVol\corp.test\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}`},
			{Object: obj(ddcp, "{6AC1786C-016F-11D2-945F-00C04FB984F9}", "container", "groupPolicyContainer"), DisplayName: "Default Domain Controllers Policy",
				FileSysPath: `\\corp.test\SysVol\corp.test\Policies\{6AC1786C-016F-11D2-945F-00C04FB984F9}`},
		},
		AdminSDHolder: &holder,
	}, nil, nil
}

// CollectTrusts renvoie une approbation de forêt bidirectionnelle filtrée.
func (s *Session) CollectTrusts(context.Context, *ldapc.RootDSE, ldapc.CollectOptions) ([]model.Trust, []string, error) {
	if s.TrustErr != nil {
		return nil, nil, s.TrustErr
	}
	return []model.Trust{{
		Object:  model.Object{DN: "CN=partner.test,CN=System,DC=corp,DC=test", Name: "partner.test"},
		Partner: "partner.test", FlatName: "PARTNER", SID: "S-1-5-21-111-222-333",
		Direction:  model.TrustDirectionInbound | model.TrustDirectionOutbound,
		Type:       model.TrustTypeUplevel,
		Attributes: model.TrustForestTransitive,
	}}, nil, nil
}

// CollectPSO renvoie une PSO lisible appliquée au groupe Admins du domaine.
func (s *Session) CollectPSO(context.Context, *ldapc.RootDSE, ldapc.CollectOptions) ([]model.PasswordSettings, []string, error) {
	if s.PSOErr != nil {
		return nil, nil, s.PSOErr
	}
	p := model.PasswordSettings{
		Object:   model.Object{DN: "CN=Admins,CN=Password Settings Container,CN=System,DC=test,DC=local", Name: "Admins"},
		Readable: true, Precedence: 10, MinLength: 16, HistoryLength: 24, Complexity: true, LockoutThreshold: 5,
		AppliesTo: []string{"CN=Domain Admins,CN=Users,DC=test,DC=local"},
	}
	if s.PSOUnreadable {
		p = model.PasswordSettings{Object: p.Object}
		return []model.PasswordSettings{p}, []string{"PSO Admins : paramètres illisibles"}, nil
	}
	return []model.PasswordSettings{p}, nil, nil
}

// CollectForest renvoie Forest, ou une forêt réduite à corp.test.
// ReadSACLs renvoie, pour chaque objet demandé, la SACL de SACLs[dn] ou une
// erreur de droits (SeSecurityPrivilege manquant).
func (s *Session) ReadSACLs(_ context.Context, objs []model.SACLObject) ([]model.SACLObject, []string, error) {
	if s.SACLErr != nil {
		return nil, nil, s.SACLErr
	}
	var w []string
	out := make([]model.SACLObject, 0, len(objs))
	for _, o := range objs {
		if sd, ok := s.SACLs[o.DN]; ok {
			o.SecurityDescriptor, o.Readable = sd, true
		} else {
			o.Error = "SACL non renvoyée : le compte doit détenir SeSecurityPrivilege"
			w = append(w, "SACL de "+o.Name+" illisible : "+o.Error)
		}
		out = append(out, o)
	}
	return out, w, nil
}

// CollectInfra renvoie un sous-réseau, une sauvegarde récente, aucun RODC et
// une zone DNS en mises à jour sécurisées.
func (s *Session) CollectInfra(context.Context, *ldapc.RootDSE, ldapc.CollectOptions) (*model.Infra, []string, error) {
	last := time.Now().UTC().AddDate(0, 0, -1)
	return &model.Infra{
		Subnets: []string{"10.0.0.0/24"}, Backup: &model.BackupState{LastBackup: &last}, RODCs: []model.RODC{},
		DNSZones: []model.DNSZone{{Name: "corp.test", DN: "DC=corp.test,CN=MicrosoftDNS,DC=DomainDnsZones,DC=corp,DC=test", AllowUpdate: model.DNSUpdateSecure}},
	}, nil, nil
}

// CollectPasswordMetadata renvoie, pour chaque compte, un mot de passe changé
// en même temps que sa date.
func (s *Session) CollectPasswordMetadata(_ context.Context, dns []string, _ ldapc.CollectOptions) (map[string]model.PasswordMetadata, []string, error) {
	at := time.Now().UTC().AddDate(0, -1, 0)
	out := map[string]model.PasswordMetadata{}
	for _, dn := range dns {
		out[dn] = model.PasswordMetadata{PwdLastSetChanged: &at, UnicodePwdChanged: &at}
	}
	return out, nil, nil
}

// ResolveHost renvoie une adresse fixe.
func (s *Session) ResolveHost(context.Context, string) ([]string, error) {
	return []string{"10.0.0.10"}, nil
}

// CollectAuthN renvoie AuthN, sinon aucune stratégie ni silo.
func (s *Session) CollectAuthN(context.Context, *ldapc.RootDSE, ldapc.CollectOptions) (*model.AuthNConfig, []string, error) {
	if s.AuthNErr != nil {
		return nil, nil, s.AuthNErr
	}
	if s.AuthN != nil {
		return s.AuthN, nil, nil
	}
	return &model.AuthNConfig{Policies: []model.AuthNPolicy{}, Silos: []model.AuthNPolicySilo{}}, nil, nil
}

func (s *Session) CollectForest(_ context.Context, rd *ldapc.RootDSE, _ ldapc.CollectOptions) (*model.Forest, []string, error) {
	if s.ForestErr != nil {
		return nil, nil, s.ForestErr
	}
	if s.Forest != nil {
		f := *s.Forest
		f.Domains = append([]model.ForestDomain(nil), s.Forest.Domains...)
		return &f, nil, nil
	}
	return &model.Forest{
		RootDomain:      rd.ForestDNSName(),
		FunctionalLevel: int(rd.ForestFunctionality),
		Domains: []model.ForestDomain{{
			DNSName: rd.DomainDNSName(), NetBIOSName: "CORP", DN: rd.DefaultNamingContext, Root: true, TreeRoot: true,
			DCs: []model.ForestDC{{Host: s.Host, Site: "Default-First-Site-Name", GC: true}},
		}},
	}, nil, nil
}

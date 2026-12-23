// internal/enrich/adcs.go
//
// Enrichissement AD CS : chaque modèle de certificat et chaque autorité
// d'entreprise sont mis sous la forme attendue par les règles (collections
// cert_templates et cert_authorities), avec :
//   - published / publishedBy : autorités qui publient le modèle (un modèle non
//     publié ne permet d'obtenir aucun certificat) ;
//   - effectiveEKUs : utilisations réellement inscrites dans les certificats ;
//   - enrollmentRights : droits effectifs de chaque principal (Enroll,
//     AutoEnroll, contrôle total, écriture) ;
//   - lowPrivEnrollers / lowPrivWriters : noms des principaux ouverts à tous qui
//     peuvent s'inscrire (ESC1, ESC2, ESC3) ou modifier l'objet (ESC4, ESC5).
package enrich

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// Template est un modèle de certificat enrichi (collection cert_templates).
type Template struct {
	Name              string `json:"name" expr:"name"`
	DisplayName       string `json:"displayName" expr:"displayName"`
	DistinguishedName string `json:"distinguishedName" expr:"distinguishedName"`
	OID               string `json:"oid" expr:"oid"`
	SchemaVersion     int    `json:"schemaVersion" expr:"schemaVersion"`

	Published   bool     `json:"published" expr:"published"`
	PublishedBy []string `json:"publishedBy" expr:"publishedBy"`

	CertificateNameFlag   uint32   `json:"certificateNameFlag" expr:"certificateNameFlag"`
	EnrollmentFlag        uint32   `json:"enrollmentFlag" expr:"enrollmentFlag"`
	PrivateKeyFlag        uint32   `json:"privateKeyFlag" expr:"privateKeyFlag"`
	RASignature           int      `json:"raSignature" expr:"raSignature"`
	RAApplicationPolicies []string `json:"raApplicationPolicies" expr:"raApplicationPolicies"`
	EffectiveEKUs         []string `json:"effectiveEKUs" expr:"effectiveEKUs"`
	IssuancePolicies      []string `json:"issuancePolicies" expr:"issuancePolicies"`

	// AnyPurpose : EKU « Any Purpose » ou aucun EKU (ESC2) : le certificat est
	// utilisable pour tout usage, y compris comme agent d'inscription.
	AnyPurpose bool `json:"anyPurpose" expr:"anyPurpose"`
	// LinkedGroups : groupes liés (msDS-OIDToGroupLink) aux stratégies
	// d'émission du modèle (ESC13) ; le porteur du certificat obtient leurs
	// droits à l'ouverture de session.
	LinkedGroups []string `json:"linkedGroups" expr:"linkedGroups"`

	EnrolleeSuppliesSubject bool `json:"enrolleeSuppliesSubject" expr:"enrolleeSuppliesSubject"`
	ManagerApproval         bool `json:"managerApproval" expr:"managerApproval"`
	AllowsAuthentication    bool `json:"allowsAuthentication" expr:"allowsAuthentication"`
	EnrollmentAgent         bool `json:"enrollmentAgent" expr:"enrollmentAgent"`
	NoSecurityExtension     bool `json:"noSecurityExtension" expr:"noSecurityExtension"`

	Owner            *Principal      `json:"owner,omitempty" expr:"owner"`
	EnrollmentRights []TrusteeRights `json:"enrollmentRights" expr:"enrollmentRights"`
	LowPrivEnrollers []string        `json:"lowPrivEnrollers" expr:"lowPrivEnrollers"`
	LowPrivWriters   []string        `json:"lowPrivWriters" expr:"lowPrivWriters"`
	// ACLRead est faux si le descripteur n'a pas été lu : les droits sont alors
	// inconnus, pas absents.
	ACLRead bool `json:"aclRead" expr:"aclRead"`
	// AgentRestricted : chaque autorité d'entreprise a été lue et ses
	// restrictions d'agents d'inscription empêchent tout agent ouvert à tous de
	// demander un certificat au nom d'un compte privilégié (ESC3 bloqué côté
	// autorité). Faux dès qu'une autorité n'a pas pu être lue.
	AgentRestricted bool `json:"agentRestricted" expr:"agentRestricted"`
}

// Authority est une autorité d'entreprise enrichie (collection cert_authorities).
type Authority struct {
	Name              string   `json:"name" expr:"name"`
	DistinguishedName string   `json:"distinguishedName" expr:"distinguishedName"`
	DNSHostName       string   `json:"dnsHostName" expr:"dnsHostName"`
	Templates         []string `json:"templates" expr:"templates"`

	CertificateSubject string    `json:"certificateSubject" expr:"certificateSubject"`
	CertificateSHA1    string    `json:"certificateSha1" expr:"certificateSha1"`
	CertificateExpires time.Time `json:"certificateExpires" expr:"certificateExpires"`
	CertificateExpired bool      `json:"certificateExpired" expr:"certificateExpired"`
	// Algorithmes du certificat de l'autorité (noms Go : « RSA », « ECDSA »,
	// « SHA256-RSA », « SHA1-RSA »…), taille de clé en bits (0 si inconnue).
	CertificateKeyAlgorithm string `json:"certificateKeyAlgorithm" expr:"certificateKeyAlgorithm"`
	CertificateKeyBits      int    `json:"certificateKeyBits" expr:"certificateKeyBits"`
	CertificateSignature    string `json:"certificateSignature" expr:"certificateSignature"`
	// InNTAuth : le certificat de l'autorité figure dans NTAuthCertificates, ce
	// qui rend ses certificats utilisables pour l'ouverture de session.
	InNTAuth bool `json:"inNtAuth" expr:"inNtAuth"`

	Rights         []TrusteeRights `json:"rights" expr:"rights"`
	LowPrivWriters []string        `json:"lowPrivWriters" expr:"lowPrivWriters"`
	ACLRead        bool            `json:"aclRead" expr:"aclRead"`

	// Configuration lue dans le registre de l'autorité (source rpc_registry).
	// RegistryRead est faux si le registre n'a pas été lu entièrement : les
	// champs suivants valent alors leur valeur nulle.
	RegistryRead bool   `json:"registryRead" expr:"registryRead"`
	ActivePolicy string `json:"activePolicy" expr:"activePolicy"`
	// UserSpecifiedSAN : EDITF_ATTRIBUTESUBJECTALTNAME2 (ESC6).
	UserSpecifiedSAN bool `json:"userSpecifiedSan" expr:"userSpecifiedSan"`
	// AutoIssue : les requêtes sont émises sans approbation d'un gestionnaire.
	AutoIssue bool `json:"autoIssue" expr:"autoIssue"`
	// EnforceEncryptRequest : IF_ENFORCEENCRYPTICERTREQUEST (sinon ESC11).
	EnforceEncryptRequest bool `json:"enforceEncryptRequest" expr:"enforceEncryptRequest"`
	// SecurityExtensionDisabled : extension 1.3.6.1.4.1.311.25.2 désactivée (ESC16).
	SecurityExtensionDisabled bool `json:"securityExtensionDisabled" expr:"securityExtensionDisabled"`
	// Droits sur l'autorité (descripteur Security du registre) détenus par des
	// principaux hors Tier 0 (ESC7), et droit d'inscription des principaux
	// ouverts à tous.
	LowPrivManagers  []string `json:"lowPrivManagers" expr:"lowPrivManagers"`   // ManageCA
	LowPrivOfficers  []string `json:"lowPrivOfficers" expr:"lowPrivOfficers"`   // ManageCertificates
	LowPrivEnrollers []string `json:"lowPrivEnrollers" expr:"lowPrivEnrollers"` // Enroll
	// AgentRestrictions : des restrictions d'agents d'inscription sont définies.
	AgentRestrictions bool `json:"agentRestrictions" expr:"agentRestrictions"`
	// AgentRestrictionsRead : la valeur EnrollmentAgentRights a été décodée.
	AgentRestrictionsRead bool `json:"agentRestrictionsRead" expr:"agentRestrictionsRead"`
	// OpenAgentRules : restrictions qui laissent un agent ouvert à tous
	// demander un certificat au nom d'un compte privilégié, sous la forme
	// « agent -> cibles (modèle) ». Sans restriction, tout agent peut le faire
	// et la liste reste vide : voir AgentAbuseBlocked.
	OpenAgentRules []string `json:"openAgentRules" expr:"openAgentRules"`
	// AgentAbuseBlocked : registre lu, restrictions définies et décodées, et
	// aucune ne laisse un agent ouvert à tous viser un compte privilégié.
	AgentAbuseBlocked bool `json:"agentAbuseBlocked" expr:"agentAbuseBlocked"`

	// Valeurs lues depuis la v1.8 (RegistryExtended faux pour un snapshot
	// plus ancien : les champs suivants valent alors leur valeur nulle).
	RegistryExtended bool `json:"registryExtended" expr:"registryExtended"`
	// RoleSeparation : RoleSeparationEnabled = 1 ; un même compte ne peut
	// alors plus cumuler les rôles d'administrateur d'autorité, de
	// gestionnaire de certificats et d'auditeur.
	RoleSeparation bool `json:"roleSeparation" expr:"roleSeparation"`
	// AuditFilter : catégories d'audit de l'autorité (127 = toutes) ;
	// AuditMissing nomme les catégories non auditées.
	AuditFilter  int      `json:"auditFilter" expr:"auditFilter"`
	AuditMissing []string `json:"auditMissing" expr:"auditMissing"`
	// Périodes de publication des CRL (« 1 Weeks », « 1 Days »), vides si la
	// valeur n'est pas définie.
	CRLPeriod      string `json:"crlPeriod" expr:"crlPeriod"`
	DeltaCRLPeriod string `json:"deltaCrlPeriod" expr:"deltaCrlPeriod"`
}

// auditCategories : bits de AuditFilter (certsrv, valeurs documentées par
// « certutil -setreg CA\AuditFilter »).
var auditCategories = []struct {
	bit  int
	name string
}{
	{1, "démarrage et arrêt du service"},
	{2, "sauvegarde et restauration de la base"},
	{4, "émission et gestion des certificats"},
	{8, "révocation et publication des CRL"},
	{16, "paramètres de sécurité de l'autorité"},
	{32, "archivage et récupération des clés"},
	{64, "modification de la configuration"},
}

// caAudit renvoie les catégories d'audit absentes de AuditFilter.
func caAudit(filter uint32) []string {
	missing := []string{}
	for _, c := range auditCategories {
		if int(filter)&c.bit == 0 {
			missing = append(missing, c.name)
		}
	}
	return missing
}

func crlPeriod(units uint32, period string) string {
	if units == 0 || period == "" {
		return ""
	}
	return fmt.Sprintf("%d %s", units, period)
}

// enrichADCS construit les modèles et autorités enrichis.
func enrichADCS(pki *model.ADCS, d *Directory, now time.Time) ([]Template, []Authority, []string) {
	if pki == nil || !pki.Installed {
		return nil, nil, nil
	}
	var warnings []string

	ntauth := map[string]bool{}
	if pki.NTAuth != nil {
		for _, c := range pki.NTAuth.Certificates {
			ntauth[c.SHA1] = true
		}
	}

	authorities := make([]Authority, 0, len(pki.EnrollmentServices))
	for _, es := range pki.EnrollmentServices {
		a := Authority{
			Name: es.CAName, DistinguishedName: es.DN, DNSHostName: es.DNSHostName,
			Templates: es.Templates, ACLRead: es.SecurityDescriptor != nil,
		}
		if a.Name == "" {
			a.Name = es.Name
		}
		if len(es.Certificates) > 0 {
			c := es.Certificates[0]
			a.CertificateSubject, a.CertificateSHA1 = c.Subject, c.SHA1
			a.CertificateExpires, a.CertificateExpired = c.NotAfter, c.Expired(now)
			a.CertificateKeyAlgorithm, a.CertificateKeyBits = c.PublicKeyAlgorithm, c.PublicKeyBits
			a.CertificateSignature = c.SignatureAlgorithm
			for _, cc := range es.Certificates {
				if ntauth[cc.SHA1] {
					a.InNTAuth = true
				}
			}
		}
		rights, err := d.ObjectRights(es.SecurityDescriptor)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("autorité %s : %v", a.Name, err))
			a.ACLRead = false
		}
		a.Rights = rights
		a.LowPrivWriters = lowPrivNames(rights, TrusteeRights.CanModify)
		a.LowPrivManagers, a.LowPrivOfficers, a.LowPrivEnrollers = []string{}, []string{}, []string{}
		a.OpenAgentRules = []string{}
		a.AuditMissing = []string{}
		if reg := es.Registry; reg != nil && reg.Error == "" {
			if err := d.caRegistry(&a, reg); err != nil {
				warnings = append(warnings, fmt.Sprintf("autorité %s, registre : %v", a.Name, err))
			}
		}
		// Un blocage n'est retenu que si tout le registre a été lu.
		a.AgentAbuseBlocked = a.AgentAbuseBlocked && a.RegistryRead
		authorities = append(authorities, a)
	}
	// ESC3 n'est bloqué côté autorité que si toutes les autorités d'entreprise
	// le bloquent : l'agent peut présenter sa demande à n'importe laquelle.
	allAgentBlocked := len(authorities) > 0
	for _, a := range authorities {
		allAgentBlocked = allAgentBlocked && a.AgentAbuseBlocked
	}

	// Stratégies d'émission liées à un groupe : OID -> nom du groupe.
	oidGroups := map[string]string{}
	for _, ip := range pki.IssuancePolicies {
		if ip.GroupLink == "" || ip.OID == "" {
			continue
		}
		name := ip.GroupLink
		if sid, ok := d.resolveDN(ip.GroupLink); ok {
			if p := d.bySID[sid]; p != nil {
				name = p.Name
			}
		}
		oidGroups[ip.OID] = name
	}

	templates := make([]Template, 0, len(pki.Templates))
	for _, t := range pki.Templates {
		et := Template{
			Name: t.Name, DisplayName: t.DisplayName, DistinguishedName: t.DN, OID: t.OID,
			SchemaVersion: t.SchemaVersion, CertificateNameFlag: t.CertificateNameFlag,
			EnrollmentFlag: t.EnrollmentFlag, PrivateKeyFlag: t.PrivateKeyFlag, RASignature: t.RASignature,
			RAApplicationPolicies: nonNil(t.RAApplicationPolicies), EffectiveEKUs: nonNil(t.EffectiveEKUs()),
			IssuancePolicies:        nonNil(t.IssuancePolicies),
			EnrolleeSuppliesSubject: t.EnrolleeSuppliesSubject(), ManagerApproval: t.RequiresManagerApproval(),
			AllowsAuthentication: t.AllowsAuthentication(), EnrollmentAgent: t.IsEnrollmentAgent(),
			NoSecurityExtension: t.NoSecurityExtension(), ACLRead: t.SecurityDescriptor != nil,
			PublishedBy: []string{}, LinkedGroups: []string{}, AgentRestricted: allAgentBlocked,
		}
		ekus := t.EffectiveEKUs()
		et.AnyPurpose = len(ekus) == 0 || slices.Contains(ekus, model.EKUAnyPurpose)
		for _, oid := range t.IssuancePolicies {
			if g, ok := oidGroups[oid]; ok && !slices.Contains(et.LinkedGroups, g) {
				et.LinkedGroups = append(et.LinkedGroups, g)
			}
		}
		for _, a := range authorities {
			if slices.ContainsFunc(a.Templates, func(s string) bool { return strings.EqualFold(s, t.Name) }) {
				et.PublishedBy = append(et.PublishedBy, a.Name)
			}
		}
		et.Published = len(et.PublishedBy) > 0

		rights, err := d.ObjectRights(t.SecurityDescriptor)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("modèle %s : %v", t.Name, err))
			et.ACLRead = false
		}
		if rights == nil {
			rights = []TrusteeRights{}
		}
		et.EnrollmentRights = rights
		for _, r := range rights {
			if r.IsOwner {
				et.Owner = r.Principal
			}
		}
		et.LowPrivEnrollers = lowPrivNames(rights, func(r TrusteeRights) bool {
			return r.Enroll || r.AutoEnroll || r.FullControl
		})
		et.LowPrivWriters = lowPrivNames(rights, TrusteeRights.CanModify)
		templates = append(templates, et)
	}
	return templates, authorities, warnings
}

// lowPrivNames renvoie les noms des principaux ouverts à tous qui vérifient keep.
func lowPrivNames(rights []TrusteeRights, keep func(TrusteeRights) bool) []string {
	out := []string{}
	for _, r := range rights {
		if r.Principal.LowPrivileged && keep(r) {
			out = append(out, r.Principal.Name)
		}
	}
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// caRegistry renseigne les champs issus du registre de l'autorité.
func (d *Directory) caRegistry(a *Authority, reg *model.CARegistry) error {
	a.ActivePolicy = reg.ActivePolicy
	if reg.Extended {
		a.RegistryExtended = true
		a.RoleSeparation = reg.RoleSeparationEnabled == 1
		a.AuditFilter = int(reg.AuditFilter)
		a.AuditMissing = caAudit(reg.AuditFilter)
		a.CRLPeriod = crlPeriod(reg.CRLPeriodUnits, reg.CRLPeriod)
		a.DeltaCRLPeriod = crlPeriod(reg.CRLDeltaPeriodUnits, reg.CRLDeltaPeriod)
	}
	a.UserSpecifiedSAN = reg.EditFlags&model.EditfAttributeSubjectAltName2 != 0
	a.AutoIssue = reg.RequestDisposition&model.RequestDispositionPending == 0
	a.EnforceEncryptRequest = reg.InterfaceFlags&model.InterfaceFlagEnforceEncryptICertRequest != 0
	for _, oid := range reg.DisableExtensionList {
		if oid == model.OIDNTDSCASecurityExt {
			a.SecurityExtensionDisabled = true
		}
	}
	a.AgentRestrictions = len(reg.EnrollmentAgentRights) > 0

	desc, err := winsec.ParseSecurityDescriptor(reg.Security)
	if err != nil {
		return fmt.Errorf("descripteur Security illisible : %w", err)
	}
	a.RegistryRead = true
	// Restrictions illisibles : signalées, sans blocage retenu
	// (AgentAbuseBlocked reste faux) ; le reste du registre reste exploité.
	var agentErr error
	if err := d.agentRestrictions(a, reg.EnrollmentAgentRights); err != nil {
		agentErr = fmt.Errorf("restrictions d'agents d'inscription illisibles : %w", err)
	}
	if desc.DACL == nil {
		return agentErr
	}
	seen := map[string]bool{}
	for _, ace := range desc.DACL.ACEs {
		if !ace.Type.IsAllow() || ace.Type.IsCallback() || isPlaceholder(ace.SID) || seen[ace.SID.String()] {
			continue
		}
		seen[ace.SID.String()] = true
		p := d.Lookup(ace.SID)
		if p.Privileged || forestTier0(ace.SID) {
			continue
		}
		tok := d.Token(ace.SID)
		holds := func(s winsec.SID) bool { return tok[s.String()] }
		has := func(m uint32) bool {
			ok, _ := desc.DACL.EvaluateTypes(winsec.AccessMask(m), []winsec.GUID{{}}, holds)
			return ok
		}
		if has(model.CAManageCA) {
			a.LowPrivManagers = append(a.LowPrivManagers, p.Name)
		}
		if has(model.CAManageCertificates) {
			a.LowPrivOfficers = append(a.LowPrivOfficers, p.Name)
		}
		if p.LowPrivileged && has(model.CAEnroll) {
			a.LowPrivEnrollers = append(a.LowPrivEnrollers, p.Name)
		}
	}
	sort.Strings(a.LowPrivManagers)
	sort.Strings(a.LowPrivOfficers)
	sort.Strings(a.LowPrivEnrollers)
	return agentErr
}

// agentRestrictions décode EnrollmentAgentRights et recherche les entrées qui
// laissent un agent ouvert à tous (Everyone, Utilisateurs authentifiés,
// Utilisateurs du domaine…) demander un certificat au nom d'un compte
// privilégié. Une cible « couvre » un compte privilégié si elle figure dans son
// jeton : le compte lui-même ou l'un de ses groupes, y compris Everyone.
//
// Une ACE de refus annule l'autorisation pour le même agent, le même modèle et
// la même cible. Les SID agents d'une ACE d'autorisation sont évalués sur le
// jeton des principaux ouverts à tous : un groupe qui les contient compte aussi.
func (d *Directory) agentRestrictions(a *Authority, raw []byte) error {
	rs, err := winsec.ParseEnrollmentAgentRights(raw)
	if err != nil {
		return err
	}
	a.AgentRestrictionsRead = true

	// Jetons des comptes privilégiés actifs.
	var privTokens []map[string]bool
	for _, p := range d.Principals() {
		if p.Privileged && p.Enabled && (p.Kind == KindUser || p.Kind == KindComputer) {
			privTokens = append(privTokens, d.Token(p.sid))
		}
	}
	coversPrivileged := func(target winsec.SID) bool {
		key := target.String()
		for _, tok := range privTokens {
			if tok[key] {
				return true
			}
		}
		return false
	}
	// Un agent est ouvert à tous si un principal ouvert à tous le porte dans
	// son jeton (Everyone, Authenticated Users, ou un groupe qui les contient).
	openAgent := func(agent winsec.SID) bool {
		if p := d.Lookup(agent); p.LowPrivileged {
			return true
		}
		for _, s := range []winsec.SID{sidEveryone, sidAuthenticated} {
			if d.Token(s)[agent.String()] {
				return true
			}
		}
		return false
	}
	denied := func(agent winsec.SID, template string, target winsec.SID) bool {
		for _, r := range rs {
			if r.Allow || !r.Agent.Equal(agent) || !strings.EqualFold(r.Template, template) {
				continue
			}
			for _, t := range r.Targets {
				if t.Equal(target) {
					return true
				}
			}
		}
		return false
	}

	for _, r := range rs {
		if !r.Allow || !openAgent(r.Agent) {
			continue
		}
		var hits []string
		for _, t := range r.Targets {
			if coversPrivileged(t) && !denied(r.Agent, r.Template, t) {
				hits = append(hits, d.Lookup(t).Name)
			}
		}
		if len(hits) == 0 {
			continue
		}
		tpl := r.Template
		if r.AllTemplates() {
			tpl = "tous les modèles"
		}
		a.OpenAgentRules = append(a.OpenAgentRules,
			fmt.Sprintf("%s -> %s (%s)", d.Lookup(r.Agent).Name, strings.Join(hits, ", "), tpl))
	}
	a.AgentAbuseBlocked = a.AgentRestrictions && len(a.OpenAgentRules) == 0
	return nil
}

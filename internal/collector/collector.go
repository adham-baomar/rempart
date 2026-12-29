// internal/collector/collector.go
//
// Orchestration d'une collecte : connexion au DC, lecture du RootDSE,
// authentification, puis collecte des objets, assemblées en un model.Snapshot.
//
// Politique d'erreur :
//   - connexion, RootDSE, authentification, objet domaine : bloquants (sans eux,
//     le snapshot n'aurait pas de sens) ;
//   - utilisateurs, groupes, ordinateurs, schéma, AD CS : une collection en échec est tracée
//     dans Meta.Errors et les autres continuent. L'analyse marquera « non
//     évaluées » les règles qui en dépendent, au lieu de les croire conformes.
package collector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/adham-baomar/rempart/internal/collector/adcsweb"
	"github.com/adham-baomar/rempart/internal/collector/careg"
	"github.com/adham-baomar/rempart/internal/collector/dcreg"
	ldapc "github.com/adham-baomar/rempart/internal/collector/ldap"
	"github.com/adham-baomar/rempart/internal/collector/pkihttp"
	"github.com/adham-baomar/rempart/internal/collector/rpcprobe"
	"github.com/adham-baomar/rempart/internal/collector/sysvol"
	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
)

// Session est ce dont l'orchestration a besoin d'une connexion LDAP.
// *ldap.Conn l'implémente ; les tests fournissent une session simulée.
type Session interface {
	Info() ldapc.ConnInfo
	ReadRootDSE(ctx context.Context) (*ldapc.RootDSE, error)
	Bind(ctx context.Context, cred ldapc.Credentials) (ldapc.BindInfo, error)
	CollectDomain(ctx context.Context, rd *ldapc.RootDSE, opts ldapc.CollectOptions) (model.Domain, []string, error)
	CollectUsers(ctx context.Context, rd *ldapc.RootDSE, opts ldapc.CollectOptions) ([]model.User, []string, error)
	CollectGroups(ctx context.Context, rd *ldapc.RootDSE, opts ldapc.CollectOptions) ([]model.Group, []string, error)
	CollectComputers(ctx context.Context, rd *ldapc.RootDSE, opts ldapc.CollectOptions) ([]model.Computer, []string, error)
	CollectSchema(ctx context.Context, rd *ldapc.RootDSE, opts ldapc.CollectOptions) (*model.Schema, []string, error)
	CollectADCS(ctx context.Context, rd *ldapc.RootDSE, opts ldapc.CollectOptions) (*model.ADCS, []string, error)
	CollectContainers(ctx context.Context, rd *ldapc.RootDSE, opts ldapc.CollectOptions) (*model.Containers, []string, error)
	CollectTrusts(ctx context.Context, rd *ldapc.RootDSE, opts ldapc.CollectOptions) ([]model.Trust, []string, error)
	CollectPSO(ctx context.Context, rd *ldapc.RootDSE, opts ldapc.CollectOptions) ([]model.PasswordSettings, []string, error)
	CollectForest(ctx context.Context, rd *ldapc.RootDSE, opts ldapc.CollectOptions) (*model.Forest, []string, error)
	CollectAuthN(ctx context.Context, rd *ldapc.RootDSE, opts ldapc.CollectOptions) (*model.AuthNConfig, []string, error)
	ReadSACLs(ctx context.Context, objs []model.SACLObject) ([]model.SACLObject, []string, error)
	CollectPasswordMetadata(ctx context.Context, dns []string, opts ldapc.CollectOptions) (map[string]model.PasswordMetadata, []string, error)
	CollectInfra(ctx context.Context, rd *ldapc.RootDSE, opts ldapc.CollectOptions) (*model.Infra, []string, error)
	ResolveHost(ctx context.Context, host string) ([]string, error)
	Close() error
}

// Dialer ouvre une Session.
type Dialer func(ctx context.Context, opts ldapc.Options) (Session, error)

// DefaultDialer utilise la vraie connexion LDAP.
func DefaultDialer(ctx context.Context, opts ldapc.Options) (Session, error) {
	conn, err := ldapc.Dial(ctx, opts)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// Options paramètre une collecte.
type Options struct {
	LDAP        ldapc.Options
	Credentials ldapc.Credentials
	Collect     ldapc.CollectOptions
	// Sysvol : lecture des ACL des dossiers de GPO dans SYSVOL. Reader nil :
	// lecteur natif du système (Windows uniquement).
	Sysvol SysvolOptions
	// GPOContent : lecture du contenu des fichiers de GPO dans SYSVOL (mots de
	// passe des préférences…). Reader nil : lecteur natif (Windows uniquement).
	GPOContent SysvolOptions
	// CARegistry : lecture du registre des autorités d'entreprise (registre
	// distant). Reader nil : lecteur natif (Windows uniquement).
	CARegistry CARegistryOptions
	// DCRegistry : lecture du registre et de l'état du Spouleur sur chaque
	// contrôleur de domaine. Reader nil : lecteur natif (Windows uniquement).
	DCRegistry DCRegistryOptions
	// SACL : lecture facultative des SACL d'objets sensibles (v2.0-beta.4).
	SACL SACLOptions
	// RPCCoercion : test facultatif des interfaces RPC de coercition (EFSRPC,
	// MS-DFSNM) sur chaque DC. Transport nil : transport natif (Windows).
	RPCCoercion RPCCoercionOptions
	// WebEnrollment : sonde des points d'inscription web AD CS (ESC8).
	WebEnrollment WebEnrollmentOptions
	// PKIHTTP : sonde des points HTTP de CDP, AIA et OCSP.
	PKIHTTP     PKIHTTPOptions
	ToolVersion string
	Logger      *slog.Logger
	Dialer      Dialer // nil = DefaultDialer
	// Progress : appelée au début de chaque étape (nil : silencieux).
	Progress func(Step)
	now      func() time.Time
}

// Step décrit l'étape en cours d'une collecte.
type Step struct {
	Domain string // vide avant la lecture du RootDSE
	Label  string
	N      int
	Total  int
	// Entries : entrées LDAP reçues depuis la connexion ; nil si inconnu.
	Entries func() int64
}

// ldapSteps : étapes toujours faites, de la connexion à l'infrastructure.
const ldapSteps = 14

// stepCount compte les étapes d'une collecte avec ces options.
func stepCount(o Options) int {
	n := ldapSteps
	for _, on := range []bool{o.Sysvol.Enabled, o.GPOContent.Enabled, o.CARegistry.Enabled, o.WebEnrollment.Enabled,
		o.PKIHTTP.Enabled, o.SACL.Enabled, o.DCRegistry.Enabled, o.RPCCoercion.Enabled} {
		if on {
			n++
		}
	}
	return n
}

// SysvolOptions règle la lecture de SYSVOL.
type SysvolOptions struct {
	Enabled bool
	Reader  sysvol.Reader
}

// CARegistryOptions règle la lecture du registre des autorités.
type CARegistryOptions struct {
	Enabled bool
	Reader  careg.Reader
}

// SACLOptions règle la lecture des SACL des objets sensibles (--collect-sacl) ;
// elle exige un compte qui détient SeSecurityPrivilege.
type SACLOptions struct {
	Enabled bool
}

// DCRegistryOptions règle la lecture du registre des contrôleurs de domaine.
type DCRegistryOptions struct {
	Enabled bool
	Reader  dcreg.Reader
}

// RPCCoercionOptions règle le test des interfaces RPC de coercition.
type RPCCoercionOptions struct {
	Enabled   bool
	Transport rpcprobe.Transport
}

// WebEnrollmentOptions règle la sonde des points d'inscription web. EPA :
// test de la protection étendue avec les jetons de la session (Windows,
// --auth sspi) ; Probe.Auth est alors rempli par le lecteur natif s'il est nil.
type WebEnrollmentOptions struct {
	Enabled bool
	EPA     bool
	Probe   adcsweb.Options
}

// PKIHTTPOptions règle la sonde des points HTTP de la PKI.
type PKIHTTPOptions struct {
	Enabled bool
	Probe   pkihttp.Options
}

// Run exécute une collecte complète et renvoie le snapshot.
func Run(ctx context.Context, opts Options) (*model.Snapshot, error) {
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	opts.LDAP.Logger = log
	now := opts.now
	if now == nil {
		now = time.Now
	}
	dial := opts.Dialer
	if dial == nil {
		dial = DefaultDialer
	}
	started := now()

	at := Step{Total: stepCount(opts)}
	step := func(label string) {
		at.Label, at.N = label, at.N+1
		if opts.Progress != nil {
			opts.Progress(at)
		}
	}

	step("connexion au DC")
	sess, err := dial(ctx, opts.LDAP)
	if err != nil {
		return nil, err
	}
	defer sess.Close()
	if c, ok := sess.(interface{ EntriesRead() int64 }); ok {
		at.Entries = c.EntriesRead
	}

	// Le RootDSE est lisible avant authentification : on vérifie la cible au
	// plus tôt et on obtient le FQDN du DC (utile à Kerberos si l'on s'est
	// connecté par adresse IP).
	rd, err := sess.ReadRootDSE(ctx)
	if err != nil {
		return nil, err
	}
	warnings, err := rd.Check()
	if err != nil {
		return nil, err
	}
	for _, w := range warnings {
		log.Warn(w)
	}

	cred := opts.Credentials
	info := sess.Info()
	if cred.SPN == "" && net.ParseIP(info.Target.Host) != nil && rd.DNSHostName != "" &&
		(cred.Method == ldapc.AuthKerberos || cred.Method == ldapc.AuthSSPI) {
		cred.SPN = "ldap/" + rd.DNSHostName
		log.Info("SPN déduit du RootDSE", "spn", cred.SPN)
	}
	at.Domain = rd.DomainDNSName()
	step("authentification")
	bind, err := sess.Bind(ctx, cred)
	if err != nil {
		return nil, err
	}

	snap := &model.Snapshot{
		SchemaVersion: model.SchemaVersion,
		Meta: model.Meta{
			ToolVersion: opts.ToolVersion,
			StartedAt:   started.UTC(),
			Warnings:    warnings,
			Stats:       map[string]int{},
			Connection: model.Connection{
				DC:             rd.DNSHostName,
				Address:        info.RemoteAddr,
				Transport:      string(info.Transport),
				TLSVersion:     info.TLSVersion,
				TLSVerified:    info.TLSVerified,
				CertSHA256:     info.CertSHA256,
				CertNotAfter:   info.CertNotAfter,
				AuthMethod:     string(bind.Method),
				Identity:       bind.Identity,
				ChannelBinding: bind.ChannelBinding,
				ClockSkew:      rd.ClockSkew,
			},
		},
	}

	step("objet domaine")
	domain, w, err := sess.CollectDomain(ctx, rd, opts.Collect)
	if err != nil {
		return nil, err
	}
	snap.Domain = domain
	snap.Meta.Warnings = append(snap.Meta.Warnings, w...)

	// Collections indépendantes : un échec n'interrompt pas les suivantes,
	// sauf annulation explicite (Ctrl+C), qui arrête tout.
	failed := 0
	record := func(name string, n int, w []string, err error) error {
		snap.Meta.Warnings = append(snap.Meta.Warnings, w...)
		if err != nil {
			if errors.Is(err, context.Canceled) || ctx.Err() != nil {
				return err
			}
			failed++
			log.Error("collection en échec", "collection", name, "erreur", err)
			snap.Meta.Errors = append(snap.Meta.Errors, model.CollectionError{Collection: name, Message: err.Error()})
			return nil
		}
		snap.Meta.Stats[name] = n
		return nil
	}

	step("utilisateurs")
	users, w, err := sess.CollectUsers(ctx, rd, opts.Collect)
	// msDS-GroupMSAMembership est demandé avec les comptes : la source
	// ldap_msa suit le succès de cette collection.
	msaOK := err == nil
	usersOK := err == nil
	if err := record("users", len(users), w, err); err != nil {
		return nil, err
	}
	snap.Users = users

	step("groupes")
	groups, w, err := sess.CollectGroups(ctx, rd, opts.Collect)
	groupsOK := err == nil
	if err := record("groups", len(groups), w, err); err != nil {
		return nil, err
	}
	snap.Groups = groups

	step("ordinateurs")
	computers, w, err := sess.CollectComputers(ctx, rd, opts.Collect)
	computersOK := err == nil
	if err := record("computers", len(computers), w, err); err != nil {
		return nil, err
	}
	snap.Computers = computers

	// Métadonnées des mots de passe des comptes privilégiés. Non bloquant.
	pwdMetaOK := false
	if usersOK && groupsOK {
		var err error
		if pwdMetaOK, err = collectPasswordMetadata(ctx, sess, snap, opts.Collect); err != nil {
			return nil, err
		}
	}

	// Le schéma ne compte pas parmi les collections d'objets : sans lui, l'analyse
	// des ACL perd seulement les jeux de propriétés et les noms des GUID propres
	// à la forêt (source ldap_schema absente).
	// Le schéma et AD CS ne comptent pas non plus parmi les collections d'objets.
	optionalFailed := func(name string, w []string, err error) (bool, error) {
		snap.Meta.Warnings = append(snap.Meta.Warnings, w...)
		if err == nil {
			return false, nil
		}
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			return true, err
		}
		log.Error("collection en échec", "collection", name, "erreur", err)
		snap.Meta.Errors = append(snap.Meta.Errors, model.CollectionError{Collection: name, Message: err.Error()})
		return true, nil
	}

	step("schéma")
	schema, w, err := sess.CollectSchema(ctx, rd, opts.Collect)
	schemaFailed, err := optionalFailed("schema", w, err)
	if err != nil {
		return nil, err
	}
	if !schemaFailed {
		snap.Schema = schema
		snap.Meta.Stats["schema_attributes"] = len(schema.Attributes)
		snap.Meta.Stats["schema_classes"] = len(schema.Classes)
		snap.Meta.Stats["extended_rights"] = len(schema.ExtendedRights)
	}

	step("AD CS")
	adcs, w, err := sess.CollectADCS(ctx, rd, opts.Collect)
	adcsFailed, err := optionalFailed("adcs", w, err)
	if err != nil {
		return nil, err
	}
	if !adcsFailed {
		snap.ADCS = adcs
		snap.Meta.Stats["cert_templates"] = len(adcs.Templates)
		snap.Meta.Stats["enrollment_services"] = len(adcs.EnrollmentServices)
	}

	step("conteneurs et GPO")
	containers, w, err := sess.CollectContainers(ctx, rd, opts.Collect)
	containersFailed, err := optionalFailed("containers", w, err)
	if err != nil {
		return nil, err
	}
	if !containersFailed {
		snap.Containers = containers
		snap.Meta.Stats["containers"] = len(containers.Items)
		snap.Meta.Stats["gpos"] = len(containers.GPOs)
	}

	step("approbations")
	trusts, w, err := sess.CollectTrusts(ctx, rd, opts.Collect)
	trustsFailed, err := optionalFailed("trusts", w, err)
	if err != nil {
		return nil, err
	}
	if !trustsFailed {
		snap.Trusts = trusts
		snap.Meta.Stats["trusts"] = len(trusts)
	}

	// Domaines de la forêt (partition de configuration). Non bloquant.
	step("forêt")
	forest, w, err := sess.CollectForest(ctx, rd, opts.Collect)
	forestFailed, err := optionalFailed("forest", w, err)
	if err != nil {
		return nil, err
	}
	if !forestFailed {
		snap.Forest = forest
		snap.Meta.Stats["forest_domains"] = len(forest.Domains)
	}

	// Stratégies et silos d'authentification (v1.8). Non bloquant.
	step("stratégies d'authentification")
	authn, w, err := sess.CollectAuthN(ctx, rd, opts.Collect)
	authnFailed, err := optionalFailed("authn", w, err)
	if err != nil {
		return nil, err
	}
	if !authnFailed {
		snap.AuthN = authn
		snap.Meta.Stats["authn_policies"] = len(authn.Policies)
		snap.Meta.Stats["authn_silos"] = len(authn.Silos)
	}

	// PSO : la source n'est déclarée que si toutes les PSO sont lisibles, pour
	// qu'un compte sans droit de lecture ne rende pas les règles faussement
	// conformes.
	step("stratégies de mot de passe")
	psos, w, err := sess.CollectPSO(ctx, rd, opts.Collect)
	psoFailed, err := optionalFailed("pso", w, err)
	if err != nil {
		return nil, err
	}
	psoReadable := !psoFailed
	if !psoFailed {
		snap.PasswordSettings = psos
		snap.Meta.Stats["password_settings"] = len(psos)
		for _, p := range psos {
			if !p.Readable {
				psoReadable = false
			}
		}
	}

	// Sous-réseaux, sauvegarde, RODC et zones DNS (v2.3). Non bloquant.
	step("sites, sauvegarde et DNS")
	infra, w, err := sess.CollectInfra(ctx, rd, opts.Collect)
	infraFailed, err := optionalFailed("infra", w, err)
	if err != nil {
		return nil, err
	}
	allResolved := false
	if !infraFailed && infra != nil {
		snap.Infra = infra
		if computersOK {
			var w []string
			infra.DCAddresses, allResolved, w = resolveDCs(ctx, sess, computers)
			snap.Meta.Warnings = append(snap.Meta.Warnings, w...)
		}
		snap.Meta.Stats["subnets"] = len(infra.Subnets)
		snap.Meta.Stats["dns_zones"] = len(infra.DNSZones)
	}

	// SYSVOL : après les GPO, sur le DC interrogé. Non bloquant.
	sysvolOK := false
	if opts.Sysvol.Enabled {
		step("ACL de SYSVOL")
	}
	if opts.Sysvol.Enabled && snap.Containers != nil && len(snap.Containers.GPOs) > 0 {
		reader := opts.Sysvol.Reader
		if reader == nil {
			reader = sysvol.NativeReader()
		}
		ok, w, err := sysvol.Collect(ctx, reader, snap.Meta.Connection.DC, snap.Containers.GPOs)
		switch {
		case errors.Is(err, sysvol.ErrUnsupported):
			log.Info("SYSVOL non lu", "raison", err.Error())
			snap.Meta.Warnings = append(snap.Meta.Warnings, w...)
		default:
			sysvolFailed, err := optionalFailed("sysvol", w, err)
			if err != nil {
				return nil, err
			}
			sysvolOK = ok && !sysvolFailed
		}
		if sysvolOK {
			n := 0
			for _, g := range snap.Containers.GPOs {
				if g.Sysvol != nil && g.Sysvol.Error == "" {
					n++
				}
			}
			snap.Meta.Stats["sysvol_gpos"] = n
			log.Info("collection terminée", "collection", "SYSVOL", "objets", n, "avertissements", len(w))
		}
	}

	// Contenu des GPO dans SYSVOL. Non bloquant.
	contentOK := false
	if opts.GPOContent.Enabled {
		step("contenu des GPO")
	}
	if opts.GPOContent.Enabled && snap.Containers != nil && len(snap.Containers.GPOs) > 0 {
		reader := opts.GPOContent.Reader
		if reader == nil {
			reader = sysvol.NativeReader()
		}
		ok, w, err := sysvol.CollectContent(ctx, reader, snap.Meta.Connection.DC, snap.Containers.GPOs)
		switch {
		case errors.Is(err, sysvol.ErrUnsupported):
			log.Info("contenu des GPO non lu", "raison", err.Error())
			snap.Meta.Warnings = append(snap.Meta.Warnings, w...)
		default:
			contentFailed, err := optionalFailed("gpo_content", w, err)
			if err != nil {
				return nil, err
			}
			contentOK = ok && !contentFailed
		}
		if contentOK {
			n, pw, tmpl, groups := 0, 0, 0, 0
			for _, g := range snap.Containers.GPOs {
				if g.Content != nil && g.Content.Error == "" {
					n++
				}
				if g.Content != nil {
					pw += len(g.Content.Passwords)
					if g.Content.SecurityTemplate {
						tmpl++
					}
					if len(g.Content.RestrictedGroups) > 0 || len(g.Content.LocalGroups) > 0 {
						groups++
					}
				}
			}
			snap.Meta.Stats["gpo_content"] = n
			snap.Meta.Stats["gpp_passwords"] = pw
			snap.Meta.Stats["gpo_security_templates"] = tmpl
			snap.Meta.Stats["gpo_group_settings"] = groups
			log.Info("collection terminée", "collection", "contenu des GPO", "objets", n, "avertissements", len(w))

			// NETLOGON : même lecteur, même DC. Un échec n'annule pas la source.
			nl, err := sysvol.CollectNetlogon(ctx, reader, snap.Meta.Connection.DC, snap.Domain.DNSName)
			if err != nil {
				return nil, err
			}
			snap.Netlogon = nl
			if nl.Error != "" {
				snap.Meta.Warnings = append(snap.Meta.Warnings, "NETLOGON : "+nl.Error)
			}
			if nl.Truncated {
				snap.Meta.Warnings = append(snap.Meta.Warnings, fmt.Sprintf("NETLOGON : parcouru partiellement (limite de %d scripts)", sysvol.MaxContentFiles))
			}
			sec := len(nl.Secrets)
			for _, g := range snap.Containers.GPOs {
				if g.Content != nil {
					sec += len(g.Content.Secrets)
				}
			}
			snap.Meta.Stats["netlogon_scripts"] = nl.Scripts
			snap.Meta.Stats["script_secrets"] = sec
			log.Info("collection terminée", "collection", "NETLOGON", "objets", nl.Scripts)
		}
	}

	// Registre des autorités d'entreprise. Non bloquant.
	caregOK := false
	if opts.CARegistry.Enabled {
		step("registre des autorités")
	}
	if opts.CARegistry.Enabled && snap.ADCS != nil && len(snap.ADCS.EnrollmentServices) > 0 {
		reader := opts.CARegistry.Reader
		if reader == nil {
			reader = careg.NativeReader()
		}
		ok, w, err := careg.Collect(ctx, reader, snap.ADCS.EnrollmentServices)
		switch {
		case errors.Is(err, careg.ErrUnsupported):
			log.Info("registre des autorités non lu", "raison", err.Error())
			snap.Meta.Warnings = append(snap.Meta.Warnings, w...)
		default:
			failed, err := optionalFailed("ca_registry", w, err)
			if err != nil {
				return nil, err
			}
			caregOK = ok && !failed
		}
		if caregOK {
			n := 0
			for _, e := range snap.ADCS.EnrollmentServices {
				if e.Registry != nil && e.Registry.Error == "" {
					n++
				}
			}
			snap.Meta.Stats["ca_registry"] = n
			log.Info("collection terminée", "collection", "registre des autorités", "objets", n, "avertissements", len(w))
		}
	}

	// Points d'inscription web (ESC8). Non bloquant.
	webOK := false
	if opts.WebEnrollment.Enabled {
		step("inscription web AD CS")
	}
	if opts.WebEnrollment.Enabled && snap.ADCS != nil && len(snap.ADCS.EnrollmentServices) > 0 {
		po := opts.WebEnrollment.Probe
		if opts.WebEnrollment.EPA && po.Auth == nil {
			po.Auth = adcsweb.NativeAuthenticator()
		}
		if !opts.WebEnrollment.EPA {
			po.Auth = nil
		}
		eps, w, err := adcsweb.Collect(ctx, po, snap.ADCS.EnrollmentServices)
		failed, err := optionalFailed("adcs_web", w, err)
		if err != nil {
			return nil, err
		}
		if !failed {
			webOK = true
			snap.ADCS.WebEnrollment = eps
			n := 0
			for _, e := range eps {
				if e.Reachable {
					n++
				}
			}
			snap.Meta.Stats["adcs_web"] = n
			log.Info("collection terminée", "collection", "inscription web AD CS", "points", len(eps), "joignables", n, "avertissements", len(w))
		}
	}

	// Points HTTP de CDP, AIA et OCSP. Non bloquant ; après le registre des
	// autorités, dont viennent les emplacements de publication.
	pkiHTTPOK := false
	if opts.PKIHTTP.Enabled {
		step("CDP, AIA et OCSP")
	}
	if opts.PKIHTTP.Enabled && snap.ADCS != nil && snap.ADCS.Installed {
		eps, crls, w, err := pkihttp.Collect(ctx, opts.PKIHTTP.Probe, snap.ADCS)
		failed, err := optionalFailed("pki_http", w, err)
		if err != nil {
			return nil, err
		}
		if !failed {
			pkiHTTPOK = true
			snap.ADCS.PKIEndpoints = eps
			snap.ADCS.CRLs = append(snap.ADCS.CRLs, crls...)
			n := 0
			for _, e := range eps {
				if e.Reachable {
					n++
				}
			}
			snap.Meta.Stats["pki_http"] = n
			log.Info("collection terminée", "collection", "points HTTP de la PKI", "points", len(eps), "joignables", n, "avertissements", len(w))
		}
	}

	// SACL des objets sensibles (facultatif, exige SeSecurityPrivilege). Non
	// bloquant : la source n'est déclarée que si une SACL au moins a été lue.
	saclOK := false
	if opts.SACL.Enabled {
		step("SACL")
	}
	if opts.SACL.Enabled {
		targets := SACLTargets(snap)
		objs, w, err := sess.ReadSACLs(ctx, targets)
		failed, err := optionalFailed("sacl", w, err)
		if err != nil {
			return nil, err
		}
		if !failed {
			n := 0
			for _, o := range objs {
				if o.Readable {
					n++
				}
			}
			snap.Meta.Stats["sacl_objects"] = n
			snap.SACL = &model.SACLAudit{Objects: objs}
			saclOK = n > 0
			log.Info("collection terminée", "collection", "SACL", "objets", n, "demandés", len(objs), "avertissements", len(w))
		}
	}

	// Registre des contrôleurs de domaine. Non bloquant.
	dcregOK := false
	if opts.DCRegistry.Enabled {
		step("registre des contrôleurs de domaine")
	}
	if opts.DCRegistry.Enabled && !computersFailed(snap) {
		reader := opts.DCRegistry.Reader
		if reader == nil {
			reader = dcreg.NativeReader()
		}
		regs, ok, w, err := dcreg.Collect(ctx, reader, snap.Computers)
		switch {
		case errors.Is(err, dcreg.ErrUnsupported):
			log.Info("registre des contrôleurs de domaine non lu", "raison", err.Error())
			snap.Meta.Warnings = append(snap.Meta.Warnings, w...)
		default:
			failed, err := optionalFailed("dc_registry", w, err)
			if err != nil {
				return nil, err
			}
			dcregOK = ok && !failed
		}
		if dcregOK {
			snap.DCRegistry = regs
			n := 0
			for _, r := range regs {
				if r.Error == "" {
					n++
				}
			}
			snap.Meta.Stats["dc_registry"] = n
			log.Info("collection terminée", "collection", "registre des contrôleurs de domaine", "objets", n, "avertissements", len(w))
		}
	}

	// Interfaces RPC de coercition des DC (facultatif). Non bloquant.
	rpcOK := false
	if opts.RPCCoercion.Enabled {
		step("interfaces RPC")
	}
	if opts.RPCCoercion.Enabled && !computersFailed(snap) {
		tr := opts.RPCCoercion.Transport
		if tr == nil {
			tr = rpcprobe.NativeTransport()
		}
		probes, ok, w, err := rpcprobe.Collect(ctx, tr, snap.Computers)
		switch {
		case errors.Is(err, rpcprobe.ErrUnsupported):
			log.Info("interfaces RPC de coercition non testées", "raison", err.Error())
			snap.Meta.Warnings = append(snap.Meta.Warnings, w...)
		default:
			failed, err := optionalFailed("rpc_coercion", w, err)
			if err != nil {
				return nil, err
			}
			rpcOK = ok && !failed
		}
		if rpcOK {
			snap.RPCProbes = probes
			n, reached := 0, 0
			for _, p := range probes {
				up := false
				for _, i := range p.Interfaces {
					if i.Status != model.RPCProbeError {
						up = true
					}
					if i.Status == model.RPCProbeExposed {
						n++
					}
				}
				if up {
					reached++
				}
			}
			snap.Meta.Stats["rpc_exposed"] = n
			snap.Meta.Stats["rpc_reachable"] = reached
			log.Info("collection terminée", "collection", "interfaces RPC de coercition", "dc", len(probes), "joignables", reached, "liaisons acceptées", n, "avertissements", len(w))
		}
	}

	// Sources : LDAP est acquis ; les ACL ne le sont que si elles ont été
	// demandées et que toutes les collections ont abouti.
	snap.Meta.Sources = []string{model.SourceLDAP}
	if opts.Collect.SecurityDescriptors && failed == 0 && domain.SecurityDescriptor != nil {
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceLDAPSD)
	}
	if !schemaFailed {
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceLDAPSchema)
	}
	if msaOK {
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceLDAPMSA, model.SourceLDAPDMSA)
	}
	if pwdMetaOK {
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceLDAPPwdMeta)
	}
	if !adcsFailed {
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceLDAPADCS)
		if snap.ADCS != nil && (snap.ADCS.CDPRead || !snap.ADCS.Installed) {
			snap.Meta.Sources = append(snap.Meta.Sources, model.SourceLDAPCDP)
		}
	}
	if !containersFailed {
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceLDAPContainers)
	}
	if !trustsFailed {
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceLDAPTrusts)
	}
	if !forestFailed {
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceLDAPForest)
	}
	if !authnFailed {
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceLDAPAuthN)
	}
	if psoReadable {
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceLDAPPSO)
	}
	if in := snap.Infra; in != nil {
		if in.Subnets != nil && allResolved {
			snap.Meta.Sources = append(snap.Meta.Sources, model.SourceLDAPSites)
		}
		if in.Backup != nil {
			snap.Meta.Sources = append(snap.Meta.Sources, model.SourceLDAPBackup)
		}
		if in.RODCs != nil {
			snap.Meta.Sources = append(snap.Meta.Sources, model.SourceLDAPRODC)
		}
		if in.DNSZones != nil {
			snap.Meta.Sources = append(snap.Meta.Sources, model.SourceLDAPDNS)
		}
	}
	if saclOK {
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceLDAPSACL)
	}
	if usersOK && computersOK {
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceLDAPCertMap)
	}
	if snap.Forest != nil && snap.Forest.DSHeuristics != nil {
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceLDAPDSHeuristics)
	}
	if opts.Collect.SecurityDescriptors && kdsReadable(snap.Forest) {
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceLDAPKDS)
	}
	if sysvolOK {
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceSMBSysvol)
	}
	if contentOK {
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceSMBGPOContent, model.SourceLegacyProtocols)
	}
	if caregOK {
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceRPCRegistry)
	}
	if dcregOK {
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceRPCDCRegistry)
	}
	if rpcOK {
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceRPCCoercion)
	}
	if pkiHTTPOK {
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceHTTPPKI)
	}
	if webOK {
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceHTTPCA)
	}
	snap.Meta.Probes = activeProbes(opts)
	snap.Meta.Duration = now().Sub(started)

	if failed == 3 {
		return snap, fmt.Errorf("aucune collection d'objets n'a abouti (voir les erreurs)")
	}
	return snap, nil
}

// resolveDCs résout par DNS les adresses des contrôleurs de domaine actifs.
// complete est faux si l'un d'eux n'a pas pu l'être : la couverture par les
// sous-réseaux ne doit alors pas conclure.
func resolveDCs(ctx context.Context, sess Session, computers []model.Computer) (out []model.DCAddress, complete bool, warnings []string) {
	out, complete = []model.DCAddress{}, true
	for _, c := range computers {
		if !c.Enabled || (!c.IsDomainController() && c.UserAccountControl&model.UACPartialSecretsAccount == 0) {
			continue
		}
		var addrs []string
		err := errors.New("dNSHostName absent")
		if c.DNSHostName != "" {
			addrs, err = sess.ResolveHost(ctx, c.DNSHostName)
		}
		if err != nil || len(addrs) == 0 {
			complete = false
			warnings = append(warnings, fmt.Sprintf("adresse du contrôleur de domaine %s non résolue : %v", c.SAMAccountName, err))
			continue
		}
		out = append(out, model.DCAddress{Name: c.SAMAccountName, Host: c.DNSHostName, Addresses: addrs})
	}
	return out, complete && len(out) > 0, warnings
}

// computersFailed indique que la collecte des ordinateurs a échoué.
func computersFailed(snap *model.Snapshot) bool {
	for _, e := range snap.Meta.Errors {
		if e.Collection == "computers" {
			return true
		}
	}
	return false
}

// kdsReadable indique qu'au moins une clé racine KDS a été lue et que toutes
// portent leur descripteur : sans cela, la règle ne doit pas conclure.
func kdsReadable(f *model.Forest) bool {
	if f == nil || len(f.KDSRootKeys) == 0 {
		return false
	}
	for _, k := range f.KDSRootKeys {
		if len(k.SecurityDescriptor) == 0 {
			return false
		}
	}
	return true
}

// collectPasswordMetadata lit les métadonnées des seuls comptes privilégiés,
// reconnus comme à l'analyse. ok est faux si aucune n'a pu être lue.
func collectPasswordMetadata(ctx context.Context, sess Session, snap *model.Snapshot, opts ldapc.CollectOptions) (bool, error) {
	dir := enrich.NewDirectory(snap)
	var dns []string
	for _, u := range snap.Users {
		if dir.Lookup(u.SID).Privileged && u.ManagedServiceAccount == "" && u.DN != "" {
			dns = append(dns, u.DN)
		}
	}
	meta, warnings, err := sess.CollectPasswordMetadata(ctx, dns, opts)
	snap.Meta.Warnings = append(snap.Meta.Warnings, warnings...)
	if err != nil {
		return false, err
	}
	for i := range snap.Users {
		if m, ok := meta[snap.Users[i].DN]; ok {
			snap.Users[i].PasswordMetadata = &m
		}
	}
	return len(dns) == 0 || len(meta) > 0, nil
}

// activeProbes liste les sondes actives demandées à cette collecte.
func activeProbes(o Options) []string {
	out := []string{}
	if o.WebEnrollment.Enabled {
		out = append(out, "web")
	}
	if o.PKIHTTP.Enabled {
		out = append(out, "pki")
	}
	if o.RPCCoercion.Enabled {
		out = append(out, "rpc")
	}
	return out
}

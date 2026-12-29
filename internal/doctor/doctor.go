// internal/doctor/doctor.go
//
// Contrôles préalables d'une collecte (« rempart doctor », v3.3). Chaque accès
// que « collect » utilisera avec les mêmes options est essayé en petit, en
// lecture seule : connexion, certificat, heure, authentification, lectures LDAP,
// SYSVOL, registres distants, SACL et sondes demandées. Aucun snapshot n'est
// écrit et aucune sonde n'est émise sans --probe.
//
// Un contrôle qui ne passe pas nomme les sources qui manqueront à la collecte :
// elles donnent le nombre de règles qui resteront « non évaluées ».

package doctor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/adham-baomar/rempart/internal/collector"
	"github.com/adham-baomar/rempart/internal/collector/adcsweb"
	"github.com/adham-baomar/rempart/internal/collector/careg"
	"github.com/adham-baomar/rempart/internal/collector/dcreg"
	ldapc "github.com/adham-baomar/rempart/internal/collector/ldap"
	"github.com/adham-baomar/rempart/internal/collector/pkihttp"
	"github.com/adham-baomar/rempart/internal/collector/rpcprobe"
	"github.com/adham-baomar/rempart/internal/collector/sysvol"
	"github.com/adham-baomar/rempart/internal/model"
)

// Status est le résultat d'un contrôle.
type Status string

const (
	OK      Status = "ok"
	Warning Status = "attention" // la collecte aboutit, à vérifier
	Failed  Status = "échec"     // accès demandé mais impossible
	Skipped Status = "ignoré"    // non demandé ou impossible avec ces options
)

// Check est un contrôle.
type Check struct {
	Name   string
	Status Status
	Detail string
	// Fix : ce qu'il faut faire ; vide si rien.
	Fix string
	// Missing : sources de règles que la collecte n'aura pas.
	Missing []string
}

// Report rassemble les contrôles.
type Report struct {
	Checks []Check
	// Blocked : la collecte ne pourrait pas démarrer (connexion, RootDSE,
	// authentification ou objet domaine) ; les contrôles suivants sont absents.
	Blocked bool
}

// Failures compte les contrôles en échec.
func (r *Report) Failures() int {
	n := 0
	for _, c := range r.Checks {
		if c.Status == Failed {
			n++
		}
	}
	return n
}

// Missing renvoie l'ensemble des sources qui manqueront.
func (r *Report) Missing() map[string]bool {
	out := map[string]bool{}
	for _, c := range r.Checks {
		for _, s := range c.Missing {
			out[s] = true
		}
	}
	return out
}

func (r *Report) add(c Check) { r.Checks = append(r.Checks, c) }

func (r *Report) block(name string, err error, fix string) *Report {
	r.add(Check{Name: name, Status: Failed, Detail: err.Error(), Fix: fix})
	r.Blocked = true
	return r
}

// certWarnDays : un certificat de DC qui expire avant ce délai est signalé.
const certWarnDays = 30

// Options reprend celles de la collecte ; Why dit, pour une collecte désactivée,
// l'option ou la condition en cause.
type Options struct {
	collector.Options
	Why Reasons
	Now func() time.Time
}

// Reasons explique les collectes désactivées.
type Reasons struct {
	Sysvol, GPOContent, CARegistry, DCRegistry, RPC string
}

// Run exécute les contrôles. L'erreur n'est renvoyée que pour une interruption.
func Run(ctx context.Context, opts Options) (*Report, error) {
	r := &Report{}
	log := opts.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	opts.LDAP.Logger = log
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	dial := opts.Dialer
	if dial == nil {
		dial = collector.DefaultDialer
	}

	sess, err := dial(ctx, opts.LDAP)
	if err != nil {
		if ctx.Err() != nil {
			return r, ctx.Err()
		}
		return r.block("connexion au DC", err, "vérifier --domain, --dns-server ou --server, le port (636 en LDAPS) et le pare-feu"), nil
	}
	defer sess.Close()
	info := sess.Info()
	r.add(Check{Name: "connexion au DC", Status: OK, Detail: info.Target.String() + " (" + string(info.Transport) + ")"})
	r.add(certificateCheck(info, now()))

	rd, err := sess.ReadRootDSE(ctx)
	if err != nil {
		return r.block("RootDSE", err, ""), ctx.Err()
	}
	warnings, err := rd.Check()
	if err != nil {
		return r.block("RootDSE", err, "viser un contrôleur de domaine Active Directory"), nil
	}
	rootDSE := Check{Name: "RootDSE et horloge", Status: OK, Detail: fmt.Sprintf("%s, écart d'horloge %s", rd.DNSHostName, rd.ClockSkew.Round(time.Second))}
	if len(warnings) > 0 {
		rootDSE.Status, rootDSE.Detail = Warning, strings.Join(warnings, " ; ")
		rootDSE.Fix = "synchroniser l'horloge du poste, ou choisir un DC accessible en écriture et synchronisé"
	}
	r.add(rootDSE)

	cred := opts.Credentials
	if cred.SPN == "" && net.ParseIP(info.Target.Host) != nil && rd.DNSHostName != "" &&
		(cred.Method == ldapc.AuthKerberos || cred.Method == ldapc.AuthSSPI) {
		cred.SPN = "ldap/" + rd.DNSHostName
	}
	bind, err := sess.Bind(ctx, cred)
	if err != nil {
		return r.block("authentification", err, "vérifier le compte, --auth et le mot de passe ; --server avec un FQDN pour Kerberos"), ctx.Err()
	}
	r.add(Check{Name: "authentification", Status: OK, Detail: string(bind.Method) + ", " + bind.Identity})

	domain, _, err := sess.CollectDomain(ctx, rd, opts.Collect)
	if err != nil {
		return r.block("lecture du domaine", err, "le compte doit pouvoir lire l'objet domaine"), ctx.Err()
	}
	read := Check{Name: "lecture du domaine", Status: OK, Detail: domain.DNSName}
	switch {
	case !opts.Collect.SecurityDescriptors:
		read = Check{Name: "lecture du domaine", Status: Skipped, Detail: domain.DNSName + ", ACL non lues (--no-acl)",
			Fix: "retirer --no-acl", Missing: []string{model.SourceLDAPSD, model.SourceLDAPKDS}}
	case domain.SecurityDescriptor == nil:
		read = Check{Name: "lecture du domaine", Status: Warning, Detail: "ACL de la racine non renvoyée",
			Fix: "utiliser un compte qui peut lire les ACL", Missing: []string{model.SourceLDAPSD}}
	}
	r.add(read)

	checkForest(ctx, r, opts, sess, rd)
	checkOtherReads(ctx, r, opts, sess, rd)

	psos, _, err := sess.CollectPSO(ctx, rd, opts.Collect)
	r.add(psoCheck(psos, err))

	adcs, _, err := sess.CollectADCS(ctx, rd, opts.Collect)
	if err != nil {
		r.add(Check{Name: "configuration AD CS", Status: Failed, Detail: err.Error(),
			Missing: []string{model.SourceLDAPADCS, model.SourceLDAPCDP}})
		adcs = nil
	} else if !adcs.Installed {
		r.add(Check{Name: "configuration AD CS", Status: OK, Detail: "AD CS non installé"})
	} else {
		r.add(Check{Name: "configuration AD CS", Status: OK,
			Detail: fmt.Sprintf("%d modèle(s), %d autorité(s)", len(adcs.Templates), len(adcs.EnrollmentServices))})
	}

	containers, _, err := sess.CollectContainers(ctx, rd, opts.Collect)
	if err != nil {
		r.add(Check{Name: "conteneurs et GPO", Status: Failed, Detail: err.Error(),
			Missing: []string{model.SourceLDAPContainers}})
		containers = nil
	} else {
		r.add(Check{Name: "conteneurs et GPO", Status: OK,
			Detail: fmt.Sprintf("%d conteneur(s) et UO, %d GPO", len(containers.Items), len(containers.GPOs))})
	}
	if err := ctx.Err(); err != nil {
		return r, err
	}

	checkSysvol(r, opts, rd.DNSHostName, containers)
	checkCARegistry(ctx, r, opts, adcs)
	checkDCRegistry(ctx, r, opts, rd.DNSHostName)
	checkSACL(ctx, r, opts, sess, domain)
	checkProbes(ctx, r, opts, rd.DNSHostName, adcs)
	return r, ctx.Err()
}

// checkForest lit la partition de configuration : domaines de la forêt,
// dSHeuristics et clés racine KDS.
func checkForest(ctx context.Context, r *Report, opts Options, sess collector.Session, rd *ldapc.RootDSE) {
	c := Check{Name: "partition de configuration (forêt)", Status: OK}
	f, _, err := sess.CollectForest(ctx, rd, opts.Collect)
	if err != nil {
		c.Status, c.Detail = Failed, err.Error()
		c.Missing = []string{model.SourceLDAPForest, model.SourceLDAPDSHeuristics, model.SourceLDAPKDS}
		r.add(c)
		return
	}
	c.Detail = fmt.Sprintf("%d domaine(s)", len(f.Domains))
	var notes []string
	if f.DSHeuristics == nil {
		notes, c.Missing = append(notes, "dSHeuristics illisible"), append(c.Missing, model.SourceLDAPDSHeuristics)
	}
	readable := len(f.KDSRootKeys) > 0
	for _, k := range f.KDSRootKeys {
		readable = readable && len(k.SecurityDescriptor) > 0
	}
	if !readable && opts.Collect.SecurityDescriptors {
		notes, c.Missing = append(notes, "aucune clé racine KDS lisible (normal sans gMSA)"), append(c.Missing, model.SourceLDAPKDS)
	}
	if len(notes) > 0 {
		c.Status, c.Detail = Warning, c.Detail+" ; "+strings.Join(notes, " ; ")
	}
	r.add(c)
}

// checkOtherReads essaie les petites lectures restantes. Les comptes, groupes
// et ordinateurs ne sont pas parcourus : ce serait déjà la collecte.
func checkOtherReads(ctx context.Context, r *Report, opts Options, sess collector.Session, rd *ldapc.RootDSE) {
	c := Check{Name: "approbations, schéma, silos, sites et DNS", Status: OK, Detail: "lisibles"}
	var failed []string
	fail := func(what string, err error, sources ...string) {
		if err != nil {
			failed = append(failed, what+" : "+err.Error())
			c.Missing = append(c.Missing, sources...)
		}
	}
	_, _, err := sess.CollectTrusts(ctx, rd, opts.Collect)
	fail("approbations", err, model.SourceLDAPTrusts)
	_, _, err = sess.CollectSchema(ctx, rd, opts.Collect)
	fail("schéma", err, model.SourceLDAPSchema)
	_, _, err = sess.CollectAuthN(ctx, rd, opts.Collect)
	fail("silos", err, model.SourceLDAPAuthN)
	infra, _, err := sess.CollectInfra(ctx, rd, opts.Collect)
	fail("sites et DNS", err, model.SourceLDAPSites, model.SourceLDAPBackup, model.SourceLDAPRODC, model.SourceLDAPDNS)
	if err == nil && infra != nil {
		for _, m := range []struct {
			absent       bool
			what, source string
		}{
			{infra.Subnets == nil, "sous-réseaux", model.SourceLDAPSites},
			{infra.Backup == nil, "date de sauvegarde", model.SourceLDAPBackup},
			{infra.RODCs == nil, "RODC", model.SourceLDAPRODC},
			{infra.DNSZones == nil, "zones DNS", model.SourceLDAPDNS},
		} {
			if m.absent {
				failed = append(failed, m.what+" : non lu")
				c.Missing = append(c.Missing, m.source)
			}
		}
	}
	if len(failed) > 0 {
		c.Status, c.Detail = Warning, strings.Join(failed, " ; ")
		c.Fix = "vérifier les droits de lecture du compte d'audit"
	}
	r.add(c)
}

func certificateCheck(info ldapc.ConnInfo, now time.Time) Check {
	c := Check{Name: "certificat du DC", Status: OK}
	switch {
	case info.Transport == ldapc.TransportLDAP:
		c.Status, c.Detail = Warning, "LDAP en clair"
		c.Fix = "utiliser --transport ldaps ou starttls"
	case !info.TLSVerified:
		c.Status, c.Detail = Warning, "non vérifié"
		c.Fix = "fournir la CA interne avec --ca-file au lieu de --insecure-skip-verify"
	case info.CertNotAfter.IsZero():
		c.Detail = "vérifié"
	default:
		c.Detail = "vérifié, expire le " + info.CertNotAfter.Format("02/01/2006")
		if info.CertNotAfter.Sub(now) < certWarnDays*24*time.Hour {
			c.Status, c.Fix = Warning, "renouveler le certificat LDAPS du DC"
		}
	}
	return c
}

func psoCheck(psos []model.PasswordSettings, err error) Check {
	c := Check{Name: "stratégies de mot de passe fines (PSO)", Status: OK, Detail: fmt.Sprintf("%d lisible(s)", len(psos))}
	unreadable := 0
	for _, p := range psos {
		if !p.Readable {
			unreadable++
		}
	}
	switch {
	case err != nil:
		c.Status, c.Detail, c.Missing = Failed, err.Error(), []string{model.SourceLDAPPSO}
	case unreadable > 0:
		c.Status, c.Missing = Warning, []string{model.SourceLDAPPSO}
		c.Detail = fmt.Sprintf("%d illisible(s) sur %d", unreadable, len(psos))
		c.Fix = "déléguer la lecture du conteneur Password Settings au compte d'audit"
	}
	return c
}

// sysvolReader et les autres lecteurs : celui des options, sinon celui du système.
func sysvolReader(o collector.SysvolOptions) sysvol.Reader {
	if o.Reader != nil {
		return o.Reader
	}
	return sysvol.NativeReader()
}

const windowsOnly = "lecture réservée à Windows"

// checkSysvol liste le dossier de la première GPO, sur le DC interrogé.
func checkSysvol(r *Report, opts Options, dc string, containers *model.Containers) {
	for _, t := range []struct {
		name    string
		o       collector.SysvolOptions
		why     string
		acl     bool
		sources []string
	}{
		{"ACL de SYSVOL", opts.Sysvol, opts.Why.Sysvol, true, []string{model.SourceSMBSysvol}},
		{"contenu des GPO (SYSVOL)", opts.GPOContent, opts.Why.GPOContent, false, []string{model.SourceSMBGPOContent, model.SourceLegacyProtocols}},
	} {
		c := Check{Name: t.name, Missing: t.sources}
		reader := sysvolReader(t.o)
		var unc string
		if containers != nil {
			for _, g := range containers.GPOs {
				if p, err := sysvol.UNCPath(g.FileSysPath, dc); err == nil {
					unc = p
					break
				}
			}
		}
		switch {
		case !t.o.Enabled:
			c.Status, c.Detail = Skipped, t.why
		case reader == nil:
			c.Status, c.Detail = Skipped, windowsOnly
		case unc == "":
			c.Status, c.Detail = Failed, "aucune GPO avec un chemin SYSVOL"
		default:
			var err error
			if t.acl {
				_, err = reader.SecurityDescriptor(unc, ".")
			}
			if err == nil {
				var fsys fs.FS
				if fsys, err = reader.Open(unc); err == nil {
					_, err = fs.ReadDir(fsys, ".")
				}
			}
			if err != nil {
				c.Status, c.Detail = Failed, err.Error()
				c.Fix = "ouvrir SMB (445) vers le DC et vérifier la session Windows du compte d'audit"
			} else {
				c.Status, c.Detail, c.Missing = OK, unc, nil
			}
		}
		r.add(c)
	}
}

func checkCARegistry(ctx context.Context, r *Report, opts Options, adcs *model.ADCS) {
	c := Check{Name: "registre des autorités (distant)", Missing: []string{model.SourceRPCRegistry}}
	reader := opts.CARegistry.Reader
	if reader == nil {
		reader = careg.NativeReader()
	}
	switch {
	case !opts.CARegistry.Enabled:
		c.Status, c.Detail = Skipped, opts.Why.CARegistry
	case reader == nil:
		c.Status, c.Detail = Skipped, windowsOnly
	case adcs == nil || len(adcs.EnrollmentServices) == 0:
		c.Status, c.Detail = Skipped, "aucune autorité d'entreprise lue"
	default:
		es := append([]model.EnrollmentService(nil), adcs.EnrollmentServices...)
		_, warnings, err := careg.Collect(ctx, reader, es)
		switch {
		case errors.Is(err, careg.ErrUnsupported):
			c.Status, c.Detail = Skipped, err.Error()
		case err != nil:
			c.Status, c.Detail = Failed, joinDetail(warnings, err)
		case len(warnings) > 0:
			// Une autorité illisible : ses règles ne sont pas évaluées.
			c.Status, c.Detail, c.Missing = Warning, strings.Join(warnings, " ; "), nil
		default:
			c.Status, c.Detail, c.Missing = OK, fmt.Sprintf("%d autorité(s) lue(s)", len(es)), nil
		}
		if c.Status == Failed || c.Status == Warning {
			c.Fix = "service « Registre à distance » démarré sur chaque CA et droits d'administration en lecture"
		}
	}
	r.add(c)
}

// checkDCRegistry ne lit que le DC interrogé : la collecte lira tous les DC.
func checkDCRegistry(ctx context.Context, r *Report, opts Options, dc string) {
	c := Check{Name: "registre du DC interrogé (distant)", Missing: []string{model.SourceRPCDCRegistry}}
	reader := opts.DCRegistry.Reader
	if reader == nil {
		reader = dcreg.NativeReader()
	}
	switch {
	case !opts.DCRegistry.Enabled:
		c.Status, c.Detail = Skipped, opts.Why.DCRegistry
	case reader == nil:
		c.Status, c.Detail = Skipped, windowsOnly
	default:
		_, _, warnings, err := dcreg.Collect(ctx, reader, []model.Computer{dcAccount(dc)})
		switch {
		case errors.Is(err, dcreg.ErrUnsupported):
			c.Status, c.Detail = Skipped, err.Error()
		case err != nil:
			c.Status, c.Detail = Failed, joinDetail(warnings, err)
			c.Fix = "service « Registre à distance » démarré sur les DC ; un compte administrateur en lecture est nécessaire"
		case len(warnings) > 0:
			c.Status, c.Detail, c.Missing = Warning, strings.Join(warnings, " ; "), nil
		default:
			c.Status, c.Detail, c.Missing = OK, dc+" (les autres DC ne sont pas essayés)", nil
		}
	}
	r.add(c)
}

// dcAccount représente le DC interrogé pour les collecteurs qui partent des
// comptes ordinateurs.
func dcAccount(dc string) model.Computer {
	name, _, _ := strings.Cut(dc, ".")
	var c model.Computer
	c.SAMAccountName = strings.ToUpper(name) + "$"
	c.DNSHostName = dc
	c.Enabled = true
	c.UserAccountControl = model.UACServerTrustAccount
	return c
}

func checkSACL(ctx context.Context, r *Report, opts Options, sess collector.Session, domain model.Domain) {
	c := Check{Name: "SACL (audit des objets sensibles)", Missing: []string{model.SourceLDAPSACL}}
	if !opts.SACL.Enabled {
		c.Status, c.Detail = Skipped, "non demandée (--collect-sacl)"
		r.add(c)
		return
	}
	objs, warnings, err := sess.ReadSACLs(ctx, []model.SACLObject{{Role: model.SACLRoleDomainRoot, Name: domain.DNSName, DN: domain.DN}})
	switch {
	case err != nil:
		c.Status, c.Detail = Failed, err.Error()
	case len(objs) == 0 || !objs[0].Readable:
		c.Status, c.Detail = Failed, joinDetail(warnings, errors.New("SACL de la racine non renvoyée"))
		c.Fix = "accorder « Gérer le journal d'audit et de sécurité » (SeSecurityPrivilege) au compte d'audit"
	default:
		c.Status, c.Detail, c.Missing = OK, "racine du domaine lue", nil
	}
	r.add(c)
}

func checkProbes(ctx context.Context, r *Report, opts Options, dc string, adcs *model.ADCS) {
	installed := adcs != nil && adcs.Installed

	pki := Check{Name: "points CDP, AIA et OCSP (HTTP)", Missing: []string{model.SourceHTTPPKI}}
	switch {
	case !opts.PKIHTTP.Enabled:
		pki.Status, pki.Detail = Skipped, "sonde non demandée (--probe pki)"
	case !installed:
		pki.Status, pki.Detail = Skipped, "AD CS non lu ou non installé"
	default:
		// La sonde lit les emplacements dans adcs sans le modifier.
		eps, _, _, err := pkihttp.Collect(ctx, opts.PKIHTTP.Probe, adcs)
		down := []string{}
		for _, e := range eps {
			if !e.Reachable {
				down = append(down, e.URL)
			}
		}
		switch {
		case err != nil:
			pki.Status, pki.Detail = Failed, err.Error()
		case len(down) > 0:
			pki.Status, pki.Missing = Warning, nil
			pki.Detail = fmt.Sprintf("%d point(s) sur %d injoignable(s) : %s", len(down), len(eps), strings.Join(down, ", "))
			pki.Fix = "vérifier le serveur web de publication (CRL, certificats, répondeur OCSP)"
		default:
			pki.Status, pki.Detail, pki.Missing = OK, fmt.Sprintf("%d point(s) joignable(s)", len(eps)), nil
		}
	}
	r.add(pki)

	web := Check{Name: "inscription web AD CS", Missing: []string{model.SourceHTTPCA}}
	switch {
	case !opts.WebEnrollment.Enabled:
		web.Status, web.Detail = Skipped, "sonde non demandée (--probe web)"
	case !installed || len(adcs.EnrollmentServices) == 0:
		web.Status, web.Detail = Skipped, "aucune autorité d'entreprise lue"
	default:
		po := opts.WebEnrollment.Probe
		if opts.WebEnrollment.EPA && po.Auth == nil {
			po.Auth = adcsweb.NativeAuthenticator()
		}
		eps, _, err := adcsweb.Collect(ctx, po, adcs.EnrollmentServices)
		up := 0
		for _, e := range eps {
			if e.Reachable {
				up++
			}
		}
		if err != nil {
			web.Status, web.Detail = Failed, err.Error()
		} else {
			// Une inscription web absente est normale.
			web.Status, web.Detail, web.Missing = OK, fmt.Sprintf("%d point(s) essayé(s), %d joignable(s)", len(eps), up), nil
		}
	}
	r.add(web)

	rpc := Check{Name: "interfaces RPC de coercition", Missing: []string{model.SourceRPCCoercion}}
	tr := opts.RPCCoercion.Transport
	if tr == nil {
		tr = rpcprobe.NativeTransport()
	}
	switch {
	case !opts.RPCCoercion.Enabled:
		rpc.Status, rpc.Detail = Skipped, opts.Why.RPC
	case tr == nil:
		rpc.Status, rpc.Detail = Skipped, windowsOnly
	default:
		_, ok, warnings, err := rpcprobe.Collect(ctx, tr, []model.Computer{dcAccount(dc)})
		switch {
		case errors.Is(err, rpcprobe.ErrUnsupported):
			rpc.Status, rpc.Detail = Skipped, err.Error()
		case err != nil || !ok:
			rpc.Status, rpc.Detail = Failed, joinDetail(warnings, errors.New("DC injoignable en RPC"))
		default:
			rpc.Status, rpc.Detail, rpc.Missing = OK, dc+" joignable", nil
		}
	}
	r.add(rpc)
}

func joinDetail(warnings []string, err error) string {
	if len(warnings) == 0 {
		return err.Error()
	}
	return strings.Join(warnings, " ; ")
}

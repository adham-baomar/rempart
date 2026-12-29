// internal/cli/collect.go
//
// Commande « rempart collect » : collecte en lecture seule et écriture du
// snapshot JSON. Exemples :
//
//	# Windows, poste joint au domaine, session de l'auditeur (SSO + LDAPS)
//	rempart collect --domain corp.example.com
//
//	# Linux, ticket Kerberos obtenu par kinit
//	kinit audit@CORP.EXAMPLE.COM
//	rempart collect --domain corp.example.com --auth kerberos
//
//	# Poste hors domaine : DNS de l'AD, CA interne, mot de passe saisi au clavier
//	rempart collect --domain corp.example.com --dns-server 10.0.0.10 \
//	    --ca-file corp-root-ca.pem --user audit@corp.example.com
package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/adham-baomar/rempart/internal/collector"
	ldapc "github.com/adham-baomar/rempart/internal/collector/ldap"
	"github.com/adham-baomar/rempart/internal/fsutil"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/snapcrypt"
)

type collectFlags struct {
	domain, server, site, dnsServer string
	transport                       string
	port                            int
	caFile, tlsServerName           string
	insecureSkipVerify              bool
	dialTimeout, requestTimeout     time.Duration

	auth, user, authDomain        string
	keytab, ccache, krb5Conf, kdc string
	spn                           string
	passwordStdin                 bool

	pageSize uint32
	noACL    bool
	noSysvol bool
	// noGPOContent : ne pas lire le contenu des fichiers de GPO.
	noGPOContent bool

	noCARegistry bool
	noDCRegistry bool
	collectSACL  bool
	rpcProbe     bool
	noWebEnroll  bool
	noPKIHTTP    bool

	// probes : sondes actives demandées ; strictPassive : en interdire toute.
	probes        []string
	strictPassive bool

	// forest : collecter tous les domaines de la forêt ; domainServers :
	// « domaine=DC » imposés pour certains domaines.
	forest        bool
	domainServers []string

	output string
	pretty bool
	force  bool
	// encryptTo : clés publiques (ou fichiers) pour chiffrer le snapshot.
	encryptTo []string
}

// canRestrictOutput est remplacée dans les tests.
var canRestrictOutput = fsutil.CanRestrict

func newCollectCommand(a *app) *cobra.Command {
	var f collectFlags
	cmd := &cobra.Command{
		Use:   "collect",
		Short: "Collecte les objets AD en lecture seule et écrit un snapshot JSON",
		Long: `Se connecte à un contrôleur de domaine, s'authentifie, lit le domaine, les
utilisateurs, les groupes et les ordinateurs (avec leurs ACL), puis écrit un
snapshot JSON analysable plus tard, y compris sur un autre poste.

Avec --forest, la liste des domaines de la forêt est lue dans la partition de
configuration, puis chaque domaine est collecté à son tour (découverte DNS de ses
DC, sinon DC déclarés dans la configuration, ou --domain-server) : un seul
fichier rempart-foret-<racine>-<date>.json regroupe un snapshot par domaine.

Aucune écriture n'est faite dans l'annuaire. Les secrets ne sont jamais acceptés
en argument : variable RMP_PASSWORD (ou RMP_NTHASH), --password-stdin, ou
saisie masquée.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return a.runCollect(cmd, f) },
	}

	bindCollectFlags(cmd.Flags(), &f)
	return cmd
}

// bindCollectFlags déclare les options de la collecte, partagées avec
// « rempart doctor ».
func bindCollectFlags(fl *pflag.FlagSet, f *collectFlags) {
	fl.StringVar(&f.domain, "domain", "", "nom DNS du domaine (découverte des DC par DNS)")
	fl.StringVar(&f.server, "server", "", "DC explicite (FQDN ou IP, « hôte:port » accepté)")
	fl.StringVar(&f.site, "site", "", "site AD à privilégier pour la découverte")
	fl.StringVar(&f.dnsServer, "dns-server", "", "serveur DNS à interroger (DNS de l'AD)")
	fl.StringVar(&f.transport, "transport", "ldaps", "ldaps, starttls ou ldap")
	fl.IntVar(&f.port, "port", 0, "port LDAP (défaut : 636 en ldaps, 389 sinon)")
	fl.StringVar(&f.caFile, "ca-file", "", "certificat(s) PEM de la CA interne")
	fl.StringVar(&f.tlsServerName, "tls-server-name", "", "nom attendu dans le certificat du DC")
	fl.BoolVar(&f.insecureSkipVerify, "insecure-skip-verify", false, "ne pas vérifier le certificat du DC (lab uniquement)")
	fl.DurationVar(&f.dialTimeout, "dial-timeout", 10*time.Second, "délai de connexion")
	fl.DurationVar(&f.requestTimeout, "timeout", 2*time.Minute, "délai par requête LDAP (par page)")

	fl.StringVar(&f.auth, "auth", "auto", "auto, kerberos, ntlm, simple ou sspi (Windows)")
	fl.StringVarP(&f.user, "user", "u", "", "compte d'audit (compte@domaine, DOMAINE\\compte ou compte)")
	fl.StringVar(&f.authDomain, "auth-domain", "", "domaine du compte si différent de --domain")
	fl.StringVar(&f.keytab, "keytab", "", "keytab Kerberos")
	fl.StringVar(&f.ccache, "ccache", "", "cache de tickets Kerberos (défaut : $KRB5CCNAME)")
	fl.StringVar(&f.krb5Conf, "krb5-conf", "", "krb5.conf (défaut : configuration générée)")
	fl.StringVar(&f.kdc, "kdc", "", "KDC (défaut : le DC connecté)")
	fl.StringVar(&f.spn, "spn", "", "SPN LDAP du DC (défaut : ldap/<FQDN>)")
	fl.BoolVar(&f.passwordStdin, "password-stdin", false, "lire le mot de passe sur l'entrée standard")

	fl.Uint32Var(&f.pageSize, "page-size", ldapc.DefaultPageSize, "taille des pages LDAP")
	fl.BoolVar(&f.noACL, "no-acl", false, "ne pas lire les ACL (nTSecurityDescriptor) : les règles d'ACL ne seront pas évaluées")
	fl.BoolVar(&f.noSysvol, "no-sysvol", false, "ne pas lire les ACL des dossiers de GPO dans SYSVOL (lues seulement sous Windows avec --auth sspi)")
	fl.BoolVar(&f.noGPOContent, "no-gpo-content", false, "ne pas lire le contenu des GPO dans SYSVOL (mots de passe des préférences… ; lu seulement sous Windows avec --auth sspi)")
	fl.BoolVar(&f.noCARegistry, "no-ca-registry", false, "ne pas lire le registre des autorités de certification (lu seulement sous Windows avec --auth sspi)")
	fl.StringSliceVar(&f.probes, "probe", nil, "sondes actives à émettre, aucune par défaut : web (inscription web AD CS, ESC8 : /certsrv/ et CES en HTTP et HTTPS, protection étendue testée sous Windows avec --auth sspi), pki (GET sur les points HTTP de CDP, AIA et OCSP), rpc (liaison DCE/RPC sans appel de méthode sur les DC, EFSRPC et MS-DFSNM ; Windows avec --auth sspi), ou all")
	fl.BoolVar(&f.strictPassive, "strict-passive", false, "garantir qu'aucune sonde active n'est émise : refuse --probe (LDAP, SYSVOL et registre distant restent lus)")
	fl.BoolVar(&f.rpcProbe, "rpc-coercion-probe", false, "équivaut à --probe rpc")
	fl.BoolVar(&f.noPKIHTTP, "no-pki-http", false, "retirer pki de --probe")
	fl.BoolVar(&f.noWebEnroll, "no-web-enrollment", false, "retirer web de --probe")
	_ = fl.MarkHidden("no-pki-http")
	_ = fl.MarkHidden("no-web-enrollment")
	fl.BoolVar(&f.collectSACL, "collect-sacl", false, "lire aussi la SACL (audit des accès) d'objets sensibles : racine du domaine, AdminSDHolder, groupes privilégiés, krbtgt, autorités de certification ; exige un compte qui détient SeSecurityPrivilege (« Gérer le journal d'audit et de sécurité »), évalué par RMP-AUDIT-005 à 007")
	fl.BoolVar(&f.noDCRegistry, "no-dc-registry", false, "ne pas lire le registre ni l'état du Spouleur des contrôleurs de domaine (lus seulement sous Windows avec --auth sspi)")

	fl.BoolVar(&f.forest, "forest", false, "collecter tous les domaines de la forêt (liste lue dans la partition de configuration) dans un seul fichier")
	fl.StringArrayVar(&f.domainServers, "domain-server", nil, "avec --forest : DC à utiliser pour un domaine, « domaine=DC » (répétable ; défaut : découverte DNS puis DC déclarés dans la configuration)")

	fl.StringVarP(&f.output, "output", "o", "", "fichier de sortie (défaut : rempart-<domaine>-<date>.json, rempart-foret-<racine>-<date>.json avec --forest)")
	fl.BoolVar(&f.pretty, "pretty", false, "JSON indenté (fichier plus gros)")
	fl.StringArrayVar(&f.encryptTo, "encrypt-to", nil, "chiffrer le snapshot pour cette clé publique (« age1… » ou fichier .pub de « rempart keygen » ; répétable) ; ce poste ne pourra pas le relire")
	fl.BoolVar(&f.force, "force", false, "écraser le fichier de sortie s'il existe")
}

func (f collectFlags) toOptions() (collector.Options, error) {
	tr, err := ldapc.ParseTransport(f.transport)
	if err != nil {
		return collector.Options{}, newUsageError("%v", err)
	}
	method, err := ldapc.ParseAuthMethod(f.auth)
	if err != nil {
		return collector.Options{}, newUsageError("%v", err)
	}
	if f.domain == "" && f.server == "" {
		return collector.Options{}, newUsageError("préciser --domain ou --server")
	}
	if f.pageSize == 0 || f.pageSize > 100000 {
		return collector.Options{}, newUsageError("--page-size doit être compris entre 1 et 100000")
	}
	if f.insecureSkipVerify && f.caFile != "" {
		return collector.Options{}, newUsageError("--insecure-skip-verify et --ca-file sont incompatibles")
	}
	if len(f.domainServers) > 0 && !f.forest {
		return collector.Options{}, newUsageError("--domain-server s'utilise avec --forest")
	}
	probes, err := f.selectProbes()
	if err != nil {
		return collector.Options{}, err
	}
	authDomain := f.authDomain
	if authDomain == "" {
		authDomain = f.domain
	}
	return collector.Options{
		LDAP: ldapc.Options{
			Domain: f.domain, Server: f.server, Site: f.site, DNSServer: f.dnsServer,
			Transport: tr, Port: f.port,
			DialTimeout: f.dialTimeout, RequestTimeout: f.requestTimeout,
			TLS: ldapc.TLSOptions{CAFile: f.caFile, ServerName: f.tlsServerName, InsecureSkipVerify: f.insecureSkipVerify},
		},
		Credentials: ldapc.Credentials{
			Method: method, Username: f.user, Domain: authDomain,
			Keytab: f.keytab, CCache: f.ccache, Krb5Conf: f.krb5Conf, KDC: f.kdc, SPN: f.spn,
		},
		Collect: ldapc.CollectOptions{PageSize: f.pageSize, SecurityDescriptors: !f.noACL},
		// SYSVOL est lu avec l'identité de la session Windows : seulement si
		// c'est aussi celle de la collecte LDAP (SSPI), pour ne pas mélanger deux
		// points de vue sur les permissions.
		Sysvol: collector.SysvolOptions{Enabled: method == ldapc.AuthSSPI && !f.noACL && !f.noSysvol},
		// Le contenu des GPO ne dépend pas des ACL : --no-acl ne le désactive pas.
		GPOContent:    collector.SysvolOptions{Enabled: method == ldapc.AuthSSPI && !f.noSysvol && !f.noGPOContent},
		CARegistry:    collector.CARegistryOptions{Enabled: method == ldapc.AuthSSPI && !f.noCARegistry},
		DCRegistry:    collector.DCRegistryOptions{Enabled: method == ldapc.AuthSSPI && !f.noDCRegistry},
		SACL:          collector.SACLOptions{Enabled: f.collectSACL},
		RPCCoercion:   collector.RPCCoercionOptions{Enabled: method == ldapc.AuthSSPI && probes.rpc},
		WebEnrollment: collector.WebEnrollmentOptions{Enabled: probes.web, EPA: method == ldapc.AuthSSPI},
		PKIHTTP:       collector.PKIHTTPOptions{Enabled: probes.pki},
	}, nil
}

// parseDomainServers lit les valeurs « domaine=DC » de --domain-server.
func parseDomainServers(values []string) (map[string]string, error) {
	out := map[string]string{}
	for _, v := range values {
		dom, srv, ok := strings.Cut(v, "=")
		dom = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dom), "."))
		srv = strings.TrimSpace(srv)
		if !ok || dom == "" || srv == "" {
			return nil, newUsageError("--domain-server %q : « domaine=DC » attendu", v)
		}
		if _, dup := out[dom]; dup {
			return nil, newUsageError("--domain-server : domaine %s donné deux fois", dom)
		}
		out[dom] = srv
	}
	return out, nil
}

func (a *app) runCollect(cmd *cobra.Command, f collectFlags) error {
	opts, err := f.toOptions()
	if err != nil {
		return err
	}
	servers, err := parseDomainServers(f.domainServers)
	if err != nil {
		return err
	}
	// Avant toute connexion : une clé illisible ne doit pas coûter une collecte.
	to, err := snapcrypt.Recipients(f.encryptTo)
	if err != nil {
		return newUsageError("--encrypt-to : %v", err)
	}
	// Un snapshot en clair sur un volume sans ACL serait lisible par tous.
	if len(to) == 0 && !fsutil.InheritPermissions() {
		dir := "."
		if f.output != "" {
			dir = filepath.Dir(f.output)
		}
		ok, err := canRestrictOutput(dir)
		if err != nil {
			return fmt.Errorf("vérification des droits de %s : %w", dir, err)
		}
		if !ok {
			return newUsageError("%s est sur un volume sans droits d'accès (FAT32, exFAT) : chiffrer le snapshot (--encrypt-to), choisir un volume NTFS, ou accepter avec --inherit-permissions", dir)
		}
	}
	if f.output != "" && !f.force {
		if _, err := os.Stat(f.output); err == nil {
			return newUsageError("%s existe déjà (utiliser --force pour l'écraser)", f.output)
		}
	}
	if err := resolveSecrets(&opts.Credentials, f.passwordStdin, a.secrets()); err != nil {
		return err
	}
	if p, _ := f.selectProbes(); p.rpc && !opts.RPCCoercion.Enabled {
		a.logger.Warn("sonde rpc ignorée : elle exige --auth sspi (Windows)")
	}
	opts.ToolVersion = CurrentBuildInfo().Version
	opts.Logger = a.logger
	opts.Dialer = a.dialer
	if a.webProbe != nil {
		opts.WebEnrollment.Probe = *a.webProbe
	}

	stop := a.startProgress(cmd, &opts)
	defer stop()

	if f.forest {
		b, runErr := collector.RunForest(cmd.Context(), collector.ForestOptions{Options: opts, DomainServers: servers})
		stop()
		if b == nil {
			return runErr
		}
		out := f.output
		if out == "" {
			out = defaultForestName(b) + encryptedSuffix(to)
		}
		if err := writeJSONFile(out, sealed(to, func(w io.Writer) error { return b.WriteJSON(w, f.pretty) }), f.force || f.output == ""); err != nil {
			return err
		}
		printForestSummary(a.stdout, b, out)
		return runErr
	}

	snap, runErr := collector.Run(cmd.Context(), opts)
	stop()
	if snap == nil {
		return runErr
	}

	out := f.output
	if out == "" {
		out = defaultSnapshotName(snap) + encryptedSuffix(to)
	}
	if err := writeSnapshotFile(out, snap, f.pretty, f.force || f.output == "", to...); err != nil {
		return err
	}
	printCollectSummary(a.stdout, snap, out)
	return runErr
}

// defaultForestName : rempart-foret-<racine>-<AAAAMMJJ-HHMMSS>.json (heure UTC).
func defaultForestName(b *model.ForestBundle) string {
	name := b.Forest.RootDomain
	if name == "" {
		name = "foret"
	}
	return fmt.Sprintf("rempart-foret-%s-%s.json", name, b.Meta.StartedAt.UTC().Format("20060102-150405"))
}

// defaultSnapshotName : rempart-<domaine>-<AAAAMMJJ-HHMMSS>.json (heure UTC).
func defaultSnapshotName(s *model.Snapshot) string {
	name := s.Domain.DNSName
	if name == "" {
		name = "domaine"
	}
	return fmt.Sprintf("rempart-%s-%s.json", name, s.Meta.StartedAt.UTC().Format("20060102-150405"))
}

// writeSnapshotFile écrit de façon atomique (fichier temporaire puis
// renommage), réservé au compte courant : le snapshot décrit tout l'annuaire.
func writeSnapshotFile(path string, s *model.Snapshot, pretty, overwrite bool, to ...age.Recipient) error {
	return writeJSONFile(path, sealed(to, func(w io.Writer) error { return s.WriteJSON(w, pretty) }), overwrite)
}

func encryptedSuffix(to []age.Recipient) string {
	if len(to) == 0 {
		return ""
	}
	return ".age"
}

// sealed chiffre ce que write produit, au fil de l'eau ; sans destinataire,
// write est rendu tel quel.
func sealed(to []age.Recipient, write func(io.Writer) error) func(io.Writer) error {
	if len(to) == 0 {
		return write
	}
	return func(w io.Writer) error {
		enc, err := snapcrypt.Encrypt(w, to)
		if err != nil {
			return fmt.Errorf("chiffrement : %w", err)
		}
		if err := write(enc); err != nil {
			return err
		}
		return enc.Close()
	}
}

// writeJSONFile écrit le fichier path avec write, de façon atomique.
func writeJSONFile(path string, write func(io.Writer) error, overwrite bool) error {
	if !overwrite {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("%s existe déjà", path)
		}
	}
	if err := fsutil.WriteAtomic(path, ".rempart-*.tmp", write); err != nil {
		return fmt.Errorf("enregistrement de %s : %w", path, err)
	}
	return nil
}

func printCollectSummary(w io.Writer, s *model.Snapshot, path string) {
	printDomainSummary(w, s, true)
	fmt.Fprintf(w, "Snapshot : %s\n", path)
}

// printForestSummary affiche le résumé de chaque domaine collecté, puis les
// domaines en échec.
func printForestSummary(w io.Writer, b *model.ForestBundle, path string) {
	fmt.Fprintf(w, "Collecte de la forêt %s terminée en %s : %d domaine(s) collecté(s) sur %d\n",
		b.Forest.RootDomain, b.Meta.Duration.Round(100*time.Millisecond), len(b.Domains), len(b.Forest.Domains))
	for _, s := range b.Domains {
		fmt.Fprintln(w)
		printDomainSummary(w, s, false)
	}
	if len(b.Meta.Warnings) > 0 || len(b.Meta.Errors) > 0 {
		fmt.Fprintln(w)
	}
	for _, m := range b.Meta.Warnings {
		fmt.Fprintf(w, "  ! %s\n", m)
	}
	for _, e := range b.Meta.Errors {
		fmt.Fprintf(w, "  ✗ %s : %s\n", e.Domain, e.Message)
	}
	fmt.Fprintf(w, "Snapshot : %s\n", path)
}

// printDomainSummary affiche le résumé de collecte d'un domaine. single :
// collecte d'un seul domaine (suggère --forest si la forêt en compte d'autres).
func printDomainSummary(w io.Writer, s *model.Snapshot, single bool) {
	c := s.Meta.Connection
	tls := c.Transport
	if c.TLSVersion != "" {
		tls += ", " + c.TLSVersion
		if !c.TLSVerified {
			tls += " NON VÉRIFIÉ"
		}
	}
	auth := c.AuthMethod
	if c.ChannelBinding {
		auth += " + channel binding"
	}
	fmt.Fprintf(w, "Collecte terminée en %s sur %s (%s ; %s ; %s)\n",
		s.Meta.Duration.Round(100*time.Millisecond), c.DC, tls, auth, c.Identity)
	fmt.Fprintf(w, "  domaine       %s (%s), niveau %s, SID %s\n",
		s.Domain.DNSName, s.Domain.NetBIOSName, s.Domain.FunctionalLevelLabel, s.Domain.SID)
	if f := s.Forest; f != nil && single {
		if n := len(f.Domains); n > 1 {
			fmt.Fprintf(w, "  forêt         racine %s, %d domaines (%s) : --forest pour les collecter tous\n", f.RootDomain, n, strings.Join(forestDomainNames(f), ", "))
		} else {
			fmt.Fprintf(w, "  forêt         racine %s, 1 domaine\n", f.RootDomain)
		}
	}
	fmt.Fprintf(w, "  objets        %d utilisateurs, %d groupes, %d ordinateurs\n",
		len(s.Users), len(s.Groups), len(s.Computers))
	if s.Meta.HasSource(model.SourceLDAPMSA) {
		gmsa, withReaders := 0, 0
		for _, u := range s.Users {
			if u.ManagedServiceAccount == "gmsa" || u.ManagedServiceAccount == "dmsa" {
				gmsa++
				if len(u.GroupMSAMembership) > 0 {
					withReaders++
				}
			}
		}
		if gmsa > 0 {
			fmt.Fprintf(w, "  gMSA/dMSA     %d (%d avec lecteurs du mot de passe lus)\n", gmsa, withReaders)
		}
	}
	if s.Schema != nil {
		fmt.Fprintf(w, "  schéma        %d attributs, %d classes, %d droits étendus\n",
			len(s.Schema.Attributes), len(s.Schema.Classes), len(s.Schema.ExtendedRights))
	}
	if a := s.ADCS; a != nil {
		if a.Installed {
			reg := ""
			if n, ok := s.Meta.Stats["ca_registry"]; ok {
				reg = fmt.Sprintf(" (registre lu pour %d)", n)
			}
			fmt.Fprintf(w, "  AD CS         %d modèles, %d autorités d'entreprise%s, %d certificats NTAuth\n",
				len(a.Templates), len(a.EnrollmentServices), reg, ntauthCount(a))
			if a.CDPRead {
				base, delta := 0, 0
				for _, c := range a.CRLs {
					if c.Kind == model.CRLKindDelta {
						delta++
					} else {
						base++
					}
				}
				fmt.Fprintf(w, "  CRL           %d de base, %d delta (annuaire, CN=CDP)\n", base, delta)
			}
		} else {
			fmt.Fprintf(w, "  AD CS         non installé\n")
		}
	}
	if c := s.Containers; c != nil {
		holder := "lu"
		if c.AdminSDHolder == nil {
			holder = "absent"
		}
		sysvol := ""
		if n, ok := s.Meta.Stats["sysvol_gpos"]; ok {
			sysvol = fmt.Sprintf(" (SYSVOL lu pour %d)", n)
		}
		fmt.Fprintf(w, "  structure     %d conteneurs et UO, %d GPO%s, AdminSDHolder %s\n", len(c.Items), len(c.GPOs), sysvol, holder)
		if n, ok := s.Meta.Stats["gpo_content"]; ok {
			fmt.Fprintf(w, "  contenu GPO   %d GPO lues, %d mot(s) de passe GPP (cpassword), %d modèle(s) de sécurité (droits d'utilisateur), %d GPO de groupes locaux\n",
				n, s.Meta.Stats["gpp_passwords"], s.Meta.Stats["gpo_security_templates"], s.Meta.Stats["gpo_group_settings"])
			if s.Netlogon != nil {
				state := ""
				if s.Netlogon.Error != "" {
					state = " (lecture incomplète)"
				}
				fmt.Fprintf(w, "  scripts       %d dans NETLOGON%s, %d identifiant(s) en clair (GPO et NETLOGON)\n", s.Netlogon.Scripts, state, s.Meta.Stats["script_secrets"])
			}
		}
	}
	if s.DCRegistry != nil {
		fmt.Fprintf(w, "  registre DC   lu pour %d contrôleur(s) de domaine sur %d\n", s.Meta.Stats["dc_registry"], len(s.DCRegistry))
	}
	if s.SACL != nil {
		fmt.Fprintf(w, "  SACL          %d objet(s) sensible(s) lu(s) sur %d demandé(s)\n", s.Meta.Stats["sacl_objects"], len(s.SACL.Objects))
	}
	if s.RPCProbes != nil {
		fmt.Fprintf(w, "  RPC coercion  %d contrôleur(s) de domaine testé(s), %d joignable(s), %d liaison(s) acceptée(s) (EFSRPC, MS-DFSNM ; filtres RPC pris en compte à l'analyse)\n", len(s.RPCProbes), s.Meta.Stats["rpc_reachable"], s.Meta.Stats["rpc_exposed"])
	}
	if s.ADCS != nil && s.ADCS.PKIEndpoints != nil {
		fmt.Fprintf(w, "  PKI HTTP      %d point(s) CDP/AIA/OCSP sondé(s), %d joignable(s)\n", len(s.ADCS.PKIEndpoints), s.Meta.Stats["pki_http"])
	}
	if s.ADCS != nil && s.ADCS.WebEnrollment != nil {
		fmt.Fprintf(w, "  inscription web %d point(s) sondé(s), %d joignable(s)\n", len(s.ADCS.WebEnrollment), s.Meta.Stats["adcs_web"])
	}
	if s.Trusts != nil {
		fmt.Fprintf(w, "  approbations  %d\n", len(s.Trusts))
	}
	if s.PasswordSettings != nil {
		unreadable := 0
		for _, p := range s.PasswordSettings {
			if !p.Readable {
				unreadable++
			}
		}
		if unreadable > 0 {
			fmt.Fprintf(w, "  PSO           %d (%d illisible(s) : droits insuffisants)\n", len(s.PasswordSettings), unreadable)
		} else {
			fmt.Fprintf(w, "  PSO           %d\n", len(s.PasswordSettings))
		}
	}
	if s.AuthN != nil {
		fmt.Fprintf(w, "  silos         %d silo(s), %d stratégie(s) d'authentification\n", len(s.AuthN.Silos), len(s.AuthN.Policies))
	}
	if s.Meta.Probes != nil {
		if len(s.Meta.Probes) == 0 {
			fmt.Fprintf(w, "  sondes        aucune (ESC8 et PKI HTTP : --probe web,pki ; coercition RPC : --probe rpc)\n")
		} else {
			fmt.Fprintf(w, "  sondes        %s", strings.Join(s.Meta.Probes, ", "))
			if m := missingProbes(s.Meta.Probes); m != nil {
				fmt.Fprintf(w, " (non émises : %s)", strings.Join(m, ", "))
			}
			fmt.Fprintln(w)
		}
	}
	fmt.Fprintf(w, "  sources       %s\n", strings.Join(s.Meta.Sources, ", "))
	fmt.Fprintf(w, "  avertissements %d, collections en échec %d\n", len(s.Meta.Warnings), len(s.Meta.Errors))
	for _, e := range s.Meta.Errors {
		fmt.Fprintf(w, "    ✗ %s : %s\n", e.Collection, e.Message)
	}
}

func forestDomainNames(f *model.Forest) []string {
	out := make([]string, 0, len(f.Domains))
	for _, d := range f.Domains {
		out = append(out, d.DNSName)
	}
	return out
}

func ntauthCount(a *model.ADCS) int {
	if a.NTAuth == nil {
		return 0
	}
	return len(a.NTAuth.Certificates)
}

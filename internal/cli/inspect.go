// internal/cli/inspect.go
//
// Commande « rempart inspect <snapshot.json> » : relit un snapshot, l'enrichit
// et affiche ce que verront les règles (principaux privilégiés, groupes ouverts
// à tous, modèles de certificats et autorités). Elle sert à vérifier
// l'enrichissement sur un vrai domaine avant le moteur de règles (Phase 5), et
// restera utile au débogage. Elle ne fait aucun accès réseau.
package cli

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
)

func newInspectCommand(a *app) *cobra.Command {
	var tier0OUs, tier1OUs, tier2OUs, emergency []string
	var domain, identity string
	cmd := &cobra.Command{
		Use:   "inspect <snapshot.json|latest>",
		Short: "Affiche les données enrichies d'un snapshot (sans connexion au domaine)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opener := &inputOpener{identity: identity, secrets: a.secrets(), notice: cmd.ErrOrStderr()}
			in, err := opener.open(args[0])
			if err != nil {
				return err
			}
			snaps := in.Snapshots()
			if domain != "" || in.Forest == nil {
				snap, err := in.Select(domain)
				if err != nil {
					return newUsageError("%v", err)
				}
				snaps = []*model.Snapshot{snap}
			}
			out := cmd.OutOrStdout()
			eopts := enrich.Options{Tier0OUs: tier0OUs, Tier1OUs: tier1OUs, Tier2OUs: tier2OUs, EmergencyAccounts: emergency}
			if in.Forest != nil {
				printForestInspect(out, in.Forest)
				eopts.Forest = enrich.NewForestContext(in.Forest)
			}
			for i, snap := range snaps {
				if i > 0 || in.Forest != nil {
					fmt.Fprintf(out, "\n══════ %s ══════\n\n", snap.Domain.DNSName)
				}
				r := enrich.BuildWith(snap, snap.Meta.StartedAt, eopts)
				printInspect(out, snap, r)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&identity, "identity", "", identityHelp)
	cmd.Flags().StringVar(&domain, "domain", "", "collecte de forêt : n'afficher que ce domaine")
	cmd.Flags().StringArrayVar(&tier1OUs, "tier1-ou", nil, "DN d'une UO Tier 1 (répétable) ; remplace la détection automatique")
	cmd.Flags().StringArrayVar(&tier0OUs, "tier0-ou", nil, "DN d'une UO Tier 0 (répétable) ; remplace la détection automatique")
	cmd.Flags().StringArrayVar(&tier2OUs, "tier2-ou", nil, "DN d'une UO Tier 2 (répétable) ; remplace la détection automatique")
	cmd.Flags().StringArrayVar(&emergency, "emergency-account", nil, "compte de secours Tier 0 (répétable) ; le RID 500 l'est toujours")
	return cmd
}

// printForestInspect affiche la forêt d'une collecte --forest.
func printForestInspect(w io.Writer, b *model.ForestBundle) {
	fmt.Fprintf(w, "Forêt %s (niveau fonctionnel %d), collectée le %s : %d domaine(s) collecté(s) sur %d\n",
		b.Forest.RootDomain, b.Forest.FunctionalLevel, b.Meta.StartedAt.Format("2006-01-02 15:04"), len(b.Domains), len(b.Forest.Domains))
	collected := map[string]bool{}
	for _, s := range b.Domains {
		collected[strings.ToLower(s.Domain.DNSName)] = true
	}
	for _, d := range b.Forest.Domains {
		role := "enfant de " + d.Parent
		switch {
		case d.Root:
			role = "racine de la forêt"
		case d.TreeRoot:
			role = "racine d'arborescence"
		}
		state := "collecté"
		switch {
		case d.Disabled:
			state = "désactivé"
		case !collected[strings.ToLower(d.DNSName)]:
			state = "NON COLLECTÉ"
		}
		var dcs []string
		for _, dc := range d.DCs {
			label := dc.Host
			if dc.RODC {
				label += " (RODC)"
			}
			dcs = append(dcs, label)
		}
		fmt.Fprintf(w, "  %-28s %-10s %s ; %s ; DC : %s\n", d.DNSName, d.NetBIOSName, role, state, strings.Join(dcs, ", "))
	}
	for _, e := range b.Meta.Errors {
		fmt.Fprintf(w, "  ✗ %s : %s\n", e.Domain, e.Message)
	}
}

func printInspect(w io.Writer, snap *model.Snapshot, r *enrich.Result) {
	fmt.Fprintf(w, "Domaine %s, collecté le %s (sources : %s)\n\n", snap.Domain.DNSName,
		snap.Meta.StartedAt.Format("2006-01-02 15:04"), strings.Join(snap.Meta.Sources, ", "))

	var priv, open []string
	for _, p := range r.Directory.Principals() {
		if p.Kind != enrich.KindUser && p.Kind != enrich.KindComputer && p.Kind != enrich.KindGroup {
			if p.LowPrivileged && p.Kind == enrich.KindWellKnown {
				open = append(open, p.Name)
			}
			continue
		}
		if p.Privileged && p.Kind != enrich.KindGroup && p.Enabled {
			priv = append(priv, p.Name)
		}
		if p.LowPrivileged {
			open = append(open, p.Name)
		}
	}
	fmt.Fprintf(w, "Comptes privilégiés actifs (%d) : %s\n", len(priv), strings.Join(priv, ", "))
	fmt.Fprintf(w, "Principaux ouverts à tous (%d) : %s\n\n", len(open), strings.Join(open, ", "))
	printForeignMembers(w, r)

	printTiering(w, r.Tiering)
	if r.Tiering.Tier1Available() {
		var t1 []string
		for _, p := range r.Directory.Principals() {
			if p.Kind == enrich.KindUser || p.Kind == enrich.KindComputer || p.Kind == enrich.KindGroup {
				if r.Tiering.TierOf(p.DN) == 1 {
					t1 = append(t1, p.Name)
				}
			}
		}
		sort.Strings(t1)
		fmt.Fprintf(w, "Objets Tier 1 (%d) : %s\n", len(t1), strings.Join(t1, ", "))
		fmt.Fprintln(w, "Serveurs membres :")
		for _, s := range r.MemberServers {
			tier := s.Tier
			if tier == "" {
				tier = "aucun"
			}
			fmt.Fprintf(w, "  %-20s tier %-6s %s\n", s.SAMAccountName, tier, s.TierReason)
		}
		fmt.Fprintf(w, "Chemins vers le Tier 1 (%d) :\n", len(r.Tier1Paths))
		for _, p := range r.Tier1Paths {
			fmt.Fprintf(w, "  %s : %s\n", p.Name, strings.Join(p.Steps, " ; "))
		}
	}

	printManagedServiceAccounts(w, r)
	printLAPSReaders(w, r)
	printTier2AndDelegations(w, r)
	printGPOContent(w, snap, r)
	printDCHardening(w, r)
	printHostHardening(w, r)

	if snap.ADCS == nil {
		fmt.Fprintln(w, "\nAD CS : non collecté")
	} else if !snap.ADCS.Installed {
		fmt.Fprintln(w, "\nAD CS : non installé")
	}
	if len(r.Authorities) > 0 {
		fmt.Fprintln(w, "\nAutorités d'entreprise :")
		for _, a := range r.Authorities {
			fmt.Fprintf(w, "  %-24s %s, %d modèles publiés, NTAuth %s, expire le %s%s\n", a.Name, a.DNSHostName,
				len(a.Templates), yesNo(a.InNTAuth), a.CertificateExpires.Format("2006-01-02"),
				listSuffix(" ; modifiable par ", a.LowPrivWriters))
		}
	}
	printWebEnrollment(w, r)
	if len(r.Templates) > 0 {
		fmt.Fprintln(w, "\nModèles publiés (ESC1* : sujet fourni, authentification, sans approbation, inscription ouverte) :")
		unpublished := 0
		for _, t := range r.Templates {
			if !t.Published {
				unpublished++
				continue
			}
			marks := []string{}
			if t.EnrolleeSuppliesSubject {
				marks = append(marks, "sujet fourni")
			}
			if t.AllowsAuthentication {
				marks = append(marks, "authentification")
			}
			if t.EnrollmentAgent {
				marks = append(marks, "agent d'inscription")
			}
			if t.ManagerApproval {
				marks = append(marks, "approbation")
			}
			if t.NoSecurityExtension {
				marks = append(marks, "sans extension SID")
			}
			flag := "    "
			if t.EnrolleeSuppliesSubject && t.AllowsAuthentication && !t.ManagerApproval &&
				t.RASignature == 0 && len(t.LowPrivEnrollers) > 0 {
				flag = "ESC1"
			}
			acl := ""
			if !t.ACLRead {
				acl = " ; ACL non lue"
			}
			fmt.Fprintf(w, "  %s %-28s [%s]%s%s%s\n", flag, t.Name, strings.Join(marks, ", "),
				listSuffix(" ; inscription : ", t.LowPrivEnrollers), listSuffix(" ; modifiable par : ", t.LowPrivWriters), acl)
		}
		fmt.Fprintf(w, "  (%d modèles non publiés ignorés)\n", unpublished)
		fmt.Fprintln(w, "  * repère indicatif : les règles RMP-PKI-* de « rempart analyze » font foi")
	}
	for _, msg := range r.Warnings {
		fmt.Fprintf(w, "avertissement : %s\n", msg)
	}
}

func yesNo(b bool) string {
	if b {
		return "oui"
	}
	return "non"
}

func listSuffix(prefix string, items []string) string {
	if len(items) == 0 {
		return ""
	}
	return prefix + strings.Join(items, ", ")
}

// printGPOContent résume le contenu des GPO lu dans SYSVOL.
func printGPOContent(w io.Writer, snap *model.Snapshot, r *enrich.Result) {
	if !snap.Meta.HasSource(model.SourceSMBGPOContent) {
		fmt.Fprintln(w, "\nContenu des GPO : non collecté (Windows, --auth sspi)")
		return
	}
	read, files := 0, 0
	for _, g := range snap.Containers.GPOs {
		if g.Content != nil && g.Content.Error == "" {
			read++
			files += g.Content.Files
		}
	}
	fmt.Fprintf(w, "\nContenu des GPO : %d GPO lues, %d fichier(s) de paramètres analysé(s)\n", read, files)
	fmt.Fprintf(w, "Mots de passe GPP (cpassword) (%d) :\n", len(r.GPPPasswords))
	for _, p := range r.GPPPasswords {
		user := p.UserName
		if user == "" {
			user = "(compte non nommé)"
		}
		state := ""
		if !p.Decryptable {
			state = " [valeur corrompue]"
		}
		fmt.Fprintf(w, "  %s : %s, %s (%s)%s\n", p.Name, p.File, user, p.Status, state)
	}
	if nl := snap.Netlogon; nl != nil {
		state := ""
		if nl.Error != "" {
			state = " ; lecture incomplète : " + nl.Error
		}
		fmt.Fprintf(w, "NETLOGON : %s, %d script(s) analysé(s)%s\n", nl.Path, nl.Scripts, state)
	}
	fmt.Fprintf(w, "Identifiants en clair dans les scripts (%d) :\n", len(r.ScriptSecrets))
	for _, s := range r.ScriptSecrets {
		fmt.Fprintf(w, "  %s [%s] %s\n", s.Name, s.Kind, s.Excerpt)
	}
	fmt.Fprintf(w, "Droits d'utilisateur sensibles accordés par GPO (%d, %d modèle(s) de sécurité lu(s)) :\n", len(r.GPOUserRights), r.Examined["gpo_user_rights"])
	for _, u := range r.GPOUserRights {
		scope := fmt.Sprintf("%d ordinateur(s) dont %d Tier 0", u.Computers, len(u.Tier0Hosts))
		if u.Computers == 0 {
			scope = "aucun ordinateur (GPO non liée ou partie ordinateur désactivée)"
		}
		fmt.Fprintf(w, "  %-60s %s ; %s\n", u.Name, strings.Join(u.Trustees, ", "), scope)
	}
	fmt.Fprintf(w, "Groupes locaux imposés par GPO (%d, groupes restreints et préférences) :\n", len(r.GPOLocalGroups))
	for _, g := range r.GPOLocalGroups {
		scope := fmt.Sprintf("%d ordinateur(s) dont %d Tier 0 et %d Tier 1", g.Computers, len(g.Tier0Hosts), g.Tier1HostsCount)
		if g.Computers == 0 {
			scope = "aucun ordinateur (GPO non liée ou partie ordinateur désactivée)"
		}
		var notes []string
		if g.Replace {
			notes = append(notes, "membres remplacés")
		}
		if g.Filtered {
			notes = append(notes, "ciblage non évalué")
		}
		note := ""
		if len(notes) > 0 {
			note = " [" + strings.Join(notes, ", ") + "]"
		}
		members := strings.Join(g.Members, ", ")
		if members == "" {
			members = "(aucun membre)"
		}
		fmt.Fprintf(w, "  %-60s %s ; %s%s\n", g.Name, members, scope, note)
	}
}

// printDCHardening affiche le durcissement effectif de chaque DC.
func printDCHardening(w io.Writer, r *enrich.Result) {
	if why := r.Unavailable["dc_hardening"]; why != "" {
		fmt.Fprintf(w, "\nDurcissement des contrôleurs de domaine : non évalué (%s)\n", why)
		return
	}
	fmt.Fprintf(w, "\nDurcissement des contrôleurs de domaine (%d) :\n", len(r.DCHardening))
	yes := func(b bool) string {
		if b {
			return "oui"
		}
		return "non"
	}
	for _, h := range r.DCHardening {
		src := "registre lu"
		if !h.RegistryRead {
			src = "registre non lu, valeurs déduites des GPO"
			if h.RegistryError != "" {
				src += " (" + h.RegistryError + ")"
			}
		}
		fmt.Fprintf(w, "  %s (%s)\n", h.Name, src)
		fmt.Fprintf(w, "    signature LDAP exigée      %-3s LDAPServerIntegrity = %d (%s)\n", yes(h.LDAPSigningRequired), h.LDAPSigning, h.LDAPSigningOrigin)
		fmt.Fprintf(w, "    liaison de canal toujours  %-3s LdapEnforceChannelBinding = %d (%s)\n", yes(h.ChannelBindingAlways), h.ChannelBinding, h.ChannelBindingOrigin)
		fmt.Fprintf(w, "    NTLMv1 refusé              %-3s LmCompatibilityLevel = %d (%s)\n", yes(!h.NTLMv1Accepted), h.LmCompatibilityLevel, h.LmCompatibilityOrigin)
		fmt.Fprintf(w, "    signature SMB exigée       %-3s (%s)\n", yes(h.SMBSigningRequired), h.SMBSigningOrigin)
		fmt.Fprintf(w, "    Spouleur inactif           %-3s état %s, démarrage %s (%s)\n", yes(!h.SpoolerActive), h.SpoolerState, h.SpoolerStartLabel, h.SpoolerStartOrigin)
	}
}

// maxHostLines borne le détail par ordinateur dans inspect.
const maxHostLines = 50

// printHostHardening affiche le durcissement NTLM des ordinateurs actifs.
func printHostHardening(w io.Writer, r *enrich.Result) {
	if why := r.Unavailable["host_hardening"]; why != "" {
		fmt.Fprintf(w, "\nDurcissement des ordinateurs : non évalué (%s)\n", why)
		return
	}
	fmt.Fprintf(w, "\nDurcissement des ordinateurs actifs : NTLM, protection de LSA, Credential Guard (%s) :\n", enrich.HostHardeningSummary(r.HostHardening))
	yes := func(b bool) string {
		if b {
			return "oui"
		}
		return "non"
	}
	for i, h := range r.HostHardening {
		if i == maxHostLines {
			fmt.Fprintf(w, "  … et %d autre(s) (voir le rapport JSON)\n", len(r.HostHardening)-maxHostLines)
			break
		}
		tier := h.Tier
		if tier == "" {
			tier = "hors tiering"
		}
		fmt.Fprintf(w, "  %-20s %-22s %-12s LmCompat %d, hachage LM %s, session NTLMv2+128 %s, audit NTLM %s\n",
			h.Name, h.RoleLabel, tier, h.LmCompatibilityLevel, yes(h.StoresLMHash), yes(h.NTLMSessionSecure), yes(h.NTLMAudited))
		fmt.Fprintf(w, "  %-20s protection de LSA %s (%s) ; Credential Guard %s\n", "", h.LSAProtectionLabel, h.RunAsPPLOrigin, h.CredentialGuardLabel)
	}
}

// printManagedServiceAccounts liste les gMSA et dMSA avec les lecteurs de
// leur mot de passe (msDS-GroupMSAMembership).
func printManagedServiceAccounts(w io.Writer, r *enrich.Result) {
	if why := r.Unavailable["managed_service_accounts"]; why != "" {
		fmt.Fprintf(w, "\nComptes de service gérés : lecteurs non collectés (%s)\n", why)
		return
	}
	fmt.Fprintf(w, "\nComptes de service gérés (gMSA, dMSA : %d) :\n", len(r.ManagedServiceAccounts))
	for _, m := range r.ManagedServiceAccounts {
		tier := m.Tier
		if tier == "" {
			tier = "aucun"
		}
		var readers []string
		for _, rd := range m.ReaderDetails {
			label := rd.Name
			switch {
			case rd.OpenToAll:
				label += " [ouvert à tous]"
			case rd.Privileged:
				label += " [Tier 0]"
			case rd.Tier != "":
				label += " [" + rd.Tier + "]"
			}
			readers = append(readers, label)
		}
		state := "lecteurs : " + strings.Join(readers, ", ")
		switch {
		case !m.MembershipKnown:
			state = "lecteurs inconnus (attribut absent ou illisible)"
		case len(readers) == 0:
			state = "aucun lecteur"
		}
		mark := " "
		if len(m.OpenReaders) > 0 || (m.Tier == enrich.Tier0 && len(m.OutsideTier0Readers) > 0) || len(m.UserReaders) > 0 {
			mark = "!"
		}
		priv := ""
		if m.Privileged {
			priv = ", privilégié"
		}
		fmt.Fprintf(w, "  %s %-24s %s, tier %s%s ; %s\n", mark, m.SAMAccountName, m.MSAKind, tier, priv, state)
	}
}

// printLAPSReaders liste les ordinateurs gérés par LAPS avec les lecteurs de
// leur mot de passe.
func printLAPSReaders(w io.Writer, r *enrich.Result) {
	if why := r.Unavailable["laps_readers"]; why != "" {
		fmt.Fprintf(w, "\nLecteurs des mots de passe LAPS : non calculés (%s)\n", why)
		return
	}
	fmt.Fprintf(w, "\nLecteurs des mots de passe LAPS (%d ordinateur(s) avec LAPS) :\n", len(r.LAPSReaders))
	for _, l := range r.LAPSReaders {
		tier := l.Tier
		if tier == "" {
			tier = "aucun"
		}
		var readers []string
		for _, rd := range l.ReaderDetails {
			label := rd.Name
			switch {
			case rd.OpenToAll:
				label += " [ouvert à tous]"
			case rd.Privileged:
				label += " [Tier 0]"
			case rd.Tier != "":
				label += " [" + rd.Tier + "]"
			default:
				label += " [hors tiering]"
			}
			readers = append(readers, label)
		}
		state := strings.Join(readers, ", ")
		switch {
		case !l.ACLRead:
			state = "non calculé (ACL ou attributs LAPS du schéma absents)"
		case len(readers) == 0:
			state = "aucun lecteur"
		}
		mark := " "
		if !l.Privileged && (len(l.OpenReaders) > 0 || (l.Tier == enrich.Tier0 && len(l.OutsideTier0Readers) > 0) ||
			(l.Tier == enrich.Tier2 && len(l.UntieredReaders) > 0)) {
			mark = "!"
		}
		fmt.Fprintf(w, "  %s %-20s %-17s tier %-6s LAPS %-8s %s\n", mark, l.SAMAccountName, l.RoleLabel, tier, l.LAPS, state)
	}
}

// printTier2AndDelegations affiche les chemins vers le Tier 2 et les
// délégations explicites sur le domaine, les UO et les conteneurs.
func printTier2AndDelegations(w io.Writer, r *enrich.Result) {
	if why := r.Unavailable["tier2_paths"]; why != "" {
		fmt.Fprintf(w, "\nChemins vers le Tier 2 : non calculés (%s)\n", why)
	} else {
		fmt.Fprintf(w, "\nChemins vers le Tier 2 depuis des principaux hors tiering (%d) :\n", len(r.Tier2Paths))
		for _, p := range r.Tier2Paths {
			fmt.Fprintf(w, "  %s : %s\n", p.Name, strings.Join(p.Steps, " ; "))
		}
	}
	if why := r.Unavailable["delegations"]; why != "" {
		fmt.Fprintf(w, "\nDélégations : non inventoriées (%s)\n", why)
		return
	}
	fmt.Fprintf(w, "\nDélégations explicites sur le domaine, les UO et les conteneurs (%d) :\n", len(r.Delegations))
	for _, d := range r.Delegations {
		tier := d.TrusteeTier
		switch {
		case d.OpenToAll:
			tier = "ouvert à tous"
		case tier == "":
			tier = "hors tiering"
		}
		mark := " "
		if (d.ResetPassword && (d.ContainerKind == enrich.KindDomain || strings.HasPrefix(strings.ToLower(d.ContainerDN), "cn=users,"))) ||
			d.TrusteeKind == enrich.AccountUser {
			mark = "!"
		}
		fmt.Fprintf(w, "  %s %s → %s (%s, %s) : %s\n", mark, d.Container, d.Trustee, d.TrusteeKind, tier, strings.Join(d.Rights, ", "))
	}
}

// printWebEnrollment affiche les points d'inscription web AD CS sondés (ESC8).
func printWebEnrollment(w io.Writer, r *enrich.Result) {
	if why := r.Unavailable["web_enrollment"]; why != "" {
		fmt.Fprintf(w, "\nInscription web AD CS : non sondée (%s)\n", why)
		return
	}
	relayable := 0
	for _, e := range r.WebEnrollment {
		if e.RelayableHTTP || e.RelayableHTTPS {
			relayable++
		}
	}
	fmt.Fprintf(w, "\nInscription web AD CS (%d point(s) sondé(s), %d relayable(s)) :\n", len(r.WebEnrollment), relayable)
	for _, e := range r.WebEnrollment {
		var state string
		switch {
		case !e.Reachable:
			state = "injoignable"
			if e.Error != "" {
				state += " (" + e.Error + ")"
			}
		default:
			state = fmt.Sprintf("réponse %d", e.Status)
			if len(e.AuthSchemes) > 0 {
				state += ", schémas " + strings.Join(e.AuthSchemes, ", ")
			}
			if e.Location != "" {
				state += ", redirigé vers " + e.Location
			}
			if e.HTTPS {
				switch {
				case e.TLSError != "":
					state += ", " + e.TLSError
				case e.EPA != "" && e.EPA != model.EPANA:
					state += ", EPA " + epaLabel(e.EPA)
				}
				if e.EPADetail != "" {
					state += " : " + e.EPADetail
				}
			}
		}
		mark := " "
		if e.RelayableHTTP || e.RelayableHTTPS {
			mark = "!"
		}
		fmt.Fprintf(w, "  %s %-48s %s ; %s\n", mark, e.URL, e.KindLabel, state)
	}
}

func epaLabel(epa string) string {
	switch epa {
	case model.EPARequired:
		return "exigée"
	case model.EPANotRequired:
		return "non exigée"
	case model.EPAUnknown:
		return "non vérifiée"
	}
	return epa
}

// printForeignMembers affiche les membres des groupes Tier 0 venus d'une autre
// forêt ou d'un autre domaine de la forêt, et les membres permanents
// d'Enterprise Admins et Schema Admins (domaine racine).
func printForeignMembers(w io.Writer, r *enrich.Result) {
	shown := false
	for _, m := range r.ExternalTier0Members {
		fmt.Fprintf(w, "Membre Tier 0 d'une autre forêt : %s dans %s (domaine %s)\n", m.Member, m.Group, m.MemberDomain)
		shown = true
	}
	for _, m := range r.ForestTier0Members {
		note := ""
		if m.ForestAdmin {
			note = ", appartenance par défaut"
		}
		fmt.Fprintf(w, "Membre Tier 0 d'un autre domaine : %s dans %s (domaine %s%s)\n", m.Member, m.Group, m.MemberDomain, note)
		shown = true
	}
	if why := r.Unavailable["forest_tier0_members"]; why != "" {
		fmt.Fprintf(w, "Membres venus des autres domaines non résolus : %s\n", why)
		shown = true
	}
	for _, g := range r.ForestAdminGroups {
		list := "aucun membre permanent"
		if g.Count > 0 {
			list = strings.Join(g.Members, ", ")
		}
		fmt.Fprintf(w, "%s (%d) : %s\n", g.Name, g.Count, list)
		shown = true
	}
	if shown {
		fmt.Fprintln(w)
	}
}

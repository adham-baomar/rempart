// internal/drift/drift.go
//
// Dérive du Tier 0 entre deux snapshots d'un même domaine (« rempart drift »).
// Contrairement à « rempart diff », qui compare les constats de deux rapports,
// la dérive compare l'état de l'annuaire : un changement du Tier 0 qui ne fait
// basculer aucune règle reste visible.
//
// Identités (drift.go) : membres directs des groupes privilégiés (groupe
// principal compris), comptes entrés ou sortis du Tier 0, contrôleurs de
// domaine, attributs de sécurité des comptes Tier 0, et délégations ouvertes
// sur n'importe quel compte vers un DC ou krbtgt. Contrôle : droits et
// propriétaires (control.go), GPO (gpo.go), AD CS et approbations (pki.go).
//
// Règle de conception : une donnée absente d'un des deux snapshots donne « non
// comparable », jamais « inchangé ».
package drift

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// Version est la version du format JSON de la dérive.
const Version = 1

// Catégories de changement.
const (
	CategoryMembership = "membership" // membres des groupes privilégiés
	CategoryTier0      = "tier0"      // comptes entrés ou sortis du Tier 0
	CategoryController = "controller" // contrôleurs de domaine
	CategoryAccount    = "account"    // attributs des comptes Tier 0
	CategoryDelegation = "delegation" // délégations vers un DC ou krbtgt
	CategoryRights     = "rights"     // droits et propriétaires
	CategoryGPO        = "gpo"        // GPO appliquées au Tier 0
	CategoryADCS       = "adcs"       // services de certificats
	CategoryTrust      = "trust"      // approbations
)

// Natures de changement.
const (
	KindAdded    = "added"
	KindRemoved  = "removed"
	KindModified = "modified"
)

// ErrDomainMismatch signale deux snapshots de domaines différents.
var ErrDomainMismatch = errors.New("les deux snapshots portent sur des domaines différents")

// Change est un écart entre les deux snapshots.
type Change struct {
	Category string `json:"category"`
	Kind     string `json:"kind"`
	Object   string `json:"object"`
	SID      string `json:"sid,omitempty"`
	Field    string `json:"field,omitempty"` // attribut ou groupe concerné
	Before   string `json:"before,omitempty"`
	After    string `json:"after,omitempty"`
	// Risk : le changement élargit l'exposition (à vérifier en priorité).
	Risk bool `json:"risk"`
}

// Skipped est une comparaison impossible, avec sa raison.
type Skipped struct {
	What   string `json:"what"`
	Reason string `json:"reason"`
}

// Side décrit un des deux snapshots.
type Side struct {
	CollectedAt time.Time `json:"collected_at"`
	ToolVersion string    `json:"tool_version"`
	DC          string    `json:"dc,omitempty"`
	File        string    `json:"file,omitempty"`
	SignedBy    string    `json:"signed_by,omitempty"`
	SHA256      string    `json:"sha256,omitempty"`
	Tier0       int       `json:"tier0_accounts"`
}

// Report est le résultat de la comparaison.
type Report struct {
	DriftVersion  int       `json:"drift_version"`
	Domain        string    `json:"domain"`
	Reference     Side      `json:"reference"`
	Current       Side      `json:"current"`
	Changes       []Change  `json:"changes"`
	NotComparable []Skipped `json:"not_comparable"`
	Warnings      []string  `json:"warnings,omitempty"`
}

// Options règle l'enrichissement de chacun des deux snapshots (chacun peut
// avoir son propre contexte de forêt).
type Options struct {
	Reference, Current enrich.Options
}

// account réunit un compte enrichi et ses attributs bruts.
type account struct {
	e    enrich.Account
	raw  model.Account
	p    model.Principal
	upn  string
	prec string // dMSA : compte précédé
}

type state struct {
	snap     *model.Snapshot
	dir      *enrich.Directory
	accounts map[string]*account          // par SID
	tier0    map[string]bool              // comptes du Tier 0, par SID
	members  map[string]map[string]string // groupe privilégié → membre → nom
	groups   map[string]string            // SID de groupe → nom
	schema   *model.SchemaIndex
}

func load(snap *model.Snapshot, opt enrich.Options) *state {
	er := enrich.BuildWith(snap, snap.Meta.StartedAt, opt)
	s := &state{snap: snap, dir: er.Directory, accounts: map[string]*account{}, tier0: map[string]bool{},
		members: map[string]map[string]string{}, groups: map[string]string{}, schema: er.Schema}

	enriched := map[string]enrich.Account{}
	for _, a := range er.Accounts {
		enriched[a.SID] = a
	}
	add := func(p model.Principal, raw model.Account, upn, prec string) {
		sid := p.SID.String()
		e, ok := enriched[sid]
		if !ok {
			return
		}
		s.accounts[sid] = &account{e: e, raw: raw, p: p, upn: upn, prec: prec}
		if e.Privileged || e.Tier == enrich.Tier0 || e.DomainController {
			s.tier0[sid] = true
		}
	}
	for _, u := range snap.Users {
		add(u.Principal, u.Account, u.UserPrincipalName, u.PrecededByDN)
	}
	for _, c := range snap.Computers {
		add(c.Principal, c.Account, "", "")
	}

	// Membres directs des groupes privilégiés, groupe principal compris.
	byRID := map[uint32]string{}
	for _, g := range snap.Groups {
		sid := g.SID.String()
		s.groups[sid] = g.SAMAccountName
		if !s.dir.Lookup(g.SID).Privileged {
			continue
		}
		byRID[g.SID.RID()] = sid
		set := map[string]string{}
		for _, dn := range g.Members {
			if m, ok := s.dir.ResolveMember(dn); ok {
				set[m] = s.name(m)
			} else {
				set[strings.ToLower(dn)] = dn // non résolu : comparé par DN
			}
		}
		s.members[sid] = set
	}
	for sid, a := range s.accounts {
		g, ok := byRID[a.raw.PrimaryGroupID]
		if ok && g == snap.Domain.SID.WithRID(a.raw.PrimaryGroupID).String() {
			s.members[g][sid] = s.name(sid)
		}
	}
	return s
}

func (s *state) name(sid string) string {
	if a, ok := s.accounts[sid]; ok && a.p.SAMAccountName != "" {
		return a.p.SAMAccountName
	}
	if n, ok := s.groups[sid]; ok && n != "" {
		return n
	}
	if v, err := winsec.ParseSIDString(sid); err == nil {
		return s.dir.Lookup(v).Name
	}
	return sid
}

// Compare calcule la dérive de ref vers cur.
func Compare(ref, cur *model.Snapshot, opt Options) (*Report, error) {
	if !ref.Domain.SID.Equal(cur.Domain.SID) {
		return nil, fmt.Errorf("%w : %s (%s) et %s (%s)", ErrDomainMismatch,
			ref.Domain.DNSName, ref.Domain.SID, cur.Domain.DNSName, cur.Domain.SID)
	}
	r := &Report{DriftVersion: Version, Domain: cur.Domain.DNSName, Changes: []Change{}, NotComparable: []Skipped{}}
	if cur.Meta.StartedAt.Before(ref.Meta.StartedAt) {
		r.Warnings = append(r.Warnings, "le second snapshot est plus ancien que le premier (ordre attendu : <référence> <actuel>)")
	}
	a, b := load(ref, opt.Reference), load(cur, opt.Current)
	r.Reference, r.Current = side(a), side(b)

	// Sans les trois collections, ni les appartenances ni le Tier 0 ne sont
	// connus : un groupe absent passerait pour vidé.
	if missing := failedCollections(ref, cur, "users", "groups", "computers"); missing != "" {
		r.NotComparable = append(r.NotComparable, Skipped{What: "identités du Tier 0", Reason: "collecte en échec : " + missing})
		return r, nil
	}
	for _, f := range sourceFields {
		if f.source != "" && (!ref.Meta.HasSource(f.source) || !cur.Meta.HasSource(f.source)) {
			r.NotComparable = append(r.NotComparable, Skipped{What: f.label,
				Reason: "source " + f.source + " absente d'un des deux snapshots"})
		}
	}

	compareMembers(r, a, b)
	compareAccounts(r, a, b)
	compareDelegations(r, a, b)
	compareControls(r, a, b)
	sortChanges(r.Changes)
	return r, nil
}

// compareControls compare ce qui commande le Tier 0, source par source : une
// source absente d'un côté donne « non comparable ».
func compareControls(r *Report, a, b *state) {
	has := func(source, what string) bool {
		if a.snap.Meta.HasSource(source) && b.snap.Meta.HasSource(source) {
			return true
		}
		r.NotComparable = append(r.NotComparable, Skipped{What: what, Reason: "source " + source + " absente d'un des deux snapshots"})
		return false
	}
	containers, keys := a.controlScope()
	nc, nk := b.controlScope()
	maps.Copy(containers, nc)
	maps.Copy(keys, nk)

	structure := has(model.SourceLDAPContainers, "UO, GPO et AdminSDHolder") && a.snap.Containers != nil && b.snap.Containers != nil
	if has(model.SourceLDAPSD, "droits et propriétaires") {
		compareRights(r, a, b, keys)
		if structure && (a.snap.Containers.AdminSDHolder == nil || b.snap.Containers.AdminSDHolder == nil) {
			r.NotComparable = append(r.NotComparable, Skipped{What: "AdminSDHolder", Reason: "illisible dans un des deux snapshots"})
		}
	}
	if structure {
		has(model.SourceSMBGPOContent, "contenu des GPO")
		has(model.SourceSMBSysvol, "droits des dossiers SYSVOL")
		compareGPOs(r, a, b, containers, keys)
	}
	if has(model.SourceLDAPADCS, "services de certificats (AD CS)") {
		compareADCS(r, a, b)
	}
	if has(model.SourceLDAPTrusts, "approbations") {
		compareTrusts(r, a, b)
	}
}

func side(s *state) Side {
	return Side{CollectedAt: s.snap.Meta.StartedAt, ToolVersion: s.snap.Meta.ToolVersion,
		DC: s.snap.Meta.Connection.DC, Tier0: len(s.tier0)}
}

func failedCollections(ref, cur *model.Snapshot, names ...string) string {
	var out []string
	for _, s := range []*model.Snapshot{ref, cur} {
		for _, e := range s.Meta.Errors {
			if slices.Contains(names, e.Collection) && !slices.Contains(out, e.Collection) {
				out = append(out, e.Collection)
			}
		}
	}
	return strings.Join(out, ", ")
}

func compareMembers(r *Report, a, b *state) {
	for _, g := range unionKeys(a.members, b.members) {
		before, after := a.members[g], b.members[g]
		group := b.name(g)
		if _, ok := b.groups[g]; !ok {
			group = a.name(g)
		}
		for _, m := range unionKeys(before, after) {
			old, was := before[m]
			now, is := after[m]
			switch {
			case is && !was:
				r.Changes = append(r.Changes, Change{Category: CategoryMembership, Kind: KindAdded, Object: now, SID: sidOnly(m), Field: group, Risk: true})
			case was && !is:
				r.Changes = append(r.Changes, Change{Category: CategoryMembership, Kind: KindRemoved, Object: old, SID: sidOnly(m), Field: group})
			}
		}
	}
}

// sidOnly écarte les clés qui sont des DN (membres non résolus).
func sidOnly(key string) string {
	if strings.HasPrefix(key, "S-") {
		return key
	}
	return ""
}

func compareAccounts(r *Report, a, b *state) {
	for _, sid := range unionKeys(a.tier0, b.tier0) {
		old, now := a.accounts[sid], b.accounts[sid]
		was, is := a.tier0[sid], b.tier0[sid]
		ref := now
		if ref == nil {
			ref = old
		}
		cat := CategoryTier0
		if ref.e.DomainController {
			cat = CategoryController
		}
		name := ref.p.SAMAccountName
		switch {
		case is && !was:
			field := "compte existant promu"
			if old == nil {
				field = "compte nouveau"
			}
			r.Changes = append(r.Changes, Change{Category: cat, Kind: KindAdded, Object: name, SID: sid, Field: field, After: summary(now), Risk: true})
		case was && !is:
			field := "compte toujours présent"
			if now == nil {
				field = "compte supprimé"
			}
			r.Changes = append(r.Changes, Change{Category: cat, Kind: KindRemoved, Object: name, SID: sid, Field: field})
		}
		if old != nil && now != nil {
			compareAttributes(r, a.snap, b.snap, old, now)
		}
	}
}

// summary décrit les drapeaux à risque d'un compte qui entre dans le Tier 0.
func summary(a *account) string {
	out := []string{"actif"}
	if !a.e.Enabled {
		out[0] = "désactivé"
	}
	add := func(on bool, label string) {
		if on {
			out = append(out, label)
		}
	}
	add(len(a.e.ServicePrincipalNames) > 0 && a.e.Kind == enrich.AccountUser, "SPN")
	add(a.e.PasswordNeverExpires, "mot de passe sans expiration")
	add(a.e.PreauthNotRequired, "sans préauthentification")
	add(a.e.UnconstrainedDelegation && !a.e.DomainController, "délégation non contrainte")
	add(a.e.HasRBCD, "RBCD")
	return strings.Join(out, ", ")
}

// sourceFields : attributs qui dépendent d'une source facultative.
var sourceFields = []struct{ source, label string }{
	{model.SourceLDAPAuthN, "silos et stratégies d'authentification des comptes"},
	{model.SourceLDAPCertMap, "mappages de certificats (altSecurityIdentities)"},
	{model.SourceLDAPDMSA, "successions dMSA"},
}

func compareAttributes(r *Report, ref, cur *model.Snapshot, old, now *account) {
	sid := now.e.SID
	both := func(source string) bool { return ref.Meta.HasSource(source) && cur.Meta.HasSource(source) }
	change := func(field, before, after string, risk bool) {
		if before != after {
			r.Changes = append(r.Changes, Change{Category: CategoryAccount, Kind: KindModified,
				Object: now.p.SAMAccountName, SID: sid, Field: field, Before: before, After: after, Risk: risk})
		}
	}
	// flag : drapeau dont l'activation (riskWhen) ou le retrait élargit l'exposition.
	flag := func(field string, before, after, riskWhen bool) {
		change(field, yesNo(before), yesNo(after), after == riskWhen)
	}
	list := func(field string, before, after []string) {
		added, removed := difference(after, before), difference(before, after)
		for _, v := range added {
			r.Changes = append(r.Changes, Change{Category: CategoryAccount, Kind: KindAdded, Object: now.p.SAMAccountName, SID: sid, Field: field, After: v, Risk: true})
		}
		for _, v := range removed {
			r.Changes = append(r.Changes, Change{Category: CategoryAccount, Kind: KindRemoved, Object: now.p.SAMAccountName, SID: sid, Field: field, Before: v})
		}
	}

	change("nom de connexion (sAMAccountName)", old.p.SAMAccountName, now.p.SAMAccountName, true)
	change("userPrincipalName", old.upn, now.upn, true)
	change("emplacement (DN)", old.p.DN, now.p.DN, false)
	flag("compte actif", old.e.Enabled, now.e.Enabled, true)
	flag("mot de passe sans expiration", old.e.PasswordNeverExpires, now.e.PasswordNeverExpires, true)
	flag("mot de passe non exigé", old.e.PasswordNotRequired, now.e.PasswordNotRequired, true)
	flag("préauthentification non requise", old.e.PreauthNotRequired, now.e.PreauthNotRequired, true)
	flag("DES seulement", old.e.DESOnly, now.e.DESOnly, true)
	flag("chiffrement réversible", old.raw.HasUAC(model.UACEncryptedTextPwdAllowed), now.raw.HasUAC(model.UACEncryptedTextPwdAllowed), true)
	flag("délégation non contrainte", old.e.UnconstrainedDelegation, now.e.UnconstrainedDelegation, true)
	flag("transition de protocole", old.e.ProtocolTransition, now.e.ProtocolTransition, true)
	flag("compte sensible, non délégable", old.e.NotDelegated, now.e.NotDelegated, false)
	flag("carte à puce exigée", old.raw.HasUAC(model.UACSmartcardRequired), now.raw.HasUAC(model.UACSmartcardRequired), false)
	flag("membre de Protected Users", old.e.ProtectedUsers, now.e.ProtectedUsers, false)
	change("types de chiffrement Kerberos", encTypes(old.raw.SupportedEncryptionTypes), encTypes(now.raw.SupportedEncryptionTypes),
		now.e.RC4Allowed && !old.e.RC4Allowed || now.e.DESAllowed && !old.e.DESAllowed)

	list("SPN", old.raw.ServicePrincipalNames, now.raw.ServicePrincipalNames)
	list("délégation contrainte vers", old.raw.AllowedToDelegateTo, now.raw.AllowedToDelegateTo)
	if !bytes.Equal(old.raw.AllowedToActOnBehalf, now.raw.AllowedToActOnBehalf) {
		list("RBCD : autorisé à agir sur ce compte", old.e.RBCDPrincipals, now.e.RBCDPrincipals)
	}
	list("SIDHistory", old.e.SIDHistory, now.e.SIDHistory)
	change("clés msDS-KeyCredentialLink", strconv.Itoa(old.raw.KeyCredentialLinks), strconv.Itoa(now.raw.KeyCredentialLinks),
		now.raw.KeyCredentialLinks > old.raw.KeyCredentialLinks)

	// Les mots de passe des ordinateurs et des gMSA changent tout seuls : seuls
	// les comptes utilisateur sont signalés.
	if now.e.Kind == enrich.AccountUser {
		change("mot de passe changé le", date(old.raw.PwdLastSet), date(now.raw.PwdLastSet), true)
	}
	if both(model.SourceLDAPCertMap) {
		list("mappage de certificat", old.raw.AltSecurityIdentities, now.raw.AltSecurityIdentities)
	}
	if both(model.SourceLDAPAuthN) {
		change("silo d'authentification", old.raw.AssignedAuthNPolicySilo, now.raw.AssignedAuthNPolicySilo, now.raw.AssignedAuthNPolicySilo == "")
		change("stratégie d'authentification", old.raw.AssignedAuthNPolicy, now.raw.AssignedAuthNPolicy, now.raw.AssignedAuthNPolicy == "")
	}
	if both(model.SourceLDAPDMSA) {
		change("dMSA successeur de", old.prec, now.prec, now.prec != "")
	}
}

// compareDelegations : une délégation qui permet d'agir auprès d'un DC ou de
// krbtgt donne le Tier 0, quel que soit le compte qui la porte. Les comptes du
// Tier 0 sont déjà couverts par compareAttributes.
func compareDelegations(r *Report, a, b *state) {
	kinds := func(acc *account) []string {
		if acc == nil {
			return nil
		}
		var out []string
		if acc.e.UnconstrainedDelegation && !acc.e.DomainController {
			out = append(out, "non contrainte")
		}
		if acc.e.DelegatesToDC {
			out = append(out, "contrainte vers un DC")
		}
		if acc.e.DelegatesToKrbtgt {
			out = append(out, "contrainte vers krbtgt")
		}
		return out
	}
	for _, sid := range unionKeys(a.accounts, b.accounts) {
		if a.tier0[sid] || b.tier0[sid] {
			continue
		}
		old, now := a.accounts[sid], b.accounts[sid]
		before, after := kinds(old), kinds(now)
		for _, k := range difference(after, before) {
			r.Changes = append(r.Changes, Change{Category: CategoryDelegation, Kind: KindAdded, Object: now.p.SAMAccountName, SID: sid, Field: "délégation " + k, Risk: true})
		}
		for _, k := range difference(before, after) {
			name := old.p.SAMAccountName
			r.Changes = append(r.Changes, Change{Category: CategoryDelegation, Kind: KindRemoved, Object: name, SID: sid, Field: "délégation " + k})
		}
	}
}

func unionKeys[V any](a, b map[string]V) []string {
	seen := map[string]bool{}
	for k := range a {
		seen[k] = true
	}
	for k := range b {
		seen[k] = true
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// difference renvoie les valeurs de a absentes de b, triées.
func difference(a, b []string) []string {
	in := map[string]bool{}
	for _, v := range b {
		in[strings.ToLower(v)] = true
	}
	var out []string
	for _, v := range a {
		if !in[strings.ToLower(v)] {
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

func yesNo(v bool) string {
	if v {
		return "oui"
	}
	return "non"
}

func encTypes(v *uint32) string {
	if v == nil {
		return "non défini"
	}
	return fmt.Sprintf("0x%X", *v)
}

func date(t *time.Time) string {
	if t == nil {
		return "jamais"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

var categoryOrder = []string{CategoryMembership, CategoryTier0, CategoryController, CategoryAccount, CategoryDelegation,
	CategoryRights, CategoryGPO, CategoryADCS, CategoryTrust}

func sortChanges(c []Change) {
	sort.SliceStable(c, func(i, j int) bool {
		x, y := c[i], c[j]
		if x.Category != y.Category {
			return slices.Index(categoryOrder, x.Category) < slices.Index(categoryOrder, y.Category)
		}
		if x.Risk != y.Risk {
			return x.Risk
		}
		if x.Object != y.Object {
			return x.Object < y.Object
		}
		return x.Field < y.Field
	})
}

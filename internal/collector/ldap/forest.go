// internal/collector/ldap/forest.go
//
// Domaines de la forêt, lus dans la partition de configuration (répliquée sur
// tous les DC de la forêt, donc lisible depuis n'importe quel domaine) :
//
//   - CN=Partitions : un objet crossRef par partition ; ceux qui portent
//     FLAG_CR_NTDS_NC (1) et FLAG_CR_NTDS_DOMAIN (2) dans systemFlags sont les
//     domaines ([MS-ADTS] §6.1.1.2.1.1.5). trustParent désigne le crossRef du
//     domaine parent, rootTrust celui d'une racine d'arborescence ;
//   - CN=Sites : un objet server par DC (dNSHostName) et, dessous, son objet
//     nTDSDSA (« NTDS Settings ») : msDS-HasDomainNCs donne son domaine,
//     options & 1 indique un catalogue global, la classe nTDSDSARO un RODC.
//
// Lecture seule. Seul le descripteur des clés racine KDS est lu ; leur
// contenu (msKds-RootKeyData) n'est jamais demandé.
package ldap

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/adham-baomar/rempart/internal/model"
)

const (
	filterCrossRefs = "(objectClass=crossRef)"
	filterSites     = "(|(objectClass=server)(objectClass=nTDSDSA))"

	crossRefNTDSNC     = 0x1 // FLAG_CR_NTDS_NC
	crossRefNTDSDomain = 0x2 // FLAG_CR_NTDS_DOMAIN
	ntdsdsaOptIsGC     = 0x1 // NTDSDSA_OPT_IS_GC
)

var crossRefAttributes = []string{"nCName", "dnsRoot", "nETBIOSName", "trustParent", "rootTrust", "systemFlags", "Enabled"}

var siteAttributes = []string{"objectClass", "dNSHostName", "msDS-HasDomainNCs", "hasMasterNCs", "options"}

// CollectForest lit les domaines de la forêt et leurs contrôleurs de domaine.
// Les DC sont un complément : leur lecture en échec n'est qu'un avertissement.
func (c *Conn) CollectForest(ctx context.Context, rd *RootDSE, opts CollectOptions) (*model.Forest, []string, error) {
	if rd.ConfigurationNamingContext == "" {
		return nil, nil, errors.New("RootDSE sans configurationNamingContext")
	}
	req := goldap.NewSearchRequest("CN=Partitions,"+rd.ConfigurationNamingContext, goldap.ScopeSingleLevel,
		goldap.NeverDerefAliases, 0, 0, false, filterCrossRefs, crossRefAttributes, nil)
	refs, _, err := c.SearchPagedAll(ctx, req, opts.PageSize)
	if err != nil {
		return nil, nil, fmt.Errorf("lecture des partitions de la forêt : %w", err)
	}
	f, warnings := forestFromCrossRefs(refs, rd)
	if len(f.Domains) == 0 {
		return nil, warnings, errors.New("aucun domaine trouvé dans CN=Partitions (droits de lecture sur la configuration ?)")
	}

	req = goldap.NewSearchRequest("CN=Sites,"+rd.ConfigurationNamingContext, goldap.ScopeWholeSubtree,
		goldap.NeverDerefAliases, 0, 0, false, filterSites, siteAttributes, nil)
	sites, _, err := c.SearchPagedAll(ctx, req, opts.PageSize)
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("contrôleurs de domaine de la forêt illisibles (CN=Sites) : %v", err))
	} else {
		warnings = append(warnings, attachDCs(f, sites)...)
	}
	rb, w := c.collectRecycleBin(ctx, rd)
	f.RecycleBin = rb
	warnings = append(warnings, w...)
	ds, w := c.collectDSHeuristics(ctx, rd)
	f.DSHeuristics = ds
	warnings = append(warnings, w...)
	keys, w := c.collectKDSRootKeys(ctx, rd, opts)
	f.KDSRootKeys = keys
	warnings = append(warnings, w...)
	f.Sort()
	c.log.Info("collection terminée", "collection", "forêt", "domaines", len(f.Domains), "avertissements", len(warnings))
	return f, warnings, nil
}

// forestFromCrossRefs construit la forêt à partir des objets crossRef.
func forestFromCrossRefs(refs []*goldap.Entry, rd *RootDSE) (*model.Forest, []string) {
	f := &model.Forest{
		RootDomain:      rd.ForestDNSName(),
		FunctionalLevel: int(rd.ForestFunctionality),
	}
	var warnings []string
	// DN du crossRef → nom DNS du domaine, pour résoudre trustParent.
	byRef := map[string]string{}
	type pending struct {
		idx    int
		parent string
	}
	var parents []pending
	for _, e := range refs {
		flags, err := strconv.ParseInt(strings.TrimSpace(e.GetEqualFoldAttributeValue("systemFlags")), 10, 64)
		if err != nil || flags&(crossRefNTDSNC|crossRefNTDSDomain) != crossRefNTDSNC|crossRefNTDSDomain {
			continue // Configuration, Schéma, partitions DNS ou applicatives, domaines externes
		}
		nc := e.GetEqualFoldAttributeValue("nCName")
		dns := strings.ToLower(strings.TrimSuffix(e.GetEqualFoldAttributeValue("dnsRoot"), "."))
		if dns == "" {
			dns = DNToDNSName(nc)
		}
		if dns == "" {
			warnings = append(warnings, fmt.Sprintf("%s : crossRef de domaine sans nom DNS ignoré", e.DN))
			continue
		}
		d := model.ForestDomain{
			DNSName:     dns,
			NetBIOSName: e.GetEqualFoldAttributeValue("nETBIOSName"),
			DN:          nc,
			Root:        strings.EqualFold(nc, rd.RootDomainNamingContext),
			Disabled:    strings.EqualFold(e.GetEqualFoldAttributeValue("Enabled"), "FALSE"),
		}
		tp := e.GetEqualFoldAttributeValue("trustParent")
		d.TreeRoot = d.Root || tp == ""
		byRef[normDN(e.DN)] = dns
		f.Domains = append(f.Domains, d)
		if tp != "" {
			parents = append(parents, pending{idx: len(f.Domains) - 1, parent: tp})
		}
	}
	for _, p := range parents {
		if name, ok := byRef[normDN(p.parent)]; ok {
			f.Domains[p.idx].Parent = name
		} else {
			warnings = append(warnings, fmt.Sprintf("%s : domaine parent introuvable (%s)", f.Domains[p.idx].DNSName, p.parent))
		}
	}
	return f, warnings
}

// attachDCs rattache à chaque domaine ses DC (objets server et nTDSDSA).
func attachDCs(f *model.Forest, entries []*goldap.Entry) []string {
	var warnings []string
	hosts := map[string]string{} // DN de l'objet server → dNSHostName
	for _, e := range entries {
		if hasValueFold(e.GetEqualFoldAttributeValues("objectClass"), "server") {
			hosts[normDN(e.DN)] = strings.ToLower(strings.TrimSuffix(e.GetEqualFoldAttributeValue("dNSHostName"), "."))
		}
	}
	byNC := map[string]int{}
	for i, d := range f.Domains {
		byNC[normDN(d.DN)] = i
	}
	orphans := 0
	for _, e := range entries {
		classes := e.GetEqualFoldAttributeValues("objectClass")
		if !hasValueFold(classes, "nTDSDSA") {
			continue
		}
		serverDN, site := parentAndSite(e.DN)
		host := hosts[normDN(serverDN)]
		if host == "" {
			orphans++
			continue
		}
		idx, ok := -1, false
		for _, attr := range []string{"msDS-HasDomainNCs", "hasMasterNCs"} {
			for _, nc := range e.GetEqualFoldAttributeValues(attr) {
				if i, found := byNC[normDN(nc)]; found {
					idx, ok = i, true
					break
				}
			}
			if ok {
				break
			}
		}
		if !ok {
			orphans++
			continue
		}
		opt, _ := strconv.ParseInt(strings.TrimSpace(e.GetEqualFoldAttributeValue("options")), 10, 64)
		f.Domains[idx].DCs = append(f.Domains[idx].DCs, model.ForestDC{
			Host: host,
			Site: site,
			RODC: hasValueFold(classes, "nTDSDSARO"),
			GC:   opt&ntdsdsaOptIsGC != 0,
		})
	}
	if orphans > 0 {
		warnings = append(warnings, fmt.Sprintf("forêt : %d objet(s) NTDS Settings sans serveur ni domaine reconnu (métadonnées de DC supprimés ?)", orphans))
	}
	return warnings
}

// parentAndSite renvoie, pour « CN=NTDS Settings,CN=DC1,CN=Servers,CN=Paris,
// CN=Sites,… », le DN de l'objet server et le nom du site (« Paris »).
func parentAndSite(dn string) (string, string) {
	parsed, err := goldap.ParseDN(dn)
	if err != nil || len(parsed.RDNs) < 2 {
		return "", ""
	}
	parent := &goldap.DN{RDNs: parsed.RDNs[1:]}
	site := ""
	// RDN : 0 NTDS Settings, 1 serveur, 2 Servers, 3 site, 4 Sites.
	if len(parsed.RDNs) > 4 && len(parsed.RDNs[3].Attributes) == 1 && len(parsed.RDNs[4].Attributes) == 1 &&
		strings.EqualFold(parsed.RDNs[4].Attributes[0].Value, "Sites") {
		site = parsed.RDNs[3].Attributes[0].Value
	}
	return parent.String(), site
}

// normDN rend un DN comparable (espaces et casse normalisés).
func normDN(dn string) string {
	if parsed, err := goldap.ParseDN(dn); err == nil {
		return strings.ToLower(parsed.String())
	}
	return strings.ToLower(dn)
}

func hasValueFold(values []string, want string) bool {
	for _, v := range values {
		if strings.EqualFold(v, want) {
			return true
		}
	}
	return false
}

// RecycleBinDN renvoie le DN de la fonctionnalité facultative de la corbeille AD.
func RecycleBinDN(rd *RootDSE) string {
	return "CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services," + rd.ConfigurationNamingContext
}

// collectRecycleBin lit l'état de la corbeille AD : msDS-EnabledFeatureBL
// liste les périmètres (la partition de configuration) où la fonctionnalité
// est activée. Non bloquant : une lecture refusée donne nil et un avertissement.
func (c *Conn) collectRecycleBin(ctx context.Context, rd *RootDSE) (*model.RecycleBinState, []string) {
	req := goldap.NewSearchRequest(RecycleBinDN(rd), goldap.ScopeBaseObject, goldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", []string{"msDS-EnabledFeatureBL", "msDS-RequiredForestBehaviorVersion"}, nil)
	res, err := c.Search(ctx, req)
	if err != nil {
		if isNoSuchObject(err) {
			// Fonctionnalité absente du schéma de configuration (forêt avant 2008 R2).
			return &model.RecycleBinState{Present: false}, nil
		}
		return nil, []string{fmt.Sprintf("corbeille AD illisible : %v", err)}
	}
	if len(res.Entries) == 0 {
		return &model.RecycleBinState{Present: false}, nil
	}
	return recycleBinFromEntry(res.Entries[0]), nil
}

// recycleBinFromEntry décode l'objet de la fonctionnalité facultative.
func recycleBinFromEntry(e *goldap.Entry) *model.RecycleBinState {
	st := &model.RecycleBinState{Present: true, Scopes: e.GetEqualFoldAttributeValues("msDS-EnabledFeatureBL")}
	st.Enabled = len(st.Scopes) > 0
	if v, err := strconv.Atoi(strings.TrimSpace(e.GetEqualFoldAttributeValue("msDS-RequiredForestBehaviorVersion"))); err == nil {
		st.FunctionalLevelRequired = v
	}
	return st
}

// DirectoryServiceDN renvoie le DN de l'objet qui porte dSHeuristics.
func DirectoryServiceDN(rd *RootDSE) string {
	return "CN=Directory Service,CN=Windows NT,CN=Services," + rd.ConfigurationNamingContext
}

// KDSRootKeysDN renvoie le conteneur des clés racine KDS.
func KDSRootKeysDN(rd *RootDSE) string {
	return "CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services," + rd.ConfigurationNamingContext
}

// collectDSHeuristics lit dSHeuristics. Non bloquant : nil si illisible.
func (c *Conn) collectDSHeuristics(ctx context.Context, rd *RootDSE) (*string, []string) {
	req := goldap.NewSearchRequest(DirectoryServiceDN(rd), goldap.ScopeBaseObject, goldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", []string{"dSHeuristics"}, nil)
	res, err := c.Search(ctx, req)
	if err != nil {
		return nil, []string{fmt.Sprintf("dSHeuristics illisible : %v", err)}
	}
	if len(res.Entries) != 1 {
		return nil, []string{"dSHeuristics : objet Directory Service introuvable"}
	}
	v := res.Entries[0].GetEqualFoldAttributeValue("dSHeuristics")
	return &v, nil
}

// collectKDSRootKeys lit le nom et le descripteur des clés racine KDS. Le
// conteneur est réservé aux administrateurs : un autre compte ne voit aucune
// clé, et la règle reste « non évaluée ».
func (c *Conn) collectKDSRootKeys(ctx context.Context, rd *RootDSE, opts CollectOptions) ([]model.Object, []string) {
	opts.SecurityDescriptors = true
	keys, w, err := optional(collection[model.Object]{
		name: "clés racine KDS", baseDN: KDSRootKeysDN(rd), filter: "(objectClass=msKds-ProvRootKey)",
		attrs:   objectAttributes,
		convert: func(r *attrReader) model.Object { return r.object() },
	}.run(ctx, c, opts))
	if err != nil {
		return nil, append(w, fmt.Sprintf("clés racine KDS illisibles : %v", err))
	}
	return keys, w
}

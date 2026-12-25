// internal/collector/ldap/infra.go
//
// Collectes d'infrastructure de la v2.3, en lecture seule. Aucune n'est
// bloquante : une partie illisible reste nil et produit un avertissement.
package ldap

import (
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/adham-baomar/rempart/internal/model"
)

const (
	filterSubnets  = "(objectClass=subnet)"
	filterRODC     = "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=67108864))"
	filterDNSZones = "(objectClass=dnsZone)"
	attrReplMeta   = "msDS-ReplAttributeMetaData"
	// Identifiant de la propriété « mises à jour dynamiques » de dNSProperty.
	dnsPropAllowUpdate = 0x2
)

// CollectInfra lit les sous-réseaux, la date de sauvegarde, la politique des
// RODC et les zones DNS. Les adresses des DC sont résolues par l'appelant.
func (c *Conn) CollectInfra(ctx context.Context, rd *RootDSE, opts CollectOptions) (*model.Infra, []string, error) {
	if rd.DefaultNamingContext == "" || rd.ConfigurationNamingContext == "" {
		return nil, nil, errors.New("RootDSE sans contexte de nommage")
	}
	in := &model.Infra{}
	var warnings []string
	warn := func(format string, a ...any) { warnings = append(warnings, fmt.Sprintf(format, a...)) }
	search := func(base string, scope int, filter string, attrs []string) ([]*goldap.Entry, error) {
		req := goldap.NewSearchRequest(base, scope, goldap.NeverDerefAliases, 0, 0, false, filter, attrs, nil)
		entries, _, err := c.SearchPagedAll(ctx, req, opts.PageSize)
		if isNoSuchObject(err) {
			return nil, nil
		}
		return entries, err
	}

	if e, err := search("CN=Subnets,CN=Sites,"+rd.ConfigurationNamingContext, goldap.ScopeSingleLevel, filterSubnets, []string{"cn"}); err != nil {
		warn("sous-réseaux illisibles : %v", err)
	} else {
		in.Subnets = []string{}
		for _, s := range e {
			in.Subnets = append(in.Subnets, s.GetEqualFoldAttributeValue("cn"))
		}
		sort.Strings(in.Subnets)
	}

	if e, err := search(rd.DefaultNamingContext, goldap.ScopeBaseObject, "(objectClass=*)", []string{attrReplMeta}); err != nil {
		warn("métadonnées de sauvegarde illisibles : %v", err)
	} else if len(e) != 1 || len(e[0].GetEqualFoldAttributeValues(attrReplMeta)) == 0 {
		warn("métadonnées de sauvegarde non renvoyées (%s)", attrReplMeta)
	} else {
		in.Backup = &model.BackupState{LastBackup: dsaSignatureChange(e[0].GetEqualFoldAttributeValues(attrReplMeta))}
	}

	if e, err := search(rd.DefaultNamingContext, goldap.ScopeWholeSubtree, filterRODC,
		[]string{"sAMAccountName", "msDS-RevealOnDemandGroup", "msDS-NeverRevealGroup"}); err != nil {
		warn("contrôleurs en lecture seule illisibles : %v", err)
	} else {
		rodcs := []model.RODC{}
		for _, r := range e {
			o := model.RODC{Name: r.GetEqualFoldAttributeValue("sAMAccountName"), DN: r.DN,
				Reveal: r.GetEqualFoldAttributeValues("msDS-RevealOnDemandGroup"),
				Never:  r.GetEqualFoldAttributeValues("msDS-NeverRevealGroup")}
			if len(o.Reveal) == 0 && len(o.Never) == 0 {
				warn("RODC %s : politique de réplication illisible", o.Name)
				rodcs = nil
				break
			}
			rodcs = append(rodcs, o)
		}
		in.RODCs = rodcs
	}

	bases := []string{
		"CN=MicrosoftDNS,DC=DomainDnsZones," + rd.DefaultNamingContext,
		"CN=MicrosoftDNS,CN=System," + rd.DefaultNamingContext,
	}
	if rd.RootDomainNamingContext != "" {
		bases = append(bases, "CN=MicrosoftDNS,DC=ForestDnsZones,"+rd.RootDomainNamingContext)
	}
	zones, ok := []model.DNSZone{}, true
	for _, base := range bases {
		e, err := search(base, goldap.ScopeSingleLevel, filterDNSZones, []string{"name", "dNSProperty"})
		if err != nil {
			warn("zones DNS illisibles sous %s : %v", base, err)
			ok = false
			continue
		}
		for _, z := range e {
			name := z.GetEqualFoldAttributeValue("name")
			if name == "RootDNSServers" || strings.HasPrefix(name, "..") {
				continue
			}
			zones = append(zones, model.DNSZone{Name: name, DN: z.DN,
				AllowUpdate: dnsAllowUpdate(z.GetEqualFoldRawAttributeValues("dNSProperty"))})
		}
	}
	if ok {
		sort.Slice(zones, func(i, j int) bool { return zones[i].DN < zones[j].DN })
		in.DNSZones = zones
	}
	c.log.Info("collection terminée", "collection", "infrastructure", "sous-réseaux", len(in.Subnets),
		"rodc", len(in.RODCs), "zones DNS", len(in.DNSZones), "avertissements", len(warnings))
	return in, warnings, nil
}

// dsaSignatureChange extrait la date de dernière écriture de dSASignature des
// métadonnées de réplication (une valeur XML par attribut, terminée par NUL).
func dsaSignatureChange(values []string) *time.Time {
	for _, v := range values {
		var m struct {
			Name    string `xml:"pszAttributeName"`
			Changed string `xml:"ftimeLastOriginatingChange"`
		}
		if xml.Unmarshal([]byte(strings.Trim(v, "\x00\r\n\t ")), &m) != nil || !strings.EqualFold(m.Name, "dSASignature") {
			continue
		}
		if t, err := time.Parse(time.RFC3339, m.Changed); err == nil && t.Year() > 1601 {
			return &t
		}
	}
	return nil
}

// dnsAllowUpdate lit la propriété « mises à jour dynamiques » parmi les valeurs
// de dNSProperty ([MS-DNSP] 2.3.2.1 : DataLength, NameLength, Flag, Version,
// Id sur 4 octets chacun, puis Data).
func dnsAllowUpdate(values [][]byte) int {
	for _, v := range values {
		if len(v) < 21 || binary.LittleEndian.Uint32(v[16:20]) != dnsPropAllowUpdate {
			continue
		}
		n := binary.LittleEndian.Uint32(v[0:4])
		if n == 0 || uint64(n) > uint64(len(v)-20) || v[20] > model.DNSUpdateSecure {
			return model.DNSUpdateUnknown
		}
		return int(v[20])
	}
	return model.DNSUpdateUnknown
}

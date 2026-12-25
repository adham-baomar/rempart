// internal/enrich/infra.go
//
// Collections de la v2.3 : couverture des DC par les sous-réseaux, ancienneté
// de la sauvegarde, politique des RODC et zones DNS.
package enrich

import (
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
)

// DCSubnet : couverture d'un DC par les sous-réseaux déclarés (IPv4).
type DCSubnet struct {
	Name      string `json:"name" expr:"name"`
	Host      string `json:"host" expr:"host"`
	Uncovered string `json:"uncovered" expr:"uncovered"` // adresses hors sous-réseau
	Covered   bool   `json:"covered" expr:"covered"`
}

// ADBackup : ancienneté de la dernière sauvegarde de la partition du domaine.
type ADBackup struct {
	Name       string `json:"name" expr:"name"`
	LastBackup string `json:"lastBackup" expr:"lastBackup"` // AAAA-MM-JJ, vide si aucune
	AgeDays    int    `json:"ageDays" expr:"ageDays"`       // -1 si aucune
}

// RODCPolicy : faiblesses de la politique de réplication d'un RODC.
type RODCPolicy struct {
	Name              string `json:"name" expr:"name"`
	DistinguishedName string `json:"distinguishedName" expr:"distinguishedName"`
	// PrivilegedAllowed : comptes privilégiés dont le mot de passe peut être
	// mis en cache ; OpenAllowed : groupes ouverts à tous autorisés ;
	// MissingDenied : refus par défaut retirés.
	PrivilegedAllowed []string `json:"privilegedAllowed" expr:"privilegedAllowed"`
	OpenAllowed       []string `json:"openAllowed" expr:"openAllowed"`
	MissingDenied     []string `json:"missingDenied" expr:"missingDenied"`
}

// DNSZone : zone DNS de l'annuaire.
type DNSZone struct {
	Name              string `json:"name" expr:"name"`
	DistinguishedName string `json:"distinguishedName" expr:"distinguishedName"`
	NonSecureUpdates  bool   `json:"nonSecureUpdates" expr:"nonSecureUpdates"`
}

func enrichDCSubnets(snap *model.Snapshot) []DCSubnet {
	out := []DCSubnet{}
	if snap.Infra == nil || snap.Infra.Subnets == nil {
		return out
	}
	var nets []netip.Prefix
	for _, s := range snap.Infra.Subnets {
		if p, err := netip.ParsePrefix(s); err == nil {
			nets = append(nets, p.Masked())
		}
	}
	for _, dc := range snap.Infra.DCAddresses {
		var missing []string
		checked := false
		for _, a := range dc.Addresses {
			ip, err := netip.ParseAddr(a)
			if err != nil || !ip.Unmap().Is4() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			checked = true
			covered := false
			for _, n := range nets {
				covered = covered || n.Contains(ip.Unmap())
			}
			if !covered {
				missing = append(missing, ip.Unmap().String())
			}
		}
		if checked {
			out = append(out, DCSubnet{Name: dc.Name, Host: dc.Host, Uncovered: strings.Join(missing, ", "), Covered: len(missing) == 0})
		}
	}
	return out
}

func enrichADBackup(snap *model.Snapshot, now time.Time) []ADBackup {
	out := []ADBackup{}
	if snap.Infra == nil || snap.Infra.Backup == nil {
		return out
	}
	b := ADBackup{Name: snap.Domain.DNSName, AgeDays: -1}
	if t := snap.Infra.Backup.LastBackup; t != nil {
		b.LastBackup, b.AgeDays = t.UTC().Format("2006-01-02"), max(0, int(now.Sub(*t).Hours()/24))
	}
	return append(out, b)
}

// Groupes dont la présence parmi les comptes autorisés ouvre la mise en cache à
// tous : Tout le monde, Utilisateurs authentifiés, Utilisateurs du domaine (513)
// et Ordinateurs du domaine (515).
func (d *Directory) openToCaching(p *Principal) bool {
	return p.SID == "S-1-1-0" || p.SID == "S-1-5-11" || d.isDomainRID(p.sid, 513, 515)
}

func enrichRODCs(snap *model.Snapshot, d *Directory) []RODCPolicy {
	out := []RODCPolicy{}
	if snap.Infra == nil {
		return out
	}
	// Refus par défaut : Administrators, opérateurs et « Denied RODC Password
	// Replication Group » (RID 572).
	defaults := []struct{ sid, name string }{
		{"S-1-5-32-544", "Administrators"}, {"S-1-5-32-548", "Account Operators"},
		{"S-1-5-32-549", "Server Operators"}, {"S-1-5-32-551", "Backup Operators"},
	}
	if !d.domain.IsZero() {
		defaults = append(defaults, struct{ sid, name string }{d.domain.WithRID(572).String(), "Denied RODC Password Replication Group"})
	}
	// expand renvoie les principaux désignés et tous leurs membres.
	expand := func(dns []string) map[string]bool {
		set := map[string]bool{}
		for _, dn := range dns {
			if sid, ok := d.resolveDN(dn); ok {
				set[sid] = true
				for _, m := range d.MembersOf(sid) {
					set[m] = true
				}
			}
		}
		return set
	}
	for _, r := range snap.Infra.RODCs {
		p := RODCPolicy{Name: r.Name, DistinguishedName: r.DN, PrivilegedAllowed: []string{}, OpenAllowed: []string{}, MissingDenied: []string{}}
		denied := expand(r.Never)
		for sid := range expand(r.Reveal) {
			pr := d.bySID[sid]
			if pr == nil || denied[sid] || !pr.Privileged || (pr.Kind != KindUser && pr.Kind != KindComputer) {
				continue
			}
			p.PrivilegedAllowed = append(p.PrivilegedAllowed, pr.Name)
		}
		direct := map[string]bool{}
		for _, dn := range r.Never {
			if sid, ok := d.resolveDN(dn); ok {
				direct[sid] = true
			}
			// Les groupes intégrés peuvent ne pas être collectés : repérés par leur CN.
			rdn, _, _ := strings.Cut(dn, ",")
			direct["cn:"+strings.ToLower(strings.TrimPrefix(rdn, "CN="))] = true
		}
		for _, def := range defaults {
			if !direct[def.sid] && !direct["cn:"+strings.ToLower(def.name)] {
				p.MissingDenied = append(p.MissingDenied, def.name)
			}
		}
		for _, dn := range r.Reveal {
			if sid, ok := d.resolveDN(dn); ok {
				if pr := d.bySID[sid]; pr != nil && d.openToCaching(pr) && !denied[sid] {
					p.OpenAllowed = append(p.OpenAllowed, pr.Name)
				}
			}
		}
		sort.Strings(p.PrivilegedAllowed)
		sort.Strings(p.OpenAllowed)
		out = append(out, p)
	}
	return out
}

func enrichDNSZones(snap *model.Snapshot) []DNSZone {
	out := []DNSZone{}
	if snap.Infra == nil {
		return out
	}
	for _, z := range snap.Infra.DNSZones {
		out = append(out, DNSZone{Name: z.Name, DistinguishedName: z.DN, NonSecureUpdates: z.AllowUpdate == model.DNSUpdateAll})
	}
	return out
}

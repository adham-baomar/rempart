// internal/enrich/identity.go
//
// Confusions d'identité Kerberos (v2.4) : SPN contenant des caractères
// invisibles (CVE-2026-25177), délégation vers krbtgt, userPrincipalName égal
// au nom de connexion d'un autre compte (CVE-2026-27912) et dNSHostName d'un
// contrôleur de domaine porté par un autre ordinateur (CVE-2022-26923). Aucune
// collecte nouvelle. Les correctifs Microsoft bloquent l'exploitation, pas les
// valeurs déjà écrites : ce sont elles qui sont recherchées.
package enrich

import (
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/adham-baomar/rempart/internal/model"
)

// forgedTolerance : écart au-delà duquel pwdLastSet et unicodePwd n'ont pas
// été écrits par le même changement de mot de passe.
const forgedTolerance = time.Minute

// markForgedPasswordDate repère un pwdLastSet réécrit sans changement du mot
// de passe (pwdLastSet = 0 puis -1) : le compte paraît avoir un mot de passe
// récent. pwdLastSet = 0 (« à changer à la prochaine ouverture ») est ignoré.
func markForgedPasswordDate(u *User, src model.User) {
	m := src.PasswordMetadata
	if m == nil || m.UnicodePwdChanged == nil || m.PwdLastSetChanged == nil {
		return
	}
	u.PwdMetadataRead = true
	if src.Account.PwdLastSet != nil && m.PwdLastSetChanged.Sub(*m.UnicodePwdChanged) > forgedTolerance {
		u.PwdDateForged = true
		u.PwdDateWritten = m.PwdLastSetChanged.Format("2006-01-02")
		u.PwdRealChange = m.UnicodePwdChanged.Format("2006-01-02")
	}
}

// markSuccessions nomme le compte auquel chaque dMSA est déclaré succéder. Un
// compte absent de la collecte (autre domaine) est nommé par son DN.
func markSuccessions(snap *model.Snapshot, users []User, computers []Computer) {
	byDN := map[string]*Account{}
	for i := range users {
		byDN[strings.ToLower(users[i].DistinguishedName)] = &users[i].Account
	}
	for i := range computers {
		byDN[strings.ToLower(computers[i].DistinguishedName)] = &computers[i].Account
	}
	for i := range users {
		dn := snap.Users[i].PrecededByDN
		if dn == "" {
			continue
		}
		users[i].Supersedes = dn
		if a := byDN[strings.ToLower(dn)]; a != nil {
			users[i].Supersedes, users[i].SupersedesPrivileged = a.SAMAccountName, a.Privileged
		}
	}
}

// invisible indique si un caractère ne se voit pas à l'affichage : contrôle,
// format (espaces de largeur nulle, marques directionnelles), espace autre que
// l'espace ordinaire, sélecteur de variante. Les lettres accentuées ne sont pas
// concernées.
func invisible(r rune) bool {
	return !unicode.IsPrint(r) ||
		unicode.Is(unicode.Variation_Selector, r) ||
		unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r)
}

// hiddenSPNs renvoie les SPN contenant un caractère invisible, chacun écrit
// <U+XXXX> pour qu'il apparaisse dans les rapports.
func hiddenSPNs(spns []string) []string {
	out := []string{}
	for _, spn := range spns {
		if strings.IndexFunc(spn, invisible) < 0 {
			continue
		}
		var b strings.Builder
		for _, r := range spn {
			if invisible(r) {
				fmt.Fprintf(&b, "<U+%04X>", r)
			} else {
				b.WriteRune(r)
			}
		}
		out = append(out, b.String())
	}
	return out
}

// delegatesToKrbtgt : au moins un SPN de msDS-AllowedToDelegateTo est de classe
// krbtgt.
func delegatesToKrbtgt(spns []string) bool {
	for _, spn := range spns {
		class, _, ok := strings.Cut(spn, "/")
		if ok && strings.EqualFold(class, "krbtgt") {
			return true
		}
	}
	return false
}

// markUPNCollisions signale les utilisateurs dont le userPrincipalName, sans
// suffixe « @domaine », désigne le sAMAccountName d'un autre compte (avec ou
// sans le « $ » final des comptes d'ordinateur). Un compte privilégié est
// retenu de préférence quand deux noms conviennent.
func markUPNCollisions(users []User, computers []Computer) {
	byName := make(map[string]*Account, len(users)+len(computers))
	for i := range users {
		byName[strings.ToLower(users[i].SAMAccountName)] = &users[i].Account
	}
	for i := range computers {
		byName[strings.ToLower(computers[i].SAMAccountName)] = &computers[i].Account
	}
	for i := range users {
		u := &users[i]
		upn := strings.ToLower(u.UserPrincipalName)
		if upn == "" || strings.Contains(upn, "@") {
			continue
		}
		for _, name := range []string{upn, upn + "$"} {
			other := byName[name]
			if other == nil || other.SID == u.SID {
				continue
			}
			if u.UPNCollision == "" || other.Privileged && !u.UPNCollisionPrivileged {
				u.UPNCollision, u.UPNCollisionPrivileged = other.SAMAccountName, other.Privileged
			}
		}
	}
}

// markBorrowedDCNames signale les ordinateurs, hors DC et RODC, dont le
// dNSHostName est celui d'un contrôleur de domaine.
func markBorrowedDCNames(computers []Computer) {
	hostKey := func(h string) string { return strings.ToLower(strings.TrimSuffix(h, ".")) }
	dcs := map[string]string{}
	for i := range computers {
		c := &computers[i]
		if (c.DomainController || c.ReadOnlyDC) && c.DNSHostName != "" {
			dcs[hostKey(c.DNSHostName)] = c.SAMAccountName
		}
	}
	for i := range computers {
		c := &computers[i]
		if !c.DomainController && !c.ReadOnlyDC && c.DNSHostName != "" {
			c.BorrowedDCName = dcs[hostKey(c.DNSHostName)]
		}
	}
}

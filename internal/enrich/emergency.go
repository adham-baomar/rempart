// internal/enrich/emergency.go
//
// Comptes de secours (« bris de glace »).
//
// L'ANSSI admet quelques comptes d'administration de secours, utilisables même
// quand l'authentification ordinaire du Tier 0 est en panne (silo trop
// restrictif, PKI ou carte à puce indisponibles) : ils restent donc hors de
// Protected Users et des silos d'authentification. En contrepartie ils doivent
// être protégés autrement : aucun usage courant, mot de passe changé après
// chaque usage, ni SPN ni délégation possible, ni RC4.
//
// Le compte RID 500 est toujours traité comme compte de secours. Les autres
// sont déclarés par --emergency-account ; un compte déclaré introuvable ou non
// privilégié est signalé (une faute de frappe ne doit pas masquer un constat).
package enrich

import (
	"fmt"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
)

// EmergencyMaxPasswordAgeDays : au-delà, le mot de passe d'un compte de
// secours doit être renouvelé (et le secret sous scellé avec lui).
const EmergencyMaxPasswordAgeDays = 365

// UserEmergency décrit le statut de compte de secours d'un utilisateur.
type UserEmergency struct {
	// Emergency : compte de secours privilégié (RID 500 ou déclaré).
	Emergency bool `json:"emergency" expr:"emergency"`
	// EmergencySource : « RID 500 » ou « déclaré (--emergency-account) ».
	EmergencySource string `json:"emergencySource" expr:"emergencySource"`
	// EmergencyGaps : protections compensatoires manquantes (vide si aucune).
	EmergencyGaps []string `json:"emergencyGaps" expr:"emergencyGaps"`
}

// applyEmergency marque les comptes de secours et calcule leurs écarts. Les
// noms acceptés sont « compte », « NETBIOS\compte » et « domaine.dns\compte ».
func applyEmergency(snap *model.Snapshot, users []User, declared []string, forest bool) []string {
	var warnings []string
	byName := map[string]int{}
	for i := range users {
		users[i].EmergencyGaps = []string{}
		byName[strings.ToLower(users[i].SAMAccountName)] = i
	}
	marked := map[int]string{}
	for _, raw := range declared {
		name, qualified, ours := splitAccount(raw, snap.Domain)
		if name == "" || !ours {
			continue
		}
		i, ok := byName[strings.ToLower(name)]
		switch {
		case !ok:
			// Un nom non qualifié d'une collecte de forêt peut appartenir à un
			// autre domaine : on ne le signale que s'il vise ce domaine.
			if qualified || !forest {
				warnings = append(warnings, fmt.Sprintf("compte de secours déclaré %q introuvable dans %s", raw, snap.Domain.DNSName))
			}
		case !users[i].Privileged:
			warnings = append(warnings, fmt.Sprintf("compte de secours déclaré %q non privilégié : ignoré", raw))
		default:
			marked[i] = "déclaré (--emergency-account)"
		}
	}
	for i := range users {
		if users[i].RID == 500 && users[i].Privileged {
			if _, ok := marked[i]; !ok {
				marked[i] = "RID 500"
			}
		}
	}
	for i, source := range marked {
		u := &users[i]
		u.Emergency, u.EmergencySource = true, source
		u.EmergencyGaps = emergencyGaps(u)
	}
	return warnings
}

// emergencyGaps liste les protections compensatoires manquantes.
func emergencyGaps(u *User) []string {
	gaps := []string{}
	if u.LastLogonDays >= 0 && u.PasswordAgeDays >= 0 && u.LastLogonDays < u.PasswordAgeDays {
		gaps = append(gaps, fmt.Sprintf("utilisé il y a %d jour(s) sans changement de mot de passe depuis (mot de passe de %d jour(s))",
			u.LastLogonDays, u.PasswordAgeDays))
	}
	if u.PasswordAgeDays > EmergencyMaxPasswordAgeDays {
		gaps = append(gaps, fmt.Sprintf("mot de passe de %d jour(s), plus de %d", u.PasswordAgeDays, EmergencyMaxPasswordAgeDays))
	}
	if u.PasswordAgeDays < 0 {
		gaps = append(gaps, "mot de passe jamais défini")
	}
	if len(u.ServicePrincipalNames) > 0 {
		gaps = append(gaps, fmt.Sprintf("%d SPN (Kerberoasting)", len(u.ServicePrincipalNames)))
	}
	if !u.NotDelegated && !u.ProtectedUsers {
		gaps = append(gaps, "délégation possible (« Le compte est sensible et ne peut pas être délégué » non coché)")
	}
	if u.RC4Allowed || u.DESAllowed {
		gaps = append(gaps, "RC4 ou DES accepté pour Kerberos")
	}
	if u.PreauthNotRequired {
		gaps = append(gaps, "pré-authentification Kerberos désactivée")
	}
	return gaps
}

// splitAccount sépare « DOMAINE\compte » ; ours est faux si le préfixe désigne
// un autre domaine que d.
func splitAccount(raw string, d model.Domain) (name string, qualified, ours bool) {
	raw = strings.TrimSpace(raw)
	prefix, name, found := strings.Cut(raw, `\`)
	if !found {
		return raw, false, true
	}
	ours = strings.EqualFold(prefix, d.NetBIOSName) || strings.EqualFold(prefix, d.DNSName)
	return strings.TrimSpace(name), true, ours
}

// internal/evidence/pester.go
//
// Tests Pester (versions 3.4, livrée avec Windows, et 5) : un test par chemin,
// en échec tant que tous ses pas vérifiables sont présents. Lecture seule.
package evidence

import (
	"fmt"
	"io"
	"strings"
	"unicode"
)

// psQuote écrit une chaîne PowerShell littérale. PowerShell traite aussi les
// apostrophes typographiques comme des guillemets simples : toutes sont
// doublées, pour qu'un nom de l'annuaire ne puisse pas sortir de la chaîne.
func psQuote(s string) string {
	var b strings.Builder
	b.WriteByte('\'')
	for _, r := range oneLine(s) {
		switch r {
		case '\'', '\u2018', '\u2019', '\u201a', '\u201b':
			b.WriteRune(r)
		}
		b.WriteRune(r)
	}
	b.WriteByte('\'')
	return b.String()
}

func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
}

// serverOf : nom DNS du domaine qui porte un DN, à défaut le domaine audité.
func serverOf(dn, fallback string) string {
	var labels []string
	for _, part := range strings.Split(dn, ",") {
		if len(part) > 3 && strings.EqualFold(part[:3], "DC=") {
			labels = append(labels, part[3:])
		}
	}
	if len(labels) == 0 {
		return fallback
	}
	return strings.ToLower(strings.Join(labels, "."))
}

const pesterHelpers = `if (-not (Get-Command Get-ADObject -ErrorAction SilentlyContinue)) {
    Import-Module ActiveDirectory -ErrorAction Stop
}

# Vrai si le compte ou groupe est encore membre direct du groupe.
function global:Test-RmpMember($Server, $GroupSid, $MemberSid, $MemberDn) {
    $group = Get-ADObject -Server $Server -Filter "objectSid -eq '$GroupSid'" -Properties member -ErrorAction Stop
    if (-not $group) { return $false }
    $names = @($MemberDn)
    $names += @(Get-ADObject -Server $Server -Filter "objectSid -eq '$MemberSid'" -ErrorAction Stop |
        ForEach-Object { $_.DistinguishedName })
    foreach ($dn in @($group.member)) {
        if (($names -contains $dn) -or ($dn -like "CN=$MemberSid,CN=ForeignSecurityPrincipals,*")) { return $true }
    }
    return $false
}

# Vrai si le principal possède encore l'objet ou y détient un droit abusable.
# Un refus (Deny) n'est pas pris en compte.
function global:Test-RmpRight($Server, $Identity, $Sid, $Guids) {
    try {
        $object = Get-ADObject -Server $Server -Identity $Identity -Properties nTSecurityDescriptor -ErrorAction Stop
    } catch {
        if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { return $false }
        throw
    }
    $sd = $object.nTSecurityDescriptor
    if (-not $sd) { throw "Descripteur de sécurité illisible : $Identity" }
    $type = [System.Security.Principal.SecurityIdentifier]
    if ($sd.GetOwner($type).Value -eq $Sid) { return $true }
    foreach ($rule in $sd.GetAccessRules($true, $true, $type)) {
        if ($rule.IdentityReference.Value -ne $Sid -or "$($rule.AccessControlType)" -ne 'Allow') { continue }
        if ("$($rule.PropagationFlags)" -match 'InheritOnly') { continue }
        $mask = [int]$rule.ActiveDirectoryRights
        if ($mask -band 0xC0000) { return $true }  # WriteDacl, WriteOwner
        if ($mask -band 0x128) {                   # écriture, auto-ajout, droit étendu
            $guid = "$($rule.ObjectType)"
            if ($guid -eq '00000000-0000-0000-0000-000000000000' -or $Guids -contains $guid) { return $true }
        }
    }
    return $false
}
`

func (s *Set) call(x step) string {
	server := psQuote(serverOf(x.to.DN, s.Domain))
	if x.member {
		return fmt.Sprintf("(Test-RmpMember %s %s %s %s)", server, psQuote(x.to.SID), psQuote(x.from.SID), psQuote(x.from.DN))
	}
	identity := x.guid
	if identity == "" {
		identity = x.to.DN
	}
	guids := make([]string, len(x.guids))
	for i, g := range x.guids {
		guids[i] = psQuote(g)
	}
	return fmt.Sprintf("(Test-RmpRight %s %s %s @(%s))", server, psQuote(identity), psQuote(x.from.SID), strings.Join(guids, ", "))
}

// WritePester écrit le script, en UTF-8 avec BOM (Windows PowerShell lirait
// sinon les accents, et donc les DN, dans la page de codes locale).
func (s *Set) WritePester(w io.Writer) error {
	var b strings.Builder
	out := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	b.WriteString("\ufeff")
	out("# Tests de remédiation générés par Rempart pour %s. Lecture seule.", oneLine(s.Domain))
	out("# Lancer : Invoke-Pester .\\<ce fichier>   (module ActiveDirectory requis)")
	out("# Un test échoue tant que son chemin vers le Tier 0 reste ouvert. Un chemin")
	out("# fermé peut en laisser un autre : relancer collect et analyze pour le voir.")
	out("# Ce fichier décrit des faiblesses du domaine : le traiter comme confidentiel.")
	out("")
	b.WriteString(pesterHelpers)
	out("")
	out("Describe %s {", psQuote("Rempart : chemins vers le Tier 0 de "+s.Domain))
	if len(s.paths) == 0 {
		out("    It 'aucun chemin ouvert à la collecte' { }")
	}
	for i, p := range s.paths {
		var calls, open []string
		for _, x := range p.steps {
			open = append(open, x.label)
			if x.checkable {
				calls = append(calls, s.call(x))
			} else {
				out("    # Chemin %d, pas non vérifiable ici, supposé présent : %s", i+1, oneLine(x.label))
			}
		}
		name := fmt.Sprintf("chemin %d fermé : %s vers %s", i+1, p.source, p.target)
		if len(calls) == 0 {
			out("    # Chemin %d (%s vers %s) : aucun pas vérifiable, pas de test.", i+1, oneLine(p.source), oneLine(p.target))
			continue
		}
		out("    It %s {", psQuote(name))
		out("        if (%s) {", strings.Join(calls, " -and\n            "))
		out("            throw %s", psQuote("Toujours ouvert : "+strings.Join(open, " ; ")))
		out("        }")
		out("    }")
	}
	out("}")
	_, err := io.WriteString(w, strings.ReplaceAll(b.String(), "\n", "\r\n"))
	return err
}

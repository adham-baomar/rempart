// internal/collector/sysvol/groups.go
//
// Appartenance aux groupes imposée par les GPO :
//
//   - groupes restreints : section [Group Membership] de GptTmpl.inf
//     (« *S-1-5-32-544__Members = *S-1-5-21-…-512,CORP\GG-ADM-T1 » et
//     « CORP\GG-ADM-T1__Memberof = *S-1-5-32-544 ») ;
//   - préférences « Utilisateurs et groupes locaux » de la partie ordinateur
//     (Machine/Preferences/Groups/Groups.xml, éléments <Group>).
//
// Seule la déclaration est relevée ici ; la résolution des principaux et la
// portée (ordinateurs atteints) sont calculées hors ligne (enrich).
package sysvol

import (
	"encoding/xml"
	"io"
	"path"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
)

// parseGroupMembership lit la section [Group Membership] d'un modèle de
// sécurité. Les lignes d'un même groupe sont fusionnées, dans l'ordre de
// première apparition. Une clé sans suffixe __Members ou __Memberof est ignorée.
func parseGroupMembership(text string) []model.RestrictedGroup {
	var out []model.RestrictedGroup
	index := map[string]int{}
	in := false
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			in = strings.EqualFold(strings.TrimSpace(line[1:len(line)-1]), "Group Membership")
			continue
		}
		if !in {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.Trim(strings.TrimSpace(key), `"`)
		i := strings.LastIndex(key, "__")
		if i <= 0 {
			continue
		}
		group, suffix := strings.TrimSpace(key[:i]), strings.ToLower(key[i+2:])
		if group == "" || (suffix != "members" && suffix != "memberof") {
			continue
		}
		k := strings.ToLower(group)
		pos, seen := index[k]
		if !seen {
			pos = len(out)
			index[k] = pos
			out = append(out, model.RestrictedGroup{Group: group})
		}
		rg := &out[pos]
		list := splitTrustees(value)
		if suffix == "members" {
			rg.MembersSet = true
			rg.Members = append(rg.Members, list...)
		} else {
			rg.MemberOf = append(rg.MemberOf, list...)
		}
	}
	return out
}

// splitTrustees découpe une liste « a,b,*S-1-… » (guillemets et espaces retirés).
func splitTrustees(v string) []string {
	var out []string
	for _, t := range strings.Split(v, ",") {
		if t = strings.Trim(strings.TrimSpace(t), `"`); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// isGroupsXML : fichier des préférences de groupes et utilisateurs locaux de
// la partie ordinateur.
func isGroupsXML(p string) bool {
	return strings.EqualFold(path.Clean(p), "Machine/Preferences/Groups/Groups.xml")
}

// parseLocalGroups relève les éléments <Group> d'un fichier Groups.xml.
func parseLocalGroups(data []byte, file string) ([]model.LocalGroupPref, error) {
	dec := xml.NewDecoder(strings.NewReader(decodeText(data)))
	dec.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	var (
		out   []model.LocalGroupPref
		cur   *model.LocalGroupPref
		depth int // profondeur dans l'élément <Group> courant
	)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if cur == nil {
				if strings.EqualFold(t.Name.Local, "Group") {
					cur = &model.LocalGroupPref{File: file, Name: attr(t, "name"), Disabled: attr(t, "disabled") == "1"}
					depth = 1
				}
				continue
			}
			depth++
			switch strings.ToLower(t.Name.Local) {
			case "properties":
				cur.Action = strings.ToUpper(attr(t, "action"))
				cur.GroupName = attr(t, "groupName")
				cur.GroupSID = strings.ToUpper(attr(t, "groupSid"))
				cur.DeleteAllUsers = attr(t, "deleteAllUsers") == "1"
				cur.DeleteAllGroups = attr(t, "deleteAllGroups") == "1"
			case "member":
				cur.Members = append(cur.Members, model.LocalGroupMember{
					Name: attr(t, "name"), SID: strings.ToUpper(attr(t, "sid")), Action: strings.ToUpper(attr(t, "action")),
				})
			case "filters":
				cur.Filtered = true
			}
		case xml.EndElement:
			if cur == nil {
				continue
			}
			depth--
			if depth == 0 {
				out = append(out, *cur)
				cur = nil
			}
		}
	}
}

// internal/collector/sysvol/gppregistry.go
//
// Préférences de registre de la partie ordinateur d'une GPO
// (Machine/Preferences/Registry/Registry.xml, [MS-GPPREF] §2.2.1.6) :
//
//	<RegistrySettings>
//	  <Registry name="RunAsPPL" disabled="0">
//	    <Properties action="U" hive="HKEY_LOCAL_MACHINE"
//	      key="SYSTEM\CurrentControlSet\Control\Lsa" name="RunAsPPL"
//	      type="REG_DWORD" value="00000001"/>
//	    <Filters>…</Filters>
//	  </Registry>
//	  <Collection name="…"><Registry>…</Registry></Collection>
//	</RegistrySettings>
//
// Actions : C créer, R remplacer, U mettre à jour (écrivent la valeur), D
// supprimer (ignorée). Un élément ou une collection désactivé est ignoré ; un
// ciblage (<Filters>) sur l'élément ou sur une collection parente marque la
// valeur Filtered. Une valeur REG_DWORD est écrite en hexadécimal sur
// 8 chiffres. Seules les clés suivies de HKEY_LOCAL_MACHINE sont gardées.
package sysvol

import (
	"encoding/xml"
	"io"
	"path"
	"strconv"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
)

// isRegistryXML : préférences de registre de la partie ordinateur.
func isRegistryXML(p string) bool {
	return strings.EqualFold(path.Clean(p), "Machine/Preferences/Registry/Registry.xml")
}

// parseGPPRegistry relève les valeurs écrites par les préférences de
// registre, dans l'ordre du fichier.
func parseGPPRegistry(data []byte) ([]model.RegistryValue, error) {
	dec := xml.NewDecoder(strings.NewReader(decodeText(data)))
	dec.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	type frame struct {
		name     string // registry ou collection (autres éléments : "")
		disabled bool
		filtered bool
		props    *xml.StartElement
	}
	// Un ciblage peut suivre les éléments d'une collection : le marquage
	// Filtered est donc calculé en fin de document.
	type pending struct {
		value     model.RegistryValue
		ancestors []*frame
	}
	var (
		stack []*frame
		found []pending
	)
	finish := func() []model.RegistryValue {
		out := make([]model.RegistryValue, 0, len(found))
		for _, p := range found {
			for _, f := range p.ancestors {
				p.value.Filtered = p.value.Filtered || f.filtered
			}
			out = append(out, p.value)
		}
		return out
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return finish(), nil
		}
		if err != nil {
			return finish(), err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			f := &frame{}
			switch strings.ToLower(t.Name.Local) {
			case "registry", "collection":
				f.name = strings.ToLower(t.Name.Local)
				f.disabled = attr(t, "disabled") == "1"
			case "properties":
				if n := len(stack); n > 0 && stack[n-1].name == "registry" {
					c := t.Copy()
					stack[n-1].props = &c
				}
			case "filters":
				// Le ciblage s'applique à l'élément ou à la collection parente.
				for i := len(stack) - 1; i >= 0; i-- {
					if stack[i].name != "" {
						stack[i].filtered = true
						break
					}
				}
			}
			stack = append(stack, f)
		case xml.EndElement:
			if len(stack) == 0 {
				continue
			}
			top := stack[len(stack)-1]
			if top.name == "registry" && top.props != nil {
				disabled := false
				var anc []*frame
				for _, f := range stack {
					disabled = disabled || f.disabled
					if f.name != "" {
						anc = append(anc, f)
					}
				}
				if v, ok := gppRegistryValue(*top.props); ok && !disabled {
					found = append(found, pending{v, anc})
				}
			}
			stack = stack[:len(stack)-1]
		}
	}
}

// gppRegistryValue convertit un élément <Properties> en valeur suivie.
func gppRegistryValue(p xml.StartElement) (model.RegistryValue, bool) {
	action := strings.ToUpper(attr(p, "action"))
	if action == "D" || attr(p, "default") == "1" {
		return model.RegistryValue{}, false
	}
	hive := strings.ToUpper(attr(p, "hive"))
	if hive != "HKEY_LOCAL_MACHINE" && hive != "HKLM" {
		return model.RegistryValue{}, false
	}
	key, name := strings.Trim(attr(p, "key"), `\`), attr(p, "name")
	if key == "" || name == "" || !trackedPolicyKey(key) {
		return model.RegistryValue{}, false
	}
	raw := attr(p, "value")
	v := model.RegistryValue{Key: key + `\` + name, Source: model.RegistrySourceGPP}
	switch strings.ToUpper(attr(p, "type")) {
	case "REG_DWORD":
		n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(raw), "0x"), 16, 32)
		if err != nil {
			return model.RegistryValue{}, false
		}
		v.Type, v.Value = regDWORD, strconv.FormatUint(n, 10)
	case "REG_QWORD":
		n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(raw), "0x"), 16, 64)
		if err != nil {
			return model.RegistryValue{}, false
		}
		v.Type, v.Value = regQWORD, strconv.FormatUint(n, 10)
	case "REG_SZ", "REG_EXPAND_SZ":
		v.Type, v.Value = regSZ, raw
	default:
		return model.RegistryValue{}, false
	}
	return v, true
}

// registryRank ordonne les valeurs d'une GPO dans l'ordre où elles
// l'emportent : les préférences (extension appliquée en dernier), puis le
// modèle de sécurité, puis les modèles d'administration (Registry.pol,
// appliqués en premier).
func registryRank(v model.RegistryValue) int {
	switch v.Source {
	case model.RegistrySourceGPP:
		return 0
	case "":
		return 1
	}
	return 2
}

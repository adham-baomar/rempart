// internal/collector/sysvol/content.go
//
// Lecture du contenu des GPO dans SYSVOL (source smb_gpo_content).
//
// SYSVOL est lisible par tout utilisateur authentifié du domaine : un secret
// déposé dans un fichier de GPO est connu de tout le domaine. On parcourt le
// dossier de chaque GPO (\\<DC>\SysVol\<domaine>\Policies\{GUID}) et on lit
// les fichiers de paramètres connus :
//
//	Machine/Preferences/**/*.xml, User/Preferences/**/*.xml
//	    préférences de stratégie de groupe (GPP) : l'attribut cpassword
//	    contient un mot de passe chiffré en AES-256 avec une clé publiée par
//	    Microsoft ([MS-GPPREF] §2.2.1.1.4), donc déchiffrable par tous
//	    (MS14-025 a retiré la saisie, pas les fichiers existants) ;
//	Machine/Scripts/**, User/Scripts/**
//	    scripts de démarrage, d'arrêt, d'ouverture et de fermeture de session
//	    et leurs paramètres (scripts.ini, psscripts.ini) : identifiants écrits
//	    en clair (voir scripts.go) ;
//	Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf
//	    modèle de sécurité : droits d'utilisateur ([Privilege Rights]) et
//	    groupes restreints ([Group Membership], voir groups.go), options de
//	    sécurité ([Registry Values]) et services ([Service General Setting],
//	    voir secopts.go) ;
//	Machine/Preferences/Groups/Groups.xml
//	    également lu pour les groupes locaux des préférences (groups.go) ;
//	Machine/Preferences/Registry/Registry.xml
//	    préférences de registre, clés suivies seulement (gppregistry.go) ;
//	Machine/Registry.pol
//	    modèles d'administration de la partie ordinateur (et valeurs écrites
//	    par Set-GPRegistryValue), clés de sécurité suivies seulement
//	    (regpol.go).
//
// Le partage NETLOGON du même DC est analysé de la même façon (CollectNetlogon).
//
// Le secret n'est jamais conservé : on garde le fichier, l'élément, le compte
// et le fait que la valeur se déchiffre.
//
// Lecture seule, avec l'identité de la session courante (lecteur natif).
// Limites : MaxContentFiles fichiers lus et MaxFileSize octets par fichier.
package sysvol

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/adham-baomar/rempart/internal/model"
)

// Limites de lecture du contenu, par GPO.
const (
	MaxContentFiles = 500
	MaxFileSize     = 4 << 20
)

// CollectContent lit le contenu des fichiers de chaque GPO et le range dans
// gpos[i].Content. Une GPO illisible reçoit Content.Error sans interrompre
// les autres. ok vaut faux si aucune GPO n'a pu être lue.
func CollectContent(ctx context.Context, r Reader, dc string, gpos []model.GPO) (ok bool, warnings []string, err error) {
	if r == nil {
		return false, nil, ErrUnsupported
	}
	read, failed := 0, 0
	for i := range gpos {
		if err := ctx.Err(); err != nil {
			return false, warnings, err
		}
		g := &gpos[i]
		if g.FileSysPath == "" {
			continue
		}
		unc, err := UNCPath(g.FileSysPath, dc)
		if err != nil {
			g.Content = &model.GPOContent{Error: err.Error()}
			warnings = append(warnings, fmt.Sprintf("GPO %s : %v", gpoName(g), err))
			failed++
			continue
		}
		fsys, err := r.Open(unc)
		if err != nil {
			if errors.Is(err, ErrUnsupported) {
				return false, warnings, err
			}
			g.Content = &model.GPOContent{Error: err.Error()}
			warnings = append(warnings, fmt.Sprintf("GPO %s : contenu SYSVOL illisible : %v", gpoName(g), err))
			failed++
			continue
		}
		c, err := readContent(ctx, fsys)
		if err != nil {
			return false, warnings, err // annulation
		}
		g.Content = c
		if c.Truncated {
			warnings = append(warnings, fmt.Sprintf("GPO %s : contenu SYSVOL lu partiellement (limite de %d fichiers ou de %d Mio par fichier)", gpoName(g), MaxContentFiles, MaxFileSize>>20))
		}
		if c.Error != "" {
			warnings = append(warnings, fmt.Sprintf("GPO %s : %s", gpoName(g), c.Error))
		}
		read++
	}
	if read == 0 && failed > 0 {
		return false, warnings, fmt.Errorf("aucun dossier de GPO lisible dans SYSVOL (%d échec(s))", failed)
	}
	return read > 0, warnings, nil
}

// fileKind classe un fichier de GPO d'après son chemin (insensible à la casse,
// comme le système de fichiers de SYSVOL). part vaut machine ou user.
func fileKind(p string) (kind, part string) {
	l := strings.ToLower(p)
	switch {
	case strings.HasPrefix(l, "machine/"):
		part = "machine"
	case strings.HasPrefix(l, "user/"):
		part = "user"
	default:
		return "", ""
	}
	rest := l[len(part)+1:]
	switch {
	case part == "machine" && rest == "microsoft/windows nt/secedit/gpttmpl.inf":
		return "secedit", part
	case part == "machine" && rest == "microsoft/windows nt/audit/audit.csv":
		return "audit", part
	case part == "machine" && rest == "registry.pol":
		return "regpol", part
	case strings.HasPrefix(rest, "preferences/") && strings.HasSuffix(rest, ".xml"):
		return "gpp", part
	case strings.HasPrefix(rest, "scripts/") && isScript(rest):
		return "script", part
	}
	return "", part
}

// readContent parcourt l'arbre d'une GPO et analyse les fichiers connus.
// Seule l'annulation du contexte renvoie une erreur.
func readContent(ctx context.Context, fsys fs.FS) (*model.GPOContent, error) {
	out := &model.GPOContent{}
	walked := 0
	errStop := errors.New("stop")
	var problems []string
	werr := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if p == "." {
			return err
		}
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		walked++
		if walked > MaxWalk {
			out.Truncated = true
			return errStop
		}
		if d.IsDir() {
			return nil
		}
		kind, part := fileKind(p)
		if kind == "" {
			return nil
		}
		if out.Files >= MaxContentFiles {
			out.Truncated = true
			return errStop
		}
		data, err := readLimited(fsys, p)
		if errors.Is(err, errTooLarge) {
			out.Truncated = true
			return nil
		}
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s : %v", p, err))
			return nil
		}
		out.Files++
		switch kind {
		case "gpp":
			pw, gppErr := parseGPP(data, path.Clean(p), part)
			if gppErr != nil {
				problems = append(problems, fmt.Sprintf("%s : XML illisible : %v", p, gppErr))
			}
			out.Passwords = append(out.Passwords, pw...)
			if isGroupsXML(p) {
				lg, err := parseLocalGroups(data, path.Clean(p))
				if err != nil && gppErr == nil { // même fichier : une seule erreur
					problems = append(problems, fmt.Sprintf("%s : XML illisible : %v", p, err))
				}
				out.LocalGroups = append(out.LocalGroups, lg...)
			}
			if isRegistryXML(p) {
				vals, err := parseGPPRegistry(data)
				if err != nil && gppErr == nil {
					problems = append(problems, fmt.Sprintf("%s : XML illisible : %v", p, err))
				}
				// Dans un fichier, le dernier élément l'emporte : ordre inversé.
				slices.Reverse(vals)
				out.RegistryValues = append(out.RegistryValues, vals...)
			}
		case "secedit":
			out.SecurityTemplate = true
			text := decodeText(data)
			out.UserRights = parsePrivilegeRights(text)
			out.RestrictedGroups = parseGroupMembership(text)
			out.RegistryValues = append(out.RegistryValues, parseRegistryValues(text)...)
			out.Services = parseServices(text)
			out.KerberosPolicy = parseKerberosPolicy(text)
			out.LegacyAudit = parseEventAudit(text)
		case "audit":
			out.AuditFile = true
			out.AuditPolicy = parseAuditCSV(decodeText(data))
		case "regpol":
			vals, err := parseRegistryPol(data)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s : %v", p, err))
			}
			out.PolicyFile = true
			out.RegistryValues = append(out.RegistryValues, vals...)
		case "script":
			out.Scripts++
			out.Secrets = append(out.Secrets, scanScript(decodeText(data), path.Clean(p))...)
		}
		return nil
	})
	if werr != nil && !errors.Is(werr, errStop) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		problems = append(problems, "parcours interrompu : "+werr.Error())
	}
	// La valeur qui l'emporte en premier (voir registryRank).
	slices.SortStableFunc(out.RegistryValues, func(a, b model.RegistryValue) int { return registryRank(a) - registryRank(b) })
	if len(problems) > 0 {
		const max = 3
		msg := strings.Join(problems[:min(len(problems), max)], " ; ")
		if len(problems) > max {
			msg += fmt.Sprintf(" (et %d autre(s))", len(problems)-max)
		}
		out.Error = msg
	}
	return out, nil
}

var errTooLarge = errors.New("fichier trop volumineux")

func readLimited(fsys fs.FS, p string) ([]byte, error) {
	f, err := fsys.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxFileSize {
		return nil, errTooLarge
	}
	return data, nil
}

// decodeText convertit un fichier texte Windows en UTF-8 : UTF-8 avec ou sans
// BOM, UTF-16 petit ou gros boutiste (avec BOM, ou sans BOM s'il commence par
// un caractère ASCII), sinon Windows-1252 approché par Latin-1.
func decodeText(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}):
		return string(b[3:])
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE}):
		return utf16String(b[2:], binary.LittleEndian)
	case bytes.HasPrefix(b, []byte{0xFE, 0xFF}):
		return utf16String(b[2:], binary.BigEndian)
	case len(b) >= 4 && b[0] != 0 && b[1] == 0 && b[2] != 0 && b[3] == 0:
		return utf16String(b, binary.LittleEndian)
	case len(b) >= 4 && b[0] == 0 && b[1] != 0 && b[2] == 0 && b[3] != 0:
		return utf16String(b, binary.BigEndian)
	case utf8.Valid(b):
		return string(b)
	}
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

func utf16String(b []byte, order binary.ByteOrder) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = order.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// userAttrs : attributs qui désignent le compte dont le mot de passe est
// stocké, selon le type de préférence (Groups : userName ; Services :
// accountName ; ScheduledTasks : runAs ; DataSources, Drives, Printers :
// username).
var userAttrs = []string{"username", "accountname", "runas"}

// parseGPP relève les éléments qui portent un cpassword non vide.
func parseGPP(data []byte, file, part string) ([]model.GPPPassword, error) {
	text := decodeText(data)
	if !strings.Contains(strings.ToLower(text), "cpassword") {
		return nil, nil
	}
	dec := xml.NewDecoder(strings.NewReader(text))
	// Le texte est déjà en UTF-8 : la déclaration d'encodage est ignorée.
	dec.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	var (
		stack []xml.StartElement
		out   []model.GPPPassword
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
			stack = append(stack, t.Copy())
			cpw := attr(t, "cpassword")
			if cpw == "" {
				continue
			}
			item := t
			if strings.EqualFold(t.Name.Local, "Properties") && len(stack) >= 2 {
				item = stack[len(stack)-2]
			}
			pw := model.GPPPassword{
				File: file, Part: part, Kind: stack[0].Name.Local, Element: item.Name.Local,
				Item: attr(item, "name"), Action: attr(t, "action"), Changed: attr(item, "changed"),
				Disabled:    attr(item, "disabled") == "1",
				Decryptable: decryptable(cpw),
			}
			for _, a := range userAttrs {
				if v := attr(t, a); v != "" {
					pw.UserName = v
					break
				}
			}
			out = append(out, pw)
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
}

func attr(e xml.StartElement, name string) string {
	for _, a := range e.Attr {
		if strings.EqualFold(a.Name.Local, name) {
			return strings.TrimSpace(a.Value)
		}
	}
	return ""
}

// gppKey est la clé AES-256 publiée dans [MS-GPPREF] §2.2.1.1.4.
var gppKey, _ = hex.DecodeString("4e9906e8fcb66cc9faf49310620ffee8f496e806cc057990209b09a433b66c1b")

// decryptGPP déchiffre un cpassword (base64 sans remplissage, AES-256-CBC,
// vecteur nul, remplissage PKCS#7, texte UTF-16LE). Utilisé seulement pour
// vérifier la valeur, et par les tests : le résultat n'est jamais conservé.
func decryptGPP(cpw string) (string, error) {
	s := strings.TrimSpace(cpw)
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	ct, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", fmt.Errorf("base64 : %w", err)
	}
	if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return "", errors.New("longueur incompatible avec AES")
	}
	block, err := aes.NewCipher(gppKey)
	if err != nil {
		return "", err
	}
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, make([]byte, aes.BlockSize)).CryptBlocks(pt, ct)
	defer clear(pt)
	n := int(pt[len(pt)-1])
	if n == 0 || n > aes.BlockSize || n > len(pt) {
		return "", errors.New("remplissage invalide")
	}
	for _, c := range pt[len(pt)-n:] {
		if int(c) != n {
			return "", errors.New("remplissage invalide")
		}
	}
	pt = pt[:len(pt)-n]
	if len(pt)%2 != 0 {
		return "", errors.New("texte UTF-16 tronqué")
	}
	return utf16String(pt, binary.LittleEndian), nil
}

func decryptable(cpw string) bool {
	_, err := decryptGPP(cpw)
	return err == nil
}

// NetlogonPath renvoie le chemin UNC du partage NETLOGON du DC (ou du domaine).
func NetlogonPath(dc, domain string) string {
	host := dc
	if host == "" {
		host = domain
	}
	return `\\` + host + `\NETLOGON`
}

// CollectNetlogon analyse les scripts du partage NETLOGON. Une erreur de
// lecture est rangée dans ScriptShare.Error ; seule l'annulation renvoie err.
func CollectNetlogon(ctx context.Context, r Reader, dc, domain string) (*model.ScriptShare, error) {
	if r == nil {
		return nil, ErrUnsupported
	}
	unc := NetlogonPath(dc, domain)
	out := &model.ScriptShare{Path: unc}
	if dc == "" && domain == "" {
		out.Error = "ni DC ni domaine connus"
		return out, nil
	}
	fsys, err := r.Open(unc)
	if err != nil {
		out.Error = err.Error()
		return out, nil
	}
	walked := 0
	errStop := errors.New("stop")
	var problems []string
	werr := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if p == "." {
			return err
		}
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		walked++
		if walked > MaxWalk {
			out.Truncated = true
			return errStop
		}
		if d.IsDir() || !isScript(p) {
			return nil
		}
		if out.Scripts >= MaxContentFiles {
			out.Truncated = true
			return errStop
		}
		data, err := readLimited(fsys, p)
		if errors.Is(err, errTooLarge) {
			out.Truncated = true
			return nil
		}
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s : %v", p, err))
			return nil
		}
		out.Scripts++
		out.Secrets = append(out.Secrets, scanScript(decodeText(data), path.Clean(p))...)
		return nil
	})
	if werr != nil && !errors.Is(werr, errStop) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		problems = append(problems, "parcours interrompu : "+werr.Error())
	}
	if len(problems) > 0 {
		out.Error = strings.Join(problems[:min(len(problems), 3)], " ; ")
	}
	return out, nil
}

// parsePrivilegeRights lit la section [Privilege Rights] d'un modèle de
// sécurité (format INF de secedit) : « SeDebugPrivilege = *S-1-5-32-544,DOM\x ».
// Les commentaires (« ; ») et les lignes mal formées sont ignorés.
func parsePrivilegeRights(text string) []model.UserRight {
	var out []model.UserRight
	in := false
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			in = strings.EqualFold(strings.TrimSpace(line[1:len(line)-1]), "Privilege Rights")
			continue
		}
		if !in {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		name = strings.TrimSpace(name)
		if !ok || name == "" || strings.ContainsAny(name, " \t") {
			continue
		}
		ur := model.UserRight{Right: name, Trustees: []string{}}
		for _, t := range strings.Split(value, ",") {
			if t = strings.Trim(strings.TrimSpace(t), `"`); t != "" {
				ur.Trustees = append(ur.Trustees, t)
			}
		}
		out = append(out, ur)
	}
	return out
}

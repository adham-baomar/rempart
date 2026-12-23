// internal/collector/sysvol/sysvol.go
//
// Lecture des permissions des dossiers de GPO dans SYSVOL (source smb_sysvol).
//
// Chaque GPO a un dossier \\<domaine>\SysVol\<domaine>\Policies\{GUID} qui
// contient ses paramètres (scripts, tâches planifiées, Registry.pol…). Le
// droit d'y écrire permet de modifier la GPO sans aucun droit sur l'objet
// groupPolicyContainer de l'annuaire. On lit :
//   - le descripteur du dossier racine de chaque GPO ;
//   - les fichiers et sous-dossiers dont la DACL ne se résume pas à l'héritage
//     (ACE explicites ou héritage coupé), dans la limite de MaxWalk entrées.
//
// Le chemin est réécrit vers le DC interrogé en LDAP (\\dc01.corp\SysVol\…)
// pour lire une seule réplique, cohérente avec la collecte LDAP.
//
// La lecture se fait en lecture seule (lecture du contrôle d'accès, pas
// d'ouverture en écriture). Le lecteur concret dépend du système : sous
// Windows, GetNamedSecurityInfo avec l'identité de la session courante ;
// ailleurs, la collecte n'est pas prise en charge (ErrUnsupported).
package sysvol

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// MaxWalk borne le nombre d'entrées parcourues par GPO ; MaxEntries le nombre
// d'entrées aux permissions propres conservées.
const (
	MaxWalk    = 2000
	MaxEntries = 100
)

// ErrUnsupported : lecture de SYSVOL impossible sur ce système.
var ErrUnsupported = errors.New("lecture de SYSVOL non prise en charge sur ce système (Windows requis)")

// Reader lit un arbre de fichiers et le descripteur de sécurité de ses entrées.
// Les chemins sont relatifs à la racine du FS (séparateur « / »).
type Reader interface {
	// Open renvoie le système de fichiers enraciné sur le chemin UNC donné.
	Open(unc string) (fs.FS, error)
	// SecurityDescriptor renvoie le descripteur auto-relatif (OWNER|GROUP|DACL)
	// de l'entrée rel du chemin UNC unc ("." pour la racine).
	SecurityDescriptor(unc, rel string) ([]byte, error)
}

// UNCPath réécrit le chemin gPCFileSysPath vers le serveur dc.
// « \\corp.local\SysVol\corp.local\Policies\{G} » -> « \\dc01.corp.local\SysVol\corp.local\Policies\{G} ».
func UNCPath(fileSysPath, dc string) (string, error) {
	p := strings.TrimSpace(fileSysPath)
	if !strings.HasPrefix(p, `\\`) {
		return "", fmt.Errorf("gPCFileSysPath n'est pas un chemin UNC : %q", fileSysPath)
	}
	rest := p[2:]
	i := strings.IndexByte(rest, '\\')
	if i <= 0 || i == len(rest)-1 {
		return "", fmt.Errorf("gPCFileSysPath incomplet : %q", fileSysPath)
	}
	if strings.Contains(rest[i:], `\..`) {
		return "", fmt.Errorf("gPCFileSysPath suspect (remontée de dossier) : %q", fileSysPath)
	}
	if dc == "" {
		return p, nil
	}
	return `\\` + dc + rest[i:], nil
}

// Collect lit les permissions SYSVOL de chaque GPO et les range dans
// gpos[i].Sysvol. Une GPO illisible reçoit Sysvol.Error sans interrompre les
// autres. ok vaut faux si aucune GPO n'a pu être lue (partage inaccessible).
func Collect(ctx context.Context, r Reader, dc string, gpos []model.GPO) (ok bool, warnings []string, err error) {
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
			g.Sysvol = &model.SysvolACL{Path: g.FileSysPath, Error: err.Error()}
			warnings = append(warnings, fmt.Sprintf("GPO %s : %v", gpoName(g), err))
			failed++
			continue
		}
		acl, err := collectOne(ctx, r, unc)
		if err != nil {
			if errors.Is(err, ErrUnsupported) {
				return false, warnings, err
			}
			if ctx.Err() != nil {
				return false, warnings, ctx.Err()
			}
			g.Sysvol = &model.SysvolACL{Path: unc, Error: err.Error()}
			warnings = append(warnings, fmt.Sprintf("GPO %s : SYSVOL illisible : %v", gpoName(g), err))
			failed++
			continue
		}
		g.Sysvol = acl
		if acl.Truncated {
			warnings = append(warnings, fmt.Sprintf("GPO %s : SYSVOL parcouru partiellement (%d entrées)", gpoName(g), MaxWalk))
		}
		read++
	}
	if read == 0 && failed > 0 {
		return false, warnings, fmt.Errorf("aucun dossier de GPO lisible dans SYSVOL (%d échec(s))", failed)
	}
	return read > 0, warnings, nil
}

func collectOne(ctx context.Context, r Reader, unc string) (*model.SysvolACL, error) {
	root, err := r.SecurityDescriptor(unc, ".")
	if err != nil {
		return nil, err
	}
	out := &model.SysvolACL{Path: unc, SecurityDescriptor: root}
	fsys, err := r.Open(unc)
	if err != nil {
		// Le dossier racine est lu : on garde son ACL, sans le détail.
		out.Error = "parcours impossible : " + err.Error()
		return out, nil
	}
	walked := 0
	errStop := errors.New("stop")
	werr := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if p == "." {
			return err
		}
		if err != nil {
			// Entrée illisible : on continue avec les autres.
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
		sd, err := r.SecurityDescriptor(unc, p)
		if err != nil || !ownPermissions(sd) {
			return nil
		}
		if len(out.Entries) < MaxEntries {
			out.Entries = append(out.Entries, model.SysvolEntry{Path: path.Clean(p), Dir: d.IsDir(), SecurityDescriptor: sd})
		} else {
			out.Truncated = true
		}
		return nil
	})
	if werr != nil && !errors.Is(werr, errStop) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		out.Error = "parcours interrompu : " + werr.Error()
	}
	return out, nil
}

// ownPermissions indique si la DACL contient une ACE explicite ou coupe
// l'héritage. Un descripteur illisible est conservé, pour analyse.
func ownPermissions(sd []byte) bool {
	desc, err := winsec.ParseSecurityDescriptor(sd)
	if err != nil {
		return true
	}
	if desc.Control&winsec.SEDACLProtected != 0 || desc.DACL == nil {
		return true
	}
	for _, a := range desc.DACL.ACEs {
		if a.Flags&winsec.ACEFlagInherited == 0 {
			return true
		}
	}
	return false
}

func gpoName(g *model.GPO) string {
	if g.DisplayName != "" {
		return g.DisplayName
	}
	return g.Name
}

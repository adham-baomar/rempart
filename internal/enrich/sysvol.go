// internal/enrich/sysvol.go
//
// Droits sur les dossiers de GPO dans SYSVOL (source smb_sysvol). Pouvoir
// écrire dans le dossier d'une GPO, ou en réécrire la DACL, revient à modifier
// la GPO : les arêtes produites visent donc le même nœud GPO que les droits
// sur l'objet groupPolicyContainer.
//
// Droits retenus (préfixe « SYSVOL: » dans les chemins) :
//
//	FullControl   contrôle total (FILE_ALL_ACCESS)
//	WriteDacl     modification de la DACL (WRITE_DAC)
//	WriteOwner    prise de possession (WRITE_OWNER)
//	Owner         propriétaire (WRITE_DAC implicite)
//	Write         création de fichier ou de sous-dossier (dossier), écriture
//	              ou ajout de données (fichier)
//
// Les ACE à droits génériques sont ramenées aux droits fichiers avant
// l'évaluation (le décodeur winsec applique sinon le mappage d'annuaire).
package enrich

import (
	"fmt"
	"sort"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// Droits fichiers ([MS-DTYP] 2.4.3, winnt.h).
const (
	fileWriteData      winsec.AccessMask = 0x0002 // FILE_ADD_FILE sur un dossier
	fileAppendData     winsec.AccessMask = 0x0004 // FILE_ADD_SUBDIRECTORY sur un dossier
	fileAllAccess      winsec.AccessMask = 0x001F01FF
	fileGenericRead    winsec.AccessMask = 0x00120089
	fileGenericWrite   winsec.AccessMask = 0x00120116
	fileGenericExecute winsec.AccessMask = 0x001200A0
	genericBits                          = winsec.RightGenericAll | winsec.RightGenericRead | winsec.RightGenericWrite | winsec.RightGenericExecute
	sysvolRightPrefix                    = "SYSVOL:"
	sysvolFullControl                    = sysvolRightPrefix + "FullControl"
	sysvolWriteDACL                      = sysvolRightPrefix + "WriteDacl"
	sysvolWriteOwner                     = sysvolRightPrefix + "WriteOwner"
	sysvolOwner                          = sysvolRightPrefix + "Owner"
	sysvolWrite                          = sysvolRightPrefix + "Write"
)

// fileMask remplace les droits génériques d'un masque par les droits fichiers.
func fileMask(m winsec.AccessMask) winsec.AccessMask {
	out := m &^ genericBits
	if m&winsec.RightGenericAll != 0 {
		out |= fileAllAccess
	}
	if m&winsec.RightGenericRead != 0 {
		out |= fileGenericRead
	}
	if m&winsec.RightGenericWrite != 0 {
		out |= fileGenericWrite
	}
	if m&winsec.RightGenericExecute != 0 {
		out |= fileGenericExecute
	}
	return out
}

// sysvolEdges calcule les droits abusables sur le dossier SYSVOL d'une GPO
// (racine et entrées aux permissions propres), regroupés par trustee.
func (d *Directory) sysvolEdges(gpo *Principal, acl *model.SysvolACL) ([]ControlEdge, bool, []string) {
	if acl == nil || len(acl.SecurityDescriptor) == 0 {
		return nil, false, nil
	}
	byTrustee := map[string][]string{}
	principals := map[string]*Principal{}
	var warnings []string
	add := func(sd []byte, where string) {
		rights, err := d.fileControls(sd)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("GPO %s, SYSVOL %s : %v", gpo.Name, where, err))
			return
		}
		for _, tr := range rights {
			sid := tr.p.SID
			principals[sid] = tr.p
			for _, r := range tr.rights {
				if where != "." {
					r += " (" + where + ")"
				}
				if !contains(byTrustee[sid], r) {
					byTrustee[sid] = append(byTrustee[sid], r)
				}
			}
		}
	}
	add(acl.SecurityDescriptor, ".")
	for _, e := range acl.Entries {
		add(e.SecurityDescriptor, e.Path)
	}

	keys := make([]string, 0, len(byTrustee))
	for k := range byTrustee {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []ControlEdge
	for _, k := range keys {
		out = append(out, ControlEdge{Trustee: principals[k], Target: gpo, Rights: byTrustee[k]})
	}
	return out, true, warnings
}

type trusteeRights struct {
	p      *Principal
	rights []string
}

// fileControls renvoie les droits abusables des trustees non privilégiés sur
// un fichier ou un dossier (le même masque vaut pour l'ajout dans un dossier et
// l'écriture dans un fichier).
func (d *Directory) fileControls(raw []byte) ([]trusteeRights, error) {
	desc, err := winsec.ParseSecurityDescriptor(raw)
	if err != nil {
		return nil, fmt.Errorf("descripteur illisible : %w", err)
	}
	if desc.DACL != nil {
		for i := range desc.DACL.ACEs {
			desc.DACL.ACEs[i].Mask = fileMask(desc.DACL.ACEs[i].Mask)
		}
	}
	candidates := map[string]winsec.SID{}
	if desc.HasUnprotectiveDACL() {
		candidates[sidEveryone.String()] = sidEveryone
	} else {
		for _, a := range desc.DACL.ACEs {
			if a.Type.IsAllow() && !a.Type.IsCallback() && a.AppliesToObject() && !isPlaceholder(a.SID) {
				candidates[a.SID.String()] = a.SID
			}
		}
	}
	if desc.Owner != nil && !isPlaceholder(*desc.Owner) {
		candidates[desc.Owner.String()] = *desc.Owner
	}

	keys := make([]string, 0, len(candidates))
	for k := range candidates {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []trusteeRights
	for _, k := range keys {
		sid := candidates[k]
		trustee := d.Lookup(sid)
		if trustee.Privileged || forestTier0(sid) {
			continue
		}
		tok := d.Token(sid)
		holds := func(s winsec.SID) bool { return tok[s.String()] }
		has := func(m winsec.AccessMask) bool {
			ok, _ := desc.Evaluate(m, winsec.GUID{}, holds)
			return ok
		}
		var rights []string
		if desc.Owner != nil && desc.Owner.Equal(sid) {
			rights = append(rights, sysvolOwner)
		}
		switch {
		case has(fileAllAccess):
			rights = append(rights, sysvolFullControl)
		default:
			if has(winsec.RightWriteDACL) && !contains(rights, sysvolOwner) {
				rights = append(rights, sysvolWriteDACL)
			}
			if has(winsec.RightWriteOwner) {
				rights = append(rights, sysvolWriteOwner)
			}
			if has(fileWriteData) || has(fileAppendData) {
				rights = append(rights, sysvolWrite)
			}
		}
		if len(rights) > 0 {
			out = append(out, trusteeRights{p: trustee, rights: rights})
		}
	}
	return out, nil
}

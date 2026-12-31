// internal/app/drift.go
//
// Dérive du Tier 0 entre deux snapshots, avec vérification facultative de la
// signature de la référence.
package app

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/adham-baomar/rempart/internal/drift"
	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/evidence"
	"github.com/adham-baomar/rempart/internal/model"
)

// DriftRequest décrit une comparaison.
type DriftRequest struct {
	Reference, Current string
	// Domain : domaine à comparer dans une collecte de forêt.
	Domain string
	// Signers : clé publique ou liste allowed_signers qui doit avoir signé la
	// référence (facultatif).
	Signers string
	Options enrich.Options
}

// Drift compare les deux snapshots lus par opener, qui ne doit encore avoir lu
// aucun fichier.
func Drift(opener *Opener, req DriftRequest) (*drift.Report, error) {
	signers, err := driftSigners(req.Signers)
	if err != nil {
		return nil, err
	}
	var snaps [2]*model.Snapshot
	var opts [2]enrich.Options
	var signedBy, signedSHA256 string
	for i, path := range []string{req.Reference, req.Current} {
		path, err := opener.Resolve(path)
		if err != nil {
			return nil, err
		}
		if i == 0 && signers != nil {
			signer, digests, err := VerifyFile(path, signers)
			if err != nil {
				return nil, fmt.Errorf("référence %s non vérifiée : %w", path, err)
			}
			signedBy, signedSHA256 = signer.Name, digests.SHA256
			if signedBy == "" {
				signedBy = "la clé de " + filepath.Base(req.Signers)
			}
		}
		in, err := opener.Open(path)
		if err != nil {
			return nil, err
		}
		if snaps[i], err = in.Select(req.Domain); err != nil {
			return nil, Invalid("%s : %v", path, err)
		}
		opts[i] = req.Options
		if in.Forest != nil {
			opts[i].Forest = enrich.NewForestContext(in.Forest)
		}
	}
	rep, err := drift.Compare(snaps[0], snaps[1], drift.Options{Reference: opts[0], Current: opts[1]})
	if errors.Is(err, drift.ErrDomainMismatch) {
		return nil, &InputError{Err: err}
	}
	if err != nil {
		return nil, err
	}
	read := opener.Read
	rep.Reference.File, rep.Reference.SHA256 = read[0].Name, read[0].SHA256
	rep.Current.File, rep.Current.SHA256 = read[1].Name, read[1].SHA256
	if signers != nil {
		// Le fichier lu doit être celui dont la signature a été vérifiée.
		if read[0].SHA256 != signedSHA256 {
			return nil, errors.New("la référence a changé pendant la lecture")
		}
		rep.Reference.SignedBy = signedBy
	}
	if read[0].SHA256 == read[1].SHA256 {
		rep.Warnings = append(rep.Warnings, "les deux fichiers sont identiques : le snapshot est comparé à lui-même")
	}
	return rep, nil
}

// driftSigners : nil sans signataires demandés.
func driftSigners(path string) ([]evidence.Signer, error) {
	if path == "" {
		return nil, nil
	}
	return LoadSigners(path, "de la référence")
}

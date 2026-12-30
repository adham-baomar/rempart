// internal/cli/patchtable.go
//
// Option --patch-table : remplace la table intégrée des correctifs des DC par
// un fichier signé (« rempart sign »). Une table non signée est refusée : elle
// décide à elle seule du verdict de la règle.
package cli

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/evidence"
	"github.com/adham-baomar/rempart/internal/report"
)

// maxPatchTableSize borne la taille d'une table de correctifs.
const maxPatchTableSize = 4 << 20

type patchFlags struct{ table, signers string }

func (f *patchFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.table, "patch-table", "", "table signée des correctifs des DC (CVE → révision minimale), à la place de la table intégrée")
	cmd.Flags().StringVar(&f.signers, "patch-signers", "", "clé publique (.pub) ou liste allowed_signers qui vérifie <patch-table>.sig")
}

// load renvoie nil, nil, nil sans --patch-table. La signature porte sur les
// octets mêmes qui sont ensuite lus.
func (f *patchFlags) load() (*enrich.PatchTable, *report.PatchSource, error) {
	switch {
	case f.table == "" && f.signers == "":
		return nil, nil, nil
	case f.table == "" || f.signers == "":
		return nil, nil, newUsageError("--patch-table et --patch-signers s'emploient ensemble")
	}
	keys, err := readLimited(f.signers, 1<<20)
	if err != nil {
		return nil, nil, newUsageError("signataires de la table : %v", err)
	}
	signers, err := evidence.ParseSigners(keys)
	if err != nil {
		return nil, nil, newUsageError("signataires de la table : %v", err)
	}
	data, err := readLimited(f.table, maxPatchTableSize)
	if err != nil {
		return nil, nil, newUsageError("table des correctifs : %v", err)
	}
	sig, err := readLimited(f.table+sigSuffix, evidence.MaxSignatureSize)
	if err != nil {
		return nil, nil, newUsageError("signature de la table des correctifs (signer avec « rempart sign ») : %v", err)
	}
	digests, err := evidence.Hash(bytes.NewReader(data))
	if err != nil {
		return nil, nil, err
	}
	signer, err := evidence.Verify(sig, digests, signers)
	if err != nil {
		return nil, nil, newUsageError("%s : signature refusée : %v", f.table, err)
	}
	table, err := enrich.ParsePatchTable(data)
	if err != nil {
		return nil, nil, newUsageError("%s : %v", f.table, err)
	}
	return table, &report.PatchSource{
		Date:     table.Date,
		SHA256:   fmt.Sprintf("%x", sha256.Sum256(data)),
		SignedBy: signer.Name,
		Key:      ssh.FingerprintSHA256(signer.Key),
	}, nil
}

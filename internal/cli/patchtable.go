// internal/cli/patchtable.go
//
// Option --patch-table : remplace la table intégrée des correctifs des DC par
// un fichier signé (« rempart sign »). Une table non signée est refusée : elle
// décide à elle seule du verdict de la règle.
package cli

import (
	"github.com/spf13/cobra"

	svc "github.com/adham-baomar/rempart/internal/app"
	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/report"
)

type patchFlags struct{ table, signers string }

func (f *patchFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.table, "patch-table", "", "table signée des correctifs des DC (CVE → révision minimale), à la place de la table intégrée")
	cmd.Flags().StringVar(&f.signers, "patch-signers", "", "clé publique (.pub) ou liste allowed_signers qui vérifie <patch-table>.sig")
}

// load renvoie nil, nil, nil sans --patch-table.
func (f *patchFlags) load() (*enrich.PatchTable, *report.PatchSource, error) {
	return svc.LoadPatchTable(f.table, f.signers)
}

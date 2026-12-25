// internal/cli/version.go
//
// Commande « rempart version ». Les valeurs sont injectées au build par
// GoReleaser (-ldflags "-X ...") ; à défaut, on lit les métadonnées que la
// chaîne Go embarque d'elle-même (go install, go build depuis un dépôt git).
package cli

import (
	"encoding/json"
	"fmt"
	"runtime"
	"runtime/debug"

	"github.com/spf13/cobra"

	"github.com/adham-baomar/rempart/internal/rules"
)

// Renseignées par :
//
//	go build -ldflags "-X github.com/adham-baomar/rempart/internal/cli.version=v0.1.0 \
//	  -X github.com/adham-baomar/rempart/internal/cli.commit=$(git rev-parse HEAD) \
//	  -X github.com/adham-baomar/rempart/internal/cli.date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
var (
	version = ""
	commit  = ""
	date    = ""
)

// BuildInfo décrit le binaire. Elle est aussi recopiée dans chaque export JSON
// pour que le mode diff sache quelle version a produit un audit.
type BuildInfo struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	Date      string `json:"date"`
	GoVersion string `json:"go_version"`
	Platform  string `json:"platform"`
	Modified  bool   `json:"modified,omitempty"`
	// CatalogueSHA256 : empreinte des règles intégrées, à comparer à celle
	// d'un rapport. Renseignée par « version » seulement.
	CatalogueSHA256 string `json:"catalogue_sha256,omitempty"`
}

// CurrentBuildInfo combine les valeurs injectées et les métadonnées Go.
func CurrentBuildInfo() BuildInfo {
	bi := BuildInfo{
		Version:   version,
		Commit:    commit,
		Date:      date,
		GoVersion: runtime.Version(),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		if bi.Version == "" && info.Main.Version != "" && info.Main.Version != "(devel)" {
			bi.Version = info.Main.Version
		}
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				if bi.Commit == "" {
					bi.Commit = s.Value
				}
			case "vcs.time":
				if bi.Date == "" {
					bi.Date = s.Value
				}
			case "vcs.modified":
				bi.Modified = s.Value == "true"
			}
		}
	}
	if bi.Version == "" {
		bi.Version = "dev"
	}
	return bi
}

func newVersionCommand(a *app) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "version",
		Short: "Affiche la version de rempart",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			bi := CurrentBuildInfo()
			loaded, err := rules.Load(nil)
			if err != nil {
				return err
			}
			bi.CatalogueSHA256 = rules.Fingerprint(loaded)
			if asJSON {
				enc := json.NewEncoder(a.stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(bi)
			}
			commit := bi.Commit
			if len(commit) > 12 {
				commit = commit[:12]
			}
			if commit == "" {
				commit = "inconnu"
			}
			if bi.Modified {
				commit += " (modifié)"
			}
			_, err = fmt.Fprintf(a.stdout, "rempart %s\n  commit : %s\n  date   : %s\n  go     : %s (%s)\n  règles : %d (SHA-256 %s)\n",
				bi.Version, commit, orUnknown(bi.Date), bi.GoVersion, bi.Platform, len(loaded), bi.CatalogueSHA256)
			return err
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "sortie au format JSON")
	return cmd
}

func orUnknown(s string) string {
	if s == "" {
		return "inconnue"
	}
	return s
}

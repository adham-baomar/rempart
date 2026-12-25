// internal/cli/timestamp.go
//
// « rempart timestamp » : horodatage RFC 3161 d'un rapport ou d'un snapshot,
// sans connexion : les demandes et réponses sont des fichiers.
package cli

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/adham-baomar/rempart/internal/tsa"
)

// maxToken borne la lecture d'une réponse d'horodatage et du fichier de racines.
const maxToken = 1 << 20

func newTimestampCommand(_ *app) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "timestamp",
		Short: "Horodate un fichier (RFC 3161) et vérifie le jeton, hors ligne",
		Args:  cobra.NoArgs,
	}
	var out string
	request := &cobra.Command{
		Use:     "request <fichier>",
		Short:   "Écrit la demande (.tsq) à transmettre à l'autorité de temps",
		Example: `  rempart timestamp request rapport.json`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			f, err := os.Open(args[0])
			if err != nil {
				return err
			}
			defer func() { _ = f.Close() }()
			der, err := tsa.Request(f)
			if err != nil {
				return err
			}
			if out == "" {
				out = args[0] + ".tsq"
			}
			if err := os.WriteFile(out, der, 0o600); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Demande d'horodatage : %s\nElle ne contient que l'empreinte SHA-256 du fichier.\n", out)
			return nil
		},
	}
	request.Flags().StringVarP(&out, "output", "o", "", "demande à écrire (défaut : <fichier>.tsq)")

	var token, ca string
	verify := &cobra.Command{
		Use:     "verify <fichier>",
		Short:   "Vérifie qu'un jeton atteste ce fichier à une date donnée",
		Example: `  rempart timestamp verify rapport.json --token rapport.json.tsr --ca autorite.pem`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if token == "" || ca == "" {
				return newUsageError("indiquer --token <réponse.tsr> et --ca <racines.pem>")
			}
			response, err := readLimited(token, maxToken)
			if err != nil {
				return fmt.Errorf("--token : %w", err)
			}
			pem, err := readLimited(ca, maxToken)
			if err != nil {
				return fmt.Errorf("--ca : %w", err)
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(bytes.TrimPrefix(pem, []byte("\xef\xbb\xbf"))) {
				return errors.New("--ca : aucun certificat PEM lisible")
			}
			f, err := os.Open(args[0])
			if err != nil {
				return err
			}
			defer func() { _ = f.Close() }()
			proof, err := tsa.Verify(response, f, roots)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "Horodatage valide : %s existait le %s.\n", args[0], proof.Time.Local().Format("02/01/2006 à 15:04:05 (UTC-07:00)"))
			fmt.Fprintf(w, "Autorité de temps : %s (jeton n° %s)\n", proof.Signer, proof.Serial)
			if proof.Accuracy > 0 {
				fmt.Fprintf(w, "Précision annoncée : %s\n", proof.Accuracy.Round(time.Millisecond))
			}
			fmt.Fprintln(w, "La révocation du certificat de l'autorité n'est pas vérifiée.")
			return nil
		},
	}
	verify.Flags().StringVar(&token, "token", "", "réponse de l'autorité de temps (.tsr)")
	verify.Flags().StringVar(&ca, "ca", "", "certificats racines de confiance (PEM)")
	cmd.AddCommand(request, verify)
	return cmd
}

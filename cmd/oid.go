package cmd

import (
	"mibtool/internal/engine"

	"github.com/spf13/cobra"
)

func newOIDCmd() *cobra.Command {
	var indexPath string

	cmd := &cobra.Command{
		Use:   "oid <decimal_oid>",
		Short: "Find the closest MIB definition for a decimal OID",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return engine.RunOID(indexPath, args[0])
		},
	}

	cmd.Flags().StringVar(&indexPath, "index", engine.DefaultIndexPath(), "index path")
	return cmd
}

package cmd

import (
	"mibtool/internal/engine"

	"github.com/spf13/cobra"
)

func newStatsCmd() *cobra.Command {
	var indexPath string

	cmd := &cobra.Command{
		Use:   "stats",
		Short: "Show index statistics",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return engine.RunStats(indexPath)
		},
	}

	cmd.Flags().StringVar(&indexPath, "index", engine.DefaultIndexPath(), "index path")
	return cmd
}

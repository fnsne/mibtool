package cmd

import (
	"mibtool/internal/engine"

	"github.com/spf13/cobra"
)

func newBuildCmd() *cobra.Command {
	var indexPath string
	sourceDirs := []string{"../Mibs", "../organizedMibs"}

	cmd := &cobra.Command{
		Use:   "build",
		Short: "Scan MIB folders and build the local index",
		RunE: func(cmd *cobra.Command, args []string) error {
			return engine.RunBuild(indexPath, sourceDirs)
		},
	}

	cmd.Flags().StringVar(&indexPath, "index", engine.DefaultIndexPath(), "index output path")
	cmd.Flags().StringSliceVarP(&sourceDirs, "source", "s", sourceDirs, "source folder(s) for build; repeat or pass comma-separated values")
	return cmd
}

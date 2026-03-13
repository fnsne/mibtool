package cmd

import (
	"mibtool/internal/engine"

	"github.com/spf13/cobra"
)

func newBuildCmd() *cobra.Command {
	var indexPath string
	var rootsArg string

	cmd := &cobra.Command{
		Use:   "build",
		Short: "Scan MIB folders and build the local index",
		RunE: func(cmd *cobra.Command, args []string) error {
			return engine.RunBuild(indexPath, rootsArg)
		},
	}

	cmd.Flags().StringVar(&indexPath, "index", engine.DefaultIndexPath(), "index output path")
	cmd.Flags().StringVar(&rootsArg, "roots", "../Mibs,../organizedMibs", "comma-separated source roots")
	return cmd
}

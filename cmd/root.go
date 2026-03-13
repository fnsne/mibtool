package cmd

import "github.com/spf13/cobra"

func NewRootCmd() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:           "mibtool",
		Short:         "Offline MIB and OID lookup CLI",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	rootCmd.AddCommand(
		newBuildCmd(),
		newOIDCmd(),
		newSuggestCmd(),
		newStatsCmd(),
	)

	return rootCmd
}

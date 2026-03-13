package cmd

import (
	"strings"

	"mibtool/internal/engine"

	"github.com/spf13/cobra"
)

func newSuggestCmd() *cobra.Command {
	var indexPath string
	var limit int

	cmd := &cobra.Command{
		Use:   "suggest <feature text>",
		Short: "Suggest candidate OIDs from a feature description",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return engine.RunSuggest(indexPath, limit, strings.Join(args, " "))
		},
	}

	cmd.Flags().StringVar(&indexPath, "index", engine.DefaultIndexPath(), "index path")
	cmd.Flags().IntVar(&limit, "limit", 10, "max results")
	return cmd
}

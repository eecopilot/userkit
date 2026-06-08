package ginadapter

import (
	"github.com/eecopilot/userkit"
	"github.com/eecopilot/userkit/internal/testrepo"
)

func newAdapterRepo() userkit.Repository {
	return testrepo.New()
}

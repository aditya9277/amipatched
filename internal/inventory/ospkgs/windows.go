package ospkgs

import (
	"context"

	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	sa "github.com/aditya9277/amipatched/internal/inventory/scalibradapter"
	"github.com/aditya9277/amipatched/internal/model"
)

// windows lists installed programs from the registry. They have no OSV
// ecosystem; matching uses curated data and names only.
func windows(ctx context.Context) invenv.Result {
	var res invenv.Result
	pkgs, err := sa.WindowsPrograms(ctx)
	if err != nil {
		res.Warnf("could not list installed Windows programs: %v", err)
		return res
	}
	for _, p := range pkgs {
		if p.Name == "" || p.Version == "" {
			continue
		}
		res.Items = append(res.Items, model.Item{
			ID:         model.NewItemID(model.KindOSPackage, "", p.Name, p.Version, "registry"),
			Kind:       model.KindOSPackage,
			Name:       p.Name,
			Version:    p.Version,
			Location:   "registry",
			Manager:    "windows",
			Evidence:   []model.Evidence{{Note: "listed under Uninstall in the Windows registry"}},
			Confidence: model.Confirmed,
		})
	}
	return res
}

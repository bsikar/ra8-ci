//go:build externalcatalog

// SPDX-License-Identifier: MIT

package catalog

import "fmt"

func loadDefault() (*Catalog, error) {
	return nil, fmt.Errorf("%w: this build requires RA8CI_CATALOG_FILE and RA8CI_CATALOG_SHA256", ErrInvalidCatalog)
}

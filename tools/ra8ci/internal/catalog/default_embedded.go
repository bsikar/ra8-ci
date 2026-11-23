//go:build !externalcatalog

// SPDX-License-Identifier: MIT

package catalog

import embedded "github.com/bsikar/ra8ci/catalog"

func loadDefault() (*Catalog, error) {
	return Parse(embedded.Manifest(), string(embedded.Digest()))
}

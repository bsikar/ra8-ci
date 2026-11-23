//go:build !externalcatalog

// SPDX-License-Identifier: MIT

package catalog

import embedded "benchci/catalog"

func loadDefault() (*Catalog, error) {
	return Parse(embedded.Manifest(), string(embedded.Digest()))
}

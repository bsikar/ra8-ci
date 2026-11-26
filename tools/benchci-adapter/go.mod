module github.com/bsikar/ra8-ci/tools/benchci-adapter

go 1.27.1

require benchci v0.0.0-20261126003719-488f77081a16

require golang.org/x/sys v0.42.0 // indirect

// The engine module path is the bare "benchci", which Go cannot fetch from a
// remote, so cross-module builds resolve it from a sibling checkout. Drop this
// replace when the engine grows a fetchable module path or when the adapter is
// vendored into the integration build recipe.
replace benchci => ../../../benchci

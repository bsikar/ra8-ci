module github.com/bsikar/ra8-ci/tools/benchci-adapter

go 1.27.1

require benchci v0.0.0-20261126115525-eef77e1433ea

require (
	github.com/actions/scaleset v0.4.0 // indirect
	github.com/golang-jwt/jwt/v4 v4.5.2 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/hashicorp/go-cleanhttp v0.5.2 // indirect
	github.com/hashicorp/go-retryablehttp v0.7.8 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/pgx/v5 v5.11.0 // indirect
	github.com/jackc/puddle/v2 v2.2.2 // indirect
	golang.org/x/crypto v0.49.0 // indirect
	golang.org/x/sync v0.20.0 // indirect
	golang.org/x/sys v0.42.0 // indirect
	golang.org/x/text v0.35.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

// The engine module path is the bare "benchci", which Go cannot fetch from a
// remote, so cross-module builds resolve it from a sibling checkout. Drop this
// replace when the engine grows a fetchable module path or when the adapter is
// vendored into the integration build recipe.
replace benchci => ../../../benchci

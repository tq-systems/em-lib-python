## [1.1.0] - 2026-12-03
### Added
- tqem-bundle-sbom: option --contact-email for the SBOM creator in metadata.manufacturer, a
  mandatory field of BSI TR-03183-2. A run without a creator aborts
- tqem-bundle-sbom: options --manufacturer and --manufacturer-url name the maker of the product
- tqem-bundle-sbom: the operating system layer carries the version of the core image
- tqem-bundle-sbom: the bundle, the app and the operating system layer name the maker of the
  product as their creator
- tqem-bundle-sbom: every component stands in the dependency graph, with an empty list if it has
  no dependencies of its own
- tqem-bundle-sbom: BSI properties executable, archive and structured on the bundle, the app and
  the operating system layer, the name of the bundle file, compositions with the completeness of
  the dependencies, and a report of the mandatory fields without a source
- tqem-bundle-sbom: the report looks for the mandatory fields where BSI TR-03183-2 puts them, so
  it also names the missing concluded licences and hashes of the delivered files

### Changed
- tqem-bundle-sbom: the merge keeps every field of the input components instead of a fixed
  selection, so supplier and description reach the merged SBOM

## [1.0.0] - 2026-11-25
### Added
- RAUC bundle module: squashfs extraction, manifest, installed apps
- tqem-fetch-app-sboms: copy the app SBOMs of a bundle out of the mounted deploy tree
- tqem-bundle-sbom: merge the app SBOMs of a bundle and the core image SBOM
- tqem-go-sbom-licenses: take the Go SBOM licenses from the go-licenses manifest


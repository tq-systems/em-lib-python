# tqem

| Module | Content |
|--------|---------|
| `app_sboms` | Collects the app SBOMs of a bundle from the deploy tree, executable `tqem-fetch-app-sboms` |
| `bundle` | Reads RAUC bundles: squashfs extraction, manifest, installed apps |
| `bundle_sbom` | Merges the app SBOMs of a bundle and the core image SBOM, executable `tqem-bundle-sbom` |
| `go_sbom_licenses` | Takes the Go SBOM licenses from the go-licenses manifest, executable `tqem-go-sbom-licenses` |

## Bundle SBOM and BSI TR-03183-2
`bundle_sbom` keeps every field of the input components, so supplier, description and external
references reach the merged document. On top of that it sets the properties of the BSI property
taxonomy, states how complete the dependencies are and names the creator of the document:

    tqem-bundle-sbom --bundle-dir bin --bundle-name demo --app-sbom-dir app-sboms \
        --core-image-sbom core.json --output-dir doc --work-dir tmp \
        --contact-email sbom@example.com \
        --manufacturer 'Example GmbH' --manufacturer-url https://example.com

The guideline BSI TR-03183-2 v2.1.0 asks for fields that no generator writes today. The merge does
not invent them. It reports them instead, so the build log names what is missing:

The report follows the mapping of appendix 8.2, not the plain CycloneDX field names. The creator
of a component sits in `manufacturer` and not in `supplier`, a licence counts only with
`acknowledgement: "concluded"`, and the hash belongs to the distribution reference.

| Field | Where it comes from |
|-------|---------------------|
| Creator of the SBOM, timestamp, serial number | `--contact-email` and the merge itself, a run without a creator aborts |
| Creator of a component | the three layers take it from `--manufacturer`, no source below them |
| Version | the input SBOM, the core image carries it |
| Distribution licence | no source, the input SBOMs give no concluded licence, reported per run |
| SHA-512 of the delivered file | no source, reported per run |
| Filename | the name of the bundle file, no source below it, reported per run |
| executable, archive, structured | the three layers, no source below them, reported per run |

The bundle, the apps and the core image are archives this merge knows: each one holds several
components, keeps their metadata and is not executed itself. They carry the three flags. Nothing
in an input SBOM says whether a component below such a layer is executable, an archive or
structured, so those components carry none of them and the report names them per run.

## App SBOM collection
`app_sboms` keeps no deploy path of its own. It takes the package URL of every app from the bundle
specs, reads its path below `TQEM_BASE_DEPLOY_PATH` and copies the SBOMs out of the `doc` folder
of that deploy folder. The runners and the developer machines carry that variable and mount the
tree, so both work the same way. Environment variables of a spec URL are expanded. An app without
SBOM keeps an empty directory and shows up in the bundle SBOM as `emos.apps_without_sbom`:

    tqem-fetch-app-sboms --bundle-spec bundle.yml --output-dir /tmp/app-sboms

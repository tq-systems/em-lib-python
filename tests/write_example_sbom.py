#
# Copyright (c) 2026 TQ-Systems GmbH <license@tq-group.com>, D-82229 Seefeld, Germany. All rights reserved.
# Author: Hans-Christian Melzer and the Energy Manager development team
#
# This software is licensed under the TQ-Systems Product Software License Agreement Version 1.0.3 or any later version.
# You can obtain a copy of the License Agreement in the TQS (TQ-Systems Software Licenses) folder on the following website:
# https://www.tq-group.com/en/support/downloads/tq-software-license-conditions/
# In case of any license issues please contact license@tq-group.com.
#
"""Writes an example bundle SBOM to the path given on the command line.

The components are made up, the structure is the one the merge builds for a real bundle. The
pipeline feeds the file to ts-sbom-checker, which measures it against BSI TR-03183-2.
"""
import json
import sys

from tqem import bundle_sbom

CORE_SBOM = {
    "metadata": {"component": {"name": "core-image", "version": "9.1.3"}},
    "components": [
        {"type": "library", "name": "busybox", "version": "1.36.1", "group": "core",
         "purl": "pkg:generic/busybox@1.36.1", "supplier": {"name": "BusyBox"},
         "licenses": [{"license": {"id": "GPL-2.0-only"}}]},
        {"type": "library", "name": "zlib", "version": "1.3.1", "group": "core",
         "purl": "pkg:generic/zlib@1.3.1", "supplier": {"name": "Mark Adler"},
         "licenses": [{"license": {"id": "Zlib"}}]},
    ],
}
APP_SBOMS = {
    "backup": [{"metadata": {"component": {"version": "3.1.0"}},
                "components": [{"type": "library", "name": "vue", "version": "3.4.21",
                                "purl": "pkg:npm/vue@3.4.21",
                                "licenses": [{"license": {"id": "MIT"}}]}]}],
    "presets": [],
}
BUNDLE_UPDATE = {"version": "11.0.0", "compatible": "em-aarch64/tq-embase"}


def main(argv=None):
    """Builds the example document and writes it as JSON."""
    output_file = (sys.argv[1:] if argv is None else argv)[0]
    sbom, missing_apps = bundle_sbom.merge(APP_SBOMS, CORE_SBOM)
    bundle_sbom.add_metadata(sbom, "embase", "embase-11.0.0.raucb", BUNDLE_UPDATE, missing_apps)
    bundle_sbom.add_creator(sbom, "sbom@example.com", "Example GmbH", "https://example.com")
    bundle_sbom.validate(sbom)
    with open(output_file, "w", encoding="utf-8") as output:
        json.dump(sbom, output, indent=4)


if __name__ == "__main__":
    main()

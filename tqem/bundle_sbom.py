#
# Copyright (c) 2026 TQ-Systems GmbH <license@tq-group.com>, D-82229 Seefeld, Germany. All rights reserved.
# Author: Hans-Christian Melzer and the Energy Manager development team
#
# This software is licensed under the TQ-Systems Product Software License Agreement Version 1.0.3 or any later version.
# You can obtain a copy of the License Agreement in the TQS (TQ-Systems Software Licenses) folder on the following website:
# https://www.tq-group.com/en/support/downloads/tq-software-license-conditions/
# In case of any license issues please contact license@tq-group.com.
#
"""Merges the SBOMs of the apps of a RAUC bundle and the SBOM of the core image into one
CycloneDX file per bundle, with the layers bundle, apps and operating system.

The tool creates no SBOM itself. The bundle names the apps it installs, their SBOMs come from the
directory that tqem-fetch-app-sboms filled from the deploy tree, and the core image SBOM from the
command line.
"""
import argparse
import configparser
import datetime
import importlib.metadata
import json
import os
import shutil
import subprocess
import sys
import tarfile
import uuid

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from packageurl import PackageURL

from tqem import bundle
from tqem.app_sboms import read_app_sboms

SPEC_VERSION = "1.6"
ROOT_COMPONENT_NAME = "EM Bundle"
TOOL_NAME = "tqem-bundle-sbom"
ROOT_BOM_REF = "em-bundle-root"
APP_PURL_PREFIX = "pkg:emos-app/"
OS_BOM_REF = "pkg:emos-os/core-image"
CPE_PART_TYPES = {"a": "generic", "o": "os", "h": "hardware"}
GUIDELINE = "BSI TR-03183-2 v2.1.0"
# Values for a layer component, everything below a layer carries none of them, see README.md
LAYER_BSI_FLAGS = (("bsi:component:executable", "non-executable"),
                   ("bsi:component:archive", "archive"),
                   ("bsi:component:structured", "structured"))
FILENAME_PROPERTY = "bsi:component:filename"


class SbomError(Exception):
    """An error that aborts the run with a message instead of a traceback."""


def cpe_to_purl(cpe, version):
    """Converts a CPE 2.3 string to a package URL."""
    parts = cpe.split(":")
    if len(parts) < 5 or parts[0] != "cpe" or parts[1] != "2.3":
        raise ValueError(f"invalid CPE {cpe}")
    vendor, product = parts[3], parts[4]
    purl_type = CPE_PART_TYPES.get(parts[2], "generic")
    namespace = vendor if vendor != product else None
    return str(PackageURL(type=purl_type, namespace=namespace, name=product, version=version))


def missing_purl(component):
    """Derives a package URL for a component without one, from its CPE or its type and name."""
    if component.get("cpe"):
        try:
            return cpe_to_purl(component["cpe"], component.get("version"))
        except ValueError as exc:
            print(f"warning: {exc}", file=sys.stderr)
            return None
    return str(PackageURL(type=component.get("type"), name=component.get("name"),
                          version=component.get("version")))


def add_bsi_properties(layer):
    """Sets the properties of the BSI property taxonomy on a layer component."""
    layer["properties"] = [{"name": name, "value": value} for name, value in LAYER_BSI_FLAGS]


def normalize_supplier(component):
    """Makes the supplier URL a list.

    LEGACY (remove with v2.0.0): core images of EMOS releases up to v9.1.2 write it as a string,
    which the CycloneDX schema rejects.
    """
    supplier = component.get("supplier")
    if supplier and isinstance(supplier.get("url"), str):
        component["supplier"] = dict(supplier, url=[supplier["url"]])


def merged_component(source):
    """Returns a component of an input SBOM as it enters the merged document.

    Every field of the source belongs in the merged document, only the bom-ref is rebuilt from the
    package URL.
    """
    component = {key: value for key, value in source.items() if key != "bom-ref"}
    normalize_supplier(component)
    if "purl" not in component:
        purl = missing_purl(component)
        if purl:
            component["purl"] = purl
    return component


class BundleSbom:
    """Builds the merged SBOM. The purl of a component doubles as its bom-ref."""

    def __init__(self, exclude_purls):
        self.exclude_purls = exclude_purls
        self.components = []
        self.dependencies = []
        self.root_refs = []
        self.seen_purls = set()

    def add_layer(self, layer, sbom_docs):
        """Adds a layer component (app or operating system) and the components of its SBOMs."""
        add_bsi_properties(layer)
        self.components.append(layer)
        self.root_refs.append(layer["bom-ref"])
        refs = []
        for doc in sbom_docs:
            for source in doc.get("components", []):
                component = merged_component(source)
                purl = component.get("purl")
                if purl and any(text in purl for text in self.exclude_purls):
                    continue
                if purl:
                    component["bom-ref"] = purl
                    if purl not in refs:
                        refs.append(purl)
                    # A component that another layer brought already stays in the dependsOn of
                    # this layer, the document holds it once
                    if purl in self.seen_purls:
                        continue
                    self.seen_purls.add(purl)
                self.components.append(component)
        if refs:
            self.dependencies.append({"ref": layer["bom-ref"], "dependsOn": refs})

    def compositions(self, missing_apps):
        """States how complete the dependencies are, as the guideline asks for.

        The bundle knows every app it installs. An app SBOM lists what its generator found, so the
        layers stay incomplete. Nothing is known about the dependencies of a single component.
        """
        parts = [("incomplete" if missing_apps else "complete", [ROOT_BOM_REF]),
                 ("incomplete", self.root_refs),
                 ("unknown", sorted(self.seen_purls))]
        return [{"aggregate": aggregate, "dependencies": refs} for aggregate, refs in parts if refs]

    def document(self, missing_apps):
        """Returns the merged CycloneDX document."""
        root = {"type": "firmware", "name": ROOT_COMPONENT_NAME, "bom-ref": ROOT_BOM_REF}
        add_bsi_properties(root)
        return {
            "bomFormat": "CycloneDX",
            "specVersion": SPEC_VERSION,
            "version": 1,
            "metadata": {"component": root},
            "components": self.components,
            # A component without dependencies of its own belongs in the graph as an empty entry,
            # otherwise it reads as unknown instead of none
            "dependencies": [{"ref": ROOT_BOM_REF, "dependsOn": self.root_refs}]
            + self.dependencies
            + [{"ref": purl, "dependsOn": []} for purl in sorted(self.seen_purls)],
            "compositions": self.compositions(missing_apps),
        }


def metadata_version(docs):
    """Returns the version from the metadata of the documents, the frontend SBOM carries none."""
    return next((doc["metadata"]["component"]["version"] for doc in docs
                 if doc.get("metadata", {}).get("component", {}).get("version")), None)


def merge(app_sboms, core_sbom, exclude_purls=()):
    """Merges the app SBOMs and the core image SBOM.

    Args:
        app_sboms (dict): app name -> list of SBOM documents, an empty list marks a gap
        core_sbom (dict): SBOM document of the core image
        exclude_purls (iterable): components whose purl contains one of these texts are dropped

    Returns:
        tuple: (merged document, sorted names of the apps without SBOM)
    """
    bundle_sbom = BundleSbom(tuple(exclude_purls))
    for app in sorted(name for name, docs in app_sboms.items() if docs):
        docs = app_sboms[app]
        layer = {"type": "application", "name": app,
                 "bom-ref": APP_PURL_PREFIX + app, "purl": APP_PURL_PREFIX + app}
        version = metadata_version(docs)
        if version:
            layer["version"] = version
        bundle_sbom.add_layer(layer, docs)
    os_layer = {"type": "operating-system", "name": "core-image",
                "bom-ref": OS_BOM_REF, "purl": OS_BOM_REF}
    os_version = metadata_version([core_sbom])
    if os_version:
        os_layer["version"] = os_version
    bundle_sbom.add_layer(os_layer, [core_sbom])
    missing_apps = sorted(name for name, docs in app_sboms.items() if not docs)
    return bundle_sbom.document(missing_apps), missing_apps


def add_creator(sbom, contact_email=None, manufacturer=None, manufacturer_url=None):
    """Names who created the document, a mandatory field of the guideline.

    The guideline wants the e-mail address of the creator, or its URL if there is no address, and
    maps both onto metadata.manufacturer. Whoever reads the SBOM and finds a vulnerability takes
    the one address the document carries, so a run without either aborts.

    The same entity makes the bundle, the apps and the core image, so the layers carry it as
    their creator. What is below them comes from elsewhere and keeps its own.
    """
    if not contact_email and not manufacturer_url:
        raise SbomError("no SBOM creator: pass --contact-email or --manufacturer-url, "
                        f"a mandatory field of {GUIDELINE}")
    entity = {}
    if manufacturer:
        entity["name"] = manufacturer
    if manufacturer_url:
        entity["url"] = [manufacturer_url]
    if contact_email:
        entity["contact"] = [{"email": contact_email}]
    sbom["metadata"]["manufacturer"] = entity
    layer_refs = next(dep["dependsOn"] for dep in sbom["dependencies"]
                      if dep["ref"] == ROOT_BOM_REF)
    for component in [sbom["metadata"]["component"]] + sbom["components"]:
        if component["bom-ref"] in layer_refs or component["bom-ref"] == ROOT_BOM_REF:
            component["manufacturer"] = entity


def add_metadata(sbom, bundle_name, bundle_file, bundle_update, missing_apps):
    """Fills the CycloneDX metadata and keeps the EMOS specific values as properties.

    The root component carries the BUNDLE_NAME of the bundle Makefile, e.g. "embase EM Bundle",
    the name of the bundle file and the bundle version. bundle_update is the update section of
    the RAUC manifest, it holds the version and the compatible string.
    """
    sbom["serialNumber"] = f"urn:uuid:{uuid.uuid4()}"
    metadata = sbom["metadata"]
    metadata["component"]["name"] = f"{bundle_name} {ROOT_COMPONENT_NAME}"
    metadata["component"]["properties"].append(
        {"name": FILENAME_PROPERTY, "value": bundle_file})
    metadata["timestamp"] = datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")
    metadata["tools"] = {"components": [{"type": "application", "name": TOOL_NAME,
                                         "version": importlib.metadata.version("tqem")}]}
    version = bundle_update.get("version")
    if version:
        metadata["component"]["version"] = version
    properties = {"emos.compatible": bundle_update.get("compatible"),
                  "emos.apps_without_sbom": ",".join(missing_apps),
                  "emos.sbom_guideline": GUIDELINE}
    sbom["properties"] = [{"name": name, "value": value}
                          for name, value in properties.items() if value]


def validate(sbom):
    """Raises SbomError if the document is not valid CycloneDX 1.6."""
    errors = JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(sbom))
    if errors:
        raise SbomError(f"merged SBOM is not valid CycloneDX {SPEC_VERSION}: {errors!r}")


def missing_mandatory(component):
    """Returns the fields of the guideline the component lacks.

    Appendix 8.2 does not put them where the plain CycloneDX names suggest: the creator sits in
    manufacturer and not in supplier, a licence counts only as a concluded one, and the hash
    belongs to the distribution reference, not to the component itself.
    """
    entity = component.get("manufacturer") or {}
    properties = {prop["name"] for prop in component.get("properties", [])}
    missing = []
    if not entity.get("url") and not any(c.get("email") for c in entity.get("contact", [])):
        missing.append("a creator")
    if not component.get("version"):
        missing.append("a version")
    if not any(lic.get("acknowledgement") == "concluded"
               for lic in component.get("licenses", [])):
        missing.append("a concluded licence")
    if not any(ref.get("type") == "distribution"
               and any(hash_.get("alg") == "SHA-512" for hash_ in ref.get("hashes", []))
               for ref in component.get("externalReferences", [])):
        missing.append("a SHA-512 of the delivered file")
    if FILENAME_PROPERTY not in properties:
        missing.append("a filename")
    if not {name for name, _ in LAYER_BSI_FLAGS} <= properties:
        missing.append("the BSI properties")
    return missing


def warn(label, components):
    """Prints a warning with the names of the components it found, the first ten of them."""
    names = [component.get("name", "?") for component in components]
    shown = ", ".join(names[:10]) + (", ..." if len(names) > 10 else "")
    print(f"warning: {label} ({len(names)}): {shown}", file=sys.stderr)


def report(sbom, missing_apps, output_file):
    """Prints a summary, the findings that need a look and the fields the guideline misses."""
    components = sbom["components"]
    print(f"{output_file}: {len(components)} components, {GUIDELINE}")
    if missing_apps:
        print(f"warning: apps without SBOM: {', '.join(missing_apps)}", file=sys.stderr)
    findings = [("components with version UNKNOWN",
                 [c for c in components if c.get("version") == "UNKNOWN"]),
                # purl is no field of the guideline, it is what identifies a component for us
                ("components without a purl", [c for c in components if not c.get("purl")])]
    lacking = {}
    for component in components:
        for label in missing_mandatory(component):
            lacking.setdefault(label, []).append(component)
    findings += [(f"components without {label}", matches) for label, matches in lacking.items()]
    for label, matches in findings:
        if matches:
            warn(label, matches)


def main(argv=None):
    """Writes one merged SBOM per bundle in the bundle directory."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle-dir", required=True, help="directory with the .raucb files")
    parser.add_argument("--bundle-name", required=True, help="BUNDLE_NAME of the bundle Makefile")
    parser.add_argument("--app-sbom-dir", required=True,
                        help="directory with one directory of SBOMs per app, see "
                             "tqem-fetch-app-sboms")
    parser.add_argument("--core-image-sbom", required=True, help="CycloneDX SBOM of the core image")
    parser.add_argument("--output-dir", required=True, help="directory for <bundle>-sbom.json")
    parser.add_argument("--work-dir", required=True, help="scratch directory, emptied per bundle")
    parser.add_argument("--exclude-purl", action="append", default=[], metavar="TEXT",
                        help="drop components whose purl contains TEXT (repeatable)")
    parser.add_argument("--contact-email", help="e-mail address of the SBOM creator, "
                                                f"a mandatory field of {GUIDELINE}")
    parser.add_argument("--manufacturer", help="organisation that makes the product")
    parser.add_argument("--manufacturer-url", help="website of that organisation")
    args = parser.parse_args(argv)

    try:
        for name in ("bundle_dir", "bundle_name", "app_sbom_dir", "core_image_sbom", "output_dir",
                     "work_dir"):
            if not getattr(args, name):
                raise SbomError(f"--{name.replace('_', '-')} is empty")
        bundles = sorted(n for n in os.listdir(args.bundle_dir) if n.endswith(".raucb"))
        if not bundles:
            raise SbomError(f"no .raucb file in {args.bundle_dir}")
        if not os.path.isdir(args.app_sbom_dir):
            raise SbomError(f"app SBOM directory not found: {args.app_sbom_dir}")
        with open(args.core_image_sbom, encoding="utf-8") as core_file:
            core_sbom = json.load(core_file)

        os.makedirs(args.output_dir, exist_ok=True)
        for raucb in bundles:
            write_bundle_sbom(args, raucb, core_sbom)
    except (SbomError, OSError, ValueError, configparser.Error, tarfile.TarError,
            subprocess.CalledProcessError) as exc:
        sys.exit(f"error: {exc}")


def write_bundle_sbom(args, raucb, core_sbom):
    """Writes the merged SBOM of one bundle file to the output directory.

    The bundle names the apps it installs, the SBOMs of those apps come from the download
    directory. An app whose SBOM is missing there ends up in emos.apps_without_sbom.
    """
    bundle_file = os.path.splitext(raucb)[0]
    work_dir = os.path.join(args.work_dir, bundle_file)
    shutil.rmtree(work_dir, ignore_errors=True)
    os.makedirs(work_dir)
    manifest, apps = bundle.extract_bundle(os.path.join(args.bundle_dir, raucb), work_dir)
    sbom, missing_apps = merge(read_app_sboms(args.app_sbom_dir, apps), core_sbom,
                               args.exclude_purl)
    bundle_update = manifest["update"] if manifest.has_section("update") else {}
    add_metadata(sbom, args.bundle_name, raucb, bundle_update, missing_apps)
    add_creator(sbom, args.contact_email, args.manufacturer, args.manufacturer_url)
    validate(sbom)
    output_file = os.path.join(args.output_dir, bundle_file + "-sbom.json")
    with open(output_file, "w", encoding="utf-8") as output:
        json.dump(sbom, output, indent=4)
    report(sbom, missing_apps, output_file)

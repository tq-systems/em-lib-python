#
# Copyright (c) 2026 TQ-Systems GmbH <license@tq-group.com>, D-82229 Seefeld, Germany. All rights reserved.
# Author: Hans-Christian Melzer and the Energy Manager development team
#
# This software is licensed under the TQ-Systems Product Software License Agreement Version 1.0.3 or any later version.
# You can obtain a copy of the License Agreement in the TQS (TQ-Systems Software Licenses) folder on the following website:
# https://www.tq-group.com/en/support/downloads/tq-software-license-conditions/
# In case of any license issues please contact license@tq-group.com.
#
"""Tests of tqem.bundle_sbom with SBOM fixtures, no real bundle needed."""
# pylint: disable=missing-function-docstring
import configparser
import json

import pytest

from tqem import bundle_sbom as sbom

BUNDLE_UPDATE = {"version": "11.0.0", "compatible": "em-aarch64/tq-embase"}
CORE_SBOM = {"components": [{
    "type": "library", "name": "busybox", "version": "1.36.1", "group": "core",
    "purl": "pkg:generic/busybox@1.36.1", "supplier": {"name": "BusyBox"},
    "properties": [{"name": "SRCREV", "value": "deadbeef"}]}]}


def app_sbom(*purls, version=None):
    """Returns an app SBOM with one library component per purl."""
    doc = {"components": [{"type": "library", "name": purl.split("/")[-1], "purl": purl}
                          for purl in purls]}
    if version:
        doc["metadata"] = {"component": {"version": version}}
    return doc


def dependencies(merged):
    """Returns the dependency section as dict ref -> dependsOn."""
    return {dep["ref"]: dep["dependsOn"] for dep in merged["dependencies"]}


def properties(component):
    """Returns the properties of a component as dict name -> value."""
    return {prop["name"]: prop["value"] for prop in component["properties"]}


def test_merge_builds_bundle_app_and_os_layers():
    apps = {
        "flow-control": [app_sbom("pkg:golang/x/net@0.29", version="3.1.0"),
                         app_sbom("pkg:npm/vue@3.4")],
        "backup": [app_sbom("pkg:golang/x/net@0.29")],
    }
    merged, missing = sbom.merge(apps, CORE_SBOM)

    assert missing == []
    deps = dependencies(merged)
    assert deps["em-bundle-root"] == [
        "pkg:emos-app/backup", "pkg:emos-app/flow-control", "pkg:emos-os/core-image"]
    assert deps["pkg:emos-app/flow-control"] == ["pkg:golang/x/net@0.29", "pkg:npm/vue@3.4"]
    assert deps["pkg:emos-app/backup"] == ["pkg:golang/x/net@0.29"]
    assert deps["pkg:emos-os/core-image"] == ["pkg:generic/busybox@1.36.1"]

    purls = [component.get("purl") for component in merged["components"]]
    assert purls.count("pkg:golang/x/net@0.29") == 1
    by_name = {component["name"]: component for component in merged["components"]}
    assert by_name["flow-control"]["version"] == "3.1.0"
    assert by_name["busybox"]["group"] == "core"
    assert by_name["busybox"]["supplier"] == {"name": "BusyBox"}


def test_the_os_layer_takes_its_version_from_the_core_image():
    core = dict(CORE_SBOM, metadata={"component": {"name": "core-image", "version": "9.2.0"}})
    merged, _ = sbom.merge({}, core)
    by_name = {component["name"]: component for component in merged["components"]}

    assert by_name["core-image"]["version"] == "9.2.0"


def test_only_the_layers_carry_the_bsi_properties():
    merged, _ = sbom.merge({"backup": [app_sbom("pkg:npm/vue@3.4")]}, CORE_SBOM)
    by_name = {component["name"]: component for component in merged["components"]}
    layer_flags = {"bsi:component:executable": "non-executable",
                   "bsi:component:archive": "archive",
                   "bsi:component:structured": "structured"}

    assert properties(by_name["backup"]) == layer_flags
    assert properties(by_name["core-image"]) == layer_flags
    assert properties(merged["metadata"]["component"]) == layer_flags
    assert properties(by_name["busybox"]) == {"SRCREV": "deadbeef"}


def test_compositions_state_how_complete_the_dependencies_are():
    apps = {"presets": [], "backup": [app_sbom("pkg:npm/vue@3.4")]}
    merged, _ = sbom.merge(apps, CORE_SBOM)

    assert merged["compositions"] == [
        {"aggregate": "incomplete", "dependencies": ["em-bundle-root"]},
        {"aggregate": "incomplete",
         "dependencies": ["pkg:emos-app/backup", "pkg:emos-os/core-image"]},
        {"aggregate": "unknown",
         "dependencies": ["pkg:generic/busybox@1.36.1", "pkg:npm/vue@3.4"]}]


def test_a_component_without_dependencies_of_its_own_stays_in_the_graph():
    merged, _ = sbom.merge({"backup": [app_sbom("pkg:npm/vue@3.4")]}, CORE_SBOM)

    assert dependencies(merged)["pkg:npm/vue@3.4"] == []
    assert dependencies(merged)["pkg:generic/busybox@1.36.1"] == []


def test_the_bundle_is_complete_when_every_app_brings_an_sbom():
    merged, _ = sbom.merge({"backup": [app_sbom("pkg:npm/vue@3.4")]}, CORE_SBOM)

    assert merged["compositions"][0] == {"aggregate": "complete",
                                         "dependencies": ["em-bundle-root"]}


def test_supplier_url_of_an_older_core_image_becomes_a_list():
    core = {"components": [{"type": "library", "name": "zlib", "version": "1.3",
                            "purl": "pkg:generic/zlib@1.3",
                            "supplier": {"name": "OpenEmbedded", "url": "https://zlib.net"}}]}
    merged, _ = sbom.merge({}, core)
    sbom.validate(merged)

    assert merged["components"][1]["supplier"]["url"] == ["https://zlib.net"]
    assert core["components"][0]["supplier"]["url"] == "https://zlib.net"


def test_app_without_sbom_is_reported_by_name():
    merged, missing = sbom.merge({"presets": [], "backup": [app_sbom("pkg:npm/vue@3.4")]},
                                 CORE_SBOM)
    sbom.add_metadata(merged, "embase", "embase-11.0.0.raucb", BUNDLE_UPDATE, missing)

    assert missing == ["presets"]
    assert "pkg:emos-app/presets" not in dependencies(merged)["em-bundle-root"]
    assert merged["metadata"]["component"]["name"] == "embase EM Bundle"
    assert merged["metadata"]["component"]["version"] == "11.0.0"
    assert merged["metadata"]["tools"]["components"][0]["name"] == "tqem-bundle-sbom"
    assert merged["serialNumber"].startswith("urn:uuid:")
    assert merged["properties"] == [
        {"name": "emos.compatible", "value": "em-aarch64/tq-embase"},
        {"name": "emos.apps_without_sbom", "value": "presets"},
        {"name": "emos.sbom_guideline", "value": sbom.GUIDELINE}]
    assert properties(merged["metadata"]["component"])["bsi:component:filename"] == \
        "embase-11.0.0.raucb"
    sbom.validate(merged)


def test_metadata_carries_the_creator_and_a_timestamp():
    merged, missing = sbom.merge({"backup": [app_sbom("pkg:npm/vue@3.4")]}, CORE_SBOM)
    sbom.add_metadata(merged, "embase", "embase-11.0.0.raucb", BUNDLE_UPDATE, missing)
    sbom.add_creator(merged, "sbom@example.com", "Example GmbH", "https://example.com")

    assert merged["metadata"]["manufacturer"] == {
        "name": "Example GmbH", "url": ["https://example.com"],
        "contact": [{"email": "sbom@example.com"}]}
    assert merged["metadata"]["timestamp"].endswith("Z")
    by_name = {component["name"]: component for component in merged["components"]}
    assert by_name["backup"]["manufacturer"] == merged["metadata"]["manufacturer"]
    assert by_name["core-image"]["manufacturer"] == merged["metadata"]["manufacturer"]
    assert merged["metadata"]["component"]["manufacturer"] == merged["metadata"]["manufacturer"]
    assert "manufacturer" not in by_name["busybox"]
    sbom.validate(merged)


def test_a_url_alone_is_creator_enough():
    merged, missing = sbom.merge({}, CORE_SBOM)
    sbom.add_metadata(merged, "embase", "embase-11.0.0.raucb", BUNDLE_UPDATE, missing)
    sbom.add_creator(merged, manufacturer_url="https://example.com")

    assert merged["metadata"]["manufacturer"] == {"url": ["https://example.com"]}
    sbom.validate(merged)


def test_a_document_without_a_creator_aborts():
    merged, missing = sbom.merge({}, CORE_SBOM)
    sbom.add_metadata(merged, "embase", "embase-11.0.0.raucb", BUNDLE_UPDATE, missing)

    with pytest.raises(sbom.SbomError, match="no SBOM creator"):
        sbom.add_creator(merged, manufacturer="Example GmbH")


def test_report_names_the_mandatory_fields_without_a_source(capsys):
    merged, missing = sbom.merge({"backup": [app_sbom("pkg:npm/vue@3.4")]}, CORE_SBOM)
    sbom.add_metadata(merged, "embase", "embase-11.0.0.raucb", BUNDLE_UPDATE, missing)
    sbom.report(merged, missing, "demo-sbom.json")

    errors = capsys.readouterr().err
    assert "components without a creator (4)" in errors
    assert "components without a concluded licence (4)" in errors
    assert "components without a SHA-512 of the delivered file (4)" in errors
    assert "components without a filename (4)" in errors
    assert "components without the BSI properties (2): vue@3.4, busybox" in errors


def test_invalid_document_aborts():
    merged, _ = sbom.merge({}, CORE_SBOM)
    merged["components"][0]["type"] = "no-such-type"

    with pytest.raises(sbom.SbomError, match="not valid CycloneDX"):
        sbom.validate(merged)


def test_component_without_purl_gets_one_from_its_cpe():
    core = {"components": [{"type": "library", "name": "openssl", "version": "3.0.15",
                            "cpe": "cpe:2.3:a:openssl:openssl:3.0.15:*:*:*:*:*:*:*"}]}
    merged, _ = sbom.merge({}, core)

    assert merged["components"][1]["purl"] == "pkg:generic/openssl@3.0.15"


def test_excluded_purls_leave_components_and_dependencies():
    apps = {"backup": [app_sbom("pkg:golang/git.example.com/libs/x@1.0", "pkg:npm/vue@3.4")]}
    merged, _ = sbom.merge(apps, CORE_SBOM, ["git.example.com"])

    assert "git.example.com" not in json.dumps(merged)
    assert dependencies(merged)["pkg:emos-app/backup"] == ["pkg:npm/vue@3.4"]


def run_main(tmp_path, core_sbom):
    """Runs the tool against the bundles of tmp_path/bin."""
    sbom.main(["--bundle-dir", str(tmp_path / "bin"), "--bundle-name", "demo",
               "--app-sbom-dir", str(tmp_path / "apps"),
               "--core-image-sbom", str(core_sbom),
               "--output-dir", str(tmp_path / "doc"), "--work-dir", str(tmp_path / "work"),
               "--contact-email", "sbom@example.com"])


def test_missing_bundle_aborts(tmp_path):
    (tmp_path / "bin").mkdir()
    (tmp_path / "apps").mkdir()
    with pytest.raises(SystemExit, match="no .raucb file"):
        run_main(tmp_path, tmp_path / "core.json")


def test_missing_app_sbom_directory_aborts(tmp_path):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "demo-devel-hw02xx-latest.raucb").write_bytes(b"")
    with pytest.raises(SystemExit, match="app SBOM directory not found"):
        run_main(tmp_path, tmp_path / "core.json")


def test_missing_core_image_sbom_aborts(tmp_path):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "demo-devel-hw02xx-latest.raucb").write_bytes(b"")
    (tmp_path / "apps").mkdir()
    with pytest.raises(SystemExit, match="No such file or directory: .*core.json"):
        run_main(tmp_path, tmp_path / "core.json")


def test_bundle_sbom_holds_the_apps_of_the_bundle(tmp_path, monkeypatch):
    """Only the apps of the bundle are merged, the directory holds those of all specs."""
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "demo-devel-hw02xx-latest.raucb").write_bytes(b"")
    for app, purl in (("backup", "pkg:npm/vue@3.4"), ("other-bundle-app", "pkg:npm/left-pad@1")):
        app_dir = tmp_path / "apps" / app
        app_dir.mkdir(parents=True)
        (app_dir / f"{app}.go-sbom.json").write_text(json.dumps(app_sbom(purl)))
    (tmp_path / "core.json").write_text(json.dumps(CORE_SBOM))
    manifest = configparser.ConfigParser()
    manifest.read_dict({"update": {"version": "10.0.0", "compatible": "em-aarch64/tq-embase"}})
    monkeypatch.setattr(sbom.bundle, "extract_bundle",
                        lambda raucb, work_dir: (manifest, ["backup", "presets"]))

    run_main(tmp_path, tmp_path / "core.json")

    written = json.loads((tmp_path / "doc" / "demo-devel-hw02xx-latest-sbom.json").read_text())
    assert written["metadata"]["component"]["name"] == "demo EM Bundle"
    assert written["metadata"]["component"]["version"] == "10.0.0"
    assert written["properties"] == [
        {"name": "emos.compatible", "value": "em-aarch64/tq-embase"},
        {"name": "emos.apps_without_sbom", "value": "presets"},
        {"name": "emos.sbom_guideline", "value": sbom.GUIDELINE}]
    assert dependencies(written)["em-bundle-root"] == [
        "pkg:emos-app/backup", "pkg:emos-os/core-image"]

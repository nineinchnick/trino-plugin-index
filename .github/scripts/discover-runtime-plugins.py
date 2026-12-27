#!/usr/bin/env python3
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Discover plugins with verify_config and emit a GitHub Actions matrix."""

import glob
import json
import os
import re
import urllib.request
import yaml

VERSION_PATTERN = re.compile(r"^[0-9]+(\.[0-9]+)*$")


def resolve_latest_trino_version() -> str:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "trino-plugin-index",
    }
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(
        "https://api.github.com/repos/trinodb/trino/releases/latest",
        headers=headers,
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        tag = json.load(response).get("tag_name", "").strip()
    if not VERSION_PATTERN.match(tag):
        raise SystemExit(f"Resolved unexpected latest Trino tag: {tag!r}")
    return tag


def main() -> None:
    forced_version = os.environ.get("INPUT_TRINO_VERSION", "").strip()
    if forced_version:
        if not VERSION_PATTERN.match(forced_version):
            raise SystemExit(f"Invalid trino_version: {forced_version}")
        default_trino_version = forced_version
    else:
        default_trino_version = resolve_latest_trino_version()

    requested = [p.strip() for p in os.environ.get("INPUT_PLUGINS", "").split(",") if p.strip()]
    requested_set = set(requested)
    entries = []
    found = set()

    for path in sorted(glob.glob("plugins/*/plugin.yaml")):
        with open(path, encoding="utf-8") as handle:
            descriptor = yaml.safe_load(handle) or {}
        if not descriptor.get("verify_config"):
            continue
        pid = descriptor.get("id") or os.path.basename(os.path.dirname(path))
        if requested_set and pid not in requested_set:
            continue
        found.add(pid)
        ext = descriptor.get("external_test_dependency") or {}
        ext_kind = ext.get("kind", "")
        is_emulator = ext_kind == "emulator" or (ext_kind == "cloud-saas" and bool(ext.get("emulator")))
        tier = "emulator" if is_emulator else "container"
        source = descriptor.get("source_type", "builtin")
        target_version = str((descriptor.get("artifact") or {}).get("target_trino_version") or "").strip()
        if forced_version or source == "builtin" or not target_version:
            run_trino_version = default_trino_version
        else:
            run_trino_version = target_version
        if not VERSION_PATTERN.match(run_trino_version):
            raise SystemExit(f"Invalid target_trino_version for {pid}: {run_trino_version}")
        entries.append({
            "id": pid,
            "tier": tier,
            "source": source,
            "trino_version": run_trino_version,
        })

    missing = sorted(requested_set - found)
    if missing:
        raise SystemExit(f"Requested plugin_ids not found or missing verify_config: {', '.join(missing)}")

    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(f"has_plugins={'true' if entries else 'false'}\n")
        output.write(f"matrix={json.dumps({'include': entries})}\n")


if __name__ == "__main__":
    main()

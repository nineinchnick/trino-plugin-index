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
"""Copy downloaded GitHub Actions report artifacts into reports/<id>/<trino>/<tier>.json."""

import json
import os
import re
import shutil
import sys

SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("Usage: merge-runtime-reports.py <source_dir> <reports_dir>")
    source_dir, reports_dir = sys.argv[1], sys.argv[2]
    copied = 0
    for root, _, files in os.walk(source_dir):
        for filename in sorted(files):
            if not filename.endswith(".json"):
                continue
            src = os.path.join(root, filename)
            with open(src, encoding="utf-8") as handle:
                report = json.load(handle)
            plugin_id = str(report.get("plugin_id", ""))
            trino_version = str(report.get("trino_version", ""))
            tier = str(report.get("verification_tier", ""))
            if not all(SAFE_SEGMENT.match(seg) for seg in (plugin_id, trino_version, tier)):
                raise SystemExit(f"Unsafe report coordinates in {src}: {plugin_id}/{trino_version}/{tier}")
            dest_dir = os.path.join(reports_dir, plugin_id, trino_version)
            os.makedirs(dest_dir, exist_ok=True)
            shutil.copy2(src, os.path.join(dest_dir, f"{tier}.json"))
            copied += 1
    print(f"Merged {copied} verification report(s) into {reports_dir}")


if __name__ == "__main__":
    main()

# Trino Plugin Index & Verification Matrix

A unified compatibility index and standalone Java 25 verification tool
(`trino-verify`) covering **all Trino plugins** - both built-in and
third-party - across connectors, functions/UDFs, event listeners, access
control, group providers, authenticators, blob caches, and runtime managers.

## Why this exists

Evaluating a Trino plugin today is harder than it should be:

1. **SPI churn**: Trino evolves `io.trino:trino-spi` without backward
   compatibility guarantees, so third-party plugins break across releases and
   users on older Trino versions struggle to find a compatible build.
2. **Fuzzy feature support**: Capabilities like pushdowns, auth methods, and
   data type mappings are rarely binary checkmarks (for example, precision
   coercions or partial DML support).
3. **Diverse plugin shapes**: `BaseConnectorTest` assumes TPC-H schemas and
   relational semantics, excluding specialized connectors (`trino-git`,
   `trino-cloud`, `trino-openapi`, Loki, Prometheus) and non-connector SPI
   plugins.
4. **Expensive external backends**: Live cloud accounts (Snowflake, BigQuery,
   AWS, Salesforce) cannot run centrally on every commit; disabling tests
   hides whether a plugin still works on the latest Trino release.

## Architecture

This repository combines **layered evidence tiers**, **published artifact
inspection**, **release-to-Trino matching**, and a **portable black-box
conformance runner** built natively on Java 25, JDK `java.lang.classfile`,
`trino-jdbc`, and Testcontainers:

- **Layer 1 - Zero-infra SPI & bytecode probe (`spi-check`)**: Uses the JDK 25
  `java.lang.classfile` API and platform reflection to verify binary linkage
  of every referenced `io.trino.spi.*` class, method, field, and descriptor
  against any `trino-spi` release from Maven Central. Dynamically discovers
  extension types from `io.trino.spi.Plugin`, detects strict
  `Versions.checkStrictSpiVersionMatch` guards, extracts
  `ConnectorFactory.getName()`, Airlift `@Config` properties, inferred auth
  methods, implemented `ConnectorMetadata` hooks, and registered functions.
- **Layer 2 - Published built-in indexer & release history (`index-builtin`,
  `scan-releases`, `find`)**: Inspects published Trino release artifacts
  directly (GitHub Release plugin ZIPs for Trino `>= 477` and Maven Central
  server POMs for historical releases `<= 476`) alongside third-party GitHub
  releases, with no local Trino source checkout or hardcoded connector tables.
- **Layer 3 - Modular black-box conformance (`verify`)**: Launches ephemeral
  Trino (and optional sidecar backend) containers via Testcontainers - or
  connects to any running Trino cluster via `trino-jdbc` - and executes opt-in
  profiles (`lifecycle`, `readonly`, `relational`, `dml-ddl`, `functions`)
  with per-plugin `quirks.toml` overlays (`hide`, `skip`, `partial_support`,
  `caveats`, `broken_upstream`).
- **Self-submitted reports**: Plugin maintainers or users with live cloud
  accounts run `trino-verify.jar verify` in their own CI and submit the
  schema-validated JSON report via PR. Every matrix row displays its evidence
  tier (`live`, `emulator`, `container`, `record_replay`, `spi_only`,
  `declared`), plugin version, and release date, while the details drawer
  shows run outcome, provenance, and verification timestamp.
- **Trust boundary**: `plugins/<id>/plugin.yaml` descriptors can declare
  container settings and sample verification queries (`sample_ptf_query`,
  non-connector SQL probes, and `dml_probe`). Live `--trino-url` DDL/DML
  mutations require an explicit CLI `--scratch-schema` (and skip schema-level
  `CREATE SCHEMA`), descriptor read queries on live clusters require
  `--allow-custom-sql`, and descriptor `dml_probe` write SQL on live clusters
  requires `--allow-custom-write-sql`.

## Quick start

Requires Java 25 (plus Docker or Podman for container-based verification).

Download the standalone shaded executable JAR from GitHub Releases:

```bash
gh release download -R nineinchnick/trino-plugin-index -p trino-verify.jar
chmod +x trino-verify.jar
```

Or build the executable JAR locally with Maven 3.9.8+:

```bash
mvn verify
cp target/trino-verify-*-executable.jar trino-verify.jar
```

Then run any subcommand directly:

```bash
# 1. Zero-infra SPI linkage check of any plugin ZIP across Trino releases
./trino-verify.jar spi-check \
  --bundle https://github.com/nineinchnick/trino-git/releases/download/v1.1/trino-git-1.1.zip \
  --trino-versions 476,480,482,483,484

# 2. Index built-in Trino plugins from published release artifacts
./trino-verify.jar index-builtin \
  --trino-version 484 \
  --registry-dir .

# 3. Scan GitHub releases of third-party plugins for version matching
./trino-verify.jar scan-releases \
  --registry-dir . \
  --limit 12 \
  --verify-spi-latest 3

# 4. Find plugin versions compatible with an older Trino release
./trino-verify.jar find \
  --trino-version 470 \
  --registry-dir .

# 5. Run container-based conformance verification for a plugin
./trino-verify.jar verify \
  --plugin plugins/postgresql/plugin.yaml \
  --trino-image docker.io/trinodb/trino:484 \
  --tier container \
  --output reports/postgresql/484/container.json

# 6. Or run against an already-running Trino cluster (e.g. live cloud)
./trino-verify.jar verify \
  --plugin plugins/snowflake/plugin.yaml \
  --trino-url http://localhost:8080 \
  --scratch-schema verify_scratch \
  --tier live \
  --backend-version "Snowflake 8.x" \
  --output reports/snowflake/484/live.json

# 7. Validate all descriptors/quirks/reports and rebuild matrix outputs
./trino-verify.jar validate --registry-dir .
./trino-verify.jar build-matrix --registry-dir . --deterministic
```

## Submitting a third-party plugin or live test report

1. Add `plugins/<id>/plugin.yaml` (validated against
   `schemas/plugin.schema.json`) and an optional `plugins/<id>/quirks.toml`
   (`schemas/quirks.schema.json`).
2. Run `./trino-verify.jar verify ... --output
   reports/<id>/<trino-version>/<tier>.json`.
3. Run `validate` and `build-matrix --deterministic`, then open a Pull
   Request.

Alternatively, third-party plugin repositories can call the reusable GitHub
Actions workflow on every release:

```yaml
jobs:
  trino-verify:
    needs: build
    uses: nineinchnick/trino-plugin-index/.github/workflows/verify-plugin-reusable.yml@v0.3.0
    with:
      plugin_yaml: .github/trino-plugin.yaml
      bundle_artifact_name: plugin-zip
      trino_version: "484"
      tier: emulator
```

This repository also ships `.github/workflows/runtime-verify.yml` (scheduled
weekly against the latest published Trino release and manually dispatchable)
to re-verify plugins with `verify_config`.

## Outputs

- **Interactive HTML matrix (GitHub Pages)**:
  [`docs/index.html`](docs/index.html)
- **Machine-readable JSON dataset**:
  [`docs/matrix-data.json`](docs/matrix-data.json)
- **Markdown summary table**: [`MATRIX.md`](MATRIX.md)

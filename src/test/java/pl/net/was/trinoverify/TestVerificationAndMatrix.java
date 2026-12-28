/*
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package pl.net.was.trinoverify;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import pl.net.was.trinoverify.builtin.BuiltinIndexer;
import pl.net.was.trinoverify.http.ArtifactClient;
import pl.net.was.trinoverify.model.MatrixDataset;
import pl.net.was.trinoverify.model.ObjectMappers;
import pl.net.was.trinoverify.model.PluginDescriptor.ArtifactDescriptor;
import pl.net.was.trinoverify.model.PluginDescriptor.VerifyConfig;
import pl.net.was.trinoverify.model.QuirksFile.QuirkOverride;
import pl.net.was.trinoverify.model.ReleaseHistory.PluginRelease;
import pl.net.was.trinoverify.model.RunOutcome;
import pl.net.was.trinoverify.model.SupportState;
import pl.net.was.trinoverify.model.VerificationReport.CheckResult;
import pl.net.was.trinoverify.model.VerificationTier;
import pl.net.was.trinoverify.releases.ReleaseScanner;
import pl.net.was.trinoverify.site.MatrixBuilder;
import pl.net.was.trinoverify.validate.RegistryValidator;
import pl.net.was.trinoverify.verify.VerificationRunner;

import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Map;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

final class TestVerificationAndMatrix
{
    private final ObjectMapper jsonMapper = ObjectMappers.jsonMapper();

    @Test
    void testExplainPlanHandlesScanFilterWithoutFalsePositives()
            throws Exception
    {
        JsonNode scanFilterNoConstraint = jsonMapper.readTree(
                """
                {
                  "0": {
                    "name": "Output",
                    "children": [
                      {
                        "name": "ScanFilterProject",
                        "descriptor": {
                          "table": "demo:default.commits",
                          "filterPredicate": "(author_name = VARCHAR 'alice')"
                        },
                        "details": []
                      }
                    ]
                  }
                }
                """);
        assertThat(VerificationRunner.analyzeExplainPlan(scanFilterNoConstraint, "filter", "", "").state())
                .isEqualTo(SupportState.UNSUPPORTED);

        JsonNode scanFilterWithConstraint = jsonMapper.readTree(
                """
                {
                  "0": {
                    "name": "ScanFilter",
                    "descriptor": {
                      "table": "demo:default.commits",
                      "constraint": "id=[1..10]",
                      "filterPredicate": "(name LIKE '%a%')"
                    },
                    "details": []
                  }
                }
                """);
        assertThat(VerificationRunner.analyzeExplainPlan(scanFilterWithConstraint, "filter", "", "").state())
                .isEqualTo(SupportState.PARTIAL);

        JsonNode absorbedFilter = jsonMapper.readTree(
                """
                {
                  "0": {
                    "name": "TableScan",
                    "descriptor": { "table": "pg:public.t", "constraint": "id=1" },
                    "outputs": [{"name": "id"}]
                  }
                }
                """);
        assertThat(VerificationRunner.analyzeExplainPlan(absorbedFilter, "filter", "", "").state())
                .isEqualTo(SupportState.FULL);
        assertThat(VerificationRunner.analyzeExplainPlan(absorbedFilter, "topn", "", "").state())
                .isEqualTo(SupportState.FULL);

        JsonNode topNInTrino = jsonMapper.readTree(
                """
                {
                  "0": {
                    "name": "TopN",
                    "children": [{"name": "TableScan", "outputs": [{"name": "id"}]}]
                  }
                }
                """);
        assertThat(VerificationRunner.analyzeExplainPlan(topNInTrino, "topn", "", "").state())
                .isEqualTo(SupportState.UNSUPPORTED);

        JsonNode filterProjectInTrino = jsonMapper.readTree(
                """
                {
                  "0": {
                    "name": "FilterProject",
                    "children": [{"name": "TableScan", "outputs": [{"name": "id"}]}]
                  }
                }
                """);
        assertThat(VerificationRunner.analyzeExplainPlan(filterProjectInTrino, "filter", "", "").state())
                .isEqualTo(SupportState.UNSUPPORTED);

        JsonNode dynamicFilterScan = jsonMapper.readTree(
                """
                {
                  "0": {
                    "name": "TableScan",
                    "descriptor": { "table": "iceberg:s.t" },
                    "details": ["dynamicFilter = {id -> df_0}"]
                  }
                }
                """);
        assertThat(VerificationRunner.analyzeExplainPlan(dynamicFilterScan, "dynamic_filter", "", "").state())
                .isEqualTo(SupportState.FULL);
    }

    @Test
    void testQuirksCannotUpgradeNegativeObservation()
    {
        Map<String, QuirkOverride> quirks = ImmutableMap.of(
                "readonly.filter_pushdown", new QuirkOverride(null, null, true, null, ImmutableList.of("partial note")));

        CheckResult fromUnsupported = VerificationRunner.applyQuirksToCheck(
                "readonly.filter_pushdown", "readonly", SupportState.UNSUPPORTED, "not pushed", 10, quirks);
        assertThat(fromUnsupported.state()).isEqualTo(SupportState.UNSUPPORTED);

        CheckResult fromFull = VerificationRunner.applyQuirksToCheck(
                "readonly.filter_pushdown", "readonly", SupportState.FULL, "pushed", 10, quirks);
        assertThat(fromFull.state()).isEqualTo(SupportState.PARTIAL);
    }

    @Test
    void testLiveScratchSchemaAndRunOutcomeGuards()
    {
        VerifyConfig descriptorConfig = VerifyConfig.builder().scratchSchema("public").build();
        assertThat(VerificationRunner.resolveScratchSchema(true, null, descriptorConfig)).isEmpty();
        assertThat(VerificationRunner.resolveScratchSchema(true, "verify_scratch", descriptorConfig)).isEqualTo("verify_scratch");
        assertThat(VerificationRunner.resolveScratchSchema(false, null, descriptorConfig)).isEqualTo("public");

        assertThat(VerificationRunner.computeRunOutcome(ImmutableList.of(
                new CheckResult("lifecycle.server_ready", "lifecycle", SupportState.FULL, 10, "ok", null),
                new CheckResult("lifecycle.plugin_extension", "lifecycle", SupportState.INCONCLUSIVE, 0, "no probe", null))))
                .isEqualTo(RunOutcome.INCONCLUSIVE);
        assertThat(VerificationRunner.computeRunOutcome(ImmutableList.of(
                new CheckResult("lifecycle.server_ready", "lifecycle", SupportState.FULL, 10, "ok", null),
                new CheckResult("readonly.select_limit", "readonly", SupportState.FULL, 10, "ok", null))))
                .isEqualTo(RunOutcome.PASSED);
        assertThat(VerificationRunner.computeRunOutcome(ImmutableList.of(
                new CheckResult("lifecycle.server_ready", "lifecycle", SupportState.FULL, 10, "ok", null),
                new CheckResult("lifecycle.current_groups", "lifecycle", SupportState.FULL, 10, "ok", null))))
                .isEqualTo(RunOutcome.PASSED);
        assertThat(VerificationRunner.computeRunOutcome(ImmutableList.of(
                new CheckResult("lifecycle.server_ready", "lifecycle", SupportState.FULL, 10, "ok", null),
                new CheckResult("lifecycle.access_control_enforcement", "lifecycle", SupportState.FULL, 10, "ok", null))))
                .isEqualTo(RunOutcome.PASSED);
        assertThat(VerificationRunner.computeRunOutcome(ImmutableList.of(
                new CheckResult("readonly.select_limit", "readonly", SupportState.FAILED, 10, "boom", null))))
                .isEqualTo(RunOutcome.FAILED);

        assertThat(VerificationRunner.classifyComplexTypeKind("array(varchar)")).isEqualTo("array");
        assertThat(VerificationRunner.classifyComplexTypeKind("MAP(VARCHAR, VARCHAR)")).isEqualTo("map");
        assertThat(VerificationRunner.classifyComplexTypeKind("row(name varchar, code integer)")).isEqualTo("row");
        assertThat(VerificationRunner.classifyComplexTypeKind("varchar")).isNull();
    }

    @Test
    void testGithubAuthUriAllowlist()
    {
        assertThat(ArtifactClient.isApprovedGithubAuthUri(URI.create("https://api.github.com/repos/trinodb/trino/releases"))).isTrue();
        assertThat(ArtifactClient.isApprovedGithubAuthUri(URI.create("https://raw.githubusercontent.com/org/repo/main/pom.xml"))).isTrue();
        assertThat(ArtifactClient.isApprovedGithubAuthUri(URI.create("http://api.github.com/repos/trinodb/trino/releases"))).isFalse();
        assertThat(ArtifactClient.isApprovedGithubAuthUri(URI.create("https://objects.githubusercontent.com/asset.zip"))).isFalse();
        assertThat(ArtifactClient.isApprovedGithubAuthUri(URI.create("https://example.com/plugin.zip"))).isFalse();
    }

    @Test
    void testParsePomResolvesPropertyReferences()
    {
        String pomXml =
                """
                <project>
                  <properties>
                    <trino.version>484</trino.version>
                    <dep.trino.version>${trino.version}</dep.trino.version>
                  </properties>
                  <dependencies>
                    <dependency>
                      <groupId>io.trino</groupId>
                      <artifactId>trino-spi</artifactId>
                      <version>${dep.trino.version}</version>
                    </dependency>
                  </dependencies>
                </project>
                """;
        assertThat(ReleaseScanner.parseTrinoVersionFromPom(pomXml)).contains("484");

        String parentPomXml =
                """
                <project>
                  <parent>
                    <groupId>io.trino</groupId>
                    <artifactId>trino-root</artifactId>
                    <version>484</version>
                  </parent>
                </project>
                """;
        assertThat(ReleaseScanner.parseTrinoVersionFromPom(parentPomXml)).contains("484");
    }

    @Test
    void testParseServerPomExtractsPluginIds()
    {
        String serverPom =
                """
                <project>
                  <dependencies>
                    <dependency>
                      <groupId>io.trino</groupId>
                      <artifactId>trino-postgresql</artifactId>
                      <type>zip</type>
                    </dependency>
                    <dependency>
                      <groupId>io.trino</groupId>
                      <artifactId>trino-kudu</artifactId>
                      <type>trino-plugin</type>
                    </dependency>
                    <dependency>
                      <groupId>io.trino</groupId>
                      <artifactId>trino-example-http</artifactId>
                      <type>zip</type>
                    </dependency>
                    <dependency>
                      <groupId>io.trino</groupId>
                      <artifactId>trino-main</artifactId>
                      <type>jar</type>
                    </dependency>
                  </dependencies>
                </project>
                """;
        assertThat(BuiltinIndexer.parseServerPomPluginIds(serverPom)).containsExactly("kudu", "postgresql");
    }

    @Test
    void testMatrixBuilderScopesMergingAndValidatesHistoricalInventory(@TempDir Path tempDir)
            throws Exception
    {
        Files.createDirectories(tempDir.resolve("plugins/demo"));
        Files.writeString(tempDir.resolve("plugins/demo/plugin.yaml"),
                """
                id: demo
                name: Demo
                plugin_types: [connector]
                source_type: third-party
                category: devops-infra
                repository: https://github.com/example/demo
                """,
                UTF_8);

        Files.createDirectories(tempDir.resolve("reports/demo/483"));
        Files.writeString(tempDir.resolve("reports/demo/483/container.json"),
                """
                {
                  "schema_version": "1.0",
                  "plugin_id": "demo",
                  "plugin_version": "v1.0",
                  "trino_version": "483",
                  "verification_tier": "container",
                  "run_outcome": "passed",
                  "generated_at": "2026-01-01T00:00:00Z",
                  "provenance": {"tool": "trino-verify/0.1.0"},
                  "capabilities": {"read": {"state": "full"}},
                  "checks": [{"id": "readonly.select_limit", "profile": "readonly", "state": "full"}]
                }
                """,
                UTF_8);

        Files.createDirectories(tempDir.resolve("reports/demo/484"));
        Files.writeString(tempDir.resolve("reports/demo/484/spi_only.json"),
                """
                {
                  "schema_version": "1.0",
                  "plugin_id": "demo",
                  "plugin_version": "v2.0",
                  "trino_version": "484",
                  "verification_tier": "spi_only",
                  "run_outcome": "passed",
                  "generated_at": "2026-02-01T00:00:00Z",
                  "capabilities": {"read": {"state": "partial"}},
                  "spi_compatibility": {"compatible": true, "checked_versions": []}
                }
                """,
                UTF_8);

        Files.writeString(tempDir.resolve("reports/trino-builtin-inventory.json"),
                """
                {
                  "schema_version": "1.0",
                  "generated_at": "2026-02-01T00:00:00Z",
                  "versions": {
                    "470": {"released_at": "2025-02-06", "plugin_ids": ["kudu"]}
                  }
                }
                """,
                UTF_8);

        MatrixBuilder builder = new MatrixBuilder();
        MatrixDataset dataset = builder.buildDataset(tempDir, true);
        assertThat(dataset.plugins()).hasSize(1);
        assertThat(dataset.plugins().getFirst().pluginVersion()).isEqualTo("v2.0");
        assertThat(dataset.plugins().getFirst().verificationTier()).isEqualTo(VerificationTier.SPI_ONLY);
        assertThat(dataset.plugins().getFirst().checks()).isNull();
        assertThat(dataset.plugins().getFirst().reports()).hasSize(2);
        assertThat(dataset.plugins().getFirst().reports())
                .filteredOn(report -> "483".equals(report.trinoVersion()))
                .singleElement()
                .satisfies(report -> {
                    assertThat(report.verificationTier()).isEqualTo(VerificationTier.CONTAINER);
                    assertThat(report.capabilities()).containsKey("read");
                    assertThat(report.capabilities().get("read").state()).isEqualTo(SupportState.FULL);
                    assertThat(report.checks()).hasSize(1);
                });

        assertThat(builder.findForTrinoVersion(tempDir, "470"))
                .extracting(MatrixBuilder.MatchResult::pluginId)
                .containsExactly("kudu (removed in newer Trino)");
        assertThat(builder.findForTrinoVersion(tempDir, "1")).isEmpty();
    }

    @Test
    void testValidatorRejectsMismatchedPaths(@TempDir Path tempDir)
            throws Exception
    {
        Path repoSchemas = Path.of("schemas");
        Files.createDirectories(tempDir.resolve("schemas"));
        for (String name : ImmutableList.of("plugin.schema.json", "quirks.schema.json", "report.schema.json", "releases.schema.json", "builtin-inventory.schema.json")) {
            Files.copy(repoSchemas.resolve(name), tempDir.resolve("schemas").resolve(name));
        }

        Files.createDirectories(tempDir.resolve("plugins/foo"));
        Files.writeString(tempDir.resolve("plugins/foo/plugin.yaml"),
                """
                id: bar
                name: Bar
                plugin_types: [connector]
                source_type: third-party
                category: utility
                repository: https://github.com/example/bar
                """,
                UTF_8);

        RegistryValidator validator = new RegistryValidator();
        RegistryValidator.ValidationResult result = validator.validate(tempDir);
        assertThat(result.errors()).anyMatch(error -> error.contains("does not match directory"));
    }

    @Test
    void testPluginSchemaValidatesDmlProbeConstraints(@TempDir Path tempDir)
            throws Exception
    {
        Path emptyDmlProbe = tempDir.resolve("empty-dml.yaml");
        Files.writeString(
                emptyDmlProbe,
                """
                id: demo
                name: Demo
                plugin_types: [connector]
                source_type: third-party
                category: api-saas
                repository: https://github.com/example/demo
                verify_config:
                  dml_probe: {}
                """,
                UTF_8);

        Path unverifiedInsert = tempDir.resolve("unverified-insert.yaml");
        Files.writeString(
                unverifiedInsert,
                """
                id: demo
                name: Demo
                plugin_types: [connector]
                source_type: third-party
                category: api-saas
                repository: https://github.com/example/demo
                verify_config:
                  dml_probe:
                    insert_sql: "INSERT INTO demo.default.t VALUES (1)"
                """,
                UTF_8);

        RegistryValidator validator = new RegistryValidator();
        assertThat(validator.validatePluginDescriptor(emptyDmlProbe)).isNotEmpty();
        assertThat(validator.validatePluginDescriptor(unverifiedInsert)).isNotEmpty();
    }

    @Test
    void testUpdateArtifactYamlBlockPreservesFormattingAndUpdatesNewerRelease()
    {
        String yaml =
                """
                id: trino-openapi
                artifact:
                  type: github-release-zip
                  repo: nineinchnick/trino-openapi
                  tag: v2.2
                  asset: trino-openapi-2.2.zip
                  url: https://github.com/nineinchnick/trino-openapi/releases/download/v2.2/trino-openapi-2.2.zip
                  target_trino_version: "484"
                  released_at: "2026-10-24"
                verify_config:
                  sample_schema: default
                """;
        ArtifactDescriptor current = new ArtifactDescriptor(
                "github-release-zip",
                "nineinchnick/trino-openapi",
                "v2.2",
                "trino-openapi-2.2.zip",
                "https://github.com/nineinchnick/trino-openapi/releases/download/v2.2/trino-openapi-2.2.zip",
                "484",
                "2026-10-24");
        PluginRelease newer = new PluginRelease(
                "v2.3",
                "2026-12-27",
                false,
                "https://github.com/nineinchnick/trino-openapi/releases/download/v2.3/trino-openapi-2.3.zip",
                "trino-openapi-2.3.zip",
                "484",
                ImmutableList.of("484"),
                null,
                null,
                true,
                null,
                null);

        assertThat(ReleaseScanner.updateArtifactYamlBlock(yaml, current, newer))
                .isPresent()
                .get()
                .asString()
                .contains("  tag: v2.3")
                .contains("  asset: trino-openapi-2.3.zip")
                .contains("  released_at: \"2026-12-27\"")
                .contains("verify_config:\n  sample_schema: default");

        PluginRelease older = new PluginRelease(
                "v2.1",
                "2026-10-20",
                false,
                "https://github.com/nineinchnick/trino-openapi/releases/download/v2.1/trino-openapi-2.1.zip",
                "trino-openapi-2.1.zip",
                "484",
                ImmutableList.of("484"),
                null,
                null,
                true,
                null,
                null);
        assertThat(ReleaseScanner.updateArtifactYamlBlock(yaml, current, older)).isEmpty();
    }

    @Test
    void testJsonMapperFormatsArraysOneElementPerLine()
            throws Exception
    {
        String formatted = jsonMapper.writeValueAsString(ImmutableMap.of(
                "missing_symbols", ImmutableList.of("io.trino.spi.A", "io.trino.spi.B")));
        assertThat(formatted).isEqualTo(
                """
                {
                  "missing_symbols" : [
                    "io.trino.spi.A",
                    "io.trino.spi.B"
                  ]
                }""");
    }

    @Test
    void testRoundDurationMs()
    {
        assertThat(ObjectMappers.roundDurationMs(-10)).isZero();
        assertThat(ObjectMappers.roundDurationMs(0)).isZero();
        assertThat(ObjectMappers.roundDurationMs(270)).isZero();
        assertThat(ObjectMappers.roundDurationMs(999)).isZero();
        assertThat(ObjectMappers.roundDurationMs(1_000)).isEqualTo(1_000L);
        assertThat(ObjectMappers.roundDurationMs(1_410)).isEqualTo(1_000L);
        assertThat(ObjectMappers.roundDurationMs(2_600)).isEqualTo(3_000L);
        assertThat(ObjectMappers.roundDurationMs(9_499)).isEqualTo(9_000L);
        assertThat(ObjectMappers.roundDurationMs(9_500)).isEqualTo(10_000L);
        assertThat(ObjectMappers.roundDurationMs(12_499)).isEqualTo(10_000L);
        assertThat(ObjectMappers.roundDurationMs(12_500)).isEqualTo(15_000L);
        assertThat(ObjectMappers.roundDurationMs(27_345)).isEqualTo(25_000L);
    }

    @Test
    void testStripTrinoQueryIds()
    {
        assertThat(ObjectMappers.stripTrinoQueryIds(null)).isNull();
        assertThat(ObjectMappers.stripTrinoQueryIds("")).isEmpty();
        assertThat(ObjectMappers.stripTrinoQueryIds("Query failed (#20261228_082027_00049_dp3ps): Unsupported column type: json"))
                .isEqualTo("Query failed: Unsupported column type: json");
        assertThat(ObjectMappers.stripTrinoQueryIds("Verified SELECT"))
                .isEqualTo("Verified SELECT");
    }

    @Test
    void testRoundTimestampToUtcDay()
    {
        assertThat(ObjectMappers.roundTimestampToUtcDay(Instant.parse("2026-12-28T09:32:23.123456Z")))
                .isEqualTo("2026-12-28T00:00:00Z");
        assertThat(ObjectMappers.roundTimestampToUtcDay(Instant.EPOCH))
                .isEqualTo("1970-01-01T00:00:00Z");
    }

    @Test
    void testWriteJsonIfSemanticallyChanged(@TempDir Path tempDir)
            throws Exception
    {
        Path target = tempDir.resolve("report.json");
        String initial = jsonMapper.writeValueAsString(ImmutableMap.of(
                "generated_at", "2026-12-27T00:00:00Z",
                "status", "passed"));
        assertThat(ObjectMappers.writeJsonIfSemanticallyChanged(target, jsonMapper, initial, ImmutableSet.of("generated_at")))
                .isTrue();

        String onlyTimestampChanged = jsonMapper.writeValueAsString(ImmutableMap.of(
                "generated_at", "2026-12-28T00:00:00Z",
                "status", "passed"));
        assertThat(ObjectMappers.writeJsonIfSemanticallyChanged(target, jsonMapper, onlyTimestampChanged, ImmutableSet.of("generated_at")))
                .isFalse();
        assertThat(Files.readString(target, UTF_8)).contains("2026-12-27T00:00:00Z");

        String statusChanged = jsonMapper.writeValueAsString(ImmutableMap.of(
                "generated_at", "2026-12-28T00:00:00Z",
                "status", "failed"));
        assertThat(ObjectMappers.writeJsonIfSemanticallyChanged(target, jsonMapper, statusChanged, ImmutableSet.of("generated_at")))
                .isTrue();
        assertThat(Files.readString(target, UTF_8))
                .contains("2026-12-28T00:00:00Z")
                .contains("failed");
    }
}

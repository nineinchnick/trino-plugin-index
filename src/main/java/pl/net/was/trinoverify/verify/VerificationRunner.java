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
package pl.net.was.trinoverify.verify;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import io.trino.jdbc.Row;
import io.trino.jdbc.RowField;
import org.intellij.lang.annotations.Language;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.Network;
import org.testcontainers.containers.wait.strategy.HttpWaitStrategy;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.trino.TrinoContainer;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;
import pl.net.was.trinoverify.builtin.BuiltinIndexer;
import pl.net.was.trinoverify.http.ArtifactClient;
import pl.net.was.trinoverify.model.ObjectMappers;
import pl.net.was.trinoverify.model.PluginDescriptor;
import pl.net.was.trinoverify.model.PluginDescriptor.ArtifactDescriptor;
import pl.net.was.trinoverify.model.PluginDescriptor.BackendContainerConfig;
import pl.net.was.trinoverify.model.PluginDescriptor.DeclaredCapability;
import pl.net.was.trinoverify.model.PluginDescriptor.DmlProbeConfig;
import pl.net.was.trinoverify.model.PluginDescriptor.VerifyConfig;
import pl.net.was.trinoverify.model.QuirksFile;
import pl.net.was.trinoverify.model.QuirksFile.QuirkOverride;
import pl.net.was.trinoverify.model.RunOutcome;
import pl.net.was.trinoverify.model.SupportState;
import pl.net.was.trinoverify.model.VerificationReport;
import pl.net.was.trinoverify.model.VerificationReport.CapabilityResult;
import pl.net.was.trinoverify.model.VerificationReport.CheckResult;
import pl.net.was.trinoverify.model.VerificationReport.Provenance;
import pl.net.was.trinoverify.model.VerificationReport.SpiVersionCheck;
import pl.net.was.trinoverify.model.VerificationReport.TypeMappingResult;
import pl.net.was.trinoverify.model.VerificationTier;
import pl.net.was.trinoverify.spi.SpiAnalyzer;

import java.io.IOException;
import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Array;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Struct;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.UUID;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import static com.google.common.collect.ImmutableList.toImmutableList;
import static java.nio.charset.StandardCharsets.UTF_8;
import static java.util.Objects.requireNonNull;

public final class VerificationRunner
{
    private static final int QUERY_TIMEOUT_SECONDS = 60;
    private static final int DEFAULT_MAX_ROWS = 500;
    private static final int SAMPLE_QUERY_MAX_ROWS = 5;
    private static final int TABLE_FUNCTION_MAX_ROWS = 10;
    private static final int SHOW_FUNCTIONS_MAX_ROWS = 10_000;
    private static final int TRINO_NOT_SUPPORTED_ERROR_CODE = 13;
    private static final int MAX_ERROR_MESSAGE_LENGTH = 180;
    private static final int MAX_CLEANUP_MESSAGE_LENGTH = 140;
    private static final int TEMP_SUFFIX_LENGTH = 12;
    private static final int TYPE_TEMP_SUFFIX_LENGTH = 8;
    private static final int FILE_MODE_READABLE = 0644;
    private static final int DIR_MODE_EXECUTABLE = 0755;
    private static final int MAX_STAGED_ENTRIES = 10_000;
    private static final int SERVER_READY_MAX_ATTEMPTS = 15;
    private static final long SERVER_READY_RETRY_MILLIS = 1_000L;
    private static final long DISCOVERY_SETTLE_MILLIS = 5_000L;
    private static final Duration BACKEND_STARTUP_TIMEOUT = Duration.ofSeconds(120);
    private static final double FLOAT_TOLERANCE = 1e-4;
    private static final long NANOS_PER_MILLISECOND = 1_000_000L;

    private static final Pattern SAFE_SQL_LITERAL = Pattern.compile(
            "^(?:-?\\d+(?:\\.\\d+)?|true|false|'(?:[^']|'')*'|DATE\\s+'\\d{4}-\\d{2}-\\d{2}'|TIMESTAMP\\s+'[^';-]+')$",
            Pattern.CASE_INSENSITIVE);

    private static final byte[] EXPECTED_VARBINARY = new byte[] {(byte) 0xDE, (byte) 0xAD, (byte) 0xBE, (byte) 0xEF};

    private static final List<TypeProbe> TYPE_PROBES = ImmutableList.of(
            new TypeProbe("boolean", "BOOLEAN", "true", false, value -> Boolean.TRUE.equals(value)),
            new TypeProbe("tinyint", "TINYINT", "TINYINT '7'", false, value -> exactIntegralEquals(value, 7)),
            new TypeProbe("smallint", "SMALLINT", "SMALLINT '123'", false, value -> exactIntegralEquals(value, 123)),
            new TypeProbe("integer", "INTEGER", "42", false, value -> exactIntegralEquals(value, 42)),
            new TypeProbe("bigint", "BIGINT", "BIGINT '9000000000'", false, value -> exactIntegralEquals(value, 9_000_000_000L)),
            new TypeProbe("real", "REAL", "REAL '1.5'", false, value -> doubleClose(value, 1.5)),
            new TypeProbe("double", "DOUBLE", "DOUBLE '3.25'", false, value -> doubleClose(value, 3.25)),
            new TypeProbe("decimal", "DECIMAL(10, 2)", "DECIMAL '123.45'", false, value -> decimalEquals(value, "123.45")),
            new TypeProbe("varchar", "VARCHAR", "'trino'", false, value -> "trino".equals(value)),
            new TypeProbe("char", "CHAR(5)", "CAST('abc' AS CHAR(5))", false, value -> value instanceof String text && text.trim().equals("abc")),
            new TypeProbe("varbinary", "VARBINARY", "X'deadbeef'", false, VerificationRunner::bytesMatchExpected),
            new TypeProbe("date", "DATE", "DATE '2026-01-15'", false, value -> value != null && value.toString().equals("2026-01-15")),
            new TypeProbe("time", "TIME(3)", "TIME '12:34:56.789'", false, value -> value != null && value.toString().startsWith("12:34:56")),
            new TypeProbe("timestamp_3", "TIMESTAMP(3)", "TIMESTAMP '2026-01-15 12:34:56.789'", false, value -> value != null && value.toString().contains("2026-01-15") && value.toString().contains("12:34:56.789")),
            new TypeProbe("timestamp_6", "TIMESTAMP(6)", "TIMESTAMP '2026-01-15 12:34:56.123456'", false, value -> value != null && value.toString().contains("2026-01-15") && value.toString().contains("12:34:56.123456")),
            new TypeProbe("timestamptz_3", "TIMESTAMP(3) WITH TIME ZONE", "TIMESTAMP '2026-01-15 12:34:56.789 UTC'", false, value -> value != null && value.toString().contains("2026-01-15") && value.toString().contains("12:34:56.789")),
            new TypeProbe("array", "ARRAY(INTEGER)", "ARRAY[1, 2, 3]", true, VerificationRunner::matchesExpectedArray),
            new TypeProbe("map", "MAP(VARCHAR, INTEGER)", "MAP(ARRAY['a'], ARRAY[1])", true, VerificationRunner::matchesExpectedMap),
            new TypeProbe("row", "ROW(a INTEGER, b VARCHAR)", "CAST(ROW(1, 'x') AS ROW(a INTEGER, b VARCHAR))", true, VerificationRunner::matchesExpectedRow),
            new TypeProbe("uuid", "UUID", "UUID '12151fd2-7586-11e9-8f9e-2a86e4085a59'", false, value -> value != null && "12151fd2-7586-11e9-8f9e-2a86e4085a59".equalsIgnoreCase(value.toString())));

    private final Map<String, NonConnectorProbe> nonConnectorProbes = ImmutableMap.of(
            "functions", this::probeFunctions,
            "group-provider", this::probeGroupProvider,
            "access-control", this::probeAccessControl);

    private static final Set<String> SUBSTANTIVE_LIFECYCLE_CHECKS = ImmutableSet.of(
            "lifecycle.show_functions",
            "lifecycle.current_groups",
            "lifecycle.access_control_enforcement");

    private final ArtifactClient artifactClient;
    private final SpiAnalyzer spiAnalyzer;
    private final ObjectMapper jsonMapper = ObjectMappers.jsonMapper();
    private final ObjectMapper tomlMapper = ObjectMappers.tomlMapper();

    public VerificationRunner(ArtifactClient artifactClient, SpiAnalyzer spiAnalyzer)
    {
        this.artifactClient = requireNonNull(artifactClient, "artifactClient is null");
        this.spiAnalyzer = requireNonNull(spiAnalyzer, "spiAnalyzer is null");
    }

    public VerificationReport run(VerifyOptions options)
            throws IOException, InterruptedException, SQLException
    {
        boolean hasLiveUrl = options.trinoUrl() != null && !options.trinoUrl().isBlank();
        boolean hasContainerImage = options.trinoImage() != null && !options.trinoImage().isBlank();
        if (hasLiveUrl && hasContainerImage) {
            throw new IllegalArgumentException("Specify either --trino-url or --trino-image, not both");
        }

        PluginDescriptor descriptor = options.descriptor();
        Map<String, QuirkOverride> quirks = loadQuirks(options.quirksPath());

        // Avoid downloading third-party bundles for live checks unless SPI versions are explicitly requested
        boolean needsBundle = hasContainerImage || !options.spiVersions().isEmpty();
        Path bundlePath = needsBundle ? resolveBundle(options) : null;
        SpiAnalyzer.BundleAnalysis spiAnalysis = null;
        if (bundlePath != null && !options.spiVersions().isEmpty()) {
            spiAnalysis = spiAnalyzer.analyzeBundle(bundlePath, options.spiVersions(), descriptor.id());
        }

        Set<String> authMethods = new LinkedHashSet<>(descriptor.effectiveAuthMethods());
        if (spiAnalysis != null) {
            authMethods.addAll(spiAnalysis.authMethods());
        }

        if (!hasLiveUrl && !hasContainerImage) {
            if (spiAnalysis == null || spiAnalysis.checkedVersions().isEmpty()) {
                throw new IllegalArgumentException("SPI-only verification requires both --spi-versions and a plugin bundle");
            }
            return buildSpiOnlyReport(descriptor, spiAnalysis, ImmutableList.copyOf(authMethods), options);
        }

        String catalogName = (options.catalogOverride() != null && !options.catalogOverride().isBlank())
                ? options.catalogOverride()
                : descriptor.id().replace('-', '_');

        List<CheckResult> checks = new ArrayList<>();
        List<TypeMappingResult> typeMappings = new ArrayList<>();
        Map<String, CapabilityResult> capabilities;
        String trinoVersion;
        String detectedBackendVersion = options.backendVersion();

        if (hasLiveUrl) {
            try (Connection connection = openJdbcConnection(options.trinoUrl(), options.trinoUser())) {
                trinoVersion = queryServerVersion(connection);
                capabilities = executeProfiles(
                        connection,
                        catalogName,
                        descriptor,
                        quirks,
                        checks,
                        typeMappings,
                        true,
                        options.scratchSchema(),
                        options.allowCustomSql());
            }
        }
        else {
            VerifyConfig verifyConfig = descriptor.verifyConfig();
            Map<String, String> catalogProperties = new LinkedHashMap<>();
            if (verifyConfig != null && verifyConfig.catalogProperties() != null) {
                catalogProperties.putAll(verifyConfig.catalogProperties());
            }
            if (descriptor.isConnector() && catalogProperties.isEmpty()) {
                String connectorName = descriptor.connectorName() != null ? descriptor.connectorName() : descriptor.id();
                catalogProperties.put("connector.name", connectorName);
            }

            try (ManagedEnvironment environment = startContainers(
                    options.trinoImage(),
                    descriptor,
                    catalogName,
                    catalogProperties,
                    bundlePath,
                    verifyConfig)) {
                if ((detectedBackendVersion == null || detectedBackendVersion.isBlank()) && environment.backendVersion() != null) {
                    detectedBackendVersion = environment.backendVersion();
                }
                try (Connection connection = openJdbcConnection(environment.jdbcUrl(), options.trinoUser())) {
                    trinoVersion = queryServerVersion(connection);
                    waitForActiveWorker(connection);
                    capabilities = executeProfiles(
                            connection,
                            catalogName,
                            descriptor,
                            quirks,
                            checks,
                            typeMappings,
                            false,
                            options.scratchSchema(),
                            true);
                }
            }
        }

        Map<String, String> trinoDates = artifactClient.fetchTrinoReleaseDates();
        String trinoReleasedAt = trinoDates.getOrDefault(trinoVersion, "");
        VersionAndDate pluginMetadata = resolvePluginVersion(descriptor, options, trinoVersion, trinoReleasedAt);

        VerificationReport.Builder builder = VerificationReport.builder(
                        descriptor.id(),
                        trinoVersion,
                        options.verificationTier(),
                        DateTimeFormatter.ISO_INSTANT.format(Instant.now().atOffset(ZoneOffset.UTC)))
                .pluginTypes(descriptor.pluginTypes())
                .pluginVersion(pluginMetadata.version())
                .pluginReleasedAt(pluginMetadata.releasedAt())
                .trinoReleasedAt(trinoReleasedAt)
                .backendVersion(detectedBackendVersion)
                .runOutcome(computeRunOutcome(checks))
                .provenance(buildProvenance(options))
                .authMethods(ImmutableList.copyOf(authMethods))
                .capabilities(capabilities)
                .checks(checks);

        if (spiAnalysis != null) {
            builder.spiCompatibility(BuiltinIndexer.toSpiCompatibility(spiAnalysis));
        }
        if (!typeMappings.isEmpty()) {
            builder.typeMappings(typeMappings);
        }
        return builder.build();
    }

    public static PlanAnalysis analyzeExplainPlan(
            JsonNode planJson,
            String checkKind,
            String projectedColumn,
            String unselectedColumn)
    {
        if (planJson == null || planJson.isNull()) {
            return new PlanAnalysis(SupportState.UNKNOWN, "EXPLAIN (FORMAT JSON) unavailable");
        }
        List<JsonNode> nodes = collectPlanNodes(planJson);
        if (nodes.isEmpty()) {
            return new PlanAnalysis(SupportState.UNKNOWN, "Unrecognized EXPLAIN JSON structure");
        }

        List<String> nodeNames = nodes.stream()
                .map(node -> node.path("name").asText(""))
                .collect(toImmutableList());
        List<JsonNode> scanNodes = nodes.stream()
                .filter(node -> {
                    String name = node.path("name").asText("");
                    return name.contains("TableScan") || name.contains("ScanFilter") || name.contains("ScanProject");
                })
                .collect(toImmutableList());
        if (scanNodes.isEmpty()) {
            return new PlanAnalysis(SupportState.UNKNOWN, "No TableScan node found in plan");
        }

        return switch (checkKind) {
            case "projection" -> analyzeProjectionPlan(scanNodes, projectedColumn, unselectedColumn);
            case "filter" -> analyzeFilterPlan(nodes, scanNodes);
            case "limit" -> analyzeLimitPlan(nodeNames);
            case "aggregation" -> {
                boolean hasAggregation = nodeNames.stream().anyMatch(name -> name.contains("Aggregate") || name.contains("Aggregation"));
                if (hasAggregation) {
                    yield new PlanAnalysis(SupportState.UNSUPPORTED, "Aggregation evaluated in Trino");
                }
                yield new PlanAnalysis(SupportState.FULL, "Aggregation pushed down into TableScan");
            }
            case "join" -> {
                boolean hasJoin = nodeNames.stream().anyMatch(name -> name.contains("Join"));
                if (hasJoin) {
                    yield new PlanAnalysis(SupportState.UNSUPPORTED, "Join evaluated in Trino");
                }
                yield new PlanAnalysis(SupportState.FULL, "Join pushed down into connector");
            }
            default -> new PlanAnalysis(SupportState.UNKNOWN, "Unknown EXPLAIN check kind %s".formatted(checkKind));
        };
    }

    public static CheckResult applyQuirksToCheck(
            String checkId,
            String profile,
            SupportState observedState,
            String detail,
            long durationMs,
            Map<String, QuirkOverride> quirks)
    {
        QuirkOverride override = quirks.get(checkId);
        List<String> caveats = override == null ? ImmutableList.of() : override.caveats();
        SupportState finalState = observedState;
        // Quirks may downgrade FULL -> PARTIAL with caveats, never upgrade negative observations
        if (observedState == SupportState.FULL
                && override != null
                && (override.isPartialSupport() || !caveats.isEmpty())) {
            finalState = SupportState.PARTIAL;
        }
        return new CheckResult(checkId, profile, finalState, durationMs, detail, caveats);
    }

    public static String resolveScratchSchema(boolean liveExternal, String scratchSchemaArgument, VerifyConfig verifyConfig)
    {
        if (scratchSchemaArgument != null && !scratchSchemaArgument.isBlank()) {
            return scratchSchemaArgument.trim();
        }
        // Live clusters require an explicit CLI --scratch-schema to avoid mutating shared schemas
        if (liveExternal) {
            return "";
        }
        if (verifyConfig != null && verifyConfig.scratchSchema() != null) {
            return verifyConfig.scratchSchema().trim();
        }
        return "";
    }

    public static String classifyComplexTypeKind(String trinoType)
    {
        if (trinoType == null) {
            return null;
        }
        String normalized = trinoType.trim().toLowerCase(Locale.ROOT);
        if (normalized.startsWith("array(")) {
            return "array";
        }
        if (normalized.startsWith("map(")) {
            return "map";
        }
        if (normalized.startsWith("row(")) {
            return "row";
        }
        return null;
    }

    private static PlanAnalysis analyzeProjectionPlan(List<JsonNode> scanNodes, String projectedColumn, String unselectedColumn)
    {
        Set<String> outputs = new LinkedHashSet<>();
        for (JsonNode scanNode : scanNodes) {
            for (JsonNode output : scanNode.path("outputs")) {
                if (output.isObject()) {
                    String name = output.path("name").asText("");
                    if (!name.isBlank()) {
                        outputs.add(name);
                    }
                }
            }
        }
        if (!outputs.isEmpty()) {
            boolean hasSelected = outputs.contains(projectedColumn);
            boolean hasUnselected = outputs.contains(unselectedColumn);
            if (hasSelected && !hasUnselected) {
                return new PlanAnalysis(SupportState.FULL, "TableScan projected only %s".formatted(projectedColumn));
            }
            if (hasSelected && hasUnselected) {
                return new PlanAnalysis(SupportState.UNSUPPORTED, "TableScan retained unselected column %s".formatted(unselectedColumn));
            }
        }
        return new PlanAnalysis(SupportState.UNKNOWN, "Could not determine scanned columns from plan outputs");
    }

    private static PlanAnalysis analyzeFilterPlan(List<JsonNode> nodes, List<JsonNode> scanNodes)
    {
        boolean hasResidualFilter = false;
        for (JsonNode node : nodes) {
            String name = node.path("name").asText("");
            if (name.equals("Filter") || (name.contains("ScanFilter") && nodeHasFilterPredicate(node))) {
                hasResidualFilter = true;
                break;
            }
        }
        boolean hasScanConstraint = false;
        for (JsonNode scanNode : scanNodes) {
            JsonNode descriptorNode = scanNode.path("descriptor");
            if (descriptorNode.isObject()) {
                for (Map.Entry<String, JsonNode> entry : descriptorNode.properties()) {
                    String keyLower = entry.getKey().toLowerCase(Locale.ROOT);
                    if (keyLower.contains("filterpredicate")) {
                        continue;
                    }
                    String valueText = entry.getValue().asText("").trim();
                    if ((keyLower.contains("constraint") || keyLower.contains("tupledomain"))
                            && !valueText.isBlank()
                            && !valueText.equalsIgnoreCase("ALL")
                            && !valueText.equals("{}")) {
                        hasScanConstraint = true;
                        break;
                    }
                }
            }
            if (!hasScanConstraint) {
                for (JsonNode detail : scanNode.path("details")) {
                    String lower = detail.asText("").trim().toLowerCase(Locale.ROOT);
                    if (lower.startsWith("constraint:") || lower.startsWith("tupledomain:") || lower.contains("::[")) {
                        hasScanConstraint = true;
                        break;
                    }
                }
            }
        }
        if (!hasResidualFilter) {
            return new PlanAnalysis(SupportState.FULL, "Filter absorbed into TableScan");
        }
        if (hasScanConstraint) {
            return new PlanAnalysis(SupportState.PARTIAL, "Constraint pushed to connector with residual Trino Filter");
        }
        return new PlanAnalysis(SupportState.UNSUPPORTED, "Filter evaluated in Trino (not pushed down)");
    }

    private static PlanAnalysis analyzeLimitPlan(List<String> nodeNames)
    {
        boolean hasLimit = nodeNames.stream().anyMatch(name -> name.contains("Limit") || name.contains("TopN"));
        if (!hasLimit) {
            return new PlanAnalysis(SupportState.FULL, "LIMIT absorbed into TableScan");
        }
        if (nodeNames.stream().anyMatch(name -> name.contains("LimitPartial"))) {
            return new PlanAnalysis(SupportState.PARTIAL, "Partial limit pushdown");
        }
        return new PlanAnalysis(SupportState.UNSUPPORTED, "LIMIT evaluated in Trino");
    }

    private Map<String, CapabilityResult> executeProfiles(
            Connection connection,
            String catalog,
            PluginDescriptor descriptor,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            List<TypeMappingResult> typeMappings,
            boolean liveExternal,
            String scratchSchemaArgument,
            boolean allowCustomSql)
    {
        if (!descriptor.isConnector()) {
            return executeNonConnectorChecks(connection, descriptor, quirks, checks);
        }

        List<String> profiles = descriptor.effectiveProfiles();
        VerifyConfig verifyConfig = descriptor.verifyConfig();
        String sampleSchema = verifyConfig != null && verifyConfig.sampleSchema() != null ? verifyConfig.sampleSchema() : "";
        String sampleTable = verifyConfig != null && verifyConfig.sampleTable() != null ? verifyConfig.sampleTable() : "";
        String effectiveScratch = resolveScratchSchema(liveExternal, scratchSchemaArgument, verifyConfig);

        Map<String, CapabilityResult> capabilities = new LinkedHashMap<>();
        LifecycleInfo lifecycle = runLifecycleProfile(connection, catalog, sampleSchema, sampleTable, quirks, checks);
        if (!lifecycle.catalogFound()) {
            for (String key : ObjectMappers.CANONICAL_CAPABILITY_KEYS) {
                capabilities.put(key, CapabilityResult.of(
                        SupportState.FAILED,
                        "lifecycle",
                        ImmutableList.of("Catalog '%s' was not found in SHOW CATALOGS".formatted(catalog)),
                        null));
            }
            return ImmutableMap.copyOf(capabilities);
        }

        String effectiveSchema = !sampleSchema.isBlank() ? sampleSchema : lifecycle.schema();
        String effectiveTable = !sampleTable.isBlank() ? sampleTable : lifecycle.table();
        String createdProbeTable = null;
        boolean controlledInsertedData = false;

        if (profiles.contains("dml-ddl")) {
            String targetSchema = !effectiveScratch.isBlank() ? effectiveScratch : (liveExternal ? "" : effectiveSchema);
            if (targetSchema.isBlank()) {
                List<String> caveats = ImmutableList.of("Skipped on live cluster without explicit --scratch-schema");
                capabilities.put("dml_write", CapabilityResult.of(SupportState.UNKNOWN, "dml-ddl", caveats, null));
                capabilities.put("ddl", CapabilityResult.of(SupportState.UNKNOWN, "dml-ddl", caveats, null));
                capabilities.put("views_mv", CapabilityResult.of(SupportState.UNKNOWN, "dml-ddl", caveats, null));
            }
            else {
                boolean keepSample = effectiveTable.isBlank() && (profiles.contains("readonly") || profiles.contains("relational"));
                DmlProfileResult dmlResult = runDmlDdlProfile(
                        connection,
                        catalog,
                        targetSchema,
                        verifyConfig,
                        quirks,
                        checks,
                        capabilities,
                        typeMappings,
                        keepSample,
                        liveExternal,
                        allowCustomSql);
                createdProbeTable = dmlResult.probeTable();
                controlledInsertedData = dmlResult.insertedRowsSurvive();
            }
        }

        try {
            String probeSchema = effectiveSchema;
            String probeTable = effectiveTable;
            List<ColumnDefinition> probeColumns = lifecycle.columns();
            if (probeTable.isBlank() && createdProbeTable != null) {
                probeSchema = !effectiveScratch.isBlank() ? effectiveScratch : effectiveSchema;
                probeTable = createdProbeTable;
                probeColumns = ImmutableList.of(new ColumnDefinition("id", "integer"), new ColumnDefinition("name", "varchar"));
            }

            if (profiles.contains("readonly") && !probeSchema.isBlank() && !probeTable.isBlank()) {
                runReadonlyProfile(
                        connection,
                        catalog,
                        probeSchema,
                        probeTable,
                        probeColumns,
                        verifyConfig,
                        quirks,
                        checks,
                        capabilities,
                        controlledInsertedData,
                        allowCustomSql);
                if (typeMappings.isEmpty() && !probeColumns.isEmpty()) {
                    runExistingTableTypeProbes(
                            connection,
                            catalog,
                            probeSchema,
                            probeTable,
                            probeColumns,
                            quirks,
                            checks,
                            typeMappings,
                            capabilities);
                }
            }
            else if (!profiles.contains("readonly")) {
                capabilities.put("read", CapabilityResult.of(SupportState.NA, "readonly", ImmutableList.of("Not a read connector"), null));
                capabilities.put("filter_pushdown", CapabilityResult.of(SupportState.NA, "readonly", null, null));
                capabilities.put("projection_pushdown", CapabilityResult.of(SupportState.NA, "readonly", null, null));
            }
            else {
                List<String> noTable = ImmutableList.of("No sample table available");
                capabilities.putIfAbsent("read", CapabilityResult.of(SupportState.UNKNOWN, "readonly", noTable, null));
                capabilities.putIfAbsent("filter_pushdown", CapabilityResult.of(SupportState.UNKNOWN, "readonly", noTable, null));
                capabilities.putIfAbsent("projection_pushdown", CapabilityResult.of(SupportState.UNKNOWN, "readonly", noTable, null));
            }

            if (profiles.contains("relational") && !probeSchema.isBlank() && !probeTable.isBlank()) {
                runRelationalProfile(connection, catalog, probeSchema, probeTable, probeColumns, quirks, checks, capabilities);
            }
            else if (!profiles.contains("relational")) {
                for (String key : ImmutableList.of("limit_pushdown", "aggregation_pushdown", "join_pushdown", "complex_types")) {
                    capabilities.putIfAbsent(key, CapabilityResult.of(SupportState.NA, "relational", null, null));
                }
            }
            else {
                List<String> noTable = ImmutableList.of("No sample table available");
                for (String key : ImmutableList.of("limit_pushdown", "aggregation_pushdown", "join_pushdown", "complex_types")) {
                    capabilities.putIfAbsent(key, CapabilityResult.of(SupportState.UNKNOWN, "relational", noTable, null));
                }
            }
        }
        finally {
            if (createdProbeTable != null) {
                String dropSchema = !effectiveScratch.isBlank() ? effectiveScratch : effectiveSchema;
                safeDrop(connection, "TABLE", qualifiedTableName(catalog, dropSchema, createdProbeTable), checks, "dml_ddl.cleanup_sample_table");
            }
        }

        if (!profiles.contains("dml-ddl")) {
            capabilities.putIfAbsent("dml_write", CapabilityResult.of(SupportState.NA, "dml-ddl", null, null));
            capabilities.putIfAbsent("ddl", CapabilityResult.of(SupportState.NA, "dml-ddl", null, null));
            capabilities.putIfAbsent("views_mv", CapabilityResult.of(SupportState.NA, "dml-ddl", null, null));
        }

        if (profiles.contains("functions")) {
            runFunctionsProfile(connection, verifyConfig, quirks, checks, capabilities, liveExternal, allowCustomSql);
        }
        else {
            capabilities.put("table_functions", CapabilityResult.of(SupportState.NA, "functions", null, null));
        }

        for (Map.Entry<String, DeclaredCapability> entry : descriptor.effectiveDeclaredCapabilities().entrySet()) {
            if (!capabilities.containsKey(entry.getKey())) {
                DeclaredCapability declared = entry.getValue();
                capabilities.put(entry.getKey(), CapabilityResult.of(
                        declared.state(),
                        null,
                        declared.caveats(),
                        "Declared in plugin.yaml"));
            }
        }
        capabilities.putIfAbsent("fte", CapabilityResult.of(SupportState.UNKNOWN, "lifecycle", null, null));
        return ImmutableMap.copyOf(capabilities);
    }

    private LifecycleInfo runLifecycleProfile(
            Connection connection,
            String catalog,
            String sampleSchema,
            String sampleTable,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks)
    {
        boolean[] catalogFound = {false};
        checks.add(runObservedCheck("lifecycle.show_catalogs", "lifecycle", quirks, () -> {
            List<List<Object>> rows = executeQuery(connection, "SHOW CATALOGS", DEFAULT_MAX_ROWS).rows();
            Set<String> catalogs = new LinkedHashSet<>();
            for (List<Object> row : rows) {
                if (!row.isEmpty() && row.getFirst() != null) {
                    catalogs.add(row.getFirst().toString().toLowerCase(Locale.ROOT));
                }
            }
            if (catalogs.contains(catalog.toLowerCase(Locale.ROOT))) {
                catalogFound[0] = true;
                return new Observed(SupportState.FULL, "Found catalog %s".formatted(catalog));
            }
            return new Observed(SupportState.FAILED, "Catalog '%s' not found; available: %s".formatted(catalog, String.join(", ", catalogs)));
        }));

        if (!catalogFound[0]) {
            return new LifecycleInfo(false, "", "", ImmutableList.of());
        }

        List<String> schemas = new ArrayList<>();
        checks.add(runObservedCheck("lifecycle.show_schemas", "lifecycle", quirks, () -> {
            List<List<Object>> rows = executeQuery(connection, "SHOW SCHEMAS FROM %s".formatted(quoteIdentifier(catalog)), DEFAULT_MAX_ROWS).rows();
            for (List<Object> row : rows) {
                if (!row.isEmpty() && row.getFirst() != null) {
                    String schemaName = row.getFirst().toString();
                    if (!schemaName.equalsIgnoreCase("information_schema")) {
                        schemas.add(schemaName);
                    }
                }
            }
            return new Observed(SupportState.FULL, "%d schema(s)".formatted(schemas.size()));
        }));

        String chosenSchema = !sampleSchema.isBlank() ? sampleSchema : (schemas.isEmpty() ? "" : schemas.getFirst());
        String[] chosenTable = {sampleTable};

        if (!chosenSchema.isBlank()) {
            checks.add(runObservedCheck("lifecycle.show_tables", "lifecycle", quirks, () -> {
                String sql = "SHOW TABLES FROM %s.%s".formatted(quoteIdentifier(catalog), quoteIdentifier(chosenSchema));
                List<List<Object>> rows = executeQuery(connection, sql, DEFAULT_MAX_ROWS).rows();
                if (chosenTable[0].isBlank() && !rows.isEmpty() && !rows.getFirst().isEmpty()) {
                    chosenTable[0] = String.valueOf(rows.getFirst().getFirst());
                }
                return new Observed(SupportState.FULL, "%d table(s) in %s".formatted(rows.size(), chosenSchema));
            }));
        }

        List<ColumnDefinition> columns = new ArrayList<>();
        if (!chosenSchema.isBlank() && !chosenTable[0].isBlank()) {
            String targetTable = chosenTable[0];
            checks.add(runObservedCheck("lifecycle.describe_table", "lifecycle", quirks, () -> {
                String sql = "DESCRIBE %s".formatted(qualifiedTableName(catalog, chosenSchema, targetTable));
                List<List<Object>> rows = executeQuery(connection, sql, DEFAULT_MAX_ROWS).rows();
                for (List<Object> row : rows) {
                    if (row.size() >= 2 && row.get(0) != null && row.get(1) != null) {
                        columns.add(new ColumnDefinition(row.get(0).toString(), row.get(1).toString()));
                    }
                }
                return new Observed(SupportState.FULL, "%d column(s)".formatted(columns.size()));
            }));
        }
        return new LifecycleInfo(true, chosenSchema, chosenTable[0], ImmutableList.copyOf(columns));
    }

    private void runReadonlyProfile(
            Connection connection,
            String catalog,
            String schema,
            String table,
            List<ColumnDefinition> columns,
            VerifyConfig verifyConfig,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            Map<String, CapabilityResult> capabilities,
            boolean controlledInsertedData,
            boolean allowCustomSql)
    {
        String qualifiedTable = qualifiedTableName(catalog, schema, table);
        String selectSql = "SELECT * FROM %s LIMIT %d".formatted(qualifiedTable, SAMPLE_QUERY_MAX_ROWS);
        CheckResult readCheck = runObservedCheck("readonly.select_limit", "readonly", quirks, () -> {
            QueryResult result = executeQuery(connection, selectSql, SAMPLE_QUERY_MAX_ROWS);
            return new Observed(SupportState.FULL, "%d row(s)".formatted(result.rows().size()));
        });
        checks.add(readCheck);
        capabilities.put("read", CapabilityResult.of(readCheck.state(), "readonly", readCheck.caveats(), selectSql));

        if (columns.size() >= 2) {
            String firstColumn = columns.get(0).name();
            String secondColumn = columns.get(1).name();
            CheckResult pruningCheck = runObservedCheck("readonly.column_pruning", "readonly", quirks, () -> {
                String sql = "SELECT %s FROM %s LIMIT %d".formatted(quoteIdentifier(firstColumn), qualifiedTable, SAMPLE_QUERY_MAX_ROWS);
                PlanAnalysis analysis = analyzeExplainPlan(explainJson(connection, sql), "projection", firstColumn, secondColumn);
                return new Observed(analysis.state(), analysis.detail());
            });
            checks.add(pruningCheck);
            capabilities.put("projection_pushdown", CapabilityResult.of(
                    pruningCheck.state(), "readonly", pruningCheck.caveats(), pruningCheck.detail()));
        }
        else {
            capabilities.put("projection_pushdown", CapabilityResult.of(
                    SupportState.UNKNOWN, "readonly", ImmutableList.of("Sample table has fewer than 2 columns"), null));
        }

        String filterColumn = verifyConfig != null && verifyConfig.sampleFilterColumn() != null ? verifyConfig.sampleFilterColumn().trim() : "";
        String filterLiteral = verifyConfig != null && verifyConfig.sampleFilterLiteral() != null ? verifyConfig.sampleFilterLiteral().trim() : "";
        if (!filterColumn.isBlank() && !filterLiteral.isBlank()) {
            if (!allowCustomSql && !SAFE_SQL_LITERAL.matcher(filterLiteral).matches()) {
                capabilities.put("filter_pushdown", CapabilityResult.of(
                        SupportState.UNKNOWN,
                        "readonly",
                        ImmutableList.of("Unsafe sample_filter_literal rejected without --allow-custom-sql"),
                        null));
                return;
            }
            CheckResult filterCheck = runObservedCheck("readonly.filter_pushdown", "readonly", quirks, () -> {
                String sql = "SELECT * FROM %s WHERE %s = %s LIMIT %d"
                        .formatted(qualifiedTable, quoteIdentifier(filterColumn), filterLiteral, SAMPLE_QUERY_MAX_ROWS);
                JsonNode plan = explainJson(connection, sql);
                QueryResult result = executeQuery(connection, sql, SAMPLE_QUERY_MAX_ROWS);
                if (controlledInsertedData && result.rows().isEmpty()) {
                    return new Observed(SupportState.FAILED, "Filter query matched 0 rows on controlled probe table");
                }
                PlanAnalysis analysis = analyzeExplainPlan(plan, "filter", "", "");
                return new Observed(analysis.state(), analysis.detail());
            });
            checks.add(filterCheck);
            capabilities.put("filter_pushdown", CapabilityResult.of(
                    filterCheck.state(), "readonly", filterCheck.caveats(), filterCheck.detail()));
        }
        else {
            capabilities.put("filter_pushdown", CapabilityResult.of(
                    SupportState.UNKNOWN,
                    "readonly",
                    ImmutableList.of("Configure sample_filter_column and sample_filter_literal to probe filter pushdown"),
                    null));
        }
    }

    private void runRelationalProfile(
            Connection connection,
            String catalog,
            String schema,
            String table,
            List<ColumnDefinition> columns,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            Map<String, CapabilityResult> capabilities)
    {
        String qualifiedTable = qualifiedTableName(catalog, schema, table);

        CheckResult limitCheck = runObservedCheck("relational.limit_pushdown", "relational", quirks, () -> {
            String sql = "SELECT * FROM %s LIMIT %d".formatted(qualifiedTable, SAMPLE_QUERY_MAX_ROWS);
            PlanAnalysis analysis = analyzeExplainPlan(explainJson(connection, sql), "limit", "", "");
            return new Observed(analysis.state(), analysis.detail());
        });
        checks.add(limitCheck);
        capabilities.put("limit_pushdown", CapabilityResult.of(
                limitCheck.state(), "relational", limitCheck.caveats(), limitCheck.detail()));

        CheckResult aggregationCheck = runObservedCheck("relational.aggregation_pushdown", "relational", quirks, () -> {
            String sql = "SELECT count(*) FROM %s".formatted(qualifiedTable);
            PlanAnalysis analysis = analyzeExplainPlan(explainJson(connection, sql), "aggregation", "", "");
            return new Observed(analysis.state(), analysis.detail());
        });
        checks.add(aggregationCheck);
        capabilities.put("aggregation_pushdown", CapabilityResult.of(
                aggregationCheck.state(), "relational", aggregationCheck.caveats(), aggregationCheck.detail()));

        if (!columns.isEmpty()) {
            String joinColumn = columns.getFirst().name();
            CheckResult joinCheck = runObservedCheck("relational.join_pushdown", "relational", quirks, () -> {
                String quoted = quoteIdentifier(joinColumn);
                String sql = "SELECT a.%s FROM %s a JOIN %s b ON a.%s = b.%s LIMIT %d"
                        .formatted(quoted, qualifiedTable, qualifiedTable, quoted, quoted, SAMPLE_QUERY_MAX_ROWS);
                PlanAnalysis analysis = analyzeExplainPlan(explainJson(connection, sql), "join", "", "");
                return new Observed(analysis.state(), analysis.detail());
            });
            checks.add(joinCheck);
            capabilities.put("join_pushdown", CapabilityResult.of(
                    joinCheck.state(), "relational", joinCheck.caveats(), joinCheck.detail()));
        }
        else {
            capabilities.put("join_pushdown", CapabilityResult.of(
                    SupportState.UNKNOWN, "relational", ImmutableList.of("No columns available for join probe"), null));
        }
    }

    private DmlProfileResult runDmlDdlProfile(
            Connection connection,
            String catalog,
            String schema,
            VerifyConfig verifyConfig,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            Map<String, CapabilityResult> capabilities,
            List<TypeMappingResult> typeMappings,
            boolean keepSampleForReadonly,
            boolean liveExternal,
            boolean allowCustomSql)
    {
        String suffix = UUID.randomUUID().toString().replace("-", "").substring(0, TEMP_SUFFIX_LENGTH);
        String temporaryTable = "trino_verify_tmp_%s".formatted(suffix);
        String qualifiedTable = qualifiedTableName(catalog, schema, temporaryTable);
        boolean[] rawCreateSucceeded = {false};
        boolean[] rawInsertSucceeded = {false};
        boolean[] rawDeleteSucceeded = {false};
        boolean[] rawUpdateSucceeded = {false};

        CheckResult createCheck = runObservedCheck("dml_ddl.create_table", "dml-ddl", quirks, () -> {
            executeUpdate(connection, "CREATE TABLE %s (id INTEGER, name VARCHAR)".formatted(qualifiedTable));
            rawCreateSucceeded[0] = true;
            return new Observed(SupportState.FULL, "Created temporary table");
        });
        checks.add(createCheck);

        if (rawCreateSucceeded[0]) {
            try {
                CheckResult insertCheck = runObservedCheck("dml_ddl.insert", "dml-ddl", quirks, () -> {
                    executeUpdate(connection, "INSERT INTO %s VALUES (1, 'a'), (2, 'b')".formatted(qualifiedTable));
                    QueryResult queryResult = executeQuery(connection, "SELECT count(*) FROM %s".formatted(qualifiedTable), SAMPLE_QUERY_MAX_ROWS);
                    long rowCount = queryResult.rows().isEmpty() ? 0 : ((Number) queryResult.rows().getFirst().getFirst()).longValue();
                    if (rowCount != 2) {
                        return new Observed(SupportState.FAILED, "Expected 2 inserted rows, got %d".formatted(rowCount));
                    }
                    rawInsertSucceeded[0] = true;
                    return new Observed(SupportState.FULL, "Inserted and verified 2 rows");
                });
                checks.add(insertCheck);

                CheckResult deleteCheck = runObservedCheck("dml_ddl.delete", "dml-ddl", quirks, () -> {
                    executeUpdate(connection, "DELETE FROM %s WHERE id = 1".formatted(qualifiedTable));
                    if (!rawInsertSucceeded[0]) {
                        return new Observed(SupportState.INCONCLUSIVE, "DELETE executed without setup rows (INSERT unavailable)");
                    }
                    QueryResult queryResult = executeQuery(connection, "SELECT count(*) FROM %s".formatted(qualifiedTable), SAMPLE_QUERY_MAX_ROWS);
                    long rowCount = queryResult.rows().isEmpty() ? -1 : ((Number) queryResult.rows().getFirst().getFirst()).longValue();
                    if (rowCount != 1) {
                        return new Observed(SupportState.FAILED, "Expected 1 remaining row after DELETE, got %d".formatted(rowCount));
                    }
                    rawDeleteSucceeded[0] = true;
                    return new Observed(SupportState.FULL, "Deleted row and verified remaining count");
                });
                checks.add(deleteCheck);

                CheckResult updateCheck = runObservedCheck("dml_ddl.update", "dml-ddl", quirks, () -> {
                    executeUpdate(connection, "UPDATE %s SET name = 'updated' WHERE id = 2".formatted(qualifiedTable));
                    if (!rawInsertSucceeded[0]) {
                        return new Observed(SupportState.INCONCLUSIVE, "UPDATE executed without setup rows (INSERT unavailable)");
                    }
                    QueryResult queryResult = executeQuery(connection, "SELECT name FROM %s WHERE id = 2".formatted(qualifiedTable), SAMPLE_QUERY_MAX_ROWS);
                    if (queryResult.rows().isEmpty() || !"updated".equals(String.valueOf(queryResult.rows().getFirst().getFirst()))) {
                        return new Observed(SupportState.FAILED, "UPDATE did not persist expected value");
                    }
                    rawUpdateSucceeded[0] = true;
                    return new Observed(SupportState.FULL, "Updated row and verified value");
                });
                checks.add(updateCheck);

                runTypeRoundTripProbes(connection, catalog, schema, rawInsertSucceeded[0], quirks, checks, typeMappings, capabilities);
            }
            finally {
                if (!keepSampleForReadonly) {
                    safeDrop(connection, "TABLE", qualifiedTable, checks, "dml_ddl.drop_table");
                }
            }
        }
        else if (verifyConfig != null && verifyConfig.dmlProbe() != null) {
            runFixedSchemaDmlProbe(
                    connection,
                    verifyConfig.dmlProbe(),
                    quirks,
                    checks,
                    capabilities,
                    rawInsertSucceeded,
                    rawUpdateSucceeded,
                    rawDeleteSucceeded,
                    liveExternal,
                    allowCustomSql);
        }

        if (!capabilities.containsKey("dml_write")) {
            List<String> succeededOps = new ArrayList<>();
            List<String> dmlCaveats = new ArrayList<>();
            if (rawInsertSucceeded[0]) {
                succeededOps.add("INSERT");
            }
            else {
                dmlCaveats.add("INSERT unsupported or failed");
            }
            if (rawDeleteSucceeded[0]) {
                succeededOps.add("DELETE");
            }
            else {
                dmlCaveats.add("DELETE unsupported or unverified");
            }
            if (rawUpdateSucceeded[0]) {
                succeededOps.add("UPDATE");
            }
            else {
                dmlCaveats.add("UPDATE unsupported or unverified");
            }
            dmlCaveats.add("MERGE not probed");

            if (!succeededOps.isEmpty()) {
                capabilities.put("dml_write", CapabilityResult.of(
                        SupportState.PARTIAL,
                        "dml-ddl",
                        dmlCaveats,
                        "Verified %s row mutation(s)".formatted(String.join(", ", succeededOps))));
            }
            else {
                capabilities.put("dml_write", CapabilityResult.of(SupportState.UNSUPPORTED, "dml-ddl", dmlCaveats, "INSERT/UPDATE/DELETE probes"));
            }
        }

        if (rawCreateSucceeded[0]) {
            capabilities.put("ddl", CapabilityResult.of(
                    SupportState.PARTIAL,
                    "dml-ddl",
                    ImmutableList.of("CREATE/DROP TABLE verified; ALTER TABLE and CREATE SCHEMA not probed"),
                    "CREATE/DROP TABLE probe"));
        }
        else {
            capabilities.put("ddl", CapabilityResult.of(createCheck.state(), "dml-ddl", createCheck.caveats(), createCheck.detail()));
        }

        String temporaryView = "trino_verify_view_%s".formatted(suffix);
        String qualifiedView = qualifiedTableName(catalog, schema, temporaryView);
        boolean[] rawViewCreated = {false};
        CheckResult viewCheck = runObservedCheck("dml_ddl.create_view", "dml-ddl", quirks, () -> {
            executeUpdate(connection, "CREATE VIEW %s AS SELECT 1 AS v".formatted(qualifiedView));
            rawViewCreated[0] = true;
            return new Observed(SupportState.FULL, "Created temporary view");
        });
        checks.add(viewCheck);
        if (rawViewCreated[0]) {
            safeDrop(connection, "VIEW", qualifiedView, checks, "dml_ddl.drop_view");
            capabilities.put("views_mv", CapabilityResult.of(
                    SupportState.PARTIAL,
                    "dml-ddl",
                    ImmutableList.of("CREATE VIEW verified; Materialized Views not probed"),
                    "CREATE VIEW probe"));
        }
        else {
            capabilities.put("views_mv", CapabilityResult.of(viewCheck.state(), "dml-ddl", viewCheck.caveats(), viewCheck.detail()));
        }

        return new DmlProfileResult(
                (rawCreateSucceeded[0] && keepSampleForReadonly) ? temporaryTable : null,
                rawInsertSucceeded[0]);
    }

    private void runTypeRoundTripProbes(
            Connection connection,
            String catalog,
            String schema,
            boolean canInsert,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            List<TypeMappingResult> typeMappings,
            Map<String, CapabilityResult> capabilities)
    {
        List<SupportState> complexStates = new ArrayList<>();
        List<String> complexCaveats = new ArrayList<>();

        for (TypeProbe probe : TYPE_PROBES) {
            String tableName = "trino_verify_t_%s_%s".formatted(
                    probe.id(),
                    UUID.randomUUID().toString().replace("-", "").substring(0, TYPE_TEMP_SUFFIX_LENGTH));
            String qualifiedTable = qualifiedTableName(catalog, schema, tableName);
            boolean[] created = {false};
            String[] returnedType = {""};
            List<String> extraCaveats = new ArrayList<>();

            CheckResult check = runObservedCheck("types.%s".formatted(probe.id()), "relational", quirks, () -> {
                try {
                    executeUpdate(connection, "CREATE TABLE %s (v %s)".formatted(qualifiedTable, probe.sqlType()));
                    created[0] = true;
                    if (canInsert) {
                        executeUpdate(connection, "INSERT INTO %s SELECT %s".formatted(qualifiedTable, probe.literal()));
                    }
                    QueryResult queryResult = executeQuery(connection, "SELECT v FROM %s LIMIT 1".formatted(qualifiedTable), 1);
                    String actualType = queryResult.columns().isEmpty() ? "" : queryResult.columns().getFirst().type();
                    returnedType[0] = actualType;
                    if (!canInsert) {
                        extraCaveats.add("Schema/read-only probe (connector does not support INSERT)");
                        return new Observed(SupportState.PARTIAL, "returned %s".formatted(actualType));
                    }
                    if (queryResult.rows().isEmpty()) {
                        return new Observed(SupportState.FAILED, "Round-trip INSERT returned 0 rows");
                    }
                    Object value = queryResult.rows().getFirst().getFirst();
                    boolean valueOk = probe.validator().test(value);
                    boolean typeOk = trinoTypesEquivalent(probe.sqlType(), actualType);
                    if (!valueOk) {
                        extraCaveats.add("Value changed across round-trip: returned %s".formatted(value));
                    }
                    if (!typeOk) {
                        extraCaveats.add("Coerced from %s to %s".formatted(probe.sqlType(), actualType));
                    }
                    if (valueOk && typeOk) {
                        return new Observed(SupportState.FULL, "returned %s".formatted(actualType));
                    }
                    return new Observed(SupportState.PARTIAL, "returned %s (%s)".formatted(actualType, value));
                }
                finally {
                    if (created[0]) {
                        safeDrop(connection, "TABLE", qualifiedTable, checks, "types.%s.cleanup".formatted(probe.id()));
                    }
                }
            }).withAdditionalCaveats(extraCaveats);

            checks.add(check);

            String nativeType = (!returnedType[0].isBlank() && !trinoTypesEquivalent(probe.sqlType(), returnedType[0]))
                    ? returnedType[0]
                    : null;
            List<String> mappingCaveats = check.caveats();
            if ((mappingCaveats == null || mappingCaveats.isEmpty())
                    && check.state() != SupportState.FULL
                    && check.detail() != null) {
                mappingCaveats = ImmutableList.of(check.detail());
            }
            typeMappings.add(new TypeMappingResult(
                    probe.sqlType(),
                    nativeType,
                    canInsert ? "roundtrip" : "read",
                    check.state(),
                    mappingCaveats,
                    null));

            if (probe.complex()) {
                complexStates.add(check.state());
                if (check.state() != SupportState.FULL) {
                    complexCaveats.add("%s: %s".formatted(probe.sqlType(), check.state().jsonValue()));
                }
            }
        }

        if (complexStates.stream().allMatch(state -> state == SupportState.FULL)) {
            capabilities.put("complex_types", CapabilityResult.of(SupportState.FULL, "relational", null, "Data type round-trip probes"));
        }
        else if (complexStates.stream().anyMatch(state -> state == SupportState.FULL || state == SupportState.PARTIAL)) {
            capabilities.put("complex_types", CapabilityResult.of(SupportState.PARTIAL, "relational", complexCaveats, "Data type probes"));
        }
        else {
            capabilities.put("complex_types", CapabilityResult.of(SupportState.UNSUPPORTED, "relational", complexCaveats, "Data type probes"));
        }
    }

    private void runFixedSchemaDmlProbe(
            Connection connection,
            DmlProbeConfig probe,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            Map<String, CapabilityResult> capabilities,
            boolean[] rawInsertSucceeded,
            boolean[] rawUpdateSucceeded,
            boolean[] rawDeleteSucceeded,
            boolean liveExternal,
            boolean allowCustomSql)
    {
        if (liveExternal && !allowCustomSql) {
            capabilities.put("dml_write", CapabilityResult.of(
                    SupportState.UNKNOWN,
                    "dml-ddl",
                    ImmutableList.of("Skipped descriptor dml_probe SQL on live cluster without --allow-custom-sql"),
                    null));
            return;
        }

        boolean hasInsert = probe.insertSql() != null && !probe.insertSql().isBlank();
        String[] capturedKey = {null};
        if (hasInsert) {
            CheckResult insertCheck = runObservedCheck("dml_ddl.insert", "dml-ddl", quirks, () -> {
                executeUpdate(connection, probe.insertSql());
                if (probe.verifyInsertSql() != null && !probe.verifyInsertSql().isBlank()) {
                    QueryResult verifyResult = executeQuery(connection, probe.verifyInsertSql(), SAMPLE_QUERY_MAX_ROWS);
                    if (!matchesPositiveResult(verifyResult)) {
                        return new Observed(SupportState.FAILED, "INSERT verification query returned no matching rows");
                    }
                }
                if (probe.captureKeySql() != null && !probe.captureKeySql().isBlank()) {
                    QueryResult keyResult = executeQuery(connection, probe.captureKeySql(), 1);
                    if (keyResult.rows().isEmpty() || keyResult.rows().getFirst().isEmpty() || keyResult.rows().getFirst().getFirst() == null) {
                        return new Observed(SupportState.FAILED, "Key capture query returned no value after INSERT");
                    }
                    capturedKey[0] = String.valueOf(keyResult.rows().getFirst().getFirst());
                }
                rawInsertSucceeded[0] = true;
                return new Observed(SupportState.FULL, "Inserted and verified row on existing table");
            });
            checks.add(insertCheck);
        }

        if (probe.updateSql() != null && !probe.updateSql().isBlank()) {
            CheckResult updateCheck = runObservedCheck("dml_ddl.update", "dml-ddl", quirks, () -> {
                if (hasInsert && !rawInsertSucceeded[0]) {
                    return new Observed(SupportState.INCONCLUSIVE, "Skipped UPDATE because prerequisite INSERT did not succeed");
                }
                executeUpdate(connection, substituteCapturedKey(probe.updateSql(), capturedKey[0]));
                if (probe.verifyUpdateSql() != null && !probe.verifyUpdateSql().isBlank()) {
                    QueryResult verifyResult = executeQuery(connection, substituteCapturedKey(probe.verifyUpdateSql(), capturedKey[0]), SAMPLE_QUERY_MAX_ROWS);
                    if (verifyResult.rows().isEmpty() || verifyResult.rows().getFirst().isEmpty()) {
                        return new Observed(SupportState.FAILED, "UPDATE verification query returned 0 rows");
                    }
                    String expected = probe.expectedUpdateValue();
                    Object actual = verifyResult.rows().getFirst().getFirst();
                    if (expected != null && !expected.isBlank() && !expected.equals(String.valueOf(actual))) {
                        return new Observed(SupportState.FAILED, "Expected '%s' after UPDATE, got '%s'".formatted(expected, actual));
                    }
                }
                rawUpdateSucceeded[0] = true;
                return new Observed(SupportState.FULL, "Updated and verified row on existing table");
            });
            checks.add(updateCheck);
        }

        if (probe.deleteSql() != null && !probe.deleteSql().isBlank()) {
            CheckResult deleteCheck = runObservedCheck("dml_ddl.delete", "dml-ddl", quirks, () -> {
                if (hasInsert && !rawInsertSucceeded[0]) {
                    return new Observed(SupportState.INCONCLUSIVE, "Skipped DELETE because prerequisite INSERT did not succeed");
                }
                executeUpdate(connection, substituteCapturedKey(probe.deleteSql(), capturedKey[0]));
                if (probe.verifyDeleteSql() != null && !probe.verifyDeleteSql().isBlank()) {
                    QueryResult verifyResult = executeQuery(connection, substituteCapturedKey(probe.verifyDeleteSql(), capturedKey[0]), SAMPLE_QUERY_MAX_ROWS);
                    if (!matchesZeroResult(verifyResult)) {
                        return new Observed(SupportState.FAILED, "DELETE verification query still found matching rows");
                    }
                }
                rawDeleteSucceeded[0] = true;
                return new Observed(SupportState.FULL, "Deleted and verified row on existing table");
            });
            checks.add(deleteCheck);
        }
    }

    private void runExistingTableTypeProbes(
            Connection connection,
            String catalog,
            String schema,
            String table,
            List<ColumnDefinition> columns,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            List<TypeMappingResult> typeMappings,
            Map<String, CapabilityResult> capabilities)
    {
        Map<String, List<ColumnDefinition>> complexColumnsByKind = new LinkedHashMap<>();
        complexColumnsByKind.put("array", new ArrayList<>());
        complexColumnsByKind.put("map", new ArrayList<>());
        complexColumnsByKind.put("row", new ArrayList<>());

        Map<String, List<ColumnDefinition>> scalarColumnsByType = new LinkedHashMap<>();
        for (ColumnDefinition column : columns) {
            String kind = classifyComplexTypeKind(column.type());
            if (kind != null) {
                complexColumnsByKind.get(kind).add(column);
            }
            else {
                scalarColumnsByType.computeIfAbsent(column.type().toLowerCase(Locale.ROOT), _ -> new ArrayList<>()).add(column);
            }
        }

        boolean hasAnyComplexColumn = complexColumnsByKind.values().stream().anyMatch(list -> !list.isEmpty());
        if (!hasAnyComplexColumn) {
            return;
        }

        String qualifiedTable = qualifiedTableName(catalog, schema, table);
        Map<String, Object> sampleNonNullValues = new LinkedHashMap<>();
        try {
            QueryResult sampleRows = executeQuery(connection, "SELECT * FROM %s LIMIT %d".formatted(qualifiedTable, SAMPLE_QUERY_MAX_ROWS), SAMPLE_QUERY_MAX_ROWS);
            for (List<Object> row : sampleRows.rows()) {
                for (int index = 0; index < sampleRows.columns().size() && index < row.size(); index++) {
                    String columnName = sampleRows.columns().get(index).name();
                    Object value = row.get(index);
                    if (value != null && !sampleNonNullValues.containsKey(columnName)) {
                        sampleNonNullValues.put(columnName, value);
                    }
                }
            }
        }
        catch (SQLException ignored) {
            // Individual column probes below still run and report any read errors directly
        }

        for (List<ColumnDefinition> scalarGroup : scalarColumnsByType.values()) {
            ColumnDefinition representative = scalarGroup.getFirst();
            boolean observedNonNull = scalarGroup.stream().anyMatch(column -> sampleNonNullValues.containsKey(column.name()));
            SupportState state = observedNonNull ? SupportState.FULL : SupportState.PARTIAL;
            List<String> caveats = observedNonNull
                    ? null
                    : ImmutableList.of("Column present in schema on %s.%s; sample rows returned NULL".formatted(schema, table));
            typeMappings.add(new TypeMappingResult(
                    representative.type().toUpperCase(Locale.ROOT),
                    null,
                    "read",
                    state,
                    caveats,
                    null));
        }

        Map<String, SupportState> complexStates = new LinkedHashMap<>();
        List<String> complexCaveats = new ArrayList<>();
        for (String kind : ImmutableList.of("array", "map", "row")) {
            List<ColumnDefinition> candidates = complexColumnsByKind.get(kind);
            if (candidates.isEmpty()) {
                complexCaveats.add("%s not present on sample table %s.%s".formatted(kind.toUpperCase(Locale.ROOT), schema, table));
                continue;
            }
            ColumnDefinition selected = candidates.stream()
                    .filter(column -> sampleNonNullValues.containsKey(column.name()))
                    .findFirst()
                    .orElse(candidates.getFirst());

            String[] observedType = {selected.type()};
            List<String> extraCaveats = new ArrayList<>();
            CheckResult check = runObservedCheck("types.%s".formatted(kind), "relational", quirks, () -> {
                String nonNullSql = "SELECT %s FROM %s WHERE %s IS NOT NULL LIMIT 1"
                        .formatted(quoteIdentifier(selected.name()), qualifiedTable, quoteIdentifier(selected.name()));
                QueryResult queryResult = executeQuery(connection, nonNullSql, 1);
                if (!queryResult.columns().isEmpty()) {
                    observedType[0] = queryResult.columns().getFirst().type();
                }
                if (!queryResult.rows().isEmpty() && !queryResult.rows().getFirst().isEmpty() && queryResult.rows().getFirst().getFirst() != null) {
                    Object value = queryResult.rows().getFirst().getFirst();
                    if (matchesComplexKind(kind, value)) {
                        return new Observed(SupportState.FULL, "Read %s from %s.%s".formatted(observedType[0], table, selected.name()));
                    }
                    extraCaveats.add("Unexpected JDBC value type %s for %s".formatted(value.getClass().getSimpleName(), observedType[0]));
                    return new Observed(SupportState.PARTIAL, "Read %s from %s.%s".formatted(observedType[0], table, selected.name()));
                }
                QueryResult fallback = executeQuery(connection, "SELECT %s FROM %s LIMIT 1".formatted(quoteIdentifier(selected.name()), qualifiedTable), 1);
                if (!fallback.columns().isEmpty()) {
                    observedType[0] = fallback.columns().getFirst().type();
                }
                extraCaveats.add("Column present in schema; sample rows returned NULL");
                return new Observed(SupportState.PARTIAL, "Schema exposes %s on %s.%s (NULL in sample rows)".formatted(observedType[0], table, selected.name()));
            }).withAdditionalCaveats(extraCaveats);

            checks.add(check);
            complexStates.put(kind, check.state());
            if (check.state() != SupportState.FULL) {
                complexCaveats.add("%s: %s".formatted(kind.toUpperCase(Locale.ROOT), check.state().jsonValue()));
            }
            typeMappings.add(new TypeMappingResult(
                    summarizeTypeLabel(observedType[0]),
                    null,
                    "read",
                    check.state(),
                    check.caveats(),
                    null));
        }

        if (complexStates.size() == 3 && complexStates.values().stream().allMatch(state -> state == SupportState.FULL)) {
            capabilities.put("complex_types", CapabilityResult.of(
                    SupportState.FULL,
                    "relational",
                    null,
                    "Verified ARRAY, MAP, ROW columns on %s.%s".formatted(schema, table)));
        }
        else if (complexStates.values().stream().anyMatch(state -> state == SupportState.FULL || state == SupportState.PARTIAL)) {
            capabilities.put("complex_types", CapabilityResult.of(
                    SupportState.PARTIAL,
                    "relational",
                    complexCaveats,
                    "Verified complex type columns on %s.%s".formatted(schema, table)));
        }
        else {
            capabilities.put("complex_types", CapabilityResult.of(
                    SupportState.UNSUPPORTED,
                    "relational",
                    complexCaveats,
                    "Complex type column probes on %s.%s".formatted(schema, table)));
        }
    }

    private void runFunctionsProfile(
            Connection connection,
            VerifyConfig verifyConfig,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            Map<String, CapabilityResult> capabilities,
            boolean liveExternal,
            boolean allowCustomSql)
    {
        String tableFunctionSql = verifyConfig != null && verifyConfig.samplePtfQuery() != null ? verifyConfig.samplePtfQuery().trim() : "";
        if (tableFunctionSql.isBlank()) {
            capabilities.put("table_functions", CapabilityResult.of(
                    SupportState.UNKNOWN,
                    "functions",
                    ImmutableList.of("Configure verify_config.sample_ptf_query to probe polymorphic table functions"),
                    null));
            return;
        }
        if (liveExternal && !allowCustomSql) {
            capabilities.put("table_functions", CapabilityResult.of(
                    SupportState.UNKNOWN,
                    "functions",
                    ImmutableList.of("Skipped descriptor sample_ptf_query on live cluster without --allow-custom-sql"),
                    null));
            return;
        }
        CheckResult check = runObservedCheck("functions.table_function", "functions", quirks, () -> {
            QueryResult queryResult = executeQuery(connection, tableFunctionSql, TABLE_FUNCTION_MAX_ROWS);
            return new Observed(SupportState.FULL, "%d row(s)".formatted(queryResult.rows().size()));
        });
        checks.add(check);
        capabilities.put("table_functions", CapabilityResult.of(check.state(), "functions", check.caveats(), tableFunctionSql));
    }

    private Map<String, CapabilityResult> executeNonConnectorChecks(
            Connection connection,
            PluginDescriptor descriptor,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks)
    {
        checks.add(runObservedCheck("lifecycle.server_ready", "lifecycle", quirks, () -> {
            QueryResult queryResult = executeQuery(connection, "SELECT 1", SAMPLE_QUERY_MAX_ROWS);
            return new Observed(SupportState.FULL, "SELECT 1 returned %s".formatted(queryResult.rows()));
        }));

        VerifyConfig verifyConfig = descriptor.verifyConfig();
        boolean probedExtension = false;

        for (String pluginType : descriptor.pluginTypes()) {
            NonConnectorProbe probe = nonConnectorProbes.get(pluginType);
            if (probe == null) {
                continue;
            }
            probedExtension = true;
            checks.add(probe.run(connection, verifyConfig, quirks));
        }

        if (!probedExtension) {
            checks.add(new CheckResult(
                    "lifecycle.plugin_extension",
                    "lifecycle",
                    SupportState.INCONCLUSIVE,
                    0,
                    "Server started cleanly, but no extension-specific runtime probe is defined for this plugin type",
                    null));
        }

        ImmutableMap.Builder<String, CapabilityResult> capabilities = ImmutableMap.builder();
        for (String key : ObjectMappers.CANONICAL_CAPABILITY_KEYS) {
            capabilities.put(key, CapabilityResult.of(SupportState.NA, null, ImmutableList.of("Non-connector Trino plugin"), null));
        }
        return capabilities.buildOrThrow();
    }

    private CheckResult probeFunctions(Connection connection, VerifyConfig verifyConfig, Map<String, QuirkOverride> quirks)
    {
        List<String> expectedFunctions = (verifyConfig != null && verifyConfig.expectedFunctionNames() != null)
                ? verifyConfig.expectedFunctionNames()
                : ImmutableList.of();
        return runObservedCheck("lifecycle.show_functions", "lifecycle", quirks, () -> {
            QueryResult queryResult = executeQuery(connection, "SHOW FUNCTIONS", SHOW_FUNCTIONS_MAX_ROWS);
            Set<String> registered = new LinkedHashSet<>();
            for (List<Object> row : queryResult.rows()) {
                if (!row.isEmpty() && row.getFirst() != null) {
                    registered.add(row.getFirst().toString().toLowerCase(Locale.ROOT));
                }
            }
            if (expectedFunctions.isEmpty()) {
                return new Observed(
                        SupportState.INCONCLUSIVE,
                        "SHOW FUNCTIONS returned %d functions; configure verify_config.expected_function_names to verify plugin registration"
                                .formatted(registered.size()));
            }
            List<String> missing = expectedFunctions.stream()
                    .filter(functionName -> !registered.contains(functionName.toLowerCase(Locale.ROOT)))
                    .collect(toImmutableList());
            if (!missing.isEmpty()) {
                return new Observed(SupportState.FAILED, "Missing expected functions: %s".formatted(String.join(", ", missing)));
            }
            return new Observed(SupportState.FULL, "Verified %d registered function(s): %s".formatted(
                    expectedFunctions.size(), String.join(", ", expectedFunctions)));
        });
    }

    private CheckResult probeGroupProvider(Connection connection, VerifyConfig verifyConfig, Map<String, QuirkOverride> quirks)
    {
        List<String> expectedGroups = (verifyConfig != null && verifyConfig.expectedGroups() != null)
                ? verifyConfig.expectedGroups()
                : ImmutableList.of();
        return runObservedCheck("lifecycle.current_groups", "lifecycle", quirks, () -> {
            QueryResult queryResult = executeQuery(connection, "SELECT current_groups()", SAMPLE_QUERY_MAX_ROWS);
            Set<String> resolved = extractStringArray(queryResult);
            if (expectedGroups.isEmpty()) {
                return new Observed(
                        SupportState.INCONCLUSIVE,
                        "SELECT current_groups() returned %s; configure verify_config.expected_groups to verify resolution"
                                .formatted(resolved));
            }
            List<String> missing = expectedGroups.stream()
                    .filter(group -> !resolved.contains(group))
                    .collect(toImmutableList());
            if (!missing.isEmpty()) {
                return new Observed(
                        SupportState.FAILED,
                        "Missing expected group(s) %s; resolved=%s".formatted(missing, resolved));
            }
            return new Observed(
                    SupportState.FULL,
                    "Verified resolved group(s): %s".formatted(String.join(", ", expectedGroups)));
        });
    }

    private CheckResult probeAccessControl(Connection connection, VerifyConfig verifyConfig, Map<String, QuirkOverride> quirks)
    {
        String deniedQuery = verifyConfig == null ? null : verifyConfig.accessControlDeniedQuery();
        return runObservedCheck("lifecycle.access_control_enforcement", "lifecycle", quirks, () -> {
            if (deniedQuery == null || deniedQuery.isBlank()) {
                return new Observed(
                        SupportState.INCONCLUSIVE,
                        "Server started cleanly; configure verify_config.access_control_denied_query to verify policy enforcement");
            }
            try {
                executeQuery(connection, deniedQuery, SAMPLE_QUERY_MAX_ROWS);
                return new Observed(SupportState.FAILED, "Expected Access Denied for query: %s".formatted(deniedQuery));
            }
            catch (SQLException exception) {
                String message = exception.getMessage() == null ? "" : exception.getMessage().toLowerCase(Locale.ROOT);
                if (message.contains("access denied") || message.contains("cannot ") || message.contains("permission")) {
                    return new Observed(SupportState.FULL, "Access control denied query as expected");
                }
                throw exception;
            }
        });
    }

    private CheckResult runObservedCheck(
            String checkId,
            String profile,
            Map<String, QuirkOverride> quirks,
            SqlProbe probe)
    {
        QuirkOverride override = quirks.get(checkId);
        if (override != null && override.isHidden()) {
            return new CheckResult(checkId, profile, SupportState.NA, 0, "Hidden via quirks.toml", null);
        }
        if (override != null && override.skip() != null) {
            String reason = override.skip();
            return new CheckResult(checkId, profile, SupportState.UNSUPPORTED, 0, reason, ImmutableList.of(reason));
        }

        long startNanos = System.nanoTime();
        try {
            Observed observed = probe.run();
            long elapsedMs = (System.nanoTime() - startNanos) / NANOS_PER_MILLISECOND;
            return applyQuirksToCheck(checkId, profile, observed.state(), observed.detail(), elapsedMs, quirks);
        }
        catch (SQLException exception) {
            long elapsedMs = (System.nanoTime() - startNanos) / NANOS_PER_MILLISECOND;
            if (override != null && override.brokenUpstream() != null) {
                String reason = override.brokenUpstream();
                return new CheckResult(checkId, profile, SupportState.BROKEN_UPSTREAM, elapsedMs, reason, ImmutableList.of(reason));
            }
            SupportState state = isUnsupportedFeature(exception) ? SupportState.UNSUPPORTED : SupportState.FAILED;
            String message = exception.getMessage() == null ? exception.getClass().getSimpleName() : exception.getMessage();
            if (message.length() > MAX_ERROR_MESSAGE_LENGTH) {
                message = message.substring(0, MAX_ERROR_MESSAGE_LENGTH);
            }
            return new CheckResult(checkId, profile, state, elapsedMs, message, null);
        }
    }

    private void safeDrop(Connection connection, String kind, String qualifiedName, List<CheckResult> checks, String checkId)
    {
        try {
            executeUpdate(connection, "DROP %s IF EXISTS %s".formatted(kind, qualifiedName));
        }
        catch (SQLException exception) {
            String message = exception.getMessage() == null ? exception.getClass().getSimpleName() : exception.getMessage();
            String truncated = message.substring(0, Math.min(MAX_CLEANUP_MESSAGE_LENGTH, message.length()));
            checks.add(new CheckResult(
                    checkId,
                    "dml-ddl",
                    SupportState.FAILED,
                    0,
                    "Cleanup DROP %s %s failed: %s".formatted(kind, qualifiedName, truncated),
                    null));
        }
    }

    private ManagedEnvironment startContainers(
            String trinoImage,
            PluginDescriptor descriptor,
            String catalogName,
            Map<String, String> catalogProperties,
            Path bundlePath,
            VerifyConfig verifyConfig)
            throws IOException, InterruptedException
    {
        Network network = Network.newNetwork();
        GenericContainer<?> backend = null;
        TrinoContainer trino = null;
        Path stagedPluginDirectory = null;
        String backendVersion = null;
        Map<String, String> resolvedProperties = new LinkedHashMap<>(catalogProperties);

        try {
            if (verifyConfig != null && verifyConfig.backendContainer() != null) {
                BackendContainerConfig backendConfig = verifyConfig.backendContainer();
                String alias = defaultIfBlank(backendConfig.networkAlias(), "backend");

                if ("postgresql".equals(backendConfig.type())) {
                    PostgreSQLContainer postgres = new PostgreSQLContainer(
                            DockerImageName.parse(backendConfig.image()).asCompatibleSubstituteFor("postgres"))
                            .withDatabaseName(defaultIfBlank(backendConfig.database(), "trino_verify"))
                            .withUsername(defaultIfBlank(backendConfig.username(), "trino"))
                            .withPassword(defaultIfBlank(backendConfig.password(), "trino"))
                            .withNetwork(network)
                            .withNetworkAliases(alias);
                    backend = postgres;
                    postgres.start();
                    backendVersion = backendConfig.image();
                    if (resolvedProperties.isEmpty() || "postgresql".equals(resolvedProperties.get("connector.name"))) {
                        resolvedProperties.putIfAbsent("connector.name", "postgresql");
                        resolvedProperties.putIfAbsent("connection-url", "jdbc:postgresql://%s:5432/%s".formatted(alias, postgres.getDatabaseName()));
                        resolvedProperties.putIfAbsent("connection-user", postgres.getUsername());
                        resolvedProperties.putIfAbsent("connection-password", postgres.getPassword());
                    }
                }
                else {
                    GenericContainer<?> generic = new GenericContainer<>(DockerImageName.parse(backendConfig.image()))
                            .withNetwork(network)
                            .withNetworkAliases(alias);
                    if (backendConfig.env() != null) {
                        backendConfig.env().forEach(generic::withEnv);
                    }
                    if (backendConfig.command() != null) {
                        generic.withCommand(backendConfig.command().toArray(String[]::new));
                    }
                    if (backendConfig.files() != null) {
                        for (Map.Entry<String, String> fileEntry : backendConfig.files().entrySet()) {
                            String containerPath = validateContainerAbsolutePath(fileEntry.getKey());
                            generic.withCopyToContainer(
                                    Transferable.of(fileEntry.getValue().getBytes(UTF_8), FILE_MODE_READABLE),
                                    containerPath);
                        }
                    }
                    if (backendConfig.waitPort() != null) {
                        generic.withExposedPorts(backendConfig.waitPort());
                        if (backendConfig.waitHttp() != null && !backendConfig.waitHttp().isBlank()) {
                            HttpWaitStrategy httpWait = Wait.forHttp(backendConfig.waitHttp())
                                    .forPort(backendConfig.waitPort());
                            if (backendConfig.waitHttpBodyContains() != null && !backendConfig.waitHttpBodyContains().isBlank()) {
                                String expectedSubstring = backendConfig.waitHttpBodyContains();
                                httpWait = httpWait.forResponsePredicate(body -> body != null && body.contains(expectedSubstring));
                            }
                            generic.waitingFor(httpWait.withStartupTimeout(BACKEND_STARTUP_TIMEOUT));
                        }
                        else {
                            generic.waitingFor(Wait.forListeningPort().withStartupTimeout(BACKEND_STARTUP_TIMEOUT));
                        }
                    }
                    backend = generic;
                    generic.start();
                    if (backendConfig.initCommands() != null) {
                        for (List<String> initCommand : backendConfig.initCommands()) {
                            ExecResult execResult = generic.execInContainer(initCommand.toArray(String[]::new));
                            if (execResult.getExitCode() != 0) {
                                throw new IOException("Backend init command %s failed (exit %d): stdout=%s stderr=%s".formatted(
                                        initCommand,
                                        execResult.getExitCode(),
                                        execResult.getStdout(),
                                        execResult.getStderr()));
                            }
                        }
                    }
                    backendVersion = backendConfig.image();
                }
            }

            trino = new TrinoContainer(
                    DockerImageName.parse(trinoImage).asCompatibleSubstituteFor("trinodb/trino"))
                    .withNetwork(network);

            if (verifyConfig != null && verifyConfig.trinoConfigFiles() != null) {
                for (Map.Entry<String, String> configEntry : verifyConfig.trinoConfigFiles().entrySet()) {
                    String relativePath = validateTrinoConfigRelativePath(configEntry.getKey());
                    trino.withCopyToContainer(
                            Transferable.of(configEntry.getValue().getBytes(UTF_8), FILE_MODE_READABLE),
                            "/etc/trino/" + relativePath);
                }
            }
            if (verifyConfig != null && verifyConfig.trinoJvmOptions() != null) {
                trino.withEnv("JAVA_TOOL_OPTIONS", String.join(" ", verifyConfig.trinoJvmOptions()));
            }

            if (descriptor.isConnector() && !resolvedProperties.isEmpty()) {
                StringBuilder propertiesText = new StringBuilder();
                resolvedProperties.forEach((key, value) -> propertiesText.append(key).append('=').append(value).append('\n'));
                trino.withCopyToContainer(
                        Transferable.of(propertiesText.toString().getBytes(UTF_8), FILE_MODE_READABLE),
                        "/etc/trino/catalog/%s.properties".formatted(catalogName));
            }

            if (bundlePath != null) {
                stagedPluginDirectory = stagePluginBundle(bundlePath);
                trino.withCopyFileToContainer(
                        MountableFile.forHostPath(stagedPluginDirectory, DIR_MODE_EXECUTABLE),
                        "/usr/lib/trino/plugin/%s".formatted(descriptor.id()));
            }

            trino.start();
            return new ManagedEnvironment(network, backend, trino, stagedPluginDirectory, backendVersion);
        }
        catch (IOException | InterruptedException | RuntimeException failure) {
            closeResourcesQuietly(failure, trino, backend, network, stagedPluginDirectory);
            throw failure;
        }
    }

    private static Path stagePluginBundle(Path bundlePath)
            throws IOException
    {
        Path staging = Files.createTempDirectory("trino-verify-plugin-");
        try {
            int stagedFiles = 0;
            if (Files.isDirectory(bundlePath)) {
                try (Stream<Path> walk = Files.walk(bundlePath)) {
                    List<Path> sources = walk.collect(toImmutableList());
                    for (Path source : sources) {
                        Path relative = bundlePath.relativize(source);
                        Path destination = staging.resolve(relative).normalize();
                        if (!destination.startsWith(staging)) {
                            throw new IOException("Plugin directory entry escapes staging root: %s".formatted(source));
                        }
                        if (Files.isDirectory(source)) {
                            Files.createDirectories(destination);
                        }
                        else {
                            Files.createDirectories(destination.getParent());
                            Files.copy(source, destination);
                            stagedFiles++;
                        }
                    }
                }
            }
            else if (bundlePath.toString().endsWith(".jar")) {
                Files.copy(bundlePath, staging.resolve(bundlePath.getFileName()));
                stagedFiles = 1;
            }
            else {
                Set<String> seenNames = new LinkedHashSet<>();
                int entryCount = 0;
                try (ZipInputStream zipStream = new ZipInputStream(Files.newInputStream(bundlePath))) {
                    ZipEntry entry;
                    while ((entry = zipStream.getNextEntry()) != null) {
                        entryCount++;
                        if (entryCount > MAX_STAGED_ENTRIES) {
                            throw new IOException("Plugin archive exceeds maximum staged entry limit (%d)".formatted(MAX_STAGED_ENTRIES));
                        }
                        if (entry.isDirectory() || !entry.getName().endsWith(".jar")) {
                            continue;
                        }
                        String jarName = Path.of(entry.getName()).getFileName().toString();
                        if (!seenNames.add(jarName)) {
                            throw new IOException("Duplicate JAR basename in plugin bundle: %s".formatted(jarName));
                        }
                        Path destination = staging.resolve(jarName).normalize();
                        if (!destination.startsWith(staging)) {
                            throw new IOException("Invalid JAR entry name in bundle: %s".formatted(entry.getName()));
                        }
                        Files.copy(zipStream, destination);
                        stagedFiles++;
                    }
                }
            }
            if (stagedFiles == 0) {
                throw new IOException("Plugin bundle contained no JAR files to stage: %s".formatted(bundlePath));
            }
            return staging;
        }
        catch (IOException | RuntimeException exception) {
            deleteRecursivelyQuietly(staging);
            throw exception;
        }
    }

    private Connection openJdbcConnection(String urlOrJdbc, String user)
            throws SQLException
    {
        String jdbcUrl = urlOrJdbc.startsWith("jdbc:trino:")
                ? urlOrJdbc
                : "jdbc:trino://%s".formatted(urlOrJdbc.replaceFirst("^https?://", ""));
        Properties properties = new Properties();
        properties.setProperty("user", defaultIfBlank(user, "trino-verify"));
        if (urlOrJdbc.startsWith("https://")) {
            properties.setProperty("SSL", "true");
        }
        return DriverManager.getConnection(jdbcUrl, properties);
    }

    private String queryServerVersion(Connection connection)
            throws SQLException, InterruptedException
    {
        for (int attempt = 1; attempt <= SERVER_READY_MAX_ATTEMPTS; attempt++) {
            try {
                QueryResult result = executeQuery(connection, "SELECT version()", 1);
                if (!result.rows().isEmpty() && !result.rows().getFirst().isEmpty() && result.rows().getFirst().getFirst() != null) {
                    return result.rows().getFirst().getFirst().toString().trim();
                }
                return "unknown";
            }
            catch (SQLException exception) {
                String message = exception.getMessage() == null ? "" : exception.getMessage().toLowerCase(Locale.ROOT);
                if (attempt < SERVER_READY_MAX_ATTEMPTS && (message.contains("still initializing") || message.contains("was 503"))) {
                    Thread.sleep(SERVER_READY_RETRY_MILLIS);
                    continue;
                }
                throw exception;
            }
        }
        return "unknown";
    }

    private void waitForActiveWorker(Connection connection)
            throws SQLException, InterruptedException
    {
        for (int attempt = 1; attempt <= SERVER_READY_MAX_ATTEMPTS; attempt++) {
            try {
                QueryResult result = executeQuery(connection, "SELECT count(*) FROM system.runtime.nodes WHERE state = 'active'", 1);
                long activeNodes = result.rows().isEmpty() || result.rows().getFirst().isEmpty()
                        ? 0
                        : ((Number) result.rows().getFirst().getFirst()).longValue();
                if (activeNodes >= 1) {
                    // Allow one discovery refresh cycle so plugins querying NodeManager see the active worker
                    Thread.sleep(DISCOVERY_SETTLE_MILLIS);
                    return;
                }
            }
            catch (SQLException exception) {
                if (attempt == SERVER_READY_MAX_ATTEMPTS) {
                    throw exception;
                }
            }
            Thread.sleep(SERVER_READY_RETRY_MILLIS);
        }
    }

    private JsonNode explainJson(Connection connection, @Language("SQL") String sql)
            throws SQLException
    {
        QueryResult result = executeQuery(connection, "EXPLAIN (TYPE LOGICAL, FORMAT JSON) %s".formatted(sql), SAMPLE_QUERY_MAX_ROWS);
        if (result.rows().isEmpty() || result.rows().getFirst().isEmpty()) {
            return null;
        }
        try {
            return jsonMapper.readTree(String.valueOf(result.rows().getFirst().getFirst()));
        }
        catch (IOException ignored) {
            return null;
        }
    }

    private QueryResult executeQuery(Connection connection, @Language("SQL") String sql, int maxRows)
            throws SQLException
    {
        try (Statement statement = connection.createStatement()) {
            statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
            statement.setMaxRows(maxRows);
            try (ResultSet resultSet = statement.executeQuery(sql)) {
                ResultSetMetaData metadata = resultSet.getMetaData();
                int columnCount = metadata.getColumnCount();
                ImmutableList.Builder<ColumnDefinition> columns = ImmutableList.builder();
                for (int index = 1; index <= columnCount; index++) {
                    columns.add(new ColumnDefinition(metadata.getColumnLabel(index), metadata.getColumnTypeName(index)));
                }
                List<List<Object>> rows = new ArrayList<>();
                while (resultSet.next() && rows.size() < maxRows) {
                    List<Object> row = new ArrayList<>(columnCount);
                    for (int index = 1; index <= columnCount; index++) {
                        row.add(resultSet.getObject(index));
                    }
                    rows.add(row);
                }
                return new QueryResult(columns.build(), rows);
            }
        }
    }

    private void executeUpdate(Connection connection, @Language("SQL") String sql)
            throws SQLException
    {
        try (Statement statement = connection.createStatement()) {
            statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
            statement.execute(sql);
        }
    }

    private static Set<String> extractStringArray(QueryResult queryResult)
            throws SQLException
    {
        Set<String> values = new LinkedHashSet<>();
        if (queryResult.rows().isEmpty() || queryResult.rows().getFirst().isEmpty()) {
            return values;
        }
        Object first = queryResult.rows().getFirst().getFirst();
        if (first instanceof Array sqlArray) {
            Object raw = sqlArray.getArray();
            if (raw instanceof Object[] elements) {
                for (Object element : elements) {
                    if (element != null) {
                        values.add(element.toString());
                    }
                }
            }
        }
        return values;
    }

    private static String validateContainerAbsolutePath(String path)
    {
        if (path == null || !path.startsWith("/") || path.contains("..") || path.contains("\0")) {
            throw new IllegalArgumentException("Invalid container file path: %s".formatted(path));
        }
        return path;
    }

    private static String validateTrinoConfigRelativePath(String path)
    {
        if (path == null || path.isBlank() || path.startsWith("/") || path.contains("..") || path.contains("\\") || path.contains("\0")) {
            throw new IllegalArgumentException("Invalid Trino config relative path: %s".formatted(path));
        }
        return path;
    }

    private static boolean isUnsupportedFeature(SQLException exception)
    {
        if (exception.getErrorCode() == TRINO_NOT_SUPPORTED_ERROR_CODE) {
            return true;
        }
        String message = exception.getMessage() == null ? "" : exception.getMessage().toLowerCase(Locale.ROOT);
        return message.contains("this connector does not support")
                || message.contains("not supported by this connector")
                || message.contains("unsupported column type")
                || message.contains("unsupported type");
    }

    private VerificationReport buildSpiOnlyReport(
            PluginDescriptor descriptor,
            SpiAnalyzer.BundleAnalysis spiAnalysis,
            List<String> authMethods,
            VerifyOptions options)
            throws InterruptedException
    {
        Set<String> hooks = ImmutableSet.copyOf(spiAnalysis.implementedHooks());
        Map<String, CapabilityResult> capabilities = BuiltinIndexer.buildSpiCapabilities(
                descriptor.isConnector(),
                descriptor.effectiveProfiles(),
                hooks,
                descriptor.effectiveDeclaredCapabilities());

        List<SpiVersionCheck> checkedVersions = spiAnalysis.checkedVersions();
        List<String> sortedAllVersions = checkedVersions.stream()
                .map(SpiVersionCheck::trinoVersion)
                .sorted(ObjectMappers.versionComparator())
                .collect(toImmutableList());
        List<String> sortedCompatibleVersions = checkedVersions.stream()
                .filter(SpiVersionCheck::compatible)
                .map(SpiVersionCheck::trinoVersion)
                .sorted(ObjectMappers.versionComparator())
                .collect(toImmutableList());

        String declaredTarget = descriptor.artifact() == null ? null : descriptor.artifact().targetTrinoVersion();
        String targetTrinoVersion;
        if (!sortedCompatibleVersions.isEmpty()) {
            targetTrinoVersion = sortedCompatibleVersions.getLast();
        }
        else if (declaredTarget != null && sortedAllVersions.contains(declaredTarget)) {
            targetTrinoVersion = declaredTarget;
        }
        else {
            targetTrinoVersion = sortedAllVersions.getLast();
        }

        SpiVersionCheck targetCheck = checkedVersions.stream()
                .filter(check -> targetTrinoVersion.equals(check.trinoVersion()))
                .findFirst()
                .orElseThrow();

        RunOutcome outcome = switch (targetCheck.status()) {
            case COMPATIBLE -> RunOutcome.PASSED;
            case INCONCLUSIVE -> RunOutcome.INCONCLUSIVE;
            case INCOMPATIBLE, STRICT_VERSION_MISMATCH -> RunOutcome.FAILED;
        };

        Map<String, String> trinoDates = artifactClient.fetchTrinoReleaseDates();
        String trinoReleasedAt = trinoDates.getOrDefault(targetTrinoVersion, "");
        VersionAndDate pluginMetadata = resolvePluginVersion(descriptor, options, targetTrinoVersion, trinoReleasedAt);

        return VerificationReport.builder(
                        descriptor.id(),
                        targetTrinoVersion,
                        VerificationTier.SPI_ONLY,
                        DateTimeFormatter.ISO_INSTANT.format(Instant.now().atOffset(ZoneOffset.UTC)))
                .pluginTypes(descriptor.pluginTypes())
                .pluginVersion(pluginMetadata.version())
                .pluginReleasedAt(pluginMetadata.releasedAt())
                .trinoReleasedAt(trinoReleasedAt)
                .runOutcome(outcome)
                .provenance(buildProvenance(options))
                .authMethods(authMethods)
                .capabilities(capabilities)
                .spiCompatibility(BuiltinIndexer.toSpiCompatibility(spiAnalysis))
                .build();
    }

    private Path resolveBundle(VerifyOptions options)
            throws IOException, InterruptedException
    {
        if (options.pluginBundle() != null) {
            return options.pluginBundle();
        }
        ArtifactDescriptor artifact = options.descriptor().artifact();
        if (artifact != null && "github-release-zip".equals(artifact.type()) && artifact.url() != null && !artifact.url().isBlank()) {
            String assetName = defaultIfBlank(artifact.asset(), "plugin.zip");
            return artifactClient.fetchArtifact(artifact.url(), assetName);
        }
        return null;
    }

    private Map<String, QuirkOverride> loadQuirks(Path quirksPath)
            throws IOException
    {
        if (quirksPath == null || !Files.isRegularFile(quirksPath)) {
            return ImmutableMap.of();
        }
        QuirksFile quirksFile = tomlMapper.readValue(quirksPath.toFile(), QuirksFile.class);
        return quirksFile.overrides();
    }

    private static VersionAndDate resolvePluginVersion(
            PluginDescriptor descriptor,
            VerifyOptions options,
            String trinoVersion,
            String trinoReleasedAt)
    {
        if (options.pluginVersionOverride() != null && !options.pluginVersionOverride().isBlank()) {
            return new VersionAndDate(options.pluginVersionOverride(), "");
        }
        if (options.pluginBundle() != null) {
            String fileName = options.pluginBundle().getFileName().toString();
            return new VersionAndDate(fileName.replaceFirst("\\.(zip|jar)$", ""), "");
        }
        if (descriptor.isBuiltin()) {
            return new VersionAndDate(trinoVersion, trinoReleasedAt);
        }
        if (options.trinoUrl() != null && !options.trinoUrl().isBlank()) {
            return new VersionAndDate("unknown", "");
        }
        ArtifactDescriptor artifact = descriptor.artifact();
        String tag = artifact != null ? defaultIfBlank(artifact.tag(), trinoVersion) : trinoVersion;
        String releasedAt = artifact != null && artifact.releasedAt() != null ? artifact.releasedAt() : "";
        return new VersionAndDate(tag, releasedAt);
    }

    private static Provenance buildProvenance(VerifyOptions options)
    {
        String ciRunUrl = (options.ciRunUrl() != null && !options.ciRunUrl().isBlank()) ? options.ciRunUrl() : null;
        String submittedBy = (options.submittedBy() != null && !options.submittedBy().isBlank()) ? options.submittedBy() : null;
        return new Provenance(ObjectMappers.TOOL_VERSION, "cli", ciRunUrl, null, submittedBy);
    }

    public static RunOutcome computeRunOutcome(List<CheckResult> checks)
    {
        if (checks.isEmpty()) {
            return RunOutcome.INCONCLUSIVE;
        }
        if (checks.stream().anyMatch(check -> check.state() == SupportState.FAILED)) {
            return RunOutcome.FAILED;
        }
        boolean hasSubstantivePass = checks.stream().anyMatch(check -> {
            String id = check.id();
            boolean substantive = id.startsWith("readonly.")
                    || id.startsWith("relational.")
                    || id.startsWith("dml_ddl.")
                    || id.startsWith("types.")
                    || id.startsWith("functions.")
                    || SUBSTANTIVE_LIFECYCLE_CHECKS.contains(id);
            return substantive && (check.state() == SupportState.FULL || check.state() == SupportState.PARTIAL);
        });
        if (!hasSubstantivePass) {
            return RunOutcome.INCONCLUSIVE;
        }
        return RunOutcome.PASSED;
    }

    private static List<JsonNode> collectPlanNodes(JsonNode root)
    {
        List<JsonNode> nodes = new ArrayList<>();
        collectPlanNodesRecursive(root, nodes);
        return nodes;
    }

    private static void collectPlanNodesRecursive(JsonNode node, List<JsonNode> output)
    {
        if (node == null || node.isNull()) {
            return;
        }
        if (node.isObject()) {
            if (node.has("name")) {
                output.add(node);
            }
            if (node.has("children") && node.get("children").isArray()) {
                for (JsonNode child : node.get("children")) {
                    collectPlanNodesRecursive(child, output);
                }
            }
            node.properties().forEach(entry -> {
                if (!entry.getKey().equals("children") && entry.getValue().isObject() && entry.getValue().has("name")) {
                    collectPlanNodesRecursive(entry.getValue(), output);
                }
            });
        }
        else if (node.isArray()) {
            for (JsonNode item : node) {
                collectPlanNodesRecursive(item, output);
            }
        }
    }

    private static boolean nodeHasFilterPredicate(JsonNode node)
    {
        JsonNode descriptorNode = node.path("descriptor");
        if (descriptorNode.isObject() && descriptorNode.has("filterPredicate") && !descriptorNode.get("filterPredicate").asText("").isBlank()) {
            return true;
        }
        for (JsonNode detail : node.path("details")) {
            String text = detail.asText("");
            if (text.contains("filterPredicate") || text.toLowerCase(Locale.ROOT).contains("filter:")) {
                return true;
            }
        }
        return false;
    }

    private static boolean trinoTypesEquivalent(String expected, String actual)
    {
        return normalizeTrinoType(expected).equals(normalizeTrinoType(actual));
    }

    private static String normalizeTrinoType(String type)
    {
        return type.toLowerCase(Locale.ROOT)
                .replace("\"", "")
                .replace(" ", "")
                .replace("time(3)", "time")
                .replace("timestamp(3)", "timestamp");
    }

    private static boolean exactIntegralEquals(Object value, long expected)
    {
        if (value instanceof Byte || value instanceof Short || value instanceof Integer || value instanceof Long) {
            return ((Number) value).longValue() == expected;
        }
        if (value instanceof BigDecimal decimal) {
            return decimal.compareTo(BigDecimal.valueOf(expected)) == 0;
        }
        return false;
    }

    private static boolean doubleClose(Object value, double expected)
    {
        return value instanceof Number number && Math.abs(number.doubleValue() - expected) < FLOAT_TOLERANCE;
    }

    private static boolean decimalEquals(Object value, String expected)
    {
        if (value == null) {
            return false;
        }
        try {
            return new BigDecimal(value.toString()).compareTo(new BigDecimal(expected)) == 0;
        }
        catch (NumberFormatException ignored) {
            return false;
        }
    }

    private static boolean bytesMatchExpected(Object value)
    {
        if (value instanceof byte[] bytes) {
            return Arrays.equals(bytes, EXPECTED_VARBINARY);
        }
        if (value instanceof String text) {
            try {
                return Arrays.equals(Base64.getDecoder().decode(text), EXPECTED_VARBINARY);
            }
            catch (IllegalArgumentException ignored) {
                return false;
            }
        }
        return false;
    }

    private static boolean matchesComplexKind(String kind, Object value)
    {
        return switch (kind) {
            case "array" -> value instanceof Array || value instanceof List<?>;
            case "map" -> value instanceof Map<?, ?>;
            case "row" -> value instanceof Row || value instanceof Map<?, ?> || value instanceof Struct;
            default -> false;
        };
    }

    private static String substituteCapturedKey(String sql, String capturedKey)
    {
        if (capturedKey == null || !sql.contains("${key}")) {
            return sql;
        }
        return sql.replace("${key}", capturedKey.replace("'", "''"));
    }

    private static String summarizeTypeLabel(String trinoType)
    {
        String upper = trinoType.toUpperCase(Locale.ROOT);
        if (upper.length() <= 60) {
            return upper;
        }
        if (upper.startsWith("ARRAY(ROW(")) {
            return "ARRAY(ROW(...))";
        }
        if (upper.startsWith("ARRAY(")) {
            return "ARRAY(...)";
        }
        if (upper.startsWith("MAP(")) {
            return "MAP(...)";
        }
        if (upper.startsWith("ROW(")) {
            return "ROW(...)";
        }
        return upper.substring(0, 57) + "...";
    }

    private static boolean matchesPositiveResult(QueryResult queryResult)
    {
        if (queryResult.rows().isEmpty() || queryResult.rows().getFirst().isEmpty()) {
            return false;
        }
        Object first = queryResult.rows().getFirst().getFirst();
        if (first instanceof Number number) {
            return number.longValue() > 0;
        }
        return first != null;
    }

    private static boolean matchesZeroResult(QueryResult queryResult)
    {
        if (queryResult.rows().isEmpty()) {
            return true;
        }
        Object first = queryResult.rows().getFirst().isEmpty() ? null : queryResult.rows().getFirst().getFirst();
        if (first instanceof Number number) {
            return number.longValue() == 0;
        }
        return false;
    }

    private static boolean matchesExpectedArray(Object value)
    {
        if (value instanceof Array sqlArray) {
            try {
                Object inner = sqlArray.getArray();
                if (inner instanceof Object[] elements) {
                    return elements.length == 3
                            && exactIntegralEquals(elements[0], 1)
                            && exactIntegralEquals(elements[1], 2)
                            && exactIntegralEquals(elements[2], 3);
                }
            }
            catch (SQLException ignored) {
                return false;
            }
        }
        return false;
    }

    private static boolean matchesExpectedMap(Object value)
    {
        if (value instanceof Map<?, ?> map) {
            return map.size() == 1 && exactIntegralEquals(map.get("a"), 1);
        }
        return false;
    }

    private static boolean matchesExpectedRow(Object value)
    {
        if (value instanceof Row row) {
            List<RowField> fields = row.getFields();
            return fields.size() == 2
                    && exactIntegralEquals(fields.get(0).getValue(), 1)
                    && "x".equals(fields.get(1).getValue());
        }
        if (value instanceof Map<?, ?> map) {
            return exactIntegralEquals(map.get("a"), 1) && "x".equals(map.get("b"));
        }
        if (value instanceof Struct struct) {
            try {
                Object[] attributes = struct.getAttributes();
                return attributes.length == 2 && exactIntegralEquals(attributes[0], 1) && "x".equals(attributes[1]);
            }
            catch (SQLException ignored) {
                return false;
            }
        }
        return false;
    }

    private static String quoteIdentifier(String identifier)
    {
        return "\"%s\"".formatted(identifier.replace("\"", "\"\""));
    }

    private static String qualifiedTableName(String catalog, String schema, String table)
    {
        return "%s.%s.%s".formatted(quoteIdentifier(catalog), quoteIdentifier(schema), quoteIdentifier(table));
    }

    private static String defaultIfBlank(String value, String fallback)
    {
        if (value == null || value.isBlank()) {
            return fallback;
        }
        return value;
    }

    private static void closeResourcesQuietly(
            Throwable primary,
            TrinoContainer trino,
            GenericContainer<?> backend,
            Network network,
            Path stagedPluginDirectory)
    {
        Throwable combined = primary;
        if (trino != null) {
            try {
                trino.stop();
            }
            catch (RuntimeException exception) {
                combined = suppressOrAssign(combined, exception);
            }
        }
        if (backend != null) {
            try {
                backend.stop();
            }
            catch (RuntimeException exception) {
                combined = suppressOrAssign(combined, exception);
            }
        }
        if (network != null) {
            try {
                network.close();
            }
            catch (RuntimeException exception) {
                combined = suppressOrAssign(combined, exception);
            }
        }
        deleteRecursivelyQuietly(stagedPluginDirectory);
        if (primary == null && combined instanceof RuntimeException runtimeException) {
            throw runtimeException;
        }
    }

    private static Throwable suppressOrAssign(Throwable primary, Throwable secondary)
    {
        if (primary == null) {
            return secondary;
        }
        primary.addSuppressed(secondary);
        return primary;
    }

    private static void deleteRecursivelyQuietly(Path directory)
    {
        if (directory == null || !Files.exists(directory)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(directory)) {
            walk.sorted((left, right) -> right.compareTo(left)).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                }
                catch (IOException ignored) {
                    // Best-effort temporary cleanup
                }
            });
        }
        catch (IOException ignored) {
            // Best-effort temporary cleanup
        }
    }

    @FunctionalInterface
    private interface NonConnectorProbe
    {
        CheckResult run(Connection connection, VerifyConfig verifyConfig, Map<String, QuirkOverride> quirks);
    }

    @FunctionalInterface
    private interface SqlProbe
    {
        Observed run()
                throws SQLException;
    }

    private record Observed(SupportState state, String detail) {}

    private record ColumnDefinition(String name, String type) {}

    private record QueryResult(List<ColumnDefinition> columns, List<List<Object>> rows) {}

    private record LifecycleInfo(boolean catalogFound, String schema, String table, List<ColumnDefinition> columns) {}

    private record DmlProfileResult(String probeTable, boolean insertedRowsSurvive) {}

    private record VersionAndDate(String version, String releasedAt) {}

    public record PlanAnalysis(SupportState state, String detail) {}

    private record TypeProbe(
            String id,
            String sqlType,
            String literal,
            boolean complex,
            Predicate<Object> validator) {}

    private record ManagedEnvironment(
            Network network,
            GenericContainer<?> backend,
            TrinoContainer trino,
            Path stagedPluginDirectory,
            String backendVersion)
            implements AutoCloseable
    {
        public String jdbcUrl()
        {
            return trino.getJdbcUrl();
        }

        @Override
        public void close()
        {
            closeResourcesQuietly(null, trino, backend, network, stagedPluginDirectory);
        }
    }

    public static final class VerifyOptions
    {
        private final PluginDescriptor descriptor;
        private final Path quirksPath;
        private final Path pluginBundle;
        private final String trinoImage;
        private final String trinoUrl;
        private final String trinoUser;
        private final List<String> spiVersions;
        private final VerificationTier verificationTier;
        private final String backendVersion;
        private final String submittedBy;
        private final String ciRunUrl;
        private final String catalogOverride;
        private final String scratchSchema;
        private final String pluginVersionOverride;
        private final boolean allowCustomSql;

        private VerifyOptions(Builder builder)
        {
            this.descriptor = requireNonNull(builder.descriptor, "descriptor is null");
            this.quirksPath = builder.quirksPath;
            this.pluginBundle = builder.pluginBundle;
            this.trinoImage = builder.trinoImage;
            this.trinoUrl = builder.trinoUrl;
            this.trinoUser = builder.trinoUser;
            this.spiVersions = ImmutableList.copyOf(builder.spiVersions);
            this.verificationTier = requireNonNull(builder.verificationTier, "verificationTier is null");
            this.backendVersion = builder.backendVersion;
            this.submittedBy = builder.submittedBy;
            this.ciRunUrl = builder.ciRunUrl;
            this.catalogOverride = builder.catalogOverride;
            this.scratchSchema = builder.scratchSchema;
            this.pluginVersionOverride = builder.pluginVersionOverride;
            this.allowCustomSql = builder.allowCustomSql;
        }

        public static Builder builder(PluginDescriptor descriptor)
        {
            return new Builder(descriptor);
        }

        public PluginDescriptor descriptor()
        {
            return descriptor;
        }

        public Path quirksPath()
        {
            return quirksPath;
        }

        public Path pluginBundle()
        {
            return pluginBundle;
        }

        public String trinoImage()
        {
            return trinoImage;
        }

        public String trinoUrl()
        {
            return trinoUrl;
        }

        public String trinoUser()
        {
            return trinoUser;
        }

        public List<String> spiVersions()
        {
            return spiVersions;
        }

        public VerificationTier verificationTier()
        {
            return verificationTier;
        }

        public String backendVersion()
        {
            return backendVersion;
        }

        public String submittedBy()
        {
            return submittedBy;
        }

        public String ciRunUrl()
        {
            return ciRunUrl;
        }

        public String catalogOverride()
        {
            return catalogOverride;
        }

        public String scratchSchema()
        {
            return scratchSchema;
        }

        public String pluginVersionOverride()
        {
            return pluginVersionOverride;
        }

        public boolean allowCustomSql()
        {
            return allowCustomSql;
        }

        public static final class Builder
        {
            private final PluginDescriptor descriptor;
            private Path quirksPath;
            private Path pluginBundle;
            private String trinoImage;
            private String trinoUrl;
            private String trinoUser = "trino-verify";
            private List<String> spiVersions = ImmutableList.of();
            private VerificationTier verificationTier = VerificationTier.CONTAINER;
            private String backendVersion;
            private String submittedBy;
            private String ciRunUrl;
            private String catalogOverride;
            private String scratchSchema;
            private String pluginVersionOverride;
            private boolean allowCustomSql;

            private Builder(PluginDescriptor descriptor)
            {
                this.descriptor = requireNonNull(descriptor, "descriptor is null");
            }

            public Builder quirksPath(Path quirksPath)
            {
                this.quirksPath = quirksPath;
                return this;
            }

            public Builder pluginBundle(Path pluginBundle)
            {
                this.pluginBundle = pluginBundle;
                return this;
            }

            public Builder trinoImage(String trinoImage)
            {
                this.trinoImage = trinoImage;
                return this;
            }

            public Builder trinoUrl(String trinoUrl)
            {
                this.trinoUrl = trinoUrl;
                return this;
            }

            public Builder trinoUser(String trinoUser)
            {
                this.trinoUser = trinoUser;
                return this;
            }

            public Builder spiVersions(List<String> spiVersions)
            {
                this.spiVersions = spiVersions == null ? ImmutableList.of() : spiVersions;
                return this;
            }

            public Builder verificationTier(VerificationTier verificationTier)
            {
                this.verificationTier = verificationTier;
                return this;
            }

            public Builder backendVersion(String backendVersion)
            {
                this.backendVersion = backendVersion;
                return this;
            }

            public Builder submittedBy(String submittedBy)
            {
                this.submittedBy = submittedBy;
                return this;
            }

            public Builder ciRunUrl(String ciRunUrl)
            {
                this.ciRunUrl = ciRunUrl;
                return this;
            }

            public Builder catalogOverride(String catalogOverride)
            {
                this.catalogOverride = catalogOverride;
                return this;
            }

            public Builder scratchSchema(String scratchSchema)
            {
                this.scratchSchema = scratchSchema;
                return this;
            }

            public Builder pluginVersionOverride(String pluginVersionOverride)
            {
                this.pluginVersionOverride = pluginVersionOverride;
                return this;
            }

            public Builder allowCustomSql(boolean allowCustomSql)
            {
                this.allowCustomSql = allowCustomSql;
                return this;
            }

            public VerifyOptions build()
            {
                return new VerifyOptions(this);
            }
        }
    }
}

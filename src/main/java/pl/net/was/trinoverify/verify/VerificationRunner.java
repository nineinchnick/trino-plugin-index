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
import pl.net.was.trinoverify.model.PluginDescriptor.AuthProbeConfig;
import pl.net.was.trinoverify.model.PluginDescriptor.AuthenticatorProbeConfig;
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
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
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
            new TypeProbe("decimal_38", "DECIMAL(38, 10)", "DECIMAL '12345678901234567890.1234567890'", false, value -> decimalEquals(value, "12345678901234567890.1234567890")),
            new TypeProbe("varchar", "VARCHAR", "'trino'", false, value -> "trino".equals(value)),
            new TypeProbe("char", "CHAR(5)", "CAST('abc' AS CHAR(5))", false, value -> value instanceof String text && text.trim().equals("abc")),
            new TypeProbe("varbinary", "VARBINARY", "X'deadbeef'", false, VerificationRunner::bytesMatchExpected),
            new TypeProbe("date", "DATE", "DATE '2026-01-15'", false, value -> value != null && value.toString().equals("2026-01-15")),
            new TypeProbe("time", "TIME(3)", "TIME '12:34:56.789'", false, value -> value != null && value.toString().startsWith("12:34:56")),
            new TypeProbe("timetz_3", "TIME(3) WITH TIME ZONE", "TIME '12:34:56.789+00:00'", false, value -> value != null && value.toString().contains("12:34:56")),
            new TypeProbe("timestamp_0", "TIMESTAMP(0)", "TIMESTAMP '2026-01-15 12:34:56'", false, value -> value != null && value.toString().contains("2026-01-15") && value.toString().contains("12:34:56")),
            new TypeProbe("timestamp_3", "TIMESTAMP(3)", "TIMESTAMP '2026-01-15 12:34:56.789'", false, value -> value != null && value.toString().contains("2026-01-15") && value.toString().contains("12:34:56.789")),
            new TypeProbe("timestamp_6", "TIMESTAMP(6)", "TIMESTAMP '2026-01-15 12:34:56.123456'", false, value -> value != null && value.toString().contains("2026-01-15") && value.toString().contains("12:34:56.123456")),
            new TypeProbe("timestamp_9", "TIMESTAMP(9)", "TIMESTAMP '2026-01-15 12:34:56.123456789'", false, value -> value != null && value.toString().contains("2026-01-15") && value.toString().contains("12:34:56.123456789")),
            new TypeProbe("timestamptz_3", "TIMESTAMP(3) WITH TIME ZONE", "TIMESTAMP '2026-01-15 12:34:56.789 UTC'", false, value -> value != null && value.toString().contains("2026-01-15") && value.toString().contains("12:34:56.789")),
            new TypeProbe("interval_ym", "INTERVAL YEAR TO MONTH", "INTERVAL '1-2' YEAR TO MONTH", false, value -> value != null && value.toString().contains("1-2")),
            new TypeProbe("interval_ds", "INTERVAL DAY TO SECOND", "INTERVAL '1 02:03:04.567' DAY TO SECOND", false, value -> value != null && value.toString().contains("02:03:04")),
            new TypeProbe("json", "JSON", "JSON '{\"k\":1}'", false, value -> value != null && value.toString().replace(" ", "").equals("{\"k\":1}")),
            new TypeProbe("ipaddress", "IPADDRESS", "IPADDRESS '192.0.2.1'", false, value -> value != null && "192.0.2.1".equals(value.toString())),
            new TypeProbe("array", "ARRAY(INTEGER)", "ARRAY[1, 2, 3]", true, VerificationRunner::matchesExpectedArray),
            new TypeProbe("map", "MAP(VARCHAR, INTEGER)", "MAP(ARRAY['a'], ARRAY[1])", true, VerificationRunner::matchesExpectedMap),
            new TypeProbe("row", "ROW(a INTEGER, b VARCHAR)", "CAST(ROW(1, 'x') AS ROW(a INTEGER, b VARCHAR))", true, VerificationRunner::matchesExpectedRow),
            new TypeProbe("nested_complex", "ARRAY(ROW(id INTEGER, name VARCHAR))", "ARRAY[CAST(ROW(1, 'x') AS ROW(id INTEGER, name VARCHAR))]", true, VerificationRunner::matchesExpectedNestedComplex),
            new TypeProbe("uuid", "UUID", "UUID '12151fd2-7586-11e9-8f9e-2a86e4085a59'", false, value -> value != null && "12151fd2-7586-11e9-8f9e-2a86e4085a59".equalsIgnoreCase(value.toString())));

    private final Map<String, NonConnectorProbeSpec> nonConnectorProbes = ImmutableMap.<String, NonConnectorProbeSpec>builder()
            .put("functions", new NonConnectorProbeSpec("lifecycle.show_functions", this::probeFunctions))
            .put("types", new NonConnectorProbeSpec("lifecycle.types", this::probeTypes))
            .put("group-provider", new NonConnectorProbeSpec("lifecycle.current_groups", this::probeGroupProvider))
            .put("access-control", new NonConnectorProbeSpec("lifecycle.access_control_enforcement", this::probeAccessControl))
            .put("event-listener", new NonConnectorProbeSpec("lifecycle.event_listener", this::probeEventListener))
            .put("blob-cache", new NonConnectorProbeSpec("lifecycle.blob_cache", this::probeBlobCache))
            .put("exchange-manager", new NonConnectorProbeSpec("lifecycle.exchange_manager", this::probeExchangeManager))
            .put("authenticator", new NonConnectorProbeSpec("lifecycle.authenticator", this::probeAuthenticator))
            .put("resource-group-manager", new NonConnectorProbeSpec("lifecycle.resource_group_manager", this::probeResourceGroupManager))
            .put("session-property-manager", new NonConnectorProbeSpec("lifecycle.session_property_manager", this::probeSessionPropertyManager))
            .put("spooling-manager", new NonConnectorProbeSpec("lifecycle.spooling_manager", this::probeSpoolingManager))
            .put("language-function-engine", new NonConnectorProbeSpec("lifecycle.language_function_engine", this::probeLanguageFunctionEngine))
            .buildOrThrow();

    private static final Set<String> SUBSTANTIVE_LIFECYCLE_CHECKS = ImmutableSet.of(
            "lifecycle.show_functions",
            "lifecycle.types",
            "lifecycle.current_groups",
            "lifecycle.access_control_enforcement",
            "lifecycle.event_listener",
            "lifecycle.blob_cache",
            "lifecycle.exchange_manager",
            "lifecycle.authenticator",
            "lifecycle.resource_group_manager",
            "lifecycle.session_property_manager",
            "lifecycle.spooling_manager",
            "lifecycle.language_function_engine");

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
            try (Connection connection = openJdbcConnection(options.trinoUrl(), options.trinoUser(), null)) {
                trinoVersion = queryServerVersion(connection);
                capabilities = executeProfiles(
                        connection,
                        catalogName,
                        descriptor,
                        quirks,
                        checks,
                        typeMappings,
                        null,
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
                AuthenticatorProbeConfig authConfig = verifyConfig == null ? null : verifyConfig.authenticatorProbe();
                String jdbcUser = authConfig != null ? authConfig.username() : options.trinoUser();
                String jdbcPassword = authConfig != null ? authConfig.password() : null;
                try (Connection connection = openJdbcConnection(environment.jdbcUrl(), jdbcUser, jdbcPassword)) {
                    trinoVersion = queryServerVersion(connection);
                    waitForActiveWorker(connection);
                    capabilities = executeProfiles(
                            connection,
                            catalogName,
                            descriptor,
                            quirks,
                            checks,
                            typeMappings,
                            environment,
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
            case "limit" -> analyzeLimitPlan(nodeNames, scanNodes);
            case "topn" -> analyzeTopNPlan(nodeNames, scanNodes);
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

    private static PlanAnalysis analyzeLimitPlan(List<String> nodeNames, List<JsonNode> scanNodes)
    {
        boolean hasLimit = nodeNames.stream().anyMatch(name -> name.contains("Limit") || name.contains("TopN"));
        if (!hasLimit) {
            return new PlanAnalysis(SupportState.FULL, "LIMIT absorbed into TableScan");
        }
        if (scanNodesContainHint(scanNodes, "limit")) {
            return new PlanAnalysis(SupportState.PARTIAL, "Limit pushed to connector with residual Trino Limit");
        }
        return new PlanAnalysis(SupportState.UNSUPPORTED, "LIMIT evaluated in Trino");
    }

    private static PlanAnalysis analyzeTopNPlan(List<String> nodeNames, List<JsonNode> scanNodes)
    {
        boolean hasTopNOrSort = nodeNames.stream().anyMatch(name -> name.contains("TopN") || name.contains("Sort"));
        if (!hasTopNOrSort) {
            return new PlanAnalysis(SupportState.FULL, "ORDER BY ... LIMIT absorbed into TableScan");
        }
        if (scanNodesContainHint(scanNodes, "topn") || scanNodesContainHint(scanNodes, "sort") || scanNodesContainHint(scanNodes, "limit")) {
            return new PlanAnalysis(SupportState.PARTIAL, "TopN partially pushed to connector with residual Trino TopN");
        }
        return new PlanAnalysis(SupportState.UNSUPPORTED, "TopN evaluated in Trino");
    }

    private static boolean scanNodesContainHint(List<JsonNode> scanNodes, String keyword)
    {
        for (JsonNode scanNode : scanNodes) {
            JsonNode descriptor = scanNode.path("descriptor");
            if (descriptor.isObject()) {
                for (Map.Entry<String, JsonNode> entry : descriptor.properties()) {
                    String key = entry.getKey().toLowerCase(Locale.ROOT);
                    String val = entry.getValue().asText("").toLowerCase(Locale.ROOT);
                    if (key.contains(keyword) || val.contains(keyword + "=") || val.contains(keyword + ":")) {
                        return true;
                    }
                }
            }
            for (JsonNode detail : scanNode.path("details")) {
                String text = detail.asText("").toLowerCase(Locale.ROOT);
                if (text.contains(keyword + "=") || text.contains(keyword + ":")) {
                    return true;
                }
            }
        }
        return false;
    }

    private Map<String, CapabilityResult> executeProfiles(
            Connection connection,
            String catalog,
            PluginDescriptor descriptor,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            List<TypeMappingResult> typeMappings,
            ManagedEnvironment environment,
            boolean liveExternal,
            String scratchSchemaArgument,
            boolean allowCustomSql)
    {
        if (!descriptor.isConnector()) {
            return executeNonConnectorChecks(connection, descriptor, quirks, checks, environment);
        }

        List<String> profiles = descriptor.effectiveProfiles();
        VerifyConfig verifyConfig = descriptor.verifyConfig();
        String sampleSchema = verifyConfig != null && verifyConfig.sampleSchema() != null ? verifyConfig.sampleSchema() : "";
        String sampleTable = verifyConfig != null && verifyConfig.sampleTable() != null ? verifyConfig.sampleTable() : "";
        String effectiveScratch = resolveScratchSchema(liveExternal, scratchSchemaArgument, verifyConfig);

        Map<String, CapabilityResult> capabilities = new LinkedHashMap<>();
        LifecycleInfo lifecycle = runLifecycleProfile(connection, catalog, sampleSchema, sampleTable, effectiveScratch, liveExternal, quirks, checks);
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
        boolean supportsCreateTable = false;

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
                supportsCreateTable = dmlResult.createTableSucceeded();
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
                runLimitAndTopNProbes(connection, catalog, probeSchema, probeTable, probeColumns, quirks, checks, capabilities);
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
                capabilities.putIfAbsent("complex_types", CapabilityResult.of(
                        SupportState.UNKNOWN,
                        "relational",
                        ImmutableList.of("No CREATE TABLE or complex-type sample columns available to probe"),
                        null));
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

            if (verifyConfig != null && verifyConfig.authProbe() != null) {
                runAuthProbe(verifyConfig.authProbe(), environment, capabilities, quirks, checks);
            }

            if (!probeSchema.isBlank() && !probeTable.isBlank() && profiles.contains("readonly")) {
                String fteScratch = !effectiveScratch.isBlank() ? effectiveScratch : (liveExternal ? "" : probeSchema);
                runFteProfile(
                        connection,
                        catalog,
                        probeSchema,
                        probeTable,
                        fteScratch,
                        supportsCreateTable && !liveExternal,
                        quirks,
                        checks,
                        capabilities);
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
            String effectiveScratch,
            boolean liveExternal,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks)
    {
        LifecycleState state = new LifecycleState(sampleTable);
        checks.add(runObservedCheck("lifecycle.show_catalogs", "lifecycle", quirks, () -> probeShowCatalogs(connection, catalog, state)));

        if (!state.catalogFound) {
            return new LifecycleInfo(false, "", "", ImmutableList.of());
        }

        if (!liveExternal && !effectiveScratch.isBlank()) {
            try {
                executeUpdate(connection, "CREATE SCHEMA IF NOT EXISTS %s.%s".formatted(quoteIdentifier(catalog), quoteIdentifier(effectiveScratch)));
            }
            catch (SQLException ignored) {
                // Schema may already exist or connector may not support CREATE SCHEMA
            }
        }

        checks.add(runObservedCheck("lifecycle.show_schemas", "lifecycle", quirks, () -> probeShowSchemas(connection, catalog, state)));

        String chosenSchema = !sampleSchema.isBlank() ? sampleSchema : (state.schemas.isEmpty() ? "" : state.schemas.getFirst());

        if (!chosenSchema.isBlank()) {
            checks.add(runObservedCheck("lifecycle.show_tables", "lifecycle", quirks, () -> probeShowTables(connection, catalog, chosenSchema, state)));
        }

        if (!chosenSchema.isBlank() && !state.chosenTable.isBlank()) {
            checks.add(runObservedCheck("lifecycle.describe_table", "lifecycle", quirks, () -> probeDescribeTable(connection, catalog, chosenSchema, state)));
        }
        return new LifecycleInfo(true, chosenSchema, state.chosenTable, ImmutableList.copyOf(state.columns));
    }

    private Observed probeShowCatalogs(Connection connection, String catalog, LifecycleState state)
            throws SQLException
    {
        List<List<Object>> rows = executeQuery(connection, "SHOW CATALOGS", DEFAULT_MAX_ROWS).rows();
        Set<String> catalogs = new LinkedHashSet<>();
        for (List<Object> row : rows) {
            if (!row.isEmpty() && row.getFirst() != null) {
                catalogs.add(row.getFirst().toString().toLowerCase(Locale.ROOT));
            }
        }
        if (catalogs.contains(catalog.toLowerCase(Locale.ROOT))) {
            state.catalogFound = true;
            return new Observed(SupportState.FULL, "Found catalog %s".formatted(catalog));
        }
        return new Observed(SupportState.FAILED, "Catalog '%s' not found; available: %s".formatted(catalog, String.join(", ", catalogs)));
    }

    private Observed probeShowSchemas(Connection connection, String catalog, LifecycleState state)
            throws SQLException
    {
        List<List<Object>> rows = executeQuery(connection, "SHOW SCHEMAS FROM %s".formatted(quoteIdentifier(catalog)), DEFAULT_MAX_ROWS).rows();
        for (List<Object> row : rows) {
            if (!row.isEmpty() && row.getFirst() != null) {
                String schemaName = row.getFirst().toString();
                if (!schemaName.equalsIgnoreCase("information_schema")) {
                    state.schemas.add(schemaName);
                }
            }
        }
        return new Observed(SupportState.FULL, "%d schema(s)".formatted(state.schemas.size()));
    }

    private Observed probeShowTables(Connection connection, String catalog, String chosenSchema, LifecycleState state)
            throws SQLException
    {
        String sql = "SHOW TABLES FROM %s.%s".formatted(quoteIdentifier(catalog), quoteIdentifier(chosenSchema));
        List<List<Object>> rows = executeQuery(connection, sql, DEFAULT_MAX_ROWS).rows();
        if (state.chosenTable.isBlank() && !rows.isEmpty() && !rows.getFirst().isEmpty()) {
            state.chosenTable = String.valueOf(rows.getFirst().getFirst());
        }
        return new Observed(SupportState.FULL, "%d table(s) in %s".formatted(rows.size(), chosenSchema));
    }

    private Observed probeDescribeTable(Connection connection, String catalog, String chosenSchema, LifecycleState state)
            throws SQLException
    {
        String sql = "DESCRIBE %s".formatted(qualifiedTableName(catalog, chosenSchema, state.chosenTable));
        List<List<Object>> rows = executeQuery(connection, sql, DEFAULT_MAX_ROWS).rows();
        for (List<Object> row : rows) {
            if (row.size() >= 2 && row.get(0) != null && row.get(1) != null) {
                state.columns.add(new ColumnDefinition(row.get(0).toString(), row.get(1).toString()));
            }
        }
        return new Observed(SupportState.FULL, "%d column(s)".formatted(state.columns.size()));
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
        CheckResult readCheck = runObservedCheck("readonly.select_limit", "readonly", quirks, () -> probeSelectLimit(connection, selectSql));
        checks.add(readCheck);
        capabilities.put("read", CapabilityResult.of(readCheck.state(), "readonly", readCheck.caveats(), selectSql));

        if (columns.size() >= 2) {
            String firstColumn = columns.get(0).name();
            String secondColumn = columns.get(1).name();
            CheckResult pruningCheck = runObservedCheck(
                    "readonly.column_pruning",
                    "readonly",
                    quirks,
                    () -> probeColumnPruning(connection, qualifiedTable, firstColumn, secondColumn));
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
            CheckResult filterCheck = runObservedCheck(
                    "readonly.filter_pushdown",
                    "readonly",
                    quirks,
                    () -> probeFilterPushdown(connection, qualifiedTable, filterColumn, filterLiteral, controlledInsertedData));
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

    private Observed probeSelectLimit(Connection connection, String selectSql)
            throws SQLException
    {
        QueryResult result = executeQuery(connection, selectSql, SAMPLE_QUERY_MAX_ROWS);
        return new Observed(SupportState.FULL, "%d row(s)".formatted(result.rows().size()));
    }

    private Observed probeColumnPruning(Connection connection, String qualifiedTable, String firstColumn, String secondColumn)
            throws SQLException
    {
        String sql = "SELECT %s FROM %s LIMIT %d".formatted(quoteIdentifier(firstColumn), qualifiedTable, SAMPLE_QUERY_MAX_ROWS);
        PlanAnalysis analysis = analyzeExplainPlan(explainJson(connection, sql), "projection", firstColumn, secondColumn);
        return new Observed(analysis.state(), analysis.detail());
    }

    private Observed probeFilterPushdown(
            Connection connection,
            String qualifiedTable,
            String filterColumn,
            String filterLiteral,
            boolean controlledInsertedData)
            throws SQLException
    {
        String sql = "SELECT * FROM %s WHERE %s = %s LIMIT %d"
                .formatted(qualifiedTable, quoteIdentifier(filterColumn), filterLiteral, SAMPLE_QUERY_MAX_ROWS);
        JsonNode plan = explainJson(connection, sql);
        QueryResult result = executeQuery(connection, sql, SAMPLE_QUERY_MAX_ROWS);
        if (controlledInsertedData && result.rows().isEmpty()) {
            return new Observed(SupportState.FAILED, "Filter query matched 0 rows on controlled probe table");
        }
        PlanAnalysis analysis = analyzeExplainPlan(plan, "filter", "", "");
        return new Observed(analysis.state(), analysis.detail());
    }

    private void runLimitAndTopNProbes(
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
        CheckResult limitCheck = runObservedCheck("relational.limit_pushdown", "relational", quirks, () -> probeLimitPushdown(connection, qualifiedTable));
        checks.add(limitCheck);

        CheckResult topNCheck = null;
        OptionalOrderColumn orderColumn = findOrderableColumn(columns);
        if (orderColumn.name() != null) {
            String orderColName = orderColumn.name();
            topNCheck = runObservedCheck("relational.topn_pushdown", "relational", quirks, () -> probeTopNPushdown(connection, qualifiedTable, orderColName));
            checks.add(topNCheck);
        }

        if (limitCheck.state() == SupportState.FULL && (topNCheck == null || topNCheck.state() == SupportState.FULL)) {
            String evidence = topNCheck != null
                    ? "LIMIT and TopN (ORDER BY ... LIMIT) pushed down into TableScan"
                    : limitCheck.detail();
            capabilities.put("limit_pushdown", CapabilityResult.of(SupportState.FULL, "relational", limitCheck.caveats(), evidence));
        }
        else if (limitCheck.state() == SupportState.FULL || (topNCheck != null && topNCheck.state() == SupportState.FULL)) {
            List<String> caveats = new ArrayList<>();
            if (limitCheck.caveats() != null) {
                caveats.addAll(limitCheck.caveats());
            }
            if (limitCheck.state() == SupportState.FULL && topNCheck != null && topNCheck.state() != SupportState.FULL) {
                caveats.add("LIMIT pushed down; TopN (ORDER BY ... LIMIT) evaluated in Trino");
            }
            else if (topNCheck != null && topNCheck.state() == SupportState.FULL) {
                caveats.add("TopN pushed down; plain LIMIT evaluated in Trino");
            }
            capabilities.put("limit_pushdown", CapabilityResult.of(SupportState.PARTIAL, "relational", caveats, limitCheck.detail()));
        }
        else if (limitCheck.state() == SupportState.PARTIAL || (topNCheck != null && topNCheck.state() == SupportState.PARTIAL)) {
            capabilities.put("limit_pushdown", CapabilityResult.of(SupportState.PARTIAL, "relational", limitCheck.caveats(), limitCheck.detail()));
        }
        else {
            capabilities.put("limit_pushdown", CapabilityResult.of(limitCheck.state(), "relational", limitCheck.caveats(), limitCheck.detail()));
        }
    }

    private Observed probeLimitPushdown(Connection connection, String qualifiedTable)
            throws SQLException
    {
        String sql = "SELECT * FROM %s LIMIT %d".formatted(qualifiedTable, SAMPLE_QUERY_MAX_ROWS);
        PlanAnalysis analysis = analyzeExplainPlan(explainJson(connection, sql), "limit", "", "");
        return new Observed(analysis.state(), analysis.detail());
    }

    private Observed probeTopNPushdown(Connection connection, String qualifiedTable, String orderColName)
            throws SQLException
    {
        String sql = "SELECT * FROM %s ORDER BY %s LIMIT %d"
                .formatted(qualifiedTable, quoteIdentifier(orderColName), SAMPLE_QUERY_MAX_ROWS);
        PlanAnalysis analysis = analyzeExplainPlan(explainJson(connection, sql), "topn", "", "");
        return new Observed(analysis.state(), analysis.detail());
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
        if (!capabilities.containsKey("limit_pushdown")) {
            runLimitAndTopNProbes(connection, catalog, schema, table, columns, quirks, checks, capabilities);
        }

        CheckResult aggregationCheck = runObservedCheck(
                "relational.aggregation_pushdown",
                "relational",
                quirks,
                () -> probeAggregationPushdown(connection, qualifiedTable));
        checks.add(aggregationCheck);
        capabilities.put("aggregation_pushdown", CapabilityResult.of(
                aggregationCheck.state(), "relational", aggregationCheck.caveats(), aggregationCheck.detail()));

        if (!columns.isEmpty()) {
            String joinColumn = columns.getFirst().name();
            CheckResult joinCheck = runObservedCheck(
                    "relational.join_pushdown",
                    "relational",
                    quirks,
                    () -> probeJoinPushdown(connection, qualifiedTable, joinColumn));
            checks.add(joinCheck);
            capabilities.put("join_pushdown", CapabilityResult.of(
                    joinCheck.state(), "relational", joinCheck.caveats(), joinCheck.detail()));
        }
        else {
            capabilities.put("join_pushdown", CapabilityResult.of(
                    SupportState.UNKNOWN, "relational", ImmutableList.of("No columns available for join probe"), null));
        }
    }

    private Observed probeAggregationPushdown(Connection connection, String qualifiedTable)
            throws SQLException
    {
        String sql = "SELECT count(*) FROM %s".formatted(qualifiedTable);
        PlanAnalysis analysis = analyzeExplainPlan(explainJson(connection, sql), "aggregation", "", "");
        return new Observed(analysis.state(), analysis.detail());
    }

    private Observed probeJoinPushdown(Connection connection, String qualifiedTable, String joinColumn)
            throws SQLException
    {
        String quoted = quoteIdentifier(joinColumn);
        String sql = "SELECT a.%s FROM %s a JOIN %s b ON a.%s = b.%s LIMIT %d"
                .formatted(quoted, qualifiedTable, qualifiedTable, quoted, quoted, SAMPLE_QUERY_MAX_ROWS);
        PlanAnalysis analysis = analyzeExplainPlan(explainJson(connection, sql), "join", "", "");
        return new Observed(analysis.state(), analysis.detail());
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
        DmlDdlState state = new DmlDdlState();

        if (!liveExternal && !schema.isBlank()) {
            try {
                executeUpdate(connection, "CREATE SCHEMA IF NOT EXISTS %s.%s".formatted(quoteIdentifier(catalog), quoteIdentifier(schema)));
            }
            catch (SQLException ignored) {
                // Schema may already exist or connector may not support CREATE SCHEMA
            }
        }

        CheckResult createCheck = runObservedCheck("dml_ddl.create_table", "dml-ddl", quirks, () -> probeCreateTable(connection, qualifiedTable, state));
        checks.add(createCheck);

        if (state.createSucceeded) {
            try {
                checks.add(runObservedCheck("dml_ddl.insert", "dml-ddl", quirks, () -> probeInsert(connection, qualifiedTable, state)));
                checks.add(runObservedCheck("dml_ddl.delete", "dml-ddl", quirks, () -> probeDelete(connection, qualifiedTable, state)));
                checks.add(runObservedCheck("dml_ddl.update", "dml-ddl", quirks, () -> probeUpdate(connection, qualifiedTable, state)));
                checks.add(runObservedCheck("dml_ddl.merge", "dml-ddl", quirks, () -> probeMerge(connection, qualifiedTable, state)));
                checks.add(runObservedCheck("dml_ddl.alter_table", "dml-ddl", quirks, () -> probeAlterTable(connection, qualifiedTable, state)));

                String truncateTable = qualifiedTableName(catalog, schema, "trino_verify_trunc_%s".formatted(suffix));
                checks.add(runObservedCheck("dml_ddl.truncate", "dml-ddl", quirks, () -> probeTruncateTable(connection, truncateTable, state, checks)));

                String tempSchema = "%s.%s".formatted(quoteIdentifier(catalog), quoteIdentifier("trino_verify_sch_" + suffix));
                checks.add(runObservedCheck("dml_ddl.create_schema", "dml-ddl", quirks, () -> probeCreateSchema(connection, tempSchema, state, checks)));

                runTypeRoundTripProbes(connection, catalog, schema, state.insertSucceeded, quirks, checks, typeMappings, capabilities);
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
                    state,
                    liveExternal,
                    allowCustomSql);
        }

        if (!capabilities.containsKey("dml_write")) {
            List<String> succeededOps = new ArrayList<>();
            List<String> dmlCaveats = new ArrayList<>();
            if (state.insertSucceeded) {
                succeededOps.add("INSERT");
            }
            else {
                dmlCaveats.add("INSERT unsupported or failed");
            }
            if (state.deleteSucceeded) {
                succeededOps.add("DELETE");
            }
            else {
                dmlCaveats.add("DELETE unsupported or unverified");
            }
            if (state.updateSucceeded) {
                succeededOps.add("UPDATE");
            }
            else {
                dmlCaveats.add("UPDATE unsupported or unverified");
            }
            if (state.mergeSucceeded) {
                succeededOps.add("MERGE");
            }
            else {
                dmlCaveats.add("MERGE unsupported or unverified");
            }

            if (dmlCaveats.isEmpty()) {
                capabilities.put("dml_write", CapabilityResult.of(
                        SupportState.FULL,
                        "dml-ddl",
                        null,
                        "Verified INSERT, DELETE, UPDATE, MERGE row mutations"));
            }
            else if (!succeededOps.isEmpty()) {
                capabilities.put("dml_write", CapabilityResult.of(
                        SupportState.PARTIAL,
                        "dml-ddl",
                        dmlCaveats,
                        "Verified %s row mutation(s)".formatted(String.join(", ", succeededOps))));
            }
            else {
                capabilities.put("dml_write", CapabilityResult.of(SupportState.UNSUPPORTED, "dml-ddl", dmlCaveats, "INSERT/UPDATE/DELETE/MERGE probes"));
            }
        }

        if (state.createSucceeded) {
            List<String> ddlCaveats = new ArrayList<>();
            if (!state.alterSucceeded) {
                ddlCaveats.add("ALTER TABLE ADD/RENAME/DROP COLUMN unsupported or failed");
            }
            if (!state.truncateSucceeded) {
                ddlCaveats.add("TRUNCATE TABLE unsupported or failed");
            }
            if (!state.createSchemaSucceeded) {
                ddlCaveats.add("CREATE/DROP SCHEMA unsupported or failed");
            }
            if (ddlCaveats.isEmpty()) {
                capabilities.put("ddl", CapabilityResult.of(
                        SupportState.FULL,
                        "dml-ddl",
                        null,
                        "Verified CREATE/DROP TABLE, ALTER TABLE, TRUNCATE, CREATE/DROP SCHEMA"));
            }
            else {
                capabilities.put("ddl", CapabilityResult.of(
                        SupportState.PARTIAL,
                        "dml-ddl",
                        ddlCaveats,
                        "CREATE/DROP TABLE verified with partial DDL support"));
            }
        }
        else {
            capabilities.put("ddl", CapabilityResult.of(createCheck.state(), "dml-ddl", createCheck.caveats(), createCheck.detail()));
        }

        String temporaryView = "trino_verify_view_%s".formatted(suffix);
        String qualifiedView = qualifiedTableName(catalog, schema, temporaryView);
        CheckResult viewCheck = runObservedCheck("dml_ddl.create_view", "dml-ddl", quirks, () -> probeCreateView(connection, qualifiedView, state));
        checks.add(viewCheck);
        if (state.viewCreated) {
            safeDrop(connection, "VIEW", qualifiedView, checks, "dml_ddl.drop_view");
        }

        String temporaryMv = "trino_verify_mv_%s".formatted(suffix);
        String qualifiedMv = qualifiedTableName(catalog, schema, temporaryMv);
        CheckResult mvCheck = runObservedCheck(
                "dml_ddl.create_materialized_view",
                "dml-ddl",
                quirks,
                () -> probeCreateMaterializedView(connection, qualifiedMv, state));
        checks.add(mvCheck);
        if (state.mvCreated) {
            safeDrop(connection, "MATERIALIZED VIEW", qualifiedMv, checks, "dml_ddl.drop_materialized_view");
        }

        if (state.viewCreated && state.mvCreated) {
            capabilities.put("views_mv", CapabilityResult.of(
                    SupportState.FULL,
                    "dml-ddl",
                    null,
                    "Verified CREATE/DROP VIEW and CREATE/REFRESH/DROP MATERIALIZED VIEW"));
        }
        else if (state.viewCreated) {
            capabilities.put("views_mv", CapabilityResult.of(
                    SupportState.PARTIAL,
                    "dml-ddl",
                    ImmutableList.of("CREATE VIEW verified; Materialized Views unsupported or failed"),
                    "CREATE VIEW probe"));
        }
        else if (state.mvCreated) {
            capabilities.put("views_mv", CapabilityResult.of(
                    SupportState.PARTIAL,
                    "dml-ddl",
                    ImmutableList.of("Materialized Views verified; CREATE VIEW unsupported or failed"),
                    "CREATE MATERIALIZED VIEW probe"));
        }
        else {
            capabilities.put("views_mv", CapabilityResult.of(viewCheck.state(), "dml-ddl", viewCheck.caveats(), viewCheck.detail()));
        }

        return new DmlProfileResult(
                (state.createSucceeded && keepSampleForReadonly) ? temporaryTable : null,
                state.insertSucceeded,
                state.createSucceeded);
    }

    private Observed probeCreateTable(Connection connection, String qualifiedTable, DmlDdlState state)
            throws SQLException
    {
        executeUpdate(connection, "CREATE TABLE %s (id INTEGER, name VARCHAR)".formatted(qualifiedTable));
        state.createSucceeded = true;
        return new Observed(SupportState.FULL, "Created temporary table");
    }

    private Observed probeInsert(Connection connection, String qualifiedTable, DmlDdlState state)
            throws SQLException
    {
        executeUpdate(connection, "INSERT INTO %s VALUES (1, 'a'), (2, 'b')".formatted(qualifiedTable));
        QueryResult queryResult = executeQuery(connection, "SELECT count(*) FROM %s".formatted(qualifiedTable), SAMPLE_QUERY_MAX_ROWS);
        long rowCount = queryResult.rows().isEmpty() ? 0 : ((Number) queryResult.rows().getFirst().getFirst()).longValue();
        if (rowCount != 2) {
            return new Observed(SupportState.FAILED, "Expected 2 inserted rows, got %d".formatted(rowCount));
        }
        state.insertSucceeded = true;
        return new Observed(SupportState.FULL, "Inserted and verified 2 rows");
    }

    private Observed probeDelete(Connection connection, String qualifiedTable, DmlDdlState state)
            throws SQLException
    {
        executeUpdate(connection, "DELETE FROM %s WHERE id = 1".formatted(qualifiedTable));
        if (!state.insertSucceeded) {
            return new Observed(SupportState.INCONCLUSIVE, "DELETE executed without setup rows (INSERT unavailable)");
        }
        QueryResult queryResult = executeQuery(connection, "SELECT count(*) FROM %s".formatted(qualifiedTable), SAMPLE_QUERY_MAX_ROWS);
        long rowCount = queryResult.rows().isEmpty() ? -1 : ((Number) queryResult.rows().getFirst().getFirst()).longValue();
        if (rowCount != 1) {
            return new Observed(SupportState.FAILED, "Expected 1 remaining row after DELETE, got %d".formatted(rowCount));
        }
        state.deleteSucceeded = true;
        return new Observed(SupportState.FULL, "Deleted row and verified remaining count");
    }

    private Observed probeUpdate(Connection connection, String qualifiedTable, DmlDdlState state)
            throws SQLException
    {
        executeUpdate(connection, "UPDATE %s SET name = 'updated' WHERE id = 2".formatted(qualifiedTable));
        if (!state.insertSucceeded) {
            return new Observed(SupportState.INCONCLUSIVE, "UPDATE executed without setup rows (INSERT unavailable)");
        }
        QueryResult queryResult = executeQuery(connection, "SELECT name FROM %s WHERE id = 2".formatted(qualifiedTable), SAMPLE_QUERY_MAX_ROWS);
        if (queryResult.rows().isEmpty() || !"updated".equals(String.valueOf(queryResult.rows().getFirst().getFirst()))) {
            return new Observed(SupportState.FAILED, "UPDATE did not persist expected value");
        }
        state.updateSucceeded = true;
        return new Observed(SupportState.FULL, "Updated row and verified value");
    }

    private Observed probeMerge(Connection connection, String qualifiedTable, DmlDdlState state)
            throws SQLException
    {
        if (!state.insertSucceeded) {
            return new Observed(SupportState.INCONCLUSIVE, "Skipped MERGE because prerequisite INSERT unavailable");
        }
        String mergeSql = "MERGE INTO %s t USING (VALUES (2, 'merged'), (3, 'added')) s(id, name) ON t.id = s.id "
                + "WHEN MATCHED THEN UPDATE SET name = s.name "
                + "WHEN NOT MATCHED THEN INSERT (id, name) VALUES (s.id, s.name)";
        executeUpdate(connection, mergeSql.formatted(qualifiedTable));
        QueryResult mergedRow = executeQuery(connection, "SELECT name FROM %s WHERE id = 2".formatted(qualifiedTable), SAMPLE_QUERY_MAX_ROWS);
        QueryResult insertedRow = executeQuery(connection, "SELECT name FROM %s WHERE id = 3".formatted(qualifiedTable), SAMPLE_QUERY_MAX_ROWS);
        if (mergedRow.rows().isEmpty() || !"merged".equals(String.valueOf(mergedRow.rows().getFirst().getFirst()))
                || insertedRow.rows().isEmpty() || !"added".equals(String.valueOf(insertedRow.rows().getFirst().getFirst()))) {
            return new Observed(SupportState.FAILED, "MERGE did not persist expected matched and unmatched rows");
        }
        state.mergeSucceeded = true;
        return new Observed(SupportState.FULL, "Merged matched update and unmatched insert rows");
    }

    private Observed probeAlterTable(Connection connection, String qualifiedTable, DmlDdlState state)
            throws SQLException
    {
        executeUpdate(connection, "ALTER TABLE %s ADD COLUMN extra_col VARCHAR".formatted(qualifiedTable));
        executeUpdate(connection, "ALTER TABLE %s RENAME COLUMN extra_col TO renamed_col".formatted(qualifiedTable));
        executeUpdate(connection, "ALTER TABLE %s DROP COLUMN renamed_col".formatted(qualifiedTable));
        state.alterSucceeded = true;
        return new Observed(SupportState.FULL, "Verified ALTER TABLE ADD/RENAME/DROP COLUMN");
    }

    private Observed probeTruncateTable(Connection connection, String truncateTable, DmlDdlState state, List<CheckResult> checks)
            throws SQLException
    {
        boolean created = false;
        try {
            executeUpdate(connection, "CREATE TABLE %s (id INTEGER)".formatted(truncateTable));
            created = true;
            if (state.insertSucceeded) {
                executeUpdate(connection, "INSERT INTO %s VALUES (1)".formatted(truncateTable));
            }
            executeUpdate(connection, "TRUNCATE TABLE %s".formatted(truncateTable));
            QueryResult countResult = executeQuery(connection, "SELECT count(*) FROM %s".formatted(truncateTable), 1);
            long remaining = countResult.rows().isEmpty() ? -1 : ((Number) countResult.rows().getFirst().getFirst()).longValue();
            if (remaining != 0) {
                return new Observed(SupportState.FAILED, "Expected 0 rows after TRUNCATE, got %d".formatted(remaining));
            }
            state.truncateSucceeded = true;
            return new Observed(SupportState.FULL, "Verified TRUNCATE TABLE");
        }
        finally {
            if (created) {
                safeDrop(connection, "TABLE", truncateTable, checks, "dml_ddl.cleanup_truncate_table");
            }
        }
    }

    private Observed probeCreateSchema(Connection connection, String tempSchema, DmlDdlState state, List<CheckResult> checks)
            throws SQLException
    {
        boolean created = false;
        try {
            executeUpdate(connection, "CREATE SCHEMA %s".formatted(tempSchema));
            created = true;
            state.createSchemaSucceeded = true;
            return new Observed(SupportState.FULL, "Verified CREATE/DROP SCHEMA");
        }
        finally {
            if (created) {
                safeDrop(connection, "SCHEMA", tempSchema, checks, "dml_ddl.cleanup_schema");
            }
        }
    }

    private Observed probeCreateView(Connection connection, String qualifiedView, DmlDdlState state)
            throws SQLException
    {
        executeUpdate(connection, "CREATE VIEW %s AS SELECT 1 AS v".formatted(qualifiedView));
        state.viewCreated = true;
        return new Observed(SupportState.FULL, "Created temporary view");
    }

    private Observed probeCreateMaterializedView(Connection connection, String qualifiedMv, DmlDdlState state)
            throws SQLException
    {
        executeUpdate(connection, "CREATE MATERIALIZED VIEW %s AS SELECT 1 AS v".formatted(qualifiedMv));
        state.mvCreated = true;
        executeUpdate(connection, "REFRESH MATERIALIZED VIEW %s".formatted(qualifiedMv));
        QueryResult mvResult = executeQuery(connection, "SELECT v FROM %s".formatted(qualifiedMv), 1);
        if (mvResult.rows().isEmpty() || !exactIntegralEquals(mvResult.rows().getFirst().getFirst(), 1)) {
            return new Observed(SupportState.FAILED, "Materialized view refresh did not return expected row");
        }
        return new Observed(SupportState.FULL, "Created and refreshed temporary materialized view");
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
            TypeProbeState probeState = new TypeProbeState();

            CheckResult check = runObservedCheck(
                    "types.%s".formatted(probe.id()),
                    "relational",
                    quirks,
                    () -> probeTypeRoundTrip(connection, qualifiedTable, probe, canInsert, probeState, checks))
                    .withAdditionalCaveats(probeState.extraCaveats);

            checks.add(check);

            String nativeType = (!probeState.returnedType.isBlank() && !trinoTypesEquivalent(probe.sqlType(), probeState.returnedType))
                    ? probeState.returnedType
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

        if (canInsert) {
            String nullTable = qualifiedTableName(catalog, schema, "trino_verify_t_null_%s".formatted(
                    UUID.randomUUID().toString().replace("-", "").substring(0, TYPE_TEMP_SUFFIX_LENGTH)));
            checks.add(runObservedCheck("types.null_roundtrip", "relational", quirks, () -> probeNullRoundTrip(connection, nullTable, checks)));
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

    private Observed probeTypeRoundTrip(
            Connection connection,
            String qualifiedTable,
            TypeProbe probe,
            boolean canInsert,
            TypeProbeState probeState,
            List<CheckResult> checks)
            throws SQLException
    {
        boolean created = false;
        try {
            executeUpdate(connection, "CREATE TABLE %s (v %s)".formatted(qualifiedTable, probe.sqlType()));
            created = true;
            if (canInsert) {
                try {
                    executeUpdate(connection, "INSERT INTO %s SELECT %s".formatted(qualifiedTable, probe.literal()));
                }
                catch (SQLException insertException) {
                    String msg = insertException.getMessage() == null ? "" : insertException.getMessage().toLowerCase(Locale.ROOT);
                    if (msg.contains("mismatched column types")) {
                        QueryResult schemaResult = executeQuery(connection, "SELECT v FROM %s LIMIT 1".formatted(qualifiedTable), 1);
                        String coercedType = schemaResult.columns().isEmpty() ? "unknown" : schemaResult.columns().getFirst().type();
                        probeState.returnedType = coercedType;
                        probeState.extraCaveats.add("Coerced from %s to %s on DDL; direct literal INSERT rejected".formatted(probe.sqlType(), coercedType));
                        return new Observed(SupportState.PARTIAL, "coerced to %s on DDL".formatted(coercedType));
                    }
                    throw insertException;
                }
            }
            QueryResult queryResult = executeQuery(connection, "SELECT v FROM %s LIMIT 1".formatted(qualifiedTable), 1);
            String actualType = queryResult.columns().isEmpty() ? "" : queryResult.columns().getFirst().type();
            probeState.returnedType = actualType;
            if (!canInsert) {
                probeState.extraCaveats.add("Schema/read-only probe (connector does not support INSERT)");
                return new Observed(SupportState.PARTIAL, "returned %s".formatted(actualType));
            }
            if (queryResult.rows().isEmpty()) {
                return new Observed(SupportState.FAILED, "Round-trip INSERT returned 0 rows");
            }
            Object value = queryResult.rows().getFirst().getFirst();
            boolean valueOk = probe.validator().test(value);
            boolean typeOk = trinoTypesEquivalent(probe.sqlType(), actualType);
            if (!valueOk) {
                probeState.extraCaveats.add("Value changed across round-trip: returned %s".formatted(value));
            }
            if (!typeOk) {
                probeState.extraCaveats.add("Coerced from %s to %s".formatted(probe.sqlType(), actualType));
            }
            if (valueOk && typeOk) {
                return new Observed(SupportState.FULL, "returned %s".formatted(actualType));
            }
            return new Observed(SupportState.PARTIAL, "returned %s (%s)".formatted(actualType, value));
        }
        finally {
            if (created) {
                safeDrop(connection, "TABLE", qualifiedTable, checks, "types.%s.cleanup".formatted(probe.id()));
            }
        }
    }

    private Observed probeNullRoundTrip(Connection connection, String nullTable, List<CheckResult> checks)
            throws SQLException
    {
        boolean created = false;
        try {
            executeUpdate(connection, "CREATE TABLE %s (v VARCHAR)".formatted(nullTable));
            created = true;
            executeUpdate(connection, "INSERT INTO %s VALUES (CAST(NULL AS VARCHAR))".formatted(nullTable));
            QueryResult queryResult = executeQuery(connection, "SELECT v FROM %s LIMIT 1".formatted(nullTable), 1);
            if (queryResult.rows().isEmpty()) {
                return new Observed(SupportState.FAILED, "NULL round-trip returned 0 rows");
            }
            if (queryResult.rows().getFirst().getFirst() != null) {
                return new Observed(SupportState.FAILED, "Expected NULL, got %s".formatted(queryResult.rows().getFirst().getFirst()));
            }
            return new Observed(SupportState.FULL, "Verified NULL value round-trip");
        }
        finally {
            if (created) {
                safeDrop(connection, "TABLE", nullTable, checks, "types.null_roundtrip.cleanup");
            }
        }
    }

    private void runFixedSchemaDmlProbe(
            Connection connection,
            DmlProbeConfig probe,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            Map<String, CapabilityResult> capabilities,
            DmlDdlState state,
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
        if (hasInsert) {
            checks.add(runObservedCheck("dml_ddl.insert", "dml-ddl", quirks, () -> probeFixedSchemaInsert(connection, probe, state)));
        }
        if (probe.updateSql() != null && !probe.updateSql().isBlank()) {
            checks.add(runObservedCheck("dml_ddl.update", "dml-ddl", quirks, () -> probeFixedSchemaUpdate(connection, probe, hasInsert, state)));
        }
        if (probe.mergeSql() != null && !probe.mergeSql().isBlank()) {
            checks.add(runObservedCheck("dml_ddl.merge", "dml-ddl", quirks, () -> probeFixedSchemaMerge(connection, probe, state)));
        }
        if (probe.deleteSql() != null && !probe.deleteSql().isBlank()) {
            checks.add(runObservedCheck("dml_ddl.delete", "dml-ddl", quirks, () -> probeFixedSchemaDelete(connection, probe, hasInsert, state)));
        }
    }

    private Observed probeFixedSchemaInsert(Connection connection, DmlProbeConfig probe, DmlDdlState state)
            throws SQLException
    {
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
            state.capturedKey = String.valueOf(keyResult.rows().getFirst().getFirst());
        }
        state.insertSucceeded = true;
        return new Observed(SupportState.FULL, "Inserted and verified row on existing table");
    }

    private Observed probeFixedSchemaUpdate(Connection connection, DmlProbeConfig probe, boolean hasInsert, DmlDdlState state)
            throws SQLException
    {
        if (hasInsert && !state.insertSucceeded) {
            return new Observed(SupportState.INCONCLUSIVE, "Skipped UPDATE because prerequisite INSERT did not succeed");
        }
        executeUpdate(connection, substituteCapturedKey(probe.updateSql(), state.capturedKey));
        if (probe.verifyUpdateSql() != null && !probe.verifyUpdateSql().isBlank()) {
            QueryResult verifyResult = executeQuery(connection, substituteCapturedKey(probe.verifyUpdateSql(), state.capturedKey), SAMPLE_QUERY_MAX_ROWS);
            if (verifyResult.rows().isEmpty() || verifyResult.rows().getFirst().isEmpty()) {
                return new Observed(SupportState.FAILED, "UPDATE verification query returned 0 rows");
            }
            String expected = probe.expectedUpdateValue();
            Object actual = verifyResult.rows().getFirst().getFirst();
            if (expected != null && !expected.isBlank() && !expected.equals(String.valueOf(actual))) {
                return new Observed(SupportState.FAILED, "Expected '%s' after UPDATE, got '%s'".formatted(expected, actual));
            }
        }
        state.updateSucceeded = true;
        return new Observed(SupportState.FULL, "Updated and verified row on existing table");
    }

    private Observed probeFixedSchemaMerge(Connection connection, DmlProbeConfig probe, DmlDdlState state)
            throws SQLException
    {
        executeUpdate(connection, substituteCapturedKey(probe.mergeSql(), state.capturedKey));
        if (probe.verifyMergeSql() != null && !probe.verifyMergeSql().isBlank()) {
            QueryResult verifyResult = executeQuery(connection, substituteCapturedKey(probe.verifyMergeSql(), state.capturedKey), SAMPLE_QUERY_MAX_ROWS);
            if (!matchesPositiveResult(verifyResult)) {
                return new Observed(SupportState.FAILED, "MERGE verification query returned no matching rows");
            }
        }
        state.mergeSucceeded = true;
        return new Observed(SupportState.FULL, "Merged and verified row on existing table");
    }

    private Observed probeFixedSchemaDelete(Connection connection, DmlProbeConfig probe, boolean hasInsert, DmlDdlState state)
            throws SQLException
    {
        if (hasInsert && !state.insertSucceeded) {
            return new Observed(SupportState.INCONCLUSIVE, "Skipped DELETE because prerequisite INSERT did not succeed");
        }
        executeUpdate(connection, substituteCapturedKey(probe.deleteSql(), state.capturedKey));
        if (probe.verifyDeleteSql() != null && !probe.verifyDeleteSql().isBlank()) {
            QueryResult verifyResult = executeQuery(connection, substituteCapturedKey(probe.verifyDeleteSql(), state.capturedKey), SAMPLE_QUERY_MAX_ROWS);
            if (!matchesZeroResult(verifyResult)) {
                return new Observed(SupportState.FAILED, "DELETE verification query still found matching rows");
            }
        }
        state.deleteSucceeded = true;
        return new Observed(SupportState.FULL, "Deleted and verified row on existing table");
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

            TypeProbeState probeState = new TypeProbeState(selected.type());
            CheckResult check = runObservedCheck(
                    "types.%s".formatted(kind),
                    "relational",
                    quirks,
                    () -> probeExistingComplexColumn(connection, qualifiedTable, table, kind, selected, probeState))
                    .withAdditionalCaveats(probeState.extraCaveats);

            checks.add(check);
            complexStates.put(kind, check.state());
            if (check.state() != SupportState.FULL) {
                complexCaveats.add("%s: %s".formatted(kind.toUpperCase(Locale.ROOT), check.state().jsonValue()));
            }
            typeMappings.add(new TypeMappingResult(
                    summarizeTypeLabel(probeState.returnedType),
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

    private Observed probeExistingComplexColumn(
            Connection connection,
            String qualifiedTable,
            String table,
            String kind,
            ColumnDefinition selected,
            TypeProbeState probeState)
            throws SQLException
    {
        String nonNullSql = "SELECT %s FROM %s WHERE %s IS NOT NULL LIMIT 1"
                .formatted(quoteIdentifier(selected.name()), qualifiedTable, quoteIdentifier(selected.name()));
        QueryResult queryResult = executeQuery(connection, nonNullSql, 1);
        if (!queryResult.columns().isEmpty()) {
            probeState.returnedType = queryResult.columns().getFirst().type();
        }
        if (!queryResult.rows().isEmpty() && !queryResult.rows().getFirst().isEmpty() && queryResult.rows().getFirst().getFirst() != null) {
            Object value = queryResult.rows().getFirst().getFirst();
            if (matchesComplexKind(kind, value)) {
                return new Observed(SupportState.FULL, "Read %s from %s.%s".formatted(probeState.returnedType, table, selected.name()));
            }
            probeState.extraCaveats.add("Unexpected JDBC value type %s for %s".formatted(value.getClass().getSimpleName(), probeState.returnedType));
            return new Observed(SupportState.PARTIAL, "Read %s from %s.%s".formatted(probeState.returnedType, table, selected.name()));
        }
        QueryResult fallback = executeQuery(connection, "SELECT %s FROM %s LIMIT 1".formatted(quoteIdentifier(selected.name()), qualifiedTable), 1);
        if (!fallback.columns().isEmpty()) {
            probeState.returnedType = fallback.columns().getFirst().type();
        }
        probeState.extraCaveats.add("Column present in schema; sample rows returned NULL");
        return new Observed(SupportState.PARTIAL, "Schema exposes %s on %s.%s (NULL in sample rows)".formatted(probeState.returnedType, table, selected.name()));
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
        CheckResult check = runObservedCheck("functions.table_function", "functions", quirks, () -> probeTableFunction(connection, tableFunctionSql));
        checks.add(check);
        capabilities.put("table_functions", CapabilityResult.of(check.state(), "functions", check.caveats(), tableFunctionSql));
    }

    private Observed probeTableFunction(Connection connection, String tableFunctionSql)
            throws SQLException
    {
        QueryResult queryResult = executeQuery(connection, tableFunctionSql, TABLE_FUNCTION_MAX_ROWS);
        return new Observed(SupportState.FULL, "%d row(s)".formatted(queryResult.rows().size()));
    }

    private void runFteProfile(
            Connection connection,
            String catalog,
            String schema,
            String table,
            String scratchSchema,
            boolean canWrite,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            Map<String, CapabilityResult> capabilities)
    {
        String qualifiedTable = qualifiedTableName(catalog, schema, table);
        boolean sessionSwitched = false;
        try {
            executeUpdate(connection, "SET SESSION retry_policy = 'TASK'");
            sessionSwitched = true;
        }
        catch (SQLException exception) {
            String message = exception.getMessage() == null ? "" : exception.getMessage().toLowerCase(Locale.ROOT);
            if (message.contains("exchange manager") || message.contains("retry_policy")) {
                return;
            }
            checks.add(new CheckResult("fte.session", "fte", SupportState.INCONCLUSIVE, 0, exception.getMessage(), null));
            return;
        }

        try {
            CheckResult fteRead = runObservedCheck("fte.read", "fte", quirks, () -> probeFteRead(connection, qualifiedTable));
            checks.add(fteRead);

            CheckResult fteWrite = null;
            if (canWrite && !scratchSchema.isBlank()) {
                String fteTable = qualifiedTableName(catalog, scratchSchema, "trino_verify_fte_%s".formatted(
                        UUID.randomUUID().toString().replace("-", "").substring(0, TYPE_TEMP_SUFFIX_LENGTH)));
                fteWrite = runObservedCheck("fte.write", "fte", quirks, () -> probeFteWrite(connection, fteTable, checks));
                checks.add(fteWrite);
            }

            if (fteRead.state() == SupportState.FULL && (fteWrite == null || fteWrite.state() == SupportState.FULL)) {
                String evidence = fteWrite != null
                        ? "Task-level FTE read and write verified (retry_policy=TASK)"
                        : "Task-level FTE read verified (retry_policy=TASK)";
                capabilities.put("fte", CapabilityResult.of(SupportState.FULL, "fte", fteRead.caveats(), evidence));
            }
            else if (fteRead.state() == SupportState.FULL) {
                capabilities.put("fte", CapabilityResult.of(
                        SupportState.PARTIAL,
                        "fte",
                        ImmutableList.of("Task-level FTE read verified; FTE write unsupported or failed"),
                        fteRead.detail()));
            }
            else {
                capabilities.put("fte", CapabilityResult.of(fteRead.state(), "fte", fteRead.caveats(), fteRead.detail()));
            }
        }
        finally {
            if (sessionSwitched) {
                try {
                    executeUpdate(connection, "SET SESSION retry_policy = 'NONE'");
                }
                catch (SQLException ignored) {
                    // Best-effort session reset
                }
            }
        }
    }

    private Observed probeFteRead(Connection connection, String qualifiedTable)
            throws SQLException
    {
        QueryResult result = executeQuery(connection, "SELECT * FROM %s LIMIT %d".formatted(qualifiedTable, SAMPLE_QUERY_MAX_ROWS), SAMPLE_QUERY_MAX_ROWS);
        return new Observed(SupportState.FULL, "Task-level FTE SELECT returned %d row(s)".formatted(result.rows().size()));
    }

    private Observed probeFteWrite(Connection connection, String fteTable, List<CheckResult> checks)
            throws SQLException
    {
        boolean created = false;
        try {
            executeUpdate(connection, "CREATE TABLE %s AS SELECT 1 AS id".formatted(fteTable));
            created = true;
            QueryResult count = executeQuery(connection, "SELECT count(*) FROM %s".formatted(fteTable), 1);
            long rows = count.rows().isEmpty() ? 0 : ((Number) count.rows().getFirst().getFirst()).longValue();
            if (rows != 1) {
                return new Observed(SupportState.FAILED, "Expected 1 row from FTE CTAS, got %d".formatted(rows));
            }
            return new Observed(SupportState.FULL, "Task-level FTE CTAS verified");
        }
        finally {
            if (created) {
                safeDrop(connection, "TABLE", fteTable, checks, "fte.cleanup_table");
            }
        }
    }

    private void runAuthProbe(
            AuthProbeConfig authProbe,
            ManagedEnvironment environment,
            Map<String, CapabilityResult> capabilities,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks)
    {
        if (environment == null || environment.backend() == null || environment.backendPort() == null) {
            return;
        }
        String checkId = "auth." + authProbe.method().toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "_");
        int expectedStatus = authProbe.expectedStatus() != null ? authProbe.expectedStatus() : 401;
        String path = authProbe.unauthenticatedPath().startsWith("/")
                ? authProbe.unauthenticatedPath()
                : "/" + authProbe.unauthenticatedPath();
        String uri = "http://%s:%d%s".formatted(
                environment.backend().getHost(),
                environment.backend().getMappedPort(environment.backendPort()),
                path);
        CheckResult check = runObservedCheck(
                checkId,
                "auth",
                quirks,
                () -> probeAuthEnforcement(authProbe, uri, path, expectedStatus, capabilities));
        checks.add(check);
    }

    private Observed probeAuthEnforcement(
            AuthProbeConfig authProbe,
            String uri,
            String path,
            int expectedStatus,
            Map<String, CapabilityResult> capabilities)
            throws SQLException
    {
        int status = sendHttpProbe(uri, "GET", null);
        if (status != expectedStatus) {
            return new Observed(SupportState.FAILED, "Expected HTTP %d without credentials at %s, got %d".formatted(expectedStatus, path, status));
        }
        CapabilityResult readCap = capabilities.get("read");
        if (readCap == null || (readCap.state() != SupportState.FULL && readCap.state() != SupportState.PARTIAL)) {
            return new Observed(SupportState.FAILED, "Unauthenticated request rejected (%d), but authenticated Trino read did not succeed".formatted(status));
        }
        return new Observed(SupportState.FULL, "Backend rejected unauthenticated request (HTTP %d); Trino authenticated via %s".formatted(status, authProbe.method()));
    }

    private Map<String, CapabilityResult> executeNonConnectorChecks(
            Connection connection,
            PluginDescriptor descriptor,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            ManagedEnvironment environment)
    {
        checks.add(runObservedCheck("lifecycle.server_ready", "lifecycle", quirks, () -> probeServerReady(connection)));

        VerifyConfig verifyConfig = descriptor.verifyConfig();
        boolean probedExtension = false;

        for (String pluginType : descriptor.pluginTypes()) {
            NonConnectorProbeSpec spec = nonConnectorProbes.get(pluginType);
            if (spec == null) {
                continue;
            }
            probedExtension = true;
            checks.add(runObservedCheck(spec.checkId(), "lifecycle", quirks, () -> spec.probe().run(connection, verifyConfig, environment)));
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

    private Observed probeServerReady(Connection connection)
            throws SQLException
    {
        QueryResult queryResult = executeQuery(connection, "SELECT 1", SAMPLE_QUERY_MAX_ROWS);
        return new Observed(SupportState.FULL, "SELECT 1 returned %s".formatted(queryResult.rows()));
    }

    private Observed probeFunctions(Connection connection, VerifyConfig verifyConfig, ManagedEnvironment environment)
            throws SQLException
    {
        List<String> expectedFunctions = (verifyConfig != null && verifyConfig.expectedFunctionNames() != null)
                ? verifyConfig.expectedFunctionNames()
                : ImmutableList.of();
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
        String sampleQuery = verifyConfig == null ? null : verifyConfig.sampleFunctionQuery();
        if (sampleQuery != null && !sampleQuery.isBlank()) {
            QueryResult executionResult = executeQuery(connection, sampleQuery, 1);
            if (executionResult.rows().isEmpty() || executionResult.rows().getFirst().isEmpty()) {
                return new Observed(SupportState.FAILED, "Sample function query returned 0 rows");
            }
            String expected = verifyConfig.expectedFunctionResult();
            Object actual = executionResult.rows().getFirst().getFirst();
            if (expected != null && !expected.isBlank() && !expected.equals(String.valueOf(actual))) {
                return new Observed(SupportState.FAILED, "Expected '%s' from sample function query, got '%s'".formatted(expected, actual));
            }
            return new Observed(SupportState.FULL, "Verified %d registered function(s) and executed sample query (-> %s)"
                    .formatted(expectedFunctions.size(), actual));
        }
        return new Observed(SupportState.FULL, "Verified %d registered function(s): %s".formatted(
                expectedFunctions.size(), String.join(", ", expectedFunctions)));
    }

    private Observed probeTypes(Connection connection, VerifyConfig verifyConfig, ManagedEnvironment environment)
            throws SQLException
    {
        Map<String, String> typeQueries = verifyConfig == null ? null : verifyConfig.typeProbeQueries();
        if (typeQueries == null || typeQueries.isEmpty()) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Server started cleanly; configure verify_config.type_probe_queries to verify registered SQL types");
        }
        List<String> verified = new ArrayList<>();
        for (Map.Entry<String, String> entry : typeQueries.entrySet()) {
            String expectedType = entry.getKey();
            QueryResult result = executeQuery(connection, entry.getValue(), 1);
            if (result.rows().isEmpty() || result.rows().getFirst().isEmpty() || result.rows().getFirst().getFirst() == null) {
                return new Observed(SupportState.FAILED, "Type probe for %s returned no value".formatted(expectedType));
            }
            String actualType = String.valueOf(result.rows().getFirst().getFirst());
            if (!actualType.toLowerCase(Locale.ROOT).contains(expectedType.toLowerCase(Locale.ROOT))) {
                return new Observed(SupportState.FAILED, "Expected type containing '%s', got '%s'".formatted(expectedType, actualType));
            }
            verified.add(actualType);
        }
        return new Observed(SupportState.FULL, "Verified registered type(s): %s".formatted(String.join(", ", verified)));
    }

    private Observed probeGroupProvider(Connection connection, VerifyConfig verifyConfig, ManagedEnvironment environment)
            throws SQLException
    {
        List<String> expectedGroups = (verifyConfig != null && verifyConfig.expectedGroups() != null)
                ? verifyConfig.expectedGroups()
                : ImmutableList.of();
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
    }

    private Observed probeAccessControl(Connection connection, VerifyConfig verifyConfig, ManagedEnvironment environment)
            throws SQLException
    {
        String deniedQuery = verifyConfig == null ? null : verifyConfig.accessControlDeniedQuery();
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
    }

    private Observed probeEventListener(Connection connection, VerifyConfig verifyConfig, ManagedEnvironment environment)
            throws SQLException
    {
        List<String> verifyCommand = verifyConfig == null ? null : verifyConfig.eventListenerVerifyCommand();
        String expectedOutput = verifyConfig == null ? null : verifyConfig.eventListenerExpectedOutput();
        if (verifyCommand == null || verifyCommand.isEmpty() || environment == null) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Server started cleanly; configure verify_config.event_listener_verify_command to verify event delivery");
        }
        executeQuery(connection, "SELECT 'trino_verify_event_probe'", 1);
        GenericContainer<?> target = environment.backend() != null ? environment.backend() : environment.trino();
        String lastOutput = "";
        for (int attempt = 1; attempt <= 10; attempt++) {
            try {
                ExecResult execResult = target.execInContainer(verifyCommand.toArray(String[]::new));
                lastOutput = (execResult.getStdout() + execResult.getStderr()).trim();
                if (execResult.getExitCode() == 0
                        && (expectedOutput == null || expectedOutput.isBlank() || lastOutput.contains(expectedOutput))) {
                    return new Observed(SupportState.FULL, "Verified query event delivery: %s".formatted(
                            lastOutput.length() > 120 ? lastOutput.substring(0, 120) : lastOutput));
                }
                Thread.sleep(500);
            }
            catch (IOException | InterruptedException exception) {
                if (exception instanceof InterruptedException) {
                    Thread.currentThread().interrupt();
                }
                return new Observed(SupportState.FAILED, "Event listener verification command failed: %s".formatted(exception.getMessage()));
            }
        }
        return new Observed(SupportState.FAILED, "Expected event output '%s' not observed; last output: %s".formatted(expectedOutput, lastOutput));
    }

    private Observed probeBlobCache(Connection connection, VerifyConfig verifyConfig, ManagedEnvironment environment)
            throws SQLException
    {
        String verifyQuery = verifyConfig != null && verifyConfig.blobCacheVerifyQuery() != null && !verifyConfig.blobCacheVerifyQuery().isBlank()
                ? verifyConfig.blobCacheVerifyQuery()
                : "SHOW TABLES FROM jmx.current LIKE '%cache%'";
        QueryResult result = executeQuery(connection, verifyQuery, DEFAULT_MAX_ROWS);
        if (result.rows().isEmpty()) {
            return new Observed(SupportState.FAILED, "Blob cache verification query returned 0 rows: %s".formatted(verifyQuery));
        }
        return new Observed(SupportState.FULL, "Verified blob cache active (%d MBean/result row(s))".formatted(result.rows().size()));
    }

    private Observed probeExchangeManager(Connection connection, VerifyConfig verifyConfig, ManagedEnvironment environment)
            throws SQLException
    {
        executeUpdate(connection, "SET SESSION retry_policy = 'TASK'");
        try {
            QueryResult result = executeQuery(connection, "SELECT count(*) FROM tpch.tiny.nation", 1);
            long count = result.rows().isEmpty() ? -1 : ((Number) result.rows().getFirst().getFirst()).longValue();
            if (count != 25) {
                return new Observed(SupportState.FAILED, "Expected 25 rows under retry_policy=TASK, got %d".formatted(count));
            }
            return new Observed(SupportState.FULL, "Verified task-level exchange spooling (SELECT count(*) FROM tpch.tiny.nation = 25)");
        }
        finally {
            try {
                executeUpdate(connection, "SET SESSION retry_policy = 'NONE'");
            }
            catch (SQLException ignored) {
                // Best-effort session reset
            }
        }
    }

    private Observed probeAuthenticator(Connection connection, VerifyConfig verifyConfig, ManagedEnvironment environment)
            throws SQLException
    {
        AuthenticatorProbeConfig authConfig = verifyConfig == null ? null : verifyConfig.authenticatorProbe();
        if (authConfig == null || environment == null) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Server started cleanly; configure verify_config.authenticator_probe to verify authentication enforcement");
        }
        int expectedStatus = authConfig.expectedUnauthenticatedStatus() != null ? authConfig.expectedUnauthenticatedStatus() : 401;
        String statementUri = "http://%s:%d/v1/statement".formatted(
                environment.trino().getHost(),
                environment.trino().getMappedPort(8080));
        int unauthStatus = sendHttpProbe(statementUri, "POST", "SELECT 1");
        if (unauthStatus != expectedStatus) {
            return new Observed(SupportState.FAILED, "Expected HTTP %d for unauthenticated /v1/statement, got %d".formatted(expectedStatus, unauthStatus));
        }
        QueryResult currentUser = executeQuery(connection, "SELECT current_user", 1);
        String actualUser = currentUser.rows().isEmpty() ? "" : String.valueOf(currentUser.rows().getFirst().getFirst());
        if (!authConfig.username().equals(actualUser)) {
            return new Observed(SupportState.FAILED, "Expected authenticated user '%s', got '%s'".formatted(authConfig.username(), actualUser));
        }
        return new Observed(SupportState.FULL, "Rejected unauthenticated request (HTTP %d) and authenticated user '%s'".formatted(unauthStatus, actualUser));
    }

    private Observed probeResourceGroupManager(Connection connection, VerifyConfig verifyConfig, ManagedEnvironment environment)
            throws SQLException
    {
        String expectedGroup = verifyConfig == null ? null : verifyConfig.expectedResourceGroup();
        if (expectedGroup == null || expectedGroup.isBlank()) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Server started cleanly; configure verify_config.expected_resource_group to verify routing");
        }
        executeQuery(connection, "SELECT 'trino_verify_rg_probe'", 1);
        QueryResult result = executeQuery(
                connection,
                "SELECT resource_group_id FROM system.runtime.queries WHERE query LIKE '%trino_verify_rg_probe%' AND query NOT LIKE '%system.runtime.queries%' LIMIT 5",
                5);
        for (List<Object> row : result.rows()) {
            if (!row.isEmpty() && row.getFirst() != null) {
                String group = formatResourceGroupId(row.getFirst());
                if (group.contains(expectedGroup)) {
                    return new Observed(SupportState.FULL, "Verified query routed to resource group %s".formatted(group));
                }
            }
        }
        return new Observed(SupportState.FAILED, "Expected resource group '%s' not matched in system.runtime.queries: %s".formatted(expectedGroup, result.rows()));
    }

    private Observed probeSessionPropertyManager(Connection connection, VerifyConfig verifyConfig, ManagedEnvironment environment)
            throws SQLException
    {
        Map<String, String> expectedProps = verifyConfig == null ? null : verifyConfig.expectedSessionProperties();
        if (expectedProps == null || expectedProps.isEmpty()) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Server started cleanly; configure verify_config.expected_session_properties to verify overrides");
        }
        QueryResult result = executeQuery(connection, "SHOW SESSION", SHOW_FUNCTIONS_MAX_ROWS);
        Map<String, String> actual = new LinkedHashMap<>();
        for (List<Object> row : result.rows()) {
            if (row.size() >= 2 && row.get(0) != null && row.get(1) != null) {
                actual.put(row.get(0).toString(), row.get(1).toString());
            }
        }
        List<String> mismatches = new ArrayList<>();
        for (Map.Entry<String, String> entry : expectedProps.entrySet()) {
            String value = actual.get(entry.getKey());
            if (!entry.getValue().equals(value)) {
                mismatches.add("%s expected=%s actual=%s".formatted(entry.getKey(), entry.getValue(), value));
            }
        }
        if (!mismatches.isEmpty()) {
            return new Observed(SupportState.FAILED, "Session property mismatches: %s".formatted(String.join("; ", mismatches)));
        }
        return new Observed(SupportState.FULL, "Verified %d session property override(s): %s".formatted(
                expectedProps.size(), String.join(", ", expectedProps.keySet())));
    }

    private Observed probeSpoolingManager(Connection connection, VerifyConfig verifyConfig, ManagedEnvironment environment)
            throws SQLException
    {
        String query = verifyConfig != null && verifyConfig.spoolingProbeQuery() != null && !verifyConfig.spoolingProbeQuery().isBlank()
                ? verifyConfig.spoolingProbeQuery()
                : "SELECT nationkey, name FROM tpch.tiny.nation ORDER BY nationkey";
        QueryResult result = executeQuery(connection, query, DEFAULT_MAX_ROWS);
        if (result.rows().isEmpty()) {
            return new Observed(SupportState.FAILED, "Spooling probe query returned 0 rows");
        }
        return new Observed(SupportState.FULL, "Verified spooling-enabled query execution (%d row(s))".formatted(result.rows().size()));
    }

    private Observed probeLanguageFunctionEngine(Connection connection, VerifyConfig verifyConfig, ManagedEnvironment environment)
            throws SQLException
    {
        String sql = verifyConfig == null ? null : verifyConfig.languageFunctionProbeSql();
        String expected = verifyConfig == null ? null : verifyConfig.expectedLanguageFunctionResult();
        if (sql == null || sql.isBlank()) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Server started cleanly; configure verify_config.language_function_probe_sql to verify execution");
        }
        QueryResult result = executeQuery(connection, sql, 1);
        if (result.rows().isEmpty() || result.rows().getFirst().isEmpty()) {
            return new Observed(SupportState.FAILED, "Language function query returned 0 rows");
        }
        Object actual = result.rows().getFirst().getFirst();
        if (expected != null && !expected.isBlank() && !expected.equals(String.valueOf(actual))) {
            return new Observed(SupportState.FAILED, "Expected '%s', got '%s'".formatted(expected, actual));
        }
        return new Observed(SupportState.FULL, "Executed language function and verified result: %s".formatted(actual));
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
            if (isUnsupportedFeature(exception)) {
                return;
            }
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
        GenericContainer<?> trino = null;
        Path stagedPluginDirectory = null;
        String backendVersion = null;
        Integer backendPort = null;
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
                        backendPort = backendConfig.waitPort();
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

            if (verifyConfig != null && verifyConfig.authenticatorProbe() != null) {
                trino = new GenericContainer<>(DockerImageName.parse(trinoImage))
                        .withNetwork(network)
                        .withExposedPorts(8080, 8443)
                        .waitingFor(Wait.forHttp("/v1/info")
                                .forPort(8080)
                                .forStatusCode(200)
                                .forResponsePredicate(body -> body != null && body.contains("\"starting\":false"))
                                .withStartupTimeout(BACKEND_STARTUP_TIMEOUT));
            }
            else {
                trino = new TrinoContainer(
                        DockerImageName.parse(trinoImage).asCompatibleSubstituteFor("trinodb/trino"))
                        .withNetwork(network);
            }

            boolean hasCustomExchangeManager = verifyConfig != null
                    && verifyConfig.trinoConfigFiles() != null
                    && verifyConfig.trinoConfigFiles().containsKey("exchange-manager.properties");
            if (!hasCustomExchangeManager) {
                String defaultExchangeManager = "exchange-manager.name=filesystem\nexchange.base-directories=/tmp/trino-exchange\n";
                trino.withCopyToContainer(
                        Transferable.of(defaultExchangeManager.getBytes(UTF_8), FILE_MODE_READABLE),
                        "/etc/trino/exchange-manager.properties");
            }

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
            return new ManagedEnvironment(network, backend, trino, stagedPluginDirectory, backendVersion, backendPort);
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

    private Connection openJdbcConnection(String urlOrJdbc, String user, String password)
            throws SQLException
    {
        String jdbcUrl = urlOrJdbc.startsWith("jdbc:trino:")
                ? urlOrJdbc
                : "jdbc:trino://%s".formatted(urlOrJdbc.replaceFirst("^https?://", ""));
        Properties properties = new Properties();
        properties.setProperty("user", defaultIfBlank(user, "trino-verify"));
        if (password != null) {
            properties.setProperty("password", password);
            properties.setProperty("SSL", "true");
            properties.setProperty("SSLVerification", "NONE");
        }
        if (urlOrJdbc.startsWith("https://")) {
            properties.setProperty("SSL", "true");
        }
        return DriverManager.getConnection(jdbcUrl, properties);
    }

    private static int sendHttpProbe(String uri, String method, String body)
            throws SQLException
    {
        try (HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build()) {
            HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(uri))
                    .timeout(Duration.ofSeconds(10));
            if ("POST".equalsIgnoreCase(method)) {
                builder.POST(HttpRequest.BodyPublishers.ofString(body == null ? "" : body));
            }
            else {
                builder.GET();
            }
            HttpResponse<Void> response = client.send(builder.build(), HttpResponse.BodyHandlers.discarding());
            return response.statusCode();
        }
        catch (IOException | InterruptedException exception) {
            if (exception instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw new SQLException("HTTP probe failed for %s: %s".formatted(uri, exception.getMessage()), exception);
        }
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

    private static String formatResourceGroupId(Object rawValue)
            throws SQLException
    {
        if (rawValue instanceof Array sqlArray) {
            Object elements = sqlArray.getArray();
            if (elements instanceof Object[] array) {
                List<String> parts = new ArrayList<>();
                for (Object element : array) {
                    if (element != null) {
                        parts.add(element.toString());
                    }
                }
                return String.join(".", parts);
            }
        }
        return String.valueOf(rawValue);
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
                || message.contains("is not supported by")
                || message.contains("not_implemented")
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
                    || id.startsWith("fte.")
                    || id.startsWith("auth.")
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
                .replace("timestamp(3)", "timestamp")
                .replace("intervalyear(2)tomonth", "intervalyeartomonth")
                .replace("intervalday(2)tosecond(6)", "intervaldaytosecond");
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

    private static boolean matchesExpectedNestedComplex(Object value)
    {
        if (value instanceof Array sqlArray) {
            try {
                Object inner = sqlArray.getArray();
                if (inner instanceof Object[] elements && elements.length == 1) {
                    return matchesExpectedRow(elements[0]);
                }
            }
            catch (SQLException ignored) {
                return false;
            }
        }
        return false;
    }

    private static OptionalOrderColumn findOrderableColumn(List<ColumnDefinition> columns)
    {
        for (ColumnDefinition column : columns) {
            if (classifyComplexTypeKind(column.type()) == null
                    && !column.type().toLowerCase(Locale.ROOT).equals("json")) {
                return new OptionalOrderColumn(column.name());
            }
        }
        return new OptionalOrderColumn(null);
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
            GenericContainer<?> trino,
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
    private interface NonConnectorSqlProbe
    {
        Observed run(Connection connection, VerifyConfig verifyConfig, ManagedEnvironment environment)
                throws SQLException;
    }

    private record NonConnectorProbeSpec(String checkId, NonConnectorSqlProbe probe) {}

    private static final class LifecycleState
    {
        private boolean catalogFound;
        private final List<String> schemas = new ArrayList<>();
        private String chosenTable;
        private final List<ColumnDefinition> columns = new ArrayList<>();

        private LifecycleState(String initialTable)
        {
            this.chosenTable = initialTable;
        }
    }

    private static final class DmlDdlState
    {
        private boolean createSucceeded;
        private boolean insertSucceeded;
        private boolean deleteSucceeded;
        private boolean updateSucceeded;
        private boolean mergeSucceeded;
        private boolean alterSucceeded;
        private boolean truncateSucceeded;
        private boolean createSchemaSucceeded;
        private boolean viewCreated;
        private boolean mvCreated;
        private String capturedKey;
    }

    private static final class TypeProbeState
    {
        private String returnedType;
        private final List<String> extraCaveats = new ArrayList<>();

        private TypeProbeState()
        {
            this("");
        }

        private TypeProbeState(String initialType)
        {
            this.returnedType = initialType;
        }
    }

    @FunctionalInterface
    private interface SqlProbe
    {
        Observed run()
                throws SQLException;
    }

    private record Observed(SupportState state, String detail) {}

    private record OptionalOrderColumn(String name) {}

    private record ColumnDefinition(String name, String type) {}

    private record QueryResult(List<ColumnDefinition> columns, List<List<Object>> rows) {}

    private record LifecycleInfo(boolean catalogFound, String schema, String table, List<ColumnDefinition> columns) {}

    private record DmlProfileResult(String probeTable, boolean insertedRowsSurvive, boolean createTableSucceeded) {}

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
            GenericContainer<?> trino,
            Path stagedPluginDirectory,
            String backendVersion,
            Integer backendPort)
            implements AutoCloseable
    {
        public String jdbcUrl()
        {
            if (trino instanceof TrinoContainer trinoContainer) {
                return trinoContainer.getJdbcUrl();
            }
            return "jdbc:trino://%s:%d".formatted(trino.getHost(), trino.getMappedPort(8443));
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

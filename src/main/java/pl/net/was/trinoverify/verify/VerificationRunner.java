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
import pl.net.was.trinoverify.builtin.BuiltinIndexer;
import pl.net.was.trinoverify.http.ArtifactClient;
import pl.net.was.trinoverify.model.ObjectMappers;
import pl.net.was.trinoverify.model.PluginDescriptor;
import pl.net.was.trinoverify.model.PluginDescriptor.ArtifactDescriptor;
import pl.net.was.trinoverify.model.PluginDescriptor.AuthenticatorProbeConfig;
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
import pl.net.was.trinoverify.verify.ContainerEnvironmentManager.ManagedEnvironment;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static com.google.common.collect.ImmutableList.toImmutableList;
import static java.util.Objects.requireNonNull;
import static pl.net.was.trinoverify.verify.SqlProbeExecutor.defaultIfBlank;

public final class VerificationRunner
{
    private static final Pattern EXPLAIN_INPUT_ROWS = Pattern.compile("\\bInput:\\s+([0-9_]+)\\s+row");
    private static final Pattern EXPLAIN_SPLITS = Pattern.compile("\\bSplits:\\s+([0-9_]+)\\b");

    private static final Set<String> SUBSTANTIVE_LIFECYCLE_CHECKS = ImmutableSet.of(
            "lifecycle.show_functions",
            "lifecycle.types",
            "lifecycle.current_groups",
            "lifecycle.access_control_enforcement",
            "lifecycle.event_listener",
            "lifecycle.blob_cache",
            "lifecycle.exchange_manager",
            "lifecycle.authenticator",
            "lifecycle.header_authenticator",
            "lifecycle.certificate_authenticator",
            "lifecycle.catalog_store",
            "lifecycle.resource_group_manager",
            "lifecycle.session_property_manager",
            "lifecycle.spooling_manager",
            "lifecycle.language_function_engine");

    private final ArtifactClient artifactClient;
    private final SpiAnalyzer spiAnalyzer;
    private final ObjectMapper tomlMapper = ObjectMappers.tomlMapper();
    private final ContainerEnvironmentManager containerManager = new ContainerEnvironmentManager();
    private final SqlProbeExecutor sqlExecutor = new SqlProbeExecutor();
    private final ConnectorProbeSuite connectorProbeSuite = new ConnectorProbeSuite(sqlExecutor);
    private final NonConnectorProbeSuite nonConnectorProbeSuite = new NonConnectorProbeSuite(sqlExecutor);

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
            try (Connection connection = containerManager.openJdbcConnection(
                    options.trinoUrl(),
                    options.trinoUser(),
                    null,
                    false,
                    spoolingJdbcProperties(descriptor))) {
                trinoVersion = sqlExecutor.queryServerVersion(connection);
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
                        options.allowCustomSql(),
                        options.allowCustomWriteSql());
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

            try (ManagedEnvironment environment = containerManager.startContainers(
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
                try (Connection connection = containerManager.openJdbcConnection(
                        environment.jdbcUrl(),
                        jdbcUser,
                        jdbcPassword,
                        true,
                        spoolingJdbcProperties(descriptor))) {
                    trinoVersion = sqlExecutor.queryServerVersion(connection);
                    sqlExecutor.waitForActiveWorker(connection);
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
                            true,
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
                .filter(VerificationRunner::isScanPlanNode)
                .collect(toImmutableList());
        if (scanNodes.isEmpty()) {
            return new PlanAnalysis(SupportState.UNKNOWN, "No TableScan node found in plan");
        }

        return switch (checkKind) {
            case "projection" -> analyzeProjectionPlan(scanNodes, projectedColumn, unselectedColumn);
            case "filter" -> analyzeFilterPlan(nodes, scanNodes);
            case "limit" -> analyzeLimitPlan(nodeNames, scanNodes);
            case "topn" -> analyzeTopNPlan(nodeNames, scanNodes);
            case "aggregation" -> analyzeAggregationPlan(nodeNames);
            case "join" -> analyzeJoinPlan(nodeNames);
            case "dynamic_filter" -> analyzeDynamicFilterPlan(nodes, scanNodes);
            default -> new PlanAnalysis(SupportState.UNKNOWN, "Unknown EXPLAIN check kind %s".formatted(checkKind));
        };
    }

    public static PlanAnalysis analyzeDynamicFilterExecution(String planText, String catalog)
    {
        if (planText == null || planText.isBlank() || catalog == null || catalog.isBlank()) {
            return new PlanAnalysis(SupportState.INCONCLUSIVE, "Empty EXPLAIN ANALYZE output");
        }
        String tablePrefix = "table = " + catalog.toLowerCase(Locale.ROOT) + ":";
        List<String> lines = planText.lines().toList();
        boolean foundScan = false;
        boolean hasDynamicFilter = false;
        Long inputRows = null;
        Long splits = null;

        for (int index = 0; index < lines.size(); index++) {
            String lower = lines.get(index).toLowerCase(Locale.ROOT);
            if (!lower.contains(tablePrefix)
                    || (!lower.contains("tablescan[") && !lower.contains("scanfilter"))) {
                continue;
            }
            foundScan = true;
            hasDynamicFilter = lower.contains("dynamicfilters") || lower.contains("dynamicfilter");
            for (int detailIndex = index + 1; detailIndex < lines.size(); detailIndex++) {
                String detailLine = lines.get(detailIndex);
                String detailLower = detailLine.toLowerCase(Locale.ROOT);
                if (detailLine.isBlank()
                        || detailLower.startsWith("fragment ")
                        || detailLine.contains("├─ ")
                        || detailLine.contains("└─ ")) {
                    break;
                }
                if (detailLower.contains("dynamicfilters") || detailLower.contains("dynamicfilter")) {
                    hasDynamicFilter = true;
                }
                Matcher inputMatcher = EXPLAIN_INPUT_ROWS.matcher(detailLine);
                if (inputMatcher.find()) {
                    inputRows = Long.parseLong(inputMatcher.group(1).replace("_", ""));
                }
                Matcher splitsMatcher = EXPLAIN_SPLITS.matcher(detailLine);
                if (splitsMatcher.find()) {
                    splits = Long.parseLong(splitsMatcher.group(1).replace("_", ""));
                }
            }
            break;
        }

        if (!foundScan) {
            return new PlanAnalysis(SupportState.INCONCLUSIVE, "Could not locate %s TableScan in EXPLAIN ANALYZE output".formatted(catalog));
        }
        if (!hasDynamicFilter) {
            return new PlanAnalysis(SupportState.UNSUPPORTED, "No dynamic filter applied to scan");
        }
        if ((inputRows != null && inputRows == 0L) || (splits != null && splits == 0L)) {
            return new PlanAnalysis(SupportState.FULL, "Connector pruned scan to 0 rows via dynamic filter");
        }
        if (inputRows != null) {
            return new PlanAnalysis(
                    SupportState.UNSUPPORTED,
                    "Dynamic filter generated on scan, but connector still read %d row(s)".formatted(inputRows));
        }
        return new PlanAnalysis(SupportState.INCONCLUSIVE, "Dynamic filter generated on scan, but TableScan input row count was unavailable");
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

    public static RunOutcome computeRunOutcome(List<CheckResult> checks)
    {
        if (checks.isEmpty()) {
            return RunOutcome.INCONCLUSIVE;
        }
        if (checks.stream().anyMatch(check -> check.state() == SupportState.FAILED)) {
            return RunOutcome.FAILED;
        }
        boolean hasSubstantivePass = checks.stream().anyMatch(VerificationRunner::isSubstantivePass);
        if (!hasSubstantivePass) {
            return RunOutcome.INCONCLUSIVE;
        }
        return RunOutcome.PASSED;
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
            boolean allowCustomSql,
            boolean allowCustomWriteSql)
    {
        if (!descriptor.isConnector()) {
            return nonConnectorProbeSuite.execute(
                    connection,
                    descriptor,
                    quirks,
                    checks,
                    environment,
                    liveExternal,
                    allowCustomSql);
        }
        return connectorProbeSuite.execute(
                connection,
                catalog,
                descriptor,
                quirks,
                checks,
                typeMappings,
                environment,
                liveExternal,
                scratchSchemaArgument,
                allowCustomSql,
                allowCustomWriteSql);
    }

    private static Map<String, String> spoolingJdbcProperties(PluginDescriptor descriptor)
    {
        if (descriptor.pluginTypes().contains("spooling-manager")) {
            return ImmutableMap.of("encoding", "json+zstd");
        }
        return ImmutableMap.of();
    }

    private static boolean isSubstantivePass(CheckResult check)
    {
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
    }

    private static boolean isScanPlanNode(JsonNode node)
    {
        String name = node.path("name").asText("");
        return name.contains("TableScan") || name.contains("ScanFilter") || name.contains("ScanProject");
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
            if (name.equals("Filter") || name.equals("FilterProject") || (name.contains("ScanFilter") && nodeHasFilterPredicate(node))) {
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
                    String valueLower = valueText.toLowerCase(Locale.ROOT);
                    if ((keyLower.contains("constraint") || keyLower.contains("tupledomain"))
                            && !valueText.isBlank()
                            && !valueText.equalsIgnoreCase("ALL")
                            && !valueText.equals("{}")) {
                        hasScanConstraint = true;
                        break;
                    }
                    if (keyLower.equals("table")
                            && valueLower.contains("constraint=")
                            && !valueLower.contains("constraint={}")
                            && !valueLower.contains("constraint=all")) {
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

    private static PlanAnalysis analyzeAggregationPlan(List<String> nodeNames)
    {
        boolean hasAggregation = nodeNames.stream().anyMatch(name -> name.contains("Aggregate") || name.contains("Aggregation"));
        if (hasAggregation) {
            return new PlanAnalysis(SupportState.UNSUPPORTED, "Aggregation evaluated in Trino");
        }
        return new PlanAnalysis(SupportState.FULL, "Aggregation pushed down into TableScan");
    }

    private static PlanAnalysis analyzeJoinPlan(List<String> nodeNames)
    {
        boolean hasJoin = nodeNames.stream().anyMatch(name -> name.contains("Join"));
        if (hasJoin) {
            return new PlanAnalysis(SupportState.UNSUPPORTED, "Join evaluated in Trino");
        }
        return new PlanAnalysis(SupportState.FULL, "Join pushed down into connector");
    }

    private static PlanAnalysis analyzeDynamicFilterPlan(List<JsonNode> nodes, List<JsonNode> scanNodes)
    {
        for (JsonNode scanNode : scanNodes) {
            if (nodeMentionsDynamicFilter(scanNode)) {
                return new PlanAnalysis(SupportState.FULL, "Dynamic filter pushed into TableScan");
            }
        }
        for (JsonNode node : nodes) {
            String name = node.path("name").asText("");
            if ((name.contains("Filter") || name.contains("ScanFilter")) && nodeMentionsDynamicFilter(node)) {
                return new PlanAnalysis(SupportState.PARTIAL, "Dynamic filter generated in plan (evaluated at Filter node)");
            }
        }
        return new PlanAnalysis(SupportState.UNSUPPORTED, "No dynamic filter applied to scan");
    }

    private static boolean nodeMentionsDynamicFilter(JsonNode node)
    {
        JsonNode descriptor = node.path("descriptor");
        if (descriptor.isObject()) {
            for (Map.Entry<String, JsonNode> entry : descriptor.properties()) {
                String key = entry.getKey().toLowerCase(Locale.ROOT);
                String val = entry.getValue().asText("").toLowerCase(Locale.ROOT);
                if (key.contains("dynamicfilter") || val.contains("dynamicfilter")) {
                    return true;
                }
            }
        }
        for (JsonNode detail : node.path("details")) {
            String text = detail.asText("").toLowerCase(Locale.ROOT);
            if (text.contains("dynamicfilter") || text.contains("dynamic filter")) {
                return true;
            }
        }
        return false;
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
            for (Map.Entry<String, JsonNode> entry : node.properties()) {
                if (!entry.getKey().equals("children") && entry.getValue().isObject() && entry.getValue().has("name")) {
                    collectPlanNodesRecursive(entry.getValue(), output);
                }
            }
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

    private record VersionAndDate(String version, String releasedAt) {}

    public record PlanAnalysis(SupportState state, String detail) {}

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
        private final boolean allowCustomWriteSql;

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
            this.allowCustomWriteSql = builder.allowCustomWriteSql;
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

        public boolean allowCustomWriteSql()
        {
            return allowCustomWriteSql;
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
            private boolean allowCustomWriteSql;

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

            public Builder allowCustomWriteSql(boolean allowCustomWriteSql)
            {
                this.allowCustomWriteSql = allowCustomWriteSql;
                return this;
            }

            public VerifyOptions build()
            {
                return new VerifyOptions(this);
            }
        }
    }
}

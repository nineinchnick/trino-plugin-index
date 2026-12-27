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
package pl.net.was.trinoverify.site;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import pl.net.was.trinoverify.model.BuiltinInventory;
import pl.net.was.trinoverify.model.MatrixDataset;
import pl.net.was.trinoverify.model.MatrixDataset.CapabilityColumn;
import pl.net.was.trinoverify.model.MatrixDataset.MatrixPluginEntry;
import pl.net.was.trinoverify.model.MatrixDataset.VersionedReportSummary;
import pl.net.was.trinoverify.model.ObjectMappers;
import pl.net.was.trinoverify.model.PluginDescriptor;
import pl.net.was.trinoverify.model.PluginDescriptor.ArtifactDescriptor;
import pl.net.was.trinoverify.model.PluginDescriptor.DeclaredCapability;
import pl.net.was.trinoverify.model.ReleaseHistory;
import pl.net.was.trinoverify.model.ReleaseHistory.PluginRelease;
import pl.net.was.trinoverify.model.RunOutcome;
import pl.net.was.trinoverify.model.SupportState;
import pl.net.was.trinoverify.model.VerificationReport;
import pl.net.was.trinoverify.model.VerificationReport.CapabilityResult;
import pl.net.was.trinoverify.model.VerificationReport.CheckResult;
import pl.net.was.trinoverify.model.VerificationReport.ConfigProperty;
import pl.net.was.trinoverify.model.VerificationReport.SpiCompatibility;
import pl.net.was.trinoverify.model.VerificationReport.SpiVersionCheck;
import pl.net.was.trinoverify.model.VerificationReport.TypeMappingResult;
import pl.net.was.trinoverify.model.VerificationTier;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Stream;

import static com.google.common.collect.ImmutableList.toImmutableList;

public final class MatrixBuilder
{
    private static final int REPORT_PATH_DEPTH = 3;
    private static final int MAX_MARKDOWN_AUTH_ITEMS = 2;

    private static final List<CapabilityColumn> CAPABILITY_COLUMNS = ImmutableList.of(
            new CapabilityColumn("read", "Read", "readonly"),
            new CapabilityColumn("filter_pushdown", "Filter Pushdown", "readonly"),
            new CapabilityColumn("projection_pushdown", "Column Pruning", "readonly"),
            new CapabilityColumn("limit_pushdown", "Limit / TopN", "relational"),
            new CapabilityColumn("aggregation_pushdown", "Agg Pushdown", "relational"),
            new CapabilityColumn("join_pushdown", "Join Pushdown", "relational"),
            new CapabilityColumn("dml_write", "Insert / DML", "dml-ddl"),
            new CapabilityColumn("ddl", "DDL", "dml-ddl"),
            new CapabilityColumn("views_mv", "Views / MVs", "dml-ddl"),
            new CapabilityColumn("complex_types", "Complex Types", "relational"),
            new CapabilityColumn("table_functions", "PTF / Native SQL", "functions"),
            new CapabilityColumn("table_statistics", "Table Stats", "readonly"),
            new CapabilityColumn("dynamic_filtering", "Dynamic Filtering", "relational"),
            new CapabilityColumn("transactions", "Transactions", "dml-ddl"),
            new CapabilityColumn("time_travel", "Time Travel", "readonly"),
            new CapabilityColumn("fte", "Fault-Tolerant Exec", "lifecycle"));

    private final ObjectMapper jsonMapper = ObjectMappers.jsonMapper();
    private final ObjectMapper yamlMapper = ObjectMappers.yamlMapper();

    public MatrixDataset buildDataset(Path registryDirectory, boolean deterministic)
            throws IOException
    {
        List<PluginDescriptor> descriptors = loadDescriptors(registryDirectory);
        Map<String, List<VerificationReport>> reportsByPlugin = loadReports(registryDirectory);
        Map<String, ReleaseHistory> releasesByPlugin = loadReleaseHistories(registryDirectory);
        BuiltinInventory builtinInventory = loadBuiltinInventory(registryDirectory);

        ImmutableList.Builder<MatrixPluginEntry> entries = ImmutableList.builder();
        Set<String> allTrinoVersions = new TreeSet<>(ObjectMappers.versionComparator());
        allTrinoVersions.addAll(builtinInventory.versions().keySet());

        for (PluginDescriptor descriptor : descriptors) {
            List<VerificationReport> reports = reportsByPlugin.getOrDefault(descriptor.id(), ImmutableList.of());
            ReleaseHistory history = releasesByPlugin.get(descriptor.id());
            List<PluginRelease> releases = history == null ? ImmutableList.of() : history.releases();

            collectTrinoVersions(reports, releases, allTrinoVersions);
            entries.add(mergePluginEntry(descriptor, reports, releases));
        }

        String generatedAt = resolveGeneratedAt(deterministic, reportsByPlugin, releasesByPlugin, builtinInventory);
        List<String> sortedTrinoVersions = allTrinoVersions.stream()
                .sorted(ObjectMappers.versionComparator().reversed())
                .collect(toImmutableList());

        return new MatrixDataset(
                ObjectMappers.SCHEMA_VERSION,
                generatedAt,
                sortedTrinoVersions,
                builtinInventory.versions(),
                CAPABILITY_COLUMNS,
                entries.build());
    }

    public BuildSummary buildOutputs(Path registryDirectory, boolean deterministic)
            throws IOException
    {
        MatrixDataset dataset = buildDataset(registryDirectory, deterministic);
        Path docsDirectory = registryDirectory.resolve("docs");
        Files.createDirectories(docsDirectory);

        String json = jsonMapper.writeValueAsString(dataset);
        ObjectMappers.writeStringAtomically(docsDirectory.resolve("matrix-data.json"), json);
        ObjectMappers.writeStringAtomically(docsDirectory.resolve("matrix-data.js"), "window.MATRIX_DATA = %s;".formatted(json.trim()));
        ObjectMappers.writeStringAtomically(registryDirectory.resolve("MATRIX.md"), renderMarkdown(dataset));

        List<MatrixPluginEntry> plugins = dataset.plugins();
        int connectors = (int) plugins.stream().filter(plugin -> plugin.pluginTypes().contains("connector")).count();
        int builtin = (int) plugins.stream().filter(plugin -> "builtin".equals(plugin.sourceType())).count();
        return new BuildSummary(plugins.size(), connectors, plugins.size() - connectors, builtin, plugins.size() - builtin);
    }

    public List<MatchResult> findForTrinoVersion(Path registryDirectory, String trinoVersion)
            throws IOException
    {
        return findForTrinoVersion(buildDataset(registryDirectory, true), trinoVersion);
    }

    public List<MatchResult> findForTrinoVersion(MatrixDataset dataset, String trinoVersion)
    {
        Map<String, BuiltinInventory.ReleaseEntry> inventory = dataset.builtinInventory();
        Map<String, MatrixPluginEntry> pluginsById = new LinkedHashMap<>();
        for (MatrixPluginEntry plugin : dataset.plugins()) {
            pluginsById.put(plugin.id(), plugin);
        }

        ImmutableList.Builder<MatchResult> matches = ImmutableList.builder();
        BuiltinInventory.ReleaseEntry inventoryEntry = inventory.get(trinoVersion);
        boolean hasInventory = inventoryEntry != null;
        Set<String> inventoryPluginIds = hasInventory ? ImmutableSet.copyOf(inventoryEntry.pluginIds()) : ImmutableSet.of();
        String inventoryDate = hasInventory && inventoryEntry.releasedAt() != null ? inventoryEntry.releasedAt() : "";

        for (MatrixPluginEntry plugin : dataset.plugins()) {
            if ("builtin".equals(plugin.sourceType())) {
                if (hasInventory) {
                    if (inventoryPluginIds.contains(plugin.id())) {
                        matches.add(new MatchResult(
                                plugin.id(),
                                plugin.pluginTypes(),
                                plugin.sourceType(),
                                trinoVersion,
                                inventoryDate,
                                "bundled with Trino"));
                    }
                    continue;
                }
                Optional<VersionedReportSummary> direct = plugin.reports().stream()
                        .filter(report -> trinoVersion.equals(report.trinoVersion()) && report.runOutcome() == RunOutcome.PASSED)
                        .findFirst();
                direct.ifPresent(summary -> matches.add(new MatchResult(
                        plugin.id(),
                        plugin.pluginTypes(),
                        plugin.sourceType(),
                        summary.pluginVersion() == null ? "" : summary.pluginVersion(),
                        summary.pluginReleasedAt() == null ? "" : summary.pluginReleasedAt(),
                        "report (%s)".formatted(summary.verificationTier().jsonValue()))));
                continue;
            }

            findThirdPartyMatch(plugin, trinoVersion).ifPresent(matches::add);
        }

        if (hasInventory) {
            for (String historicalId : inventoryPluginIds) {
                if (!pluginsById.containsKey(historicalId)) {
                    matches.add(new MatchResult(
                            "%s (removed in newer Trino)".formatted(historicalId),
                            ImmutableList.of("other"),
                            "builtin",
                            trinoVersion,
                            inventoryDate,
                            "bundled with Trino (historical)"));
                }
            }
        }
        return matches.build();
    }

    private static Optional<MatchResult> findThirdPartyMatch(MatrixPluginEntry plugin, String trinoVersion)
    {
        List<PluginRelease> releases = plugin.releases();
        if (releases != null && !releases.isEmpty()) {
            MatchResult declaredFallback = null;
            for (PluginRelease release : releases) {
                if (Boolean.TRUE.equals(release.prerelease())) {
                    continue;
                }
                Map<String, String> compatibility = release.trinoCompatibility() == null ? ImmutableMap.of() : release.trinoCompatibility();
                if (compatibility.containsKey(trinoVersion)) {
                    String status = compatibility.get(trinoVersion);
                    if ("verified".equals(status)) {
                        return Optional.of(new MatchResult(
                                plugin.id(),
                                plugin.pluginTypes(),
                                plugin.sourceType(),
                                release.version(),
                                release.releasedAt(),
                                "SPI verified"));
                    }
                    if ("declared".equals(status) && declaredFallback == null) {
                        declaredFallback = new MatchResult(
                                plugin.id(),
                                plugin.pluginTypes(),
                                plugin.sourceType(),
                                release.version(),
                                release.releasedAt(),
                                "declared target (pom.xml)");
                    }
                    continue;
                }
                if (release.incompatibleTrinoVersions() != null && release.incompatibleTrinoVersions().contains(trinoVersion)) {
                    continue;
                }
                if (release.compatibleTrinoVersions() != null && release.compatibleTrinoVersions().contains(trinoVersion)) {
                    if (Boolean.TRUE.equals(release.spiVerified())) {
                        return Optional.of(new MatchResult(
                                plugin.id(),
                                plugin.pluginTypes(),
                                plugin.sourceType(),
                                release.version(),
                                release.releasedAt(),
                                "SPI verified"));
                    }
                    if (declaredFallback == null) {
                        declaredFallback = new MatchResult(
                                plugin.id(),
                                plugin.pluginTypes(),
                                plugin.sourceType(),
                                release.version(),
                                release.releasedAt(),
                                "declared target (pom.xml)");
                    }
                }
            }
            if (declaredFallback != null) {
                return Optional.of(declaredFallback);
            }
        }

        // Fall back to direct passing version-specific reports when release history is absent
        return plugin.reports().stream()
                .filter(report -> trinoVersion.equals(report.trinoVersion()) && report.runOutcome() == RunOutcome.PASSED)
                .findFirst()
                .map(report -> new MatchResult(
                        plugin.id(),
                        plugin.pluginTypes(),
                        plugin.sourceType(),
                        report.pluginVersion() == null ? "" : report.pluginVersion(),
                        report.pluginReleasedAt() == null ? "" : report.pluginReleasedAt(),
                        "report (%s)".formatted(report.verificationTier().jsonValue())));
    }

    private static void collectTrinoVersions(
            List<VerificationReport> reports,
            List<PluginRelease> releases,
            Set<String> target)
    {
        for (VerificationReport report : reports) {
            if (!report.trinoVersion().isBlank()) {
                target.add(report.trinoVersion());
            }
            if (report.spiCompatibility() != null) {
                for (SpiVersionCheck check : report.spiCompatibility().checkedVersions()) {
                    if (!check.trinoVersion().isBlank()) {
                        target.add(check.trinoVersion());
                    }
                }
            }
        }
        for (PluginRelease release : releases) {
            if (release.targetTrinoVersion() != null && !release.targetTrinoVersion().isBlank()) {
                target.add(release.targetTrinoVersion());
            }
            if (release.compatibleTrinoVersions() != null) {
                target.addAll(release.compatibleTrinoVersions());
            }
            if (release.trinoCompatibility() != null) {
                target.addAll(release.trinoCompatibility().keySet());
            }
        }
    }

    private MatrixPluginEntry mergePluginEntry(
            PluginDescriptor descriptor,
            List<VerificationReport> reports,
            List<PluginRelease> releases)
    {
        Comparator<VerificationReport> reportOrder = Comparator
                .comparing(VerificationReport::trinoVersion, ObjectMappers.versionComparator().reversed())
                .thenComparing(report -> report.verificationTier().priority(), Comparator.reverseOrder())
                .thenComparing(report -> parseInstantOrEpoch(report.generatedAt()), Comparator.reverseOrder());

        List<VerificationReport> sortedReports = reports.stream()
                .sorted(reportOrder)
                .collect(toImmutableList());

        // Group reports by (pluginVersion, trinoVersion) so each version pair gets its own merged VersionedReportSummary
        Map<VersionPair, List<VerificationReport>> groupedByVersion = new LinkedHashMap<>();
        for (VerificationReport report : sortedReports) {
            String pluginVersion = report.pluginVersion() == null ? "" : report.pluginVersion();
            groupedByVersion.computeIfAbsent(new VersionPair(pluginVersion, report.trinoVersion()), _ -> new ArrayList<>())
                    .add(report);
        }

        ImmutableList.Builder<VersionedReportSummary> versionedSummariesBuilder = ImmutableList.builder();
        MergedEvidence primaryEvidence = null;
        for (List<VerificationReport> versionGroup : groupedByVersion.values()) {
            MergedEvidence merged = mergeVersionGroup(descriptor, versionGroup);
            if (primaryEvidence == null) {
                primaryEvidence = merged;
            }
            versionedSummariesBuilder.add(merged.toSummary());
        }

        ArtifactDescriptor artifact = descriptor.artifact();
        String fallbackPluginVersion = "";
        if (artifact != null) {
            if (artifact.tag() != null) {
                fallbackPluginVersion = artifact.tag();
            }
            else if (artifact.targetTrinoVersion() != null) {
                fallbackPluginVersion = artifact.targetTrinoVersion();
            }
        }

        String pluginVersion = primaryEvidence != null && !primaryEvidence.pluginVersion().isBlank()
                ? primaryEvidence.pluginVersion()
                : fallbackPluginVersion;
        String pluginReleasedAt = primaryEvidence != null && primaryEvidence.pluginReleasedAt() != null
                ? primaryEvidence.pluginReleasedAt()
                : (artifact != null ? artifact.releasedAt() : null);
        String trinoVersion = primaryEvidence != null && !primaryEvidence.trinoVersion().isBlank()
                ? primaryEvidence.trinoVersion()
                : (artifact != null && artifact.targetTrinoVersion() != null ? artifact.targetTrinoVersion() : "");

        Map<String, CapabilityResult> capabilities = primaryEvidence != null
                ? primaryEvidence.capabilities()
                : buildDeclaredCapabilities(descriptor);
        List<String> authMethods = primaryEvidence != null
                ? primaryEvidence.authMethods()
                : descriptor.effectiveAuthMethods();

        return new MatrixPluginEntry(
                descriptor.id(),
                descriptor.name(),
                descriptor.pluginTypes(),
                descriptor.connectorName(),
                descriptor.description() == null ? "" : descriptor.description(),
                descriptor.sourceType(),
                descriptor.category(),
                descriptor.status() == null ? "stable" : descriptor.status(),
                descriptor.repository(),
                descriptor.docsUrl(),
                descriptor.maintainers(),
                pluginVersion,
                pluginReleasedAt,
                trinoVersion,
                primaryEvidence != null ? primaryEvidence.trinoReleasedAt() : null,
                primaryEvidence != null ? primaryEvidence.verificationTier() : VerificationTier.DECLARED,
                primaryEvidence != null ? primaryEvidence.runOutcome() : null,
                primaryEvidence != null ? primaryEvidence.backendVersion() : null,
                primaryEvidence != null ? primaryEvidence.provenance() : null,
                primaryEvidence != null ? primaryEvidence.generatedAt() : null,
                authMethods,
                descriptor.externalTestDependency(),
                capabilities,
                primaryEvidence != null ? primaryEvidence.spiCompatibility() : null,
                primaryEvidence != null ? primaryEvidence.configProperties() : null,
                primaryEvidence != null ? primaryEvidence.implementedHooks() : null,
                primaryEvidence != null ? primaryEvidence.typeMappings() : null,
                primaryEvidence != null ? primaryEvidence.checks() : null,
                releases,
                versionedSummariesBuilder.build());
    }

    private static MergedEvidence mergeVersionGroup(PluginDescriptor descriptor, List<VerificationReport> versionGroup)
    {
        VerificationReport primary = versionGroup.getFirst();
        List<VerificationReport> ascending = versionGroup.stream()
                .sorted(Comparator
                        .comparingInt((VerificationReport report) -> report.verificationTier().priority())
                        .thenComparing(report -> parseInstantOrEpoch(report.generatedAt())))
                .collect(toImmutableList());

        Map<String, CapabilityResult> mergedCapabilities = new LinkedHashMap<>(buildDeclaredCapabilities(descriptor));
        Set<String> authMethods = new LinkedHashSet<>(descriptor.effectiveAuthMethods());
        SpiCompatibility spiCompatibility = null;
        List<TypeMappingResult> typeMappings = null;
        List<CheckResult> checks = null;
        List<ConfigProperty> configProperties = null;
        List<String> implementedHooks = null;

        for (VerificationReport report : ascending) {
            for (Map.Entry<String, CapabilityResult> entry : report.capabilities().entrySet()) {
                if (entry.getValue().state() == SupportState.UNKNOWN && mergedCapabilities.containsKey(entry.getKey())) {
                    continue;
                }
                mergedCapabilities.put(entry.getKey(), entry.getValue());
            }
            if (report.authMethods() != null) {
                authMethods.addAll(report.authMethods());
            }
            if (report.configProperties() != null && !report.configProperties().isEmpty()) {
                configProperties = report.configProperties();
            }
            if (report.implementedHooks() != null && !report.implementedHooks().isEmpty()) {
                implementedHooks = report.implementedHooks();
            }
            if (report.spiCompatibility() != null) {
                spiCompatibility = report.spiCompatibility();
                if (!spiCompatibility.configProperties().isEmpty()) {
                    configProperties = spiCompatibility.configProperties();
                }
                if (!spiCompatibility.implementedHooks().isEmpty()) {
                    implementedHooks = spiCompatibility.implementedHooks();
                }
            }
            if (report.typeMappings() != null && !report.typeMappings().isEmpty()) {
                typeMappings = report.typeMappings();
            }
            if (report.checks() != null && !report.checks().isEmpty()) {
                checks = report.checks();
            }
        }

        return new MergedEvidence(
                primary.pluginVersion() == null ? "" : primary.pluginVersion(),
                primary.pluginReleasedAt(),
                primary.trinoVersion(),
                primary.trinoReleasedAt(),
                primary.verificationTier(),
                primary.runOutcome(),
                primary.backendVersion(),
                primary.provenance(),
                primary.generatedAt(),
                ImmutableMap.copyOf(mergedCapabilities),
                ImmutableList.copyOf(authMethods),
                spiCompatibility,
                configProperties,
                implementedHooks,
                typeMappings,
                checks);
    }

    private static Map<String, CapabilityResult> buildDeclaredCapabilities(PluginDescriptor descriptor)
    {
        Map<String, CapabilityResult> declaredMap = new LinkedHashMap<>();
        for (Map.Entry<String, DeclaredCapability> entry : descriptor.effectiveDeclaredCapabilities().entrySet()) {
            DeclaredCapability declared = entry.getValue();
            declaredMap.put(entry.getKey(), CapabilityResult.of(
                    declared.state(),
                    null,
                    declared.caveats(),
                    "Declared in plugin.yaml"));
        }
        return ImmutableMap.copyOf(declaredMap);
    }

    private String renderMarkdown(MatrixDataset dataset)
    {
        List<MatrixPluginEntry> plugins = dataset.plugins();
        StringBuilder builder = new StringBuilder();
        builder.append("# Trino Plugin Compatibility Matrix\n\n");
        builder.append("Generated at `").append(dataset.generatedAt()).append("` for ")
                .append(plugins.size()).append(" plugins.\n");
        builder.append("For interactive filtering, Trino version lookup, and per-type caveats,\n");
        builder.append("open `docs/index.html`.\n\n");

        List<String> headers = ImmutableList.of(
                "Plugin",
                "Plugin Types",
                "Source",
                "Version",
                "Trino",
                "Tier",
                "Read",
                "Filter",
                "DML",
                "DDL",
                "Complex Types",
                "Auth");
        List<List<String>> rows = new ArrayList<>();
        for (MatrixPluginEntry plugin : plugins) {
            List<String> auth = plugin.authMethods();
            String authText = auth.isEmpty()
                    ? "-"
                    : String.join(", ", auth.stream().limit(MAX_MARKDOWN_AUTH_ITEMS).collect(toImmutableList()));
            rows.add(ImmutableList.of(
                    escapeMarkdown(plugin.name()),
                    escapeMarkdown(String.join(", ", plugin.pluginTypes())),
                    escapeMarkdown(plugin.sourceType()),
                    escapeMarkdown(plugin.pluginVersion() == null ? "" : plugin.pluginVersion()),
                    escapeMarkdown(plugin.trinoVersion() == null ? "" : plugin.trinoVersion()),
                    escapeMarkdown(plugin.verificationTier().jsonValue()),
                    capabilitySymbol(plugin.capabilities(), "read"),
                    capabilitySymbol(plugin.capabilities(), "filter_pushdown"),
                    capabilitySymbol(plugin.capabilities(), "dml_write"),
                    capabilitySymbol(plugin.capabilities(), "ddl"),
                    capabilitySymbol(plugin.capabilities(), "complex_types"),
                    escapeMarkdown(authText)));
        }

        int[] widths = new int[headers.size()];
        for (int index = 0; index < headers.size(); index++) {
            widths[index] = headers.get(index).length();
        }
        for (List<String> row : rows) {
            for (int index = 0; index < row.size(); index++) {
                widths[index] = Math.max(widths[index], row.get(index).length());
            }
        }

        appendMarkdownRow(builder, headers, widths);
        builder.append('|');
        for (int width : widths) {
            builder.append(' ').append("-".repeat(width)).append(" |");
        }
        builder.append('\n');
        for (List<String> row : rows) {
            appendMarkdownRow(builder, row, widths);
        }
        return builder.toString();
    }

    private static void appendMarkdownRow(StringBuilder builder, List<String> cells, int[] widths)
    {
        builder.append('|');
        for (int index = 0; index < cells.size(); index++) {
            String cell = cells.get(index);
            builder.append(' ').append(cell).append(" ".repeat(widths[index] - cell.length())).append(" |");
        }
        builder.append('\n');
    }

    private static String capabilitySymbol(Map<String, CapabilityResult> capabilities, String key)
    {
        CapabilityResult result = capabilities.get(key);
        if (result == null) {
            return "?";
        }
        return switch (result.state()) {
            case FULL -> "full";
            case PARTIAL -> "partial";
            case UNSUPPORTED -> "no";
            case NA -> "n/a";
            case BROKEN_UPSTREAM -> "broken";
            case FAILED -> "fail";
            case INCONCLUSIVE -> "inc";
            case UNKNOWN -> "?";
        };
    }

    private static String escapeMarkdown(String value)
    {
        return value.replace("|", "\\|").replace("\r", " ").replace("\n", " ").trim();
    }

    private static String resolveGeneratedAt(
            boolean deterministic,
            Map<String, List<VerificationReport>> reports,
            Map<String, ReleaseHistory> releases,
            BuiltinInventory inventory)
    {
        if (!deterministic) {
            return DateTimeFormatter.ISO_INSTANT.format(Instant.now().atOffset(ZoneOffset.UTC));
        }
        Instant latest = Instant.EPOCH;
        for (List<VerificationReport> list : reports.values()) {
            for (VerificationReport report : list) {
                Instant timestamp = parseInstantOrEpoch(report.generatedAt());
                if (timestamp.isAfter(latest)) {
                    latest = timestamp;
                }
            }
        }
        for (ReleaseHistory history : releases.values()) {
            Instant timestamp = parseInstantOrEpoch(history.scannedAt());
            if (timestamp.isAfter(latest)) {
                latest = timestamp;
            }
        }
        Instant inventoryTimestamp = parseInstantOrEpoch(inventory.generatedAt());
        if (inventoryTimestamp.isAfter(latest)) {
            latest = inventoryTimestamp;
        }
        return DateTimeFormatter.ISO_INSTANT.format(latest.atOffset(ZoneOffset.UTC));
    }

    private static Instant parseInstantOrEpoch(String timestamp)
    {
        if (timestamp == null || timestamp.isBlank()) {
            return Instant.EPOCH;
        }
        try {
            return Instant.parse(timestamp.trim());
        }
        catch (DateTimeParseException ignored) {
            return Instant.EPOCH;
        }
    }

    private List<PluginDescriptor> loadDescriptors(Path registryDirectory)
            throws IOException
    {
        Path pluginsDirectory = registryDirectory.resolve("plugins");
        if (!Files.isDirectory(pluginsDirectory)) {
            return ImmutableList.of();
        }
        List<PluginDescriptor> descriptors = new ArrayList<>();
        try (Stream<Path> directories = Files.list(pluginsDirectory)) {
            List<Path> sorted = directories.filter(Files::isDirectory).sorted().collect(toImmutableList());
            for (Path directory : sorted) {
                Path yamlPath = directory.resolve("plugin.yaml");
                if (Files.isRegularFile(yamlPath)) {
                    descriptors.add(yamlMapper.readValue(yamlPath.toFile(), PluginDescriptor.class));
                }
            }
        }
        descriptors.sort(Comparator.comparing(PluginDescriptor::name, String.CASE_INSENSITIVE_ORDER));
        return ImmutableList.copyOf(descriptors);
    }

    private Map<String, List<VerificationReport>> loadReports(Path registryDirectory)
            throws IOException
    {
        Path reportsDirectory = registryDirectory.resolve("reports");
        Map<String, List<VerificationReport>> byPlugin = new LinkedHashMap<>();
        if (!Files.isDirectory(reportsDirectory)) {
            return byPlugin;
        }
        try (Stream<Path> walk = Files.walk(reportsDirectory)) {
            List<Path> jsonFiles = walk.filter(Files::isRegularFile)
                    .filter(path -> path.toString().endsWith(".json"))
                    .sorted()
                    .collect(toImmutableList());
            for (Path file : jsonFiles) {
                if (reportsDirectory.relativize(file).getNameCount() != REPORT_PATH_DEPTH) {
                    continue;
                }
                VerificationReport report = jsonMapper.readValue(file.toFile(), VerificationReport.class);
                byPlugin.computeIfAbsent(report.pluginId(), _ -> new ArrayList<>()).add(report);
            }
        }
        return byPlugin;
    }

    private Map<String, ReleaseHistory> loadReleaseHistories(Path registryDirectory)
            throws IOException
    {
        Path reportsDirectory = registryDirectory.resolve("reports");
        Map<String, ReleaseHistory> byPlugin = new LinkedHashMap<>();
        if (!Files.isDirectory(reportsDirectory)) {
            return byPlugin;
        }
        try (Stream<Path> walk = Files.walk(reportsDirectory, 2)) {
            List<Path> releaseFiles = walk.filter(Files::isRegularFile)
                    .filter(path -> path.getFileName().toString().equals("releases.json"))
                    .sorted()
                    .collect(toImmutableList());
            for (Path file : releaseFiles) {
                ReleaseHistory history = jsonMapper.readValue(file.toFile(), ReleaseHistory.class);
                byPlugin.put(history.pluginId(), history);
            }
        }
        return byPlugin;
    }

    private BuiltinInventory loadBuiltinInventory(Path registryDirectory)
            throws IOException
    {
        Path inventoryPath = registryDirectory.resolve("reports").resolve("trino-builtin-inventory.json");
        if (!Files.isRegularFile(inventoryPath)) {
            return BuiltinInventory.empty();
        }
        return jsonMapper.readValue(inventoryPath.toFile(), BuiltinInventory.class);
    }

    private record VersionPair(String pluginVersion, String trinoVersion) {}

    private record MergedEvidence(
            String pluginVersion,
            String pluginReleasedAt,
            String trinoVersion,
            String trinoReleasedAt,
            VerificationTier verificationTier,
            RunOutcome runOutcome,
            String backendVersion,
            VerificationReport.Provenance provenance,
            String generatedAt,
            Map<String, CapabilityResult> capabilities,
            List<String> authMethods,
            SpiCompatibility spiCompatibility,
            List<ConfigProperty> configProperties,
            List<String> implementedHooks,
            List<TypeMappingResult> typeMappings,
            List<CheckResult> checks)
    {
        VersionedReportSummary toSummary()
        {
            return new VersionedReportSummary(
                    pluginVersion,
                    pluginReleasedAt,
                    trinoVersion,
                    trinoReleasedAt,
                    verificationTier,
                    runOutcome,
                    backendVersion,
                    provenance,
                    generatedAt,
                    capabilities,
                    spiCompatibility,
                    typeMappings,
                    checks);
        }
    }

    public record BuildSummary(int totalPlugins, int connectors, int otherPlugins, int builtinCount, int thirdPartyCount) {}

    public record MatchResult(
            String pluginId,
            List<String> pluginTypes,
            String sourceType,
            String pluginVersion,
            String releasedAt,
            String matchStatus) {}
}

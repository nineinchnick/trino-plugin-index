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
package pl.net.was.trinoverify.builtin;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.base.Splitter;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import pl.net.was.trinoverify.http.ArtifactClient;
import pl.net.was.trinoverify.http.ArtifactClient.GithubAsset;
import pl.net.was.trinoverify.http.ArtifactClient.GithubRelease;
import pl.net.was.trinoverify.model.BuiltinInventory;
import pl.net.was.trinoverify.model.ObjectMappers;
import pl.net.was.trinoverify.model.PluginDescriptor;
import pl.net.was.trinoverify.model.PluginDescriptor.ArtifactDescriptor;
import pl.net.was.trinoverify.model.PluginDescriptor.DeclaredCapability;
import pl.net.was.trinoverify.model.PluginDescriptor.VerifyConfig;
import pl.net.was.trinoverify.model.RunOutcome;
import pl.net.was.trinoverify.model.SupportState;
import pl.net.was.trinoverify.model.VerificationReport;
import pl.net.was.trinoverify.model.VerificationReport.CapabilityResult;
import pl.net.was.trinoverify.model.VerificationReport.Provenance;
import pl.net.was.trinoverify.model.VerificationReport.SpiCompatibility;
import pl.net.was.trinoverify.model.VerificationTier;
import pl.net.was.trinoverify.spi.SpiAnalyzer;

import javax.xml.parsers.DocumentBuilderFactory;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static com.google.common.collect.ImmutableList.toImmutableList;
import static java.nio.charset.StandardCharsets.UTF_8;
import static java.util.Objects.requireNonNull;

public final class BuiltinIndexer
{
    private static final int MIN_HISTORICAL_TRINO_VERSION = 460;
    private static final int MAX_DISCOVERED_FUNCTIONS = 3;
    private static final int MAX_PARSE_ERRORS = 25;

    private static final Pattern PLUGIN_ASSET_PATTERN = Pattern.compile("^trino-([a-z0-9-]+)-(\\d+(?:\\.\\d+)*)\\.zip$");
    private static final Set<String> EXCLUDED_ARTIFACTS = ImmutableSet.of(
            "example-http",
            "example-jdbc",
            "http-server-event-listener");

    private static final List<HookRule> HOOK_RULES = ImmutableList.of(
            new HookRule("filter_pushdown", ImmutableSet.of("applyFilter"), "readonly"),
            new HookRule("projection_pushdown", ImmutableSet.of("applyProjection"), "readonly"),
            new HookRule("limit_pushdown", ImmutableSet.of("applyLimit", "applyTopN"), "relational"),
            new HookRule("aggregation_pushdown", ImmutableSet.of("applyAggregation"), "relational"),
            new HookRule("join_pushdown", ImmutableSet.of("applyJoin"), "relational"),
            new HookRule("dml_write", ImmutableSet.of("beginInsert", "beginMerge", "executeDelete", "beginUpdate"), "dml-ddl"),
            new HookRule("ddl", ImmutableSet.of("createTable", "beginCreateTable", "createSchema"), "dml-ddl"),
            new HookRule("views_mv", ImmutableSet.of("createView", "createMaterializedView"), "dml-ddl"),
            new HookRule("table_functions", ImmutableSet.of("getTableFunctions", "applyTableFunction"), "functions"),
            new HookRule("table_statistics", ImmutableSet.of("getTableStatistics", "beginStatisticsCollection", "getStatisticsCollectionMetadata"), "readonly"),
            new HookRule("dynamic_filtering", ImmutableSet.of("dynamicFilter"), "relational"),
            new HookRule("time_travel", ImmutableSet.of("timeTravel"), "readonly"));

    private final ArtifactClient artifactClient;
    private final SpiAnalyzer spiAnalyzer;
    private final ObjectMapper jsonMapper;
    private final ObjectMapper yamlMapper;

    public BuiltinIndexer(ArtifactClient artifactClient, SpiAnalyzer spiAnalyzer)
    {
        this.artifactClient = requireNonNull(artifactClient, "artifactClient is null");
        this.spiAnalyzer = requireNonNull(spiAnalyzer, "spiAnalyzer is null");
        this.jsonMapper = ObjectMappers.jsonMapper();
        this.yamlMapper = ObjectMappers.yamlMapper();
    }

    public IndexSummary indexPublishedRelease(
            String trinoVersion,
            Path registryDirectory,
            Path localPluginDirectory,
            int historicalWindow)
            throws IOException, InterruptedException
    {
        String validatedVersion = ObjectMappers.validateVersionSegment(trinoVersion);
        Map<String, String> releaseDates = artifactClient.fetchTrinoReleaseDates();
        String releasedAt = releaseDates.getOrDefault(validatedVersion, "");

        Map<String, PluginBundleSource> bundles = resolvePublishedPlugins(validatedVersion, localPluginDirectory);
        if (bundles.isEmpty()) {
            throw new IOException("No published Trino plugin artifacts found for Trino %s".formatted(validatedVersion));
        }

        int indexedCount = 0;
        for (Map.Entry<String, PluginBundleSource> entry : bundles.entrySet()) {
            String pluginId = ObjectMappers.validatePluginId(entry.getKey());
            PluginBundleSource source = entry.getValue();
            Path bundlePath = source.localPath() != null
                    ? source.localPath()
                    : artifactClient.fetchArtifact(source.downloadUrl(), source.assetName());

            SpiAnalyzer.BundleAnalysis analysis = spiAnalyzer.analyzeBundle(
                    bundlePath,
                    ImmutableList.of(validatedVersion),
                    pluginId);
            Path descriptorPath = ObjectMappers.resolveSafeChild(registryDirectory, "plugins", pluginId, "plugin.yaml");
            Optional<PluginDescriptor> existing = readExistingDescriptor(descriptorPath);

            PluginDescriptor descriptor = buildDescriptor(pluginId, validatedVersion, releasedAt, analysis, existing);
            ObjectMappers.writeStringAtomically(descriptorPath, yamlMapper.writeValueAsString(descriptor));

            VerificationReport report = buildArtifactReport(pluginId, validatedVersion, releasedAt, descriptor, analysis);
            Path reportPath = ObjectMappers.resolveSafeChild(registryDirectory, "reports", pluginId, validatedVersion, "spi_only.json");
            ObjectMappers.writeJsonIfSemanticallyChanged(
                    reportPath,
                    jsonMapper,
                    jsonMapper.writeValueAsString(report),
                    ImmutableSet.of("generated_at"));
            indexedCount++;
        }

        int inventoryCount = buildHistoricalInventory(validatedVersion, historicalWindow, registryDirectory, releaseDates);
        return new IndexSummary(indexedCount, inventoryCount);
    }

    public int buildHistoricalInventory(
            String latestVersion,
            int window,
            Path registryDirectory,
            Map<String, String> releaseDates)
            throws IOException, InterruptedException
    {
        int latestNumber;
        try {
            latestNumber = Integer.parseInt(latestVersion.split("\\.", 2)[0]);
        }
        catch (NumberFormatException ignored) {
            return 0;
        }
        int startNumber = Math.max(MIN_HISTORICAL_TRINO_VERSION, latestNumber - Math.max(window, 1) + 1);
        Map<String, BuiltinInventory.ReleaseEntry> versions = new TreeMap<>(ObjectMappers.versionComparator());

        for (int versionNumber = startNumber; versionNumber <= latestNumber; versionNumber++) {
            String versionString = Integer.toString(versionNumber);
            Set<String> pluginIds = discoverPluginIdsForRelease(versionString);
            if (pluginIds.isEmpty()) {
                continue;
            }
            versions.put(versionString, new BuiltinInventory.ReleaseEntry(
                    releaseDates.get(versionString),
                    ImmutableList.copyOf(pluginIds)));
        }

        BuiltinInventory inventory = new BuiltinInventory(
                ObjectMappers.SCHEMA_VERSION,
                ObjectMappers.utcDayTimestamp(),
                versions);

        Path outputPath = ObjectMappers.resolveSafeChild(registryDirectory, "reports", "trino-builtin-inventory.json");
        ObjectMappers.writeJsonIfSemanticallyChanged(
                outputPath,
                jsonMapper,
                jsonMapper.writeValueAsString(inventory),
                ImmutableSet.of("generated_at"));
        return versions.size();
    }

    public static Set<String> parseServerPomPluginIds(String pomXml)
    {
        Set<String> pluginIds = new TreeSet<>();
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            Document document = factory.newDocumentBuilder()
                    .parse(new ByteArrayInputStream(pomXml.getBytes(UTF_8)));
            NodeList dependencies = document.getElementsByTagName("dependency");
            for (int index = 0; index < dependencies.getLength(); index++) {
                Element dependency = (Element) dependencies.item(index);
                String groupId = childText(dependency, "groupId");
                String artifactId = childText(dependency, "artifactId");
                String type = childText(dependency, "type");
                if (!"io.trino".equals(groupId) || !artifactId.startsWith("trino-")) {
                    continue;
                }
                if (!"zip".equals(type) && !"trino-plugin".equals(type)) {
                    continue;
                }
                String pluginId = artifactId.substring("trino-".length());
                if (!EXCLUDED_ARTIFACTS.contains(pluginId)) {
                    pluginIds.add(pluginId);
                }
            }
        }
        catch (Exception ignored) {
            return ImmutableSet.of();
        }
        return ImmutableSet.copyOf(pluginIds);
    }

    public static Map<String, CapabilityResult> buildSpiCapabilities(
            boolean connector,
            List<String> profiles,
            Set<String> hooks,
            Map<String, DeclaredCapability> declared)
    {
        Map<String, CapabilityResult> capabilities = new LinkedHashMap<>();
        for (Map.Entry<String, DeclaredCapability> entry : declared.entrySet()) {
            if (!ObjectMappers.CANONICAL_CAPABILITY_KEYS.contains(entry.getKey())) {
                continue;
            }
            DeclaredCapability declaredCapability = entry.getValue();
            capabilities.put(entry.getKey(), CapabilityResult.of(
                    declaredCapability.state(),
                    null,
                    declaredCapability.caveats(),
                    "Declared in plugin.yaml"));
        }

        if (!connector) {
            for (String key : ObjectMappers.CANONICAL_CAPABILITY_KEYS) {
                capabilities.putIfAbsent(key, CapabilityResult.of(
                        SupportState.NA,
                        null,
                        ImmutableList.of("Non-connector Trino plugin"),
                        null));
            }
            return ImmutableMap.copyOf(capabilities);
        }

        Set<String> profileSet = ImmutableSet.copyOf(profiles);
        for (HookRule rule : HOOK_RULES) {
            if (capabilities.containsKey(rule.capability())) {
                continue;
            }
            List<String> matchedHooks = rule.hooks().stream()
                    .filter(hooks::contains)
                    .sorted()
                    .collect(toImmutableList());
            if (!matchedHooks.isEmpty()) {
                capabilities.put(rule.capability(), CapabilityResult.of(
                        SupportState.PARTIAL,
                        rule.profile(),
                        ImmutableList.of("Static bytecode check only (implements %s); not E2E verified".formatted(String.join(", ", matchedHooks))),
                        "SPI bytecode introspection"));
            }
            else if (!profileSet.contains(rule.profile())
                    && !(rule.profile().equals("relational") && profileSet.contains("readonly"))) {
                capabilities.put(rule.capability(), CapabilityResult.of(SupportState.NA, rule.profile(), null, null));
            }
            else {
                capabilities.put(rule.capability(), CapabilityResult.of(SupportState.UNSUPPORTED, rule.profile(), null, "SPI bytecode introspection"));
            }
        }

        if (!capabilities.containsKey("read")) {
            if (profileSet.contains("readonly")) {
                capabilities.put("read", CapabilityResult.of(
                        SupportState.PARTIAL,
                        "readonly",
                        ImmutableList.of("Artifact SPI inspection only; live query not executed"),
                        null));
            }
            else {
                capabilities.put("read", CapabilityResult.of(SupportState.NA, "readonly", null, null));
            }
        }
        capabilities.putIfAbsent("complex_types", CapabilityResult.of(SupportState.UNKNOWN, "relational", null, null));
        capabilities.putIfAbsent("transactions", CapabilityResult.of(
                profileSet.contains("dml-ddl") ? SupportState.UNKNOWN : SupportState.NA,
                "dml-ddl",
                null,
                null));
        capabilities.putIfAbsent("fte", CapabilityResult.of(SupportState.UNKNOWN, "lifecycle", null, null));
        return ImmutableMap.copyOf(capabilities);
    }

    public static SpiCompatibility toSpiCompatibility(SpiAnalyzer.BundleAnalysis analysis)
    {
        List<String> cappedParseErrors = analysis.parseErrors().stream()
                .limit(MAX_PARSE_ERRORS)
                .collect(toImmutableList());
        return new SpiCompatibility(
                analysis.compatible(),
                analysis.detectedPluginTypes(),
                analysis.strictSpiVersionMatch(),
                analysis.maxClassfileMajor(),
                cappedParseErrors,
                analysis.checkedVersions(),
                analysis.configProperties(),
                analysis.implementedHooks());
    }

    private Map<String, PluginBundleSource> resolvePublishedPlugins(String trinoVersion, Path localPluginDirectory)
            throws IOException, InterruptedException
    {
        Map<String, PluginBundleSource> bundles = new TreeMap<>();
        if (localPluginDirectory != null && Files.isDirectory(localPluginDirectory)) {
            try (Stream<Path> directories = Files.list(localPluginDirectory)) {
                List<Path> sortedDirectories = directories
                        .filter(Files::isDirectory)
                        .sorted()
                        .collect(toImmutableList());
                for (Path directory : sortedDirectories) {
                    String pluginId = directory.getFileName().toString();
                    if (!EXCLUDED_ARTIFACTS.contains(pluginId)) {
                        bundles.put(pluginId, new PluginBundleSource(directory, null, null));
                    }
                }
            }
            return bundles;
        }

        Optional<GithubRelease> release = artifactClient.fetchGithubReleaseByTag("trinodb/trino", trinoVersion);
        if (release.isEmpty()) {
            return bundles;
        }
        for (GithubAsset asset : release.orElseThrow().assets()) {
            String assetName = asset.name() == null ? "" : asset.name();
            Matcher matcher = PLUGIN_ASSET_PATTERN.matcher(assetName);
            if (!matcher.matches()) {
                continue;
            }
            String pluginId = matcher.group(1);
            if (EXCLUDED_ARTIFACTS.contains(pluginId)) {
                continue;
            }
            if (asset.browserDownloadUrl() != null && !asset.browserDownloadUrl().isBlank()) {
                bundles.put(pluginId, new PluginBundleSource(null, asset.browserDownloadUrl(), assetName));
            }
        }
        return bundles;
    }

    private Set<String> discoverPluginIdsForRelease(String trinoVersion)
            throws IOException, InterruptedException
    {
        Set<String> pluginIds = new TreeSet<>();
        Optional<GithubRelease> release = artifactClient.fetchGithubReleaseByTag("trinodb/trino", trinoVersion);
        if (release.isPresent()) {
            for (GithubAsset asset : release.orElseThrow().assets()) {
                String assetName = asset.name() == null ? "" : asset.name();
                Matcher matcher = PLUGIN_ASSET_PATTERN.matcher(assetName);
                if (matcher.matches() && !EXCLUDED_ARTIFACTS.contains(matcher.group(1))) {
                    pluginIds.add(matcher.group(1));
                }
            }
            if (!pluginIds.isEmpty()) {
                return pluginIds;
            }
        }
        artifactClient.fetchMavenPom("io.trino", "trino-server", trinoVersion)
                .ifPresent(xml -> pluginIds.addAll(parseServerPomPluginIds(xml)));
        artifactClient.fetchMavenPom("io.trino", "trino-server-core", trinoVersion)
                .ifPresent(xml -> pluginIds.addAll(parseServerPomPluginIds(xml)));
        return pluginIds;
    }

    private PluginDescriptor buildDescriptor(
            String pluginId,
            String trinoVersion,
            String releasedAt,
            SpiAnalyzer.BundleAnalysis analysis,
            Optional<PluginDescriptor> existing)
    {
        List<String> pluginTypes = analysis.detectedPluginTypes();
        boolean connector = pluginTypes.contains("connector");

        String name = existing.map(PluginDescriptor::name).orElseGet(() -> humanizeId(pluginId));
        String connectorName = null;
        if (connector) {
            if (analysis.connectorName() != null) {
                connectorName = analysis.connectorName();
            }
            else {
                connectorName = existing
                        .map(PluginDescriptor::connectorName)
                        .filter(existingName -> !existingName.isBlank())
                        .orElse(pluginId);
            }
        }
        String description = existing
                .map(PluginDescriptor::description)
                .filter(text -> !text.isBlank())
                .orElseGet(() -> "Built-in Trino %s plugin (%s).".formatted(String.join("/", pluginTypes), pluginId));
        String category = existing.map(PluginDescriptor::category).orElseGet(() -> inferCategory(pluginTypes));
        String status = existing.map(PluginDescriptor::status).orElse("stable");
        String docsUrl = existing
                .map(PluginDescriptor::docsUrl)
                .filter(url -> !url.isBlank())
                .orElse(connector ? "https://trino.io/docs/current/connector/%s.html".formatted(pluginId) : null);
        List<String> profiles = existing
                .map(PluginDescriptor::profiles)
                .filter(list -> !list.isEmpty())
                .orElseGet(() -> inferProfiles(pluginTypes, analysis.implementedHooks()));

        ArtifactDescriptor artifact = new ArtifactDescriptor(
                "builtin",
                null,
                null,
                null,
                null,
                trinoVersion,
                releasedAt.isBlank() ? null : releasedAt);

        Set<String> authMethods = new LinkedHashSet<>(analysis.authMethods());
        existing.ifPresent(descriptor -> authMethods.addAll(descriptor.effectiveAuthMethods()));

        VerifyConfig verifyConfig = mergeVerifyConfig(
                existing.map(PluginDescriptor::verifyConfig).orElse(null),
                connector,
                pluginTypes,
                analysis.functionNames());

        return new PluginDescriptor(
                pluginId,
                name,
                pluginTypes,
                connectorName,
                description,
                "builtin",
                category,
                status,
                "https://github.com/trinodb/trino/tree/master/plugin/trino-%s".formatted(pluginId),
                docsUrl,
                "Apache-2.0",
                ImmutableList.of("trinodb"),
                profiles,
                artifact,
                ImmutableList.copyOf(authMethods),
                existing.map(PluginDescriptor::externalTestDependency).orElse(null),
                existing.map(PluginDescriptor::declaredCapabilities).orElse(null),
                verifyConfig);
    }

    private static VerifyConfig mergeVerifyConfig(
            VerifyConfig existing,
            boolean connector,
            List<String> pluginTypes,
            List<String> discoveredFunctions)
    {
        List<String> expectedFunctions = existing != null ? existing.expectedFunctionNames() : null;
        if (!connector
                && pluginTypes.contains("functions")
                && (expectedFunctions == null || expectedFunctions.isEmpty())
                && !discoveredFunctions.isEmpty()) {
            expectedFunctions = discoveredFunctions.stream()
                    .limit(MAX_DISCOVERED_FUNCTIONS)
                    .collect(toImmutableList());
        }
        if (existing == null) {
            if (expectedFunctions == null || expectedFunctions.isEmpty()) {
                return null;
            }
            return VerifyConfig.builder().expectedFunctionNames(expectedFunctions).build();
        }
        VerifyConfig merged = VerifyConfig.builder(existing).expectedFunctionNames(expectedFunctions).build();
        return merged.isEmpty() ? null : merged;
    }

    private VerificationReport buildArtifactReport(
            String pluginId,
            String trinoVersion,
            String releasedAt,
            PluginDescriptor descriptor,
            SpiAnalyzer.BundleAnalysis analysis)
    {
        Map<String, CapabilityResult> capabilities = buildSpiCapabilities(
                descriptor.isConnector(),
                descriptor.effectiveProfiles(),
                ImmutableSet.copyOf(analysis.implementedHooks()),
                descriptor.effectiveDeclaredCapabilities());

        Provenance provenance = new Provenance(
                ObjectMappers.TOOL_VERSION,
                "index-builtin",
                null,
                null,
                "trinodb-release-artifacts");

        return VerificationReport.builder(
                        pluginId,
                        trinoVersion,
                        VerificationTier.SPI_ONLY,
                        ObjectMappers.utcDayTimestamp())
                .pluginTypes(analysis.detectedPluginTypes())
                .pluginVersion(trinoVersion)
                .pluginReleasedAt(releasedAt)
                .trinoReleasedAt(releasedAt)
                .runOutcome(analysis.compatible() ? RunOutcome.PASSED : RunOutcome.INCONCLUSIVE)
                .provenance(provenance)
                .authMethods(descriptor.effectiveAuthMethods())
                .capabilities(capabilities)
                .spiCompatibility(toSpiCompatibility(analysis))
                .build();
    }

    private Optional<PluginDescriptor> readExistingDescriptor(Path path)
            throws IOException
    {
        if (!Files.exists(path)) {
            return Optional.empty();
        }
        return Optional.of(yamlMapper.readValue(path.toFile(), PluginDescriptor.class));
    }

    private static List<String> inferProfiles(List<String> pluginTypes, List<String> hooks)
    {
        if (!pluginTypes.contains("connector")) {
            return ImmutableList.of("lifecycle");
        }
        ImmutableList.Builder<String> profiles = ImmutableList.builder();
        profiles.add("lifecycle");
        profiles.add("readonly");
        Set<String> hookSet = ImmutableSet.copyOf(hooks);
        if (hookSet.contains("applyLimit") || hookSet.contains("applyTopN")
                || hookSet.contains("applyAggregation") || hookSet.contains("applyJoin")
                || hookSet.contains("dynamicFilter")) {
            profiles.add("relational");
        }
        if (hookSet.contains("beginInsert") || hookSet.contains("createTable")
                || hookSet.contains("beginCreateTable") || hookSet.contains("createView")) {
            profiles.add("dml-ddl");
        }
        if (hookSet.contains("getTableFunctions") || hookSet.contains("applyTableFunction")) {
            profiles.add("functions");
        }
        return profiles.build();
    }

    private static String inferCategory(List<String> pluginTypes)
    {
        if (pluginTypes.contains("connector")) {
            return "utility";
        }
        if (pluginTypes.contains("access-control") || pluginTypes.contains("group-provider") || pluginTypes.contains("authenticator")) {
            return "security";
        }
        if (pluginTypes.contains("event-listener")) {
            return "governance";
        }
        if (pluginTypes.contains("functions") || pluginTypes.contains("types") || pluginTypes.contains("language-function-engine")) {
            return "functions";
        }
        return "runtime";
    }

    private static String humanizeId(String id)
    {
        List<String> parts = Splitter.on('-').splitToList(id);
        StringBuilder builder = new StringBuilder();
        for (int index = 0; index < parts.size(); index++) {
            if (index > 0) {
                builder.append(' ');
            }
            String part = parts.get(index);
            if (!part.isEmpty()) {
                builder.append(Character.toUpperCase(part.charAt(0)))
                        .append(part.substring(1).toLowerCase(Locale.ROOT));
            }
        }
        return builder.toString();
    }

    private static String childText(Element parent, String tagName)
    {
        NodeList list = parent.getElementsByTagName(tagName);
        if (list.getLength() == 0) {
            return "";
        }
        return list.item(0).getTextContent().trim();
    }

    private record PluginBundleSource(Path localPath, String downloadUrl, String assetName) {}

    private record HookRule(String capability, Set<String> hooks, String profile) {}

    public record IndexSummary(int pluginsIndexed, int historicalReleasesIndexed) {}
}

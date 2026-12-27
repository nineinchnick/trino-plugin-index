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
package pl.net.was.trinoverify.releases;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableSet;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import pl.net.was.trinoverify.http.ArtifactClient;
import pl.net.was.trinoverify.http.ArtifactClient.GithubAsset;
import pl.net.was.trinoverify.http.ArtifactClient.GithubRelease;
import pl.net.was.trinoverify.model.ObjectMappers;
import pl.net.was.trinoverify.model.PluginDescriptor;
import pl.net.was.trinoverify.model.PluginDescriptor.ArtifactDescriptor;
import pl.net.was.trinoverify.model.ReleaseHistory;
import pl.net.was.trinoverify.model.ReleaseHistory.PluginRelease;
import pl.net.was.trinoverify.model.SpiCheckStatus;
import pl.net.was.trinoverify.model.VerificationReport.SpiVersionCheck;
import pl.net.was.trinoverify.spi.SpiAnalyzer;

import javax.xml.parsers.DocumentBuilderFactory;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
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

public final class ReleaseScanner
{
    private static final int ISO_DATE_LENGTH = 10;
    private static final int MAX_PROPERTY_RESOLUTION_DEPTH = 8;
    private static final int MIN_PREVIOUS_TRINO_VERSION = 400;
    private static final String FALLBACK_RELEASE_DATE = "1970-01-01";

    private static final Pattern PROPERTY_REFERENCE = Pattern.compile("\\$\\{([^}]+)}");
    private static final Pattern TRINO_VERSION_IN_NOTES = Pattern.compile("(?i)trino\\s+(\\d{3,4})");
    private static final Pattern NUMERIC_VERSION = Pattern.compile("\\d+(?:\\.\\d+)*");
    private static final List<String> TRINO_VERSION_PROPERTIES = ImmutableList.of(
            "dep.trino.version",
            "trino.version",
            "trino-spi.version");

    private final ArtifactClient artifactClient;
    private final SpiAnalyzer spiAnalyzer;
    private final ObjectMapper jsonMapper;
    private final ObjectMapper yamlMapper;

    public ReleaseScanner(ArtifactClient artifactClient, SpiAnalyzer spiAnalyzer)
    {
        this.artifactClient = requireNonNull(artifactClient, "artifactClient is null");
        this.spiAnalyzer = requireNonNull(spiAnalyzer, "spiAnalyzer is null");
        this.jsonMapper = ObjectMappers.jsonMapper();
        this.yamlMapper = ObjectMappers.yamlMapper();
    }

    public int scanAll(Path registryDirectory, int limit, int verifySpiLatest)
            throws IOException, InterruptedException
    {
        return scanAll(registryDirectory, limit, verifySpiLatest, false);
    }

    public int scanAll(Path registryDirectory, int limit, int verifySpiLatest, boolean updateDescriptors)
            throws IOException, InterruptedException
    {
        Path pluginsDirectory = registryDirectory.resolve("plugins");
        if (!Files.isDirectory(pluginsDirectory)) {
            return 0;
        }
        int scannedCount = 0;
        List<Path> pluginFiles;
        try (Stream<Path> directories = Files.list(pluginsDirectory)) {
            pluginFiles = directories
                    .map(directory -> directory.resolve("plugin.yaml"))
                    .filter(Files::isRegularFile)
                    .sorted()
                    .collect(toImmutableList());
        }
        for (Path descriptorPath : pluginFiles) {
            PluginDescriptor descriptor = yamlMapper.readValue(descriptorPath.toFile(), PluginDescriptor.class);
            if (!descriptor.isThirdParty()) {
                continue;
            }
            ArtifactDescriptor artifact = descriptor.artifact();
            if (artifact == null || artifact.repo() == null || artifact.repo().isBlank()) {
                continue;
            }
            String pluginId = ObjectMappers.validatePluginId(descriptor.id());
            ReleaseHistory history = scanPlugin(pluginId, artifact.repo(), artifact, limit, verifySpiLatest);
            Path outputPath = ObjectMappers.resolveSafeChild(registryDirectory, "reports", pluginId, "releases.json");
            ObjectMappers.writeStringAtomically(outputPath, jsonMapper.writeValueAsString(history));
            if (updateDescriptors) {
                maybeUpdateDescriptorArtifact(descriptorPath, artifact, history);
            }
            scannedCount++;
        }
        return scannedCount;
    }

    public static Optional<String> updateArtifactYamlBlock(String yamlContent, ArtifactDescriptor current, PluginRelease latest)
    {
        if (latest == null || latest.version() == null || latest.version().isBlank()) {
            return Optional.empty();
        }
        if (latest.downloadUrl() == null || latest.downloadUrl().isBlank()
                || latest.assetName() == null || latest.assetName().isBlank()) {
            return Optional.empty();
        }
        String currentTag = current.tag() == null ? "" : current.tag();
        if (latest.version().equals(currentTag)) {
            return Optional.empty();
        }
        if (!currentTag.isBlank() && ObjectMappers.versionComparator().compare(latest.version(), currentTag) <= 0) {
            return Optional.empty();
        }

        List<String> lines = new ArrayList<>(yamlContent.lines().toList());
        int artifactStart = -1;
        for (int index = 0; index < lines.size(); index++) {
            if (lines.get(index).trim().equals("artifact:")) {
                artifactStart = index;
                break;
            }
        }
        if (artifactStart < 0) {
            return Optional.empty();
        }

        int artifactEnd = lines.size();
        for (int index = artifactStart + 1; index < lines.size(); index++) {
            String line = lines.get(index);
            if (!line.isBlank() && !Character.isWhitespace(line.charAt(0))) {
                artifactEnd = index;
                break;
            }
        }

        String fieldIndent = "  ";
        for (int index = artifactStart + 1; index < artifactEnd; index++) {
            String line = lines.get(index);
            if (!line.isBlank()) {
                int indentLen = 0;
                while (indentLen < line.length() && line.charAt(indentLen) == ' ') {
                    indentLen++;
                }
                if (indentLen > 0) {
                    fieldIndent = " ".repeat(indentLen);
                }
                break;
            }
        }

        Map<String, String> updates = new LinkedHashMap<>();
        updates.put("tag", latest.version());
        updates.put("asset", latest.assetName());
        updates.put("url", latest.downloadUrl());
        if (latest.targetTrinoVersion() != null && !latest.targetTrinoVersion().isBlank()) {
            updates.put("target_trino_version", "\"%s\"".formatted(latest.targetTrinoVersion()));
        }
        if (latest.releasedAt() != null && !latest.releasedAt().isBlank()) {
            updates.put("released_at", "\"%s\"".formatted(latest.releasedAt()));
        }

        Set<String> applied = new TreeSet<>();
        for (int index = artifactStart + 1; index < artifactEnd; index++) {
            String trimmed = lines.get(index).trim();
            int colon = trimmed.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String key = trimmed.substring(0, colon).trim();
            if (updates.containsKey(key)) {
                lines.set(index, "%s%s: %s".formatted(fieldIndent, key, updates.get(key)));
                applied.add(key);
            }
        }
        int insertAt = artifactEnd;
        for (Map.Entry<String, String> entry : updates.entrySet()) {
            if (!applied.contains(entry.getKey())) {
                lines.add(insertAt++, "%s%s: %s".formatted(fieldIndent, entry.getKey(), entry.getValue()));
            }
        }
        return Optional.of(String.join("\n", lines) + "\n");
    }

    private void maybeUpdateDescriptorArtifact(Path descriptorPath, ArtifactDescriptor current, ReleaseHistory history)
            throws IOException
    {
        Optional<PluginRelease> latestStable = history.releases().stream()
                .filter(release -> !Boolean.TRUE.equals(release.prerelease()))
                .filter(release -> release.downloadUrl() != null && !release.downloadUrl().isBlank())
                .filter(release -> release.assetName() != null && !release.assetName().isBlank())
                .findFirst();
        if (latestStable.isEmpty()) {
            return;
        }
        String original = Files.readString(descriptorPath, UTF_8);
        Optional<String> updated = updateArtifactYamlBlock(original, current, latestStable.orElseThrow());
        if (updated.isPresent()) {
            ObjectMappers.writeStringAtomically(descriptorPath, updated.orElseThrow());
        }
    }

    public ReleaseHistory scanPlugin(
            String pluginId,
            String repository,
            ArtifactDescriptor artifactConfig,
            int limit,
            int verifySpiLatest)
            throws IOException, InterruptedException
    {
        String assetPrefix = deriveAssetPrefix(pluginId, artifactConfig != null ? artifactConfig.asset() : null);
        List<GithubRelease> githubReleases = artifactClient.fetchGithubReleases(repository, limit);
        ImmutableList.Builder<PluginRelease> releases = ImmutableList.builder();

        for (int index = 0; index < githubReleases.size(); index++) {
            GithubRelease release = githubReleases.get(index);
            String tag = release.tagName() == null ? "" : release.tagName();
            String publishedAt = release.publishedAt() == null ? "" : release.publishedAt();
            String releasedAt = publishedAt.length() >= ISO_DATE_LENGTH
                    ? publishedAt.substring(0, ISO_DATE_LENGTH)
                    : FALLBACK_RELEASE_DATE;

            Optional<AssetInfo> matchedAsset = matchReleaseAsset(release.assets(), assetPrefix);
            Optional<String> pomTarget = fetchTargetTrinoVersionFromPom(repository, tag);
            String targetTrinoVersion = pomTarget.orElseGet(() -> extractTrinoVersionFromNotes(release.body()).orElse(""));

            Map<String, String> trinoCompatibility = new TreeMap<>(ObjectMappers.versionComparator());
            if (!targetTrinoVersion.isBlank()) {
                trinoCompatibility.put(targetTrinoVersion, "declared");
            }

            List<String> compatibleVersions = new ArrayList<>();
            List<String> incompatibleVersions = new ArrayList<>();
            boolean spiVerified = false;
            boolean strictSpiVersionMatch = false;
            String verificationError = null;
            boolean attemptedSpiCheck = false;

            if (index < verifySpiLatest && matchedAsset.isPresent() && !targetTrinoVersion.isBlank()) {
                attemptedSpiCheck = true;
                Set<String> candidateVersions = buildCandidateTrinoVersions(targetTrinoVersion);
                try {
                    Path bundle = artifactClient.fetchArtifact(matchedAsset.orElseThrow().url(), matchedAsset.orElseThrow().name());
                    SpiAnalyzer.BundleAnalysis analysis = spiAnalyzer.analyzeBundle(
                            bundle,
                            ImmutableList.copyOf(candidateVersions),
                            pluginId);
                    strictSpiVersionMatch = analysis.strictSpiVersionMatch();
                    boolean allDefinitive = !analysis.checkedVersions().isEmpty()
                            && analysis.checkedVersions().stream().noneMatch(check -> check.status() == SpiCheckStatus.INCONCLUSIVE);
                    spiVerified = allDefinitive;
                    for (SpiVersionCheck check : analysis.checkedVersions()) {
                        switch (check.status()) {
                            case COMPATIBLE -> {
                                compatibleVersions.add(check.trinoVersion());
                                trinoCompatibility.put(check.trinoVersion(), "verified");
                            }
                            case STRICT_VERSION_MISMATCH -> {
                                incompatibleVersions.add(check.trinoVersion());
                                trinoCompatibility.put(check.trinoVersion(), "strict_version_mismatch");
                            }
                            case INCOMPATIBLE -> {
                                incompatibleVersions.add(check.trinoVersion());
                                trinoCompatibility.put(check.trinoVersion(), "incompatible");
                            }
                            case INCONCLUSIVE -> trinoCompatibility.put(check.trinoVersion(), "inconclusive");
                        }
                    }
                }
                catch (IOException | RuntimeException exception) {
                    verificationError = exception.getMessage();
                    for (String candidate : candidateVersions) {
                        trinoCompatibility.put(candidate, "unavailable");
                    }
                }
            }
            if (!attemptedSpiCheck && !targetTrinoVersion.isBlank()) {
                compatibleVersions.add(targetTrinoVersion);
            }

            releases.add(new PluginRelease(
                    tag,
                    releasedAt,
                    release.prerelease() ? Boolean.TRUE : null,
                    matchedAsset.map(AssetInfo::url).orElse(null),
                    matchedAsset.map(AssetInfo::name).orElse(null),
                    targetTrinoVersion.isBlank() ? null : targetTrinoVersion,
                    compatibleVersions,
                    incompatibleVersions,
                    trinoCompatibility,
                    spiVerified,
                    strictSpiVersionMatch ? Boolean.TRUE : null,
                    verificationError));
        }

        return new ReleaseHistory(
                ObjectMappers.SCHEMA_VERSION,
                pluginId,
                DateTimeFormatter.ISO_INSTANT.format(Instant.now().atOffset(ZoneOffset.UTC)),
                releases.build());
    }

    public static Optional<String> parseTrinoVersionFromPom(String pomXml)
    {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            Document document = factory.newDocumentBuilder()
                    .parse(new ByteArrayInputStream(pomXml.getBytes(UTF_8)));

            Map<String, String> properties = new HashMap<>();
            NodeList propertiesNodes = document.getElementsByTagName("properties");
            for (int index = 0; index < propertiesNodes.getLength(); index++) {
                NodeList children = propertiesNodes.item(index).getChildNodes();
                for (int childIndex = 0; childIndex < children.getLength(); childIndex++) {
                    Node child = children.item(childIndex);
                    if (child.getNodeType() == Node.ELEMENT_NODE) {
                        properties.put(child.getNodeName(), child.getTextContent().trim());
                    }
                }
            }

            NodeList parents = document.getElementsByTagName("parent");
            for (int index = 0; index < parents.getLength(); index++) {
                Element parent = (Element) parents.item(index);
                if ("io.trino".equals(childText(parent, "groupId"))) {
                    String resolved = resolveProperties(childText(parent, "version"), properties);
                    if (NUMERIC_VERSION.matcher(resolved).matches()) {
                        return Optional.of(resolved);
                    }
                }
            }

            NodeList dependencies = document.getElementsByTagName("dependency");
            for (int index = 0; index < dependencies.getLength(); index++) {
                Element dependency = (Element) dependencies.item(index);
                String artifactId = childText(dependency, "artifactId");
                if ("trino-spi".equals(artifactId) || "trino-plugin-toolkit".equals(artifactId)) {
                    String resolved = resolveProperties(childText(dependency, "version"), properties);
                    if (NUMERIC_VERSION.matcher(resolved).matches()) {
                        return Optional.of(resolved);
                    }
                }
            }

            for (String key : TRINO_VERSION_PROPERTIES) {
                if (properties.containsKey(key)) {
                    String resolved = resolveProperties(properties.get(key), properties);
                    if (NUMERIC_VERSION.matcher(resolved).matches()) {
                        return Optional.of(resolved);
                    }
                }
            }
            return Optional.empty();
        }
        catch (Exception ignored) {
            return Optional.empty();
        }
    }

    private Optional<String> fetchTargetTrinoVersionFromPom(String repository, String tag)
            throws IOException, InterruptedException
    {
        String rawUrl = "https://raw.githubusercontent.com/%s/%s/pom.xml".formatted(repository, tag);
        Optional<String> pom = artifactClient.fetchTextOptional(rawUrl, true);
        if (pom.isEmpty()) {
            return Optional.empty();
        }
        return parseTrinoVersionFromPom(pom.orElseThrow());
    }

    private static String resolveProperties(String value, Map<String, String> properties)
    {
        if (value == null) {
            return "";
        }
        String current = value.trim();
        for (int depth = 0; depth < MAX_PROPERTY_RESOLUTION_DEPTH; depth++) {
            Matcher matcher = PROPERTY_REFERENCE.matcher(current);
            if (!matcher.find()) {
                break;
            }
            StringBuilder builder = new StringBuilder();
            matcher.reset();
            boolean changed = false;
            while (matcher.find()) {
                String replacement = properties.get(matcher.group(1));
                if (replacement != null) {
                    matcher.appendReplacement(builder, Matcher.quoteReplacement(replacement));
                    changed = true;
                }
                else {
                    matcher.appendReplacement(builder, Matcher.quoteReplacement(matcher.group(0)));
                }
            }
            matcher.appendTail(builder);
            current = builder.toString();
            if (!changed) {
                break;
            }
        }
        return current;
    }

    private static Optional<String> extractTrinoVersionFromNotes(String releaseBody)
    {
        if (releaseBody == null || releaseBody.isBlank()) {
            return Optional.empty();
        }
        Matcher matcher = TRINO_VERSION_IN_NOTES.matcher(releaseBody);
        if (!matcher.find()) {
            return Optional.empty();
        }
        return Optional.of(matcher.group(1));
    }

    private static String deriveAssetPrefix(String pluginId, String configuredAsset)
    {
        if (configuredAsset != null && !configuredAsset.isBlank()) {
            String stripped = configuredAsset.replaceFirst("-[0-9].*\\.(zip|jar)$", "-");
            if (!stripped.equals(configuredAsset)) {
                return stripped;
            }
        }
        return pluginId + "-";
    }

    private static Optional<AssetInfo> matchReleaseAsset(List<GithubAsset> assets, String prefix)
    {
        for (GithubAsset asset : assets) {
            String name = asset.name() == null ? "" : asset.name();
            String url = asset.browserDownloadUrl() == null ? "" : asset.browserDownloadUrl();
            if (name.startsWith(prefix) && name.endsWith(".zip") && !url.isBlank()) {
                return Optional.of(new AssetInfo(name, url));
            }
        }
        for (GithubAsset asset : assets) {
            String name = asset.name() == null ? "" : asset.name();
            String url = asset.browserDownloadUrl() == null ? "" : asset.browserDownloadUrl();
            if (name.startsWith(prefix)
                    && name.endsWith(".jar")
                    && !name.endsWith("-sources.jar")
                    && !name.endsWith("-javadoc.jar")
                    && !name.endsWith("-tests.jar")
                    && !name.endsWith("-cli.jar")
                    && !url.isBlank()) {
                return Optional.of(new AssetInfo(name, url));
            }
        }
        return Optional.empty();
    }

    private static Set<String> buildCandidateTrinoVersions(String targetTrinoVersion)
    {
        Set<String> versions = new TreeSet<>(ObjectMappers.versionComparator());
        versions.add(targetTrinoVersion);
        try {
            int versionNumber = Integer.parseInt(targetTrinoVersion);
            if (versionNumber > MIN_PREVIOUS_TRINO_VERSION) {
                versions.add(Integer.toString(versionNumber - 1));
            }
        }
        catch (NumberFormatException ignored) {
            // Non-numeric Trino version
        }
        return ImmutableSet.copyOf(versions);
    }

    private static String childText(Element parent, String tagName)
    {
        NodeList list = parent.getElementsByTagName(tagName);
        if (list.getLength() == 0) {
            return "";
        }
        return list.item(0).getTextContent().trim();
    }

    private record AssetInfo(String name, String url) {}
}

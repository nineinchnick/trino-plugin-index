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
package pl.net.was.trinoverify.http;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import pl.net.was.trinoverify.model.ObjectMappers;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.nio.file.StandardCopyOption.ATOMIC_MOVE;
import static java.nio.file.StandardCopyOption.REPLACE_EXISTING;
import static java.util.Objects.requireNonNull;

public final class ArtifactClient
        implements AutoCloseable
{
    private static final String USER_AGENT = ObjectMappers.TOOL_VERSION;
    private static final String MAVEN_CENTRAL = "https://repo1.maven.org/maven2";
    private static final String GITHUB_API = "https://api.github.com";

    private static final Set<String> GITHUB_AUTH_HOSTS = ImmutableSet.of(
            "api.github.com",
            "raw.githubusercontent.com");

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(30);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(45);
    private static final Duration DOWNLOAD_TIMEOUT = Duration.ofSeconds(120);

    private static final int HTTP_OK_MIN = 200;
    private static final int HTTP_OK_MAX = 299;
    private static final int HTTP_REDIRECT_MIN = 300;
    private static final int HTTP_REDIRECT_MAX = 399;
    private static final int HTTP_NOT_FOUND = 404;
    private static final int MAX_REDIRECTS = 5;

    private static final int GITHUB_MIN_PAGE_SIZE = 30;
    private static final int GITHUB_MAX_PAGE_SIZE = 100;
    private static final int ISO_DATE_LENGTH = 10;
    private static final int SHA256_PREFIX_LENGTH = 16;

    private static final Pattern NEXT_LINK_PATTERN = Pattern.compile("<([^>]+)>;\\s*rel=\"next\"");
    private static final Pattern MAVEN_VERSION_PATTERN = Pattern.compile("<version>([^<]+)</version>");

    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;
    private final Path cacheDirectory;
    private final String githubToken;
    private Map<String, String> trinoReleaseDatesCache;

    public ArtifactClient(Path cacheDirectory)
    {
        this.httpClient = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(CONNECT_TIMEOUT)
                .build();
        this.objectMapper = ObjectMappers.jsonMapper();
        this.cacheDirectory = requireNonNull(cacheDirectory, "cacheDirectory is null");
        String token = System.getenv("GITHUB_TOKEN");
        if (token == null || token.isBlank()) {
            token = System.getenv("GH_TOKEN");
        }
        this.githubToken = (token == null || token.isBlank()) ? null : token.trim();
    }

    public static Path defaultCacheDirectory()
    {
        String environmentCache = System.getenv("TRINO_VERIFY_CACHE");
        if (environmentCache != null && !environmentCache.isBlank()) {
            return Path.of(environmentCache);
        }
        return Path.of(System.getProperty("user.home"), ".cache", "trino-verify");
    }

    public static boolean isApprovedGithubAuthUri(URI uri)
    {
        if (uri == null || !"https".equalsIgnoreCase(uri.getScheme())) {
            return false;
        }
        String host = uri.getHost();
        if (host == null) {
            return false;
        }
        return GITHUB_AUTH_HOSTS.contains(host.toLowerCase(Locale.ROOT));
    }

    public Path fetchSpiJar(String trinoVersion)
            throws IOException, InterruptedException
    {
        String validatedVersion = ObjectMappers.validateVersionSegment(trinoVersion);
        Path target = ObjectMappers.resolveSafeChild(cacheDirectory, "spi", "trino-spi-%s.jar".formatted(validatedVersion));
        if (Files.isRegularFile(target)) {
            return target;
        }
        String url = "%s/io/trino/trino-spi/%s/trino-spi-%s.jar".formatted(MAVEN_CENTRAL, validatedVersion, validatedVersion);
        return downloadAtomically(url, target);
    }

    public Path fetchArtifact(String url, String filenameHint)
            throws IOException, InterruptedException
    {
        URI parsedUri = parseHttpUri(url);
        String effectiveFilename = (filenameHint == null || filenameHint.isBlank()) ? "artifact.zip" : filenameHint;
        String safeName = Path.of(effectiveFilename).getFileName().toString();
        String cacheKey = "%s-%s".formatted(sha256Prefix(parsedUri.toString()), safeName);
        Path target = ObjectMappers.resolveSafeChild(cacheDirectory, "artifacts", cacheKey);
        if (Files.isRegularFile(target)) {
            return target;
        }
        return downloadAtomically(parsedUri.toString(), target);
    }

    public Optional<String> fetchTextOptional(String url, boolean allowGithubAuth)
            throws IOException, InterruptedException
    {
        HttpResponse<String> response = sendWithSafeRedirects(
                parseHttpUri(url),
                REQUEST_TIMEOUT,
                allowGithubAuth,
                HttpResponse.BodyHandlers.ofString(UTF_8));
        if (response.statusCode() == HTTP_NOT_FOUND) {
            return Optional.empty();
        }
        if (response.statusCode() < HTTP_OK_MIN || response.statusCode() > HTTP_OK_MAX) {
            throw new IOException("HTTP %d fetching %s".formatted(response.statusCode(), url));
        }
        return Optional.of(response.body());
    }

    public List<GithubRelease> fetchGithubReleases(String repository, int limit)
            throws IOException, InterruptedException
    {
        ImmutableList.Builder<GithubRelease> releases = ImmutableList.builder();
        int collected = 0;
        int perPage = Math.min(GITHUB_MAX_PAGE_SIZE, Math.max(limit, GITHUB_MIN_PAGE_SIZE));
        URI nextUri = URI.create("%s/repos/%s/releases?per_page=%d".formatted(GITHUB_API, repository, perPage));

        while (nextUri != null && collected < limit) {
            if (!isApprovedGithubAuthUri(nextUri)) {
                throw new IOException("Refusing to paginate to untrusted GitHub API URI: %s".formatted(nextUri));
            }
            HttpResponse<String> response = sendWithSafeRedirects(
                    nextUri,
                    REQUEST_TIMEOUT,
                    true,
                    HttpResponse.BodyHandlers.ofString(UTF_8));
            if (response.statusCode() == HTTP_NOT_FOUND) {
                break;
            }
            if (response.statusCode() < HTTP_OK_MIN || response.statusCode() > HTTP_OK_MAX) {
                throw new IOException("GitHub API error HTTP %d for %s".formatted(response.statusCode(), nextUri));
            }
            List<GithubRelease> page = objectMapper.readValue(response.body(), new TypeReference<>() {});
            if (page.isEmpty()) {
                break;
            }
            for (GithubRelease release : page) {
                if (release.draft()) {
                    continue;
                }
                releases.add(release);
                collected++;
                if (collected >= limit) {
                    break;
                }
            }
            String nextLink = extractNextLink(response.headers().firstValue("Link").orElse(null));
            nextUri = nextLink == null ? null : parseHttpUri(nextLink);
        }
        return releases.build();
    }

    public Optional<GithubRelease> fetchGithubReleaseByTag(String repository, String tag)
            throws IOException, InterruptedException
    {
        String url = "%s/repos/%s/releases/tags/%s".formatted(GITHUB_API, repository, tag);
        Optional<String> body = fetchTextOptional(url, true);
        if (body.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(objectMapper.readValue(body.orElseThrow(), GithubRelease.class));
    }

    public Map<String, String> fetchTrinoReleaseDates()
            throws InterruptedException
    {
        if (trinoReleaseDatesCache != null) {
            return trinoReleaseDatesCache;
        }
        Map<String, String> dates = new LinkedHashMap<>();
        Path diskCache = cacheDirectory.resolve("trino-release-dates.json");
        try {
            if (Files.isRegularFile(diskCache)) {
                Map<String, String> cached = objectMapper.readValue(diskCache.toFile(), new TypeReference<>() {});
                dates.putAll(cached);
            }
            List<GithubRelease> releases = fetchGithubReleases("trinodb/trino", GITHUB_MAX_PAGE_SIZE);
            for (GithubRelease release : releases) {
                String tag = release.tagName();
                String publishedAt = release.publishedAt();
                if (tag != null && !tag.isBlank() && publishedAt != null && publishedAt.length() >= ISO_DATE_LENGTH) {
                    dates.put(tag, publishedAt.substring(0, ISO_DATE_LENGTH));
                }
            }
            if (!dates.isEmpty()) {
                ObjectMappers.writeStringAtomically(diskCache, objectMapper.writeValueAsString(dates));
            }
        }
        catch (IOException ignored) {
            // Fall back to cached or empty dates when offline
        }
        trinoReleaseDatesCache = ImmutableMap.copyOf(dates);
        return trinoReleaseDatesCache;
    }

    public Optional<String> fetchMavenPom(String groupId, String artifactId, String version)
            throws IOException, InterruptedException
    {
        String groupPath = groupId.replace('.', '/');
        String url = "%s/%s/%s/%s/%s-%s.pom".formatted(MAVEN_CENTRAL, groupPath, artifactId, version, artifactId, version);
        return fetchTextOptional(url, false);
    }

    public List<String> fetchMavenVersions(String groupId, String artifactId)
            throws IOException, InterruptedException
    {
        String groupPath = groupId.replace('.', '/');
        String url = "%s/%s/%s/maven-metadata.xml".formatted(MAVEN_CENTRAL, groupPath, artifactId);
        Optional<String> metadataXml = fetchTextOptional(url, false);
        if (metadataXml.isEmpty()) {
            return ImmutableList.of();
        }
        Matcher matcher = MAVEN_VERSION_PATTERN.matcher(metadataXml.orElseThrow());
        ImmutableList.Builder<String> versions = ImmutableList.builder();
        while (matcher.find()) {
            versions.add(matcher.group(1).trim());
        }
        return versions.build();
    }

    @Override
    public void close()
    {
        httpClient.close();
    }

    private Path downloadAtomically(String url, Path target)
            throws IOException, InterruptedException
    {
        Files.createDirectories(target.getParent());
        // Public release assets and Maven artifacts never receive GitHub API credentials
        HttpResponse<InputStream> response = sendWithSafeRedirects(
                parseHttpUri(url),
                DOWNLOAD_TIMEOUT,
                false,
                HttpResponse.BodyHandlers.ofInputStream());
        if (response.statusCode() < HTTP_OK_MIN || response.statusCode() > HTTP_OK_MAX) {
            try (InputStream ignored = response.body()) {
                throw new IOException("HTTP %d downloading %s".formatted(response.statusCode(), url));
            }
        }
        Path temporaryFile = target.resolveSibling("%s.%s.tmp".formatted(target.getFileName(), UUID.randomUUID()));
        try (InputStream input = response.body()) {
            Files.copy(input, temporaryFile, REPLACE_EXISTING);
            Files.move(temporaryFile, target, ATOMIC_MOVE, REPLACE_EXISTING);
        }
        catch (IOException exception) {
            Files.deleteIfExists(temporaryFile);
            throw exception;
        }
        return target;
    }

    private <T> HttpResponse<T> sendWithSafeRedirects(
            URI initialUri,
            Duration timeout,
            boolean allowGithubAuth,
            HttpResponse.BodyHandler<T> bodyHandler)
            throws IOException, InterruptedException
    {
        URI currentUri = initialUri;
        for (int redirectCount = 0; redirectCount <= MAX_REDIRECTS; redirectCount++) {
            HttpRequest.Builder request = HttpRequest.newBuilder(currentUri)
                    .timeout(timeout)
                    .header("User-Agent", USER_AGENT)
                    .GET();
            if (allowGithubAuth && githubToken != null && isApprovedGithubAuthUri(currentUri)) {
                request.header("Authorization", "Bearer " + githubToken);
            }
            if (currentUri.getHost() != null && currentUri.getHost().equalsIgnoreCase("api.github.com")) {
                request.header("Accept", "application/vnd.github+json");
            }
            HttpResponse<T> response = httpClient.send(request.build(), bodyHandler);
            int status = response.statusCode();
            if (status >= HTTP_REDIRECT_MIN && status <= HTTP_REDIRECT_MAX) {
                Optional<String> location = response.headers().firstValue("Location");
                if (response.body() instanceof InputStream stream) {
                    stream.close();
                }
                if (location.isEmpty()) {
                    return response;
                }
                currentUri = parseHttpUri(currentUri.resolve(location.orElseThrow()).toString());
                continue;
            }
            return response;
        }
        throw new IOException("Too many redirects fetching %s".formatted(initialUri));
    }

    private static URI parseHttpUri(String url)
            throws IOException
    {
        try {
            URI uri = URI.create(url);
            String scheme = uri.getScheme();
            if (!"https".equalsIgnoreCase(scheme) && !"http".equalsIgnoreCase(scheme)) {
                throw new IOException("Unsupported URI scheme: %s".formatted(url));
            }
            if (uri.getHost() == null || uri.getHost().isBlank()) {
                throw new IOException("Missing URI host: %s".formatted(url));
            }
            return uri;
        }
        catch (IllegalArgumentException exception) {
            throw new IOException("Invalid URI: %s".formatted(url), exception);
        }
    }

    private static String extractNextLink(String linkHeader)
    {
        if (linkHeader == null || linkHeader.isBlank()) {
            return null;
        }
        Matcher matcher = NEXT_LINK_PATTERN.matcher(linkHeader);
        if (!matcher.find()) {
            return null;
        }
        return matcher.group(1);
    }

    private static String sha256Prefix(String value)
    {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(UTF_8));
            return HexFormat.of().formatHex(digest).substring(0, SHA256_PREFIX_LENGTH);
        }
        catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(exception);
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record GithubAsset(
            @JsonProperty("name") String name,
            @JsonProperty("browser_download_url") String browserDownloadUrl) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record GithubRelease(
            @JsonProperty("tag_name") String tagName,
            @JsonProperty("published_at") String publishedAt,
            @JsonProperty("body") String body,
            @JsonProperty("draft") boolean draft,
            @JsonProperty("prerelease") boolean prerelease,
            @JsonProperty("assets") List<GithubAsset> assets)
    {
        public GithubRelease
        {
            assets = assets == null ? ImmutableList.of() : ImmutableList.copyOf(assets);
        }
    }
}

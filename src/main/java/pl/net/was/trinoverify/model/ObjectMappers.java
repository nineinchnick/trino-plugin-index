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
package pl.net.was.trinoverify.model;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.core.util.DefaultIndenter;
import com.fasterxml.jackson.core.util.DefaultPrettyPrinter;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.dataformat.toml.TomlMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.fasterxml.jackson.dataformat.yaml.YAMLGenerator;
import com.fasterxml.jackson.datatype.guava.GuavaModule;
import com.fasterxml.jackson.datatype.jdk8.Jdk8Module;
import com.google.common.collect.ImmutableList;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.nio.file.StandardCopyOption.ATOMIC_MOVE;
import static java.nio.file.StandardCopyOption.REPLACE_EXISTING;

public final class ObjectMappers
{
    public static final String SCHEMA_VERSION = "1.0";
    public static final String TOOL_VERSION = "trino-verify/" + loadBuildVersion();

    public static final List<String> CANONICAL_CAPABILITY_KEYS = ImmutableList.of(
            "read",
            "filter_pushdown",
            "projection_pushdown",
            "limit_pushdown",
            "aggregation_pushdown",
            "join_pushdown",
            "dml_write",
            "ddl",
            "views_mv",
            "complex_types",
            "table_functions",
            "table_statistics",
            "dynamic_filtering",
            "transactions",
            "time_travel",
            "fte");

    private static final long DURATION_SECOND_THRESHOLD_MS = 1_000L;
    private static final long DURATION_FIVE_SECOND_THRESHOLD_MS = 10_000L;
    private static final double DURATION_SECOND_BUCKET_MS = 1_000.0;
    private static final double DURATION_FIVE_SECOND_BUCKET_MS = 5_000.0;
    private static final Pattern VERSION_TOKEN = Pattern.compile("(\\d+)|([^\\d.-]+)");
    private static final Pattern SAFE_PLUGIN_ID = Pattern.compile("^[a-z0-9][a-z0-9-]*$");
    private static final Pattern SAFE_VERSION_SEGMENT = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._-]*$");
    private static final Pattern TRINO_QUERY_ID = Pattern.compile("\\s*\\(#[0-9]{8}_[0-9]{6}_[0-9]{5}_[a-z0-9]+\\)", Pattern.CASE_INSENSITIVE);

    private ObjectMappers() {}

    public static ObjectMapper jsonMapper()
    {
        DefaultIndenter indenter = new DefaultIndenter("  ", "\n");
        DefaultPrettyPrinter prettyPrinter = new DefaultPrettyPrinter();
        prettyPrinter.indentArraysWith(indenter);
        prettyPrinter.indentObjectsWith(indenter);
        return new ObjectMapper()
                .registerModule(new GuavaModule())
                .registerModule(new Jdk8Module())
                .enable(SerializationFeature.INDENT_OUTPUT)
                .enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS)
                .setDefaultPrettyPrinter(prettyPrinter)
                .setDefaultPropertyInclusion(JsonInclude.Include.NON_NULL);
    }

    public static ObjectMapper yamlMapper()
    {
        YAMLFactory factory = YAMLFactory.builder()
                .disable(YAMLGenerator.Feature.WRITE_DOC_START_MARKER)
                .enable(YAMLGenerator.Feature.MINIMIZE_QUOTES)
                .enable(YAMLGenerator.Feature.ALWAYS_QUOTE_NUMBERS_AS_STRINGS)
                .build();
        return new ObjectMapper(factory)
                .registerModule(new GuavaModule())
                .registerModule(new Jdk8Module())
                .setDefaultPropertyInclusion(JsonInclude.Include.NON_NULL);
    }

    public static TomlMapper tomlMapper()
    {
        TomlMapper mapper = new TomlMapper();
        mapper.registerModule(new GuavaModule());
        mapper.registerModule(new Jdk8Module());
        return mapper;
    }

    public static String validatePluginId(String pluginId)
    {
        if (pluginId == null || !SAFE_PLUGIN_ID.matcher(pluginId).matches()) {
            throw new IllegalArgumentException("Invalid plugin id: %s".formatted(pluginId));
        }
        return pluginId;
    }

    public static String validateVersionSegment(String version)
    {
        if (version == null || !SAFE_VERSION_SEGMENT.matcher(version).matches() || version.contains("..")) {
            throw new IllegalArgumentException("Invalid version path segment: %s".formatted(version));
        }
        return version;
    }

    public static Path resolveSafeChild(Path baseDirectory, String... segments)
            throws IOException
    {
        Path normalizedBase = baseDirectory.toAbsolutePath().normalize();
        Path current = normalizedBase;
        for (String segment : segments) {
            if (segment == null || segment.isBlank() || segment.contains("/") || segment.contains("\\") || segment.equals("..")) {
                throw new IllegalArgumentException("Unsafe path segment: %s".formatted(segment));
            }
            current = current.resolve(segment).normalize();
            if (!current.startsWith(normalizedBase)) {
                throw new IOException("Resolved path escapes base directory: %s".formatted(current));
            }
            if (Files.exists(current) && Files.isSymbolicLink(current)) {
                throw new IOException("Refusing to traverse symbolic link: %s".formatted(current));
            }
        }
        return current;
    }

    public static void writeStringAtomically(Path target, String content)
            throws IOException
    {
        Path normalizedTarget = target.toAbsolutePath().normalize();
        if (Files.exists(normalizedTarget) && Files.isSymbolicLink(normalizedTarget)) {
            throw new IOException("Refusing to overwrite symbolic link: %s".formatted(normalizedTarget));
        }
        Path parent = normalizedTarget.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        String withNewline = content.endsWith("\n") ? content : content + "\n";
        Path temporaryFile = normalizedTarget.resolveSibling("%s.%s.tmp".formatted(normalizedTarget.getFileName(), UUID.randomUUID()));
        try {
            Files.writeString(temporaryFile, withNewline, UTF_8);
            Files.move(temporaryFile, normalizedTarget, ATOMIC_MOVE, REPLACE_EXISTING);
        }
        catch (IOException exception) {
            Files.deleteIfExists(temporaryFile);
            throw exception;
        }
    }

    public static boolean writeJsonIfSemanticallyChanged(
            Path target,
            ObjectMapper mapper,
            String newJson,
            Set<String> ignoredTopLevelFields)
            throws IOException
    {
        Path normalizedTarget = target.toAbsolutePath().normalize();
        if (Files.exists(normalizedTarget) && !Files.isSymbolicLink(normalizedTarget)) {
            try {
                JsonNode existingTree = mapper.readTree(Files.readString(normalizedTarget, UTF_8));
                JsonNode newTree = mapper.readTree(newJson);
                if (existingTree instanceof ObjectNode existingObject && newTree instanceof ObjectNode newObject) {
                    for (String field : ignoredTopLevelFields) {
                        existingObject.remove(field);
                        newObject.remove(field);
                    }
                    if (existingObject.equals(newObject)) {
                        return false;
                    }
                }
            }
            catch (IOException ignored) {
                // Fall through and rewrite malformed or unreadable existing files
            }
        }
        writeStringAtomically(normalizedTarget, newJson);
        return true;
    }

    public static String utcDayTimestamp()
    {
        return roundTimestampToUtcDay(Instant.now());
    }

    public static String roundTimestampToUtcDay(Instant instant)
    {
        return DateTimeFormatter.ISO_INSTANT.format(instant.truncatedTo(ChronoUnit.DAYS));
    }

    public static long roundDurationMs(long durationMs)
    {
        if (durationMs < DURATION_SECOND_THRESHOLD_MS) {
            return 0L;
        }
        if (durationMs < DURATION_FIVE_SECOND_THRESHOLD_MS) {
            return Math.round(durationMs / DURATION_SECOND_BUCKET_MS) * DURATION_SECOND_THRESHOLD_MS;
        }
        return Math.round(durationMs / DURATION_FIVE_SECOND_BUCKET_MS) * 5_000L;
    }

    public static String stripTrinoQueryIds(String text)
    {
        if (text == null || text.isEmpty()) {
            return text;
        }
        return TRINO_QUERY_ID.matcher(text).replaceAll("");
    }

    public static int compareVersions(String left, String right)
    {
        return VersionKey.parse(left).compareTo(VersionKey.parse(right));
    }

    public static Comparator<String> versionComparator()
    {
        return ObjectMappers::compareVersions;
    }

    private static String loadBuildVersion()
    {
        try (InputStream stream = ObjectMappers.class.getResourceAsStream("/trino-verify.properties")) {
            if (stream != null) {
                Properties properties = new Properties();
                properties.load(stream);
                String version = properties.getProperty("version", "").trim();
                if (!version.isBlank() && !version.contains("${")) {
                    return version;
                }
            }
        }
        catch (IOException ignored) {
            // Fall back to package metadata
        }
        Package pkg = ObjectMappers.class.getPackage();
        if (pkg != null && pkg.getImplementationVersion() != null) {
            return pkg.getImplementationVersion();
        }
        return "dev";
    }

    private record VersionKey(List<Integer> numbers, boolean stable, String raw)
            implements Comparable<VersionKey>
    {
        static VersionKey parse(String version)
        {
            if (version == null || version.isBlank()) {
                return new VersionKey(ImmutableList.of(), false, "");
            }
            String trimmed = version.trim();
            if (trimmed.startsWith("v") || trimmed.startsWith("V")) {
                trimmed = trimmed.substring(1);
            }
            String lower = trimmed.toLowerCase(Locale.ROOT);
            boolean prerelease = lower.contains("snapshot")
                    || lower.contains("-rc")
                    || lower.contains("-beta")
                    || lower.contains("-alpha");
            String numericPart = trimmed.split("[-+]", 2)[0];
            Matcher matcher = VERSION_TOKEN.matcher(numericPart);
            ImmutableList.Builder<Integer> parsedNumbers = ImmutableList.builder();
            while (matcher.find()) {
                if (matcher.group(1) != null) {
                    try {
                        parsedNumbers.add(Integer.parseInt(matcher.group(1)));
                    }
                    catch (NumberFormatException ignored) {
                        parsedNumbers.add(Integer.MAX_VALUE);
                    }
                }
            }
            return new VersionKey(parsedNumbers.build(), !prerelease, trimmed);
        }

        @Override
        public int compareTo(VersionKey other)
        {
            int maxLength = Math.max(numbers.size(), other.numbers.size());
            for (int index = 0; index < maxLength; index++) {
                int leftPart = index < numbers.size() ? numbers.get(index) : 0;
                int rightPart = index < other.numbers.size() ? other.numbers.get(index) : 0;
                if (leftPart != rightPart) {
                    return Integer.compare(leftPart, rightPart);
                }
            }
            if (stable != other.stable) {
                return Boolean.compare(stable, other.stable);
            }
            return raw.compareTo(other.raw);
        }
    }
}

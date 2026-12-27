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
package pl.net.was.trinoverify.validate;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.collect.ImmutableList;
import com.networknt.schema.Error;
import com.networknt.schema.InputFormat;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SchemaRegistryConfig;
import com.networknt.schema.SpecificationVersion;
import pl.net.was.trinoverify.model.ObjectMappers;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import static com.google.common.collect.ImmutableList.toImmutableList;
import static java.nio.charset.StandardCharsets.UTF_8;

public final class RegistryValidator
{
    private static final int RELEASE_HISTORY_PATH_DEPTH = 2;
    private static final int REPORT_PATH_DEPTH = 3;

    private final ObjectMapper jsonMapper = ObjectMappers.jsonMapper();
    private final ObjectMapper yamlMapper = ObjectMappers.yamlMapper();
    private final ObjectMapper tomlMapper = ObjectMappers.tomlMapper();

    public List<String> validatePluginDescriptor(Path descriptorPath)
            throws IOException
    {
        Schema pluginSchema = loadBundledSchema("schemas/plugin.schema.json");
        JsonNode descriptorNode = yamlMapper.readTree(descriptorPath.toFile());
        List<String> errors = new ArrayList<>();
        validateNode(pluginSchema, descriptorNode, descriptorPath.toString(), errors);
        return ImmutableList.copyOf(errors);
    }

    public ValidationResult validate(Path registryDirectory)
            throws IOException
    {
        Path schemasDirectory = registryDirectory.resolve("schemas");
        Schema pluginSchema = loadSchema(schemasDirectory.resolve("plugin.schema.json"));
        Schema quirksSchema = loadSchema(schemasDirectory.resolve("quirks.schema.json"));
        Schema reportSchema = loadSchema(schemasDirectory.resolve("report.schema.json"));
        Schema releasesSchema = loadSchema(schemasDirectory.resolve("releases.schema.json"));
        Schema inventorySchema = loadSchema(schemasDirectory.resolve("builtin-inventory.schema.json"));

        List<String> errors = new ArrayList<>();
        Set<String> knownPluginIds = new HashSet<>();
        int pluginsCount = 0;
        int reportsCount = 0;

        Path pluginsDirectory = registryDirectory.resolve("plugins");
        if (Files.isDirectory(pluginsDirectory)) {
            List<Path> pluginDirectories;
            try (Stream<Path> stream = Files.list(pluginsDirectory)) {
                pluginDirectories = stream.filter(Files::isDirectory).sorted().collect(toImmutableList());
            }
            for (Path pluginDirectory : pluginDirectories) {
                Path yamlPath = pluginDirectory.resolve("plugin.yaml");
                if (!Files.isRegularFile(yamlPath)) {
                    errors.add("%s: missing plugin.yaml".formatted(relativePath(registryDirectory, pluginDirectory)));
                    continue;
                }
                pluginsCount++;
                JsonNode descriptorNode = yamlMapper.readTree(yamlPath.toFile());
                validateNode(pluginSchema, descriptorNode, relativePath(registryDirectory, yamlPath), errors);
                String pluginId = descriptorNode.path("id").asText("");
                String directoryName = pluginDirectory.getFileName().toString();
                if (!pluginId.equals(directoryName)) {
                    errors.add("%s: id '%s' does not match directory '%s'".formatted(
                            relativePath(registryDirectory, yamlPath), pluginId, directoryName));
                }
                if (!knownPluginIds.add(pluginId)) {
                    errors.add("%s: duplicate plugin id '%s'".formatted(relativePath(registryDirectory, yamlPath), pluginId));
                }
                Path quirksPath = pluginDirectory.resolve("quirks.toml");
                if (Files.isRegularFile(quirksPath)) {
                    JsonNode quirksNode = tomlMapper.readTree(quirksPath.toFile());
                    validateNode(quirksSchema, quirksNode, relativePath(registryDirectory, quirksPath), errors);
                }
            }
        }

        Path reportsDirectory = registryDirectory.resolve("reports");
        if (Files.isDirectory(reportsDirectory)) {
            Path inventoryPath = reportsDirectory.resolve("trino-builtin-inventory.json");
            if (Files.isRegularFile(inventoryPath)) {
                validateNode(
                        inventorySchema,
                        jsonMapper.readTree(inventoryPath.toFile()),
                        relativePath(registryDirectory, inventoryPath),
                        errors);
            }

            List<Path> jsonFiles;
            try (Stream<Path> walk = Files.walk(reportsDirectory)) {
                jsonFiles = walk.filter(Files::isRegularFile)
                        .filter(path -> path.toString().endsWith(".json"))
                        .sorted()
                        .collect(toImmutableList());
            }
            for (Path file : jsonFiles) {
                if (file.equals(inventoryPath)) {
                    continue;
                }
                Path relative = reportsDirectory.relativize(file);
                if (relative.getNameCount() == RELEASE_HISTORY_PATH_DEPTH
                        && relative.getFileName().toString().equals("releases.json")) {
                    validateReleaseHistory(registryDirectory, file, relative.getName(0).toString(), knownPluginIds, releasesSchema, errors);
                    continue;
                }
                if (relative.getNameCount() != REPORT_PATH_DEPTH) {
                    errors.add("%s: unexpected report path depth (expected reports/<plugin>/<trino-ver>/<tier>.json)"
                            .formatted(relativePath(registryDirectory, file)));
                    continue;
                }
                reportsCount++;
                validateReportFile(registryDirectory, file, relative, knownPluginIds, reportSchema, errors);
            }
        }
        return new ValidationResult(pluginsCount, reportsCount, ImmutableList.copyOf(errors));
    }

    private void validateReleaseHistory(
            Path registryDirectory,
            Path file,
            String directoryPluginId,
            Set<String> knownPluginIds,
            Schema releasesSchema,
            List<String> errors)
            throws IOException
    {
        JsonNode node = jsonMapper.readTree(file.toFile());
        String label = relativePath(registryDirectory, file);
        validateNode(releasesSchema, node, label, errors);
        if (!knownPluginIds.contains(directoryPluginId)) {
            errors.add("%s: unknown plugin id '%s'".formatted(label, directoryPluginId));
        }
        if (!directoryPluginId.equals(node.path("plugin_id").asText(""))) {
            errors.add("%s: plugin_id does not match directory '%s'".formatted(label, directoryPluginId));
        }
    }

    private void validateReportFile(
            Path registryDirectory,
            Path file,
            Path relative,
            Set<String> knownPluginIds,
            Schema reportSchema,
            List<String> errors)
            throws IOException
    {
        String pathPlugin = relative.getName(0).toString();
        String pathVersion = relative.getName(1).toString();
        String fileName = relative.getName(2).toString();
        String pathTier = fileName.substring(0, fileName.length() - ".json".length());
        String label = relativePath(registryDirectory, file);

        JsonNode node = jsonMapper.readTree(file.toFile());
        validateNode(reportSchema, node, label, errors);
        if (!knownPluginIds.contains(pathPlugin)) {
            errors.add("%s: unknown plugin id '%s'".formatted(label, pathPlugin));
        }
        if (!pathPlugin.equals(node.path("plugin_id").asText(""))) {
            errors.add("%s: plugin_id '%s' does not match path '%s'".formatted(label, node.path("plugin_id").asText(), pathPlugin));
        }
        if (!pathVersion.equals(node.path("trino_version").asText(""))) {
            errors.add("%s: trino_version '%s' does not match path '%s'".formatted(label, node.path("trino_version").asText(), pathVersion));
        }
        if (!pathTier.equals(node.path("verification_tier").asText(""))) {
            errors.add("%s: verification_tier '%s' does not match filename '%s'".formatted(label, node.path("verification_tier").asText(), pathTier));
        }
    }

    private Schema loadBundledSchema(String resourcePath)
            throws IOException
    {
        try (InputStream stream = RegistryValidator.class.getClassLoader().getResourceAsStream(resourcePath)) {
            if (stream != null) {
                return parseSchema(new String(stream.readAllBytes(), UTF_8));
            }
        }
        Path localPath = Path.of(resourcePath);
        if (Files.isRegularFile(localPath)) {
            return loadSchema(localPath);
        }
        throw new IOException("Schema resource not found on classpath or filesystem: %s".formatted(resourcePath));
    }

    private Schema loadSchema(Path schemaPath)
            throws IOException
    {
        return parseSchema(Files.readString(schemaPath, UTF_8));
    }

    private Schema parseSchema(String schemaJson)
    {
        SchemaRegistryConfig config = SchemaRegistryConfig.builder()
                .formatAssertionsEnabled(true)
                .build();
        SchemaRegistry registry = SchemaRegistry.withDefaultDialect(
                SpecificationVersion.DRAFT_2020_12,
                builder -> builder.schemaRegistryConfig(config));
        return registry.getSchema(schemaJson);
    }

    private void validateNode(Schema schema, JsonNode node, String label, List<String> errors)
            throws IOException
    {
        List<Error> messages = schema.validate(jsonMapper.writeValueAsString(node), InputFormat.JSON);
        for (Error error : messages) {
            errors.add("%s: %s".formatted(label, error.getMessage()));
        }
    }

    private static String relativePath(Path root, Path target)
    {
        return root.relativize(target).toString();
    }

    public record ValidationResult(int pluginsCount, int reportsCount, List<String> errors) {}
}

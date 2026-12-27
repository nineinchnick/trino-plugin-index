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
import pl.net.was.trinoverify.model.PluginDescriptor;
import pl.net.was.trinoverify.model.PluginDescriptor.BackendContainerConfig;
import pl.net.was.trinoverify.model.PluginDescriptor.VerifyConfig;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import static com.google.common.collect.ImmutableList.toImmutableList;
import static java.nio.charset.StandardCharsets.UTF_8;
import static pl.net.was.trinoverify.verify.SqlProbeExecutor.defaultIfBlank;

final class ContainerEnvironmentManager
{
    private static final int FILE_MODE_READABLE = 0644;
    private static final int DIR_MODE_EXECUTABLE = 0755;
    private static final int MAX_STAGED_ENTRIES = 10_000;
    private static final Duration BACKEND_STARTUP_TIMEOUT = Duration.ofMinutes(2);

    ManagedEnvironment startContainers(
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
                BackendStartResult backendResult = startBackendContainer(verifyConfig.backendContainer(), network, resolvedProperties);
                backend = backendResult.container();
                backendVersion = backendResult.version();
                backendPort = backendResult.port();
            }

            trino = createTrinoContainer(trinoImage, network, descriptor, catalogName, resolvedProperties, verifyConfig);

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

    Connection openJdbcConnection(
            String urlOrJdbc,
            String user,
            String password,
            boolean trustSelfSignedTls,
            Map<String, String> extraProperties)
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
        }
        if (urlOrJdbc.startsWith("https://")) {
            properties.setProperty("SSL", "true");
        }
        if (trustSelfSignedTls && "true".equals(properties.getProperty("SSL"))) {
            properties.setProperty("SSLVerification", "NONE");
        }
        if (extraProperties != null) {
            extraProperties.forEach(properties::setProperty);
        }
        return DriverManager.getConnection(jdbcUrl, properties);
    }

    private BackendStartResult startBackendContainer(
            BackendContainerConfig backendConfig,
            Network network,
            Map<String, String> resolvedProperties)
            throws IOException, InterruptedException
    {
        String alias = defaultIfBlank(backendConfig.networkAlias(), "backend");
        if ("postgresql".equals(backendConfig.type())) {
            PostgreSQLContainer postgres = new PostgreSQLContainer(
                    DockerImageName.parse(backendConfig.image()).asCompatibleSubstituteFor("postgres"))
                    .withDatabaseName(defaultIfBlank(backendConfig.database(), "trino_verify"))
                    .withUsername(defaultIfBlank(backendConfig.username(), "trino"))
                    .withPassword(defaultIfBlank(backendConfig.password(), "trino"))
                    .withNetwork(network)
                    .withNetworkAliases(alias);
            postgres.start();
            if (backendConfig.initCommands() != null) {
                for (List<String> initCommand : backendConfig.initCommands()) {
                    ExecResult execResult = postgres.execInContainer(initCommand.toArray(String[]::new));
                    if (execResult.getExitCode() != 0) {
                        postgres.stop();
                        throw new IOException("Backend init command %s failed (exit %d): stdout=%s stderr=%s".formatted(
                                initCommand,
                                execResult.getExitCode(),
                                execResult.getStdout(),
                                execResult.getStderr()));
                    }
                }
            }
            if (resolvedProperties.isEmpty() || "postgresql".equals(resolvedProperties.get("connector.name"))) {
                resolvedProperties.putIfAbsent("connector.name", "postgresql");
                resolvedProperties.putIfAbsent("connection-url", "jdbc:postgresql://%s:5432/%s".formatted(alias, postgres.getDatabaseName()));
                resolvedProperties.putIfAbsent("connection-user", postgres.getUsername());
                resolvedProperties.putIfAbsent("connection-password", postgres.getPassword());
            }
            return new BackendStartResult(postgres, backendConfig.image(), PostgreSQLContainer.POSTGRESQL_PORT);
        }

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
        Integer backendPort = null;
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
        generic.start();
        if (backendConfig.initCommands() != null) {
            for (List<String> initCommand : backendConfig.initCommands()) {
                ExecResult execResult = generic.execInContainer(initCommand.toArray(String[]::new));
                if (execResult.getExitCode() != 0) {
                    generic.stop();
                    throw new IOException("Backend init command %s failed (exit %d): stdout=%s stderr=%s".formatted(
                            initCommand,
                            execResult.getExitCode(),
                            execResult.getStdout(),
                            execResult.getStderr()));
                }
            }
        }
        return new BackendStartResult(generic, backendConfig.image(), backendPort);
    }

    private GenericContainer<?> createTrinoContainer(
            String trinoImage,
            Network network,
            PluginDescriptor descriptor,
            String catalogName,
            Map<String, String> resolvedProperties,
            VerifyConfig verifyConfig)
    {
        GenericContainer<?> trino;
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
        boolean isExchangeManagerPlugin = descriptor.pluginTypes().contains("exchange-manager");
        if (!hasCustomExchangeManager && !isExchangeManagerPlugin) {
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
        return trino;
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

    private record BackendStartResult(GenericContainer<?> container, String version, Integer port) {}

    record ManagedEnvironment(
            Network network,
            GenericContainer<?> backend,
            GenericContainer<?> trino,
            Path stagedPluginDirectory,
            String backendVersion,
            Integer backendPort)
            implements AutoCloseable
    {
        String jdbcUrl()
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
}

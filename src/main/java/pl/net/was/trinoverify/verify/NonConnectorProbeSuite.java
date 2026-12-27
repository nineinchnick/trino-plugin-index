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

import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.GenericContainer;
import pl.net.was.trinoverify.model.ObjectMappers;
import pl.net.was.trinoverify.model.PluginDescriptor;
import pl.net.was.trinoverify.model.PluginDescriptor.AuthenticatorProbeConfig;
import pl.net.was.trinoverify.model.PluginDescriptor.VerifyConfig;
import pl.net.was.trinoverify.model.QuirksFile.QuirkOverride;
import pl.net.was.trinoverify.model.SupportState;
import pl.net.was.trinoverify.model.VerificationReport.CapabilityResult;
import pl.net.was.trinoverify.model.VerificationReport.CheckResult;
import pl.net.was.trinoverify.verify.ContainerEnvironmentManager.ManagedEnvironment;
import pl.net.was.trinoverify.verify.SqlProbeExecutor.Observed;
import pl.net.was.trinoverify.verify.SqlProbeExecutor.QueryResult;

import java.io.IOException;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static com.google.common.collect.ImmutableList.toImmutableList;
import static java.nio.charset.StandardCharsets.UTF_8;
import static java.util.Objects.requireNonNull;
import static pl.net.was.trinoverify.verify.SqlProbeExecutor.DEFAULT_MAX_ROWS;
import static pl.net.was.trinoverify.verify.SqlProbeExecutor.SAMPLE_QUERY_MAX_ROWS;
import static pl.net.was.trinoverify.verify.SqlProbeExecutor.SHOW_FUNCTIONS_MAX_ROWS;

final class NonConnectorProbeSuite
{
    private static final int EVENT_LISTENER_POLL_ATTEMPTS = 10;
    private static final long EVENT_LISTENER_POLL_MILLIS = 500L;
    private static final int MAX_OBSERVED_OUTPUT_LENGTH = 120;
    private static final int TRINO_HTTPS_PORT = 8443;

    private final SqlProbeExecutor executor;
    private final Map<String, NonConnectorProbeSpec> probes;

    NonConnectorProbeSuite(SqlProbeExecutor executor)
    {
        this.executor = requireNonNull(executor, "executor is null");
        this.probes = ImmutableMap.<String, NonConnectorProbeSpec>builder()
                .put("functions", new NonConnectorProbeSpec("lifecycle.show_functions", this::probeFunctions))
                .put("types", new NonConnectorProbeSpec("lifecycle.types", this::probeTypes))
                .put("group-provider", new NonConnectorProbeSpec("lifecycle.current_groups", this::probeGroupProvider))
                .put("access-control", new NonConnectorProbeSpec("lifecycle.access_control_enforcement", this::probeAccessControl))
                .put("event-listener", new NonConnectorProbeSpec("lifecycle.event_listener", this::probeEventListener))
                .put("blob-cache", new NonConnectorProbeSpec("lifecycle.blob_cache", this::probeBlobCache))
                .put("exchange-manager", new NonConnectorProbeSpec("lifecycle.exchange_manager", this::probeExchangeManager))
                .put("authenticator", new NonConnectorProbeSpec("lifecycle.authenticator", this::probeAuthenticator))
                .put("header-authenticator", new NonConnectorProbeSpec("lifecycle.header_authenticator", this::probeHeaderAuthenticator))
                .put("certificate-authenticator", new NonConnectorProbeSpec("lifecycle.certificate_authenticator", this::probeCertificateAuthenticator))
                .put("catalog-store", new NonConnectorProbeSpec("lifecycle.catalog_store", this::probeCatalogStore))
                .put("resource-group-manager", new NonConnectorProbeSpec("lifecycle.resource_group_manager", this::probeResourceGroupManager))
                .put("session-property-manager", new NonConnectorProbeSpec("lifecycle.session_property_manager", this::probeSessionPropertyManager))
                .put("spooling-manager", new NonConnectorProbeSpec("lifecycle.spooling_manager", this::probeSpoolingManager))
                .put("language-function-engine", new NonConnectorProbeSpec("lifecycle.language_function_engine", this::probeLanguageFunctionEngine))
                .buildOrThrow();
    }

    Map<String, CapabilityResult> execute(
            Connection connection,
            PluginDescriptor descriptor,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            ManagedEnvironment environment,
            boolean liveExternal,
            boolean allowCustomSql)
    {
        checks.add(executor.runObservedCheck("lifecycle.server_ready", "lifecycle", quirks, () -> probeServerReady(connection)));

        VerifyConfig verifyConfig = descriptor.verifyConfig();
        boolean probedExtension = false;

        for (String pluginType : descriptor.pluginTypes()) {
            NonConnectorProbeSpec spec = probes.get(pluginType);
            if (spec == null) {
                continue;
            }
            probedExtension = true;
            checks.add(executor.runObservedCheck(
                    spec.checkId(),
                    "lifecycle",
                    quirks,
                    () -> spec.probe().run(connection, verifyConfig, environment, liveExternal, allowCustomSql)));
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
        QueryResult queryResult = executor.executeQuery(connection, "SELECT 1", SAMPLE_QUERY_MAX_ROWS);
        return new Observed(SupportState.FULL, "SELECT 1 returned %s".formatted(queryResult.rows()));
    }

    private Observed probeFunctions(
            Connection connection,
            VerifyConfig verifyConfig,
            ManagedEnvironment environment,
            boolean liveExternal,
            boolean allowCustomSql)
            throws SQLException
    {
        List<String> expectedFunctions = (verifyConfig != null && verifyConfig.expectedFunctionNames() != null)
                ? verifyConfig.expectedFunctionNames()
                : ImmutableList.of();
        QueryResult queryResult = executor.executeQuery(connection, "SHOW FUNCTIONS", SHOW_FUNCTIONS_MAX_ROWS);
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
            if (liveExternal && !allowCustomSql) {
                return new Observed(
                        SupportState.INCONCLUSIVE,
                        "Verified %d registered function(s); skipped sample_function_query on live cluster without --allow-custom-sql"
                                .formatted(expectedFunctions.size()));
            }
            QueryResult executionResult = executor.executeQuery(connection, sampleQuery, 1);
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

    private Observed probeTypes(
            Connection connection,
            VerifyConfig verifyConfig,
            ManagedEnvironment environment,
            boolean liveExternal,
            boolean allowCustomSql)
            throws SQLException
    {
        Map<String, String> typeQueries = verifyConfig == null ? null : verifyConfig.typeProbeQueries();
        if (typeQueries == null || typeQueries.isEmpty()) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Server started cleanly; configure verify_config.type_probe_queries to verify registered SQL types");
        }
        if (liveExternal && !allowCustomSql) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Skipped descriptor type_probe_queries on live cluster without --allow-custom-sql");
        }
        List<String> verified = new ArrayList<>();
        for (Map.Entry<String, String> entry : typeQueries.entrySet()) {
            String expectedType = entry.getKey();
            QueryResult result = executor.executeQuery(connection, entry.getValue(), 1);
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

    private Observed probeGroupProvider(
            Connection connection,
            VerifyConfig verifyConfig,
            ManagedEnvironment environment,
            boolean liveExternal,
            boolean allowCustomSql)
            throws SQLException
    {
        List<String> expectedGroups = (verifyConfig != null && verifyConfig.expectedGroups() != null)
                ? verifyConfig.expectedGroups()
                : ImmutableList.of();
        QueryResult queryResult = executor.executeQuery(connection, "SELECT current_groups()", SAMPLE_QUERY_MAX_ROWS);
        Set<String> resolved = SqlProbeExecutor.extractStringArray(queryResult);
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

    private Observed probeAccessControl(
            Connection connection,
            VerifyConfig verifyConfig,
            ManagedEnvironment environment,
            boolean liveExternal,
            boolean allowCustomSql)
            throws SQLException
    {
        String deniedQuery = verifyConfig == null ? null : verifyConfig.accessControlDeniedQuery();
        if (deniedQuery == null || deniedQuery.isBlank()) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Server started cleanly; configure verify_config.access_control_denied_query to verify policy enforcement");
        }
        if (liveExternal && !allowCustomSql) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Skipped descriptor access_control_denied_query on live cluster without --allow-custom-sql");
        }
        try {
            executor.executeQuery(connection, deniedQuery, SAMPLE_QUERY_MAX_ROWS);
            return new Observed(SupportState.FAILED, "Expected Access Denied for query: %s".formatted(deniedQuery));
        }
        catch (SQLException exception) {
            if (SqlProbeExecutor.isPermissionDenied(exception)) {
                return new Observed(SupportState.FULL, "Access control denied query as expected");
            }
            throw exception;
        }
    }

    private Observed probeEventListener(
            Connection connection,
            VerifyConfig verifyConfig,
            ManagedEnvironment environment,
            boolean liveExternal,
            boolean allowCustomSql)
            throws SQLException
    {
        List<String> verifyCommand = verifyConfig == null ? null : verifyConfig.eventListenerVerifyCommand();
        String expectedOutput = verifyConfig == null ? null : verifyConfig.eventListenerExpectedOutput();
        if (verifyCommand == null || verifyCommand.isEmpty() || environment == null) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Server started cleanly; configure verify_config.event_listener_verify_command to verify event delivery");
        }
        executor.executeQuery(connection, "SELECT 'trino_verify_event_probe'", 1);
        GenericContainer<?> target = environment.backend() != null ? environment.backend() : environment.trino();
        String lastOutput = "";
        for (int attempt = 1; attempt <= EVENT_LISTENER_POLL_ATTEMPTS; attempt++) {
            try {
                ExecResult execResult = target.execInContainer(verifyCommand.toArray(String[]::new));
                lastOutput = (execResult.getStdout() + execResult.getStderr()).trim();
                if (execResult.getExitCode() == 0
                        && (expectedOutput == null || expectedOutput.isBlank() || lastOutput.contains(expectedOutput))) {
                    String preview = lastOutput.length() > MAX_OBSERVED_OUTPUT_LENGTH
                            ? lastOutput.substring(0, MAX_OBSERVED_OUTPUT_LENGTH)
                            : lastOutput;
                    return new Observed(SupportState.FULL, "Verified query event delivery: %s".formatted(preview));
                }
                Thread.sleep(EVENT_LISTENER_POLL_MILLIS);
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

    private Observed probeBlobCache(
            Connection connection,
            VerifyConfig verifyConfig,
            ManagedEnvironment environment,
            boolean liveExternal,
            boolean allowCustomSql)
            throws SQLException
    {
        String verifyQuery = verifyConfig == null ? null : verifyConfig.blobCacheVerifyQuery();
        if (verifyQuery == null || verifyQuery.isBlank()) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Server started cleanly; configure verify_config.blob_cache_verify_query to verify blob cache activity");
        }
        if (liveExternal && !allowCustomSql) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Skipped descriptor blob_cache_verify_query on live cluster without --allow-custom-sql");
        }
        String warmupQuery = verifyConfig.blobCacheWarmupQuery();
        if (warmupQuery != null && !warmupQuery.isBlank()) {
            List<String> setupSql = verifyConfig.blobCacheSetupSql();
            if (setupSql != null) {
                for (String statement : setupSql) {
                    executor.executeUpdate(connection, statement);
                }
            }
            QueryResult before = executor.executeQuery(connection, verifyQuery, 1);
            long beforeValue = extractNumericMetric(before);
            executor.executeQuery(connection, warmupQuery, SAMPLE_QUERY_MAX_ROWS);
            executor.executeQuery(connection, warmupQuery, SAMPLE_QUERY_MAX_ROWS);
            QueryResult after = executor.executeQuery(connection, verifyQuery, 1);
            long afterValue = extractNumericMetric(after);
            if (afterValue <= beforeValue) {
                return new Observed(
                        SupportState.FAILED,
                        "Blob cache metric did not advance after warmup reads (before=%d, after=%d)".formatted(beforeValue, afterValue));
            }
            return new Observed(
                    SupportState.FULL,
                    "Verified blob cache counter advanced (%d -> %d) across repeated reads".formatted(beforeValue, afterValue));
        }
        QueryResult result = executor.executeQuery(connection, verifyQuery, DEFAULT_MAX_ROWS);
        if (result.rows().isEmpty()) {
            return new Observed(SupportState.FAILED, "Blob cache verification query returned 0 rows: %s".formatted(verifyQuery));
        }
        return new Observed(SupportState.FULL, "Verified blob cache MBean registered (%d row(s))".formatted(result.rows().size()));
    }

    private Observed probeExchangeManager(
            Connection connection,
            VerifyConfig verifyConfig,
            ManagedEnvironment environment,
            boolean liveExternal,
            boolean allowCustomSql)
            throws SQLException
    {
        executor.executeUpdate(connection, "SET SESSION retry_policy = 'TASK'");
        try {
            QueryResult result = executor.executeQuery(connection, "SELECT count(*) FROM tpch.tiny.nation", 1);
            long count = result.rows().isEmpty() ? -1 : ((Number) result.rows().getFirst().getFirst()).longValue();
            if (count != 25) {
                return new Observed(SupportState.FAILED, "Expected 25 rows under retry_policy=TASK, got %d".formatted(count));
            }
            return new Observed(SupportState.FULL, "Verified task-level exchange spooling (SELECT count(*) FROM tpch.tiny.nation = 25)");
        }
        finally {
            try {
                executor.executeUpdate(connection, "SET SESSION retry_policy = 'NONE'");
            }
            catch (SQLException ignored) {
                // Best-effort session reset
            }
        }
    }

    private Observed probeAuthenticator(
            Connection connection,
            VerifyConfig verifyConfig,
            ManagedEnvironment environment,
            boolean liveExternal,
            boolean allowCustomSql)
            throws SQLException
    {
        AuthenticatorProbeConfig authConfig = verifyConfig == null ? null : verifyConfig.authenticatorProbe();
        if (authConfig == null || environment == null) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Server started cleanly; configure verify_config.authenticator_probe to verify authentication enforcement");
        }
        int expectedStatus = authConfig.expectedUnauthenticatedStatus() != null ? authConfig.expectedUnauthenticatedStatus() : 401;
        String httpsStatementUri = "https://%s:%d/v1/statement".formatted(
                environment.trino().getHost(),
                environment.trino().getMappedPort(TRINO_HTTPS_PORT));

        int missingAuthStatus = SqlProbeExecutor.sendHttpProbe(
                httpsStatementUri,
                "POST",
                "SELECT 1",
                ImmutableMap.of("X-Trino-User", authConfig.username()),
                true);
        if (missingAuthStatus != expectedStatus) {
            return new Observed(
                    SupportState.FAILED,
                    "Expected HTTP %d for request with X-Trino-User and no credentials, got %d".formatted(expectedStatus, missingAuthStatus));
        }

        String wrongCredentials = Base64.getEncoder().encodeToString(
                "%s:wrong-%s".formatted(authConfig.username(), UUID.randomUUID()).getBytes(UTF_8));
        int wrongPasswordStatus = SqlProbeExecutor.sendHttpProbe(
                httpsStatementUri,
                "POST",
                "SELECT 1",
                ImmutableMap.of("Authorization", "Basic " + wrongCredentials),
                true);
        if (wrongPasswordStatus != expectedStatus) {
            return new Observed(
                    SupportState.FAILED,
                    "Expected HTTP %d for invalid password over HTTPS, got %d".formatted(expectedStatus, wrongPasswordStatus));
        }

        QueryResult currentUser = executor.executeQuery(connection, "SELECT current_user", 1);
        String actualUser = currentUser.rows().isEmpty() ? "" : String.valueOf(currentUser.rows().getFirst().getFirst());
        if (!authConfig.username().equals(actualUser)) {
            return new Observed(SupportState.FAILED, "Expected authenticated user '%s', got '%s'".formatted(authConfig.username(), actualUser));
        }
        return new Observed(
                SupportState.FULL,
                "Rejected missing credentials (HTTP %d) and wrong password (HTTP %d) over HTTPS; authenticated '%s'"
                        .formatted(missingAuthStatus, wrongPasswordStatus, actualUser));
    }

    private Observed probeHeaderAuthenticator(
            Connection connection,
            VerifyConfig verifyConfig,
            ManagedEnvironment environment,
            boolean liveExternal,
            boolean allowCustomSql)
            throws SQLException
    {
        AuthenticatorProbeConfig authConfig = verifyConfig == null ? null : verifyConfig.authenticatorProbe();
        if (authConfig == null || authConfig.headerName() == null || authConfig.headerName().isBlank() || environment == null) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Server started cleanly; configure verify_config.authenticator_probe with header_name/header_value to verify header authentication");
        }
        int expectedStatus = authConfig.expectedUnauthenticatedStatus() != null ? authConfig.expectedUnauthenticatedStatus() : 401;
        String statementUri = "https://%s:%d/v1/statement".formatted(
                environment.trino().getHost(),
                environment.trino().getMappedPort(TRINO_HTTPS_PORT));
        int missingHeaderStatus = SqlProbeExecutor.sendHttpProbe(statementUri, "POST", "SELECT 1", ImmutableMap.of(), true);
        if (missingHeaderStatus != expectedStatus) {
            return new Observed(
                    SupportState.FAILED,
                    "Expected HTTP %d without header '%s', got %d".formatted(expectedStatus, authConfig.headerName(), missingHeaderStatus));
        }
        String headerValue = authConfig.headerValue() != null ? authConfig.headerValue() : authConfig.username();
        int authenticatedStatus = SqlProbeExecutor.sendHttpProbe(
                statementUri,
                "POST",
                "SELECT 1",
                ImmutableMap.of(authConfig.headerName(), headerValue),
                true);
        if (authenticatedStatus < 200 || authenticatedStatus >= 300) {
            return new Observed(
                    SupportState.FAILED,
                    "Expected HTTP 2xx with header '%s', got %d".formatted(authConfig.headerName(), authenticatedStatus));
        }
        return new Observed(
                SupportState.FULL,
                "Rejected missing header (HTTP %d) and accepted header '%s' (HTTP %d)".formatted(
                        missingHeaderStatus, authConfig.headerName(), authenticatedStatus));
    }

    private Observed probeCertificateAuthenticator(
            Connection connection,
            VerifyConfig verifyConfig,
            ManagedEnvironment environment,
            boolean liveExternal,
            boolean allowCustomSql)
            throws SQLException
    {
        AuthenticatorProbeConfig authConfig = verifyConfig == null ? null : verifyConfig.authenticatorProbe();
        if (authConfig == null || environment == null) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Server started cleanly; configure verify_config.authenticator_probe to verify TLS certificate authentication");
        }
        int expectedStatus = authConfig.expectedUnauthenticatedStatus() != null ? authConfig.expectedUnauthenticatedStatus() : 401;
        String statementUri = "https://%s:%d/v1/statement".formatted(
                environment.trino().getHost(),
                environment.trino().getMappedPort(TRINO_HTTPS_PORT));
        int missingCertStatus = SqlProbeExecutor.sendHttpProbe(statementUri, "POST", "SELECT 1", ImmutableMap.of(), true);
        if (missingCertStatus != expectedStatus) {
            return new Observed(
                    SupportState.FAILED,
                    "Expected HTTP %d without client certificate, got %d".formatted(expectedStatus, missingCertStatus));
        }
        return new Observed(
                SupportState.FULL,
                "Rejected HTTPS request without client certificate (HTTP %d)".formatted(missingCertStatus));
    }

    private Observed probeCatalogStore(
            Connection connection,
            VerifyConfig verifyConfig,
            ManagedEnvironment environment,
            boolean liveExternal,
            boolean allowCustomSql)
            throws SQLException
    {
        if (liveExternal) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Skipped dynamic CREATE/DROP CATALOG probe on live cluster");
        }
        String tempCatalog = "trino_verify_cat_" + UUID.randomUUID().toString().replace("-", "").substring(0, 8);
        boolean created = false;
        try {
            executor.executeUpdate(connection, "CREATE CATALOG %s USING memory".formatted(SqlProbeExecutor.quoteIdentifier(tempCatalog)));
            created = true;
            QueryResult catalogs = executor.executeQuery(connection, "SHOW CATALOGS LIKE '%s'".formatted(tempCatalog), 5);
            if (catalogs.rows().isEmpty()) {
                return new Observed(SupportState.FAILED, "Dynamically created catalog '%s' did not appear in SHOW CATALOGS".formatted(tempCatalog));
            }
            executor.executeUpdate(connection, "DROP CATALOG %s".formatted(SqlProbeExecutor.quoteIdentifier(tempCatalog)));
            created = false;
            return new Observed(SupportState.FULL, "Verified dynamic CREATE CATALOG and DROP CATALOG");
        }
        finally {
            if (created) {
                try {
                    executor.executeUpdate(connection, "DROP CATALOG IF EXISTS %s".formatted(SqlProbeExecutor.quoteIdentifier(tempCatalog)));
                }
                catch (SQLException ignored) {
                    // Best-effort catalog cleanup
                }
            }
        }
    }

    private Observed probeResourceGroupManager(
            Connection connection,
            VerifyConfig verifyConfig,
            ManagedEnvironment environment,
            boolean liveExternal,
            boolean allowCustomSql)
            throws SQLException
    {
        String expectedGroup = verifyConfig == null ? null : verifyConfig.expectedResourceGroup();
        if (expectedGroup == null || expectedGroup.isBlank()) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Server started cleanly; configure verify_config.expected_resource_group to verify routing");
        }
        executor.executeQuery(connection, "SELECT 'trino_verify_rg_probe'", 1);
        QueryResult result = executor.executeQuery(
                connection,
                "SELECT resource_group_id FROM system.runtime.queries WHERE query LIKE '%trino_verify_rg_probe%' AND query NOT LIKE '%system.runtime.queries%' LIMIT 5",
                5);
        for (List<Object> row : result.rows()) {
            if (!row.isEmpty() && row.getFirst() != null) {
                String group = SqlProbeExecutor.formatResourceGroupId(row.getFirst());
                if (expectedGroup.equals(group)) {
                    return new Observed(SupportState.FULL, "Verified query routed to resource group %s".formatted(group));
                }
            }
        }
        return new Observed(SupportState.FAILED, "Expected resource group '%s' not matched in system.runtime.queries: %s".formatted(expectedGroup, result.rows()));
    }

    private Observed probeSessionPropertyManager(
            Connection connection,
            VerifyConfig verifyConfig,
            ManagedEnvironment environment,
            boolean liveExternal,
            boolean allowCustomSql)
            throws SQLException
    {
        Map<String, String> expectedProps = verifyConfig == null ? null : verifyConfig.expectedSessionProperties();
        if (expectedProps == null || expectedProps.isEmpty()) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Server started cleanly; configure verify_config.expected_session_properties to verify overrides");
        }
        QueryResult result = executor.executeQuery(connection, "SHOW SESSION", SHOW_FUNCTIONS_MAX_ROWS);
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

    private Observed probeSpoolingManager(
            Connection connection,
            VerifyConfig verifyConfig,
            ManagedEnvironment environment,
            boolean liveExternal,
            boolean allowCustomSql)
            throws SQLException
    {
        String customQuery = verifyConfig == null ? null : verifyConfig.spoolingProbeQuery();
        boolean hasCustomQuery = customQuery != null && !customQuery.isBlank();
        if (hasCustomQuery && liveExternal && !allowCustomSql) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Skipped descriptor spooling_probe_query on live cluster without --allow-custom-sql");
        }
        String query = hasCustomQuery
                ? customQuery
                : "SELECT nationkey, name FROM tpch.tiny.nation ORDER BY nationkey";

        boolean disabledInlining = false;
        try {
            executor.executeUpdate(connection, "SET SESSION spooling_inlining_enabled = false");
            disabledInlining = true;
        }
        catch (SQLException ignored) {
            // Fall back to server-level protocol.spooling.inlining.enabled=false
        }

        try {
            QueryResult result = executor.executeQuery(connection, query, DEFAULT_MAX_ROWS);
            if (result.rows().isEmpty()) {
                return new Observed(SupportState.FAILED, "Spooling probe query returned 0 rows");
            }
            List<String> verifyCommand = verifyConfig == null ? null : verifyConfig.spoolingVerifyCommand();
            if (verifyCommand == null || verifyCommand.isEmpty() || environment == null) {
                return new Observed(
                        SupportState.INCONCLUSIVE,
                        "Query returned %d row(s), but spooling_verify_command is not configured to confirm segment storage"
                                .formatted(result.rows().size()));
            }
            GenericContainer<?> target = environment.backend() != null ? environment.backend() : environment.trino();
            String expectedOutput = verifyConfig.spoolingExpectedOutput();
            try {
                ExecResult execResult = target.execInContainer(verifyCommand.toArray(String[]::new));
                String output = (execResult.getStdout() + execResult.getStderr()).trim();
                if (execResult.getExitCode() != 0
                        || (expectedOutput != null && !expectedOutput.isBlank() && !output.contains(expectedOutput))) {
                    return new Observed(
                            SupportState.FAILED,
                            "No spooled segment verified in storage (exit=%d): %s".formatted(execResult.getExitCode(), output));
                }
                String preview = output.length() > MAX_OBSERVED_OUTPUT_LENGTH ? output.substring(0, MAX_OBSERVED_OUTPUT_LENGTH) : output;
                return new Observed(
                        SupportState.FULL,
                        "Verified spooled query execution (%d row(s)) and segment storage (%s)".formatted(result.rows().size(), preview));
            }
            catch (IOException | InterruptedException exception) {
                if (exception instanceof InterruptedException) {
                    Thread.currentThread().interrupt();
                }
                return new Observed(SupportState.FAILED, "Spooling segment verification command failed: %s".formatted(exception.getMessage()));
            }
        }
        finally {
            if (disabledInlining) {
                try {
                    executor.executeUpdate(connection, "SET SESSION spooling_inlining_enabled = true");
                }
                catch (SQLException ignored) {
                    // Best-effort session reset
                }
            }
        }
    }

    private Observed probeLanguageFunctionEngine(
            Connection connection,
            VerifyConfig verifyConfig,
            ManagedEnvironment environment,
            boolean liveExternal,
            boolean allowCustomSql)
            throws SQLException
    {
        String sql = verifyConfig == null ? null : verifyConfig.languageFunctionProbeSql();
        String expected = verifyConfig == null ? null : verifyConfig.expectedLanguageFunctionResult();
        if (sql == null || sql.isBlank()) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Server started cleanly; configure verify_config.language_function_probe_sql to verify execution");
        }
        if (liveExternal && !allowCustomSql) {
            return new Observed(
                    SupportState.INCONCLUSIVE,
                    "Skipped descriptor language_function_probe_sql on live cluster without --allow-custom-sql");
        }
        QueryResult result = executor.executeQuery(connection, sql, 1);
        if (result.rows().isEmpty() || result.rows().getFirst().isEmpty()) {
            return new Observed(SupportState.FAILED, "Language function query returned 0 rows");
        }
        Object actual = result.rows().getFirst().getFirst();
        if (expected != null && !expected.isBlank() && !expected.equals(String.valueOf(actual))) {
            return new Observed(SupportState.FAILED, "Expected '%s', got '%s'".formatted(expected, actual));
        }
        return new Observed(SupportState.FULL, "Executed language function and verified result: %s".formatted(actual));
    }

    private static long extractNumericMetric(QueryResult result)
    {
        if (result.rows().isEmpty() || result.rows().getFirst().isEmpty() || result.rows().getFirst().getFirst() == null) {
            return 0L;
        }
        Object value = result.rows().getFirst().getFirst();
        if (value instanceof Number number) {
            return number.longValue();
        }
        return Long.parseLong(value.toString().trim());
    }

    @FunctionalInterface
    private interface NonConnectorSqlProbe
    {
        Observed run(
                Connection connection,
                VerifyConfig verifyConfig,
                ManagedEnvironment environment,
                boolean liveExternal,
                boolean allowCustomSql)
                throws SQLException;
    }

    private record NonConnectorProbeSpec(String checkId, NonConnectorSqlProbe probe) {}
}

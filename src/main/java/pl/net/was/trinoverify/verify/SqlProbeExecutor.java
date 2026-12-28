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
import org.intellij.lang.annotations.Language;
import pl.net.was.trinoverify.model.ObjectMappers;
import pl.net.was.trinoverify.model.QuirksFile.QuirkOverride;
import pl.net.was.trinoverify.model.SupportState;
import pl.net.was.trinoverify.model.VerificationReport.CheckResult;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.sql.Array;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

final class SqlProbeExecutor
{
    static final int QUERY_TIMEOUT_SECONDS = 60;
    static final int DEFAULT_MAX_ROWS = 500;
    static final int SAMPLE_QUERY_MAX_ROWS = 5;
    static final int TABLE_FUNCTION_MAX_ROWS = 10;
    static final int SHOW_FUNCTIONS_MAX_ROWS = 10_000;

    private static final int TRINO_PERMISSION_DENIED_ERROR_CODE = 4;
    private static final int TRINO_NOT_SUPPORTED_ERROR_CODE = 13;
    private static final int MAX_ERROR_MESSAGE_LENGTH = 180;
    private static final int MAX_CLEANUP_MESSAGE_LENGTH = 140;
    private static final int SERVER_READY_MAX_ATTEMPTS = 15;
    private static final long SERVER_READY_RETRY_MILLIS = 1_000L;
    private static final long DISCOVERY_SETTLE_MILLIS = 5_000L;
    private static final long NANOS_PER_MILLISECOND = 1_000_000L;
    private static final Duration HTTP_PROBE_TIMEOUT = Duration.ofSeconds(10);

    private final ObjectMapper jsonMapper = ObjectMappers.jsonMapper();

    CheckResult runObservedCheck(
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
            long elapsedMs = ObjectMappers.roundDurationMs((System.nanoTime() - startNanos) / NANOS_PER_MILLISECOND);
            String detail = ObjectMappers.stripTrinoQueryIds(observed.detail());
            return VerificationRunner.applyQuirksToCheck(checkId, profile, observed.state(), detail, elapsedMs, quirks);
        }
        catch (SQLException exception) {
            return buildFailureCheck(checkId, profile, override, startNanos, exception, isUnsupportedFeature(exception));
        }
        catch (RuntimeException exception) {
            return buildFailureCheck(checkId, profile, override, startNanos, exception, false);
        }
    }

    DropResult safeDrop(Connection connection, String kind, String qualifiedName, List<CheckResult> checks, String checkId)
    {
        try {
            executeUpdate(connection, "DROP %s IF EXISTS %s".formatted(kind, qualifiedName));
            return DropResult.SUCCEEDED;
        }
        catch (SQLException exception) {
            if ("SCHEMA".equalsIgnoreCase(kind)
                    && exception.getMessage() != null
                    && exception.getMessage().toLowerCase(Locale.ROOT).contains("non-empty")) {
                try {
                    executeUpdate(connection, "DROP SCHEMA IF EXISTS %s CASCADE".formatted(qualifiedName));
                    return DropResult.SUCCEEDED;
                }
                catch (SQLException cascadeException) {
                    exception = cascadeException;
                }
            }
            if (isUnsupportedFeature(exception)) {
                return DropResult.UNSUPPORTED;
            }
            String rawMessage = exception.getMessage() == null ? exception.getClass().getSimpleName() : exception.getMessage();
            String message = ObjectMappers.stripTrinoQueryIds(rawMessage);
            String truncated = message.substring(0, Math.min(MAX_CLEANUP_MESSAGE_LENGTH, message.length()));
            checks.add(new CheckResult(
                    checkId,
                    "dml-ddl",
                    SupportState.FAILED,
                    0,
                    "Cleanup DROP %s %s failed: %s".formatted(kind, qualifiedName, truncated),
                    null));
            return DropResult.FAILED;
        }
    }

    void ensureScratchSchema(Connection connection, String catalog, String schema, boolean liveExternal)
    {
        if (liveExternal || schema == null || schema.isBlank()) {
            return;
        }
        try {
            executeUpdate(connection, "CREATE SCHEMA IF NOT EXISTS %s.%s".formatted(quoteIdentifier(catalog), quoteIdentifier(schema)));
        }
        catch (SQLException exception) {
            String message = exception.getMessage() == null ? "" : exception.getMessage().toLowerCase(Locale.ROOT);
            if (!isUnsupportedFeature(exception) && !message.contains("already exists")) {
                throw new IllegalStateException(
                        "Failed to ensure scratch schema %s.%s: %s".formatted(catalog, schema, exception.getMessage()),
                        exception);
            }
        }
    }

    String queryServerVersion(Connection connection)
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

    void waitForActiveWorker(Connection connection)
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

    JsonNode explainJson(Connection connection, @Language("SQL") String sql)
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

    QueryResult executeQuery(Connection connection, @Language("SQL") String sql, int maxRows)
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

    void executeUpdate(Connection connection, @Language("SQL") String sql)
            throws SQLException
    {
        try (Statement statement = connection.createStatement()) {
            statement.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
            statement.execute(sql);
        }
    }

    static int sendHttpProbe(String uri, String method, String body, Map<String, String> headers, boolean trustSelfSignedTls)
            throws SQLException
    {
        HttpClient.Builder clientBuilder = HttpClient.newBuilder().connectTimeout(HTTP_PROBE_TIMEOUT);
        if (trustSelfSignedTls) {
            clientBuilder.sslContext(createTrustAllSslContext());
            SSLParameters sslParameters = new SSLParameters();
            sslParameters.setEndpointIdentificationAlgorithm("");
            clientBuilder.sslParameters(sslParameters);
        }
        try (HttpClient client = clientBuilder.build()) {
            HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(uri))
                    .timeout(HTTP_PROBE_TIMEOUT);
            if (headers != null) {
                headers.forEach(builder::header);
            }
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

    static boolean isUnsupportedFeature(SQLException exception)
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
                || message.contains("unsupported type")
                || message.contains("does not support versioned")
                || message.contains("does not support time travel")
                || message.contains("only supports single-statement")
                || message.contains("only supports writes using autocommit")
                || message.contains("cannot execute multiple writes in a transaction")
                || message.contains("not supported in a transaction")
                || message.contains("does not support analyze");
    }

    static boolean isPermissionDenied(SQLException exception)
    {
        if (exception.getErrorCode() == TRINO_PERMISSION_DENIED_ERROR_CODE) {
            return true;
        }
        String message = exception.getMessage() == null ? "" : exception.getMessage().toLowerCase(Locale.ROOT);
        return message.contains("access denied:") || message.startsWith("access denied");
    }

    static String formatResourceGroupId(Object rawValue)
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

    static Set<String> extractStringArray(QueryResult queryResult)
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

    static String quoteIdentifier(String identifier)
    {
        return "\"%s\"".formatted(identifier.replace("\"", "\"\""));
    }

    static String qualifiedTableName(String catalog, String schema, String table)
    {
        return "%s.%s.%s".formatted(quoteIdentifier(catalog), quoteIdentifier(schema), quoteIdentifier(table));
    }

    static String defaultIfBlank(String value, String fallback)
    {
        if (value == null || value.isBlank()) {
            return fallback;
        }
        return value;
    }

    private CheckResult buildFailureCheck(
            String checkId,
            String profile,
            QuirkOverride override,
            long startNanos,
            Exception exception,
            boolean unsupported)
    {
        long elapsedMs = ObjectMappers.roundDurationMs((System.nanoTime() - startNanos) / NANOS_PER_MILLISECOND);
        if (override != null && override.brokenUpstream() != null) {
            String reason = override.brokenUpstream();
            return new CheckResult(checkId, profile, SupportState.BROKEN_UPSTREAM, elapsedMs, reason, ImmutableList.of(reason));
        }
        SupportState state = unsupported ? SupportState.UNSUPPORTED : SupportState.FAILED;
        String rawMessage = exception.getMessage() == null ? exception.getClass().getSimpleName() : exception.getMessage();
        String message = ObjectMappers.stripTrinoQueryIds(rawMessage);
        if (message.length() > MAX_ERROR_MESSAGE_LENGTH) {
            message = message.substring(0, MAX_ERROR_MESSAGE_LENGTH);
        }
        return new CheckResult(checkId, profile, state, elapsedMs, message, null);
    }

    private static SSLContext createTrustAllSslContext()
            throws SQLException
    {
        TrustManager[] trustAll = new TrustManager[] {
                new X509TrustManager()
                {
                    @Override
                    public void checkClientTrusted(X509Certificate[] chain, String authType) {}

                    @Override
                    public void checkServerTrusted(X509Certificate[] chain, String authType) {}

                    @Override
                    public X509Certificate[] getAcceptedIssuers()
                    {
                        return new X509Certificate[0];
                    }
                },
        };
        try {
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, trustAll, new SecureRandom());
            return context;
        }
        catch (GeneralSecurityException exception) {
            throw new SQLException("Failed to initialize container TLS context: %s".formatted(exception.getMessage()), exception);
        }
    }

    @FunctionalInterface
    interface SqlProbe
    {
        Observed run()
                throws SQLException;
    }

    enum DropResult
    {
        SUCCEEDED,
        UNSUPPORTED,
        FAILED,
    }

    record Observed(SupportState state, String detail) {}

    record ColumnDefinition(String name, String type) {}

    record QueryResult(List<ColumnDefinition> columns, List<List<Object>> rows) {}
}

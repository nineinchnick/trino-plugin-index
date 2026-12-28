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
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import io.trino.jdbc.Row;
import io.trino.jdbc.RowField;
import pl.net.was.trinoverify.model.ObjectMappers;
import pl.net.was.trinoverify.model.PluginDescriptor;
import pl.net.was.trinoverify.model.PluginDescriptor.AuthProbeConfig;
import pl.net.was.trinoverify.model.PluginDescriptor.DeclaredCapability;
import pl.net.was.trinoverify.model.PluginDescriptor.DmlProbeConfig;
import pl.net.was.trinoverify.model.PluginDescriptor.VerifyConfig;
import pl.net.was.trinoverify.model.QuirksFile.QuirkOverride;
import pl.net.was.trinoverify.model.SupportState;
import pl.net.was.trinoverify.model.VerificationReport.CapabilityResult;
import pl.net.was.trinoverify.model.VerificationReport.CheckResult;
import pl.net.was.trinoverify.model.VerificationReport.TypeMappingResult;
import pl.net.was.trinoverify.verify.ContainerEnvironmentManager.ManagedEnvironment;
import pl.net.was.trinoverify.verify.SqlProbeExecutor.ColumnDefinition;
import pl.net.was.trinoverify.verify.SqlProbeExecutor.DropResult;
import pl.net.was.trinoverify.verify.SqlProbeExecutor.Observed;
import pl.net.was.trinoverify.verify.SqlProbeExecutor.QueryResult;
import pl.net.was.trinoverify.verify.VerificationRunner.PlanAnalysis;

import java.math.BigDecimal;
import java.sql.Array;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Struct;
import java.sql.Time;
import java.sql.Timestamp;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.OffsetDateTime;
import java.time.OffsetTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static java.util.Objects.requireNonNull;
import static pl.net.was.trinoverify.verify.SqlProbeExecutor.DEFAULT_MAX_ROWS;
import static pl.net.was.trinoverify.verify.SqlProbeExecutor.SAMPLE_QUERY_MAX_ROWS;
import static pl.net.was.trinoverify.verify.SqlProbeExecutor.TABLE_FUNCTION_MAX_ROWS;
import static pl.net.was.trinoverify.verify.SqlProbeExecutor.qualifiedTableName;
import static pl.net.was.trinoverify.verify.SqlProbeExecutor.quoteIdentifier;

final class ConnectorProbeSuite
{
    private static final int TEMP_SUFFIX_LENGTH = 12;
    private static final int TYPE_TEMP_SUFFIX_LENGTH = 8;
    private static final double FLOAT_TOLERANCE = 1e-4;

    private static final Pattern SAFE_SQL_LITERAL = Pattern.compile(
            "^(?:-?\\d+(?:\\.\\d+)?|true|false|'(?:[^']|'')*'|DATE\\s+'\\d{4}-\\d{2}-\\d{2}'|TIMESTAMP\\s+'[^';-]+')$",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern TABLE_FUNCTION_INVOCATION = Pattern.compile("\\btable\\s*\\(", Pattern.CASE_INSENSITIVE);
    private static final Pattern INTERVAL_DAY_SECOND_PATTERN = Pattern.compile("(?:^|\\D)1\\s+0?2:03:04\\.567");
    private static final Pattern TRINO_TIMESTAMPTZ_STRING = Pattern.compile(
            "^(\\d{4}-\\d{2}-\\d{2})[ T](\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?)\\s+(.+)$");
    private static final Pattern TRINO_TIMETZ_STRING = Pattern.compile(
            "^(\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?)([+-]\\d{2}:?\\d{2}|Z)$");

    private static final byte[] EXPECTED_VARBINARY = new byte[] {(byte) 0xDE, (byte) 0xAD, (byte) 0xBE, (byte) 0xEF};
    private static final LocalTime EXPECTED_LOCAL_TIME = LocalTime.of(12, 34, 56, 789_000_000);
    private static final OffsetTime EXPECTED_UTC_TIME = OffsetTime.of(12, 34, 56, 789_000_000, ZoneOffset.UTC);
    private static final Instant EXPECTED_INSTANT = Instant.parse("2026-01-15T12:34:56.789Z");
    private static final DateTimeFormatter LOCAL_TIMESTAMP_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss[.SSSSSSSSS][.SSSSSS][.SSS]");

    private static final List<TypeProbe> TYPE_PROBES = ImmutableList.of(
            new TypeProbe("boolean", "BOOLEAN", "true", false, value -> Boolean.TRUE.equals(value)),
            new TypeProbe("tinyint", "TINYINT", "TINYINT '7'", false, value -> exactIntegralEquals(value, 7)),
            new TypeProbe("smallint", "SMALLINT", "SMALLINT '123'", false, value -> exactIntegralEquals(value, 123)),
            new TypeProbe("integer", "INTEGER", "42", false, value -> exactIntegralEquals(value, 42)),
            new TypeProbe("bigint", "BIGINT", "BIGINT '9000000000'", false, value -> exactIntegralEquals(value, 9_000_000_000L)),
            new TypeProbe("real", "REAL", "REAL '1.5'", false, value -> doubleClose(value, 1.5)),
            new TypeProbe("double", "DOUBLE", "DOUBLE '3.25'", false, value -> doubleClose(value, 3.25)),
            new TypeProbe("decimal", "DECIMAL(10, 2)", "DECIMAL '123.45'", false, value -> decimalEquals(value, "123.45")),
            new TypeProbe("decimal_38", "DECIMAL(38, 10)", "DECIMAL '12345678901234567890.1234567890'", false, value -> decimalEquals(value, "12345678901234567890.1234567890")),
            new TypeProbe("varchar", "VARCHAR", "'trino'", false, value -> "trino".equals(value)),
            new TypeProbe("char", "CHAR(5)", "CAST('abc' AS CHAR(5))", false, value -> value instanceof String text && text.trim().equals("abc")),
            new TypeProbe("varbinary", "VARBINARY", "X'deadbeef'", false, ConnectorProbeSuite::bytesMatchExpected),
            new TypeProbe("date", "DATE", "DATE '2026-01-15'", false, value -> value != null && value.toString().equals("2026-01-15")),
            new TypeProbe("time", "TIME(3)", "TIME '12:34:56.789'", false, ConnectorProbeSuite::matchesTimeWithMillis),
            new TypeProbe("timetz_3", "TIME(3) WITH TIME ZONE", "TIME '12:34:56.789+00:00'", false, ConnectorProbeSuite::matchesTimeTz),
            new TypeProbe("timestamp_0", "TIMESTAMP(0)", "TIMESTAMP '2026-01-15 12:34:56'", false, value -> value != null && value.toString().contains("2026-01-15") && value.toString().contains("12:34:56")),
            new TypeProbe("timestamp_3", "TIMESTAMP(3)", "TIMESTAMP '2026-01-15 12:34:56.789'", false, value -> value != null && value.toString().contains("2026-01-15") && value.toString().contains("12:34:56.789")),
            new TypeProbe("timestamp_6", "TIMESTAMP(6)", "TIMESTAMP '2026-01-15 12:34:56.123456'", false, value -> value != null && value.toString().contains("2026-01-15") && value.toString().contains("12:34:56.123456")),
            new TypeProbe("timestamp_9", "TIMESTAMP(9)", "TIMESTAMP '2026-01-15 12:34:56.123456789'", false, value -> value != null && value.toString().contains("2026-01-15") && value.toString().contains("12:34:56.123456789")),
            new TypeProbe("timestamptz_3", "TIMESTAMP(3) WITH TIME ZONE", "TIMESTAMP '2026-01-15 12:34:56.789 UTC'", false, ConnectorProbeSuite::matchesTimestampTz),
            new TypeProbe("interval_ym", "INTERVAL YEAR TO MONTH", "INTERVAL '1-2' YEAR TO MONTH", false, value -> value != null && value.toString().contains("1-2")),
            new TypeProbe("interval_ds", "INTERVAL DAY TO SECOND", "INTERVAL '1 02:03:04.567' DAY TO SECOND", false, ConnectorProbeSuite::matchesIntervalDayToSecond),
            new TypeProbe("json", "JSON", "JSON '{\"k\":1}'", false, value -> value != null && value.toString().replace(" ", "").equals("{\"k\":1}")),
            new TypeProbe("ipaddress", "IPADDRESS", "IPADDRESS '192.0.2.1'", false, value -> value != null && "192.0.2.1".equals(value.toString())),
            new TypeProbe("array", "ARRAY(INTEGER)", "ARRAY[1, 2, 3]", true, ConnectorProbeSuite::matchesExpectedArray),
            new TypeProbe("map", "MAP(VARCHAR, INTEGER)", "MAP(ARRAY['a'], ARRAY[1])", true, ConnectorProbeSuite::matchesExpectedMap),
            new TypeProbe("row", "ROW(a INTEGER, b VARCHAR)", "CAST(ROW(1, 'x') AS ROW(a INTEGER, b VARCHAR))", true, ConnectorProbeSuite::matchesExpectedRow),
            new TypeProbe("nested_complex", "ARRAY(ROW(id INTEGER, name VARCHAR))", "ARRAY[CAST(ROW(1, 'x') AS ROW(id INTEGER, name VARCHAR))]", true, ConnectorProbeSuite::matchesExpectedNestedComplex),
            new TypeProbe("uuid", "UUID", "UUID '12151fd2-7586-11e9-8f9e-2a86e4085a59'", false, value -> value != null && "12151fd2-7586-11e9-8f9e-2a86e4085a59".equalsIgnoreCase(value.toString())));

    private final SqlProbeExecutor executor;

    ConnectorProbeSuite(SqlProbeExecutor executor)
    {
        this.executor = requireNonNull(executor, "executor is null");
    }

    Map<String, CapabilityResult> execute(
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
        List<String> profiles = descriptor.effectiveProfiles();
        VerifyConfig verifyConfig = descriptor.verifyConfig();
        String sampleSchema = verifyConfig != null && verifyConfig.sampleSchema() != null ? verifyConfig.sampleSchema() : "";
        String sampleTable = verifyConfig != null && verifyConfig.sampleTable() != null ? verifyConfig.sampleTable() : "";
        String effectiveScratch = VerificationRunner.resolveScratchSchema(liveExternal, scratchSchemaArgument, verifyConfig);

        Map<String, CapabilityResult> capabilities = new LinkedHashMap<>();
        LifecycleInfo lifecycle = runLifecycleProfile(connection, catalog, sampleSchema, sampleTable, effectiveScratch, liveExternal, quirks, checks);
        if (!lifecycle.catalogFound()) {
            for (String key : ObjectMappers.CANONICAL_CAPABILITY_KEYS) {
                capabilities.put(key, CapabilityResult.of(
                        SupportState.FAILED,
                        "lifecycle",
                        ImmutableList.of("Catalog '%s' was not found in SHOW CATALOGS".formatted(catalog)),
                        null));
            }
            return ImmutableMap.copyOf(capabilities);
        }

        String effectiveSchema = !sampleSchema.isBlank() ? sampleSchema : lifecycle.schema();
        String effectiveTable = !sampleTable.isBlank() ? sampleTable : lifecycle.table();
        String createdProbeTable = null;
        boolean controlledInsertedData = false;
        boolean supportsCreateTable = false;
        CheckResult analyzeCheck = null;

        if (profiles.contains("dml-ddl")) {
            String targetSchema = !effectiveScratch.isBlank() ? effectiveScratch : (liveExternal ? "" : effectiveSchema);
            if (targetSchema.isBlank()) {
                List<String> caveats = ImmutableList.of("Skipped on live cluster without explicit --scratch-schema");
                capabilities.put("dml_write", CapabilityResult.of(SupportState.UNKNOWN, "dml-ddl", caveats, null));
                capabilities.put("ddl", CapabilityResult.of(SupportState.UNKNOWN, "dml-ddl", caveats, null));
                capabilities.put("views_mv", CapabilityResult.of(SupportState.UNKNOWN, "dml-ddl", caveats, null));
                capabilities.put("transactions", CapabilityResult.of(SupportState.UNKNOWN, "dml-ddl", caveats, null));
            }
            else {
                boolean keepSample = effectiveTable.isBlank() && (profiles.contains("readonly") || profiles.contains("relational"));
                DmlProfileResult dmlResult = runDmlDdlProfile(
                        connection,
                        catalog,
                        targetSchema,
                        verifyConfig,
                        quirks,
                        checks,
                        capabilities,
                        typeMappings,
                        keepSample,
                        liveExternal,
                        allowCustomWriteSql);
                createdProbeTable = dmlResult.probeTable();
                controlledInsertedData = createdProbeTable != null && dmlResult.insertedRowsSurvive();
                supportsCreateTable = dmlResult.createTableSucceeded();
                analyzeCheck = dmlResult.analyzeCheck();
            }
        }

        try {
            String probeSchema = effectiveSchema;
            String probeTable = effectiveTable;
            List<ColumnDefinition> probeColumns = lifecycle.columns();
            if (probeTable.isBlank() && createdProbeTable != null) {
                probeSchema = !effectiveScratch.isBlank() ? effectiveScratch : effectiveSchema;
                probeTable = createdProbeTable;
                probeColumns = ImmutableList.of(new ColumnDefinition("id", "integer"), new ColumnDefinition("name", "varchar"));
            }

            if (profiles.contains("readonly") && !probeSchema.isBlank() && !probeTable.isBlank()) {
                runReadonlyProfile(
                        connection,
                        catalog,
                        probeSchema,
                        probeTable,
                        probeColumns,
                        verifyConfig,
                        quirks,
                        checks,
                        capabilities,
                        controlledInsertedData,
                        allowCustomSql,
                        analyzeCheck,
                        supportsCreateTable);
                runLimitAndTopNProbes(connection, catalog, probeSchema, probeTable, probeColumns, quirks, checks, capabilities);
                if (typeMappings.isEmpty() && !probeColumns.isEmpty()) {
                    runExistingTableTypeProbes(
                            connection,
                            catalog,
                            probeSchema,
                            probeTable,
                            probeColumns,
                            quirks,
                            checks,
                            typeMappings,
                            capabilities);
                }
            }
            else if (!profiles.contains("readonly")) {
                capabilities.put("read", CapabilityResult.of(SupportState.NA, "readonly", ImmutableList.of("Not a read connector"), null));
                capabilities.put("filter_pushdown", CapabilityResult.of(SupportState.NA, "readonly", null, null));
                capabilities.put("projection_pushdown", CapabilityResult.of(SupportState.NA, "readonly", null, null));
                capabilities.put("table_statistics", CapabilityResult.of(SupportState.NA, "readonly", null, null));
                capabilities.put("time_travel", CapabilityResult.of(SupportState.NA, "readonly", null, null));
            }
            else {
                List<String> noTable = ImmutableList.of("No sample table available");
                capabilities.putIfAbsent("read", CapabilityResult.of(SupportState.UNKNOWN, "readonly", noTable, null));
                capabilities.putIfAbsent("filter_pushdown", CapabilityResult.of(SupportState.UNKNOWN, "readonly", noTable, null));
                capabilities.putIfAbsent("projection_pushdown", CapabilityResult.of(SupportState.UNKNOWN, "readonly", noTable, null));
                capabilities.putIfAbsent("table_statistics", CapabilityResult.of(SupportState.UNKNOWN, "readonly", noTable, null));
                capabilities.putIfAbsent("time_travel", CapabilityResult.of(SupportState.UNKNOWN, "readonly", noTable, null));
            }

            boolean probeRelational = profiles.contains("relational") || profiles.contains("readonly");
            if (probeRelational && !probeSchema.isBlank() && !probeTable.isBlank()) {
                runRelationalProfile(connection, catalog, probeSchema, probeTable, probeColumns, verifyConfig, quirks, checks, capabilities);
                capabilities.putIfAbsent("complex_types", CapabilityResult.of(
                        SupportState.UNKNOWN,
                        "relational",
                        ImmutableList.of("No CREATE TABLE or complex-type sample columns available to probe"),
                        null));
            }
            else if (!probeRelational) {
                for (String key : ImmutableList.of("limit_pushdown", "aggregation_pushdown", "join_pushdown", "complex_types", "dynamic_filtering")) {
                    capabilities.putIfAbsent(key, CapabilityResult.of(SupportState.NA, "relational", null, null));
                }
            }
            else {
                List<String> noTable = ImmutableList.of("No sample table available");
                for (String key : ImmutableList.of("limit_pushdown", "aggregation_pushdown", "join_pushdown", "complex_types", "dynamic_filtering")) {
                    capabilities.putIfAbsent(key, CapabilityResult.of(SupportState.UNKNOWN, "relational", noTable, null));
                }
            }

            if (verifyConfig != null && verifyConfig.authProbe() != null) {
                runAuthProbe(verifyConfig.authProbe(), environment, capabilities, quirks, checks);
            }

            if (!probeSchema.isBlank() && !probeTable.isBlank() && profiles.contains("readonly")) {
                String fteScratch = !effectiveScratch.isBlank() ? effectiveScratch : (liveExternal ? "" : probeSchema);
                CapabilityResult dmlCapability = capabilities.get("dml_write");
                boolean connectorSupportsWrites = supportsCreateTable
                        || (dmlCapability != null
                        && (dmlCapability.state() == SupportState.FULL || dmlCapability.state() == SupportState.PARTIAL));
                DeclaredCapability declaredFte = descriptor.effectiveDeclaredCapabilities().get("fte");
                runFteProfile(
                        connection,
                        catalog,
                        probeSchema,
                        probeTable,
                        fteScratch,
                        supportsCreateTable && !liveExternal,
                        connectorSupportsWrites,
                        declaredFte,
                        quirks,
                        checks,
                        capabilities);
            }
        }
        finally {
            if (createdProbeTable != null) {
                String dropSchema = !effectiveScratch.isBlank() ? effectiveScratch : effectiveSchema;
                executor.safeDrop(connection, "TABLE", qualifiedTableName(catalog, dropSchema, createdProbeTable), checks, "dml_ddl.cleanup_sample_table");
            }
        }

        if (!profiles.contains("dml-ddl")) {
            capabilities.putIfAbsent("dml_write", CapabilityResult.of(SupportState.NA, "dml-ddl", null, null));
            capabilities.putIfAbsent("ddl", CapabilityResult.of(SupportState.NA, "dml-ddl", null, null));
            capabilities.putIfAbsent("views_mv", CapabilityResult.of(SupportState.NA, "dml-ddl", null, null));
            capabilities.putIfAbsent("transactions", CapabilityResult.of(SupportState.NA, "dml-ddl", null, null));
        }

        if (verifyConfig != null && verifyConfig.sampleFunctionQuery() != null && !verifyConfig.sampleFunctionQuery().isBlank()) {
            runConnectorSampleFunctionCheck(connection, verifyConfig, quirks, checks, liveExternal, allowCustomSql);
        }

        if (profiles.contains("functions")) {
            runFunctionsProfile(connection, catalog, verifyConfig, quirks, checks, capabilities, liveExternal, allowCustomSql);
        }
        else {
            capabilities.put("table_functions", CapabilityResult.of(SupportState.NA, "functions", null, null));
        }

        for (Map.Entry<String, DeclaredCapability> entry : descriptor.effectiveDeclaredCapabilities().entrySet()) {
            if (!capabilities.containsKey(entry.getKey())) {
                DeclaredCapability declared = entry.getValue();
                capabilities.put(entry.getKey(), CapabilityResult.of(
                        declared.state(),
                        null,
                        declared.caveats(),
                        "Declared in plugin.yaml"));
            }
        }
        capabilities.putIfAbsent("fte", CapabilityResult.of(SupportState.UNKNOWN, "lifecycle", null, null));
        return ImmutableMap.copyOf(capabilities);
    }

    static CapabilityResult aggregateLimitTopNCapability(CheckResult limitCheck, CheckResult topNCheck)
    {
        List<String> caveats = new ArrayList<>();
        if (limitCheck.caveats() != null) {
            caveats.addAll(limitCheck.caveats());
        }
        if (topNCheck != null && topNCheck.caveats() != null) {
            caveats.addAll(topNCheck.caveats());
        }

        if (limitCheck.state() == SupportState.FAILED || (topNCheck != null && topNCheck.state() == SupportState.FAILED)) {
            return CapabilityResult.of(SupportState.FAILED, "relational", caveats.isEmpty() ? null : caveats, limitCheck.detail());
        }
        if (limitCheck.state() == SupportState.FULL && (topNCheck == null || topNCheck.state() == SupportState.FULL)) {
            String evidence = topNCheck != null
                    ? "LIMIT and TopN (ORDER BY ... LIMIT) pushed down into TableScan"
                    : limitCheck.detail();
            return CapabilityResult.of(SupportState.FULL, "relational", caveats.isEmpty() ? null : caveats, evidence);
        }
        if (limitCheck.state() == SupportState.FULL && topNCheck != null) {
            caveats.add(describeTopNShortfall(topNCheck.state()));
            return CapabilityResult.of(SupportState.PARTIAL, "relational", caveats, limitCheck.detail());
        }
        if (topNCheck != null && topNCheck.state() == SupportState.FULL) {
            caveats.add(describeLimitShortfall(limitCheck.state()));
            return CapabilityResult.of(SupportState.PARTIAL, "relational", caveats, topNCheck.detail());
        }
        if (limitCheck.state() == SupportState.PARTIAL || (topNCheck != null && topNCheck.state() == SupportState.PARTIAL)) {
            if (limitCheck.state() != SupportState.PARTIAL) {
                caveats.add(describeLimitShortfall(limitCheck.state()));
            }
            if (topNCheck != null && topNCheck.state() != SupportState.PARTIAL) {
                caveats.add(describeTopNShortfall(topNCheck.state()));
            }
            return CapabilityResult.of(SupportState.PARTIAL, "relational", caveats.isEmpty() ? null : caveats, limitCheck.detail());
        }
        return CapabilityResult.of(limitCheck.state(), "relational", caveats.isEmpty() ? null : caveats, limitCheck.detail());
    }

    static CapabilityResult aggregateDmlWriteCapability(
            CheckResult insertCheck,
            CheckResult deleteCheck,
            CheckResult updateCheck,
            CheckResult mergeCheck)
    {
        Map<String, CheckResult> ops = new LinkedHashMap<>();
        if (insertCheck != null) {
            ops.put("INSERT", insertCheck);
        }
        if (deleteCheck != null) {
            ops.put("DELETE", deleteCheck);
        }
        if (updateCheck != null) {
            ops.put("UPDATE", updateCheck);
        }
        if (mergeCheck != null) {
            ops.put("MERGE", mergeCheck);
        }
        if (ops.isEmpty()) {
            return CapabilityResult.of(SupportState.UNSUPPORTED, "dml-ddl", ImmutableList.of("No DML write probes executed"), null);
        }

        List<String> fullOps = new ArrayList<>();
        List<String> partialOps = new ArrayList<>();
        List<String> caveats = new ArrayList<>();
        boolean anyFailed = false;
        boolean anyBrokenUpstream = false;

        for (Map.Entry<String, CheckResult> entry : ops.entrySet()) {
            String opName = entry.getKey();
            CheckResult check = entry.getValue();
            if (check.caveats() != null) {
                caveats.addAll(check.caveats());
            }
            switch (check.state()) {
                case FULL -> fullOps.add(opName);
                case PARTIAL -> {
                    partialOps.add(opName);
                    if (check.caveats() == null || check.caveats().isEmpty()) {
                        caveats.add("%s partially supported (%s)".formatted(opName, check.detail()));
                    }
                }
                case FAILED -> {
                    anyFailed = true;
                    caveats.add("%s failed: %s".formatted(opName, check.detail()));
                }
                case BROKEN_UPSTREAM -> {
                    anyBrokenUpstream = true;
                    if (check.caveats() == null || check.caveats().isEmpty()) {
                        caveats.add("%s broken upstream: %s".formatted(opName, check.detail()));
                    }
                }
                case INCONCLUSIVE -> caveats.add("%s inconclusive: %s".formatted(opName, check.detail()));
                case UNSUPPORTED, NA, UNKNOWN -> caveats.add("%s unsupported or unverified".formatted(opName));
            }
        }

        if (fullOps.size() == 4 && caveats.isEmpty()) {
            return CapabilityResult.of(SupportState.FULL, "dml-ddl", null, "Verified INSERT, DELETE, UPDATE, MERGE row mutations");
        }
        if (!fullOps.isEmpty() || !partialOps.isEmpty()) {
            List<String> verifiedOps = new ArrayList<>(fullOps);
            verifiedOps.addAll(partialOps);
            if (ops.size() < 4) {
                for (String expected : ImmutableList.of("INSERT", "DELETE", "UPDATE", "MERGE")) {
                    if (!ops.containsKey(expected)) {
                        caveats.add("%s not configured or unverified".formatted(expected));
                    }
                }
            }
            return CapabilityResult.of(
                    SupportState.PARTIAL,
                    "dml-ddl",
                    caveats.isEmpty() ? null : caveats,
                    "Verified %s row mutation(s)".formatted(String.join(", ", verifiedOps)));
        }
        if (anyFailed) {
            return CapabilityResult.of(SupportState.FAILED, "dml-ddl", caveats, "DML write probes failed");
        }
        if (anyBrokenUpstream) {
            return CapabilityResult.of(SupportState.BROKEN_UPSTREAM, "dml-ddl", caveats, "DML write probes broken upstream");
        }
        return CapabilityResult.of(SupportState.UNSUPPORTED, "dml-ddl", caveats, "INSERT/UPDATE/DELETE/MERGE probes");
    }

    static CapabilityResult aggregateDdlCapability(
            CheckResult createCheck,
            CheckResult alterCheck,
            CheckResult truncateCheck,
            CheckResult schemaCheck,
            DropResult tableDropResult)
    {
        if (createCheck.state() != SupportState.FULL && createCheck.state() != SupportState.PARTIAL) {
            if (schemaCheck != null && (schemaCheck.state() == SupportState.FULL || schemaCheck.state() == SupportState.PARTIAL)) {
                List<String> caveats = new ArrayList<>();
                caveats.add("CREATE TABLE %s".formatted(createCheck.state().name().toLowerCase(Locale.ROOT)));
                if (schemaCheck.caveats() != null) {
                    caveats.addAll(schemaCheck.caveats());
                }
                return CapabilityResult.of(
                        SupportState.PARTIAL,
                        "dml-ddl",
                        caveats,
                        schemaCheck.detail() != null ? schemaCheck.detail() : "Verified CREATE/DROP SCHEMA");
            }
            return CapabilityResult.of(createCheck.state(), "dml-ddl", createCheck.caveats(), createCheck.detail());
        }

        List<String> caveats = new ArrayList<>();
        if (createCheck.caveats() != null) {
            caveats.addAll(createCheck.caveats());
        }
        if (tableDropResult == DropResult.UNSUPPORTED) {
            caveats.add("DROP TABLE unsupported");
        }
        else if (tableDropResult == DropResult.FAILED) {
            caveats.add("DROP TABLE failed");
        }

        boolean allSubFull = createCheck.state() == SupportState.FULL && tableDropResult != DropResult.UNSUPPORTED && tableDropResult != DropResult.FAILED;
        allSubFull &= collectDdlSubCheck("ALTER TABLE", alterCheck, caveats);
        allSubFull &= collectDdlSubCheck("TRUNCATE TABLE", truncateCheck, caveats);
        allSubFull &= collectDdlSubCheck("CREATE/DROP SCHEMA", schemaCheck, caveats);

        if (allSubFull && caveats.isEmpty()) {
            return CapabilityResult.of(
                    SupportState.FULL,
                    "dml-ddl",
                    null,
                    "Verified CREATE/DROP TABLE, ALTER TABLE, TRUNCATE, CREATE/DROP SCHEMA");
        }
        return CapabilityResult.of(
                SupportState.PARTIAL,
                "dml-ddl",
                caveats.isEmpty() ? null : caveats,
                "CREATE TABLE verified with partial DDL support");
    }

    static CapabilityResult aggregateViewsMvCapability(CheckResult viewCheck, CheckResult mvCheck)
    {
        List<String> caveats = new ArrayList<>();
        if (viewCheck.caveats() != null) {
            caveats.addAll(viewCheck.caveats());
        }
        if (mvCheck.caveats() != null) {
            caveats.addAll(mvCheck.caveats());
        }

        boolean viewFull = viewCheck.state() == SupportState.FULL;
        boolean mvFull = mvCheck.state() == SupportState.FULL;
        boolean viewAny = viewFull || viewCheck.state() == SupportState.PARTIAL;
        boolean mvAny = mvFull || mvCheck.state() == SupportState.PARTIAL;

        if (viewFull && mvFull && caveats.isEmpty()) {
            return CapabilityResult.of(
                    SupportState.FULL,
                    "dml-ddl",
                    null,
                    "Verified CREATE/DROP VIEW and CREATE/REFRESH/DROP MATERIALIZED VIEW");
        }
        if (viewAny && mvAny) {
            if (!viewFull) {
                caveats.add("VIEW support partial: %s".formatted(viewCheck.detail()));
            }
            if (!mvFull) {
                caveats.add("Materialized View support partial: %s".formatted(mvCheck.detail()));
            }
            return CapabilityResult.of(SupportState.PARTIAL, "dml-ddl", caveats, "Partial VIEW and Materialized View support");
        }
        if (viewAny) {
            caveats.add("Materialized Views %s: %s".formatted(mvCheck.state().jsonValue(), mvCheck.detail()));
            return CapabilityResult.of(SupportState.PARTIAL, "dml-ddl", caveats, "CREATE VIEW probe");
        }
        if (mvAny) {
            caveats.add("CREATE VIEW %s: %s".formatted(viewCheck.state().jsonValue(), viewCheck.detail()));
            return CapabilityResult.of(SupportState.PARTIAL, "dml-ddl", caveats, "CREATE MATERIALIZED VIEW probe");
        }
        if (viewCheck.state() == SupportState.FAILED || mvCheck.state() == SupportState.FAILED) {
            return CapabilityResult.of(SupportState.FAILED, "dml-ddl", caveats.isEmpty() ? null : caveats, viewCheck.detail());
        }
        if (viewCheck.state() == SupportState.BROKEN_UPSTREAM || mvCheck.state() == SupportState.BROKEN_UPSTREAM) {
            return CapabilityResult.of(SupportState.BROKEN_UPSTREAM, "dml-ddl", caveats.isEmpty() ? null : caveats, viewCheck.detail());
        }
        return CapabilityResult.of(viewCheck.state(), "dml-ddl", caveats.isEmpty() ? null : caveats, viewCheck.detail());
    }

    static CapabilityResult aggregateFteCapability(
            CheckResult fteRead,
            CheckResult fteWrite,
            boolean connectorSupportsWrites,
            DeclaredCapability declaredFte)
    {
        if (fteRead.state() != SupportState.FULL) {
            return CapabilityResult.of(fteRead.state(), "fte", fteRead.caveats(), fteRead.detail());
        }

        List<String> caveats = new ArrayList<>();
        if (fteRead.caveats() != null) {
            caveats.addAll(fteRead.caveats());
        }
        if (fteWrite != null && fteWrite.caveats() != null) {
            caveats.addAll(fteWrite.caveats());
        }

        if (fteWrite != null && fteWrite.state() == SupportState.FULL) {
            return CapabilityResult.of(
                    caveats.isEmpty() ? SupportState.FULL : SupportState.PARTIAL,
                    "fte",
                    caveats.isEmpty() ? null : caveats,
                    "Task-level FTE read and write verified (retry_policy=TASK)");
        }
        if (fteWrite != null) {
            caveats.add("Task-level FTE read verified; FTE write %s".formatted(fteWrite.state().jsonValue()));
            return CapabilityResult.of(SupportState.PARTIAL, "fte", caveats, fteRead.detail());
        }
        if (connectorSupportsWrites) {
            caveats.add("Task-level FTE read verified; FTE write was not probed");
            if (declaredFte != null && declaredFte.caveats() != null) {
                caveats.addAll(declaredFte.caveats());
            }
            return CapabilityResult.of(SupportState.PARTIAL, "fte", caveats, fteRead.detail());
        }
        if (declaredFte != null && declaredFte.state() == SupportState.PARTIAL && declaredFte.caveats() != null) {
            caveats.addAll(declaredFte.caveats());
            return CapabilityResult.of(SupportState.PARTIAL, "fte", caveats, fteRead.detail());
        }
        return CapabilityResult.of(
                caveats.isEmpty() ? SupportState.FULL : SupportState.PARTIAL,
                "fte",
                caveats.isEmpty() ? null : caveats,
                "Task-level FTE read verified on read-only connector (retry_policy=TASK)");
    }

    static CapabilityResult aggregateTableStatisticsCapability(
            CheckResult statsCheck,
            CheckResult analyzeCheck,
            boolean supportsCreateTable)
    {
        List<String> caveats = new ArrayList<>();
        if (statsCheck.caveats() != null) {
            caveats.addAll(statsCheck.caveats());
        }
        if (analyzeCheck != null && analyzeCheck.caveats() != null) {
            caveats.addAll(analyzeCheck.caveats());
        }

        boolean statsOk = statsCheck.state() == SupportState.FULL;
        boolean analyzeOk = analyzeCheck != null && analyzeCheck.state() == SupportState.FULL;

        if (statsOk && (analyzeOk || !supportsCreateTable)) {
            String evidence = analyzeOk
                    ? "Verified SHOW STATS and ANALYZE"
                    : statsCheck.detail();
            return CapabilityResult.of(
                    caveats.isEmpty() ? SupportState.FULL : SupportState.PARTIAL,
                    "readonly",
                    caveats.isEmpty() ? null : caveats,
                    evidence);
        }
        if (statsOk) {
            caveats.add("SHOW STATS returned statistics; ANALYZE unsupported or unverified");
            return CapabilityResult.of(SupportState.PARTIAL, "readonly", caveats, statsCheck.detail());
        }
        if (analyzeOk) {
            caveats.add("ANALYZE succeeded; SHOW STATS returned no populated statistics");
            return CapabilityResult.of(SupportState.PARTIAL, "dml-ddl", caveats, analyzeCheck.detail());
        }
        if (statsCheck.state() == SupportState.FAILED || (analyzeCheck != null && analyzeCheck.state() == SupportState.FAILED)) {
            return CapabilityResult.of(SupportState.FAILED, "readonly", caveats.isEmpty() ? null : caveats, statsCheck.detail());
        }
        return CapabilityResult.of(statsCheck.state(), "readonly", caveats.isEmpty() ? null : caveats, statsCheck.detail());
    }

    static Optional<String> resolveProbeSql(String sql, String catalog, String capturedKey)
    {
        String resolved = sql.replace("${catalog}", catalog);
        if (resolved.contains("${key}")) {
            if (capturedKey == null || capturedKey.isBlank()) {
                return Optional.empty();
            }
            resolved = resolved.replace("${key}", capturedKey.replace("'", "''"));
        }
        return Optional.of(resolved);
    }

    static boolean isTableFunctionQuery(String sql)
    {
        return sql != null && TABLE_FUNCTION_INVOCATION.matcher(sql).find();
    }

    static boolean matchesPositiveResult(QueryResult queryResult)
    {
        if (queryResult.rows().isEmpty() || queryResult.rows().getFirst().isEmpty()) {
            return false;
        }
        Object first = queryResult.rows().getFirst().getFirst();
        if (first instanceof Boolean bool) {
            return bool;
        }
        if (first instanceof Number number) {
            return number.longValue() > 0;
        }
        return first != null;
    }

    static boolean matchesZeroResult(QueryResult queryResult)
    {
        if (queryResult.rows().isEmpty()) {
            return true;
        }
        Object first = queryResult.rows().getFirst().isEmpty() ? null : queryResult.rows().getFirst().getFirst();
        if (first instanceof Number number) {
            return number.longValue() == 0;
        }
        return false;
    }

    static boolean matchesTimeWithMillis(Object value)
    {
        if (value == null) {
            return false;
        }
        if (value instanceof LocalTime localTime) {
            return localTime.equals(EXPECTED_LOCAL_TIME);
        }
        if (value instanceof Time sqlTime) {
            return sqlTime.toLocalTime().equals(LocalTime.of(12, 34, 56))
                    && Math.floorMod(sqlTime.getTime(), 1_000L) == 789L;
        }
        return value.toString().trim().equals("12:34:56.789");
    }

    static boolean matchesTimeTz(Object value)
    {
        if (value == null) {
            return false;
        }
        if (value instanceof OffsetTime offsetTime) {
            return offsetTime.withOffsetSameInstant(ZoneOffset.UTC).equals(EXPECTED_UTC_TIME);
        }
        String text = value.toString().trim();
        Matcher matcher = TRINO_TIMETZ_STRING.matcher(text);
        if (!matcher.matches()) {
            return false;
        }
        String offsetText = matcher.group(2);
        if (offsetText.length() == 5 && !offsetText.contains(":")) {
            offsetText = offsetText.substring(0, 3) + ":" + offsetText.substring(3);
        }
        try {
            LocalTime localTime = LocalTime.parse(matcher.group(1));
            ZoneOffset offset = ZoneOffset.of(offsetText);
            return OffsetTime.of(localTime, offset).withOffsetSameInstant(ZoneOffset.UTC).equals(EXPECTED_UTC_TIME);
        }
        catch (DateTimeParseException ignored) {
            return false;
        }
    }

    static boolean matchesTimestampTz(Object value)
    {
        if (value == null) {
            return false;
        }
        if (value instanceof Instant instant) {
            return instant.equals(EXPECTED_INSTANT);
        }
        if (value instanceof OffsetDateTime offsetDateTime) {
            return offsetDateTime.toInstant().equals(EXPECTED_INSTANT);
        }
        if (value instanceof ZonedDateTime zonedDateTime) {
            return zonedDateTime.toInstant().equals(EXPECTED_INSTANT);
        }
        if (value instanceof Timestamp timestamp) {
            return timestamp.toInstant().equals(EXPECTED_INSTANT);
        }
        String text = value.toString().trim();
        try {
            return Instant.parse(text).equals(EXPECTED_INSTANT);
        }
        catch (DateTimeParseException ignored) {
            // Try offset / named zone formats below
        }
        try {
            return OffsetDateTime.parse(text).toInstant().equals(EXPECTED_INSTANT);
        }
        catch (DateTimeParseException ignored) {
            // Try Trino "YYYY-MM-DD HH:MM:SS.SSS Zone" format
        }
        Matcher matcher = TRINO_TIMESTAMPTZ_STRING.matcher(text);
        if (!matcher.matches()) {
            return false;
        }
        try {
            LocalDateTime localDateTime = LocalDateTime.parse(matcher.group(1) + " " + matcher.group(2), LOCAL_TIMESTAMP_FORMAT);
            ZoneId zone = ZoneId.of(matcher.group(3).trim());
            return localDateTime.atZone(zone).toInstant().equals(EXPECTED_INSTANT);
        }
        catch (DateTimeException ignored) {
            return false;
        }
    }

    static boolean matchesIntervalDayToSecond(Object value)
    {
        return value != null && INTERVAL_DAY_SECOND_PATTERN.matcher(value.toString().trim()).find();
    }

    static boolean matchesExpectedNestedComplex(Object value)
    {
        if (value instanceof Array sqlArray) {
            try {
                Object inner = sqlArray.getArray();
                if (inner instanceof Object[] elements && elements.length == 1) {
                    return matchesExpectedNestedRow(elements[0]);
                }
            }
            catch (SQLException ignored) {
                return false;
            }
        }
        return false;
    }

    private LifecycleInfo runLifecycleProfile(
            Connection connection,
            String catalog,
            String sampleSchema,
            String sampleTable,
            String effectiveScratch,
            boolean liveExternal,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks)
    {
        LifecycleState state = new LifecycleState(sampleTable);
        checks.add(executor.runObservedCheck("lifecycle.show_catalogs", "lifecycle", quirks, () -> probeShowCatalogs(connection, catalog, state)));

        if (!state.catalogFound) {
            return new LifecycleInfo(false, "", "", ImmutableList.of());
        }

        executor.ensureScratchSchema(connection, catalog, effectiveScratch, liveExternal);

        checks.add(executor.runObservedCheck("lifecycle.show_schemas", "lifecycle", quirks, () -> probeShowSchemas(connection, catalog, state)));

        String chosenSchema = !sampleSchema.isBlank() ? sampleSchema : (state.schemas.isEmpty() ? "" : state.schemas.getFirst());

        if (!chosenSchema.isBlank()) {
            checks.add(executor.runObservedCheck("lifecycle.show_tables", "lifecycle", quirks, () -> probeShowTables(connection, catalog, chosenSchema, state)));
        }

        if (!chosenSchema.isBlank() && !state.chosenTable.isBlank()) {
            checks.add(executor.runObservedCheck("lifecycle.describe_table", "lifecycle", quirks, () -> probeDescribeTable(connection, catalog, chosenSchema, state)));
        }
        return new LifecycleInfo(true, chosenSchema, state.chosenTable, ImmutableList.copyOf(state.columns));
    }

    private Observed probeShowCatalogs(Connection connection, String catalog, LifecycleState state)
            throws SQLException
    {
        List<List<Object>> rows = executor.executeQuery(connection, "SHOW CATALOGS", DEFAULT_MAX_ROWS).rows();
        Set<String> catalogs = new LinkedHashSet<>();
        for (List<Object> row : rows) {
            if (!row.isEmpty() && row.getFirst() != null) {
                catalogs.add(row.getFirst().toString().toLowerCase(Locale.ROOT));
            }
        }
        if (catalogs.contains(catalog.toLowerCase(Locale.ROOT))) {
            state.catalogFound = true;
            return new Observed(SupportState.FULL, "Found catalog %s".formatted(catalog));
        }
        return new Observed(SupportState.FAILED, "Catalog '%s' not found; available: %s".formatted(catalog, String.join(", ", catalogs)));
    }

    private Observed probeShowSchemas(Connection connection, String catalog, LifecycleState state)
            throws SQLException
    {
        List<List<Object>> rows = executor.executeQuery(connection, "SHOW SCHEMAS FROM %s".formatted(quoteIdentifier(catalog)), DEFAULT_MAX_ROWS).rows();
        for (List<Object> row : rows) {
            if (!row.isEmpty() && row.getFirst() != null) {
                String schemaName = row.getFirst().toString();
                if (!schemaName.equalsIgnoreCase("information_schema")) {
                    state.schemas.add(schemaName);
                }
            }
        }
        return new Observed(SupportState.FULL, "%d schema(s)".formatted(state.schemas.size()));
    }

    private Observed probeShowTables(Connection connection, String catalog, String chosenSchema, LifecycleState state)
            throws SQLException
    {
        String sql = "SHOW TABLES FROM %s.%s".formatted(quoteIdentifier(catalog), quoteIdentifier(chosenSchema));
        List<List<Object>> rows = executor.executeQuery(connection, sql, DEFAULT_MAX_ROWS).rows();
        if (state.chosenTable.isBlank() && !rows.isEmpty() && !rows.getFirst().isEmpty()) {
            state.chosenTable = String.valueOf(rows.getFirst().getFirst());
        }
        return new Observed(SupportState.FULL, "%d table(s) in %s".formatted(rows.size(), chosenSchema));
    }

    private Observed probeDescribeTable(Connection connection, String catalog, String chosenSchema, LifecycleState state)
            throws SQLException
    {
        String sql = "DESCRIBE %s".formatted(qualifiedTableName(catalog, chosenSchema, state.chosenTable));
        List<List<Object>> rows = executor.executeQuery(connection, sql, DEFAULT_MAX_ROWS).rows();
        for (List<Object> row : rows) {
            if (row.size() >= 2 && row.get(0) != null && row.get(1) != null) {
                state.columns.add(new ColumnDefinition(row.get(0).toString(), row.get(1).toString()));
            }
        }
        return new Observed(SupportState.FULL, "%d column(s)".formatted(state.columns.size()));
    }

    private void runReadonlyProfile(
            Connection connection,
            String catalog,
            String schema,
            String table,
            List<ColumnDefinition> columns,
            VerifyConfig verifyConfig,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            Map<String, CapabilityResult> capabilities,
            boolean controlledInsertedData,
            boolean allowCustomSql,
            CheckResult analyzeCheck,
            boolean supportsCreateTable)
    {
        String qualifiedTable = qualifiedTableName(catalog, schema, table);
        String selectSql = "SELECT * FROM %s LIMIT %d".formatted(qualifiedTable, SAMPLE_QUERY_MAX_ROWS);
        CheckResult readCheck = executor.runObservedCheck("readonly.select_limit", "readonly", quirks, () -> probeSelectLimit(connection, selectSql));
        checks.add(readCheck);
        capabilities.put("read", CapabilityResult.of(readCheck.state(), "readonly", readCheck.caveats(), selectSql));

        CheckResult statsCheck = executor.runObservedCheck("readonly.table_statistics", "readonly", quirks, () -> probeTableStatistics(connection, qualifiedTable));
        checks.add(statsCheck);
        capabilities.put("table_statistics", aggregateTableStatisticsCapability(statsCheck, analyzeCheck, supportsCreateTable));

        CheckResult timeTravelCheck = executor.runObservedCheck("readonly.time_travel", "readonly", quirks, () -> probeTimeTravel(connection, qualifiedTable));
        checks.add(timeTravelCheck);
        capabilities.put("time_travel", CapabilityResult.of(
                timeTravelCheck.state(), "readonly", timeTravelCheck.caveats(), timeTravelCheck.detail()));

        if (columns.size() >= 2) {
            String firstColumn = columns.get(0).name();
            String secondColumn = columns.get(1).name();
            CheckResult pruningCheck = executor.runObservedCheck(
                    "readonly.column_pruning",
                    "readonly",
                    quirks,
                    () -> probeColumnPruning(connection, qualifiedTable, firstColumn, secondColumn));
            checks.add(pruningCheck);
            capabilities.put("projection_pushdown", CapabilityResult.of(
                    pruningCheck.state(), "readonly", pruningCheck.caveats(), pruningCheck.detail()));
        }
        else {
            capabilities.put("projection_pushdown", CapabilityResult.of(
                    SupportState.UNKNOWN, "readonly", ImmutableList.of("Sample table has fewer than 2 columns"), null));
        }

        String filterColumn = verifyConfig != null && verifyConfig.sampleFilterColumn() != null ? verifyConfig.sampleFilterColumn().trim() : "";
        String filterLiteral = verifyConfig != null && verifyConfig.sampleFilterLiteral() != null ? verifyConfig.sampleFilterLiteral().trim() : "";
        if (!filterColumn.isBlank() && !filterLiteral.isBlank()) {
            if (!allowCustomSql && !SAFE_SQL_LITERAL.matcher(filterLiteral).matches()) {
                capabilities.put("filter_pushdown", CapabilityResult.of(
                        SupportState.UNKNOWN,
                        "readonly",
                        ImmutableList.of("Unsafe sample_filter_literal rejected without --allow-custom-sql"),
                        null));
                return;
            }
            CheckResult filterCheck = executor.runObservedCheck(
                    "readonly.filter_pushdown",
                    "readonly",
                    quirks,
                    () -> probeFilterPushdown(connection, qualifiedTable, filterColumn, filterLiteral, controlledInsertedData));
            checks.add(filterCheck);
            capabilities.put("filter_pushdown", CapabilityResult.of(
                    filterCheck.state(), "readonly", filterCheck.caveats(), filterCheck.detail()));
        }
        else {
            capabilities.put("filter_pushdown", CapabilityResult.of(
                    SupportState.UNKNOWN,
                    "readonly",
                    ImmutableList.of("Configure sample_filter_column and sample_filter_literal to probe filter pushdown"),
                    null));
        }
    }

    private Observed probeSelectLimit(Connection connection, String selectSql)
            throws SQLException
    {
        QueryResult result = executor.executeQuery(connection, selectSql, SAMPLE_QUERY_MAX_ROWS);
        return new Observed(SupportState.FULL, "%d row(s)".formatted(result.rows().size()));
    }

    private Observed probeTableStatistics(Connection connection, String qualifiedTable)
            throws SQLException
    {
        QueryResult result = executor.executeQuery(connection, "SHOW STATS FOR %s".formatted(qualifiedTable), DEFAULT_MAX_ROWS);
        if (result.rows().isEmpty()) {
            return new Observed(SupportState.UNSUPPORTED, "SHOW STATS returned 0 rows");
        }
        Object tableRowCount = null;
        int populatedColumnStats = 0;
        for (List<Object> row : result.rows()) {
            if (row.isEmpty()) {
                continue;
            }
            Object columnName = row.getFirst();
            boolean hasAnyStat = false;
            for (int index = 1; index < row.size(); index++) {
                if (row.get(index) != null) {
                    hasAnyStat = true;
                    break;
                }
            }
            if (columnName == null && row.size() > 4 && row.get(4) != null) {
                tableRowCount = row.get(4);
            }
            else if (columnName != null && hasAnyStat) {
                populatedColumnStats++;
            }
        }
        if (tableRowCount != null || populatedColumnStats > 0) {
            List<String> parts = new ArrayList<>();
            if (tableRowCount != null) {
                parts.add("row_count=%s".formatted(tableRowCount));
            }
            if (populatedColumnStats > 0) {
                parts.add("%d column(s) with stats".formatted(populatedColumnStats));
            }
            return new Observed(SupportState.FULL, "SHOW STATS returned %s".formatted(String.join(", ", parts)));
        }
        return new Observed(SupportState.UNSUPPORTED, "SHOW STATS returned only NULL statistics");
    }

    private Observed probeTimeTravel(Connection connection, String qualifiedTable)
            throws SQLException
    {
        QueryResult result = executor.executeQuery(
                connection,
                "SELECT * FROM %s FOR TIMESTAMP AS OF (current_timestamp - INTERVAL '0.1' SECOND) LIMIT 1".formatted(qualifiedTable),
                1);
        return new Observed(SupportState.FULL, "Verified FOR TIMESTAMP AS OF time-travel query (%d row(s))".formatted(result.rows().size()));
    }

    private Observed probeColumnPruning(Connection connection, String qualifiedTable, String firstColumn, String secondColumn)
            throws SQLException
    {
        String sql = "SELECT %s FROM %s LIMIT %d".formatted(quoteIdentifier(firstColumn), qualifiedTable, SAMPLE_QUERY_MAX_ROWS);
        PlanAnalysis analysis = VerificationRunner.analyzeExplainPlan(executor.explainJson(connection, sql), "projection", firstColumn, secondColumn);
        return new Observed(analysis.state(), analysis.detail());
    }

    private Observed probeFilterPushdown(
            Connection connection,
            String qualifiedTable,
            String filterColumn,
            String filterLiteral,
            boolean controlledInsertedData)
            throws SQLException
    {
        String sql = "SELECT * FROM %s WHERE %s = %s LIMIT %d"
                .formatted(qualifiedTable, quoteIdentifier(filterColumn), filterLiteral, SAMPLE_QUERY_MAX_ROWS);
        JsonNode plan = executor.explainJson(connection, sql);
        QueryResult result = executor.executeQuery(connection, sql, SAMPLE_QUERY_MAX_ROWS);
        if (controlledInsertedData && result.rows().isEmpty()) {
            return new Observed(SupportState.FAILED, "Filter query matched 0 rows on controlled probe table");
        }
        PlanAnalysis analysis = VerificationRunner.analyzeExplainPlan(plan, "filter", "", "");
        return new Observed(analysis.state(), analysis.detail());
    }

    private void runLimitAndTopNProbes(
            Connection connection,
            String catalog,
            String schema,
            String table,
            List<ColumnDefinition> columns,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            Map<String, CapabilityResult> capabilities)
    {
        String qualifiedTable = qualifiedTableName(catalog, schema, table);
        CheckResult limitCheck = executor.runObservedCheck("relational.limit_pushdown", "relational", quirks, () -> probeLimitPushdown(connection, qualifiedTable));
        checks.add(limitCheck);

        CheckResult topNCheck = null;
        Optional<String> orderColumn = findOrderableColumn(columns);
        if (orderColumn.isPresent()) {
            String orderColName = orderColumn.orElseThrow();
            topNCheck = executor.runObservedCheck("relational.topn_pushdown", "relational", quirks, () -> probeTopNPushdown(connection, qualifiedTable, orderColName));
            checks.add(topNCheck);
        }

        capabilities.put("limit_pushdown", aggregateLimitTopNCapability(limitCheck, topNCheck));
    }

    private Observed probeLimitPushdown(Connection connection, String qualifiedTable)
            throws SQLException
    {
        String sql = "SELECT * FROM %s LIMIT %d".formatted(qualifiedTable, SAMPLE_QUERY_MAX_ROWS);
        PlanAnalysis analysis = VerificationRunner.analyzeExplainPlan(executor.explainJson(connection, sql), "limit", "", "");
        return new Observed(analysis.state(), analysis.detail());
    }

    private Observed probeTopNPushdown(Connection connection, String qualifiedTable, String orderColName)
            throws SQLException
    {
        String quoted = quoteIdentifier(orderColName);
        String sql = "SELECT %s FROM %s ORDER BY %s LIMIT %d"
                .formatted(quoted, qualifiedTable, quoted, SAMPLE_QUERY_MAX_ROWS);
        PlanAnalysis analysis = VerificationRunner.analyzeExplainPlan(executor.explainJson(connection, sql), "topn", "", "");
        return new Observed(analysis.state(), analysis.detail());
    }

    private void runRelationalProfile(
            Connection connection,
            String catalog,
            String schema,
            String table,
            List<ColumnDefinition> columns,
            VerifyConfig verifyConfig,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            Map<String, CapabilityResult> capabilities)
    {
        String qualifiedTable = qualifiedTableName(catalog, schema, table);
        if (!capabilities.containsKey("limit_pushdown")) {
            runLimitAndTopNProbes(connection, catalog, schema, table, columns, quirks, checks, capabilities);
        }

        CheckResult aggregationCheck = executor.runObservedCheck(
                "relational.aggregation_pushdown",
                "relational",
                quirks,
                () -> probeAggregationPushdown(connection, qualifiedTable));
        checks.add(aggregationCheck);
        capabilities.put("aggregation_pushdown", CapabilityResult.of(
                aggregationCheck.state(), "relational", aggregationCheck.caveats(), aggregationCheck.detail()));

        if (!columns.isEmpty()) {
            String configuredFilterColumn = verifyConfig != null && verifyConfig.sampleFilterColumn() != null
                    ? verifyConfig.sampleFilterColumn().trim()
                    : "";
            ColumnDefinition joinColumnDef = columns.stream()
                    .filter(col -> !configuredFilterColumn.isBlank() && col.name().equalsIgnoreCase(configuredFilterColumn))
                    .findFirst()
                    .orElse(columns.getFirst());
            String joinColumn = joinColumnDef.name();
            CheckResult joinCheck = executor.runObservedCheck(
                    "relational.join_pushdown",
                    "relational",
                    quirks,
                    () -> probeJoinPushdown(connection, catalog, qualifiedTable, joinColumn));
            checks.add(joinCheck);
            capabilities.put("join_pushdown", CapabilityResult.of(
                    joinCheck.state(), "relational", joinCheck.caveats(), joinCheck.detail()));

            CheckResult dynamicFilterCheck = executor.runObservedCheck(
                    "relational.dynamic_filtering",
                    "relational",
                    quirks,
                    () -> probeDynamicFiltering(connection, catalog, qualifiedTable, joinColumnDef));
            checks.add(dynamicFilterCheck);
            capabilities.put("dynamic_filtering", CapabilityResult.of(
                    dynamicFilterCheck.state(), "relational", dynamicFilterCheck.caveats(), dynamicFilterCheck.detail()));
        }
        else {
            capabilities.put("join_pushdown", CapabilityResult.of(
                    SupportState.UNKNOWN, "relational", ImmutableList.of("No columns available for join probe"), null));
            capabilities.put("dynamic_filtering", CapabilityResult.of(
                    SupportState.UNKNOWN, "relational", ImmutableList.of("No columns available for dynamic filter probe"), null));
        }
    }

    private Observed probeDynamicFiltering(Connection connection, String catalog, String qualifiedTable, ColumnDefinition joinColumn)
            throws SQLException
    {
        String quoted = quoteIdentifier(joinColumn.name());
        String normalizedType = joinColumn.type().toLowerCase(Locale.ROOT);
        String buildSubquery = buildDynamicFilterSubquery(catalog, normalizedType);
        if (buildSubquery == null) {
            String sql = "SELECT a.%s FROM %s a JOIN (SELECT %s FROM %s LIMIT 1) b ON a.%s = b.%s"
                    .formatted(quoted, qualifiedTable, quoted, qualifiedTable, quoted, quoted);
            PlanAnalysis analysis = VerificationRunner.analyzeExplainPlan(executor.explainJson(connection, sql), "dynamic_filter", "", "");
            return new Observed(analysis.state(), analysis.detail());
        }
        String sql = "EXPLAIN ANALYZE SELECT a.%s FROM %s a JOIN (%s) b ON a.%s = b.k"
                .formatted(quoted, qualifiedTable, buildSubquery, quoted);
        QueryResult probeRowCheck = executor.executeQuery(connection, "SELECT %s FROM %s LIMIT 1".formatted(quoted, qualifiedTable), 1);
        if (probeRowCheck.rows().isEmpty()) {
            return new Observed(SupportState.INCONCLUSIVE, "Sample table is empty; cannot verify dynamic filter pruning");
        }
        QueryResult result = executor.executeQuery(connection, sql, 1);
        String planText = result.rows().isEmpty() || result.rows().getFirst().isEmpty()
                ? ""
                : String.valueOf(result.rows().getFirst().getFirst());
        PlanAnalysis analysis = VerificationRunner.analyzeDynamicFilterExecution(planText, catalog);
        return new Observed(analysis.state(), analysis.detail());
    }

    private static String buildDynamicFilterSubquery(String catalog, String normalizedType)
    {
        boolean useTpcds = "tpch".equalsIgnoreCase(catalog);
        String sourceTable = useTpcds ? "tpcds.tiny.reason" : "tpch.tiny.nation";
        String intExpr = useTpcds ? "r_reason_sk + 1000000" : "nationkey + 1000000";
        String strExpr = useTpcds ? "concat('__trino_verify_no_match_', r_reason_id)" : "concat('__trino_verify_no_match_', name)";
        if (normalizedType.equals("bigint") || normalizedType.equals("integer") || normalizedType.equals("int")) {
            return "SELECT CAST(%s AS %s) AS k FROM %s LIMIT 1".formatted(intExpr, normalizedType, sourceTable);
        }
        if (normalizedType.equals("smallint")) {
            String smallExpr = useTpcds ? "r_reason_sk + 30000" : "nationkey + 30000";
            return "SELECT CAST(%s AS SMALLINT) AS k FROM %s LIMIT 1".formatted(smallExpr, sourceTable);
        }
        if (normalizedType.equals("tinyint")) {
            String tinyExpr = useTpcds ? "r_reason_sk + 100" : "nationkey + 100";
            return "SELECT CAST(%s AS TINYINT) AS k FROM %s LIMIT 1".formatted(tinyExpr, sourceTable);
        }
        if (normalizedType.equals("double") || normalizedType.equals("real")) {
            return "SELECT CAST(%s AS %s) AS k FROM %s LIMIT 1".formatted(intExpr, normalizedType, sourceTable);
        }
        if (normalizedType.equals("varchar") || normalizedType.startsWith("varchar(")) {
            return "SELECT CAST(%s AS %s) AS k FROM %s LIMIT 1".formatted(strExpr, normalizedType, sourceTable);
        }
        return null;
    }

    private Observed probeAggregationPushdown(Connection connection, String qualifiedTable)
            throws SQLException
    {
        String sql = "SELECT count(*) FROM %s".formatted(qualifiedTable);
        PlanAnalysis analysis = VerificationRunner.analyzeExplainPlan(executor.explainJson(connection, sql), "aggregation", "", "");
        return new Observed(analysis.state(), analysis.detail());
    }

    private Observed probeJoinPushdown(Connection connection, String catalog, String qualifiedTable, String joinColumn)
            throws SQLException
    {
        String quoted = quoteIdentifier(joinColumn);
        String sql = "SELECT a.%s FROM %s a JOIN %s b ON a.%s = b.%s LIMIT %d"
                .formatted(quoted, qualifiedTable, qualifiedTable, quoted, quoted, SAMPLE_QUERY_MAX_ROWS);
        PlanAnalysis analysis = VerificationRunner.analyzeExplainPlan(executor.explainJson(connection, sql), "join", "", "");
        if (analysis.state() != SupportState.UNSUPPORTED) {
            return new Observed(analysis.state(), analysis.detail());
        }

        boolean switchedToEager = false;
        try {
            executor.executeUpdate(connection, "SET SESSION %s.join_pushdown_strategy = 'EAGER'".formatted(quoteIdentifier(catalog)));
            switchedToEager = true;
            PlanAnalysis eagerAnalysis = VerificationRunner.analyzeExplainPlan(executor.explainJson(connection, sql), "join", "", "");
            if (eagerAnalysis.state() == SupportState.FULL) {
                return new Observed(SupportState.FULL, "Join pushed down into connector (verified with join_pushdown_strategy=EAGER)");
            }
        }
        catch (SQLException ignored) {
            // Connector does not expose join_pushdown_strategy session property
        }
        finally {
            if (switchedToEager) {
                try {
                    executor.executeUpdate(connection, "RESET SESSION %s.join_pushdown_strategy".formatted(quoteIdentifier(catalog)));
                }
                catch (SQLException ignored) {
                    // Best-effort session reset
                }
            }
        }
        return new Observed(analysis.state(), analysis.detail());
    }

    private DmlProfileResult runDmlDdlProfile(
            Connection connection,
            String catalog,
            String schema,
            VerifyConfig verifyConfig,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            Map<String, CapabilityResult> capabilities,
            List<TypeMappingResult> typeMappings,
            boolean keepSampleForReadonly,
            boolean liveExternal,
            boolean allowCustomWriteSql)
    {
        String suffix = UUID.randomUUID().toString().replace("-", "").substring(0, TEMP_SUFFIX_LENGTH);
        String temporaryTable = "trino_verify_tmp_%s".formatted(suffix);
        String qualifiedTable = qualifiedTableName(catalog, schema, temporaryTable);
        DmlDdlState state = new DmlDdlState();

        executor.ensureScratchSchema(connection, catalog, schema, liveExternal);

        CheckResult createCheck = executor.runObservedCheck("dml_ddl.create_table", "dml-ddl", quirks, () -> probeCreateTable(connection, qualifiedTable, state));
        checks.add(createCheck);

        CheckResult insertCheck = null;
        CheckResult deleteCheck = null;
        CheckResult updateCheck = null;
        CheckResult mergeCheck = null;
        CheckResult alterCheck = null;
        CheckResult truncateCheck = null;
        CheckResult schemaCheck = null;
        CheckResult analyzeCheck = null;
        CheckResult txCheck = null;
        DropResult tableDropResult = DropResult.SUCCEEDED;

        if (state.createSucceeded) {
            try {
                insertCheck = executor.runObservedCheck("dml_ddl.insert", "dml-ddl", quirks, () -> probeInsert(connection, qualifiedTable, state));
                checks.add(insertCheck);

                deleteCheck = executor.runObservedCheck("dml_ddl.delete", "dml-ddl", quirks, () -> probeDelete(connection, qualifiedTable, state));
                checks.add(deleteCheck);

                updateCheck = executor.runObservedCheck("dml_ddl.update", "dml-ddl", quirks, () -> probeUpdate(connection, qualifiedTable, state));
                checks.add(updateCheck);

                mergeCheck = executor.runObservedCheck("dml_ddl.merge", "dml-ddl", quirks, () -> probeMerge(connection, catalog, qualifiedTable, state));
                if (mergeCheck.state() == SupportState.INCONCLUSIVE
                        && verifyConfig != null
                        && verifyConfig.dmlProbe() != null
                        && verifyConfig.dmlProbe().mergeSql() != null
                        && !verifyConfig.dmlProbe().mergeSql().isBlank()
                        && (!liveExternal || allowCustomWriteSql)) {
                    mergeCheck = executor.runObservedCheck(
                            "dml_ddl.merge",
                            "dml-ddl",
                            quirks,
                            () -> probeConfiguredPkMerge(connection, catalog, verifyConfig.dmlProbe(), state));
                }
                checks.add(mergeCheck);

                if (state.insertSucceeded) {
                    analyzeCheck = executor.runObservedCheck("dml_ddl.analyze", "dml-ddl", quirks, () -> probeAnalyze(connection, qualifiedTable));
                    checks.add(analyzeCheck);

                    String txTable = qualifiedTableName(catalog, schema, "trino_verify_tx_%s".formatted(suffix));
                    txCheck = executor.runObservedCheck("dml_ddl.transactions", "dml-ddl", quirks, () -> probeTransactions(connection, txTable, checks));
                    checks.add(txCheck);
                }

                String alterTable = qualifiedTableName(catalog, schema, "trino_verify_alter_%s".formatted(suffix));
                alterCheck = executor.runObservedCheck("dml_ddl.alter_table", "dml-ddl", quirks, () -> probeAlterTable(connection, alterTable, checks));
                checks.add(alterCheck);

                String truncateTable = qualifiedTableName(catalog, schema, "trino_verify_trunc_%s".formatted(suffix));
                truncateCheck = executor.runObservedCheck("dml_ddl.truncate", "dml-ddl", quirks, () -> probeTruncateTable(connection, truncateTable, state, checks));
                checks.add(truncateCheck);

                runTypeRoundTripProbes(connection, catalog, schema, state.insertSucceeded, quirks, checks, typeMappings, capabilities);
            }
            finally {
                if (!keepSampleForReadonly) {
                    tableDropResult = executor.safeDrop(connection, "TABLE", qualifiedTable, checks, "dml_ddl.drop_table");
                }
            }
        }
        else if (verifyConfig != null && verifyConfig.dmlProbe() != null) {
            FixedSchemaDmlChecks fixedChecks = runFixedSchemaDmlProbe(
                    connection,
                    catalog,
                    verifyConfig.dmlProbe(),
                    quirks,
                    checks,
                    capabilities,
                    state,
                    liveExternal,
                    allowCustomWriteSql);
            insertCheck = fixedChecks.insertCheck();
            updateCheck = fixedChecks.updateCheck();
            mergeCheck = fixedChecks.mergeCheck();
            deleteCheck = fixedChecks.deleteCheck();
        }

        if (liveExternal) {
            schemaCheck = new CheckResult(
                    "dml_ddl.create_schema",
                    "dml-ddl",
                    SupportState.INCONCLUSIVE,
                    0,
                    "Skipped CREATE SCHEMA on live cluster to stay within --scratch-schema",
                    null);
        }
        else {
            String tempSchema = "%s.%s".formatted(quoteIdentifier(catalog), quoteIdentifier("trino_verify_sch_" + suffix));
            schemaCheck = executor.runObservedCheck("dml_ddl.create_schema", "dml-ddl", quirks, () -> probeCreateSchema(connection, tempSchema, checks));
        }
        checks.add(schemaCheck);

        if (!capabilities.containsKey("dml_write")) {
            capabilities.put("dml_write", aggregateDmlWriteCapability(insertCheck, deleteCheck, updateCheck, mergeCheck));
        }
        capabilities.put("ddl", aggregateDdlCapability(createCheck, alterCheck, truncateCheck, schemaCheck, tableDropResult));
        if (txCheck != null) {
            capabilities.put("transactions", CapabilityResult.of(txCheck.state(), "dml-ddl", txCheck.caveats(), txCheck.detail()));
        }
        else {
            capabilities.put("transactions", CapabilityResult.of(
                    SupportState.UNKNOWN,
                    "dml-ddl",
                    ImmutableList.of("CREATE TABLE + INSERT required to probe multi-statement transactions"),
                    null));
        }

        String temporaryView = "trino_verify_view_%s".formatted(suffix);
        String qualifiedView = qualifiedTableName(catalog, schema, temporaryView);
        CheckResult viewCheck = executor.runObservedCheck("dml_ddl.create_view", "dml-ddl", quirks, () -> probeCreateView(connection, qualifiedView, checks));
        checks.add(viewCheck);

        String temporaryMv = "trino_verify_mv_%s".formatted(suffix);
        String qualifiedMv = qualifiedTableName(catalog, schema, temporaryMv);
        CheckResult mvCheck = executor.runObservedCheck(
                "dml_ddl.create_materialized_view",
                "dml-ddl",
                quirks,
                () -> probeCreateMaterializedView(connection, qualifiedMv, checks));
        checks.add(mvCheck);

        capabilities.put("views_mv", aggregateViewsMvCapability(viewCheck, mvCheck));

        return new DmlProfileResult(
                (state.createSucceeded && keepSampleForReadonly) ? temporaryTable : null,
                state.insertSucceeded,
                state.createSucceeded,
                analyzeCheck);
    }

    private Observed probeCreateTable(Connection connection, String qualifiedTable, DmlDdlState state)
            throws SQLException
    {
        executor.executeUpdate(connection, "CREATE TABLE %s (id INTEGER, name VARCHAR)".formatted(qualifiedTable));
        state.createSucceeded = true;
        return new Observed(SupportState.FULL, "Created temporary table");
    }

    private Observed probeInsert(Connection connection, String qualifiedTable, DmlDdlState state)
            throws SQLException
    {
        executor.executeUpdate(connection, "INSERT INTO %s VALUES (1, 'a'), (2, 'b')".formatted(qualifiedTable));
        QueryResult queryResult = executor.executeQuery(connection, "SELECT count(*) FROM %s".formatted(qualifiedTable), SAMPLE_QUERY_MAX_ROWS);
        long rowCount = queryResult.rows().isEmpty() ? 0 : ((Number) queryResult.rows().getFirst().getFirst()).longValue();
        if (rowCount != 2) {
            return new Observed(SupportState.FAILED, "Expected 2 inserted rows, got %d".formatted(rowCount));
        }
        state.insertSucceeded = true;
        return new Observed(SupportState.FULL, "Inserted and verified 2 rows");
    }

    private Observed probeDelete(Connection connection, String qualifiedTable, DmlDdlState state)
            throws SQLException
    {
        executor.executeUpdate(connection, "DELETE FROM %s WHERE id = 1".formatted(qualifiedTable));
        if (!state.insertSucceeded) {
            return new Observed(SupportState.INCONCLUSIVE, "DELETE executed without setup rows (INSERT unavailable)");
        }
        QueryResult queryResult = executor.executeQuery(connection, "SELECT count(*) FROM %s".formatted(qualifiedTable), SAMPLE_QUERY_MAX_ROWS);
        long rowCount = queryResult.rows().isEmpty() ? -1 : ((Number) queryResult.rows().getFirst().getFirst()).longValue();
        if (rowCount != 1) {
            return new Observed(SupportState.FAILED, "Expected 1 remaining row after DELETE, got %d".formatted(rowCount));
        }
        return new Observed(SupportState.FULL, "Deleted row and verified remaining count");
    }

    private Observed probeUpdate(Connection connection, String qualifiedTable, DmlDdlState state)
            throws SQLException
    {
        executor.executeUpdate(connection, "UPDATE %s SET name = 'updated' WHERE id = 2".formatted(qualifiedTable));
        if (!state.insertSucceeded) {
            return new Observed(SupportState.INCONCLUSIVE, "UPDATE executed without setup rows (INSERT unavailable)");
        }
        QueryResult queryResult = executor.executeQuery(connection, "SELECT name FROM %s WHERE id = 2".formatted(qualifiedTable), SAMPLE_QUERY_MAX_ROWS);
        if (queryResult.rows().isEmpty() || !"updated".equals(String.valueOf(queryResult.rows().getFirst().getFirst()))) {
            return new Observed(SupportState.FAILED, "UPDATE did not persist expected value");
        }
        return new Observed(SupportState.FULL, "Updated row and verified value");
    }

    private Observed probeMerge(Connection connection, String catalog, String qualifiedTable, DmlDdlState state)
            throws SQLException
    {
        if (!state.insertSucceeded) {
            return new Observed(SupportState.INCONCLUSIVE, "Skipped MERGE because prerequisite INSERT unavailable");
        }
        String mergeSql = ("MERGE INTO %s t USING (VALUES (2, 'merged'), (3, 'added')) s(id, name) ON t.id = s.id "
                + "WHEN MATCHED THEN UPDATE SET name = s.name "
                + "WHEN NOT MATCHED THEN INSERT (id, name) VALUES (s.id, s.name)").formatted(qualifiedTable);
        try {
            executor.executeUpdate(connection, mergeSql);
            return verifyMergeResults(connection, qualifiedTable, SupportState.FULL, "Merged matched update and unmatched insert rows");
        }
        catch (SQLException exception) {
            String message = exception.getMessage() == null ? "" : exception.getMessage().toLowerCase(Locale.ROOT);
            if (message.contains("primary key") || message.contains("unique")) {
                return new Observed(SupportState.INCONCLUSIVE, "MERGE requires a backend primary key (not expressible via Trino CREATE TABLE)");
            }
            if (message.contains("transactional") || message.contains("non_transactional_merge")) {
                return retryNonTransactionalMerge(connection, catalog, qualifiedTable, mergeSql, exception);
            }
            throw exception;
        }
    }

    private Observed retryNonTransactionalMerge(
            Connection connection,
            String catalog,
            String qualifiedTable,
            String mergeSql,
            SQLException originalException)
            throws SQLException
    {
        boolean enabled = false;
        try {
            executor.executeUpdate(connection, "SET SESSION %s.non_transactional_merge = true".formatted(quoteIdentifier(catalog)));
            enabled = true;
            executor.executeUpdate(connection, mergeSql);
            return verifyMergeResults(
                    connection,
                    qualifiedTable,
                    SupportState.PARTIAL,
                    "MERGE succeeded with non_transactional_merge=true (non-transactional)");
        }
        catch (SQLException retryException) {
            String retryMessage = retryException.getMessage() == null ? "" : retryException.getMessage().toLowerCase(Locale.ROOT);
            if (retryMessage.contains("primary key") || retryMessage.contains("unique")) {
                return new Observed(SupportState.INCONCLUSIVE, "MERGE requires a backend primary key and non_transactional_merge=true");
            }
            throw originalException;
        }
        finally {
            if (enabled) {
                try {
                    executor.executeUpdate(connection, "RESET SESSION %s.non_transactional_merge".formatted(quoteIdentifier(catalog)));
                }
                catch (SQLException ignored) {
                    // Best-effort session reset
                }
            }
        }
    }

    private Observed probeConfiguredPkMerge(Connection connection, String catalog, DmlProbeConfig probe, DmlDdlState state)
            throws SQLException
    {
        if (probe.verifyMergeSql() == null || probe.verifyMergeSql().isBlank()) {
            return new Observed(SupportState.INCONCLUSIVE, "dml_probe.verify_merge_sql is required to verify PK MERGE");
        }
        Optional<String> mergeSql = resolveProbeSql(probe.mergeSql(), catalog, state.capturedKey);
        Optional<String> verifySql = resolveProbeSql(probe.verifyMergeSql(), catalog, state.capturedKey);
        if (mergeSql.isEmpty() || verifySql.isEmpty()) {
            return new Observed(SupportState.FAILED, "MERGE SQL references ${key} but no key was captured");
        }
        try {
            executor.executeUpdate(connection, mergeSql.orElseThrow());
            QueryResult verifyResult = executor.executeQuery(connection, verifySql.orElseThrow(), SAMPLE_QUERY_MAX_ROWS);
            if (!matchesPositiveResult(verifyResult)) {
                return new Observed(SupportState.FAILED, "PK MERGE verification query returned no matching rows");
            }
            return new Observed(SupportState.FULL, "Merged and verified row on primary-key table");
        }
        catch (SQLException exception) {
            String message = exception.getMessage() == null ? "" : exception.getMessage().toLowerCase(Locale.ROOT);
            if (message.contains("transactional") || message.contains("non_transactional_merge")) {
                boolean enabled = false;
                try {
                    executor.executeUpdate(connection, "SET SESSION %s.non_transactional_merge = true".formatted(quoteIdentifier(catalog)));
                    enabled = true;
                    executor.executeUpdate(connection, mergeSql.orElseThrow());
                    QueryResult verifyResult = executor.executeQuery(connection, verifySql.orElseThrow(), SAMPLE_QUERY_MAX_ROWS);
                    if (!matchesPositiveResult(verifyResult)) {
                        return new Observed(SupportState.FAILED, "PK MERGE verification query returned no matching rows");
                    }
                    return new Observed(SupportState.PARTIAL, "PK MERGE succeeded with non_transactional_merge=true");
                }
                finally {
                    if (enabled) {
                        try {
                            executor.executeUpdate(connection, "RESET SESSION %s.non_transactional_merge".formatted(quoteIdentifier(catalog)));
                        }
                        catch (SQLException ignored) {
                            // Best-effort session reset
                        }
                    }
                }
            }
            throw exception;
        }
    }

    private Observed probeAnalyze(Connection connection, String qualifiedTable)
            throws SQLException
    {
        executor.executeUpdate(connection, "ANALYZE %s".formatted(qualifiedTable));
        return new Observed(SupportState.FULL, "ANALYZE completed on temporary table");
    }

    private Observed probeTransactions(Connection connection, String txTable, List<CheckResult> checks)
            throws SQLException
    {
        boolean created = false;
        boolean inTransaction = false;
        try {
            executor.executeUpdate(connection, "CREATE TABLE %s (id INTEGER)".formatted(txTable));
            created = true;

            executor.executeUpdate(connection, "START TRANSACTION");
            inTransaction = true;
            executor.executeUpdate(connection, "INSERT INTO %s VALUES (1)".formatted(txTable));
            executor.executeUpdate(connection, "ROLLBACK");
            inTransaction = false;

            QueryResult afterRollback = executor.executeQuery(connection, "SELECT count(*) FROM %s".formatted(txTable), 1);
            long rollbackCount = afterRollback.rows().isEmpty() ? -1 : ((Number) afterRollback.rows().getFirst().getFirst()).longValue();
            if (rollbackCount != 0) {
                return new Observed(SupportState.FAILED, "Expected 0 rows after ROLLBACK, got %d".formatted(rollbackCount));
            }

            executor.executeUpdate(connection, "START TRANSACTION");
            inTransaction = true;
            executor.executeUpdate(connection, "INSERT INTO %s VALUES (2)".formatted(txTable));
            executor.executeUpdate(connection, "COMMIT");
            inTransaction = false;

            QueryResult afterCommit = executor.executeQuery(connection, "SELECT count(*) FROM %s".formatted(txTable), 1);
            long commitCount = afterCommit.rows().isEmpty() ? -1 : ((Number) afterCommit.rows().getFirst().getFirst()).longValue();
            if (commitCount != 1) {
                return new Observed(SupportState.FAILED, "Expected 1 row after COMMIT, got %d".formatted(commitCount));
            }
            return new Observed(SupportState.FULL, "Verified multi-statement START TRANSACTION / ROLLBACK / COMMIT");
        }
        finally {
            if (inTransaction) {
                try {
                    executor.executeUpdate(connection, "ROLLBACK");
                }
                catch (SQLException ignored) {
                    // Best-effort transaction rollback
                }
            }
            if (created) {
                executor.safeDrop(connection, "TABLE", txTable, checks, "dml_ddl.cleanup_tx_table");
            }
        }
    }

    private Observed verifyMergeResults(Connection connection, String qualifiedTable, SupportState successState, String successDetail)
            throws SQLException
    {
        QueryResult mergedRow = executor.executeQuery(connection, "SELECT name FROM %s WHERE id = 2".formatted(qualifiedTable), SAMPLE_QUERY_MAX_ROWS);
        QueryResult insertedRow = executor.executeQuery(connection, "SELECT name FROM %s WHERE id = 3".formatted(qualifiedTable), SAMPLE_QUERY_MAX_ROWS);
        if (mergedRow.rows().isEmpty() || !"merged".equals(String.valueOf(mergedRow.rows().getFirst().getFirst()))
                || insertedRow.rows().isEmpty() || !"added".equals(String.valueOf(insertedRow.rows().getFirst().getFirst()))) {
            return new Observed(SupportState.FAILED, "MERGE did not persist expected matched and unmatched rows");
        }
        return new Observed(successState, successDetail);
    }

    private Observed probeAlterTable(Connection connection, String alterTable, List<CheckResult> checks)
            throws SQLException
    {
        boolean created = false;
        try {
            executor.executeUpdate(connection, "CREATE TABLE %s (id INTEGER, name VARCHAR)".formatted(alterTable));
            created = true;

            List<String> succeeded = new ArrayList<>();
            List<String> unsupported = new ArrayList<>();
            List<String> failed = new ArrayList<>();
            String columnName = "extra_col";

            try {
                executor.executeUpdate(connection, "ALTER TABLE %s ADD COLUMN %s VARCHAR".formatted(alterTable, columnName));
                succeeded.add("ADD COLUMN");
            }
            catch (SQLException exception) {
                if (SqlProbeExecutor.isUnsupportedFeature(exception)) {
                    unsupported.add("ADD COLUMN");
                }
                else {
                    failed.add("ADD COLUMN: " + exception.getMessage());
                }
            }

            if (succeeded.contains("ADD COLUMN")) {
                try {
                    executor.executeUpdate(connection, "ALTER TABLE %s RENAME COLUMN %s TO renamed_col".formatted(alterTable, columnName));
                    succeeded.add("RENAME COLUMN");
                    columnName = "renamed_col";
                }
                catch (SQLException exception) {
                    if (SqlProbeExecutor.isUnsupportedFeature(exception)) {
                        unsupported.add("RENAME COLUMN");
                    }
                    else {
                        failed.add("RENAME COLUMN: " + exception.getMessage());
                    }
                }

                try {
                    executor.executeUpdate(connection, "ALTER TABLE %s DROP COLUMN %s".formatted(alterTable, columnName));
                    succeeded.add("DROP COLUMN");
                }
                catch (SQLException exception) {
                    if (SqlProbeExecutor.isUnsupportedFeature(exception)) {
                        unsupported.add("DROP COLUMN");
                    }
                    else {
                        failed.add("DROP COLUMN: " + exception.getMessage());
                    }
                }
            }

            if (succeeded.size() == 3) {
                return new Observed(SupportState.FULL, "Verified ALTER TABLE ADD/RENAME/DROP COLUMN");
            }
            if (!succeeded.isEmpty()) {
                List<String> notes = new ArrayList<>();
                notes.add("Verified " + String.join(", ", succeeded));
                if (!unsupported.isEmpty()) {
                    notes.add("unsupported: " + String.join(", ", unsupported));
                }
                if (!failed.isEmpty()) {
                    notes.add("failed: " + String.join(", ", failed));
                }
                return new Observed(SupportState.PARTIAL, String.join("; ", notes));
            }
            if (!failed.isEmpty()) {
                return new Observed(SupportState.FAILED, String.join("; ", failed));
            }
            return new Observed(SupportState.UNSUPPORTED, "ALTER TABLE ADD/RENAME/DROP COLUMN unsupported");
        }
        finally {
            if (created) {
                executor.safeDrop(connection, "TABLE", alterTable, checks, "dml_ddl.cleanup_alter_table");
            }
        }
    }

    private Observed probeTruncateTable(Connection connection, String truncateTable, DmlDdlState state, List<CheckResult> checks)
            throws SQLException
    {
        if (!state.insertSucceeded) {
            return new Observed(SupportState.INCONCLUSIVE, "Skipped TRUNCATE verification because INSERT did not populate setup rows");
        }
        boolean created = false;
        try {
            executor.executeUpdate(connection, "CREATE TABLE %s (id INTEGER)".formatted(truncateTable));
            created = true;
            executor.executeUpdate(connection, "INSERT INTO %s VALUES (1)".formatted(truncateTable));
            executor.executeUpdate(connection, "TRUNCATE TABLE %s".formatted(truncateTable));
            QueryResult countResult = executor.executeQuery(connection, "SELECT count(*) FROM %s".formatted(truncateTable), 1);
            long remaining = countResult.rows().isEmpty() ? -1 : ((Number) countResult.rows().getFirst().getFirst()).longValue();
            if (remaining != 0) {
                return new Observed(SupportState.FAILED, "Expected 0 rows after TRUNCATE, got %d".formatted(remaining));
            }
            return new Observed(SupportState.FULL, "Verified TRUNCATE TABLE");
        }
        finally {
            if (created) {
                executor.safeDrop(connection, "TABLE", truncateTable, checks, "dml_ddl.cleanup_truncate_table");
            }
        }
    }

    private Observed probeCreateSchema(Connection connection, String tempSchema, List<CheckResult> checks)
            throws SQLException
    {
        boolean created = false;
        try {
            executor.executeUpdate(connection, "CREATE SCHEMA %s".formatted(tempSchema));
            created = true;
            DropResult dropResult = executor.safeDrop(connection, "SCHEMA", tempSchema, checks, "dml_ddl.cleanup_schema");
            created = false;
            return switch (dropResult) {
                case SUCCEEDED -> new Observed(SupportState.FULL, "Verified CREATE/DROP SCHEMA");
                case UNSUPPORTED -> new Observed(SupportState.PARTIAL, "CREATE SCHEMA succeeded; DROP SCHEMA unsupported");
                case FAILED -> new Observed(SupportState.FAILED, "CREATE SCHEMA succeeded; DROP SCHEMA failed");
            };
        }
        finally {
            if (created) {
                executor.safeDrop(connection, "SCHEMA", tempSchema, checks, "dml_ddl.cleanup_schema");
            }
        }
    }

    private Observed probeCreateView(Connection connection, String qualifiedView, List<CheckResult> checks)
            throws SQLException
    {
        boolean created = false;
        try {
            executor.executeUpdate(connection, "CREATE VIEW %s AS SELECT 1 AS v".formatted(qualifiedView));
            created = true;
            DropResult dropResult = executor.safeDrop(connection, "VIEW", qualifiedView, checks, "dml_ddl.drop_view");
            created = false;
            return switch (dropResult) {
                case SUCCEEDED -> new Observed(SupportState.FULL, "Created and dropped temporary view");
                case UNSUPPORTED -> new Observed(SupportState.PARTIAL, "CREATE VIEW succeeded; DROP VIEW unsupported");
                case FAILED -> new Observed(SupportState.FAILED, "CREATE VIEW succeeded; DROP VIEW failed");
            };
        }
        finally {
            if (created) {
                executor.safeDrop(connection, "VIEW", qualifiedView, checks, "dml_ddl.drop_view");
            }
        }
    }

    private Observed probeCreateMaterializedView(Connection connection, String qualifiedMv, List<CheckResult> checks)
            throws SQLException
    {
        boolean created = false;
        try {
            executor.executeUpdate(connection, "CREATE MATERIALIZED VIEW %s AS SELECT 1 AS v".formatted(qualifiedMv));
            created = true;
            executor.executeUpdate(connection, "REFRESH MATERIALIZED VIEW %s".formatted(qualifiedMv));
            QueryResult mvResult = executor.executeQuery(connection, "SELECT v FROM %s".formatted(qualifiedMv), 1);
            if (mvResult.rows().isEmpty() || !exactIntegralEquals(mvResult.rows().getFirst().getFirst(), 1)) {
                return new Observed(SupportState.FAILED, "Materialized view refresh did not return expected row");
            }
            DropResult dropResult = executor.safeDrop(connection, "MATERIALIZED VIEW", qualifiedMv, checks, "dml_ddl.drop_materialized_view");
            created = false;
            return switch (dropResult) {
                case SUCCEEDED -> new Observed(SupportState.FULL, "Created, refreshed, and dropped temporary materialized view");
                case UNSUPPORTED -> new Observed(SupportState.PARTIAL, "CREATE/REFRESH MATERIALIZED VIEW succeeded; DROP unsupported");
                case FAILED -> new Observed(SupportState.FAILED, "CREATE/REFRESH MATERIALIZED VIEW succeeded; DROP failed");
            };
        }
        finally {
            if (created) {
                executor.safeDrop(connection, "MATERIALIZED VIEW", qualifiedMv, checks, "dml_ddl.drop_materialized_view");
            }
        }
    }

    private void runTypeRoundTripProbes(
            Connection connection,
            String catalog,
            String schema,
            boolean canInsert,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            List<TypeMappingResult> typeMappings,
            Map<String, CapabilityResult> capabilities)
    {
        List<SupportState> complexStates = new ArrayList<>();
        List<String> complexCaveats = new ArrayList<>();

        for (TypeProbe probe : TYPE_PROBES) {
            String tableName = "trino_verify_t_%s_%s".formatted(
                    probe.id(),
                    UUID.randomUUID().toString().replace("-", "").substring(0, TYPE_TEMP_SUFFIX_LENGTH));
            String qualifiedTable = qualifiedTableName(catalog, schema, tableName);
            TypeProbeState probeState = new TypeProbeState();

            CheckResult check = executor.runObservedCheck(
                            "types.%s".formatted(probe.id()),
                            "relational",
                            quirks,
                            () -> probeTypeRoundTrip(connection, qualifiedTable, probe, canInsert, probeState, checks))
                    .withAdditionalCaveats(probeState.extraCaveats);

            checks.add(check);

            String nativeType = (!probeState.returnedType.isBlank() && !trinoTypesEquivalent(probe.sqlType(), probeState.returnedType))
                    ? probeState.returnedType
                    : null;
            List<String> mappingCaveats = check.caveats();
            if ((mappingCaveats == null || mappingCaveats.isEmpty())
                    && check.state() != SupportState.FULL
                    && check.detail() != null) {
                mappingCaveats = ImmutableList.of(check.detail());
            }
            String mappingMode = probeState.ddlOnly ? "ddl_only" : (canInsert ? "roundtrip" : "read");
            typeMappings.add(new TypeMappingResult(
                    probe.sqlType(),
                    nativeType,
                    mappingMode,
                    check.state(),
                    mappingCaveats,
                    null));

            if (probe.complex()) {
                complexStates.add(check.state());
                if (check.state() != SupportState.FULL) {
                    complexCaveats.add("%s: %s".formatted(probe.sqlType(), check.state().jsonValue()));
                }
            }
        }

        if (canInsert) {
            String nullTable = qualifiedTableName(catalog, schema, "trino_verify_t_null_%s".formatted(
                    UUID.randomUUID().toString().replace("-", "").substring(0, TYPE_TEMP_SUFFIX_LENGTH)));
            checks.add(executor.runObservedCheck("types.null_roundtrip", "relational", quirks, () -> probeNullRoundTrip(connection, nullTable, checks)));
        }

        if (complexStates.stream().allMatch(state -> state == SupportState.FULL)) {
            capabilities.put("complex_types", CapabilityResult.of(SupportState.FULL, "relational", null, "Data type round-trip probes"));
        }
        else if (complexStates.stream().anyMatch(state -> state == SupportState.FULL || state == SupportState.PARTIAL)) {
            capabilities.put("complex_types", CapabilityResult.of(SupportState.PARTIAL, "relational", complexCaveats, "Data type probes"));
        }
        else {
            capabilities.put("complex_types", CapabilityResult.of(SupportState.UNSUPPORTED, "relational", complexCaveats, "Data type probes"));
        }
    }

    private Observed probeTypeRoundTrip(
            Connection connection,
            String qualifiedTable,
            TypeProbe probe,
            boolean canInsert,
            TypeProbeState probeState,
            List<CheckResult> checks)
            throws SQLException
    {
        boolean created = false;
        try {
            executor.executeUpdate(connection, "CREATE TABLE %s (v %s)".formatted(qualifiedTable, probe.sqlType()));
            created = true;
            if (canInsert) {
                try {
                    executor.executeUpdate(connection, "INSERT INTO %s SELECT %s".formatted(qualifiedTable, probe.literal()));
                }
                catch (SQLException insertException) {
                    String msg = insertException.getMessage() == null ? "" : insertException.getMessage().toLowerCase(Locale.ROOT);
                    if (msg.contains("mismatched column types")) {
                        return probeCoercedTypeInsert(connection, qualifiedTable, probe, probeState);
                    }
                    throw insertException;
                }
            }
            QueryResult queryResult = executor.executeQuery(connection, "SELECT v FROM %s LIMIT 1".formatted(qualifiedTable), 1);
            String actualType = queryResult.columns().isEmpty() ? "" : queryResult.columns().getFirst().type();
            probeState.returnedType = actualType;
            if (!canInsert) {
                probeState.extraCaveats.add("Schema/read-only probe (INSERT did not succeed)");
                return new Observed(SupportState.PARTIAL, "returned %s".formatted(actualType));
            }
            if (queryResult.rows().isEmpty()) {
                return new Observed(SupportState.FAILED, "Round-trip INSERT returned 0 rows");
            }
            Object value = queryResult.rows().getFirst().getFirst();
            boolean valueOk = probe.validator().test(value);
            boolean typeOk = trinoTypesEquivalent(probe.sqlType(), actualType);
            if (!valueOk) {
                probeState.extraCaveats.add("Value changed across round-trip: returned %s".formatted(value));
            }
            if (!typeOk) {
                probeState.extraCaveats.add("Coerced from %s to %s".formatted(probe.sqlType(), actualType));
            }
            if (valueOk && typeOk) {
                return new Observed(SupportState.FULL, "returned %s".formatted(actualType));
            }
            return new Observed(SupportState.PARTIAL, "returned %s (%s)".formatted(actualType, value));
        }
        finally {
            if (created) {
                executor.safeDrop(connection, "TABLE", qualifiedTable, checks, "types.%s.cleanup".formatted(probe.id()));
            }
        }
    }

    private Observed probeCoercedTypeInsert(
            Connection connection,
            String qualifiedTable,
            TypeProbe probe,
            TypeProbeState probeState)
            throws SQLException
    {
        QueryResult schemaResult = executor.executeQuery(connection, "SELECT v FROM %s LIMIT 1".formatted(qualifiedTable), 1);
        String coercedType = schemaResult.columns().isEmpty() ? "unknown" : schemaResult.columns().getFirst().type();
        probeState.returnedType = coercedType;
        if (!"unknown".equals(coercedType)) {
            try {
                executor.executeUpdate(connection, "INSERT INTO %s SELECT CAST(%s AS %s)".formatted(qualifiedTable, probe.literal(), coercedType));
                QueryResult roundTrip = executor.executeQuery(connection, "SELECT v FROM %s LIMIT 1".formatted(qualifiedTable), 1);
                if (!roundTrip.rows().isEmpty()) {
                    probeState.extraCaveats.add("Coerced from %s to %s on DDL; round-trip verified via CAST".formatted(probe.sqlType(), coercedType));
                    return new Observed(SupportState.PARTIAL, "coerced to %s (%s)".formatted(coercedType, roundTrip.rows().getFirst().getFirst()));
                }
            }
            catch (SQLException ignored) {
                // Fall back to ddl_only partial result below
            }
        }
        probeState.ddlOnly = true;
        probeState.extraCaveats.add("Coerced from %s to %s on DDL; INSERT rejected".formatted(probe.sqlType(), coercedType));
        return new Observed(SupportState.PARTIAL, "coerced to %s on DDL (DDL only)".formatted(coercedType));
    }

    private Observed probeNullRoundTrip(Connection connection, String nullTable, List<CheckResult> checks)
            throws SQLException
    {
        boolean created = false;
        try {
            executor.executeUpdate(connection, "CREATE TABLE %s (v VARCHAR)".formatted(nullTable));
            created = true;
            executor.executeUpdate(connection, "INSERT INTO %s VALUES (CAST(NULL AS VARCHAR))".formatted(nullTable));
            QueryResult queryResult = executor.executeQuery(connection, "SELECT v FROM %s LIMIT 1".formatted(nullTable), 1);
            if (queryResult.rows().isEmpty()) {
                return new Observed(SupportState.FAILED, "NULL round-trip returned 0 rows");
            }
            if (queryResult.rows().getFirst().getFirst() != null) {
                return new Observed(SupportState.FAILED, "Expected NULL, got %s".formatted(queryResult.rows().getFirst().getFirst()));
            }
            return new Observed(SupportState.FULL, "Verified NULL value round-trip");
        }
        finally {
            if (created) {
                executor.safeDrop(connection, "TABLE", nullTable, checks, "types.null_roundtrip.cleanup");
            }
        }
    }

    private FixedSchemaDmlChecks runFixedSchemaDmlProbe(
            Connection connection,
            String catalog,
            DmlProbeConfig probe,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            Map<String, CapabilityResult> capabilities,
            DmlDdlState state,
            boolean liveExternal,
            boolean allowCustomWriteSql)
    {
        if (liveExternal && !allowCustomWriteSql) {
            capabilities.put("dml_write", CapabilityResult.of(
                    SupportState.UNKNOWN,
                    "dml-ddl",
                    ImmutableList.of("Skipped descriptor dml_probe write SQL on live cluster without --allow-custom-write-sql"),
                    null));
            return new FixedSchemaDmlChecks(null, null, null, null);
        }

        boolean hasInsert = probe.insertSql() != null && !probe.insertSql().isBlank();
        CheckResult insertCheck = null;
        CheckResult updateCheck = null;
        CheckResult mergeCheck = null;
        CheckResult deleteCheck = null;

        if (hasInsert) {
            insertCheck = executor.runObservedCheck(
                    "dml_ddl.insert",
                    "dml-ddl",
                    quirks,
                    () -> probeFixedSchemaInsert(connection, catalog, probe, state));
            checks.add(insertCheck);
        }
        if (probe.updateSql() != null && !probe.updateSql().isBlank()) {
            updateCheck = executor.runObservedCheck(
                    "dml_ddl.update",
                    "dml-ddl",
                    quirks,
                    () -> probeFixedSchemaUpdate(connection, catalog, probe, hasInsert, state));
            checks.add(updateCheck);
        }
        if (probe.mergeSql() != null && !probe.mergeSql().isBlank()) {
            mergeCheck = executor.runObservedCheck(
                    "dml_ddl.merge",
                    "dml-ddl",
                    quirks,
                    () -> probeFixedSchemaMerge(connection, catalog, probe, hasInsert, state));
            checks.add(mergeCheck);
        }
        if (probe.deleteSql() != null && !probe.deleteSql().isBlank()) {
            deleteCheck = executor.runObservedCheck(
                    "dml_ddl.delete",
                    "dml-ddl",
                    quirks,
                    () -> probeFixedSchemaDelete(connection, catalog, probe, hasInsert, state));
            checks.add(deleteCheck);
        }
        return new FixedSchemaDmlChecks(insertCheck, updateCheck, mergeCheck, deleteCheck);
    }

    private Observed probeFixedSchemaInsert(Connection connection, String catalog, DmlProbeConfig probe, DmlDdlState state)
            throws SQLException
    {
        if (probe.verifyInsertSql() == null || probe.verifyInsertSql().isBlank()) {
            return new Observed(SupportState.INCONCLUSIVE, "dml_probe.verify_insert_sql is required to verify INSERT");
        }
        Optional<String> insertSql = resolveProbeSql(probe.insertSql(), catalog, state.capturedKey);
        if (insertSql.isEmpty()) {
            return new Observed(SupportState.FAILED, "insert_sql references ${key} without a captured key");
        }
        executor.executeUpdate(connection, insertSql.orElseThrow());

        if (probe.captureKeySql() != null && !probe.captureKeySql().isBlank()) {
            Optional<String> keySql = resolveProbeSql(probe.captureKeySql(), catalog, null);
            if (keySql.isPresent()) {
                QueryResult keyResult = executor.executeQuery(connection, keySql.orElseThrow(), 1);
                if (!keyResult.rows().isEmpty() && !keyResult.rows().getFirst().isEmpty() && keyResult.rows().getFirst().getFirst() != null) {
                    state.capturedKey = String.valueOf(keyResult.rows().getFirst().getFirst());
                }
            }
        }

        Optional<String> verifySql = resolveProbeSql(probe.verifyInsertSql(), catalog, state.capturedKey);
        if (verifySql.isEmpty()) {
            attemptFixedSchemaCleanup(connection, catalog, probe, state);
            return new Observed(SupportState.FAILED, "verify_insert_sql references ${key} but capture_key_sql returned no value");
        }
        QueryResult verifyResult = executor.executeQuery(connection, verifySql.orElseThrow(), SAMPLE_QUERY_MAX_ROWS);
        if (!matchesPositiveResult(verifyResult)) {
            attemptFixedSchemaCleanup(connection, catalog, probe, state);
            return new Observed(SupportState.FAILED, "INSERT verification query returned no matching rows");
        }
        if (probe.captureKeySql() != null && !probe.captureKeySql().isBlank() && state.capturedKey == null) {
            return new Observed(SupportState.FAILED, "Key capture query returned no value after INSERT");
        }
        state.insertSucceeded = true;
        return new Observed(SupportState.FULL, "Inserted and verified row on existing table");
    }

    private Observed probeFixedSchemaUpdate(Connection connection, String catalog, DmlProbeConfig probe, boolean hasInsert, DmlDdlState state)
            throws SQLException
    {
        if (probe.verifyUpdateSql() == null || probe.verifyUpdateSql().isBlank()) {
            return new Observed(SupportState.INCONCLUSIVE, "dml_probe.verify_update_sql is required to verify UPDATE");
        }
        if (hasInsert && !state.insertSucceeded) {
            return new Observed(SupportState.INCONCLUSIVE, "Skipped UPDATE because prerequisite INSERT did not succeed");
        }
        Optional<String> updateSql = resolveProbeSql(probe.updateSql(), catalog, state.capturedKey);
        Optional<String> verifySql = resolveProbeSql(probe.verifyUpdateSql(), catalog, state.capturedKey);
        if (updateSql.isEmpty() || verifySql.isEmpty()) {
            return new Observed(SupportState.FAILED, "UPDATE SQL references ${key} but no key was captured");
        }
        executor.executeUpdate(connection, updateSql.orElseThrow());
        QueryResult verifyResult = executor.executeQuery(connection, verifySql.orElseThrow(), SAMPLE_QUERY_MAX_ROWS);
        if (verifyResult.rows().isEmpty() || verifyResult.rows().getFirst().isEmpty()) {
            return new Observed(SupportState.FAILED, "UPDATE verification query returned 0 rows");
        }
        String expected = probe.expectedUpdateValue();
        Object actual = verifyResult.rows().getFirst().getFirst();
        if (expected != null && !expected.isBlank() && !expected.equals(String.valueOf(actual))) {
            return new Observed(SupportState.FAILED, "Expected '%s' after UPDATE, got '%s'".formatted(expected, actual));
        }
        return new Observed(SupportState.FULL, "Updated and verified row on existing table");
    }

    private Observed probeFixedSchemaMerge(Connection connection, String catalog, DmlProbeConfig probe, boolean hasInsert, DmlDdlState state)
            throws SQLException
    {
        if (probe.verifyMergeSql() == null || probe.verifyMergeSql().isBlank()) {
            return new Observed(SupportState.INCONCLUSIVE, "dml_probe.verify_merge_sql is required to verify MERGE");
        }
        if (hasInsert && !state.insertSucceeded) {
            return new Observed(SupportState.INCONCLUSIVE, "Skipped MERGE because prerequisite INSERT did not succeed");
        }
        Optional<String> mergeSql = resolveProbeSql(probe.mergeSql(), catalog, state.capturedKey);
        Optional<String> verifySql = resolveProbeSql(probe.verifyMergeSql(), catalog, state.capturedKey);
        if (mergeSql.isEmpty() || verifySql.isEmpty()) {
            return new Observed(SupportState.FAILED, "MERGE SQL references ${key} but no key was captured");
        }
        executor.executeUpdate(connection, mergeSql.orElseThrow());
        QueryResult verifyResult = executor.executeQuery(connection, verifySql.orElseThrow(), SAMPLE_QUERY_MAX_ROWS);
        if (!matchesPositiveResult(verifyResult)) {
            return new Observed(SupportState.FAILED, "MERGE verification query returned no matching rows");
        }
        return new Observed(SupportState.FULL, "Merged and verified row on existing table");
    }

    private Observed probeFixedSchemaDelete(Connection connection, String catalog, DmlProbeConfig probe, boolean hasInsert, DmlDdlState state)
            throws SQLException
    {
        if (probe.verifyDeleteSql() == null || probe.verifyDeleteSql().isBlank()) {
            return new Observed(SupportState.INCONCLUSIVE, "dml_probe.verify_delete_sql is required to verify DELETE");
        }
        if (hasInsert && !state.insertSucceeded) {
            return new Observed(SupportState.INCONCLUSIVE, "Skipped DELETE because prerequisite INSERT did not succeed");
        }
        Optional<String> deleteSql = resolveProbeSql(probe.deleteSql(), catalog, state.capturedKey);
        Optional<String> verifySql = resolveProbeSql(probe.verifyDeleteSql(), catalog, state.capturedKey);
        if (deleteSql.isEmpty() || verifySql.isEmpty()) {
            return new Observed(SupportState.FAILED, "DELETE SQL references ${key} but no key was captured");
        }
        executor.executeUpdate(connection, deleteSql.orElseThrow());
        QueryResult verifyResult = executor.executeQuery(connection, verifySql.orElseThrow(), SAMPLE_QUERY_MAX_ROWS);
        if (!matchesZeroResult(verifyResult)) {
            return new Observed(SupportState.FAILED, "DELETE verification query still found matching rows");
        }
        return new Observed(SupportState.FULL, "Deleted and verified row on existing table");
    }

    private void attemptFixedSchemaCleanup(Connection connection, String catalog, DmlProbeConfig probe, DmlDdlState state)
    {
        if (probe.deleteSql() == null || probe.deleteSql().isBlank()) {
            return;
        }
        Optional<String> deleteSql = resolveProbeSql(probe.deleteSql(), catalog, state.capturedKey);
        if (deleteSql.isEmpty()) {
            return;
        }
        try {
            executor.executeUpdate(connection, deleteSql.orElseThrow());
        }
        catch (SQLException ignored) {
            // Best-effort cleanup after failed INSERT verification
        }
    }

    private void runExistingTableTypeProbes(
            Connection connection,
            String catalog,
            String schema,
            String table,
            List<ColumnDefinition> columns,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            List<TypeMappingResult> typeMappings,
            Map<String, CapabilityResult> capabilities)
    {
        Map<String, List<ColumnDefinition>> complexColumnsByKind = new LinkedHashMap<>();
        complexColumnsByKind.put("array", new ArrayList<>());
        complexColumnsByKind.put("map", new ArrayList<>());
        complexColumnsByKind.put("row", new ArrayList<>());

        Map<String, List<ColumnDefinition>> scalarColumnsByType = new LinkedHashMap<>();
        for (ColumnDefinition column : columns) {
            String kind = VerificationRunner.classifyComplexTypeKind(column.type());
            if (kind != null) {
                complexColumnsByKind.get(kind).add(column);
            }
            else {
                scalarColumnsByType.computeIfAbsent(column.type().toLowerCase(Locale.ROOT), _ -> new ArrayList<>()).add(column);
            }
        }

        boolean hasAnyComplexColumn = complexColumnsByKind.values().stream().anyMatch(list -> !list.isEmpty());
        if (!hasAnyComplexColumn) {
            return;
        }

        String qualifiedTable = qualifiedTableName(catalog, schema, table);
        Map<String, Object> sampleNonNullValues = new LinkedHashMap<>();
        try {
            QueryResult sampleRows = executor.executeQuery(connection, "SELECT * FROM %s LIMIT %d".formatted(qualifiedTable, SAMPLE_QUERY_MAX_ROWS), SAMPLE_QUERY_MAX_ROWS);
            for (List<Object> row : sampleRows.rows()) {
                for (int index = 0; index < sampleRows.columns().size() && index < row.size(); index++) {
                    String columnName = sampleRows.columns().get(index).name();
                    Object value = row.get(index);
                    if (value != null && !sampleNonNullValues.containsKey(columnName)) {
                        sampleNonNullValues.put(columnName, value);
                    }
                }
            }
        }
        catch (SQLException ignored) {
            // Individual column probes below still run and report any read errors directly
        }

        for (List<ColumnDefinition> scalarGroup : scalarColumnsByType.values()) {
            ColumnDefinition representative = scalarGroup.getFirst();
            boolean observedNonNull = scalarGroup.stream().anyMatch(column -> sampleNonNullValues.containsKey(column.name()));
            SupportState state = observedNonNull ? SupportState.FULL : SupportState.PARTIAL;
            List<String> caveats = observedNonNull
                    ? null
                    : ImmutableList.of("Column present in schema on %s.%s; sample rows returned NULL".formatted(schema, table));
            typeMappings.add(new TypeMappingResult(
                    representative.type().toUpperCase(Locale.ROOT),
                    null,
                    "read",
                    state,
                    caveats,
                    null));
        }

        Map<String, SupportState> complexStates = new LinkedHashMap<>();
        List<String> complexCaveats = new ArrayList<>();
        for (String kind : ImmutableList.of("array", "map", "row")) {
            List<ColumnDefinition> candidates = complexColumnsByKind.get(kind);
            if (candidates.isEmpty()) {
                complexCaveats.add("%s not present on sample table %s.%s".formatted(kind.toUpperCase(Locale.ROOT), schema, table));
                continue;
            }
            ColumnDefinition selected = candidates.stream()
                    .filter(column -> sampleNonNullValues.containsKey(column.name()))
                    .findFirst()
                    .orElse(candidates.getFirst());

            TypeProbeState probeState = new TypeProbeState(selected.type());
            CheckResult check = executor.runObservedCheck(
                            "types.%s".formatted(kind),
                            "relational",
                            quirks,
                            () -> probeExistingComplexColumn(connection, qualifiedTable, table, kind, selected, probeState))
                    .withAdditionalCaveats(probeState.extraCaveats);

            checks.add(check);
            complexStates.put(kind, check.state());
            if (check.state() != SupportState.FULL) {
                complexCaveats.add("%s: %s".formatted(kind.toUpperCase(Locale.ROOT), check.state().jsonValue()));
            }
            typeMappings.add(new TypeMappingResult(
                    summarizeTypeLabel(probeState.returnedType),
                    null,
                    "read",
                    check.state(),
                    check.caveats(),
                    null));
        }

        if (complexStates.size() == 3 && complexStates.values().stream().allMatch(state -> state == SupportState.FULL)) {
            capabilities.put("complex_types", CapabilityResult.of(
                    SupportState.FULL,
                    "relational",
                    null,
                    "Verified ARRAY, MAP, ROW columns on %s.%s".formatted(schema, table)));
        }
        else if (complexStates.values().stream().anyMatch(state -> state == SupportState.FULL || state == SupportState.PARTIAL)) {
            capabilities.put("complex_types", CapabilityResult.of(
                    SupportState.PARTIAL,
                    "relational",
                    complexCaveats,
                    "Verified complex type columns on %s.%s".formatted(schema, table)));
        }
        else {
            capabilities.put("complex_types", CapabilityResult.of(
                    SupportState.UNSUPPORTED,
                    "relational",
                    complexCaveats,
                    "Complex type column probes on %s.%s".formatted(schema, table)));
        }
    }

    private Observed probeExistingComplexColumn(
            Connection connection,
            String qualifiedTable,
            String table,
            String kind,
            ColumnDefinition selected,
            TypeProbeState probeState)
            throws SQLException
    {
        String nonNullSql = "SELECT %s FROM %s WHERE %s IS NOT NULL LIMIT 1"
                .formatted(quoteIdentifier(selected.name()), qualifiedTable, quoteIdentifier(selected.name()));
        QueryResult queryResult = executor.executeQuery(connection, nonNullSql, 1);
        if (!queryResult.columns().isEmpty()) {
            probeState.returnedType = queryResult.columns().getFirst().type();
        }
        if (!queryResult.rows().isEmpty() && !queryResult.rows().getFirst().isEmpty() && queryResult.rows().getFirst().getFirst() != null) {
            Object value = queryResult.rows().getFirst().getFirst();
            if (matchesComplexKind(kind, value)) {
                return new Observed(SupportState.FULL, "Read %s from %s.%s".formatted(probeState.returnedType, table, selected.name()));
            }
            probeState.extraCaveats.add("Unexpected JDBC value type %s for %s".formatted(value.getClass().getSimpleName(), probeState.returnedType));
            return new Observed(SupportState.PARTIAL, "Read %s from %s.%s".formatted(probeState.returnedType, table, selected.name()));
        }
        QueryResult fallback = executor.executeQuery(connection, "SELECT %s FROM %s LIMIT 1".formatted(quoteIdentifier(selected.name()), qualifiedTable), 1);
        if (!fallback.columns().isEmpty()) {
            probeState.returnedType = fallback.columns().getFirst().type();
        }
        probeState.extraCaveats.add("Column present in schema; sample rows returned NULL");
        return new Observed(SupportState.PARTIAL, "Schema exposes %s on %s.%s (NULL in sample rows)".formatted(probeState.returnedType, table, selected.name()));
    }

    private void runConnectorSampleFunctionCheck(
            Connection connection,
            VerifyConfig verifyConfig,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            boolean liveExternal,
            boolean allowCustomSql)
    {
        if (liveExternal && !allowCustomSql) {
            checks.add(new CheckResult(
                    "functions.sample_function",
                    "functions",
                    SupportState.INCONCLUSIVE,
                    0,
                    "Skipped descriptor sample_function_query on live cluster without --allow-custom-sql",
                    null));
            return;
        }
        checks.add(executor.runObservedCheck(
                "functions.sample_function",
                "functions",
                quirks,
                () -> probeSampleFunction(connection, verifyConfig.sampleFunctionQuery(), verifyConfig.expectedFunctionResult())));
    }

    private Observed probeSampleFunction(Connection connection, String sampleQuery, String expectedResult)
            throws SQLException
    {
        QueryResult result = executor.executeQuery(connection, sampleQuery, 1);
        if (result.rows().isEmpty() || result.rows().getFirst().isEmpty()) {
            return new Observed(SupportState.FAILED, "Sample function query returned 0 rows");
        }
        Object actual = result.rows().getFirst().getFirst();
        if (expectedResult != null && !expectedResult.isBlank() && !expectedResult.equals(String.valueOf(actual))) {
            return new Observed(SupportState.FAILED, "Expected '%s' from sample function query, got '%s'".formatted(expectedResult, actual));
        }
        return new Observed(SupportState.FULL, "Executed sample function query (-> %s)".formatted(actual));
    }

    private void runFunctionsProfile(
            Connection connection,
            String catalog,
            VerifyConfig verifyConfig,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            Map<String, CapabilityResult> capabilities,
            boolean liveExternal,
            boolean allowCustomSql)
    {
        String tableFunctionSql = verifyConfig != null && verifyConfig.samplePtfQuery() != null ? verifyConfig.samplePtfQuery().trim() : "";
        if (tableFunctionSql.isBlank()) {
            capabilities.put("table_functions", CapabilityResult.of(
                    SupportState.UNKNOWN,
                    "functions",
                    ImmutableList.of("Configure verify_config.sample_ptf_query to probe polymorphic table functions"),
                    null));
            return;
        }
        if (liveExternal && !allowCustomSql) {
            capabilities.put("table_functions", CapabilityResult.of(
                    SupportState.UNKNOWN,
                    "functions",
                    ImmutableList.of("Skipped descriptor sample_ptf_query on live cluster without --allow-custom-sql"),
                    null));
            return;
        }
        String resolvedSql = tableFunctionSql.replace("${catalog}", catalog);
        CheckResult check = executor.runObservedCheck(
                "functions.table_function",
                "functions",
                quirks,
                () -> probeTableFunction(connection, resolvedSql));
        checks.add(check);
        capabilities.put("table_functions", CapabilityResult.of(check.state(), "functions", check.caveats(), resolvedSql));
    }

    private Observed probeTableFunction(Connection connection, String tableFunctionSql)
            throws SQLException
    {
        if (!isTableFunctionQuery(tableFunctionSql)) {
            return new Observed(SupportState.FAILED, "sample_ptf_query must invoke a table function using TABLE(...)");
        }
        QueryResult queryResult = executor.executeQuery(connection, tableFunctionSql, TABLE_FUNCTION_MAX_ROWS);
        return new Observed(SupportState.FULL, "%d row(s)".formatted(queryResult.rows().size()));
    }

    private void runFteProfile(
            Connection connection,
            String catalog,
            String schema,
            String table,
            String scratchSchema,
            boolean canWriteFte,
            boolean connectorSupportsWrites,
            DeclaredCapability declaredFte,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks,
            Map<String, CapabilityResult> capabilities)
    {
        String qualifiedTable = qualifiedTableName(catalog, schema, table);
        boolean sessionSwitched = false;
        try {
            executor.executeUpdate(connection, "SET SESSION retry_policy = 'TASK'");
            sessionSwitched = true;
        }
        catch (SQLException exception) {
            String message = exception.getMessage() == null ? "" : exception.getMessage().toLowerCase(Locale.ROOT);
            if (message.contains("exchange manager") || message.contains("retry_policy")) {
                return;
            }
            checks.add(new CheckResult(
                    "fte.session",
                    "fte",
                    SupportState.INCONCLUSIVE,
                    0,
                    ObjectMappers.stripTrinoQueryIds(exception.getMessage()),
                    null));
            return;
        }

        try {
            CheckResult fteRead = executor.runObservedCheck("fte.read", "fte", quirks, () -> probeFteRead(connection, qualifiedTable));
            checks.add(fteRead);

            CheckResult fteWrite = null;
            if (canWriteFte && !scratchSchema.isBlank()) {
                String fteTable = qualifiedTableName(catalog, scratchSchema, "trino_verify_fte_%s".formatted(
                        UUID.randomUUID().toString().replace("-", "").substring(0, TYPE_TEMP_SUFFIX_LENGTH)));
                fteWrite = executor.runObservedCheck("fte.write", "fte", quirks, () -> probeFteWrite(connection, fteTable, checks));
                checks.add(fteWrite);
            }

            capabilities.put("fte", aggregateFteCapability(fteRead, fteWrite, connectorSupportsWrites, declaredFte));
        }
        finally {
            if (sessionSwitched) {
                try {
                    executor.executeUpdate(connection, "SET SESSION retry_policy = 'NONE'");
                }
                catch (SQLException ignored) {
                    // Best-effort session reset
                }
            }
        }
    }

    private Observed probeFteRead(Connection connection, String qualifiedTable)
            throws SQLException
    {
        QueryResult result = executor.executeQuery(connection, "SELECT * FROM %s LIMIT %d".formatted(qualifiedTable, SAMPLE_QUERY_MAX_ROWS), SAMPLE_QUERY_MAX_ROWS);
        return new Observed(SupportState.FULL, "Task-level FTE SELECT returned %d row(s)".formatted(result.rows().size()));
    }

    private Observed probeFteWrite(Connection connection, String fteTable, List<CheckResult> checks)
            throws SQLException
    {
        boolean created = false;
        try {
            executor.executeUpdate(connection, "CREATE TABLE %s AS SELECT 1 AS id".formatted(fteTable));
            created = true;
            QueryResult count = executor.executeQuery(connection, "SELECT count(*) FROM %s".formatted(fteTable), 1);
            long rows = count.rows().isEmpty() ? 0 : ((Number) count.rows().getFirst().getFirst()).longValue();
            if (rows != 1) {
                return new Observed(SupportState.FAILED, "Expected 1 row from FTE CTAS, got %d".formatted(rows));
            }
            return new Observed(SupportState.FULL, "Task-level FTE CTAS verified");
        }
        finally {
            if (created) {
                executor.safeDrop(connection, "TABLE", fteTable, checks, "fte.cleanup_table");
            }
        }
    }

    private void runAuthProbe(
            AuthProbeConfig authProbe,
            ManagedEnvironment environment,
            Map<String, CapabilityResult> capabilities,
            Map<String, QuirkOverride> quirks,
            List<CheckResult> checks)
    {
        String method = authProbe.method() == null ? "unknown" : authProbe.method();
        String checkId = "auth." + method.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "_");
        if (environment == null || environment.backend() == null || environment.backendPort() == null) {
            checks.add(new CheckResult(
                    checkId,
                    "auth",
                    SupportState.INCONCLUSIVE,
                    0,
                    "Skipped auth_probe: backend container or wait_port unavailable",
                    null));
            return;
        }
        int expectedStatus = authProbe.expectedStatus() != null ? authProbe.expectedStatus() : 401;
        String path = authProbe.unauthenticatedPath().startsWith("/")
                ? authProbe.unauthenticatedPath()
                : "/" + authProbe.unauthenticatedPath();
        String uri = "http://%s:%d%s".formatted(
                environment.backend().getHost(),
                environment.backend().getMappedPort(environment.backendPort()),
                path);
        CheckResult check = executor.runObservedCheck(
                checkId,
                "auth",
                quirks,
                () -> probeAuthEnforcement(authProbe, uri, path, expectedStatus, capabilities));
        checks.add(check);
    }

    private Observed probeAuthEnforcement(
            AuthProbeConfig authProbe,
            String uri,
            String path,
            int expectedStatus,
            Map<String, CapabilityResult> capabilities)
            throws SQLException
    {
        int status = SqlProbeExecutor.sendHttpProbe(uri, "GET", null, ImmutableMap.of(), false);
        if (status != expectedStatus) {
            return new Observed(SupportState.FAILED, "Expected HTTP %d without credentials at %s, got %d".formatted(expectedStatus, path, status));
        }
        CapabilityResult readCap = capabilities.get("read");
        if (readCap == null || (readCap.state() != SupportState.FULL && readCap.state() != SupportState.PARTIAL)) {
            return new Observed(SupportState.FAILED, "Unauthenticated request rejected (%d), but authenticated Trino read did not succeed".formatted(status));
        }
        return new Observed(SupportState.FULL, "Backend rejected unauthenticated request (HTTP %d); Trino authenticated via %s".formatted(status, authProbe.method()));
    }

    private static boolean collectDdlSubCheck(String label, CheckResult check, List<String> caveats)
    {
        if (check == null) {
            caveats.add("%s not probed".formatted(label));
            return false;
        }
        if (check.caveats() != null) {
            caveats.addAll(check.caveats());
        }
        if (check.state() == SupportState.FULL) {
            return true;
        }
        if (check.caveats() == null || check.caveats().isEmpty()) {
            caveats.add("%s %s: %s".formatted(label, check.state().jsonValue(), check.detail()));
        }
        return false;
    }

    private static String describeTopNShortfall(SupportState state)
    {
        return switch (state) {
            case PARTIAL -> "LIMIT pushed down; TopN (ORDER BY ... LIMIT) partially pushed down";
            case UNSUPPORTED -> "LIMIT pushed down; TopN (ORDER BY ... LIMIT) evaluated in Trino";
            default -> "LIMIT pushed down; TopN state is %s".formatted(state.jsonValue());
        };
    }

    private static String describeLimitShortfall(SupportState state)
    {
        return switch (state) {
            case PARTIAL -> "TopN pushed down; plain LIMIT partially pushed down";
            case UNSUPPORTED -> "TopN pushed down; plain LIMIT evaluated in Trino";
            default -> "TopN pushed down; plain LIMIT state is %s".formatted(state.jsonValue());
        };
    }

    private static boolean trinoTypesEquivalent(String expected, String actual)
    {
        return normalizeTrinoType(expected).equals(normalizeTrinoType(actual));
    }

    private static String normalizeTrinoType(String type)
    {
        return type.toLowerCase(Locale.ROOT)
                .replace("\"", "")
                .replace(" ", "")
                .replace("time(3)", "time")
                .replace("timestamp(3)", "timestamp")
                .replace("intervalyear(2)tomonth", "intervalyeartomonth")
                .replace("intervalday(2)tosecond(6)", "intervaldaytosecond");
    }

    private static boolean exactIntegralEquals(Object value, long expected)
    {
        if (value instanceof Byte || value instanceof Short || value instanceof Integer || value instanceof Long) {
            return ((Number) value).longValue() == expected;
        }
        if (value instanceof BigDecimal decimal) {
            return decimal.compareTo(BigDecimal.valueOf(expected)) == 0;
        }
        return false;
    }

    private static boolean doubleClose(Object value, double expected)
    {
        return value instanceof Number number && Math.abs(number.doubleValue() - expected) < FLOAT_TOLERANCE;
    }

    private static boolean decimalEquals(Object value, String expected)
    {
        if (value == null) {
            return false;
        }
        try {
            return new BigDecimal(value.toString()).compareTo(new BigDecimal(expected)) == 0;
        }
        catch (NumberFormatException ignored) {
            return false;
        }
    }

    private static boolean bytesMatchExpected(Object value)
    {
        if (value instanceof byte[] bytes) {
            return Arrays.equals(bytes, EXPECTED_VARBINARY);
        }
        if (value instanceof String text) {
            try {
                return Arrays.equals(Base64.getDecoder().decode(text), EXPECTED_VARBINARY);
            }
            catch (IllegalArgumentException ignored) {
                return false;
            }
        }
        return false;
    }

    private static boolean matchesComplexKind(String kind, Object value)
    {
        return switch (kind) {
            case "array" -> value instanceof Array || value instanceof List<?>;
            case "map" -> value instanceof Map<?, ?>;
            case "row" -> value instanceof Row || value instanceof Map<?, ?> || value instanceof Struct;
            default -> false;
        };
    }

    private static String summarizeTypeLabel(String trinoType)
    {
        String upper = trinoType.toUpperCase(Locale.ROOT);
        if (upper.length() <= 60) {
            return upper;
        }
        if (upper.startsWith("ARRAY(ROW(")) {
            return "ARRAY(ROW(...))";
        }
        if (upper.startsWith("ARRAY(")) {
            return "ARRAY(...)";
        }
        if (upper.startsWith("MAP(")) {
            return "MAP(...)";
        }
        if (upper.startsWith("ROW(")) {
            return "ROW(...)";
        }
        return upper.substring(0, 57) + "...";
    }

    private static Optional<String> findOrderableColumn(List<ColumnDefinition> columns)
    {
        for (ColumnDefinition column : columns) {
            if (VerificationRunner.classifyComplexTypeKind(column.type()) == null
                    && !column.type().toLowerCase(Locale.ROOT).equals("json")) {
                return Optional.of(column.name());
            }
        }
        return Optional.empty();
    }

    private static boolean matchesExpectedArray(Object value)
    {
        if (value instanceof Array sqlArray) {
            try {
                Object inner = sqlArray.getArray();
                if (inner instanceof Object[] elements) {
                    return elements.length == 3
                            && exactIntegralEquals(elements[0], 1)
                            && exactIntegralEquals(elements[1], 2)
                            && exactIntegralEquals(elements[2], 3);
                }
            }
            catch (SQLException ignored) {
                return false;
            }
        }
        return false;
    }

    private static boolean matchesExpectedMap(Object value)
    {
        if (value instanceof Map<?, ?> map) {
            return map.size() == 1 && exactIntegralEquals(map.get("a"), 1);
        }
        return false;
    }

    private static boolean matchesExpectedRow(Object value)
    {
        return matchesTwoFieldRow(value, "a", "b");
    }

    private static boolean matchesExpectedNestedRow(Object value)
    {
        return matchesTwoFieldRow(value, "id", "name");
    }

    private static boolean matchesTwoFieldRow(Object value, String firstKey, String secondKey)
    {
        if (value instanceof Row row) {
            List<RowField> fields = row.getFields();
            return fields.size() == 2
                    && exactIntegralEquals(fields.get(0).getValue(), 1)
                    && "x".equals(fields.get(1).getValue());
        }
        if (value instanceof Map<?, ?> map) {
            return exactIntegralEquals(map.get(firstKey), 1) && "x".equals(map.get(secondKey));
        }
        if (value instanceof Struct struct) {
            try {
                Object[] attributes = struct.getAttributes();
                return attributes.length == 2 && exactIntegralEquals(attributes[0], 1) && "x".equals(attributes[1]);
            }
            catch (SQLException ignored) {
                return false;
            }
        }
        return false;
    }

    private record LifecycleInfo(boolean catalogFound, String schema, String table, List<ColumnDefinition> columns) {}

    private record DmlProfileResult(String probeTable, boolean insertedRowsSurvive, boolean createTableSucceeded, CheckResult analyzeCheck) {}

    private record FixedSchemaDmlChecks(
            CheckResult insertCheck,
            CheckResult updateCheck,
            CheckResult mergeCheck,
            CheckResult deleteCheck) {}

    private record TypeProbe(
            String id,
            String sqlType,
            String literal,
            boolean complex,
            Predicate<Object> validator) {}

    private static final class LifecycleState
    {
        private boolean catalogFound;
        private final List<String> schemas = new ArrayList<>();
        private String chosenTable;
        private final List<ColumnDefinition> columns = new ArrayList<>();

        private LifecycleState(String initialTable)
        {
            this.chosenTable = initialTable;
        }
    }

    private static final class DmlDdlState
    {
        private boolean createSucceeded;
        private boolean insertSucceeded;
        private String capturedKey;
    }

    private static final class TypeProbeState
    {
        private String returnedType;
        private boolean ddlOnly;
        private final List<String> extraCaveats = new ArrayList<>();

        private TypeProbeState()
        {
            this("");
        }

        private TypeProbeState(String initialType)
        {
            this.returnedType = initialType;
        }
    }
}

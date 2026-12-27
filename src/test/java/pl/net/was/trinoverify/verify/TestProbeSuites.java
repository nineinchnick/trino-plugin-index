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
import org.junit.jupiter.api.Test;
import pl.net.was.trinoverify.model.PluginDescriptor;
import pl.net.was.trinoverify.model.PluginDescriptor.DeclaredCapability;
import pl.net.was.trinoverify.model.PluginDescriptor.VerifyConfig;
import pl.net.was.trinoverify.model.SupportState;
import pl.net.was.trinoverify.model.VerificationReport.CapabilityResult;
import pl.net.was.trinoverify.model.VerificationReport.CheckResult;
import pl.net.was.trinoverify.verify.SqlProbeExecutor.ColumnDefinition;
import pl.net.was.trinoverify.verify.SqlProbeExecutor.DropResult;
import pl.net.was.trinoverify.verify.SqlProbeExecutor.QueryResult;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Time;
import java.time.OffsetDateTime;
import java.time.OffsetTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

final class TestProbeSuites
{
    @Test
    void testResolveProbeSqlSubstitutesCatalogAndRequiresCapturedKey()
    {
        assertThat(ConnectorProbeSuite.resolveProbeSql(
                "DELETE FROM \"${catalog}\".\"ec2\".\"instances\" WHERE id = '${key}'",
                "custom_aws",
                "i-123'abc"))
                .contains("DELETE FROM \"custom_aws\".\"ec2\".\"instances\" WHERE id = 'i-123''abc'");

        assertThat(ConnectorProbeSuite.resolveProbeSql(
                "DELETE FROM \"${catalog}\".\"ec2\".\"instances\" WHERE id = '${key}'",
                "custom_aws",
                null))
                .isEmpty();

        assertThat(ConnectorProbeSuite.resolveProbeSql(
                "INSERT INTO \"${catalog}\".\"default\".\"items\" VALUES (1)",
                "my_api",
                null))
                .contains("INSERT INTO \"my_api\".\"default\".\"items\" VALUES (1)");
    }

    @Test
    void testMatchesPositiveResultHandlesBooleanFalse()
    {
        QueryResult falseResult = new QueryResult(
                ImmutableList.of(new ColumnDefinition("ok", "boolean")),
                ImmutableList.of(ImmutableList.of(false)));
        QueryResult trueResult = new QueryResult(
                ImmutableList.of(new ColumnDefinition("ok", "boolean")),
                ImmutableList.of(ImmutableList.of(true)));
        QueryResult zeroResult = new QueryResult(
                ImmutableList.of(new ColumnDefinition("c", "bigint")),
                ImmutableList.of(ImmutableList.of(0L)));

        assertThat(ConnectorProbeSuite.matchesPositiveResult(falseResult)).isFalse();
        assertThat(ConnectorProbeSuite.matchesPositiveResult(trueResult)).isTrue();
        assertThat(ConnectorProbeSuite.matchesPositiveResult(zeroResult)).isFalse();
    }

    @Test
    void testTimezoneIndependentTemporalAndIntervalValidators()
    {
        assertThat(ConnectorProbeSuite.matchesTimeWithMillis("12:34:56.789")).isTrue();
        assertThat(ConnectorProbeSuite.matchesTimeWithMillis("12:34:56")).isFalse();
        assertThat(ConnectorProbeSuite.matchesTimeWithMillis(new Time(Time.valueOf("12:34:56").getTime() + 789L))).isTrue();
        assertThat(ConnectorProbeSuite.matchesTimeWithMillis(Time.valueOf("12:34:56"))).isFalse();

        assertThat(ConnectorProbeSuite.matchesTimeTz("12:34:56.789+00:00")).isTrue();
        assertThat(ConnectorProbeSuite.matchesTimeTz("13:34:56.789+01:00")).isTrue();
        assertThat(ConnectorProbeSuite.matchesTimeTz(OffsetTime.of(13, 34, 56, 789_000_000, ZoneOffset.ofHours(1)))).isTrue();
        assertThat(ConnectorProbeSuite.matchesTimeTz("13:34:56.789+00:00")).isFalse();

        assertThat(ConnectorProbeSuite.matchesTimestampTz("2026-01-15 12:34:56.789 UTC")).isTrue();
        assertThat(ConnectorProbeSuite.matchesTimestampTz("2026-01-15 13:34:56.789 Europe/Warsaw")).isTrue();
        assertThat(ConnectorProbeSuite.matchesTimestampTz(OffsetDateTime.parse("2026-01-15T13:34:56.789+01:00"))).isTrue();
        assertThat(ConnectorProbeSuite.matchesTimestampTz("2026-01-15 13:34:56.789 UTC")).isFalse();

        assertThat(ConnectorProbeSuite.matchesIntervalDayToSecond("1 02:03:04.567")).isTrue();
        assertThat(ConnectorProbeSuite.matchesIntervalDayToSecond("0 02:03:04.567")).isFalse();
    }

    @Test
    void testTableFunctionQueryDetection()
    {
        assertThat(ConnectorProbeSuite.isTableFunctionQuery("SELECT * FROM TABLE(postgresql.system.query(query => 'SELECT 1'))")).isTrue();
        assertThat(ConnectorProbeSuite.isTableFunctionQuery("SELECT datasketches.theta.theta_sketch_cardinality(NULL)")).isFalse();
    }

    @Test
    void testPermissionDeniedDetectionIgnoresGenericCannotErrors()
    {
        assertThat(SqlProbeExecutor.isPermissionDenied(new SQLException("Query failed: Access Denied: Cannot select from table", "42000", 4))).isTrue();
        assertThat(SqlProbeExecutor.isPermissionDenied(new SQLException("Access Denied: insufficient privileges"))).isTrue();
        assertThat(SqlProbeExecutor.isPermissionDenied(new SQLException("Column 'nosuch' cannot be resolved"))).isFalse();
    }

    @Test
    void testRunObservedCheckCatchesRuntimeExceptions()
    {
        SqlProbeExecutor executor = new SqlProbeExecutor();
        CheckResult result = executor.runObservedCheck("auth.test", "auth", ImmutableMap.of(), () -> {
            throw new IllegalArgumentException("Malformed probe URI");
        });
        assertThat(result.state()).isEqualTo(SupportState.FAILED);
        assertThat(result.detail()).contains("Malformed probe URI");
    }

    @Test
    void testCapabilityAggregationsPropagateQuirksFailuresAndFteWriteCap()
    {
        CheckResult limitFull = new CheckResult("relational.limit_pushdown", "relational", SupportState.FULL, 10, "pushed", null);
        CheckResult topNPartial = new CheckResult("relational.topn_pushdown", "relational", SupportState.PARTIAL, 10, "partial", null);
        CapabilityResult limitCap = ConnectorProbeSuite.aggregateLimitTopNCapability(limitFull, topNPartial);
        assertThat(limitCap.state()).isEqualTo(SupportState.PARTIAL);
        assertThat(limitCap.caveats()).anyMatch(caveat -> caveat.contains("partially pushed down"));

        CheckResult insertFailed = new CheckResult("dml_ddl.insert", "dml-ddl", SupportState.FAILED, 10, "write error", null);
        CapabilityResult dmlFailed = ConnectorProbeSuite.aggregateDmlWriteCapability(insertFailed, null, null, null);
        assertThat(dmlFailed.state()).isEqualTo(SupportState.FAILED);

        CheckResult viewUnsupported = new CheckResult("dml_ddl.create_view", "dml-ddl", SupportState.UNSUPPORTED, 10, "unsupported", null);
        CheckResult mvFailed = new CheckResult("dml_ddl.create_materialized_view", "dml-ddl", SupportState.FAILED, 10, "refresh failed", null);
        CapabilityResult mvCap = ConnectorProbeSuite.aggregateViewsMvCapability(viewUnsupported, mvFailed);
        assertThat(mvCap.state()).isEqualTo(SupportState.FAILED);

        CheckResult createOk = new CheckResult("dml_ddl.create_table", "dml-ddl", SupportState.FULL, 10, "created", null);
        CheckResult alterOk = new CheckResult("dml_ddl.alter_table", "dml-ddl", SupportState.FULL, 10, "ok", null);
        CheckResult truncateInconclusive = new CheckResult("dml_ddl.truncate", "dml-ddl", SupportState.INCONCLUSIVE, 10, "no rows", null);
        CheckResult schemaPartial = new CheckResult("dml_ddl.create_schema", "dml-ddl", SupportState.PARTIAL, 10, "drop unsupported", null);
        CapabilityResult ddlCap = ConnectorProbeSuite.aggregateDdlCapability(createOk, alterOk, truncateInconclusive, schemaPartial, DropResult.SUCCEEDED);
        assertThat(ddlCap.state()).isEqualTo(SupportState.PARTIAL);

        CheckResult fteReadFull = new CheckResult("fte.read", "fte", SupportState.FULL, 10, "read ok", null);
        DeclaredCapability declaredPartial = new DeclaredCapability(SupportState.PARTIAL, ImmutableList.of("Non-idempotent write retries depend on API"));
        CapabilityResult fteWritableUncovered = ConnectorProbeSuite.aggregateFteCapability(fteReadFull, null, true, declaredPartial);
        assertThat(fteWritableUncovered.state()).isEqualTo(SupportState.PARTIAL);
        assertThat(fteWritableUncovered.caveats()).contains("Non-idempotent write retries depend on API");

        CapabilityResult fteReadOnly = ConnectorProbeSuite.aggregateFteCapability(fteReadFull, null, false, null);
        assertThat(fteReadOnly.state()).isEqualTo(SupportState.FULL);

        CheckResult statsFull = new CheckResult("readonly.table_statistics", "readonly", SupportState.FULL, 10, "row_count=25", null);
        CheckResult analyzeUnsupported = new CheckResult("dml_ddl.analyze", "dml-ddl", SupportState.UNSUPPORTED, 10, "unsupported", null);
        CheckResult analyzeFull = new CheckResult("dml_ddl.analyze", "dml-ddl", SupportState.FULL, 10, "ok", null);
        assertThat(ConnectorProbeSuite.aggregateTableStatisticsCapability(statsFull, null, false).state()).isEqualTo(SupportState.FULL);
        assertThat(ConnectorProbeSuite.aggregateTableStatisticsCapability(statsFull, analyzeUnsupported, true).state()).isEqualTo(SupportState.PARTIAL);
        assertThat(ConnectorProbeSuite.aggregateTableStatisticsCapability(statsFull, analyzeFull, true).state()).isEqualTo(SupportState.FULL);
    }

    @Test
    void testNonConnectorProbesGateCustomSqlOnLiveClusters()
    {
        List<String> executedSql = new ArrayList<>();
        Connection stubConnection = createStubConnection(executedSql);
        PluginDescriptor descriptor = new PluginDescriptor(
                "custom-ext",
                "Custom Ext",
                ImmutableList.of("types", "access-control", "blob-cache", "language-function-engine"),
                null,
                "Test",
                "third-party",
                "runtime",
                "stable",
                "https://github.com/example/ext",
                null,
                "Apache-2.0",
                null,
                ImmutableList.of("lifecycle"),
                null,
                null,
                null,
                null,
                VerifyConfig.builder()
                        .typeProbeQueries(ImmutableMap.of("geometry", "SELECT typeof(ST_Point(0, 0))"))
                        .accessControlDeniedQuery("SELECT * FROM secret.t")
                        .blobCacheVerifyQuery("SELECT 1")
                        .languageFunctionProbeSql("SELECT 42")
                        .build());

        NonConnectorProbeSuite suite = new NonConnectorProbeSuite(new SqlProbeExecutor());
        List<CheckResult> checks = new ArrayList<>();
        suite.execute(stubConnection, descriptor, ImmutableMap.of(), checks, null, true, false);

        assertThat(executedSql).containsExactly("SELECT 1");
        assertThat(checks)
                .filteredOn(check -> !check.id().equals("lifecycle.server_ready"))
                .allSatisfy(check -> {
                    assertThat(check.state()).isEqualTo(SupportState.INCONCLUSIVE);
                    assertThat(check.detail()).contains("--allow-custom-sql");
                });
    }

    @Test
    void testAnalyzeDynamicFilterExecutionDistinguishesPrunedFromUnpruned()
    {
        String prunedPlan =
                """
                Fragment 1 [SOURCE]
                    ├─ ScanFilterProject[table = memory:default.df_t, dynamicFilters = {id = #df_1}]
                    │      Input: 0 rows (0B), Filtered: ?%, Splits: 32, Splits generation wait time: 45.13ms
                """;
        VerificationRunner.PlanAnalysis pruned = VerificationRunner.analyzeDynamicFilterExecution(prunedPlan, "memory");
        assertThat(pruned.state()).isEqualTo(SupportState.FULL);
        assertThat(pruned.detail()).contains("pruned scan to 0 rows");

        String unprunedPlan =
                """
                Fragment 1 [SOURCE]
                    ├─ ScanFilter[table = tpcds:reason:sf0.01, dynamicFilters = {r_reason_sk = #df_2}]
                    │      Input: 1 row (5B), Filtered: 0.00%, Splits: 4, Splits generation wait time: 0.01ms
                """;
        VerificationRunner.PlanAnalysis unpruned = VerificationRunner.analyzeDynamicFilterExecution(unprunedPlan, "tpcds");
        assertThat(unpruned.state()).isEqualTo(SupportState.UNSUPPORTED);
        assertThat(unpruned.detail()).contains("still read 1 row(s)");
    }

    private static Connection createStubConnection(List<String> executedSql)
    {
        ResultSetMetaData metaData = (ResultSetMetaData) Proxy.newProxyInstance(
                ResultSetMetaData.class.getClassLoader(),
                new Class<?>[] {ResultSetMetaData.class},
                (_, method, _) -> switch (method.getName()) {
                    case "getColumnCount" -> 1;
                    case "getColumnLabel" -> "col";
                    case "getColumnTypeName" -> "integer";
                    default -> null;
                });

        return (Connection) Proxy.newProxyInstance(
                Connection.class.getClassLoader(),
                new Class<?>[] {Connection.class},
                (_, method, _) -> {
                    if ("createStatement".equals(method.getName())) {
                        return Proxy.newProxyInstance(
                                Statement.class.getClassLoader(),
                                new Class<?>[] {Statement.class},
                                (_, stmtMethod, stmtArgs) -> {
                                    if ("executeQuery".equals(stmtMethod.getName())) {
                                        executedSql.add((String) stmtArgs[0]);
                                        boolean[] read = {false};
                                        return Proxy.newProxyInstance(
                                                ResultSet.class.getClassLoader(),
                                                new Class<?>[] {ResultSet.class},
                                                (_, rsMethod, _) -> switch (rsMethod.getName()) {
                                                    case "getMetaData" -> metaData;
                                                    case "next" -> {
                                                        if (!read[0]) {
                                                            read[0] = true;
                                                            yield true;
                                                        }
                                                        yield false;
                                                    }
                                                    case "getObject" -> 1;
                                                    case "close" -> null;
                                                    default -> null;
                                                });
                                    }
                                    return null;
                                });
                    }
                    return null;
                });
    }
}

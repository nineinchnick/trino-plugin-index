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

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.annotation.JsonDeserialize;
import com.fasterxml.jackson.databind.annotation.JsonPOJOBuilder;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;

import java.util.List;
import java.util.Map;
import java.util.Objects;

import static java.util.Objects.requireNonNull;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record PluginDescriptor(
        @JsonProperty("id") String id,
        @JsonProperty("name") String name,
        @JsonProperty("plugin_types") List<String> pluginTypes,
        @JsonProperty("connector_name") String connectorName,
        @JsonProperty("description") String description,
        @JsonProperty("source_type") String sourceType,
        @JsonProperty("category") String category,
        @JsonProperty("status") String status,
        @JsonProperty("repository") String repository,
        @JsonProperty("docs_url") String docsUrl,
        @JsonProperty("license") String license,
        @JsonProperty("maintainers") List<String> maintainers,
        @JsonProperty("profiles") List<String> profiles,
        @JsonProperty("artifact") ArtifactDescriptor artifact,
        @JsonProperty("auth_methods") List<String> authMethods,
        @JsonProperty("external_test_dependency") ExternalTestDependency externalTestDependency,
        @JsonProperty("declared_capabilities") Map<String, DeclaredCapability> declaredCapabilities,
        @JsonProperty("verify_config") VerifyConfig verifyConfig)
{
    public PluginDescriptor
    {
        requireNonNull(id, "id is null");
        requireNonNull(name, "name is null");
        pluginTypes = pluginTypes == null ? ImmutableList.of("connector") : ImmutableList.copyOf(pluginTypes);
        requireNonNull(sourceType, "sourceType is null");
        requireNonNull(category, "category is null");
        requireNonNull(repository, "repository is null");
        maintainers = maintainers == null ? null : ImmutableList.copyOf(maintainers);
        profiles = profiles == null ? null : ImmutableList.copyOf(profiles);
        authMethods = authMethods == null ? null : ImmutableList.copyOf(authMethods);
        declaredCapabilities = declaredCapabilities == null ? null : ImmutableMap.copyOf(declaredCapabilities);
    }

    @JsonIgnore
    public boolean isConnector()
    {
        return pluginTypes.contains("connector");
    }

    @JsonIgnore
    public boolean isBuiltin()
    {
        return "builtin".equals(sourceType);
    }

    @JsonIgnore
    public boolean isThirdParty()
    {
        return "third-party".equals(sourceType);
    }

    public List<String> effectiveProfiles()
    {
        return profiles == null ? ImmutableList.of("lifecycle") : profiles;
    }

    public List<String> effectiveAuthMethods()
    {
        return authMethods == null ? ImmutableList.of() : authMethods;
    }

    public Map<String, DeclaredCapability> effectiveDeclaredCapabilities()
    {
        return declaredCapabilities == null ? ImmutableMap.of() : declaredCapabilities;
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ArtifactDescriptor(
            @JsonProperty("type") String type,
            @JsonProperty("repo") String repo,
            @JsonProperty("tag") String tag,
            @JsonProperty("asset") String asset,
            @JsonProperty("url") String url,
            @JsonProperty("target_trino_version") String targetTrinoVersion,
            @JsonProperty("released_at") String releasedAt) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ExternalTestDependency(
            @JsonProperty("kind") String kind,
            @JsonProperty("backend") String backend,
            @JsonProperty("emulator") String emulator,
            @JsonProperty("notes") String notes) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record DeclaredCapability(
            @JsonProperty("state") SupportState state,
            @JsonProperty("caveats") List<String> caveats)
    {
        public DeclaredCapability
        {
            requireNonNull(state, "state is null");
            caveats = caveats == null || caveats.isEmpty() ? null : ImmutableList.copyOf(caveats);
        }
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    @JsonDeserialize(builder = VerifyConfig.Builder.class)
    public static final class VerifyConfig
    {
        private final Map<String, String> catalogProperties;
        private final String scratchSchema;
        private final String sampleSchema;
        private final String sampleTable;
        private final String sampleFilterColumn;
        private final String sampleFilterLiteral;
        private final String samplePtfQuery;
        private final DmlProbeConfig dmlProbe;
        private final AuthProbeConfig authProbe;
        private final List<String> expectedFunctionNames;
        private final String sampleFunctionQuery;
        private final String expectedFunctionResult;
        private final Map<String, String> typeProbeQueries;
        private final List<String> expectedGroups;
        private final String accessControlDeniedQuery;
        private final List<String> eventListenerVerifyCommand;
        private final String eventListenerExpectedOutput;
        private final String blobCacheWarmupQuery;
        private final String blobCacheVerifyQuery;
        private final String expectedResourceGroup;
        private final Map<String, String> expectedSessionProperties;
        private final AuthenticatorProbeConfig authenticatorProbe;
        private final String languageFunctionProbeSql;
        private final String expectedLanguageFunctionResult;
        private final String spoolingProbeQuery;
        private final List<String> spoolingVerifyCommand;
        private final String spoolingExpectedOutput;
        private final Map<String, String> trinoConfigFiles;
        private final List<String> trinoJvmOptions;
        private final BackendContainerConfig backendContainer;

        private VerifyConfig(Builder builder)
        {
            this.catalogProperties = copyMapOrNull(builder.catalogProperties);
            this.scratchSchema = builder.scratchSchema;
            this.sampleSchema = builder.sampleSchema;
            this.sampleTable = builder.sampleTable;
            this.sampleFilterColumn = builder.sampleFilterColumn;
            this.sampleFilterLiteral = builder.sampleFilterLiteral;
            this.samplePtfQuery = builder.samplePtfQuery;
            this.dmlProbe = builder.dmlProbe;
            this.authProbe = builder.authProbe;
            this.expectedFunctionNames = copyListOrNull(builder.expectedFunctionNames);
            this.sampleFunctionQuery = builder.sampleFunctionQuery;
            this.expectedFunctionResult = builder.expectedFunctionResult;
            this.typeProbeQueries = copyMapOrNull(builder.typeProbeQueries);
            this.expectedGroups = copyListOrNull(builder.expectedGroups);
            this.accessControlDeniedQuery = builder.accessControlDeniedQuery;
            this.eventListenerVerifyCommand = copyListOrNull(builder.eventListenerVerifyCommand);
            this.eventListenerExpectedOutput = builder.eventListenerExpectedOutput;
            this.blobCacheWarmupQuery = builder.blobCacheWarmupQuery;
            this.blobCacheVerifyQuery = builder.blobCacheVerifyQuery;
            this.expectedResourceGroup = builder.expectedResourceGroup;
            this.expectedSessionProperties = copyMapOrNull(builder.expectedSessionProperties);
            this.authenticatorProbe = builder.authenticatorProbe;
            this.languageFunctionProbeSql = builder.languageFunctionProbeSql;
            this.expectedLanguageFunctionResult = builder.expectedLanguageFunctionResult;
            this.spoolingProbeQuery = builder.spoolingProbeQuery;
            this.spoolingVerifyCommand = copyListOrNull(builder.spoolingVerifyCommand);
            this.spoolingExpectedOutput = builder.spoolingExpectedOutput;
            this.trinoConfigFiles = copyMapOrNull(builder.trinoConfigFiles);
            this.trinoJvmOptions = copyListOrNull(builder.trinoJvmOptions);
            this.backendContainer = builder.backendContainer;
        }

        public static Builder builder()
        {
            return new Builder();
        }

        public static Builder builder(VerifyConfig existing)
        {
            requireNonNull(existing, "existing is null");
            return new Builder()
                    .catalogProperties(existing.catalogProperties)
                    .scratchSchema(existing.scratchSchema)
                    .sampleSchema(existing.sampleSchema)
                    .sampleTable(existing.sampleTable)
                    .sampleFilterColumn(existing.sampleFilterColumn)
                    .sampleFilterLiteral(existing.sampleFilterLiteral)
                    .samplePtfQuery(existing.samplePtfQuery)
                    .dmlProbe(existing.dmlProbe)
                    .authProbe(existing.authProbe)
                    .expectedFunctionNames(existing.expectedFunctionNames)
                    .sampleFunctionQuery(existing.sampleFunctionQuery)
                    .expectedFunctionResult(existing.expectedFunctionResult)
                    .typeProbeQueries(existing.typeProbeQueries)
                    .expectedGroups(existing.expectedGroups)
                    .accessControlDeniedQuery(existing.accessControlDeniedQuery)
                    .eventListenerVerifyCommand(existing.eventListenerVerifyCommand)
                    .eventListenerExpectedOutput(existing.eventListenerExpectedOutput)
                    .blobCacheWarmupQuery(existing.blobCacheWarmupQuery)
                    .blobCacheVerifyQuery(existing.blobCacheVerifyQuery)
                    .expectedResourceGroup(existing.expectedResourceGroup)
                    .expectedSessionProperties(existing.expectedSessionProperties)
                    .authenticatorProbe(existing.authenticatorProbe)
                    .languageFunctionProbeSql(existing.languageFunctionProbeSql)
                    .expectedLanguageFunctionResult(existing.expectedLanguageFunctionResult)
                    .spoolingProbeQuery(existing.spoolingProbeQuery)
                    .spoolingVerifyCommand(existing.spoolingVerifyCommand)
                    .spoolingExpectedOutput(existing.spoolingExpectedOutput)
                    .trinoConfigFiles(existing.trinoConfigFiles)
                    .trinoJvmOptions(existing.trinoJvmOptions)
                    .backendContainer(existing.backendContainer);
        }

        @JsonProperty("catalog_properties")
        public Map<String, String> catalogProperties()
        {
            return catalogProperties;
        }

        @JsonProperty("scratch_schema")
        public String scratchSchema()
        {
            return scratchSchema;
        }

        @JsonProperty("sample_schema")
        public String sampleSchema()
        {
            return sampleSchema;
        }

        @JsonProperty("sample_table")
        public String sampleTable()
        {
            return sampleTable;
        }

        @JsonProperty("sample_filter_column")
        public String sampleFilterColumn()
        {
            return sampleFilterColumn;
        }

        @JsonProperty("sample_filter_literal")
        public String sampleFilterLiteral()
        {
            return sampleFilterLiteral;
        }

        @JsonProperty("sample_ptf_query")
        public String samplePtfQuery()
        {
            return samplePtfQuery;
        }

        @JsonProperty("dml_probe")
        public DmlProbeConfig dmlProbe()
        {
            return dmlProbe;
        }

        @JsonProperty("auth_probe")
        public AuthProbeConfig authProbe()
        {
            return authProbe;
        }

        @JsonProperty("expected_function_names")
        public List<String> expectedFunctionNames()
        {
            return expectedFunctionNames;
        }

        @JsonProperty("sample_function_query")
        public String sampleFunctionQuery()
        {
            return sampleFunctionQuery;
        }

        @JsonProperty("expected_function_result")
        public String expectedFunctionResult()
        {
            return expectedFunctionResult;
        }

        @JsonProperty("type_probe_queries")
        public Map<String, String> typeProbeQueries()
        {
            return typeProbeQueries;
        }

        @JsonProperty("expected_groups")
        public List<String> expectedGroups()
        {
            return expectedGroups;
        }

        @JsonProperty("access_control_denied_query")
        public String accessControlDeniedQuery()
        {
            return accessControlDeniedQuery;
        }

        @JsonProperty("event_listener_verify_command")
        public List<String> eventListenerVerifyCommand()
        {
            return eventListenerVerifyCommand;
        }

        @JsonProperty("event_listener_expected_output")
        public String eventListenerExpectedOutput()
        {
            return eventListenerExpectedOutput;
        }

        @JsonProperty("blob_cache_warmup_query")
        public String blobCacheWarmupQuery()
        {
            return blobCacheWarmupQuery;
        }

        @JsonProperty("blob_cache_verify_query")
        public String blobCacheVerifyQuery()
        {
            return blobCacheVerifyQuery;
        }

        @JsonProperty("expected_resource_group")
        public String expectedResourceGroup()
        {
            return expectedResourceGroup;
        }

        @JsonProperty("expected_session_properties")
        public Map<String, String> expectedSessionProperties()
        {
            return expectedSessionProperties;
        }

        @JsonProperty("authenticator_probe")
        public AuthenticatorProbeConfig authenticatorProbe()
        {
            return authenticatorProbe;
        }

        @JsonProperty("language_function_probe_sql")
        public String languageFunctionProbeSql()
        {
            return languageFunctionProbeSql;
        }

        @JsonProperty("expected_language_function_result")
        public String expectedLanguageFunctionResult()
        {
            return expectedLanguageFunctionResult;
        }

        @JsonProperty("spooling_probe_query")
        public String spoolingProbeQuery()
        {
            return spoolingProbeQuery;
        }

        @JsonProperty("spooling_verify_command")
        public List<String> spoolingVerifyCommand()
        {
            return spoolingVerifyCommand;
        }

        @JsonProperty("spooling_expected_output")
        public String spoolingExpectedOutput()
        {
            return spoolingExpectedOutput;
        }

        @JsonProperty("trino_config_files")
        public Map<String, String> trinoConfigFiles()
        {
            return trinoConfigFiles;
        }

        @JsonProperty("trino_jvm_options")
        public List<String> trinoJvmOptions()
        {
            return trinoJvmOptions;
        }

        @JsonProperty("backend_container")
        public BackendContainerConfig backendContainer()
        {
            return backendContainer;
        }

        @JsonIgnore
        public boolean isEmpty()
        {
            return catalogProperties == null
                    && scratchSchema == null
                    && sampleSchema == null
                    && sampleTable == null
                    && sampleFilterColumn == null
                    && sampleFilterLiteral == null
                    && samplePtfQuery == null
                    && dmlProbe == null
                    && authProbe == null
                    && expectedFunctionNames == null
                    && sampleFunctionQuery == null
                    && expectedFunctionResult == null
                    && typeProbeQueries == null
                    && expectedGroups == null
                    && accessControlDeniedQuery == null
                    && eventListenerVerifyCommand == null
                    && eventListenerExpectedOutput == null
                    && blobCacheWarmupQuery == null
                    && blobCacheVerifyQuery == null
                    && expectedResourceGroup == null
                    && expectedSessionProperties == null
                    && authenticatorProbe == null
                    && languageFunctionProbeSql == null
                    && expectedLanguageFunctionResult == null
                    && spoolingProbeQuery == null
                    && spoolingVerifyCommand == null
                    && spoolingExpectedOutput == null
                    && trinoConfigFiles == null
                    && trinoJvmOptions == null
                    && backendContainer == null;
        }

        @Override
        public boolean equals(Object other)
        {
            if (this == other) {
                return true;
            }
            if (!(other instanceof VerifyConfig that)) {
                return false;
            }
            return Objects.equals(catalogProperties, that.catalogProperties)
                    && Objects.equals(scratchSchema, that.scratchSchema)
                    && Objects.equals(sampleSchema, that.sampleSchema)
                    && Objects.equals(sampleTable, that.sampleTable)
                    && Objects.equals(sampleFilterColumn, that.sampleFilterColumn)
                    && Objects.equals(sampleFilterLiteral, that.sampleFilterLiteral)
                    && Objects.equals(samplePtfQuery, that.samplePtfQuery)
                    && Objects.equals(dmlProbe, that.dmlProbe)
                    && Objects.equals(authProbe, that.authProbe)
                    && Objects.equals(expectedFunctionNames, that.expectedFunctionNames)
                    && Objects.equals(sampleFunctionQuery, that.sampleFunctionQuery)
                    && Objects.equals(expectedFunctionResult, that.expectedFunctionResult)
                    && Objects.equals(typeProbeQueries, that.typeProbeQueries)
                    && Objects.equals(expectedGroups, that.expectedGroups)
                    && Objects.equals(accessControlDeniedQuery, that.accessControlDeniedQuery)
                    && Objects.equals(eventListenerVerifyCommand, that.eventListenerVerifyCommand)
                    && Objects.equals(eventListenerExpectedOutput, that.eventListenerExpectedOutput)
                    && Objects.equals(blobCacheWarmupQuery, that.blobCacheWarmupQuery)
                    && Objects.equals(blobCacheVerifyQuery, that.blobCacheVerifyQuery)
                    && Objects.equals(expectedResourceGroup, that.expectedResourceGroup)
                    && Objects.equals(expectedSessionProperties, that.expectedSessionProperties)
                    && Objects.equals(authenticatorProbe, that.authenticatorProbe)
                    && Objects.equals(languageFunctionProbeSql, that.languageFunctionProbeSql)
                    && Objects.equals(expectedLanguageFunctionResult, that.expectedLanguageFunctionResult)
                    && Objects.equals(spoolingProbeQuery, that.spoolingProbeQuery)
                    && Objects.equals(spoolingVerifyCommand, that.spoolingVerifyCommand)
                    && Objects.equals(spoolingExpectedOutput, that.spoolingExpectedOutput)
                    && Objects.equals(trinoConfigFiles, that.trinoConfigFiles)
                    && Objects.equals(trinoJvmOptions, that.trinoJvmOptions)
                    && Objects.equals(backendContainer, that.backendContainer);
        }

        @Override
        public int hashCode()
        {
            return Objects.hash(
                    catalogProperties,
                    scratchSchema,
                    sampleSchema,
                    sampleTable,
                    sampleFilterColumn,
                    sampleFilterLiteral,
                    samplePtfQuery,
                    dmlProbe,
                    authProbe,
                    expectedFunctionNames,
                    sampleFunctionQuery,
                    expectedFunctionResult,
                    typeProbeQueries,
                    expectedGroups,
                    accessControlDeniedQuery,
                    eventListenerVerifyCommand,
                    eventListenerExpectedOutput,
                    blobCacheWarmupQuery,
                    blobCacheVerifyQuery,
                    expectedResourceGroup,
                    expectedSessionProperties,
                    authenticatorProbe,
                    languageFunctionProbeSql,
                    expectedLanguageFunctionResult,
                    spoolingProbeQuery,
                    spoolingVerifyCommand,
                    spoolingExpectedOutput,
                    trinoConfigFiles,
                    trinoJvmOptions,
                    backendContainer);
        }

        private static <T> List<T> copyListOrNull(List<T> values)
        {
            return values == null || values.isEmpty() ? null : ImmutableList.copyOf(values);
        }

        private static <K, V> Map<K, V> copyMapOrNull(Map<K, V> values)
        {
            return values == null || values.isEmpty() ? null : ImmutableMap.copyOf(values);
        }

        @JsonPOJOBuilder(withPrefix = "")
        public static final class Builder
        {
            private Map<String, String> catalogProperties;
            private String scratchSchema;
            private String sampleSchema;
            private String sampleTable;
            private String sampleFilterColumn;
            private String sampleFilterLiteral;
            private String samplePtfQuery;
            private DmlProbeConfig dmlProbe;
            private AuthProbeConfig authProbe;
            private List<String> expectedFunctionNames;
            private String sampleFunctionQuery;
            private String expectedFunctionResult;
            private Map<String, String> typeProbeQueries;
            private List<String> expectedGroups;
            private String accessControlDeniedQuery;
            private List<String> eventListenerVerifyCommand;
            private String eventListenerExpectedOutput;
            private String blobCacheWarmupQuery;
            private String blobCacheVerifyQuery;
            private String expectedResourceGroup;
            private Map<String, String> expectedSessionProperties;
            private AuthenticatorProbeConfig authenticatorProbe;
            private String languageFunctionProbeSql;
            private String expectedLanguageFunctionResult;
            private String spoolingProbeQuery;
            private List<String> spoolingVerifyCommand;
            private String spoolingExpectedOutput;
            private Map<String, String> trinoConfigFiles;
            private List<String> trinoJvmOptions;
            private BackendContainerConfig backendContainer;

            @JsonProperty("catalog_properties")
            public Builder catalogProperties(Map<String, String> catalogProperties)
            {
                this.catalogProperties = catalogProperties;
                return this;
            }

            @JsonProperty("scratch_schema")
            public Builder scratchSchema(String scratchSchema)
            {
                this.scratchSchema = scratchSchema;
                return this;
            }

            @JsonProperty("sample_schema")
            public Builder sampleSchema(String sampleSchema)
            {
                this.sampleSchema = sampleSchema;
                return this;
            }

            @JsonProperty("sample_table")
            public Builder sampleTable(String sampleTable)
            {
                this.sampleTable = sampleTable;
                return this;
            }

            @JsonProperty("sample_filter_column")
            public Builder sampleFilterColumn(String sampleFilterColumn)
            {
                this.sampleFilterColumn = sampleFilterColumn;
                return this;
            }

            @JsonProperty("sample_filter_literal")
            public Builder sampleFilterLiteral(String sampleFilterLiteral)
            {
                this.sampleFilterLiteral = sampleFilterLiteral;
                return this;
            }

            @JsonProperty("sample_ptf_query")
            public Builder samplePtfQuery(String samplePtfQuery)
            {
                this.samplePtfQuery = samplePtfQuery;
                return this;
            }

            @JsonProperty("dml_probe")
            public Builder dmlProbe(DmlProbeConfig dmlProbe)
            {
                this.dmlProbe = dmlProbe;
                return this;
            }

            @JsonProperty("auth_probe")
            public Builder authProbe(AuthProbeConfig authProbe)
            {
                this.authProbe = authProbe;
                return this;
            }

            @JsonProperty("expected_function_names")
            public Builder expectedFunctionNames(List<String> expectedFunctionNames)
            {
                this.expectedFunctionNames = expectedFunctionNames;
                return this;
            }

            @JsonProperty("sample_function_query")
            public Builder sampleFunctionQuery(String sampleFunctionQuery)
            {
                this.sampleFunctionQuery = sampleFunctionQuery;
                return this;
            }

            @JsonProperty("expected_function_result")
            public Builder expectedFunctionResult(String expectedFunctionResult)
            {
                this.expectedFunctionResult = expectedFunctionResult;
                return this;
            }

            @JsonProperty("type_probe_queries")
            public Builder typeProbeQueries(Map<String, String> typeProbeQueries)
            {
                this.typeProbeQueries = typeProbeQueries;
                return this;
            }

            @JsonProperty("expected_groups")
            public Builder expectedGroups(List<String> expectedGroups)
            {
                this.expectedGroups = expectedGroups;
                return this;
            }

            @JsonProperty("access_control_denied_query")
            public Builder accessControlDeniedQuery(String accessControlDeniedQuery)
            {
                this.accessControlDeniedQuery = accessControlDeniedQuery;
                return this;
            }

            @JsonProperty("event_listener_verify_command")
            public Builder eventListenerVerifyCommand(List<String> eventListenerVerifyCommand)
            {
                this.eventListenerVerifyCommand = eventListenerVerifyCommand;
                return this;
            }

            @JsonProperty("event_listener_expected_output")
            public Builder eventListenerExpectedOutput(String eventListenerExpectedOutput)
            {
                this.eventListenerExpectedOutput = eventListenerExpectedOutput;
                return this;
            }

            @JsonProperty("blob_cache_warmup_query")
            public Builder blobCacheWarmupQuery(String blobCacheWarmupQuery)
            {
                this.blobCacheWarmupQuery = blobCacheWarmupQuery;
                return this;
            }

            @JsonProperty("blob_cache_verify_query")
            public Builder blobCacheVerifyQuery(String blobCacheVerifyQuery)
            {
                this.blobCacheVerifyQuery = blobCacheVerifyQuery;
                return this;
            }

            @JsonProperty("expected_resource_group")
            public Builder expectedResourceGroup(String expectedResourceGroup)
            {
                this.expectedResourceGroup = expectedResourceGroup;
                return this;
            }

            @JsonProperty("expected_session_properties")
            public Builder expectedSessionProperties(Map<String, String> expectedSessionProperties)
            {
                this.expectedSessionProperties = expectedSessionProperties;
                return this;
            }

            @JsonProperty("authenticator_probe")
            public Builder authenticatorProbe(AuthenticatorProbeConfig authenticatorProbe)
            {
                this.authenticatorProbe = authenticatorProbe;
                return this;
            }

            @JsonProperty("language_function_probe_sql")
            public Builder languageFunctionProbeSql(String languageFunctionProbeSql)
            {
                this.languageFunctionProbeSql = languageFunctionProbeSql;
                return this;
            }

            @JsonProperty("expected_language_function_result")
            public Builder expectedLanguageFunctionResult(String expectedLanguageFunctionResult)
            {
                this.expectedLanguageFunctionResult = expectedLanguageFunctionResult;
                return this;
            }

            @JsonProperty("spooling_probe_query")
            public Builder spoolingProbeQuery(String spoolingProbeQuery)
            {
                this.spoolingProbeQuery = spoolingProbeQuery;
                return this;
            }

            @JsonProperty("spooling_verify_command")
            public Builder spoolingVerifyCommand(List<String> spoolingVerifyCommand)
            {
                this.spoolingVerifyCommand = spoolingVerifyCommand;
                return this;
            }

            @JsonProperty("spooling_expected_output")
            public Builder spoolingExpectedOutput(String spoolingExpectedOutput)
            {
                this.spoolingExpectedOutput = spoolingExpectedOutput;
                return this;
            }

            @JsonProperty("trino_config_files")
            public Builder trinoConfigFiles(Map<String, String> trinoConfigFiles)
            {
                this.trinoConfigFiles = trinoConfigFiles;
                return this;
            }

            @JsonProperty("trino_jvm_options")
            public Builder trinoJvmOptions(List<String> trinoJvmOptions)
            {
                this.trinoJvmOptions = trinoJvmOptions;
                return this;
            }

            @JsonProperty("backend_container")
            public Builder backendContainer(BackendContainerConfig backendContainer)
            {
                this.backendContainer = backendContainer;
                return this;
            }

            public VerifyConfig build()
            {
                return new VerifyConfig(this);
            }
        }
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record DmlProbeConfig(
            @JsonProperty("insert_sql") String insertSql,
            @JsonProperty("verify_insert_sql") String verifyInsertSql,
            @JsonProperty("capture_key_sql") String captureKeySql,
            @JsonProperty("update_sql") String updateSql,
            @JsonProperty("verify_update_sql") String verifyUpdateSql,
            @JsonProperty("expected_update_value") String expectedUpdateValue,
            @JsonProperty("delete_sql") String deleteSql,
            @JsonProperty("verify_delete_sql") String verifyDeleteSql,
            @JsonProperty("merge_sql") String mergeSql,
            @JsonProperty("verify_merge_sql") String verifyMergeSql) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record AuthProbeConfig(
            @JsonProperty("method") String method,
            @JsonProperty("unauthenticated_path") String unauthenticatedPath,
            @JsonProperty("expected_status") Integer expectedStatus) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record AuthenticatorProbeConfig(
            @JsonProperty("username") String username,
            @JsonProperty("password") String password,
            @JsonProperty("expected_unauthenticated_status") Integer expectedUnauthenticatedStatus) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record BackendContainerConfig(
            @JsonProperty("type") String type,
            @JsonProperty("image") String image,
            @JsonProperty("network_alias") String networkAlias,
            @JsonProperty("database") String database,
            @JsonProperty("username") String username,
            @JsonProperty("password") String password,
            @JsonProperty("env") Map<String, String> env,
            @JsonProperty("wait_port") Integer waitPort,
            @JsonProperty("wait_http") String waitHttp,
            @JsonProperty("wait_http_body_contains") String waitHttpBodyContains,
            @JsonProperty("command") List<String> command,
            @JsonProperty("files") Map<String, String> files,
            @JsonProperty("init_commands") List<List<String>> initCommands)
    {
        public BackendContainerConfig
        {
            requireNonNull(type, "type is null");
            requireNonNull(image, "image is null");
            env = env == null || env.isEmpty() ? null : ImmutableMap.copyOf(env);
            command = command == null || command.isEmpty() ? null : ImmutableList.copyOf(command);
            files = files == null || files.isEmpty() ? null : ImmutableMap.copyOf(files);
            if (initCommands == null || initCommands.isEmpty()) {
                initCommands = null;
            }
            else {
                ImmutableList.Builder<List<String>> copy = ImmutableList.builder();
                for (List<String> step : initCommands) {
                    copy.add(ImmutableList.copyOf(step));
                }
                initCommands = copy.build();
            }
        }
    }
}

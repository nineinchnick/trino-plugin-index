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
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;

import java.util.List;
import java.util.Map;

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
    public record VerifyConfig(
            @JsonProperty("catalog_properties") Map<String, String> catalogProperties,
            @JsonProperty("scratch_schema") String scratchSchema,
            @JsonProperty("sample_schema") String sampleSchema,
            @JsonProperty("sample_table") String sampleTable,
            @JsonProperty("sample_filter_column") String sampleFilterColumn,
            @JsonProperty("sample_filter_literal") String sampleFilterLiteral,
            @JsonProperty("sample_ptf_query") String samplePtfQuery,
            @JsonProperty("dml_probe") DmlProbeConfig dmlProbe,
            @JsonProperty("auth_probe") AuthProbeConfig authProbe,
            @JsonProperty("expected_function_names") List<String> expectedFunctionNames,
            @JsonProperty("sample_function_query") String sampleFunctionQuery,
            @JsonProperty("expected_function_result") String expectedFunctionResult,
            @JsonProperty("type_probe_queries") Map<String, String> typeProbeQueries,
            @JsonProperty("expected_groups") List<String> expectedGroups,
            @JsonProperty("access_control_denied_query") String accessControlDeniedQuery,
            @JsonProperty("event_listener_verify_command") List<String> eventListenerVerifyCommand,
            @JsonProperty("event_listener_expected_output") String eventListenerExpectedOutput,
            @JsonProperty("blob_cache_verify_query") String blobCacheVerifyQuery,
            @JsonProperty("expected_resource_group") String expectedResourceGroup,
            @JsonProperty("expected_session_properties") Map<String, String> expectedSessionProperties,
            @JsonProperty("authenticator_probe") AuthenticatorProbeConfig authenticatorProbe,
            @JsonProperty("language_function_probe_sql") String languageFunctionProbeSql,
            @JsonProperty("expected_language_function_result") String expectedLanguageFunctionResult,
            @JsonProperty("spooling_probe_query") String spoolingProbeQuery,
            @JsonProperty("trino_config_files") Map<String, String> trinoConfigFiles,
            @JsonProperty("trino_jvm_options") List<String> trinoJvmOptions,
            @JsonProperty("backend_container") BackendContainerConfig backendContainer)
    {
        public VerifyConfig
        {
            catalogProperties = catalogProperties == null || catalogProperties.isEmpty() ? null : ImmutableMap.copyOf(catalogProperties);
            expectedFunctionNames = expectedFunctionNames == null || expectedFunctionNames.isEmpty() ? null : ImmutableList.copyOf(expectedFunctionNames);
            typeProbeQueries = typeProbeQueries == null || typeProbeQueries.isEmpty() ? null : ImmutableMap.copyOf(typeProbeQueries);
            expectedGroups = expectedGroups == null || expectedGroups.isEmpty() ? null : ImmutableList.copyOf(expectedGroups);
            eventListenerVerifyCommand = eventListenerVerifyCommand == null || eventListenerVerifyCommand.isEmpty() ? null : ImmutableList.copyOf(eventListenerVerifyCommand);
            expectedSessionProperties = expectedSessionProperties == null || expectedSessionProperties.isEmpty() ? null : ImmutableMap.copyOf(expectedSessionProperties);
            trinoConfigFiles = trinoConfigFiles == null || trinoConfigFiles.isEmpty() ? null : ImmutableMap.copyOf(trinoConfigFiles);
            trinoJvmOptions = trinoJvmOptions == null || trinoJvmOptions.isEmpty() ? null : ImmutableList.copyOf(trinoJvmOptions);
        }

        public static VerifyConfig withScratchSchema(String scratchSchema)
        {
            return new VerifyConfig(
                    null,
                    scratchSchema,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null);
        }

        public static VerifyConfig withExpectedFunctions(List<String> expectedFunctions)
        {
            return new VerifyConfig(
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    expectedFunctions,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null);
        }

        public VerifyConfig withExpectedFunctionNames(List<String> expectedFunctions)
        {
            return new VerifyConfig(
                    catalogProperties,
                    scratchSchema,
                    sampleSchema,
                    sampleTable,
                    sampleFilterColumn,
                    sampleFilterLiteral,
                    samplePtfQuery,
                    dmlProbe,
                    authProbe,
                    expectedFunctions,
                    sampleFunctionQuery,
                    expectedFunctionResult,
                    typeProbeQueries,
                    expectedGroups,
                    accessControlDeniedQuery,
                    eventListenerVerifyCommand,
                    eventListenerExpectedOutput,
                    blobCacheVerifyQuery,
                    expectedResourceGroup,
                    expectedSessionProperties,
                    authenticatorProbe,
                    languageFunctionProbeSql,
                    expectedLanguageFunctionResult,
                    spoolingProbeQuery,
                    trinoConfigFiles,
                    trinoJvmOptions,
                    backendContainer);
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
                    && blobCacheVerifyQuery == null
                    && expectedResourceGroup == null
                    && expectedSessionProperties == null
                    && authenticatorProbe == null
                    && languageFunctionProbeSql == null
                    && expectedLanguageFunctionResult == null
                    && spoolingProbeQuery == null
                    && trinoConfigFiles == null
                    && trinoJvmOptions == null
                    && backendContainer == null;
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

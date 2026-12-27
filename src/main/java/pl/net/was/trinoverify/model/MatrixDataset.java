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
import com.fasterxml.jackson.annotation.JsonProperty;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;

import java.util.List;
import java.util.Map;

import static java.util.Objects.requireNonNull;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record MatrixDataset(
        @JsonProperty("schema_version") String schemaVersion,
        @JsonProperty("generated_at") String generatedAt,
        @JsonProperty("trino_versions") List<String> trinoVersions,
        @JsonProperty("builtin_inventory") Map<String, BuiltinInventory.ReleaseEntry> builtinInventory,
        @JsonProperty("capabilities") List<CapabilityColumn> capabilities,
        @JsonProperty("plugins") List<MatrixPluginEntry> plugins)
{
    public MatrixDataset
    {
        requireNonNull(schemaVersion, "schemaVersion is null");
        requireNonNull(generatedAt, "generatedAt is null");
        trinoVersions = ImmutableList.copyOf(requireNonNull(trinoVersions, "trinoVersions is null"));
        builtinInventory = ImmutableMap.copyOf(requireNonNull(builtinInventory, "builtinInventory is null"));
        capabilities = ImmutableList.copyOf(requireNonNull(capabilities, "capabilities is null"));
        plugins = ImmutableList.copyOf(requireNonNull(plugins, "plugins is null"));
    }

    public record CapabilityColumn(
            @JsonProperty("key") String key,
            @JsonProperty("label") String label,
            @JsonProperty("profile") String profile) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record VersionedReportSummary(
            @JsonProperty("plugin_version") String pluginVersion,
            @JsonProperty("plugin_released_at") String pluginReleasedAt,
            @JsonProperty("trino_version") String trinoVersion,
            @JsonProperty("trino_released_at") String trinoReleasedAt,
            @JsonProperty("verification_tier") VerificationTier verificationTier,
            @JsonProperty("run_outcome") RunOutcome runOutcome,
            @JsonProperty("backend_version") String backendVersion,
            @JsonProperty("provenance") VerificationReport.Provenance provenance,
            @JsonProperty("generated_at") String generatedAt,
            @JsonProperty("capabilities") Map<String, VerificationReport.CapabilityResult> capabilities,
            @JsonProperty("spi_compatibility") VerificationReport.SpiCompatibility spiCompatibility,
            @JsonProperty("type_mappings") List<VerificationReport.TypeMappingResult> typeMappings,
            @JsonProperty("checks") List<VerificationReport.CheckResult> checks)
    {
        public VersionedReportSummary
        {
            requireNonNull(trinoVersion, "trinoVersion is null");
            requireNonNull(verificationTier, "verificationTier is null");
            capabilities = capabilities == null ? ImmutableMap.of() : ImmutableMap.copyOf(capabilities);
            typeMappings = typeMappings == null || typeMappings.isEmpty() ? null : ImmutableList.copyOf(typeMappings);
            checks = checks == null || checks.isEmpty() ? null : ImmutableList.copyOf(checks);
        }
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record MatrixPluginEntry(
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
            @JsonProperty("maintainers") List<String> maintainers,
            @JsonProperty("plugin_version") String pluginVersion,
            @JsonProperty("plugin_released_at") String pluginReleasedAt,
            @JsonProperty("trino_version") String trinoVersion,
            @JsonProperty("trino_released_at") String trinoReleasedAt,
            @JsonProperty("verification_tier") VerificationTier verificationTier,
            @JsonProperty("run_outcome") RunOutcome runOutcome,
            @JsonProperty("backend_version") String backendVersion,
            @JsonProperty("provenance") VerificationReport.Provenance provenance,
            @JsonProperty("generated_at") String generatedAt,
            @JsonProperty("auth_methods") List<String> authMethods,
            @JsonProperty("external_test_dependency") PluginDescriptor.ExternalTestDependency externalTestDependency,
            @JsonProperty("capabilities") Map<String, VerificationReport.CapabilityResult> capabilities,
            @JsonProperty("spi_compatibility") VerificationReport.SpiCompatibility spiCompatibility,
            @JsonProperty("config_properties") List<VerificationReport.ConfigProperty> configProperties,
            @JsonProperty("implemented_hooks") List<String> implementedHooks,
            @JsonProperty("type_mappings") List<VerificationReport.TypeMappingResult> typeMappings,
            @JsonProperty("checks") List<VerificationReport.CheckResult> checks,
            @JsonProperty("releases") List<ReleaseHistory.PluginRelease> releases,
            @JsonProperty("reports") List<VersionedReportSummary> reports)
    {
        public MatrixPluginEntry
        {
            requireNonNull(id, "id is null");
            requireNonNull(name, "name is null");
            pluginTypes = ImmutableList.copyOf(requireNonNull(pluginTypes, "pluginTypes is null"));
            maintainers = maintainers == null ? ImmutableList.of() : ImmutableList.copyOf(maintainers);
            authMethods = authMethods == null ? ImmutableList.of() : ImmutableList.copyOf(authMethods);
            capabilities = capabilities == null ? ImmutableMap.of() : ImmutableMap.copyOf(capabilities);
            configProperties = configProperties == null || configProperties.isEmpty() ? null : ImmutableList.copyOf(configProperties);
            implementedHooks = implementedHooks == null || implementedHooks.isEmpty() ? null : ImmutableList.copyOf(implementedHooks);
            typeMappings = typeMappings == null || typeMappings.isEmpty() ? null : ImmutableList.copyOf(typeMappings);
            checks = checks == null || checks.isEmpty() ? null : ImmutableList.copyOf(checks);
            releases = releases == null || releases.isEmpty() ? null : ImmutableList.copyOf(releases);
            reports = reports == null ? ImmutableList.of() : ImmutableList.copyOf(reports);
        }
    }
}

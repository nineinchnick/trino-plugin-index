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
public record VerificationReport(
        @JsonProperty("schema_version") String schemaVersion,
        @JsonProperty("plugin_id") String pluginId,
        @JsonProperty("plugin_types") List<String> pluginTypes,
        @JsonProperty("plugin_version") String pluginVersion,
        @JsonProperty("plugin_released_at") String pluginReleasedAt,
        @JsonProperty("trino_version") String trinoVersion,
        @JsonProperty("trino_released_at") String trinoReleasedAt,
        @JsonProperty("backend_version") String backendVersion,
        @JsonProperty("verification_tier") VerificationTier verificationTier,
        @JsonProperty("run_outcome") RunOutcome runOutcome,
        @JsonProperty("generated_at") String generatedAt,
        @JsonProperty("provenance") Provenance provenance,
        @JsonProperty("config_properties") List<ConfigProperty> configProperties,
        @JsonProperty("implemented_hooks") List<String> implementedHooks,
        @JsonProperty("spi_compatibility") SpiCompatibility spiCompatibility,
        @JsonProperty("auth_methods") List<String> authMethods,
        @JsonProperty("capabilities") Map<String, CapabilityResult> capabilities,
        @JsonProperty("type_mappings") List<TypeMappingResult> typeMappings,
        @JsonProperty("checks") List<CheckResult> checks)
{
    public VerificationReport
    {
        requireNonNull(schemaVersion, "schemaVersion is null");
        requireNonNull(pluginId, "pluginId is null");
        pluginTypes = pluginTypes == null ? null : ImmutableList.copyOf(pluginTypes);
        requireNonNull(trinoVersion, "trinoVersion is null");
        requireNonNull(verificationTier, "verificationTier is null");
        requireNonNull(generatedAt, "generatedAt is null");
        configProperties = configProperties == null || configProperties.isEmpty() ? null : ImmutableList.copyOf(configProperties);
        implementedHooks = implementedHooks == null || implementedHooks.isEmpty() ? null : ImmutableList.copyOf(implementedHooks);
        authMethods = authMethods == null ? null : ImmutableList.copyOf(authMethods);
        capabilities = capabilities == null ? ImmutableMap.of() : ImmutableMap.copyOf(capabilities);
        typeMappings = typeMappings == null || typeMappings.isEmpty() ? null : ImmutableList.copyOf(typeMappings);
        checks = checks == null || checks.isEmpty() ? null : ImmutableList.copyOf(checks);
    }

    public static Builder builder(String pluginId, String trinoVersion, VerificationTier verificationTier, String generatedAt)
    {
        return new Builder(pluginId, trinoVersion, verificationTier, generatedAt);
    }

    public static final class Builder
    {
        private final String pluginId;
        private final String trinoVersion;
        private final VerificationTier verificationTier;
        private final String generatedAt;
        private List<String> pluginTypes;
        private String pluginVersion;
        private String pluginReleasedAt;
        private String trinoReleasedAt;
        private String backendVersion;
        private RunOutcome runOutcome;
        private Provenance provenance;
        private List<ConfigProperty> configProperties;
        private List<String> implementedHooks;
        private SpiCompatibility spiCompatibility;
        private List<String> authMethods;
        private Map<String, CapabilityResult> capabilities = ImmutableMap.of();
        private List<TypeMappingResult> typeMappings;
        private List<CheckResult> checks;

        private Builder(String pluginId, String trinoVersion, VerificationTier verificationTier, String generatedAt)
        {
            this.pluginId = requireNonNull(pluginId, "pluginId is null");
            this.trinoVersion = requireNonNull(trinoVersion, "trinoVersion is null");
            this.verificationTier = requireNonNull(verificationTier, "verificationTier is null");
            this.generatedAt = requireNonNull(generatedAt, "generatedAt is null");
        }

        public Builder pluginTypes(List<String> pluginTypes)
        {
            this.pluginTypes = pluginTypes;
            return this;
        }

        public Builder pluginVersion(String pluginVersion)
        {
            this.pluginVersion = pluginVersion;
            return this;
        }

        public Builder pluginReleasedAt(String pluginReleasedAt)
        {
            this.pluginReleasedAt = emptyToNull(pluginReleasedAt);
            return this;
        }

        public Builder trinoReleasedAt(String trinoReleasedAt)
        {
            this.trinoReleasedAt = emptyToNull(trinoReleasedAt);
            return this;
        }

        public Builder backendVersion(String backendVersion)
        {
            this.backendVersion = emptyToNull(backendVersion);
            return this;
        }

        public Builder runOutcome(RunOutcome runOutcome)
        {
            this.runOutcome = runOutcome;
            return this;
        }

        public Builder provenance(Provenance provenance)
        {
            this.provenance = provenance;
            return this;
        }

        public Builder configProperties(List<ConfigProperty> configProperties)
        {
            this.configProperties = configProperties;
            return this;
        }

        public Builder implementedHooks(List<String> implementedHooks)
        {
            this.implementedHooks = implementedHooks;
            return this;
        }

        public Builder spiCompatibility(SpiCompatibility spiCompatibility)
        {
            this.spiCompatibility = spiCompatibility;
            return this;
        }

        public Builder authMethods(List<String> authMethods)
        {
            this.authMethods = authMethods;
            return this;
        }

        public Builder capabilities(Map<String, CapabilityResult> capabilities)
        {
            this.capabilities = capabilities;
            return this;
        }

        public Builder typeMappings(List<TypeMappingResult> typeMappings)
        {
            this.typeMappings = typeMappings;
            return this;
        }

        public Builder checks(List<CheckResult> checks)
        {
            this.checks = checks;
            return this;
        }

        public VerificationReport build()
        {
            return new VerificationReport(
                    ObjectMappers.SCHEMA_VERSION,
                    pluginId,
                    pluginTypes,
                    pluginVersion,
                    pluginReleasedAt,
                    trinoVersion,
                    trinoReleasedAt,
                    backendVersion,
                    verificationTier,
                    runOutcome,
                    generatedAt,
                    provenance,
                    configProperties,
                    implementedHooks,
                    spiCompatibility,
                    authMethods,
                    capabilities,
                    typeMappings,
                    checks);
        }

        private static String emptyToNull(String value)
        {
            if (value == null || value.isBlank()) {
                return null;
            }
            return value;
        }
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record Provenance(
            @JsonProperty("tool") String tool,
            @JsonProperty("runner") String runner,
            @JsonProperty("ci_run_url") String ciRunUrl,
            @JsonProperty("git_sha") String gitSha,
            @JsonProperty("submitted_by") String submittedBy) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ConfigProperty(
            @JsonProperty("name") String name,
            @JsonProperty("description") String description,
            @JsonProperty("sensitive") Boolean sensitive)
    {
        public ConfigProperty
        {
            requireNonNull(name, "name is null");
            if (description != null && description.isBlank()) {
                description = null;
            }
            if (!Boolean.TRUE.equals(sensitive)) {
                sensitive = null;
            }
        }
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record SpiVersionCheck(
            @JsonProperty("trino_version") String trinoVersion,
            @JsonProperty("compatible") boolean compatible,
            @JsonProperty("status") SpiCheckStatus status,
            @JsonProperty("missing_symbols") List<String> missingSymbols,
            @JsonProperty("checked_references") int checkedReferences)
    {
        public SpiVersionCheck
        {
            requireNonNull(trinoVersion, "trinoVersion is null");
            requireNonNull(status, "status is null");
            missingSymbols = missingSymbols == null ? ImmutableList.of() : ImmutableList.copyOf(missingSymbols);
        }
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record SpiCompatibility(
            @JsonProperty("compatible") boolean compatible,
            @JsonProperty("detected_plugin_types") List<String> detectedPluginTypes,
            @JsonProperty("strict_spi_version_match") boolean strictSpiVersionMatch,
            @JsonProperty("max_classfile_major") int maxClassfileMajor,
            @JsonProperty("parse_errors") List<String> parseErrors,
            @JsonProperty("checked_versions") List<SpiVersionCheck> checkedVersions,
            @JsonProperty("config_properties") List<ConfigProperty> configProperties,
            @JsonProperty("implemented_hooks") List<String> implementedHooks)
    {
        public SpiCompatibility
        {
            detectedPluginTypes = detectedPluginTypes == null ? ImmutableList.of() : ImmutableList.copyOf(detectedPluginTypes);
            parseErrors = parseErrors == null || parseErrors.isEmpty() ? null : ImmutableList.copyOf(parseErrors);
            checkedVersions = checkedVersions == null ? ImmutableList.of() : ImmutableList.copyOf(checkedVersions);
            configProperties = configProperties == null ? ImmutableList.of() : ImmutableList.copyOf(configProperties);
            implementedHooks = implementedHooks == null ? ImmutableList.of() : ImmutableList.copyOf(implementedHooks);
        }
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record CapabilityResult(
            @JsonProperty("state") SupportState state,
            @JsonProperty("profile") String profile,
            @JsonProperty("caveats") List<String> caveats,
            @JsonProperty("evidence") String evidence,
            @JsonProperty("source_version") String sourceVersion)
    {
        public CapabilityResult
        {
            requireNonNull(state, "state is null");
            if (profile != null && profile.isBlank()) {
                profile = null;
            }
            caveats = caveats == null || caveats.isEmpty() ? null : ImmutableList.copyOf(caveats);
            if (evidence != null && evidence.isBlank()) {
                evidence = null;
            }
            if (sourceVersion != null && sourceVersion.isBlank()) {
                sourceVersion = null;
            }
        }

        public static CapabilityResult of(SupportState state, String profile, List<String> caveats, String evidence)
        {
            return new CapabilityResult(state, profile, caveats, evidence, null);
        }
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record TypeMappingResult(
            @JsonProperty("trino_type") String trinoType,
            @JsonProperty("native_type") String nativeType,
            @JsonProperty("direction") String direction,
            @JsonProperty("state") SupportState state,
            @JsonProperty("caveats") List<String> caveats,
            @JsonProperty("notes") List<String> notes)
    {
        public TypeMappingResult
        {
            requireNonNull(trinoType, "trinoType is null");
            requireNonNull(state, "state is null");
            if (nativeType != null && nativeType.isBlank()) {
                nativeType = null;
            }
            caveats = caveats == null || caveats.isEmpty() ? null : ImmutableList.copyOf(caveats);
            notes = notes == null || notes.isEmpty() ? null : ImmutableList.copyOf(notes);
        }
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record CheckResult(
            @JsonProperty("id") String id,
            @JsonProperty("profile") String profile,
            @JsonProperty("state") SupportState state,
            @JsonProperty("duration_ms") long durationMs,
            @JsonProperty("detail") String detail,
            @JsonProperty("caveats") List<String> caveats)
    {
        public CheckResult
        {
            requireNonNull(id, "id is null");
            requireNonNull(profile, "profile is null");
            requireNonNull(state, "state is null");
            durationMs = Math.max(0, durationMs);
            if (detail != null && detail.isBlank()) {
                detail = null;
            }
            caveats = caveats == null || caveats.isEmpty() ? null : ImmutableList.copyOf(caveats);
        }

        public CheckResult withAdditionalCaveats(List<String> extraCaveats)
        {
            if (extraCaveats == null || extraCaveats.isEmpty()) {
                return this;
            }
            ImmutableList.Builder<String> combined = ImmutableList.builder();
            if (caveats != null) {
                combined.addAll(caveats);
            }
            combined.addAll(extraCaveats);
            return new CheckResult(id, profile, state, durationMs, detail, combined.build());
        }
    }
}

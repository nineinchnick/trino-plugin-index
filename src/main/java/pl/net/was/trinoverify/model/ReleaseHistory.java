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
public record ReleaseHistory(
        @JsonProperty("schema_version") String schemaVersion,
        @JsonProperty("plugin_id") String pluginId,
        @JsonProperty("scanned_at") String scannedAt,
        @JsonProperty("releases") List<PluginRelease> releases)
{
    public ReleaseHistory
    {
        requireNonNull(schemaVersion, "schemaVersion is null");
        requireNonNull(pluginId, "pluginId is null");
        requireNonNull(scannedAt, "scannedAt is null");
        releases = releases == null ? ImmutableList.of() : ImmutableList.copyOf(releases);
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record PluginRelease(
            @JsonProperty("version") String version,
            @JsonProperty("released_at") String releasedAt,
            @JsonProperty("prerelease") Boolean prerelease,
            @JsonProperty("download_url") String downloadUrl,
            @JsonProperty("asset_name") String assetName,
            @JsonProperty("target_trino_version") String targetTrinoVersion,
            @JsonProperty("compatible_trino_versions") List<String> compatibleTrinoVersions,
            @JsonProperty("incompatible_trino_versions") List<String> incompatibleTrinoVersions,
            @JsonProperty("trino_compatibility") Map<String, String> trinoCompatibility,
            @JsonProperty("spi_verified") Boolean spiVerified,
            @JsonProperty("strict_spi_version_match") Boolean strictSpiVersionMatch,
            @JsonProperty("verification_error") String verificationError)
    {
        public PluginRelease
        {
            requireNonNull(version, "version is null");
            requireNonNull(releasedAt, "releasedAt is null");
            if (!Boolean.TRUE.equals(prerelease)) {
                prerelease = null;
            }
            compatibleTrinoVersions = compatibleTrinoVersions == null || compatibleTrinoVersions.isEmpty() ? null : ImmutableList.copyOf(compatibleTrinoVersions);
            incompatibleTrinoVersions = incompatibleTrinoVersions == null || incompatibleTrinoVersions.isEmpty() ? null : ImmutableList.copyOf(incompatibleTrinoVersions);
            trinoCompatibility = trinoCompatibility == null || trinoCompatibility.isEmpty() ? null : ImmutableMap.copyOf(trinoCompatibility);
            if (!Boolean.TRUE.equals(strictSpiVersionMatch)) {
                strictSpiVersionMatch = null;
            }
            if (verificationError != null && verificationError.isBlank()) {
                verificationError = null;
            }
        }
    }
}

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
public record BuiltinInventory(
        @JsonProperty("schema_version") String schemaVersion,
        @JsonProperty("generated_at") String generatedAt,
        @JsonProperty("versions") Map<String, ReleaseEntry> versions)
{
    public BuiltinInventory
    {
        requireNonNull(schemaVersion, "schemaVersion is null");
        requireNonNull(generatedAt, "generatedAt is null");
        versions = versions == null ? ImmutableMap.of() : ImmutableMap.copyOf(versions);
    }

    public static BuiltinInventory empty()
    {
        return new BuiltinInventory(ObjectMappers.SCHEMA_VERSION, "", ImmutableMap.of());
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ReleaseEntry(
            @JsonProperty("released_at") String releasedAt,
            @JsonProperty("plugin_ids") List<String> pluginIds)
    {
        public ReleaseEntry
        {
            if (releasedAt != null && releasedAt.isBlank()) {
                releasedAt = null;
            }
            pluginIds = pluginIds == null ? ImmutableList.of() : ImmutableList.copyOf(pluginIds);
        }
    }
}

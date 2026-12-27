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

@JsonInclude(JsonInclude.Include.NON_NULL)
public record QuirksFile(
        @JsonProperty("plugin") String plugin,
        @JsonProperty("connector") String connector,
        @JsonProperty("overrides") Map<String, QuirkOverride> overrides)
{
    public QuirksFile
    {
        overrides = overrides == null ? ImmutableMap.of() : ImmutableMap.copyOf(overrides);
    }

    public static QuirksFile empty()
    {
        return new QuirksFile(null, null, ImmutableMap.of());
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record QuirkOverride(
            @JsonProperty("hide") Boolean hide,
            @JsonProperty("skip") String skip,
            @JsonProperty("partial_support") Boolean partialSupport,
            @JsonProperty("broken_upstream") String brokenUpstream,
            @JsonProperty("caveats") List<String> caveats)
    {
        public QuirkOverride
        {
            caveats = caveats == null ? ImmutableList.of() : ImmutableList.copyOf(caveats);
        }

        @JsonIgnore
        public boolean isHidden()
        {
            return Boolean.TRUE.equals(hide);
        }

        @JsonIgnore
        public boolean isPartialSupport()
        {
            return Boolean.TRUE.equals(partialSupport);
        }
    }
}

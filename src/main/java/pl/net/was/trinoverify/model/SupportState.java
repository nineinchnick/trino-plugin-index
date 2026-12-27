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

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

import static java.util.Objects.requireNonNull;

public enum SupportState
{
    FULL("full"),
    PARTIAL("partial"),
    UNSUPPORTED("unsupported"),
    NA("na"),
    BROKEN_UPSTREAM("broken_upstream"),
    INCONCLUSIVE("inconclusive"),
    FAILED("failed"),
    UNKNOWN("unknown");

    private final String jsonValue;

    SupportState(String jsonValue)
    {
        this.jsonValue = requireNonNull(jsonValue, "jsonValue is null");
    }

    @JsonValue
    public String jsonValue()
    {
        return jsonValue;
    }

    @JsonCreator
    public static SupportState fromJson(String value)
    {
        for (SupportState state : values()) {
            if (state.jsonValue.equals(value)) {
                return state;
            }
        }
        throw new IllegalArgumentException("Unknown SupportState: %s".formatted(value));
    }
}

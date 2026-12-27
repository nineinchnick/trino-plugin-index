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

public enum VerificationTier
{
    LIVE("live", 70, true),
    EMULATOR("emulator", 60, true),
    CONTAINER("container", 50, true),
    RECORD_REPLAY("record_replay", 40, true),
    SOURCE_EXTRACTED("source_extracted", 30, false),
    SPI_ONLY("spi_only", 20, false),
    DECLARED("declared", 10, false);

    private final String jsonValue;
    private final int priority;
    private final boolean runtime;

    VerificationTier(String jsonValue, int priority, boolean runtime)
    {
        this.jsonValue = requireNonNull(jsonValue, "jsonValue is null");
        this.priority = priority;
        this.runtime = runtime;
    }

    @JsonValue
    public String jsonValue()
    {
        return jsonValue;
    }

    public int priority()
    {
        return priority;
    }

    public boolean isRuntime()
    {
        return runtime;
    }

    @JsonCreator
    public static VerificationTier fromJson(String value)
    {
        for (VerificationTier tier : values()) {
            if (tier.jsonValue.equals(value)) {
                return tier;
            }
        }
        throw new IllegalArgumentException("Unknown VerificationTier: %s".formatted(value));
    }
}

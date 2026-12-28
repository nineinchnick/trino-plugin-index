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
package pl.net.was.trinoverify;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableSet;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import pl.net.was.trinoverify.builtin.BuiltinIndexer;
import pl.net.was.trinoverify.http.ArtifactClient;
import pl.net.was.trinoverify.model.MatrixDataset;
import pl.net.was.trinoverify.model.ObjectMappers;
import pl.net.was.trinoverify.model.PluginDescriptor;
import pl.net.was.trinoverify.model.RunOutcome;
import pl.net.was.trinoverify.model.VerificationReport;
import pl.net.was.trinoverify.model.VerificationReport.SpiVersionCheck;
import pl.net.was.trinoverify.model.VerificationTier;
import pl.net.was.trinoverify.releases.ReleaseScanner;
import pl.net.was.trinoverify.site.MatrixBuilder;
import pl.net.was.trinoverify.spi.SpiAnalyzer;
import pl.net.was.trinoverify.validate.RegistryValidator;
import pl.net.was.trinoverify.verify.VerificationRunner;
import pl.net.was.trinoverify.verify.VerificationRunner.VerifyOptions;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.stream.Stream;

import static com.google.common.collect.ImmutableList.toImmutableList;
import static java.nio.charset.StandardCharsets.UTF_8;

@Command(
        name = "trino-verify",
        mixinStandardHelpOptions = true,
        versionProvider = TrinoVerifyCli.VersionProvider.class,
        description = "Standalone verification CLI and compatibility matrix builder for Trino plugins.",
        subcommands = {
                TrinoVerifyCli.SpiCheckCommand.class,
                TrinoVerifyCli.VerifyCommand.class,
                TrinoVerifyCli.IndexBuiltinCommand.class,
                TrinoVerifyCli.ScanReleasesCommand.class,
                TrinoVerifyCli.CheckThirdPartyCommand.class,
                TrinoVerifyCli.ValidateCommand.class,
                TrinoVerifyCli.BuildMatrixCommand.class,
                TrinoVerifyCli.FindCommand.class,
        })
public final class TrinoVerifyCli
        implements Callable<Integer>
{
    public static final class VersionProvider
            implements CommandLine.IVersionProvider
    {
        @Override
        public String[] getVersion()
        {
            return new String[] {ObjectMappers.TOOL_VERSION};
        }
    }

    public static void main(String[] arguments)
    {
        int exitCode = new CommandLine(new TrinoVerifyCli()).execute(arguments);
        System.exit(exitCode);
    }

    @Override
    public Integer call()
    {
        CommandLine.usage(this, System.out);
        return 0;
    }

    private static List<String> parseCsv(String csv)
    {
        if (csv == null || csv.isBlank()) {
            return ImmutableList.of();
        }
        return Arrays.stream(csv.split(","))
                .map(String::trim)
                .filter(token -> !token.isBlank())
                .collect(toImmutableList());
    }

    @Command(name = "spi-check", description = "Check binary SPI linkage of a plugin bundle against trino-spi releases.")
    static final class SpiCheckCommand
            implements Callable<Integer>
    {
        @Option(names = "--bundle", required = true, description = "Path or URL to a plugin .zip, .jar, or directory.")
        private String bundle;

        @Option(names = "--trino-versions", required = true, description = "Comma-separated Trino versions to check.")
        private String trinoVersions;

        @Option(names = "--json", description = "Emit JSON output.")
        private boolean json;

        @Option(names = "--fail-on-incompatible", description = "Exit non-zero if any checked version is incompatible.")
        private boolean failOnIncompatible;

        @Override
        public Integer call()
                throws Exception
        {
            List<String> versions = parseCsv(trinoVersions);
            if (versions.isEmpty()) {
                System.err.println("At least one Trino version is required for --trino-versions");
                return 2;
            }
            try (ArtifactClient client = new ArtifactClient(ArtifactClient.defaultCacheDirectory())) {
                SpiAnalyzer analyzer = new SpiAnalyzer(client);
                Path bundlePath = (bundle.startsWith("http://") || bundle.startsWith("https://"))
                        ? client.fetchArtifact(bundle, Path.of(bundle.replaceFirst("\\?.*$", "")).getFileName().toString())
                        : Path.of(bundle);
                SpiAnalyzer.BundleAnalysis analysis = analyzer.analyzeBundle(bundlePath, versions);

                if (json) {
                    System.out.println(ObjectMappers.jsonMapper().writeValueAsString(BuiltinIndexer.toSpiCompatibility(analysis)));
                }
                else {
                    System.out.println("Plugin types: %s".formatted(String.join(", ", analysis.detectedPluginTypes())));
                    if (analysis.connectorName() != null) {
                        System.out.println("Connector name: %s".formatted(analysis.connectorName()));
                    }
                    System.out.println("Strict SPI match guard: %s | max bytecode major: %d"
                            .formatted(analysis.strictSpiVersionMatch(), analysis.maxClassfileMajor()));
                    for (SpiVersionCheck check : analysis.checkedVersions()) {
                        System.out.printf(
                                "  Trino %-6s -> %-23s (%d SPI refs, %d missing)%n",
                                check.trinoVersion(),
                                check.status().jsonValue(),
                                check.checkedReferences(),
                                check.missingSymbols().size());
                    }
                }
                if (failOnIncompatible && analysis.checkedVersions().stream().anyMatch(check -> !check.compatible())) {
                    return 1;
                }
                return 0;
            }
        }
    }

    @Command(name = "verify", description = "Run container, live, or SPI-only verification for a Trino plugin.")
    static final class VerifyCommand
            implements Callable<Integer>
    {
        @Option(names = "--plugin", required = true, description = "Path to plugins/<id>/plugin.yaml.")
        private Path pluginPath;

        @Option(names = "--quirks", description = "Optional path to quirks.toml (defaults to sibling of plugin.yaml).")
        private Path quirksPath;

        @Option(names = "--bundle", description = "Optional local plugin .zip, .jar, or directory override.")
        private Path bundlePath;

        @Option(names = "--trino-image", description = "Trino container image to launch via Testcontainers.")
        private String trinoImage;

        @Option(names = "--trino-url", description = "Existing Trino HTTP/JDBC URL for live cluster verification.")
        private String trinoUrl;

        @Option(names = "--trino-user", defaultValue = "trino-verify", description = "Trino user for SQL execution.")
        private String trinoUser;

        @Option(names = "--spi-versions", description = "Comma-separated Trino versions for bytecode SPI check.")
        private String spiVersions;

        @Option(names = "--tier", defaultValue = "container", description = "Verification tier (live, emulator, container, record_replay, spi_only).")
        private String tier;

        @Option(names = "--catalog", description = "Catalog name override.")
        private String catalog;

        @Option(names = "--scratch-schema", description = "Dedicated scratch schema for mutable DML/DDL checks.")
        private String scratchSchema;

        @Option(names = "--allow-custom-sql", description = "Allow executing descriptor-provided read queries (e.g. sample_ptf_query, non-connector SQL probes) on live clusters.")
        private boolean allowCustomSql;

        @Option(names = "--allow-custom-write-sql", description = "Allow executing descriptor-provided write SQL (dml_probe) on live clusters.")
        private boolean allowCustomWriteSql;

        @Option(names = "--plugin-version", description = "Explicit plugin version override.")
        private String pluginVersion;

        @Option(names = "--backend-version", description = "Backend system version label.")
        private String backendVersion;

        @Option(names = "--submitted-by", description = "Submitter handle or CI actor.")
        private String submittedBy;

        @Option(names = "--ci-run-url", description = "CI workflow run URL.")
        private String ciRunUrl;

        @Option(names = "--output", required = true, description = "Destination path for the JSON report.")
        private Path outputPath;

        @Override
        public Integer call()
                throws Exception
        {
            if (quirksPath != null && !Files.isRegularFile(quirksPath)) {
                System.err.println("Quirks file not found: %s".formatted(quirksPath));
                return 2;
            }
            Path effectiveQuirks = quirksPath != null ? quirksPath : pluginPath.resolveSibling("quirks.toml");
            if (!Files.isRegularFile(effectiveQuirks)) {
                effectiveQuirks = null;
            }

            RegistryValidator validator = new RegistryValidator();
            List<String> schemaErrors = validator.validatePluginDescriptor(pluginPath);
            if (!schemaErrors.isEmpty()) {
                System.err.println("Invalid plugin descriptor %s:".formatted(pluginPath));
                schemaErrors.forEach(error -> System.err.println("  - " + error));
                return 2;
            }

            PluginDescriptor descriptor = ObjectMappers.yamlMapper().readValue(pluginPath.toFile(), PluginDescriptor.class);
            try (ArtifactClient client = new ArtifactClient(ArtifactClient.defaultCacheDirectory())) {
                SpiAnalyzer analyzer = new SpiAnalyzer(client);
                VerificationRunner runner = new VerificationRunner(client, analyzer);

                VerifyOptions options = VerifyOptions.builder(descriptor)
                        .quirksPath(effectiveQuirks)
                        .pluginBundle(bundlePath)
                        .trinoImage(trinoImage)
                        .trinoUrl(trinoUrl)
                        .trinoUser(trinoUser)
                        .spiVersions(parseCsv(spiVersions))
                        .verificationTier(VerificationTier.fromJson(tier))
                        .backendVersion(backendVersion)
                        .submittedBy(submittedBy)
                        .ciRunUrl(ciRunUrl)
                        .catalogOverride(catalog)
                        .scratchSchema(scratchSchema)
                        .allowCustomSql(allowCustomSql)
                        .allowCustomWriteSql(allowCustomWriteSql)
                        .pluginVersionOverride(pluginVersion)
                        .build();

                VerificationReport report = runner.run(options);
                ObjectMapper jsonMapper = ObjectMappers.jsonMapper();
                ObjectMappers.writeJsonIfSemanticallyChanged(
                        outputPath,
                        jsonMapper,
                        jsonMapper.writeValueAsString(report),
                        ImmutableSet.of("generated_at"));
                System.out.printf(
                        "Wrote verification report to %s (plugin=%s, tier=%s, outcome=%s, trino=%s)%n",
                        outputPath,
                        report.pluginVersion(),
                        report.verificationTier().jsonValue(),
                        report.runOutcome() != null ? report.runOutcome().jsonValue() : "none",
                        report.trinoVersion());
                return report.runOutcome() == RunOutcome.FAILED ? 1 : 0;
            }
        }
    }

    @Command(name = "index-builtin", description = "Index built-in Trino plugins from published Trino release artifacts.")
    static final class IndexBuiltinCommand
            implements Callable<Integer>
    {
        @Option(names = "--trino-version", defaultValue = "484", description = "Published Trino release version to index.")
        private String trinoVersion;

        @Option(names = "--registry-dir", defaultValue = ".", description = "Registry root directory.")
        private Path registryDirectory;

        @Option(names = "--plugin-dir", description = "Optional local directory containing plugin subdirectories (e.g. /usr/lib/trino/plugin).")
        private Path localPluginDirectory;

        @Option(names = "--historical-window", defaultValue = "15", description = "Number of historical Trino releases to record in trino-builtin-inventory.json.")
        private int historicalWindow;

        @Override
        public Integer call()
                throws Exception
        {
            try (ArtifactClient client = new ArtifactClient(ArtifactClient.defaultCacheDirectory())) {
                SpiAnalyzer analyzer = new SpiAnalyzer(client);
                BuiltinIndexer indexer = new BuiltinIndexer(client, analyzer);
                BuiltinIndexer.IndexSummary summary = indexer.indexPublishedRelease(
                        trinoVersion, registryDirectory, localPluginDirectory, historicalWindow);
                System.out.printf(
                        "Indexed %d built-in Trino %s plugins and %d historical release inventories into %s%n",
                        summary.pluginsIndexed(),
                        trinoVersion,
                        summary.historicalReleasesIndexed(),
                        registryDirectory);
                return 0;
            }
        }
    }

    @Command(name = "scan-releases", description = "Scan third-party plugin GitHub releases and check SPI compatibility.")
    static final class ScanReleasesCommand
            implements Callable<Integer>
    {
        @Option(names = "--registry-dir", defaultValue = ".", description = "Registry root directory.")
        private Path registryDirectory;

        @Option(names = "--limit", defaultValue = "12", description = "Maximum releases per plugin.")
        private int limit;

        @Option(names = "--verify-spi-latest", defaultValue = "3", description = "Number of latest releases to SPI-verify.")
        private int verifySpiLatest;

        @Option(names = "--update-descriptors", description = "Update third-party plugins/<id>/plugin.yaml artifact blocks when a newer stable release is discovered.")
        private boolean updateDescriptors;

        @Override
        public Integer call()
                throws Exception
        {
            try (ArtifactClient client = new ArtifactClient(ArtifactClient.defaultCacheDirectory())) {
                SpiAnalyzer analyzer = new SpiAnalyzer(client);
                ReleaseScanner scanner = new ReleaseScanner(client, analyzer);
                int count = scanner.scanAll(registryDirectory, limit, verifySpiLatest, updateDescriptors);
                System.out.printf("Completed release scan for %d third-party plugin(s).%n", count);
                return 0;
            }
        }
    }

    @Command(name = "check-third-party", description = "CI command: run SPI checks for all third-party plugins, write summary, and fail on target regressions.")
    static final class CheckThirdPartyCommand
            implements Callable<Integer>
    {
        @Option(names = "--registry-dir", defaultValue = ".", description = "Registry root directory.")
        private Path registryDirectory;

        @Option(names = "--trino-versions", required = true, description = "Comma-separated numeric Trino versions.")
        private String trinoVersions;

        @Option(names = "--submitted-by", defaultValue = "github-actions[bot]", description = "Submitter attribution.")
        private String submittedBy;

        @Option(names = "--step-summary", description = "Optional path to write a Markdown summary (e.g. GITHUB_STEP_SUMMARY).")
        private Path stepSummaryPath;

        @Override
        public Integer call()
                throws Exception
        {
            List<String> versions = parseCsv(trinoVersions).stream()
                    .distinct()
                    .sorted(ObjectMappers.versionComparator())
                    .collect(toImmutableList());
            if (versions.isEmpty() || !versions.stream().allMatch(version -> version.matches("\\d+"))) {
                System.err.println("Invalid trino-versions input: %s".formatted(trinoVersions));
                return 2;
            }
            String latest = versions.getLast();

            try (ArtifactClient client = new ArtifactClient(ArtifactClient.defaultCacheDirectory())) {
                SpiAnalyzer analyzer = new SpiAnalyzer(client);
                VerificationRunner runner = new VerificationRunner(client, analyzer);
                ObjectMapper yamlMapper = ObjectMappers.yamlMapper();
                ObjectMapper jsonMapper = ObjectMappers.jsonMapper();

                List<String> summaryLines = new ArrayList<>();
                summaryLines.add("## Third-party Trino SPI Compatibility Scan");
                summaryLines.add("");
                summaryLines.add("Checked Trino versions: `%s`".formatted(String.join(", ", versions)));
                summaryLines.add("");
                List<String> regressions = new ArrayList<>();

                Path pluginsDirectory = registryDirectory.resolve("plugins");
                List<Path> pluginFiles;
                try (Stream<Path> directories = Files.list(pluginsDirectory)) {
                    pluginFiles = directories
                            .map(directory -> directory.resolve("plugin.yaml"))
                            .filter(Files::isRegularFile)
                            .sorted()
                            .collect(toImmutableList());
                }

                for (Path pluginFile : pluginFiles) {
                    PluginDescriptor descriptor = yamlMapper.readValue(pluginFile.toFile(), PluginDescriptor.class);
                    if (!descriptor.isThirdParty()) {
                        continue;
                    }
                    if (descriptor.artifact() == null || descriptor.artifact().url() == null || descriptor.artifact().url().isBlank()) {
                        continue;
                    }
                    String pluginId = ObjectMappers.validatePluginId(descriptor.id());
                    VerifyOptions options = VerifyOptions.builder(descriptor)
                            .spiVersions(versions)
                            .verificationTier(VerificationTier.SPI_ONLY)
                            .submittedBy(submittedBy)
                            .build();
                    VerificationReport report = runner.run(options);

                    String reportVersion = ObjectMappers.validateVersionSegment(report.trinoVersion());
                    Path outputPath = ObjectMappers.resolveSafeChild(registryDirectory, "reports", pluginId, reportVersion, "spi_only.json");
                    ObjectMappers.writeJsonIfSemanticallyChanged(
                            outputPath,
                            jsonMapper,
                            jsonMapper.writeValueAsString(report),
                            ImmutableSet.of("generated_at"));

                    List<SpiVersionCheck> checked = report.spiCompatibility() == null
                            ? ImmutableList.of()
                            : report.spiCompatibility().checkedVersions();
                    SpiVersionCheck latestCheck = checked.stream()
                            .filter(check -> latest.equals(check.trinoVersion()))
                            .findFirst()
                            .orElse(null);
                    boolean latestCompatible = latestCheck != null && latestCheck.compatible();
                    String status = latestCompatible
                            ? "compatible"
                            : (latestCheck != null ? latestCheck.status().jsonValue() : "incompatible");
                    String line = "- `%s` (%s): Trino `%s` -> **%s**".formatted(pluginId, report.pluginVersion(), latest, status);
                    summaryLines.add(line);
                    System.out.println(line);

                    String declaredTarget = descriptor.artifact().targetTrinoVersion();
                    if (declaredTarget != null && versions.contains(declaredTarget)) {
                        boolean targetCompatible = checked.stream()
                                .anyMatch(check -> declaredTarget.equals(check.trinoVersion()) && check.compatible());
                        if (!targetCompatible) {
                            regressions.add("%s (target %s)".formatted(pluginId, declaredTarget));
                        }
                    }
                }

                Path summaryFile = stepSummaryPath;
                if (summaryFile == null) {
                    String environmentSummary = System.getenv("GITHUB_STEP_SUMMARY");
                    if (environmentSummary != null && !environmentSummary.isBlank()) {
                        summaryFile = Path.of(environmentSummary);
                    }
                }
                if (summaryFile != null) {
                    Files.writeString(
                            summaryFile,
                            String.join("\n", summaryLines) + "\n",
                            UTF_8,
                            StandardOpenOption.CREATE,
                            StandardOpenOption.APPEND);
                }

                if (!regressions.isEmpty()) {
                    System.err.println("SPI regressions on declared target Trino versions: %s".formatted(String.join(", ", regressions)));
                    return 1;
                }
                return 0;
            }
        }
    }

    @Command(name = "validate", description = "Validate all plugin descriptors, quirks, release histories, and reports.")
    static final class ValidateCommand
            implements Callable<Integer>
    {
        @Option(names = "--registry-dir", defaultValue = ".", description = "Registry root directory.")
        private Path registryDirectory;

        @Override
        public Integer call()
                throws Exception
        {
            RegistryValidator validator = new RegistryValidator();
            RegistryValidator.ValidationResult result = validator.validate(registryDirectory);
            for (String error : result.errors()) {
                System.err.println("ERROR: %s".formatted(error));
            }
            System.out.printf(
                    "Validated %d plugins and %d reports with %d errors.%n",
                    result.pluginsCount(),
                    result.reportsCount(),
                    result.errors().size());
            return result.errors().isEmpty() ? 0 : 1;
        }
    }

    @Command(name = "build-matrix", description = "Build docs/matrix-data.json, docs/matrix-data.js, and MATRIX.md.")
    static final class BuildMatrixCommand
            implements Callable<Integer>
    {
        @Option(names = "--registry-dir", defaultValue = ".", description = "Registry root directory.")
        private Path registryDirectory;

        @Option(names = "--deterministic", description = "Derive generated_at deterministically from checked-in reports.")
        private boolean deterministic;

        @Override
        public Integer call()
                throws Exception
        {
            MatrixBuilder builder = new MatrixBuilder();
            MatrixBuilder.BuildSummary summary = builder.buildOutputs(registryDirectory, deterministic);
            System.out.printf(
                    "Built matrix for %d plugins (%d connectors, %d other plugins; %d built-in, %d third-party) -> docs/matrix-data.json & MATRIX.md%n",
                    summary.totalPlugins(),
                    summary.connectors(),
                    summary.otherPlugins(),
                    summary.builtinCount(),
                    summary.thirdPartyCount());
            return 0;
        }
    }

    @Command(name = "find", description = "Find plugin versions compatible with a given Trino release.")
    static final class FindCommand
            implements Callable<Integer>
    {
        @Option(names = "--trino-version", required = true, description = "Target Trino version (e.g. 476 or 484).")
        private String trinoVersion;

        @Option(names = "--registry-dir", defaultValue = ".", description = "Registry root directory.")
        private Path registryDirectory;

        @Override
        public Integer call()
                throws Exception
        {
            MatrixBuilder builder = new MatrixBuilder();
            MatrixDataset dataset = builder.buildDataset(registryDirectory, true);
            if (!dataset.builtinInventory().containsKey(trinoVersion)) {
                System.out.printf("Note: No historical built-in plugin inventory recorded for Trino %s (showing known matches only).%n", trinoVersion);
            }
            List<MatrixBuilder.MatchResult> matches = builder.findForTrinoVersion(dataset, trinoVersion);
            if (matches.isEmpty()) {
                System.out.printf("No plugins matched Trino %s.%n", trinoVersion);
                return 0;
            }
            System.out.printf("Found %d plugin(s) compatible with Trino %s:%n", matches.size(), trinoVersion);
            for (MatrixBuilder.MatchResult match : matches) {
                String datePart = match.releasedAt().isBlank() ? "" : " (%s)".formatted(match.releasedAt());
                System.out.printf(
                        "  %-34s | %-22s | %-11s | %-10s%s | %s%n",
                        match.pluginId(),
                        String.join(",", match.pluginTypes()),
                        match.sourceType(),
                        match.pluginVersion(),
                        datePart,
                        match.matchStatus());
            }
            return 0;
        }
    }
}

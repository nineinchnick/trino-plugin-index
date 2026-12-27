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

import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import pl.net.was.trinoverify.http.ArtifactClient;
import pl.net.was.trinoverify.model.SpiCheckStatus;
import pl.net.was.trinoverify.model.VerificationReport.ConfigProperty;
import pl.net.was.trinoverify.model.VerificationReport.SpiVersionCheck;
import pl.net.was.trinoverify.spi.SpiAnalyzer;
import pl.net.was.trinoverify.spi.SpiAnalyzer.BundleAnalysis;
import pl.net.was.trinoverify.spi.SpiAnalyzer.LoadedBundle;
import pl.net.was.trinoverify.spi.SpiAnalyzer.SpiClassEntry;
import pl.net.was.trinoverify.spi.SpiAnalyzer.SpiIndex;
import pl.net.was.trinoverify.spi.SpiAnalyzer.SpiMemberEntry;

import java.lang.classfile.Annotation;
import java.lang.classfile.AnnotationElement;
import java.lang.classfile.AnnotationValue;
import java.lang.classfile.ClassFile;
import java.lang.classfile.attribute.RuntimeVisibleAnnotationsAttribute;
import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static java.lang.classfile.ClassFile.ACC_PUBLIC;
import static java.lang.classfile.ClassFile.ACC_STATIC;
import static java.lang.constant.ConstantDescs.CD_Object;
import static java.lang.constant.ConstantDescs.CD_String;
import static java.lang.constant.ConstantDescs.CD_void;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.groups.Tuple.tuple;

final class TestSpiAnalyzer
{
    @Test
    void testDescriptorOnlySpiReferencesAndInheritanceRules(@TempDir Path tempDir)
            throws Exception
    {
        byte[] pluginClass = ClassFile.of().build(ClassDesc.of("example.DemoPlugin"), classBuilder -> {
            classBuilder.withFlags(ACC_PUBLIC);
            classBuilder.withSuperclass(CD_Object);
            classBuilder.withInterfaceSymbols(ClassDesc.of("io.trino.spi.Plugin"));
            classBuilder.withMethodBody("getConnectorFactories", MethodTypeDesc.of(ClassDesc.of("java.lang.Iterable")), ACC_PUBLIC, code -> code.aconst_null().areturn());
            classBuilder.withMethodBody("getFunctions", MethodTypeDesc.of(ClassDesc.of("java.util.Set")), ACC_PUBLIC, code -> code.aconst_null().areturn());
            classBuilder.withMethodBody("inspectQuery", MethodTypeDesc.of(CD_void, ClassDesc.of("io.trino.spi.QueryId")), ACC_PUBLIC, code -> code.return_());
        });

        byte[] factoryClass = ClassFile.of().build(ClassDesc.of("example.DemoConnectorFactory"), classBuilder -> {
            classBuilder.withFlags(ACC_PUBLIC);
            classBuilder.withSuperclass(CD_Object);
            classBuilder.withInterfaceSymbols(ClassDesc.of("io.trino.spi.connector.ConnectorFactory"));
            classBuilder.withMethodBody("getName", MethodTypeDesc.of(CD_String), ACC_PUBLIC, code -> code.ldc("demo").areturn());
        });

        byte[] configClass = ClassFile.of().build(ClassDesc.of("example.DemoConfig"), classBuilder -> {
            classBuilder.withFlags(ACC_PUBLIC);
            classBuilder.withSuperclass(CD_Object);
            classBuilder.withMethod("setPassword", MethodTypeDesc.of(CD_void, CD_String), ACC_PUBLIC, methodBuilder -> {
                methodBuilder.with(RuntimeVisibleAnnotationsAttribute.of(
                        Annotation.of(ClassDesc.of("io.airlift.configuration.Config"),
                                AnnotationElement.of("value", AnnotationValue.ofString("demo.password"))),
                        Annotation.of(ClassDesc.of("io.airlift.configuration.ConfigDescription"),
                                AnnotationElement.of("value", AnnotationValue.ofString("Demo password"))),
                        Annotation.of(ClassDesc.of("io.airlift.configuration.ConfigSecuritySensitive"))));
                methodBuilder.withCode(code -> code.return_());
            });
            classBuilder.withMethod("stCustom", MethodTypeDesc.of(CD_void), ACC_PUBLIC, methodBuilder -> {
                methodBuilder.with(RuntimeVisibleAnnotationsAttribute.of(
                        Annotation.of(ClassDesc.of("io.trino.spi.function.ScalarFunction"),
                                AnnotationElement.of("value", AnnotationValue.ofString("demo_fn")))));
                methodBuilder.withCode(code -> code.return_());
            });
        });

        Path jarPath = tempDir.resolve("demo.jar");
        try (ZipOutputStream zipStream = new ZipOutputStream(Files.newOutputStream(jarPath))) {
            writeEntry(zipStream, "META-INF/services/io.trino.spi.Plugin", "example.DemoPlugin\n".getBytes(UTF_8));
            writeEntry(zipStream, "example/DemoPlugin.class", pluginClass);
            writeEntry(zipStream, "example/DemoConnectorFactory.class", factoryClass);
            writeEntry(zipStream, "example/DemoConfig.class", configClass);
        }

        try (ArtifactClient client = new ArtifactClient(tempDir.resolve("cache"))) {
            SpiAnalyzer analyzer = new SpiAnalyzer(client);
            LoadedBundle loadedBundle = analyzer.loadBundle(jarPath);

            SpiIndex spiWithoutQueryId = new SpiIndex(ImmutableMap.of(
                    "io/trino/spi/Plugin", new SpiClassEntry("io/trino/spi/Plugin", "java/lang/Object", ImmutableList.of(), true, ImmutableSet.of(), ImmutableSet.of()),
                    "io/trino/spi/connector/ConnectorFactory", new SpiClassEntry("io/trino/spi/connector/ConnectorFactory", "java/lang/Object", ImmutableList.of(), true, ImmutableSet.of(), ImmutableSet.of()),
                    "io/trino/spi/function/ScalarFunction", new SpiClassEntry("io/trino/spi/function/ScalarFunction", "java/lang/Object", ImmutableList.of(), true, ImmutableSet.of(), ImmutableSet.of())));

            SpiVersionCheck missingResult = analyzer.checkAgainstSpi(loadedBundle, spiWithoutQueryId, "483");
            assertThat(missingResult.compatible()).isFalse();
            assertThat(missingResult.status()).isEqualTo(SpiCheckStatus.INCOMPATIBLE);
            assertThat(missingResult.missingSymbols()).contains("io.trino.spi.QueryId");

            SpiIndex spiWithQueryId = new SpiIndex(ImmutableMap.of(
                    "io/trino/spi/Plugin", new SpiClassEntry("io/trino/spi/Plugin", "java/lang/Object", ImmutableList.of(), true, ImmutableSet.of(), ImmutableSet.of()),
                    "io/trino/spi/connector/ConnectorFactory", new SpiClassEntry("io/trino/spi/connector/ConnectorFactory", "java/lang/Object", ImmutableList.of(), true, ImmutableSet.of(), ImmutableSet.of()),
                    "io/trino/spi/function/ScalarFunction", new SpiClassEntry("io/trino/spi/function/ScalarFunction", "java/lang/Object", ImmutableList.of(), true, ImmutableSet.of(), ImmutableSet.of()),
                    "io/trino/spi/QueryId", new SpiClassEntry("io/trino/spi/QueryId", "java/lang/Object", ImmutableList.of(), false, ImmutableSet.of(), ImmutableSet.of())));

            SpiVersionCheck compatibleResult = analyzer.checkAgainstSpi(loadedBundle, spiWithQueryId, "484");
            assertThat(compatibleResult.compatible()).isTrue();
            assertThat(compatibleResult.status()).isEqualTo(SpiCheckStatus.COMPATIBLE);

            SpiIndex inheritanceIndex = new SpiIndex(ImmutableMap.of(
                    "io/trino/spi/Base", new SpiClassEntry(
                            "io/trino/spi/Base",
                            "java/lang/Object",
                            ImmutableList.of(),
                            false,
                            ImmutableSet.of(
                                    new SpiMemberEntry("<init>(I)V", false),
                                    new SpiMemberEntry("foo()V", false),
                                    new SpiMemberEntry("bar()V", true)),
                            ImmutableSet.of()),
                    "io/trino/spi/Sub", new SpiClassEntry(
                            "io/trino/spi/Sub",
                            "io/trino/spi/Base",
                            ImmutableList.of(),
                            false,
                            ImmutableSet.of(new SpiMemberEntry("<init>()V", false)),
                            ImmutableSet.of()),
                    "io/trino/spi/MyEnum", new SpiClassEntry(
                            "io/trino/spi/MyEnum",
                            "java/lang/Enum",
                            ImmutableList.of(),
                            false,
                            ImmutableSet.of(),
                            ImmutableSet.of())));
            assertThat(inheritanceIndex.hasMethod("io/trino/spi/Sub", "<init>", "(I)V", false, false)).isFalse();
            assertThat(inheritanceIndex.hasMethod("io/trino/spi/Sub", "foo", "()V", false, false)).isTrue();
            assertThat(inheritanceIndex.hasMethod("io/trino/spi/Sub", "foo", "()V", false, true)).isFalse();
            assertThat(inheritanceIndex.hasMethod("io/trino/spi/Sub", "bar", "()V", false, true)).isTrue();
            assertThat(inheritanceIndex.hasMethod("io/trino/spi/Sub", "bar", "()V", false, false)).isFalse();
            assertThat(inheritanceIndex.hasMethod("io/trino/spi/Sub", "foo", "()V", true, false)).isFalse();
            assertThat(inheritanceIndex.hasMethod("io/trino/spi/MyEnum", "ordinal", "()I", false, false)).isTrue();
            assertThat(inheritanceIndex.hasMethod("io/trino/spi/MyEnum", "name", "()Ljava/lang/String;", false, false)).isTrue();

            BundleAnalysis analysis = analyzer.analyzeBundle(jarPath, ImmutableList.of());
            assertThat(analysis.detectedPluginTypes()).containsExactly("connector", "functions");
            assertThat(analysis.connectorName()).isEqualTo("demo");
            assertThat(analysis.functionNames()).containsExactly("demo_fn");
            assertThat(analysis.configProperties())
                    .extracting(ConfigProperty::name, ConfigProperty::sensitive)
                    .containsExactly(tuple("demo.password", true));
            assertThat(analysis.authMethods()).containsExactly("Username / Password");
        }
    }

    @Test
    void testPrimaryJarIsolationForMetadataWhileCheckingAllJarsForSpiLinkage(@TempDir Path tempDir)
            throws Exception
    {
        Path bundleDir = tempDir.resolve("bundle");
        Files.createDirectories(bundleDir);

        byte[] primaryPlugin = ClassFile.of().build(ClassDesc.of("example.PrimaryPlugin"), classBuilder -> {
            classBuilder.withFlags(ACC_PUBLIC);
            classBuilder.withSuperclass(CD_Object);
            classBuilder.withInterfaceSymbols(ClassDesc.of("io.trino.spi.Plugin"));
            classBuilder.withMethodBody("getEventListenerFactories", MethodTypeDesc.of(ClassDesc.of("java.lang.Iterable")), ACC_PUBLIC, code -> code.aconst_null().areturn());
        });

        byte[] dependencyPlugin = ClassFile.of().build(ClassDesc.of("dep.TransitivePlugin"), classBuilder -> {
            classBuilder.withFlags(ACC_PUBLIC);
            classBuilder.withSuperclass(CD_Object);
            classBuilder.withInterfaceSymbols(ClassDesc.of("io.trino.spi.Plugin"));
            classBuilder.withMethodBody("getConnectorFactories", MethodTypeDesc.of(ClassDesc.of("java.lang.Iterable")), ACC_PUBLIC, code -> code.aconst_null().areturn());
            classBuilder.withMethodBody("callMissingSpi", MethodTypeDesc.of(CD_void, ClassDesc.of("io.trino.spi.RemovedType")), ACC_PUBLIC, code -> code.return_());
        });

        byte[] dependencyFactory = ClassFile.of().build(ClassDesc.of("dep.TransitiveConnectorFactory"), classBuilder -> {
            classBuilder.withFlags(ACC_PUBLIC);
            classBuilder.withSuperclass(CD_Object);
            classBuilder.withInterfaceSymbols(ClassDesc.of("io.trino.spi.connector.ConnectorFactory"));
            classBuilder.withMethodBody("getName", MethodTypeDesc.of(CD_String), ACC_PUBLIC, code -> code.ldc("hive").areturn());
        });

        byte[] dependencyConfig = ClassFile.of().build(ClassDesc.of("dep.TransitiveConfig"), classBuilder -> {
            classBuilder.withFlags(ACC_PUBLIC);
            classBuilder.withSuperclass(CD_Object);
            classBuilder.withMethod("setAwsKey", MethodTypeDesc.of(CD_void, CD_String), ACC_PUBLIC, methodBuilder -> {
                methodBuilder.with(RuntimeVisibleAnnotationsAttribute.of(
                        Annotation.of(ClassDesc.of("io.airlift.configuration.Config"),
                                AnnotationElement.of("value", AnnotationValue.ofString("s3.aws-access-key")))));
                methodBuilder.withCode(code -> code.return_());
            });
        });

        try (ZipOutputStream servicesJar = new ZipOutputStream(Files.newOutputStream(bundleDir.resolve("trino-kafka-event-listener-484-services.jar")))) {
            writeEntry(servicesJar, "META-INF/services/io.trino.spi.Plugin", "example.PrimaryPlugin\n".getBytes(UTF_8));
        }
        try (ZipOutputStream primaryJar = new ZipOutputStream(Files.newOutputStream(bundleDir.resolve("trino-kafka-event-listener-484.jar")))) {
            writeEntry(primaryJar, "example/PrimaryPlugin.class", primaryPlugin);
        }
        try (ZipOutputStream toolkitJar = new ZipOutputStream(Files.newOutputStream(bundleDir.resolve("io.trino_trino-plugin-toolkit-484.jar")))) {
            writeEntry(toolkitJar, "dep/ToolkitConfig.class", dependencyConfig);
        }
        try (ZipOutputStream depJar = new ZipOutputStream(Files.newOutputStream(bundleDir.resolve("trino-hive-484.jar")))) {
            writeEntry(depJar, "dep/TransitivePlugin.class", dependencyPlugin);
            writeEntry(depJar, "dep/TransitiveConnectorFactory.class", dependencyFactory);
            writeEntry(depJar, "dep/TransitiveConfig.class", dependencyConfig);
        }

        try (ArtifactClient client = new ArtifactClient(tempDir.resolve("cache"))) {
            SpiAnalyzer analyzer = new SpiAnalyzer(client);
            BundleAnalysis analysis = analyzer.analyzeBundle(bundleDir, ImmutableList.of(), "kafka-event-listener");
            assertThat(analysis.detectedPluginTypes()).containsExactly("event-listener");
            assertThat(analysis.connectorName()).isNull();
            assertThat(analysis.configProperties()).isEmpty();
            assertThat(analysis.authMethods()).isEmpty();

            LoadedBundle loadedBundle = analyzer.loadBundle(bundleDir, "kafka-event-listener");
            assertThat(loadedBundle.compiledSpiVersion()).isEqualTo("484");
            SpiIndex spiIndex = new SpiIndex(ImmutableMap.of(
                    "io/trino/spi/Plugin", new SpiClassEntry("io/trino/spi/Plugin", "java/lang/Object", ImmutableList.of(), true, ImmutableSet.of(), ImmutableSet.of()),
                    "io/trino/spi/connector/ConnectorFactory", new SpiClassEntry("io/trino/spi/connector/ConnectorFactory", "java/lang/Object", ImmutableList.of(), true, ImmutableSet.of(), ImmutableSet.of())));
            SpiVersionCheck spiCheck = analyzer.checkAgainstSpi(loadedBundle, spiIndex, "484");
            assertThat(spiCheck.status()).isEqualTo(SpiCheckStatus.INCOMPATIBLE);
            assertThat(spiCheck.missingSymbols()).contains("io.trino.spi.RemovedType");
        }
    }

    @Test
    void testMultiReleaseManifestControlsVersionedEntries(@TempDir Path tempDir)
            throws Exception
    {
        byte[] baseClass = ClassFile.of().build(ClassDesc.of("example.VersionedPlugin"), classBuilder -> {
            classBuilder.withFlags(ACC_PUBLIC);
            classBuilder.withSuperclass(CD_Object);
            classBuilder.withInterfaceSymbols(ClassDesc.of("io.trino.spi.Plugin"));
            classBuilder.withMethodBody("useOld", MethodTypeDesc.of(CD_void, ClassDesc.of("io.trino.spi.OldSpi")), ACC_PUBLIC, code -> code.return_());
        });
        byte[] mrClass = ClassFile.of().build(ClassDesc.of("example.VersionedPlugin"), classBuilder -> {
            classBuilder.withFlags(ACC_PUBLIC);
            classBuilder.withSuperclass(CD_Object);
            classBuilder.withInterfaceSymbols(ClassDesc.of("io.trino.spi.Plugin"));
            classBuilder.withMethodBody("useNew", MethodTypeDesc.of(CD_void, ClassDesc.of("io.trino.spi.NewSpi")), ACC_PUBLIC, code -> code.return_());
        });

        Path enabledJar = tempDir.resolve("mr-enabled.jar");
        try (ZipOutputStream zipStream = new ZipOutputStream(Files.newOutputStream(enabledJar))) {
            writeEntry(zipStream, "META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nMulti-Release: true\n\n".getBytes(UTF_8));
            writeEntry(zipStream, "META-INF/services/io.trino.spi.Plugin", "example.VersionedPlugin\n".getBytes(UTF_8));
            writeEntry(zipStream, "example/VersionedPlugin.class", baseClass);
            writeEntry(zipStream, "META-INF/versions/21/example/VersionedPlugin.class", mrClass);
        }

        Path disabledJar = tempDir.resolve("mr-disabled.jar");
        try (ZipOutputStream zipStream = new ZipOutputStream(Files.newOutputStream(disabledJar))) {
            writeEntry(zipStream, "META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n\n".getBytes(UTF_8));
            writeEntry(zipStream, "META-INF/services/io.trino.spi.Plugin", "example.VersionedPlugin\n".getBytes(UTF_8));
            writeEntry(zipStream, "example/VersionedPlugin.class", baseClass);
            writeEntry(zipStream, "META-INF/versions/21/example/VersionedPlugin.class", mrClass);
        }

        SpiIndex indexWithNewOnly = new SpiIndex(ImmutableMap.of(
                "io/trino/spi/Plugin", new SpiClassEntry("io/trino/spi/Plugin", "java/lang/Object", ImmutableList.of(), true, ImmutableSet.of(), ImmutableSet.of()),
                "io/trino/spi/NewSpi", new SpiClassEntry("io/trino/spi/NewSpi", "java/lang/Object", ImmutableList.of(), false, ImmutableSet.of(), ImmutableSet.of())));

        try (ArtifactClient client = new ArtifactClient(tempDir.resolve("cache"))) {
            SpiAnalyzer analyzer = new SpiAnalyzer(client);
            assertThat(analyzer.checkAgainstSpi(analyzer.loadBundle(enabledJar), indexWithNewOnly, "484").status())
                    .isEqualTo(SpiCheckStatus.COMPATIBLE);
            assertThat(analyzer.checkAgainstSpi(analyzer.loadBundle(disabledJar), indexWithNewOnly, "484").status())
                    .isEqualTo(SpiCheckStatus.INCOMPATIBLE);
        }
    }

    @Test
    void testStaticVsInstanceMismatchAndParseErrors(@TempDir Path tempDir)
            throws Exception
    {
        byte[] staticCaller = ClassFile.of().build(ClassDesc.of("example.StaticCallerPlugin"), classBuilder -> {
            classBuilder.withFlags(ACC_PUBLIC);
            classBuilder.withSuperclass(CD_Object);
            classBuilder.withInterfaceSymbols(ClassDesc.of("io.trino.spi.Plugin"));
            classBuilder.withMethodBody("run", MethodTypeDesc.of(CD_void), ACC_PUBLIC | ACC_STATIC, code -> {
                code.invokestatic(ClassDesc.of("io.trino.spi.Helper"), "ping", MethodTypeDesc.of(CD_void));
                code.return_();
            });
        });

        Path mismatchJar = tempDir.resolve("mismatch.jar");
        try (ZipOutputStream zipStream = new ZipOutputStream(Files.newOutputStream(mismatchJar))) {
            writeEntry(zipStream, "META-INF/services/io.trino.spi.Plugin", "example.StaticCallerPlugin\n".getBytes(UTF_8));
            writeEntry(zipStream, "example/StaticCallerPlugin.class", staticCaller);
        }

        Path corruptedJar = tempDir.resolve("corrupted.jar");
        try (ZipOutputStream zipStream = new ZipOutputStream(Files.newOutputStream(corruptedJar))) {
            writeEntry(zipStream, "META-INF/services/io.trino.spi.Plugin", "example.StaticCallerPlugin\n".getBytes(UTF_8));
            writeEntry(zipStream, "example/StaticCallerPlugin.class", staticCaller);
            writeEntry(zipStream, "example/Broken.class", new byte[] {0x00, 0x01, 0x02});
        }

        SpiIndex instanceOnlyHelper = new SpiIndex(ImmutableMap.of(
                "io/trino/spi/Plugin", new SpiClassEntry("io/trino/spi/Plugin", "java/lang/Object", ImmutableList.of(), true, ImmutableSet.of(), ImmutableSet.of()),
                "io/trino/spi/Helper", new SpiClassEntry("io/trino/spi/Helper", "java/lang/Object", ImmutableList.of(), false, ImmutableSet.of(new SpiMemberEntry("ping()V", false)), ImmutableSet.of())));
        SpiIndex staticHelper = new SpiIndex(ImmutableMap.of(
                "io/trino/spi/Plugin", new SpiClassEntry("io/trino/spi/Plugin", "java/lang/Object", ImmutableList.of(), true, ImmutableSet.of(), ImmutableSet.of()),
                "io/trino/spi/Helper", new SpiClassEntry("io/trino/spi/Helper", "java/lang/Object", ImmutableList.of(), false, ImmutableSet.of(new SpiMemberEntry("ping()V", true)), ImmutableSet.of())));

        try (ArtifactClient client = new ArtifactClient(tempDir.resolve("cache"))) {
            SpiAnalyzer analyzer = new SpiAnalyzer(client);
            LoadedBundle mismatchBundle = analyzer.loadBundle(mismatchJar);
            assertThat(analyzer.checkAgainstSpi(mismatchBundle, instanceOnlyHelper, "484").status())
                    .isEqualTo(SpiCheckStatus.INCOMPATIBLE);
            assertThat(analyzer.checkAgainstSpi(mismatchBundle, staticHelper, "484").status())
                    .isEqualTo(SpiCheckStatus.COMPATIBLE);

            LoadedBundle corruptedBundle = analyzer.loadBundle(corruptedJar);
            assertThat(corruptedBundle.parseErrors()).isNotEmpty();
            assertThat(analyzer.checkAgainstSpi(corruptedBundle, staticHelper, "484").status())
                    .isEqualTo(SpiCheckStatus.INCONCLUSIVE);
        }
    }

    @Test
    void testDynamicPluginExtensionDiscovery()
    {
        Map<String, String> discovered = SpiAnalyzer.discoverPluginExtensionMethods(null);
        assertThat(discovered)
                .containsEntry("getConnectorFactories", "connector")
                .containsEntry("getLanguageFunctionEngines", "language-function-engine")
                .containsEntry("getBlobCacheManagerFactories", "blob-cache")
                .containsEntry("getPasswordAuthenticatorFactories", "authenticator")
                .containsEntry("getSystemAccessControlFactories", "access-control");

        assertThat(SpiAnalyzer.normalizePluginTypeSlug("getFutureCacheFactories")).isEqualTo("future-cache");
    }

    @Test
    void testEmptyOrNonPluginBundleIsInconclusive(@TempDir Path tempDir)
            throws Exception
    {
        byte[] plainClass = ClassFile.of().build(ClassDesc.of("example.NotAPlugin"), classBuilder -> {
            classBuilder.withFlags(ACC_PUBLIC);
            classBuilder.withSuperclass(CD_Object);
        });
        Path jarPath = tempDir.resolve("plain.jar");
        try (ZipOutputStream zipStream = new ZipOutputStream(Files.newOutputStream(jarPath))) {
            writeEntry(zipStream, "example/NotAPlugin.class", plainClass);
        }
        try (ArtifactClient client = new ArtifactClient(tempDir.resolve("cache"))) {
            SpiAnalyzer analyzer = new SpiAnalyzer(client);
            LoadedBundle loadedBundle = analyzer.loadBundle(jarPath);
            SpiVersionCheck result = analyzer.checkAgainstSpi(loadedBundle, new SpiIndex(ImmutableMap.of()), "484");
            assertThat(result.compatible()).isFalse();
            assertThat(result.status()).isEqualTo(SpiCheckStatus.INCONCLUSIVE);
        }
    }

    @Test
    void testDynamicFilterSnapshotHookDetection(@TempDir Path tempDir)
            throws Exception
    {
        byte[] splitSourceClass = ClassFile.of().build(ClassDesc.of("example.DemoSplitSource"), classBuilder -> {
            classBuilder.withFlags(ACC_PUBLIC);
            classBuilder.withSuperclass(CD_Object);
            classBuilder.withMethodBody(
                    "inspectSnapshot",
                    MethodTypeDesc.of(ClassDesc.of("io.trino.spi.predicate.TupleDomain"), ClassDesc.of("io.trino.spi.connector.DynamicFilterSnapshot")),
                    ACC_PUBLIC,
                    code -> code.aload(1)
                            .invokevirtual(
                                    ClassDesc.of("io.trino.spi.connector.DynamicFilterSnapshot"),
                                    "currentPredicate",
                                    MethodTypeDesc.of(ClassDesc.of("io.trino.spi.predicate.TupleDomain")))
                            .areturn());
        });
        Path jarPath = tempDir.resolve("dynamic-filter-snapshot.jar");
        try (ZipOutputStream zipStream = new ZipOutputStream(Files.newOutputStream(jarPath))) {
            writeEntry(zipStream, "example/DemoSplitSource.class", splitSourceClass);
        }
        try (ArtifactClient client = new ArtifactClient(tempDir.resolve("cache"))) {
            SpiAnalyzer analyzer = new SpiAnalyzer(client);
            LoadedBundle loadedBundle = analyzer.loadBundle(jarPath);
            assertThat(loadedBundle.classes().get("example/DemoSplitSource").metadataHooks())
                    .contains("dynamicFilter");
        }
    }

    @Test
    void testInferAuthMethodsDistinguishesTlsAndMtls()
    {
        assertThat(SpiAnalyzer.inferAuthMethods(ImmutableList.of(
                new ConfigProperty("x.tls.enabled", "Enable TLS", null),
                new ConfigProperty("x.tls.truststore-path", "Truststore", null))))
                .containsExactly("TLS");

        assertThat(SpiAnalyzer.inferAuthMethods(ImmutableList.of(
                new ConfigProperty("x.tls.keystore-path", "Client keystore", null),
                new ConfigProperty("x.tls.truststore-path", "Truststore", null))))
                .containsExactly("mTLS");
    }

    private static void writeEntry(ZipOutputStream zipStream, String name, byte[] data)
            throws Exception
    {
        zipStream.putNextEntry(new ZipEntry(name));
        zipStream.write(data);
        zipStream.closeEntry();
    }
}

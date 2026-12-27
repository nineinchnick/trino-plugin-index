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
package pl.net.was.trinoverify.spi;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import io.trino.spi.Plugin;
import pl.net.was.trinoverify.http.ArtifactClient;
import pl.net.was.trinoverify.model.SpiCheckStatus;
import pl.net.was.trinoverify.model.VerificationReport.ConfigProperty;
import pl.net.was.trinoverify.model.VerificationReport.SpiVersionCheck;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.classfile.Annotation;
import java.lang.classfile.AnnotationElement;
import java.lang.classfile.AnnotationValue;
import java.lang.classfile.Attributes;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.CodeElement;
import java.lang.classfile.CodeModel;
import java.lang.classfile.FieldModel;
import java.lang.classfile.MethodModel;
import java.lang.classfile.Opcode;
import java.lang.classfile.attribute.RuntimeVisibleAnnotationsAttribute;
import java.lang.classfile.constantpool.ClassEntry;
import java.lang.classfile.constantpool.ConstantPool;
import java.lang.classfile.constantpool.FieldRefEntry;
import java.lang.classfile.constantpool.InterfaceMethodRefEntry;
import java.lang.classfile.constantpool.MethodRefEntry;
import java.lang.classfile.constantpool.MethodTypeEntry;
import java.lang.classfile.constantpool.NameAndTypeEntry;
import java.lang.classfile.constantpool.PoolEntry;
import java.lang.classfile.constantpool.StringEntry;
import java.lang.classfile.instruction.ConstantInstruction;
import java.lang.classfile.instruction.FieldInstruction;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.reflect.AccessFlag;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.jar.Manifest;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import static com.google.common.collect.ImmutableList.toImmutableList;
import static com.google.common.collect.ImmutableSet.toImmutableSet;
import static java.nio.charset.StandardCharsets.UTF_8;
import static java.util.Objects.requireNonNull;

public final class SpiAnalyzer
{
    private static final String SPI_PREFIX = "io/trino/spi/";
    private static final String PLUGIN_INTERFACE = "io/trino/spi/Plugin";
    private static final String CONNECTOR_FACTORY_INTERFACE = "io/trino/spi/connector/ConnectorFactory";
    private static final String CONNECTOR_METADATA_INTERFACE = "io/trino/spi/connector/ConnectorMetadata";
    private static final String SYSTEM_ACCESS_CONTROL_FACTORY = "io/trino/spi/security/SystemAccessControlFactory";
    private static final String GROUP_PROVIDER_FACTORY = "io/trino/spi/security/GroupProviderFactory";
    private static final String EVENT_LISTENER_FACTORY = "io/trino/spi/eventlistener/EventListenerFactory";

    private static final long MAX_JAR_BYTES = 256L * 1024 * 1024;
    private static final long MAX_CLASS_BYTES = 16L * 1024 * 1024;
    private static final int MAX_ARCHIVE_ENTRIES = 100_000;
    private static final int READ_BUFFER_SIZE = 8192;

    private static final Pattern MULTI_RELEASE_PATTERN = Pattern.compile("^META-INF/versions/(\\d+)/(.+\\.class)$");
    private static final Pattern DESCRIPTOR_CLASS_PATTERN = Pattern.compile("L([^;]+);");
    private static final Pattern COMPILED_SPI_JAR_PATTERN = Pattern.compile("^(?:[a-zA-Z0-9._-]+_)?trino-(?:plugin-toolkit|base-jdbc|spi)-(\\d+(?:\\.\\d+)*)\\.jar$");
    private static final Pattern BASE_JDBC_JAR_PATTERN = Pattern.compile("^(?:[a-zA-Z0-9._-]+_)?trino-base-jdbc-.*\\.jar$");
    private static final Pattern FILESYSTEM_AUTH_JAR_PATTERN = Pattern.compile("^(?:[a-zA-Z0-9._-]+_)?trino-filesystem-(?:s3|gcs|azure)-.*\\.jar$");
    private static final Pattern CONNECTOR_NAME_PATTERN = Pattern.compile("[a-z][a-z0-9_-]{1,30}");
    private static final Pattern CAMEL_CASE_BOUNDARY = Pattern.compile("([a-z0-9])([A-Z])");

    private static final int RUNTIME_JAVA_FEATURE = Runtime.version().feature();

    private static final Set<String> TRACKED_METADATA_HOOKS = ImmutableSet.of(
            "applyFilter",
            "applyProjection",
            "applyLimit",
            "applyTopN",
            "applyAggregation",
            "applyJoin",
            "beginInsert",
            "beginMerge",
            "executeDelete",
            "beginUpdate",
            "createTable",
            "beginCreateTable",
            "createSchema",
            "createView",
            "createMaterializedView",
            "getTableFunctions",
            "applyTableFunction",
            "getTableStatistics",
            "beginStatisticsCollection",
            "finishStatisticsCollection",
            "getStatisticsCollectionMetadata",
            "getSystemTables");

    private static final Set<String> FUNCTION_ANNOTATIONS = ImmutableSet.of(
            "Lio/trino/spi/function/ScalarFunction;",
            "Lio/trino/spi/function/AggregationFunction;",
            "Lio/trino/spi/function/WindowFunction;");

    private final ArtifactClient artifactClient;
    private final Map<String, SpiIndex> spiIndexCache = new HashMap<>();

    public SpiAnalyzer(ArtifactClient artifactClient)
    {
        this.artifactClient = requireNonNull(artifactClient, "artifactClient is null");
    }

    public BundleAnalysis analyzeBundle(Path bundlePath, List<String> trinoVersions)
            throws IOException, InterruptedException
    {
        return analyzeBundle(bundlePath, trinoVersions, null);
    }

    public BundleAnalysis analyzeBundle(Path bundlePath, List<String> trinoVersions, String expectedPluginId)
            throws IOException, InterruptedException
    {
        LoadedBundle loadedBundle = loadBundle(bundlePath, expectedPluginId);
        ImmutableList.Builder<SpiVersionCheck> checks = ImmutableList.builder();
        SpiIndex latestSpiIndex = null;
        for (String version : trinoVersions) {
            Path spiJar = artifactClient.fetchSpiJar(version);
            SpiIndex index = spiIndexCache.computeIfAbsent(version, _ -> indexSpiJarUnchecked(spiJar));
            latestSpiIndex = index;
            checks.add(checkAgainstSpi(loadedBundle, index, version));
        }

        Set<String> primaryJars = selectPrimaryJars(loadedBundle, expectedPluginId);
        Set<String> hookJars = selectHookJars(loadedBundle, primaryJars);
        Set<String> configJars = selectConfigJars(loadedBundle, hookJars);
        Map<String, String> pluginExtensionMethods = discoverPluginExtensionMethods(latestSpiIndex);
        List<String> detectedTypes = detectPluginTypes(loadedBundle, primaryJars, pluginExtensionMethods);
        Optional<String> connectorName = detectConnectorName(loadedBundle, primaryJars);
        List<ConfigProperty> primaryConfigProperties = extractPrimaryConfigProperties(loadedBundle, configJars);
        List<String> hooks = extractImplementedHooks(loadedBundle, hookJars);
        List<String> primaryFunctions = extractPrimaryFunctionNames(loadedBundle, primaryJars);
        List<String> authMethods = inferAuthMethods(primaryConfigProperties);
        List<SpiVersionCheck> checkedVersions = checks.build();
        boolean anyCompatible = checkedVersions.stream().anyMatch(SpiVersionCheck::compatible);

        return new BundleAnalysis(
                anyCompatible,
                detectedTypes,
                connectorName.orElse(null),
                loadedBundle.strictSpiVersionMatch(),
                loadedBundle.maxClassfileMajor(),
                loadedBundle.parseErrors(),
                checkedVersions,
                primaryConfigProperties,
                hooks,
                primaryFunctions,
                authMethods);
    }

    public SpiIndex indexSpiJar(Path jarPath)
            throws IOException
    {
        Map<String, SpiClassEntry> entries = new LinkedHashMap<>();
        readSpiJarEntries(Files.newInputStream(jarPath), entries);
        return new SpiIndex(ImmutableMap.copyOf(entries));
    }

    public SpiVersionCheck checkAgainstSpi(LoadedBundle bundle, SpiIndex spiIndex, String trinoVersion)
    {
        if (!bundle.parseErrors().isEmpty()) {
            return new SpiVersionCheck(trinoVersion, false, SpiCheckStatus.INCONCLUSIVE, ImmutableList.of(), 0);
        }
        if (bundle.classes().isEmpty() || !hasValidPluginEntryPoint(bundle)) {
            return new SpiVersionCheck(trinoVersion, false, SpiCheckStatus.INCONCLUSIVE, ImmutableList.of(), 0);
        }

        int totalReferences = bundle.referencedClasses().size()
                + bundle.referencedMethods().size()
                + bundle.referencedInterfaceMethods().size()
                + bundle.referencedFields().size();
        if (totalReferences == 0) {
            return new SpiVersionCheck(trinoVersion, false, SpiCheckStatus.INCONCLUSIVE, ImmutableList.of(), 0);
        }

        Set<String> missingSymbols = new TreeSet<>();
        for (String referencedClass : bundle.referencedClasses()) {
            if (!spiIndex.hasClass(referencedClass)) {
                missingSymbols.add(referencedClass.replace('/', '.'));
            }
        }
        for (MemberReference reference : bundle.referencedMethods()) {
            if (spiIndex.hasClass(reference.owner())
                    && !spiIndex.hasMethod(reference.owner(), reference.name(), reference.descriptor(), false, reference.expectedStatic())) {
                missingSymbols.add("%s#%s%s".formatted(reference.owner().replace('/', '.'), reference.name(), reference.descriptor()));
            }
        }
        for (MemberReference reference : bundle.referencedInterfaceMethods()) {
            if (spiIndex.hasClass(reference.owner())
                    && !spiIndex.hasMethod(reference.owner(), reference.name(), reference.descriptor(), true, reference.expectedStatic())) {
                missingSymbols.add("%s#%s%s".formatted(reference.owner().replace('/', '.'), reference.name(), reference.descriptor()));
            }
        }
        for (MemberReference reference : bundle.referencedFields()) {
            if (spiIndex.hasClass(reference.owner())
                    && !spiIndex.hasField(reference.owner(), reference.name(), reference.descriptor(), reference.expectedStatic())) {
                missingSymbols.add("%s#%s:%s".formatted(reference.owner().replace('/', '.'), reference.name(), reference.descriptor()));
            }
        }

        if (!missingSymbols.isEmpty()) {
            return new SpiVersionCheck(
                    trinoVersion,
                    false,
                    SpiCheckStatus.INCOMPATIBLE,
                    ImmutableList.copyOf(missingSymbols),
                    totalReferences);
        }
        if (bundle.strictSpiVersionMatch()) {
            if (bundle.compiledSpiVersion() == null) {
                return new SpiVersionCheck(trinoVersion, false, SpiCheckStatus.INCONCLUSIVE, ImmutableList.of(), totalReferences);
            }
            if (!bundle.compiledSpiVersion().equals(trinoVersion)) {
                return new SpiVersionCheck(
                        trinoVersion,
                        false,
                        SpiCheckStatus.STRICT_VERSION_MISMATCH,
                        ImmutableList.of(),
                        totalReferences);
            }
        }
        return new SpiVersionCheck(trinoVersion, true, SpiCheckStatus.COMPATIBLE, ImmutableList.of(), totalReferences);
    }

    public LoadedBundle loadBundle(Path bundlePath)
            throws IOException
    {
        return loadBundle(bundlePath, null);
    }

    public LoadedBundle loadBundle(Path bundlePath, String expectedPluginId)
            throws IOException
    {
        BundleAccumulator accumulator = new BundleAccumulator(bundlePath.getFileName().toString());

        if (Files.isDirectory(bundlePath)) {
            try (Stream<Path> stream = Files.walk(bundlePath)) {
                List<Path> files = stream.filter(Files::isRegularFile)
                        .sorted()
                        .collect(toImmutableList());
                for (Path file : files) {
                    String fileName = file.getFileName().toString();
                    if (fileName.endsWith(".jar")) {
                        accumulator.recordJarName(fileName);
                        readJarStream(Files.newInputStream(file), fileName, accumulator);
                    }
                    else if (fileName.endsWith(".class")) {
                        accumulator.ingestClassBytes(Files.readAllBytes(file), file.toString(), fileName);
                    }
                }
            }
        }
        else if (bundlePath.toString().endsWith(".jar")) {
            String jarName = bundlePath.getFileName().toString();
            accumulator.recordJarName(jarName);
            readJarStream(Files.newInputStream(bundlePath), jarName, accumulator);
        }
        else if (bundlePath.toString().endsWith(".zip")) {
            int entryCount = 0;
            try (ZipInputStream zipStream = new ZipInputStream(Files.newInputStream(bundlePath))) {
                ZipEntry entry;
                while ((entry = zipStream.getNextEntry()) != null) {
                    entryCount++;
                    if (entryCount > MAX_ARCHIVE_ENTRIES) {
                        throw new IOException("Archive exceeds maximum entry count (%d): %s".formatted(MAX_ARCHIVE_ENTRIES, bundlePath));
                    }
                    if (entry.isDirectory()) {
                        continue;
                    }
                    String entryName = entry.getName();
                    if (entryName.endsWith(".jar")) {
                        String jarName = Path.of(entryName).getFileName().toString();
                        accumulator.recordJarName(jarName);
                        byte[] jarBytes = readBoundedBytes(zipStream, MAX_JAR_BYTES, entryName);
                        readJarStream(new ByteArrayInputStream(jarBytes), jarName, accumulator);
                    }
                    else if (entryName.endsWith(".class")) {
                        byte[] classBytes = readBoundedBytes(zipStream, MAX_CLASS_BYTES, entryName);
                        accumulator.ingestClassBytes(classBytes, entryName, bundlePath.getFileName().toString());
                    }
                }
            }
        }

        return accumulator.build();
    }

    public static Map<String, String> discoverPluginExtensionMethods(SpiIndex spiIndex)
    {
        Set<String> methodNames = new TreeSet<>();
        if (spiIndex != null && spiIndex.hasClass(PLUGIN_INTERFACE)) {
            for (SpiMemberEntry member : spiIndex.declaredMethods(PLUGIN_INTERFACE)) {
                int parenIndex = member.signature().indexOf('(');
                if (parenIndex > 0) {
                    String methodName = member.signature().substring(0, parenIndex);
                    if (methodName.startsWith("get") && methodName.length() > 3) {
                        methodNames.add(methodName);
                    }
                }
            }
        }
        if (methodNames.isEmpty()) {
            for (Method method : Plugin.class.getDeclaredMethods()) {
                if (Modifier.isPublic(method.getModifiers()) && method.getName().startsWith("get") && method.getParameterCount() == 0) {
                    methodNames.add(method.getName());
                }
            }
        }
        ImmutableMap.Builder<String, String> mapping = ImmutableMap.builder();
        for (String methodName : methodNames) {
            mapping.put(methodName, normalizePluginTypeSlug(methodName));
        }
        return mapping.buildOrThrow();
    }

    public static String normalizePluginTypeSlug(String getterMethodName)
    {
        String stripped = getterMethodName.startsWith("get") ? getterMethodName.substring(3) : getterMethodName;
        if (stripped.endsWith("AuthenticatorFactories")) {
            return "authenticator";
        }
        if (stripped.equals("ParametricTypes") || stripped.equals("Types")) {
            return "types";
        }
        if (stripped.equals("Functions")) {
            return "functions";
        }
        if (stripped.equals("SystemAccessControlFactories")) {
            return "access-control";
        }
        stripped = stripped.replaceFirst("ConfigurationManagerFactories$", "Manager");
        stripped = stripped.replaceFirst("ManagerFactories$", "Manager");
        stripped = stripped.replaceFirst("Factories$", "");
        stripped = stripped.replaceFirst("Engines$", "Engine");
        stripped = stripped.replaceFirst("Encodings$", "Encoding");
        if (stripped.equals("BlobCacheManager")) {
            return "blob-cache";
        }
        return CAMEL_CASE_BOUNDARY.matcher(stripped).replaceAll("$1-$2").toLowerCase(Locale.ROOT);
    }

    public static List<String> inferAuthMethods(List<ConfigProperty> configProperties)
    {
        Set<String> methods = new LinkedHashSet<>();
        boolean hasTruststore = false;
        boolean hasKeystore = false;
        boolean hasTls = false;

        for (ConfigProperty property : configProperties) {
            String key = property.name().toLowerCase(Locale.ROOT);
            String description = property.description() == null ? "" : property.description().toLowerCase(Locale.ROOT);
            String combined = key + " " + description;

            if (key.contains("kerberos") || key.contains("krb5") || key.contains("keytab") || key.contains("principal")) {
                methods.add("Kerberos");
            }
            if (key.contains("oauth") || combined.contains("oauth2") || combined.contains("oauth 2")) {
                methods.add("OAuth2");
            }
            if (key.contains("jwt")) {
                methods.add("JWT");
            }
            if (key.contains("ldap")) {
                methods.add("LDAP");
            }
            if (key.contains("aws.") || key.contains("iam-role") || key.contains("sts.")) {
                methods.add("AWS Credentials / IAM");
            }
            if (key.contains("gcp") || key.contains("google") || key.contains("credentials-file") || key.contains("credentials-key")) {
                methods.add("Cloud IAM");
            }
            if (key.contains("azure") || key.contains("entra")) {
                methods.add("Azure AD / Entra ID");
            }
            if (key.contains("api-key") || key.contains("apikey") || key.contains("access-token") || key.contains("bearer")) {
                methods.add("Token / API Key");
            }
            if (key.endsWith(".user") || key.endsWith(".username") || key.endsWith(".password")
                    || key.contains("connection-user") || key.contains("connection-password")) {
                methods.add("Username / Password");
            }
            if (key.contains("keystore") || key.contains("client-cert") || key.contains("client-key") || key.contains("mtls")) {
                hasKeystore = true;
            }
            if (key.contains("truststore") || key.contains("ca-cert")) {
                hasTruststore = true;
            }
            if (key.contains("ssl") || key.contains("tls")) {
                hasTls = true;
            }
        }

        if (hasKeystore) {
            methods.add("mTLS");
        }
        else if (hasTls || hasTruststore) {
            methods.add("TLS");
        }
        return ImmutableList.copyOf(methods);
    }

    private SpiIndex indexSpiJarUnchecked(Path spiJar)
    {
        try {
            return indexSpiJar(spiJar);
        }
        catch (IOException exception) {
            throw new IllegalStateException("Failed to index trino-spi JAR %s".formatted(spiJar), exception);
        }
    }

    private static void readSpiJarEntries(InputStream stream, Map<String, SpiClassEntry> target)
            throws IOException
    {
        Map<String, byte[]> baseClasses = new LinkedHashMap<>();
        Map<Integer, Map<String, byte[]>> multiReleaseClasses = new TreeMap<>();
        boolean multiReleaseEnabled = false;
        int entryCount = 0;

        try (ZipInputStream zipStream = new ZipInputStream(stream)) {
            ZipEntry entry;
            while ((entry = zipStream.getNextEntry()) != null) {
                entryCount++;
                if (entryCount > MAX_ARCHIVE_ENTRIES) {
                    throw new IOException("SPI JAR exceeds maximum entry count (%d)".formatted(MAX_ARCHIVE_ENTRIES));
                }
                if (entry.isDirectory()) {
                    continue;
                }
                String entryName = entry.getName();
                if (entryName.equals("META-INF/MANIFEST.MF")) {
                    multiReleaseEnabled = isMultiReleaseManifest(readBoundedBytes(zipStream, MAX_CLASS_BYTES, entryName));
                    continue;
                }
                if (!entryName.endsWith(".class") || entryName.equals("module-info.class")) {
                    continue;
                }
                Matcher multiReleaseMatcher = MULTI_RELEASE_PATTERN.matcher(entryName);
                if (multiReleaseMatcher.matches()) {
                    int releaseVersion = Integer.parseInt(multiReleaseMatcher.group(1));
                    if (releaseVersion <= RUNTIME_JAVA_FEATURE) {
                        multiReleaseClasses.computeIfAbsent(releaseVersion, _ -> new LinkedHashMap<>())
                                .put(multiReleaseMatcher.group(2), readBoundedBytes(zipStream, MAX_CLASS_BYTES, entryName));
                    }
                }
                else if (!entryName.startsWith("META-INF/")) {
                    baseClasses.put(entryName, readBoundedBytes(zipStream, MAX_CLASS_BYTES, entryName));
                }
            }
        }

        if (multiReleaseEnabled) {
            for (Map<String, byte[]> versionedEntries : multiReleaseClasses.values()) {
                baseClasses.putAll(versionedEntries);
            }
        }
        for (byte[] bytes : baseClasses.values()) {
            ClassModel classModel = ClassFile.of().parse(bytes);
            String internalName = classModel.thisClass().asInternalName();
            String superName = classModel.superclass().map(ClassEntry::asInternalName).orElse(null);
            List<String> interfaces = classModel.interfaces().stream()
                    .map(ClassEntry::asInternalName)
                    .collect(toImmutableList());
            boolean isInterface = classModel.flags().has(AccessFlag.INTERFACE);

            ImmutableSet.Builder<SpiMemberEntry> methods = ImmutableSet.builder();
            for (MethodModel methodModel : classModel.methods()) {
                if (methodModel.flags().has(AccessFlag.PUBLIC) || methodModel.flags().has(AccessFlag.PROTECTED)) {
                    methods.add(new SpiMemberEntry(
                            methodModel.methodName().stringValue() + methodModel.methodType().stringValue(),
                            methodModel.flags().has(AccessFlag.STATIC)));
                }
            }
            ImmutableSet.Builder<SpiMemberEntry> fields = ImmutableSet.builder();
            for (FieldModel fieldModel : classModel.fields()) {
                if (fieldModel.flags().has(AccessFlag.PUBLIC) || fieldModel.flags().has(AccessFlag.PROTECTED)) {
                    fields.add(new SpiMemberEntry(
                            fieldModel.fieldName().stringValue() + ":" + fieldModel.fieldType().stringValue(),
                            fieldModel.flags().has(AccessFlag.STATIC)));
                }
            }
            target.put(internalName, new SpiClassEntry(
                    internalName,
                    superName,
                    interfaces,
                    isInterface,
                    methods.build(),
                    fields.build()));
        }
    }

    private static void readJarStream(InputStream stream, String jarName, BundleAccumulator accumulator)
            throws IOException
    {
        Map<String, byte[]> baseClasses = new LinkedHashMap<>();
        Map<Integer, Map<String, byte[]>> multiReleaseClasses = new TreeMap<>();
        boolean multiReleaseEnabled = false;
        int entryCount = 0;

        try (ZipInputStream zipStream = new ZipInputStream(stream)) {
            ZipEntry entry;
            while ((entry = zipStream.getNextEntry()) != null) {
                entryCount++;
                if (entryCount > MAX_ARCHIVE_ENTRIES) {
                    throw new IOException("JAR %s exceeds maximum entry count (%d)".formatted(jarName, MAX_ARCHIVE_ENTRIES));
                }
                if (entry.isDirectory()) {
                    continue;
                }
                String entryName = entry.getName();
                if (entryName.equals("META-INF/MANIFEST.MF")) {
                    multiReleaseEnabled = isMultiReleaseManifest(readBoundedBytes(zipStream, MAX_CLASS_BYTES, entryName));
                    continue;
                }
                if (entryName.equals("META-INF/services/io.trino.spi.Plugin")) {
                    String content = new String(readBoundedBytes(zipStream, MAX_CLASS_BYTES, entryName), UTF_8);
                    for (String line : content.lines().toList()) {
                        String cleaned = line.split("#", 2)[0].trim();
                        if (!cleaned.isBlank()) {
                            accumulator.addServicePlugin(jarName, cleaned.replace('.', '/'));
                        }
                    }
                    continue;
                }
                if (!entryName.endsWith(".class") || entryName.equals("module-info.class")) {
                    continue;
                }
                Matcher multiReleaseMatcher = MULTI_RELEASE_PATTERN.matcher(entryName);
                if (multiReleaseMatcher.matches()) {
                    int releaseVersion = Integer.parseInt(multiReleaseMatcher.group(1));
                    if (releaseVersion <= RUNTIME_JAVA_FEATURE) {
                        multiReleaseClasses.computeIfAbsent(releaseVersion, _ -> new LinkedHashMap<>())
                                .put(multiReleaseMatcher.group(2), readBoundedBytes(zipStream, MAX_CLASS_BYTES, entryName));
                    }
                }
                else if (!entryName.startsWith("META-INF/")) {
                    baseClasses.put(entryName, readBoundedBytes(zipStream, MAX_CLASS_BYTES, entryName));
                }
            }
        }

        if (multiReleaseEnabled) {
            for (Map<String, byte[]> versionedEntries : multiReleaseClasses.values()) {
                baseClasses.putAll(versionedEntries);
            }
        }
        // Ingest each class into lightweight metadata and discard raw bytes immediately
        for (Map.Entry<String, byte[]> entry : baseClasses.entrySet()) {
            accumulator.ingestClassBytes(entry.getValue(), entry.getKey(), jarName);
            entry.setValue(null);
        }
    }

    private static boolean isMultiReleaseManifest(byte[] manifestBytes)
    {
        try {
            Manifest manifest = new Manifest(new ByteArrayInputStream(manifestBytes));
            String value = manifest.getMainAttributes().getValue("Multi-Release");
            return "true".equalsIgnoreCase(value);
        }
        catch (IOException ignored) {
            return false;
        }
    }

    private static byte[] readBoundedBytes(InputStream input, long maxBytes, String entryName)
            throws IOException
    {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[READ_BUFFER_SIZE];
        long total = 0;
        int read;
        while ((read = input.read(buffer)) != -1) {
            total += read;
            if (total > maxBytes) {
                throw new IOException("Archive entry %s exceeds maximum size (%d bytes)".formatted(entryName, maxBytes));
            }
            output.write(buffer, 0, read);
        }
        return output.toByteArray();
    }

    private static boolean hasValidPluginEntryPoint(LoadedBundle bundle)
    {
        if (!bundle.servicePlugins().isEmpty()) {
            for (String registered : bundle.servicePlugins()) {
                if (bundle.classes().containsKey(registered)
                        && inheritsFrom(registered, PLUGIN_INTERFACE, bundle.classes())) {
                    return true;
                }
            }
            return false;
        }
        for (ClassSummary summary : bundle.classes().values()) {
            if (inheritsFrom(summary.internalName(), PLUGIN_INTERFACE, bundle.classes())) {
                return true;
            }
        }
        return false;
    }

    private static Set<String> selectPrimaryJars(LoadedBundle bundle, String expectedPluginId)
    {
        Set<String> allClassJars = bundle.classes().values().stream()
                .map(ClassSummary::sourceJar)
                .collect(toImmutableSet());
        Set<String> allServiceJars = bundle.servicePluginsByJar().keySet();
        String targetSlug = expectedPluginId != null && !expectedPluginId.isBlank()
                ? expectedPluginId.toLowerCase(Locale.ROOT)
                : deriveSlugFromBundleName(bundle.bundleName());

        Set<String> selectedServiceJars = allServiceJars;
        if (targetSlug != null && !targetSlug.isBlank()) {
            Set<String> matchedServiceJars = matchJarsBySlug(allServiceJars, targetSlug);
            if (!matchedServiceJars.isEmpty()) {
                selectedServiceJars = matchedServiceJars;
            }
        }

        // Resolve the actual class-bearing JARs owning registered Plugin implementations
        // (Trino packages META-INF/services in a separate *-services.jar with no classes)
        Set<String> resolved = new LinkedHashSet<>();
        for (String serviceJar : selectedServiceJars) {
            for (String provider : bundle.servicePluginsByJar().getOrDefault(serviceJar, ImmutableSet.of())) {
                ClassSummary summary = bundle.classes().get(provider);
                if (summary != null) {
                    resolved.add(summary.sourceJar());
                }
            }
        }
        if (targetSlug != null && !targetSlug.isBlank()) {
            resolved.addAll(matchJarsBySlug(allClassJars, targetSlug));
        }
        if (!resolved.isEmpty()) {
            return ImmutableSet.copyOf(resolved);
        }
        return allClassJars;
    }

    private static Set<String> selectHookJars(LoadedBundle bundle, Set<String> primaryJars)
    {
        Set<String> result = new LinkedHashSet<>(primaryJars);
        boolean extendsJdbcPlugin = bundle.classes().values().stream()
                .filter(summary -> primaryJars.contains(summary.sourceJar()))
                .anyMatch(summary -> inheritsFrom(summary.internalName(), "io/trino/plugin/jdbc/JdbcPlugin", bundle.classes())
                        || inheritsFrom(summary.internalName(), "io/trino/plugin/jdbc/JdbcClient", bundle.classes()));
        if (extendsJdbcPlugin) {
            for (ClassSummary summary : bundle.classes().values()) {
                if (BASE_JDBC_JAR_PATTERN.matcher(summary.sourceJar()).matches()) {
                    result.add(summary.sourceJar());
                }
            }
        }
        return ImmutableSet.copyOf(result);
    }

    private static Set<String> selectConfigJars(LoadedBundle bundle, Set<String> hookJars)
    {
        Set<String> result = new LinkedHashSet<>(hookJars);
        for (String jarName : bundle.configPropertiesByJar().keySet()) {
            if (FILESYSTEM_AUTH_JAR_PATTERN.matcher(jarName).matches()) {
                result.add(jarName);
            }
        }
        return ImmutableSet.copyOf(result);
    }

    private static Set<String> matchJarsBySlug(Set<String> jarNames, String targetSlug)
    {
        Set<String> matched = new LinkedHashSet<>();
        String normalizedSlug = targetSlug.startsWith("trino-") ? targetSlug : "trino-" + targetSlug;
        for (String jarName : jarNames) {
            String lower = jarName.toLowerCase(Locale.ROOT);
            String withoutGroupPrefix = lower.contains("_") ? lower.substring(lower.indexOf('_') + 1) : lower;
            if (matchesSlugPrefix(lower, normalizedSlug, targetSlug)
                    || matchesSlugPrefix(withoutGroupPrefix, normalizedSlug, targetSlug)) {
                matched.add(jarName);
            }
        }
        return matched;
    }

    private static boolean matchesSlugPrefix(String jarName, String normalizedSlug, String targetSlug)
    {
        return jarName.startsWith(normalizedSlug + "-")
                || jarName.equals(normalizedSlug + ".jar")
                || jarName.startsWith(targetSlug + "-")
                || jarName.equals(targetSlug + ".jar");
    }

    private static String deriveSlugFromBundleName(String bundleName)
    {
        if (bundleName == null || bundleName.isBlank()) {
            return null;
        }
        String lower = bundleName.toLowerCase(Locale.ROOT);
        lower = lower.replaceFirst("\\.(zip|jar)$", "");
        lower = lower.replaceFirst("-[0-9].*$", "");
        return lower.isBlank() ? null : lower;
    }

    private static List<String> detectPluginTypes(
            LoadedBundle bundle,
            Set<String> primaryJars,
            Map<String, String> pluginExtensionMethods)
    {
        Set<String> types = new TreeSet<>();
        Set<String> pluginClasses = new LinkedHashSet<>();

        for (String servicePlugin : bundle.servicePlugins()) {
            ClassSummary summary = bundle.classes().get(servicePlugin);
            if (summary != null && primaryJars.contains(summary.sourceJar())) {
                pluginClasses.add(servicePlugin);
            }
        }
        if (pluginClasses.isEmpty()) {
            for (ClassSummary summary : bundle.classes().values()) {
                if (primaryJars.contains(summary.sourceJar())
                        && inheritsFrom(summary.internalName(), PLUGIN_INTERFACE, bundle.classes())) {
                    pluginClasses.add(summary.internalName());
                }
            }
        }

        for (String pluginClass : pluginClasses) {
            Deque<String> queue = new ArrayDeque<>();
            Set<String> visited = new HashSet<>();
            queue.add(pluginClass);
            while (!queue.isEmpty()) {
                String current = queue.poll();
                if (!visited.add(current)) {
                    continue;
                }
                ClassSummary summary = bundle.classes().get(current);
                if (summary == null) {
                    continue;
                }
                for (String methodName : summary.pluginGetterMethods()) {
                    String mapped = pluginExtensionMethods.get(methodName);
                    if (mapped != null) {
                        types.add(mapped);
                    }
                }
                if (summary.superName() != null) {
                    queue.add(summary.superName());
                }
                queue.addAll(summary.interfaces());
            }
        }

        if (types.isEmpty()) {
            for (ClassSummary summary : bundle.classes().values()) {
                if (!primaryJars.contains(summary.sourceJar())) {
                    continue;
                }
                String internalName = summary.internalName();
                if (inheritsFrom(internalName, CONNECTOR_FACTORY_INTERFACE, bundle.classes())) {
                    types.add("connector");
                }
                if (inheritsFrom(internalName, SYSTEM_ACCESS_CONTROL_FACTORY, bundle.classes())) {
                    types.add("access-control");
                }
                if (inheritsFrom(internalName, GROUP_PROVIDER_FACTORY, bundle.classes())) {
                    types.add("group-provider");
                }
                if (inheritsFrom(internalName, EVENT_LISTENER_FACTORY, bundle.classes())) {
                    types.add("event-listener");
                }
            }
        }

        if (types.isEmpty()) {
            types.add("other");
        }
        return ImmutableList.copyOf(types);
    }

    private static Optional<String> detectConnectorName(LoadedBundle bundle, Set<String> primaryJars)
    {
        Set<String> candidates = new LinkedHashSet<>();
        for (ClassSummary summary : bundle.classes().values()) {
            if (!primaryJars.contains(summary.sourceJar())) {
                continue;
            }
            if (summary.abstractClass() || summary.interfaceType()) {
                continue;
            }
            String internalName = summary.internalName();
            if (!inheritsFrom(internalName, CONNECTOR_FACTORY_INTERFACE, bundle.classes())) {
                continue;
            }
            if (internalName.startsWith("io/trino/plugin/base/") || internalName.startsWith("io/trino/plugin/jdbc/")) {
                continue;
            }
            if (summary.connectorNameCandidate() != null
                    && CONNECTOR_NAME_PATTERN.matcher(summary.connectorNameCandidate()).matches()) {
                candidates.add(summary.connectorNameCandidate());
            }
        }
        if (candidates.size() == 1) {
            return Optional.of(candidates.iterator().next());
        }
        return Optional.empty();
    }

    private static List<ConfigProperty> extractPrimaryConfigProperties(LoadedBundle bundle, Set<String> primaryJars)
    {
        Map<String, ConfigProperty> properties = new TreeMap<>();
        for (String jar : primaryJars) {
            for (ConfigProperty property : bundle.configPropertiesByJar().getOrDefault(jar, ImmutableList.of())) {
                properties.putIfAbsent(property.name(), property);
            }
        }
        return ImmutableList.copyOf(properties.values());
    }

    private static List<String> extractPrimaryFunctionNames(LoadedBundle bundle, Set<String> primaryJars)
    {
        Set<String> names = new TreeSet<>();
        for (String jar : primaryJars) {
            names.addAll(bundle.functionNamesByJar().getOrDefault(jar, ImmutableSet.of()));
        }
        return ImmutableList.copyOf(names);
    }

    private static List<String> extractImplementedHooks(LoadedBundle bundle, Set<String> primaryJars)
    {
        Set<String> hooks = new TreeSet<>();
        for (ClassSummary summary : bundle.classes().values()) {
            if (summary.interfaceType()) {
                continue;
            }
            String internalName = summary.internalName();
            if (internalName.startsWith("io/trino/plugin/base/")) {
                continue;
            }
            if (summary.metadataHooks().contains("dynamicFilter")) {
                hooks.add("dynamicFilter");
            }
            if (!primaryJars.contains(summary.sourceJar())) {
                continue;
            }
            if (!inheritsFrom(internalName, CONNECTOR_METADATA_INTERFACE, bundle.classes())) {
                continue;
            }
            Deque<String> queue = new ArrayDeque<>();
            Set<String> visited = new HashSet<>();
            queue.add(internalName);
            while (!queue.isEmpty()) {
                String current = queue.poll();
                if (!visited.add(current)) {
                    continue;
                }
                ClassSummary currentSummary = bundle.classes().get(current);
                if (currentSummary == null) {
                    continue;
                }
                hooks.addAll(currentSummary.metadataHooks());
                if (currentSummary.superName() != null) {
                    queue.add(currentSummary.superName());
                }
            }
        }
        return ImmutableList.copyOf(hooks);
    }

    private static Optional<String> extractConstantStringReturn(ClassModel classModel, String methodName, String descriptor)
    {
        for (MethodModel methodModel : classModel.methods()) {
            if (!methodModel.methodName().stringValue().equals(methodName)
                    || !methodModel.methodType().stringValue().equals(descriptor)) {
                continue;
            }
            Optional<CodeModel> codeModel = methodModel.code();
            if (codeModel.isEmpty()) {
                continue;
            }
            for (CodeElement codeElement : codeModel.orElseThrow()) {
                if (codeElement instanceof ConstantInstruction.LoadConstantInstruction loadConstant
                        && loadConstant.constantEntry() instanceof StringEntry stringEntry) {
                    return Optional.of(stringEntry.stringValue());
                }
            }
        }
        return Optional.empty();
    }

    private static Optional<String> extractConnectorNameFromConstructor(ClassModel classModel)
    {
        for (MethodModel methodModel : classModel.methods()) {
            if (!methodModel.methodName().stringValue().equals("<init>")) {
                continue;
            }
            Optional<CodeModel> codeModel = methodModel.code();
            if (codeModel.isEmpty()) {
                continue;
            }
            for (CodeElement codeElement : codeModel.orElseThrow()) {
                if (codeElement instanceof ConstantInstruction.LoadConstantInstruction loadConstant
                        && loadConstant.constantEntry() instanceof StringEntry stringEntry) {
                    String value = stringEntry.stringValue();
                    if (CONNECTOR_NAME_PATTERN.matcher(value).matches()) {
                        return Optional.of(value);
                    }
                }
            }
        }
        return Optional.empty();
    }

    private static void extractAnnotatedFunctionNames(
            Optional<RuntimeVisibleAnnotationsAttribute> attribute,
            Set<String> output)
    {
        if (attribute.isEmpty()) {
            return;
        }
        for (Annotation annotation : attribute.orElseThrow().annotations()) {
            if (!FUNCTION_ANNOTATIONS.contains(annotation.className().stringValue())) {
                continue;
            }
            if (annotationBooleanValue(annotation, "hidden").orElse(false)) {
                continue;
            }
            annotationStringValue(annotation, "value")
                    .filter(value -> !value.isBlank() && !value.startsWith("$"))
                    .ifPresent(output::add);
        }
    }

    private static Optional<String> annotationStringValue(Annotation annotation, String key)
    {
        for (AnnotationElement element : annotation.elements()) {
            if (element.name().stringValue().equals(key) && element.value() instanceof AnnotationValue.OfString stringValue) {
                return Optional.of(stringValue.stringValue());
            }
        }
        return Optional.empty();
    }

    private static Optional<Boolean> annotationBooleanValue(Annotation annotation, String key)
    {
        for (AnnotationElement element : annotation.elements()) {
            if (element.name().stringValue().equals(key) && element.value() instanceof AnnotationValue.OfBoolean booleanValue) {
                return Optional.of(booleanValue.booleanValue());
            }
        }
        return Optional.empty();
    }

    private static boolean inheritsFrom(String className, String targetInternalName, Map<String, ClassSummary> classes)
    {
        Deque<String> queue = new ArrayDeque<>();
        Set<String> visited = new HashSet<>();
        queue.add(className);
        while (!queue.isEmpty()) {
            String current = queue.poll();
            if (current.equals(targetInternalName)) {
                return true;
            }
            if (!visited.add(current)) {
                continue;
            }
            ClassSummary summary = classes.get(current);
            if (summary == null) {
                continue;
            }
            if (summary.superName() != null) {
                queue.add(summary.superName());
            }
            queue.addAll(summary.interfaces());
        }
        return false;
    }

    private static boolean isSpiClass(String internalName)
    {
        return internalName != null && internalName.startsWith(SPI_PREFIX);
    }

    private static void extractDescriptorSpiClasses(String descriptor, Set<String> target)
    {
        if (descriptor == null || !descriptor.contains(SPI_PREFIX)) {
            return;
        }
        Matcher matcher = DESCRIPTOR_CLASS_PATTERN.matcher(descriptor);
        while (matcher.find()) {
            String internalClassName = matcher.group(1);
            if (isSpiClass(internalClassName)) {
                target.add(internalClassName);
            }
        }
    }

    private static final class BundleAccumulator
    {
        private final String bundleName;
        private final Map<String, ClassSummary> classes = new LinkedHashMap<>();
        private final Set<String> servicePlugins = new LinkedHashSet<>();
        private final Map<String, Set<String>> servicePluginsByJar = new LinkedHashMap<>();
        private final List<String> parseErrors = new ArrayList<>();
        private final Set<String> referencedClasses = new TreeSet<>();
        private final Set<MemberReference> referencedMethods = new LinkedHashSet<>();
        private final Set<MemberReference> referencedInterfaceMethods = new LinkedHashSet<>();
        private final Set<MemberReference> referencedFields = new LinkedHashSet<>();
        private final Map<String, Map<String, ConfigProperty>> configPropertiesByJar = new LinkedHashMap<>();
        private final Map<String, Set<String>> functionNamesByJar = new LinkedHashMap<>();
        private int maxClassfileMajor;
        private boolean strictSpiVersionMatch;
        private String compiledSpiVersion;

        BundleAccumulator(String bundleName)
        {
            this.bundleName = bundleName;
        }

        void recordJarName(String jarFileName)
        {
            if (compiledSpiVersion != null) {
                return;
            }
            Matcher matcher = COMPILED_SPI_JAR_PATTERN.matcher(jarFileName);
            if (matcher.matches()) {
                compiledSpiVersion = matcher.group(1);
            }
        }

        void addServicePlugin(String jarName, String internalName)
        {
            servicePlugins.add(internalName);
            servicePluginsByJar.computeIfAbsent(jarName, _ -> new LinkedHashSet<>()).add(internalName);
        }

        void ingestClassBytes(byte[] bytes, String sourceName, String sourceJar)
        {
            ClassModel classModel;
            try {
                classModel = ClassFile.of().parse(bytes);
            }
            catch (RuntimeException exception) {
                parseErrors.add("%s: %s".formatted(sourceName, exception.getMessage()));
                return;
            }

            String internalName = classModel.thisClass().asInternalName();
            String superName = classModel.superclass().map(ClassEntry::asInternalName).orElse(null);
            List<String> interfaces = classModel.interfaces().stream()
                    .map(ClassEntry::asInternalName)
                    .collect(toImmutableList());
            boolean isAbstract = classModel.flags().has(AccessFlag.ABSTRACT);
            boolean isInterface = classModel.flags().has(AccessFlag.INTERFACE);

            maxClassfileMajor = Math.max(maxClassfileMajor, classModel.majorVersion());

            if (isSpiClass(superName)) {
                referencedClasses.add(superName);
            }
            for (String iface : interfaces) {
                if (isSpiClass(iface)) {
                    referencedClasses.add(iface);
                }
            }
            for (FieldModel fieldModel : classModel.fields()) {
                extractDescriptorSpiClasses(fieldModel.fieldType().stringValue(), referencedClasses);
            }

            boolean scanConfig = !internalName.startsWith("io/airlift/") && !internalName.startsWith("com/google/");
            Set<String> jarFunctions = functionNamesByJar.computeIfAbsent(sourceJar, _ -> new TreeSet<>());
            extractAnnotatedFunctionNames(classModel.findAttribute(Attributes.runtimeVisibleAnnotations()), jarFunctions);

            ImmutableSet.Builder<String> pluginGetters = ImmutableSet.builder();
            ImmutableSet.Builder<String> metadataHooks = ImmutableSet.builder();

            for (MethodModel methodModel : classModel.methods()) {
                String methodName = methodModel.methodName().stringValue();
                extractDescriptorSpiClasses(methodModel.methodType().stringValue(), referencedClasses);

                if (methodName.startsWith("get") && methodModel.methodType().stringValue().startsWith("()")) {
                    pluginGetters.add(methodName);
                }
                if (!methodModel.flags().has(AccessFlag.ABSTRACT) && TRACKED_METADATA_HOOKS.contains(methodName)) {
                    metadataHooks.add(methodName);
                }
                if (!methodModel.flags().has(AccessFlag.ABSTRACT)
                        && methodName.equals("getTableHandle")
                        && methodModel.methodType().stringValue().contains("Lio/trino/spi/connector/ConnectorTableVersion;")) {
                    metadataHooks.add("timeTravel");
                }

                Optional<RuntimeVisibleAnnotationsAttribute> annotations = methodModel.findAttribute(Attributes.runtimeVisibleAnnotations());
                extractAnnotatedFunctionNames(annotations, jarFunctions);
                if (scanConfig && annotations.isPresent()) {
                    extractConfigProperty(sourceJar, annotations.orElseThrow());
                }

                methodModel.code().ifPresent(codeModel -> scanBytecodeInstructions(codeModel, metadataHooks));
            }

            String connectorNameCandidate = null;
            if (!isAbstract && !isInterface
                    && !internalName.startsWith("io/trino/plugin/base/")
                    && !internalName.startsWith("io/trino/plugin/jdbc/")
                    && (interfaces.contains(CONNECTOR_FACTORY_INTERFACE) || internalName.endsWith("ConnectorFactory"))) {
                connectorNameCandidate = extractConstantStringReturn(classModel, "getName", "()Ljava/lang/String;")
                        .or(() -> extractConnectorNameFromConstructor(classModel))
                        .orElse(null);
            }

            scanConstantPool(classModel.constantPool());

            classes.put(internalName, new ClassSummary(
                    internalName,
                    sourceJar,
                    superName,
                    interfaces,
                    isAbstract,
                    isInterface,
                    pluginGetters.build(),
                    metadataHooks.build(),
                    connectorNameCandidate));
        }

        LoadedBundle build()
        {
            ImmutableMap.Builder<String, Set<String>> immutableServicesByJar = ImmutableMap.builder();
            servicePluginsByJar.forEach((jar, providers) -> immutableServicesByJar.put(jar, ImmutableSet.copyOf(providers)));

            ImmutableMap.Builder<String, List<ConfigProperty>> immutableConfigsByJar = ImmutableMap.builder();
            configPropertiesByJar.forEach((jar, props) -> immutableConfigsByJar.put(jar, ImmutableList.copyOf(props.values())));

            ImmutableMap.Builder<String, Set<String>> immutableFunctionsByJar = ImmutableMap.builder();
            functionNamesByJar.forEach((jar, fns) -> {
                if (!fns.isEmpty()) {
                    immutableFunctionsByJar.put(jar, ImmutableSet.copyOf(fns));
                }
            });

            return new LoadedBundle(
                    bundleName,
                    ImmutableMap.copyOf(classes),
                    ImmutableSet.copyOf(servicePlugins),
                    immutableServicesByJar.buildOrThrow(),
                    ImmutableList.copyOf(parseErrors),
                    maxClassfileMajor,
                    strictSpiVersionMatch,
                    compiledSpiVersion,
                    ImmutableSet.copyOf(referencedClasses),
                    ImmutableSet.copyOf(referencedMethods),
                    ImmutableSet.copyOf(referencedInterfaceMethods),
                    ImmutableSet.copyOf(referencedFields),
                    immutableConfigsByJar.buildOrThrow(),
                    immutableFunctionsByJar.buildOrThrow());
        }

        private void extractConfigProperty(String sourceJar, RuntimeVisibleAnnotationsAttribute attribute)
        {
            String configName = null;
            String description = null;
            boolean sensitive = false;
            for (Annotation annotation : attribute.annotations()) {
                String annotationType = annotation.className().stringValue();
                if (annotationType.equals("Lio/airlift/configuration/Config;")) {
                    configName = annotationStringValue(annotation, "value").orElse(null);
                }
                else if (annotationType.equals("Lio/airlift/configuration/ConfigDescription;")) {
                    description = annotationStringValue(annotation, "value").orElse(null);
                }
                else if (annotationType.equals("Lio/airlift/configuration/ConfigSecuritySensitive;")) {
                    sensitive = true;
                }
            }
            if (configName != null && !configName.isBlank()) {
                configPropertiesByJar
                        .computeIfAbsent(sourceJar, _ -> new TreeMap<>())
                        .putIfAbsent(configName, new ConfigProperty(configName, description, sensitive ? Boolean.TRUE : null));
            }
        }

        private void scanBytecodeInstructions(CodeModel codeModel, ImmutableSet.Builder<String> metadataHooks)
        {
            for (CodeElement element : codeModel) {
                if (element instanceof InvokeInstruction invoke) {
                    String owner = invoke.owner().asInternalName();
                    if (!isSpiClass(owner)) {
                        continue;
                    }
                    String name = invoke.name().stringValue();
                    String descriptor = invoke.type().stringValue();
                    boolean isStatic = invoke.opcode() == Opcode.INVOKESTATIC;
                    referencedClasses.add(owner);
                    if ((owner.equals("io/trino/spi/connector/DynamicFilter")
                            && (name.equals("getCurrentPredicate") || name.equals("isBlocked") || name.equals("isAwaitable")))
                            || (owner.equals("io/trino/spi/connector/DynamicFilterSnapshot")
                            && (name.equals("currentPredicate") || name.equals("isComplete")))) {
                        metadataHooks.add("dynamicFilter");
                    }
                    if (invoke.isInterface()) {
                        referencedInterfaceMethods.add(new MemberReference(owner, name, descriptor, isStatic));
                    }
                    else {
                        referencedMethods.add(new MemberReference(owner, name, descriptor, isStatic));
                    }
                }
                else if (element instanceof FieldInstruction fieldInstruction) {
                    String owner = fieldInstruction.owner().asInternalName();
                    if (!isSpiClass(owner)) {
                        continue;
                    }
                    boolean isStatic = fieldInstruction.opcode() == Opcode.GETSTATIC || fieldInstruction.opcode() == Opcode.PUTSTATIC;
                    referencedClasses.add(owner);
                    referencedFields.add(new MemberReference(
                            owner,
                            fieldInstruction.name().stringValue(),
                            fieldInstruction.type().stringValue(),
                            isStatic));
                }
            }
        }

        private void scanConstantPool(ConstantPool constantPool)
        {
            for (int index = 1; index < constantPool.size(); index++) {
                PoolEntry poolEntry;
                try {
                    poolEntry = constantPool.entryByIndex(index);
                }
                catch (RuntimeException ignored) {
                    continue;
                }
                if (poolEntry instanceof ClassEntry classEntry) {
                    String internalName = classEntry.asInternalName();
                    if (internalName.startsWith("[")) {
                        extractDescriptorSpiClasses(internalName, referencedClasses);
                    }
                    else if (isSpiClass(internalName)) {
                        referencedClasses.add(internalName);
                    }
                }
                else if (poolEntry instanceof MethodRefEntry methodRefEntry) {
                    String owner = methodRefEntry.owner().asInternalName();
                    String name = methodRefEntry.name().stringValue();
                    String descriptor = methodRefEntry.type().stringValue();
                    extractDescriptorSpiClasses(descriptor, referencedClasses);
                    if (owner.equals("io/trino/plugin/base/Versions") && name.equals("checkStrictSpiVersionMatch")) {
                        strictSpiVersionMatch = true;
                    }
                    if (isSpiClass(owner)) {
                        referencedClasses.add(owner);
                        // Also retain constant-pool-only refs (e.g. method handles) without asserting staticness if not observed in bytecode
                        boolean alreadyCaptured = referencedMethods.contains(new MemberReference(owner, name, descriptor, true))
                                || referencedMethods.contains(new MemberReference(owner, name, descriptor, false));
                        if (!alreadyCaptured) {
                            referencedMethods.add(new MemberReference(owner, name, descriptor, null));
                        }
                    }
                }
                else if (poolEntry instanceof InterfaceMethodRefEntry interfaceMethodRefEntry) {
                    String owner = interfaceMethodRefEntry.owner().asInternalName();
                    String name = interfaceMethodRefEntry.name().stringValue();
                    String descriptor = interfaceMethodRefEntry.type().stringValue();
                    extractDescriptorSpiClasses(descriptor, referencedClasses);
                    if (isSpiClass(owner)) {
                        referencedClasses.add(owner);
                        boolean alreadyCaptured = referencedInterfaceMethods.contains(new MemberReference(owner, name, descriptor, true))
                                || referencedInterfaceMethods.contains(new MemberReference(owner, name, descriptor, false));
                        if (!alreadyCaptured) {
                            referencedInterfaceMethods.add(new MemberReference(owner, name, descriptor, null));
                        }
                    }
                }
                else if (poolEntry instanceof FieldRefEntry fieldRefEntry) {
                    String owner = fieldRefEntry.owner().asInternalName();
                    String name = fieldRefEntry.name().stringValue();
                    String descriptor = fieldRefEntry.type().stringValue();
                    extractDescriptorSpiClasses(descriptor, referencedClasses);
                    if (isSpiClass(owner)) {
                        referencedClasses.add(owner);
                        boolean alreadyCaptured = referencedFields.contains(new MemberReference(owner, name, descriptor, true))
                                || referencedFields.contains(new MemberReference(owner, name, descriptor, false));
                        if (!alreadyCaptured) {
                            referencedFields.add(new MemberReference(owner, name, descriptor, null));
                        }
                    }
                }
                else if (poolEntry instanceof MethodTypeEntry methodTypeEntry) {
                    extractDescriptorSpiClasses(methodTypeEntry.descriptor().stringValue(), referencedClasses);
                }
                else if (poolEntry instanceof NameAndTypeEntry nameAndTypeEntry) {
                    extractDescriptorSpiClasses(nameAndTypeEntry.type().stringValue(), referencedClasses);
                }
            }
        }
    }

    public record MemberReference(String owner, String name, String descriptor, Boolean expectedStatic) {}

    public record SpiMemberEntry(String signature, boolean staticMember) {}

    public record ClassSummary(
            String internalName,
            String sourceJar,
            String superName,
            List<String> interfaces,
            boolean abstractClass,
            boolean interfaceType,
            Set<String> pluginGetterMethods,
            Set<String> metadataHooks,
            String connectorNameCandidate)
    {
        public ClassSummary
        {
            requireNonNull(internalName, "internalName is null");
            requireNonNull(sourceJar, "sourceJar is null");
            interfaces = ImmutableList.copyOf(interfaces);
            pluginGetterMethods = ImmutableSet.copyOf(pluginGetterMethods);
            metadataHooks = ImmutableSet.copyOf(metadataHooks);
        }
    }

    public record BundleAnalysis(
            boolean compatible,
            List<String> detectedPluginTypes,
            String connectorName,
            boolean strictSpiVersionMatch,
            int maxClassfileMajor,
            List<String> parseErrors,
            List<SpiVersionCheck> checkedVersions,
            List<ConfigProperty> configProperties,
            List<String> implementedHooks,
            List<String> functionNames,
            List<String> authMethods)
    {
        public BundleAnalysis
        {
            detectedPluginTypes = ImmutableList.copyOf(detectedPluginTypes);
            parseErrors = ImmutableList.copyOf(parseErrors);
            checkedVersions = ImmutableList.copyOf(checkedVersions);
            configProperties = ImmutableList.copyOf(configProperties);
            implementedHooks = ImmutableList.copyOf(implementedHooks);
            functionNames = ImmutableList.copyOf(functionNames);
            authMethods = ImmutableList.copyOf(authMethods);
        }
    }

    public record LoadedBundle(
            String bundleName,
            Map<String, ClassSummary> classes,
            Set<String> servicePlugins,
            Map<String, Set<String>> servicePluginsByJar,
            List<String> parseErrors,
            int maxClassfileMajor,
            boolean strictSpiVersionMatch,
            String compiledSpiVersion,
            Set<String> referencedClasses,
            Set<MemberReference> referencedMethods,
            Set<MemberReference> referencedInterfaceMethods,
            Set<MemberReference> referencedFields,
            Map<String, List<ConfigProperty>> configPropertiesByJar,
            Map<String, Set<String>> functionNamesByJar)
    {
        public LoadedBundle
        {
            classes = ImmutableMap.copyOf(classes);
            servicePlugins = ImmutableSet.copyOf(servicePlugins);
            servicePluginsByJar = ImmutableMap.copyOf(servicePluginsByJar);
            parseErrors = ImmutableList.copyOf(parseErrors);
            referencedClasses = ImmutableSet.copyOf(referencedClasses);
            referencedMethods = ImmutableSet.copyOf(referencedMethods);
            referencedInterfaceMethods = ImmutableSet.copyOf(referencedInterfaceMethods);
            referencedFields = ImmutableSet.copyOf(referencedFields);
            configPropertiesByJar = ImmutableMap.copyOf(configPropertiesByJar);
            functionNamesByJar = ImmutableMap.copyOf(functionNamesByJar);
        }
    }

    public record SpiClassEntry(
            String name,
            String superName,
            List<String> interfaces,
            boolean interfaceType,
            Set<SpiMemberEntry> methods,
            Set<SpiMemberEntry> fields)
    {
        public SpiClassEntry
        {
            requireNonNull(name, "name is null");
            interfaces = ImmutableList.copyOf(interfaces);
            methods = ImmutableSet.copyOf(methods);
            fields = ImmutableSet.copyOf(fields);
        }
    }

    public static final class SpiIndex
    {
        private final Map<String, SpiClassEntry> classes;

        public SpiIndex(Map<String, SpiClassEntry> classes)
        {
            this.classes = ImmutableMap.copyOf(requireNonNull(classes, "classes is null"));
        }

        public boolean hasClass(String internalName)
        {
            return classes.containsKey(internalName);
        }

        public Set<SpiMemberEntry> declaredMethods(String internalName)
        {
            SpiClassEntry entry = classes.get(internalName);
            if (entry == null) {
                return ImmutableSet.of();
            }
            return entry.methods();
        }

        public boolean hasMethod(String owner, String name, String descriptor, boolean interfaceCall, Boolean expectedStatic)
        {
            SpiClassEntry ownerEntry = classes.get(owner);
            if (ownerEntry == null) {
                return false;
            }
            if (interfaceCall != ownerEntry.interfaceType()) {
                return false;
            }
            String signature = name + descriptor;
            if (name.equals("<init>")) {
                return matchesMember(ownerEntry.methods(), signature, Boolean.FALSE);
            }
            Deque<String> queue = new ArrayDeque<>();
            Set<String> visited = new HashSet<>();
            queue.add(owner);
            while (!queue.isEmpty()) {
                String current = queue.poll();
                if (!visited.add(current)) {
                    continue;
                }
                SpiClassEntry entry = classes.get(current);
                if (entry == null) {
                    if (jdkHasMethod(current, name, descriptor, expectedStatic)) {
                        return true;
                    }
                    continue;
                }
                if (matchesMember(entry.methods(), signature, expectedStatic)) {
                    return true;
                }
                if (entry.superName() != null) {
                    queue.add(entry.superName());
                }
                else if (entry.interfaceType()) {
                    queue.add("java/lang/Object");
                }
                queue.addAll(entry.interfaces());
            }
            return false;
        }

        public boolean hasField(String owner, String name, String descriptor, Boolean expectedStatic)
        {
            String signature = "%s:%s".formatted(name, descriptor);
            Deque<String> queue = new ArrayDeque<>();
            Set<String> visited = new HashSet<>();
            queue.add(owner);
            while (!queue.isEmpty()) {
                String current = queue.poll();
                if (!visited.add(current)) {
                    continue;
                }
                SpiClassEntry entry = classes.get(current);
                if (entry == null) {
                    if (jdkHasField(current, name, descriptor, expectedStatic)) {
                        return true;
                    }
                    continue;
                }
                if (matchesMember(entry.fields(), signature, expectedStatic)) {
                    return true;
                }
                if (entry.superName() != null) {
                    queue.add(entry.superName());
                }
                queue.addAll(entry.interfaces());
            }
            return false;
        }

        private static boolean matchesMember(Set<SpiMemberEntry> members, String signature, Boolean expectedStatic)
        {
            for (SpiMemberEntry member : members) {
                if (!member.signature().equals(signature)) {
                    continue;
                }
                if (expectedStatic == null || member.staticMember() == expectedStatic) {
                    return true;
                }
            }
            return false;
        }

        private static boolean jdkHasMethod(String internalName, String name, String descriptor, Boolean expectedStatic)
        {
            Class<?> loadedClass = loadJdkClass(internalName);
            if (loadedClass == null) {
                return false;
            }
            for (Method method : loadedClass.getMethods()) {
                if (method.getName().equals(name)
                        && methodDescriptor(method).equals(descriptor)
                        && (expectedStatic == null || Modifier.isStatic(method.getModifiers()) == expectedStatic)) {
                    return true;
                }
            }
            for (Class<?> current = loadedClass; current != null; current = current.getSuperclass()) {
                for (Method method : current.getDeclaredMethods()) {
                    int modifiers = method.getModifiers();
                    if ((Modifier.isPublic(modifiers) || Modifier.isProtected(modifiers))
                            && method.getName().equals(name)
                            && methodDescriptor(method).equals(descriptor)
                            && (expectedStatic == null || Modifier.isStatic(modifiers) == expectedStatic)) {
                        return true;
                    }
                }
            }
            return false;
        }

        private static boolean jdkHasField(String internalName, String name, String descriptor, Boolean expectedStatic)
        {
            Class<?> loadedClass = loadJdkClass(internalName);
            if (loadedClass == null) {
                return false;
            }
            for (Field field : loadedClass.getFields()) {
                if (field.getName().equals(name)
                        && field.getType().descriptorString().equals(descriptor)
                        && (expectedStatic == null || Modifier.isStatic(field.getModifiers()) == expectedStatic)) {
                    return true;
                }
            }
            return false;
        }

        private static Class<?> loadJdkClass(String internalName)
        {
            if (internalName == null || internalName.startsWith(SPI_PREFIX)) {
                return null;
            }
            try {
                return Class.forName(internalName.replace('/', '.'), false, ClassLoader.getPlatformClassLoader());
            }
            catch (ClassNotFoundException | LinkageError ignored) {
                return null;
            }
        }

        private static String methodDescriptor(Method method)
        {
            StringBuilder builder = new StringBuilder("(");
            for (Class<?> parameterType : method.getParameterTypes()) {
                builder.append(parameterType.descriptorString());
            }
            sbAppendReturnType(builder, method.getReturnType());
            return builder.toString();
        }

        private static void sbAppendReturnType(StringBuilder builder, Class<?> returnType)
        {
            builder.append(')').append(returnType.descriptorString());
        }
    }
}

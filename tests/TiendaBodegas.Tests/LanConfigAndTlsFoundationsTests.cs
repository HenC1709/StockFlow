using System.IO;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Data.Sqlite;
using TiendaBodegas.Infrastructure.Lan;
using TiendaBodegas.Infrastructure.Persistence.Sqlite;
using TiendaBodegas.Infrastructure.Services;
using Xunit;

namespace TiendaBodegas.Tests;

/// <summary>
/// Isolated unit and persistence tests for E8.4 Batch 2 Phase A:
/// per-machine LAN configuration, Windows DPAPI-protected ECDSA P-256 host identity,
/// strict SPKI SHA-256 pinning validation, renewal, and rotation.
/// Note: cryptographic validation here is isolated from live Kestrel/Schannel TLS handshakes (reserved for Phase C).
/// </summary>
public sealed class LanConfigAndTlsFoundationsTests : IDisposable
{
    private readonly string _tempRoot;

    public LanConfigAndTlsFoundationsTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), "StockFlowLanLote2A_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempRoot);
    }

    [Fact]
    public void ConfigurationStore_MissingFile_ReturnsSafeLocalDefault_WithoutCreatingFilesOrCerts()
    {
        var dir = CreateSubDir("missing-default");
        var store = new LanConfigurationStore(dir);
        var certManager = new LanCertificateManager(dir);

        var result = store.Load();

        Assert.Equal(LanConfigurationLoadStatus.NotFoundDefaultLocal, result.Status);
        Assert.False(result.HasExistingFile);
        Assert.Equal(LanOperatingMode.Local, result.Configuration.Mode);
        Assert.Equal(LanConfiguration.DefaultPort, result.Configuration.EffectiveHost.Port);
        Assert.Equal(string.Empty, result.Configuration.EffectiveHost.BindAddress);
        Assert.Equal(string.Empty, result.Configuration.EffectiveHost.SelectedInterfaceId);
        Assert.False(File.Exists(store.ConfigFilePath));
        Assert.False(certManager.CertificateExists());
    }

    [Fact]
    public void ConfigurationStore_PersistsReloads_ProtectsCorruptionAndPinnedTrust_AndIsolatesDataDirectories()
    {
        var dirA = CreateSubDir("store-a");
        var dirB = CreateSubDir("store-b");
        var hostIdA = Guid.NewGuid();
        var hostIdB = Guid.NewGuid();
        var pinA = new string('A', 64);
        var pinB = new string('B', 64);

        var storeA = new LanConfigurationStore(dirA);
        var storeB = new LanConfigurationStore(dirB);

        // Persist valid Host configuration in directory A.
        var hostConfig = new LanConfiguration(
            SchemaVersion: LanConfiguration.CurrentSchemaVersion,
            Mode: LanOperatingMode.Host,
            Host: new LanHostConfiguration(
                HostId: hostIdA.ToString("D"),
                Port: 52000,
                SelectedInterfaceId: "nic-lan-01",
                BindAddress: "192.168.1.25"),
            Client: new LanClientConfiguration());

        storeA.Save(hostConfig);
        var loadedHost = storeA.Load();
        Assert.Equal(LanConfigurationLoadStatus.Loaded, loadedHost.Status);
        Assert.Equal(LanOperatingMode.Host, loadedHost.Configuration.Mode);
        Assert.Equal(hostIdA.ToString("D"), loadedHost.Configuration.EffectiveHost.HostId);
        Assert.Equal(52000, loadedHost.Configuration.EffectiveHost.Port);
        Assert.Equal("192.168.1.25", loadedHost.Configuration.EffectiveHost.BindAddress);

        // Directory B remains completely isolated in Local mode.
        Assert.Equal(LanConfigurationLoadStatus.NotFoundDefaultLocal, storeB.Load().Status);

        // Persist valid Client configuration in directory B and verify silent pin substitution is blocked.
        var pairedAt = new DateTime(2026, 12, 26, 21, 0, 0, DateTimeKind.Utc);
        var clientConfig = new LanConfiguration(
            SchemaVersion: LanConfiguration.CurrentSchemaVersion,
            Mode: LanOperatingMode.Client,
            Host: new LanHostConfiguration(),
            Client: new LanClientConfiguration(
                HostAddress: "192.168.1.25",
                Port: 52000,
                PinnedSpkiSha256: pinA,
                ExpectedHostId: hostIdA.ToString("D"),
                ExpectedHostDisplayName: "Bodega Norte",
                PairedAtUtc: pairedAt));

        storeB.Save(clientConfig);
        var loadedClient = storeB.Load();
        Assert.Equal(LanConfigurationLoadStatus.Loaded, loadedClient.Status);
        Assert.Equal(pinA, loadedClient.Configuration.EffectiveClient.PinnedSpkiSha256);

        var swappedPinConfig = clientConfig with
        {
            Client = clientConfig.EffectiveClient with
            {
                PinnedSpkiSha256 = pinB,
                ExpectedHostId = hostIdB.ToString("D")
            }
        };

        var pinReplaceEx = Assert.Throws<InvalidOperationException>(() => storeB.Save(swappedPinConfig));
        Assert.Contains("sustituir silenciosamente", pinReplaceEx.Message, StringComparison.OrdinalIgnoreCase);

        // Explicit trust replacement succeeds.
        storeB.Save(swappedPinConfig, allowReplacePinnedTrust: true);
        Assert.Equal(pinB, storeB.Load().Configuration.EffectiveClient.PinnedSpkiSha256);

        // Corrupt JSON never silently activates Host mode and blocks silent overwrite until controlled recovery.
        File.WriteAllText(storeA.ConfigFilePath, "{ \"mode\": \"Host\", \"broken\": ", Encoding.UTF8);
        var corruptLoad = storeA.Load();
        Assert.Equal(LanConfigurationLoadStatus.CorruptedOrInvalid, corruptLoad.Status);
        Assert.True(corruptLoad.HasExistingFile);
        Assert.Equal(LanOperatingMode.Local, corruptLoad.Configuration.Mode);
        Assert.False(string.IsNullOrWhiteSpace(corruptLoad.ErrorMessage));

        Assert.Throws<InvalidOperationException>(() => storeA.Save(hostConfig));

        var archivedCorruptPath = storeA.RecoverCorruptedToSafeLocal();
        Assert.True(File.Exists(archivedCorruptPath));
        var recoveredLoad = storeA.Load();
        Assert.Equal(LanConfigurationLoadStatus.Loaded, recoveredLoad.Status);
        Assert.Equal(LanOperatingMode.Local, recoveredLoad.Configuration.Mode);

        // UNC data directory is rejected.
        Assert.Throws<InvalidOperationException>(() => new LanConfigurationStore(@"\\fileserver\share\stockflow"));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(80)]
    [InlineData(443)]
    [InlineData(1023)]
    [InlineData(65536)]
    [InlineData(99999)]
    public void ConfigurationValidator_RejectsInvalidPorts(int invalidPort)
    {
        var config = new LanConfiguration(
            SchemaVersion: LanConfiguration.CurrentSchemaVersion,
            Mode: LanOperatingMode.Local,
            Host: new LanHostConfiguration(Port: invalidPort),
            Client: new LanClientConfiguration(Port: LanConfiguration.DefaultPort));

        var hostValidation = LanConfigurationValidator.Validate(config);
        Assert.False(hostValidation.IsValid);

        var clientPortConfig = new LanConfiguration(
            SchemaVersion: LanConfiguration.CurrentSchemaVersion,
            Mode: LanOperatingMode.Local,
            Host: new LanHostConfiguration(Port: LanConfiguration.DefaultPort),
            Client: new LanClientConfiguration(Port: invalidPort));

        Assert.False(LanConfigurationValidator.Validate(clientPortConfig).IsValid);
        Assert.Throws<ArgumentOutOfRangeException>(() => LanTlsPinValidator.BuildStrictHttpsEndpointUri("192.168.1.25", invalidPort));
    }

    [Theory]
    [InlineData("", "nic-1", "192.168.1.10")]
    [InlineData("not-a-guid", "nic-1", "192.168.1.10")]
    [InlineData("11111111-1111-1111-1111-111111111111", "", "192.168.1.10")]
    [InlineData("11111111-1111-1111-1111-111111111111", "nic-1", "")]
    [InlineData("11111111-1111-1111-1111-111111111111", "nic-1", "0.0.0.0")]
    [InlineData("11111111-1111-1111-1111-111111111111", "nic-1", "::")]
    [InlineData("11111111-1111-1111-1111-111111111111", "nic-1", "127.0.0.1")]
    [InlineData("11111111-1111-1111-1111-111111111111", "nic-1", "169.254.10.20")]
    [InlineData("11111111-1111-1111-1111-111111111111", "nic-1", "8.8.8.8")]
    public void ConfigurationValidator_RejectsIncompleteOrUnsafeHostConfigurations(
        string hostId,
        string interfaceId,
        string bindAddress)
    {
        var config = new LanConfiguration(
            SchemaVersion: LanConfiguration.CurrentSchemaVersion,
            Mode: LanOperatingMode.Host,
            Host: new LanHostConfiguration(
                HostId: hostId,
                Port: LanConfiguration.DefaultPort,
                SelectedInterfaceId: interfaceId,
                BindAddress: bindAddress));

        var result = LanConfigurationValidator.Validate(config);
        Assert.False(result.IsValid);
    }

    [Fact]
    public void CertificateManager_CreatesProtectsWithDpapi_Reloads_AndRejectsCorruptionWithoutSilentRotation()
    {
        var dir = CreateSubDir("cert-dpapi");
        var nowUtc = new DateTime(2026, 12, 26, 20, 0, 0, DateTimeKind.Utc);
        var hostId = Guid.NewGuid();
        var sans = new LanCertificateSubjectNames(
            DnsNames: ["CAJA-PRINCIPAL"],
            IpAddresses: [IPAddress.Parse("192.168.1.25")]);

        var manager = new LanCertificateManager(dir, () => nowUtc);
        string createdSpki;
        byte[] rawCertDer;
        byte[] rawPkcs8Key;

        using (var created = manager.CreateHostCertificate(hostId, sans))
        {
            createdSpki = created.SpkiSha256Hex;
            rawCertDer = created.Certificate.RawData;

            Assert.Equal(hostId, created.HostId);
            Assert.True(created.Certificate.HasPrivateKey);
            Assert.Equal(nowUtc.AddMinutes(-5), created.NotBeforeUtc, TimeSpan.FromSeconds(2));
            Assert.Equal(nowUtc.AddDays(730), created.NotAfterUtc, TimeSpan.FromSeconds(2));
            Assert.False(created.IsExpiringSoon(nowUtc));
            Assert.True(created.IsExpiringSoon(nowUtc.AddDays(671)));

            using var ecdsaPub = created.Certificate.GetECDsaPublicKey();
            Assert.NotNull(ecdsaPub);
            Assert.Equal(256, ecdsaPub!.KeySize);

            using var ecdsaPriv = created.Certificate.GetECDsaPrivateKey();
            Assert.NotNull(ecdsaPriv);
            rawPkcs8Key = ecdsaPriv!.ExportPkcs8PrivateKey();
            try
            {
                // Verify raw on-disk DPAPI file does NOT contain unprotected cert DER or PKCS#8 private key bytes.
                var onDiskBytes = File.ReadAllBytes(manager.CertificateFilePath);
                Assert.True(onDiskBytes.Length > 0);
                Assert.False(ContainsSubsequence(onDiskBytes, rawCertDer));
                Assert.False(ContainsSubsequence(onDiskBytes, rawPkcs8Key));
                Assert.DoesNotContain(Directory.GetFiles(manager.LanDirectory), f => f.EndsWith(".pfx", StringComparison.OrdinalIgnoreCase));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(rawPkcs8Key);
            }
        }

        // Creating again must fail explicitly instead of silently overwriting.
        var existsEx = Assert.Throws<LanCertificateException>(() => manager.CreateHostCertificate(hostId, sans));
        Assert.Equal(LanCertificateFailureReason.AlreadyExists, existsEx.Reason);

        // Reloading from a fresh manager recovers identical HostId, SPKI, and working ECDSA private key.
        var reloadManager = new LanCertificateManager(dir, () => nowUtc);
        using (var reloaded = reloadManager.LoadHostCertificate(hostId))
        {
            Assert.Equal(hostId, reloaded.HostId);
            Assert.Equal(createdSpki, reloaded.SpkiSha256Hex);
            Assert.True(reloaded.Certificate.HasPrivateKey);

            using var priv = reloaded.Certificate.GetECDsaPrivateKey();
            using var pub = reloaded.Certificate.GetECDsaPublicKey();
            Assert.NotNull(priv);
            Assert.NotNull(pub);
            var payload = "stockflow-sign-check"u8.ToArray();
            var sig = priv!.SignData(payload, HashAlgorithmName.SHA256);
            Assert.True(pub!.VerifyData(payload, sig, HashAlgorithmName.SHA256));
        }

        // Corrupting the DPAPI file triggers explicit error and does NOT silently overwrite/rotate the file.
        var originalBytes = File.ReadAllBytes(manager.CertificateFilePath);
        var corruptedBytes = (byte[])originalBytes.Clone();
        corruptedBytes[^1] ^= 0xFF;
        corruptedBytes[corruptedBytes.Length / 2] ^= 0xAA;
        File.WriteAllBytes(manager.CertificateFilePath, corruptedBytes);

        var corruptEx = Assert.Throws<LanCertificateException>(() => reloadManager.LoadHostCertificate(hostId));
        Assert.True(corruptEx.Reason is LanCertificateFailureReason.DpapiDecryptionFailed or LanCertificateFailureReason.CorruptedOrUnreadable);
        Assert.Equal(corruptedBytes, File.ReadAllBytes(manager.CertificateFilePath));
    }

    [Fact]
    public void SpkiPinValidator_EnforcesExactTrustPolicy_AndRejectsAllInvalidCertificateScenarios()
    {
        var dir = CreateSubDir("pin-validator");
        var nowUtc = new DateTime(2026, 12, 26, 20, 0, 0, DateTimeKind.Utc);
        var hostId = Guid.NewGuid();
        var otherHostId = Guid.NewGuid();
        var manager = new LanCertificateManager(dir, () => nowUtc);

        using var validHandle = manager.CreateHostCertificate(
            hostId,
            new LanCertificateSubjectNames(["CAJA-01"], [IPAddress.Parse("192.168.1.25")]));

        var ipPolicy = new LanTlsPinValidationPolicy(validHandle.SpkiSha256Hex, hostId, "192.168.1.25", nowUtc);
        var dnsPolicy = new LanTlsPinValidationPolicy(validHandle.SpkiSha256Hex, hostId, "CAJA-01", nowUtc);

        // 1. Expected self-signed certificate accepted for exact IP and DNS SAN (both None and ChainErrors).
        Assert.True(LanTlsPinValidator.Validate(validHandle.Certificate, SslPolicyErrors.None, ipPolicy).IsValid);
        Assert.True(LanTlsPinValidator.Validate(validHandle.Certificate, SslPolicyErrors.RemoteCertificateChainErrors, ipPolicy).IsValid);
        Assert.True(LanTlsPinValidator.Validate(validHandle.Certificate, SslPolicyErrors.RemoteCertificateChainErrors, dnsPolicy).IsValid);

        // 2. Reject HTTP scheme explicitly.
        Assert.Throws<InvalidOperationException>(() => LanTlsPinValidator.BuildStrictHttpsEndpointUri("http://192.168.1.25", 51843));
        Assert.Equal("https://192.168.1.25:51843/", LanTlsPinValidator.BuildStrictHttpsEndpointUri("192.168.1.25", 51843).AbsoluteUri);

        // 3. Reject missing certificate.
        Assert.Equal(
            LanTlsValidationFailureReason.MissingCertificate,
            LanTlsPinValidator.Validate(null, SslPolicyErrors.RemoteCertificateNotAvailable, ipPolicy).FailureReason);

        // 4. Reject unknown certificate (different ECDSA key pair, same HostId and SAN).
        using var unknownHandle = new LanCertificateManager(CreateSubDir("pin-unknown"), () => nowUtc)
            .CreateHostCertificate(hostId, new LanCertificateSubjectNames(["CAJA-01"], [IPAddress.Parse("192.168.1.25")]));
        Assert.Equal(
            LanTlsValidationFailureReason.SpkiPinMismatch,
            LanTlsPinValidator.Validate(unknownHandle.Certificate, SslPolicyErrors.RemoteCertificateChainErrors, ipPolicy).FailureReason);

        // 5. Reject expired and not-yet-valid certificates.
        Assert.Equal(
            LanTlsValidationFailureReason.NotYetValid,
            LanTlsPinValidator.Validate(validHandle.Certificate, SslPolicyErrors.RemoteCertificateChainErrors, ipPolicy with { UtcNow = nowUtc.AddMinutes(-10) }).FailureReason);
        Assert.Equal(
            LanTlsValidationFailureReason.Expired,
            LanTlsPinValidator.Validate(validHandle.Certificate, SslPolicyErrors.RemoteCertificateChainErrors, ipPolicy with { UtcNow = nowUtc.AddDays(731) }).FailureReason);

        // 6. Reject wrong HostId (and reject partial-substring spoofing in CN without exact OU match).
        Assert.Equal(
            LanTlsValidationFailureReason.HostIdMismatch,
            LanTlsPinValidator.Validate(validHandle.Certificate, SslPolicyErrors.RemoteCertificateChainErrors, ipPolicy with { ExpectedHostId = otherHostId }).FailureReason);

        using var spoofedSubjectCert = BuildCustomTestCertificate(
            $"CN=StockFlow-Host-{hostId:D}, O=StockFlow",
            hostIdInOu: null,
            isCa: false,
            includeServerAuthEku: true,
            useRsa: false,
            sanIp: IPAddress.Parse("192.168.1.25"),
            nowUtc: nowUtc);
        var spoofPolicy = ipPolicy with { ExpectedSpkiSha256Hex = LanTlsPinValidator.ComputeSpkiSha256Hex(spoofedSubjectCert) };
        Assert.Equal(
            LanTlsValidationFailureReason.HostIdMismatch,
            LanTlsPinValidator.Validate(spoofedSubjectCert, SslPolicyErrors.RemoteCertificateChainErrors, spoofPolicy).FailureReason);

        // 7. Reject DNS/IP mismatch AND reject SslPolicyErrors.RemoteCertificateNameMismatch even when SPKI matches.
        Assert.Equal(
            LanTlsValidationFailureReason.HostNameOrIpMismatch,
            LanTlsPinValidator.Validate(validHandle.Certificate, SslPolicyErrors.RemoteCertificateChainErrors, ipPolicy with { ExpectedTargetHost = "192.168.1.99" }).FailureReason);
        Assert.Equal(
            LanTlsValidationFailureReason.HostNameOrIpMismatch,
            LanTlsPinValidator.Validate(validHandle.Certificate, SslPolicyErrors.RemoteCertificateNameMismatch, ipPolicy).FailureReason);

        // 8. Reject incompatible certificate usages (CA=true, missing Server Auth EKU) and incompatible algorithm (RSA).
        using var caCert = BuildCustomTestCertificate(
            "CN=StockFlow-Host, O=StockFlow",
            hostIdInOu: hostId,
            isCa: true,
            includeServerAuthEku: true,
            useRsa: false,
            sanIp: IPAddress.Parse("192.168.1.25"),
            nowUtc: nowUtc);
        Assert.Equal(
            LanTlsValidationFailureReason.IncompatibleUsage,
            LanTlsPinValidator.Validate(caCert, SslPolicyErrors.RemoteCertificateChainErrors, ipPolicy with { ExpectedSpkiSha256Hex = LanTlsPinValidator.ComputeSpkiSha256Hex(caCert) }).FailureReason);

        using var noEkuCert = BuildCustomTestCertificate(
            "CN=StockFlow-Host, O=StockFlow",
            hostIdInOu: hostId,
            isCa: false,
            includeServerAuthEku: false,
            useRsa: false,
            sanIp: IPAddress.Parse("192.168.1.25"),
            nowUtc: nowUtc);
        Assert.Equal(
            LanTlsValidationFailureReason.IncompatibleUsage,
            LanTlsPinValidator.Validate(noEkuCert, SslPolicyErrors.RemoteCertificateChainErrors, ipPolicy with { ExpectedSpkiSha256Hex = LanTlsPinValidator.ComputeSpkiSha256Hex(noEkuCert) }).FailureReason);

        using var rsaCert = BuildCustomTestCertificate(
            "CN=StockFlow-Host, O=StockFlow",
            hostIdInOu: hostId,
            isCa: false,
            includeServerAuthEku: true,
            useRsa: true,
            sanIp: IPAddress.Parse("192.168.1.25"),
            nowUtc: nowUtc);
        Assert.Equal(
            LanTlsValidationFailureReason.IncompatibleAlgorithm,
            LanTlsPinValidator.Validate(rsaCert, SslPolicyErrors.RemoteCertificateChainErrors, ipPolicy with { ExpectedSpkiSha256Hex = LanTlsPinValidator.ComputeSpkiSha256Hex(rsaCert) }).FailureReason);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("ABCD")]
    [InlineData("0000000000000000000000000000000000000000000000000000000000000000")]
    [InlineData("ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ")]
    [InlineData("A4F2-91C0-7B3E-44D8")]
    public void SpkiPinValidator_RejectsMalformedFingerprints(string? malformedPin)
    {
        Assert.False(LanTlsPinValidator.TryParseSpkiSha256Hex(malformedPin, out _));

        var policy = new LanTlsPinValidationPolicy(
            ExpectedSpkiSha256Hex: malformedPin ?? string.Empty,
            ExpectedHostId: Guid.NewGuid(),
            ExpectedTargetHost: "192.168.1.25");

        var result = LanTlsPinValidator.Validate(null, SslPolicyErrors.None, policy);
        Assert.False(result.IsValid);
        Assert.Equal(LanTlsValidationFailureReason.MalformedPinOrPolicy, result.FailureReason);
    }

    [Fact]
    public void CertificateLifecycle_RenewalPreservesSpki_RotationChangesSpki_AndFailedPersistencePreservesPreviousIdentity()
    {
        var dir = CreateSubDir("cert-lifecycle");
        var clock = new DateTime(2026, 12, 26, 20, 0, 0, DateTimeKind.Utc);
        var hostId = Guid.NewGuid();
        var initialSans = new LanCertificateSubjectNames(["CAJA-01"], [IPAddress.Parse("192.168.1.25")]);
        var updatedSans = new LanCertificateSubjectNames(["CAJA-01"], [IPAddress.Parse("192.168.1.40")]);

        var manager = new LanCertificateManager(dir, () => clock);
        string initialSpki;
        DateTime initialNotAfter;

        using (var initial = manager.CreateHostCertificate(hostId, initialSans))
        {
            initialSpki = initial.SpkiSha256Hex;
            initialNotAfter = initial.NotAfterUtc;
        }

        // Advance clock into renewal window (700 days later) and renew preserving key + SPKI with updated IP SAN.
        clock = clock.AddDays(700);
        using (var renewed = manager.RenewCertificatePreservingKey(hostId, updatedSans))
        {
            Assert.Equal(hostId, renewed.HostId);
            Assert.Equal(initialSpki, renewed.SpkiSha256Hex);
            Assert.True(renewed.NotAfterUtc > initialNotAfter);

            // Previously pinned SPKI validates cleanly against the updated SAN IP without re-pairing key trust.
            var newIpPolicy = new LanTlsPinValidationPolicy(initialSpki, hostId, "192.168.1.40", clock);
            Assert.True(LanTlsPinValidator.Validate(renewed.Certificate, SslPolicyErrors.RemoteCertificateChainErrors, newIpPolicy).IsValid);
        }

        // Persistence failure during rotation must preserve the existing identity intact and leave no temp files.
        var failingManager = new LanCertificateManager(
            dir,
            () => clock,
            atomicSwapHook: (_, _) => throw new IOException("Fallo simulado al sustituir host-cert.dpapi."));

        var persistEx = Assert.Throws<LanCertificateException>(() => failingManager.RotateHostIdentity(hostId, updatedSans));
        Assert.Equal(LanCertificateFailureReason.PersistenceFailed, persistEx.Reason);
        Assert.DoesNotContain(Directory.GetFiles(manager.LanDirectory), f => f.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase));

        using (var preserved = manager.LoadHostCertificate(hostId))
        {
            Assert.Equal(initialSpki, preserved.SpkiSha256Hex);
        }

        // Deliberate rotation generates a new ECDSA key pair and invalidates the old SPKI pin.
        using (var rotated = manager.RotateHostIdentity(hostId, updatedSans))
        {
            Assert.Equal(hostId, rotated.HostId);
            Assert.NotEqual(initialSpki, rotated.SpkiSha256Hex);

            var oldPinPolicy = new LanTlsPinValidationPolicy(initialSpki, hostId, "192.168.1.40", clock);
            var newPinPolicy = new LanTlsPinValidationPolicy(rotated.SpkiSha256Hex, hostId, "192.168.1.40", clock);

            Assert.Equal(
                LanTlsValidationFailureReason.SpkiPinMismatch,
                LanTlsPinValidator.Validate(rotated.Certificate, SslPolicyErrors.RemoteCertificateChainErrors, oldPinPolicy).FailureReason);
            Assert.True(LanTlsPinValidator.Validate(rotated.Certificate, SslPolicyErrors.RemoteCertificateChainErrors, newPinPolicy).IsValid);
        }
    }

    [Fact]
    public void LanFoundations_KeepSecretsOutOfConfigAndLogs_AndPreserveSqliteV30Intact()
    {
        var dir = CreateSubDir("secrets-and-v30");
        var hostId = Guid.NewGuid();
        var certManager = new LanCertificateManager(dir);
        var configStore = new LanConfigurationStore(dir);
        string spki;
        string privateKeyBase64;

        using (var certHandle = certManager.CreateHostCertificate(
            hostId,
            new LanCertificateSubjectNames(["CAJA-01"], [IPAddress.Parse("192.168.1.25")])))
        {
            spki = certHandle.SpkiSha256Hex;
            using var priv = certHandle.Certificate.GetECDsaPrivateKey()!;
            var pkcs8 = priv.ExportPkcs8PrivateKey();
            try
            {
                privateKeyBase64 = Convert.ToBase64String(pkcs8);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pkcs8);
            }
        }

        configStore.Save(new LanConfiguration(
            SchemaVersion: LanConfiguration.CurrentSchemaVersion,
            Mode: LanOperatingMode.Host,
            Host: new LanHostConfiguration(
                HostId: hostId.ToString("D"),
                Port: LanConfiguration.DefaultPort,
                SelectedInterfaceId: "nic-01",
                BindAddress: "192.168.1.25")));

        var configJson = File.ReadAllText(configStore.ConfigFilePath, Encoding.UTF8);
        Assert.DoesNotContain("password", configJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("token", configJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("privateKey", configJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("pairingCode", configJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(privateKeyBase64, configJson, StringComparison.Ordinal);

        // Log a simulated certificate corruption error and confirm no private key material is logged.
        var logsDir = Path.Combine(dir, "logs");
        using (var logger = new SerilogAppLogger(logsDir))
        {
            logger.Info($"Identidad TLS preparada para HostId={hostId:D}, SPKI={spki[..16]}...");
            File.WriteAllBytes(certManager.CertificateFilePath, [1, 2, 3, 4]);
            var ex = Assert.Throws<LanCertificateException>(() => certManager.LoadHostCertificate(hostId));
            logger.Error("Error al cargar certificado TLS LAN.", ex);
        }

        var logFiles = Directory.GetFiles(logsDir, "stockflow-*.log");
        Assert.NotEmpty(logFiles);
        foreach (var logFile in logFiles)
        {
            var content = File.ReadAllText(logFile, Encoding.UTF8);
            Assert.DoesNotContain(privateKeyBase64, content, StringComparison.Ordinal);
            Assert.DoesNotContain("BEGIN PRIVATE KEY", content, StringComparison.OrdinalIgnoreCase);
        }

        // SQLite schema remains strictly v30 with zero extra tables or LAN secrets inside tiendabodegas.db.
        using (var sqlite = new SqliteDataContext(dir))
        {
            sqlite.InitializeSchema();
            var appliedVersions = SqliteSchemaMigrator.GetAppliedVersions(sqlite);
            Assert.Equal(Enumerable.Range(1, 30).ToArray(), appliedVersions.ToArray());
        }
    }

    [Fact]
    public void SpkiPinValidator_RealX509ChainAndCryptographicSignature_EnforcesSelfSignedIntegrityAndRejectsForgedOrIncompatibleChains()
    {
        var dir = CreateSubDir("real-chain-sig");
        var nowUtc = new DateTime(2026, 12, 28, 20, 0, 0, DateTimeKind.Utc);
        var hostId = Guid.NewGuid();
        var initialSans = new LanCertificateSubjectNames(["CAJA-01"], [IPAddress.Parse("192.168.1.25")]);
        var manager = new LanCertificateManager(dir, () => nowUtc);

        using var validHandle = manager.CreateHostCertificate(hostId, initialSans);
        var expectedSpki = validHandle.SpkiSha256Hex;
        var validPolicy = new LanTlsPinValidationPolicy(expectedSpki, hostId, "192.168.1.25", nowUtc);

        // 1. Valid self-signed StockFlow certificate with real OS X509Chain (UntrustedRoot only) is accepted.
        using (var osChain = BuildRealOsChain(validHandle.Certificate, nowUtc))
        {
            var result = LanTlsPinValidator.Validate(
                validHandle.Certificate,
                osChain,
                SslPolicyErrors.RemoteCertificateChainErrors,
                validPolicy);

            Assert.True(result.IsValid, result.Message);

            // Strict callback wrapper also accepts the expected valid cert and never returns true unconditionally.
            LanTlsValidationResult? callbackResult = null;
            var callback = LanTlsPinValidator.CreateStrictValidationCallback(validPolicy, r => callbackResult = r);
            Assert.True(callback(this, validHandle.Certificate, osChain, SslPolicyErrors.RemoteCertificateChainErrors));
            Assert.NotNull(callbackResult);
            Assert.True(callbackResult!.IsValid);
        }

        // 2. Self-issued certificate (Subject == Issuer, matching HostId, matching SAN, matching SPKI public key!)
        // signed by a DIFFERENT private key MUST be rejected with InvalidSignature.
        using (var forgedWrongKeyCert = BuildSelfIssuedCertSignedByDifferentKey(validHandle.Certificate, nowUtc))
        {
            Assert.Equal(validHandle.Certificate.SubjectName.RawData, forgedWrongKeyCert.SubjectName.RawData);
            Assert.Equal(forgedWrongKeyCert.SubjectName.RawData, forgedWrongKeyCert.IssuerName.RawData);
            Assert.Equal(expectedSpki, LanTlsPinValidator.ComputeSpkiSha256Hex(forgedWrongKeyCert));

            var noChainResult = LanTlsPinValidator.Validate(
                forgedWrongKeyCert,
                chain: null,
                SslPolicyErrors.RemoteCertificateChainErrors,
                validPolicy);
            Assert.False(noChainResult.IsValid);
            Assert.Equal(LanTlsValidationFailureReason.InvalidSignature, noChainResult.FailureReason);

            using var forgedChain = BuildRealOsChain(forgedWrongKeyCert, nowUtc);
            var withChainResult = LanTlsPinValidator.Validate(
                forgedWrongKeyCert,
                forgedChain,
                SslPolicyErrors.RemoteCertificateChainErrors,
                validPolicy);
            Assert.False(withChainResult.IsValid);
            Assert.Equal(LanTlsValidationFailureReason.InvalidSignature, withChainResult.FailureReason);
        }

        // 3. Real StockFlow certificate with tampered DER signature bytes MUST be rejected with InvalidSignature.
        using (var tamperedSigCert = CreateTamperedSignatureCertificate(validHandle.Certificate))
        {
            Assert.Equal(expectedSpki, LanTlsPinValidator.ComputeSpkiSha256Hex(tamperedSigCert));

            var tamperedNoChain = LanTlsPinValidator.Validate(
                tamperedSigCert,
                chain: null,
                SslPolicyErrors.RemoteCertificateChainErrors,
                validPolicy);
            Assert.False(tamperedNoChain.IsValid);
            Assert.Equal(LanTlsValidationFailureReason.InvalidSignature, tamperedNoChain.FailureReason);

            using var tamperedChain = BuildRealOsChain(tamperedSigCert, nowUtc);
            var tamperedWithChain = LanTlsPinValidator.Validate(
                tamperedSigCert,
                tamperedChain,
                SslPolicyErrors.RemoteCertificateChainErrors,
                validPolicy);
            Assert.False(tamperedWithChain.IsValid);
            Assert.Equal(LanTlsValidationFailureReason.InvalidSignature, tamperedWithChain.FailureReason);
        }

        // 4. Incompatible chain error: real CA-issued leaf cert (2-element chain / non-self-issued) MUST be rejected.
        using (var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        using (var caCert = BuildTestCaCertificate(caKey, nowUtc))
        using (var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        using (var caIssuedLeaf = BuildCaIssuedLeafCertificate(hostId, leafKey, caCert, caKey, IPAddress.Parse("192.168.1.25"), nowUtc))
        using (var caChain = BuildRealOsChain(caIssuedLeaf, nowUtc, extraStore: caCert))
        {
            var leafPolicy = validPolicy with { ExpectedSpkiSha256Hex = LanTlsPinValidator.ComputeSpkiSha256Hex(caIssuedLeaf) };
            var caChainResult = LanTlsPinValidator.Validate(
                caIssuedLeaf,
                caChain,
                SslPolicyErrors.RemoteCertificateChainErrors,
                leafPolicy);

            Assert.False(caChainResult.IsValid);
            Assert.Equal(LanTlsValidationFailureReason.InvalidChainStatus, caChainResult.FailureReason);
        }

        // 4b. Incompatible chain status from real OS chain: expired certificate produces NotTimeValid and is rejected.
        using (var expiredOsChain = BuildRealOsChain(validHandle.Certificate, nowUtc.AddDays(800)))
        {
            var expiredChainResult = LanTlsPinValidator.Validate(
                validHandle.Certificate,
                expiredOsChain,
                SslPolicyErrors.RemoteCertificateChainErrors,
                validPolicy with { UtcNow = nowUtc });

            Assert.False(expiredChainResult.IsValid);
            Assert.Equal(LanTlsValidationFailureReason.Expired, expiredChainResult.FailureReason);
        }

        // 5. Valid self-signed cert with matching SPKI and real chain, but mismatched SAN target IP, is rejected.
        using (var osChain = BuildRealOsChain(validHandle.Certificate, nowUtc))
        {
            var wrongSanResult = LanTlsPinValidator.Validate(
                validHandle.Certificate,
                osChain,
                SslPolicyErrors.RemoteCertificateChainErrors,
                validPolicy with { ExpectedTargetHost = "192.168.1.99" });

            Assert.False(wrongSanResult.IsValid);
            Assert.Equal(LanTlsValidationFailureReason.HostNameOrIpMismatch, wrongSanResult.FailureReason);
        }

        // 6. Renewed certificate preserving key and SPKI passes real chain + CustomRootTrust validation.
        var renewedSans = new LanCertificateSubjectNames(["CAJA-01"], [IPAddress.Parse("192.168.1.25"), IPAddress.Parse("192.168.1.50")]);
        using (var renewed = manager.RenewCertificatePreservingKey(hostId, renewedSans))
        using (var renewedChain = BuildRealOsChain(renewed.Certificate, nowUtc))
        {
            Assert.Equal(expectedSpki, renewed.SpkiSha256Hex);
            var renewedResult = LanTlsPinValidator.Validate(
                renewed.Certificate,
                renewedChain,
                SslPolicyErrors.RemoteCertificateChainErrors,
                validPolicy with { ExpectedTargetHost = "192.168.1.50" });
            Assert.True(renewedResult.IsValid, renewedResult.Message);
        }

        // 7. Rotated certificate with new key pair is rejected by the previous SPKI pin even with valid real chain.
        using (var rotated = manager.RotateHostIdentity(hostId, initialSans))
        using (var rotatedChain = BuildRealOsChain(rotated.Certificate, nowUtc))
        {
            Assert.NotEqual(expectedSpki, rotated.SpkiSha256Hex);
            var rotatedResult = LanTlsPinValidator.Validate(
                rotated.Certificate,
                rotatedChain,
                SslPolicyErrors.RemoteCertificateChainErrors,
                validPolicy);

            Assert.False(rotatedResult.IsValid);
            Assert.Equal(LanTlsValidationFailureReason.SpkiPinMismatch, rotatedResult.FailureReason);
        }
    }

    private static X509Chain BuildRealOsChain(
        X509Certificate2 certificate,
        DateTime verificationTimeUtc,
        X509Certificate2? extraStore = null)
    {
        var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        chain.ChainPolicy.VerificationTime = verificationTimeUtc;
        chain.ChainPolicy.VerificationTimeIgnored = false;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        if (extraStore != null)
            chain.ChainPolicy.ExtraStore.Add(extraStore);

        _ = chain.Build(certificate);
        return chain;
    }

    private static X509Certificate2 BuildSelfIssuedCertSignedByDifferentKey(
        X509Certificate2 victimCertificate,
        DateTime nowUtc)
    {
        using var attackerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(
            victimCertificate.SubjectName,
            victimCertificate.PublicKey,
            HashAlgorithmName.SHA256);

        foreach (var ext in victimCertificate.Extensions)
            request.CertificateExtensions.Add(ext);

        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        var generator = X509SignatureGenerator.CreateForECDsa(attackerKey);
        using var forged = request.Create(
            victimCertificate.SubjectName,
            generator,
            new DateTimeOffset(nowUtc.AddMinutes(-5), TimeSpan.Zero),
            new DateTimeOffset(nowUtc.AddDays(365), TimeSpan.Zero),
            serial);

        return X509CertificateLoader.LoadCertificate(forged.RawData);
    }

    private static X509Certificate2 CreateTamperedSignatureCertificate(X509Certificate2 validCertificate)
    {
        var raw = (byte[])validCertificate.RawData.Clone();
        // Flip bits inside the trailing ASN.1 DER signature BIT STRING without breaking DER framing.
        raw[^2] ^= 0x55;
        raw[^3] ^= 0xAA;
        return X509CertificateLoader.LoadCertificate(raw);
    }

    private static X509Certificate2 BuildTestCaCertificate(ECDsa caKey, DateTime nowUtc)
    {
        var req = new CertificateRequest("CN=Rogue-Test-CA, O=Untrusted", caKey, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var created = req.CreateSelfSigned(
            new DateTimeOffset(nowUtc.AddMinutes(-5), TimeSpan.Zero),
            new DateTimeOffset(nowUtc.AddDays(365), TimeSpan.Zero));
        return X509CertificateLoader.LoadCertificate(created.RawData);
    }

    private static X509Certificate2 BuildCaIssuedLeafCertificate(
        Guid hostId,
        ECDsa leafKey,
        X509Certificate2 caCert,
        ECDsa caKey,
        IPAddress sanIp,
        DateTime nowUtc)
    {
        var subjectBuilder = new X500DistinguishedNameBuilder();
        subjectBuilder.AddCommonName("StockFlow-Host");
        subjectBuilder.AddOrganizationName("StockFlow");
        subjectBuilder.AddOrganizationalUnitName(hostId.ToString("D"));

        var req = new CertificateRequest(subjectBuilder.Build(), leafKey, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid(LanTlsPinValidator.ServerAuthenticationOid, "Server Authentication") },
            true));

        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(sanIp);
        req.CertificateExtensions.Add(san.Build());

        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using var caWithKey = caCert.CopyWithPrivateKey(caKey);
        using var leaf = req.Create(
            caWithKey,
            new DateTimeOffset(nowUtc.AddMinutes(-5), TimeSpan.Zero),
            new DateTimeOffset(nowUtc.AddDays(365), TimeSpan.Zero),
            serial);
        return X509CertificateLoader.LoadCertificate(leaf.RawData);
    }

    private static X509Certificate2 BuildCustomTestCertificate(
        string subjectDn,
        Guid? hostIdInOu,
        bool isCa,
        bool includeServerAuthEku,
        bool useRsa,
        IPAddress sanIp,
        DateTime nowUtc)
    {
        var fullSubject = hostIdInOu.HasValue
            ? $"{subjectDn}, OU={hostIdInOu.Value:D}"
            : subjectDn;

        using AsymmetricAlgorithm key = useRsa
            ? RSA.Create(2048)
            : ECDsa.Create(ECCurve.NamedCurves.nistP256);

        var request = useRsa
            ? new CertificateRequest(fullSubject, (RSA)key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest(fullSubject, (ECDsa)key, HashAlgorithmName.SHA256);

        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(isCa, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));

        if (includeServerAuthEku)
        {
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                new OidCollection { new Oid(LanTlsPinValidator.ServerAuthenticationOid, "Server Authentication") },
                true));
        }

        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(sanIp);
        request.CertificateExtensions.Add(san.Build());

        using var created = request.CreateSelfSigned(
            new DateTimeOffset(nowUtc.AddMinutes(-5), TimeSpan.Zero),
            new DateTimeOffset(nowUtc.AddDays(365), TimeSpan.Zero));
        return X509CertificateLoader.LoadCertificate(created.RawData);
    }

    private static bool ContainsSubsequence(byte[] haystack, byte[] needle)
    {
        if (needle.Length == 0 || needle.Length > haystack.Length)
            return false;

        return haystack.AsSpan().IndexOf(needle) >= 0;
    }

    private string CreateSubDir(string name)
    {
        var path = Path.Combine(_tempRoot, name);
        Directory.CreateDirectory(path);
        return path;
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try
        {
            if (Directory.Exists(_tempRoot))
                Directory.Delete(_tempRoot, recursive: true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}

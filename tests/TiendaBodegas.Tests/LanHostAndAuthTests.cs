using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using TiendaBodegas.Application.Interfaces;
using TiendaBodegas.Application.Services;
using TiendaBodegas.Domain.Entities;
using TiendaBodegas.Domain.Enums;
using TiendaBodegas.Domain.Interfaces;
using TiendaBodegas.Infrastructure.Lan;
using TiendaBodegas.Infrastructure.Persistence.Sqlite;
using TiendaBodegas.Infrastructure.Services;
using TiendaBodegas.LanHost;
using TiendaBodegas.UI;
using Xunit;

namespace TiendaBodegas.Tests;

/// <summary>
/// End-to-end real Kestrel + real HTTPS (Windows Schannel + DPAPI ECDSA cert + SPKI pinning) +
/// real SQLite + deterministic TimeProvider & Barrier tests for E8.4 Batch 2 Phase C.
/// </summary>
[Collection(WpfStaticStateCollection.Name)]
public sealed class LanHostAndAuthTests : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private readonly string _tempRoot;

    public LanHostAndAuthTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), "StockFlowLanLote2C_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempRoot);
    }

    [Fact]
    public async Task LanHostLifecycle_TlsPinning_RenewalRotation_AndNoHttpDowngrade()
    {
        var dir = CreateSubDir("lifecycle-tls");
        var logger = new CapturingAppLogger();
        using var hostProvider = BuildHostProvider(dir, logger);
        var configStore = new LanConfigurationStore(dir);
        var certManager = new LanCertificateManager(dir);

        // 1. Default Local mode opens zero listeners and creates zero TLS certificates.
        await using (var localServer = new LanHostServer(hostProvider, configStore, certManager))
        {
            var localState = await localServer.StartAsync();
            Assert.Equal(LanHostState.Stopped, localState.State);
            Assert.Null(localState.ListeningUrl);
            Assert.False(certManager.CertificateExists());
        }

        // L2-D03 production bind validation rejects wildcard, public, and loopback when test opt-in is false.
        var prodOptions = new LanHostRuntimeOptions { AllowLoopbackForTesting = false };
        Assert.False(LanNetworkGuard.ValidateHostBindEndpoint(new LanHostConfiguration(Guid.NewGuid().ToString("D"), 51843, "nic", "0.0.0.0"), prodOptions).IsValid);
        Assert.False(LanNetworkGuard.ValidateHostBindEndpoint(new LanHostConfiguration(Guid.NewGuid().ToString("D"), 51843, "nic", "::"), prodOptions).IsValid);
        Assert.False(LanNetworkGuard.ValidateHostBindEndpoint(new LanHostConfiguration(Guid.NewGuid().ToString("D"), 51843, "nic", "8.8.8.8"), prodOptions).IsValid);
        Assert.False(LanNetworkGuard.ValidateHostBindEndpoint(new LanHostConfiguration(Guid.NewGuid().ToString("D"), 51843, "nic", "127.0.0.1"), prodOptions).IsValid);

        // Create real DPAPI-protected ECDSA P-256 certificate strictly for IP SAN 127.0.0.1 (omitting DNS "localhost" to test SAN rejection).
        var hostId = Guid.NewGuid();
        string initialSpki;
        using (var created = certManager.CreateHostCertificate(
            hostId,
            new LanCertificateSubjectNames(Array.Empty<string>(), new[] { IPAddress.Loopback })))
        {
            initialSpki = created.SpkiSha256Hex;
        }

        // 3. Port occupied -> Faulted with comprehensible error, clean resource release, and recovery after freeing port.
        var busyPort = GetFreeLoopbackPort();
        var blocker = new TcpListener(IPAddress.Loopback, busyPort);
        blocker.Start();
        var testOptions = CreateLoopbackOptions(hostId, busyPort);

        await using var server = new LanHostServer(hostProvider, configStore, certManager, testOptions);
        try
        {
            var faulted = await server.StartAsync();
            Assert.Equal(LanHostState.Faulted, faulted.State);
            Assert.Contains(busyPort.ToString(), faulted.LastErrorMessage ?? string.Empty);
        }
        finally
        {
            blocker.Stop();
        }

        // 2. Concurrent StartAsync calls produce a single running listener without duplicate bindings.
        var startTasks = Enumerable.Range(0, 4).Select(_ => server.StartAsync()).ToArray();
        var startResults = await Task.WhenAll(startTasks);
        Assert.All(startResults, r => Assert.Equal(LanHostState.Running, r.State));
        Assert.Equal($"https://127.0.0.1:{busyPort}", server.CurrentState.ListeningUrl);
        Assert.Equal(initialSpki, server.CurrentState.SpkiSha256Hex);

        // 4. Real HTTPS handshake with DPAPI-loaded cert + Windows Schannel + strict SPKI pinning succeeds.
        var validPolicy = new LanTlsPinValidationPolicy(initialSpki, hostId, "127.0.0.1");
        LanTlsValidationResult? observedValidation = null;
        using (var pinnedClient = LanTlsInspectionClient.CreatePinnedHttpClient("127.0.0.1", busyPort, validPolicy, r => observedValidation = r))
        {
            var healthResp = await pinnedClient.GetAsync("/api/v1/health");
            Assert.Equal(HttpStatusCode.OK, healthResp.StatusCode);
            var health = await healthResp.Content.ReadFromJsonAsync<LanHealthResponse>(JsonOptions);
            Assert.NotNull(health);
            Assert.Equal("ok", health!.Status);
            Assert.Equal(LanHostRuntimeOptions.ProtocolVersion, health.ProtocolVersion);
            Assert.Equal(30, health.SchemaVersion);
            Assert.Equal(hostId.ToString("D"), health.HostId);
            Assert.NotNull(observedValidation);
            Assert.True(observedValidation!.IsValid);
        }

        // 5. Wrong SPKI pin is rejected over real HTTPS handshake.
        var wrongPinPolicy = new LanTlsPinValidationPolicy(new string('A', 64), hostId, "127.0.0.1");
        LanTlsValidationResult? wrongPinResult = null;
        using (var wrongPinClient = LanTlsInspectionClient.CreatePinnedHttpClient("127.0.0.1", busyPort, wrongPinPolicy, r => wrongPinResult = r))
        {
            await Assert.ThrowsAsync<HttpRequestException>(() => wrongPinClient.GetAsync("/api/v1/health"));
            Assert.NotNull(wrongPinResult);
            Assert.Equal(LanTlsValidationFailureReason.SpkiPinMismatch, wrongPinResult!.FailureReason);
        }

        // 6. Wrong SAN ("localhost" not present in IP-only SAN cert) is rejected over real HTTPS handshake.
        var wrongSanPolicy = new LanTlsPinValidationPolicy(initialSpki, hostId, "localhost");
        LanTlsValidationResult? wrongSanResult = null;
        using (var wrongSanClient = LanTlsInspectionClient.CreatePinnedHttpClient("localhost", busyPort, wrongSanPolicy, r => wrongSanResult = r))
        {
            await Assert.ThrowsAsync<HttpRequestException>(() => wrongSanClient.GetAsync("/api/v1/health"));
            Assert.NotNull(wrongSanResult);
            Assert.Equal(LanTlsValidationFailureReason.HostNameOrIpMismatch, wrongSanResult!.FailureReason);
        }

        // 10. Plain HTTP request to the HTTPS listener fails with zero automatic downgrade.
        using (var plainHttp = new HttpClient { Timeout = TimeSpan.FromSeconds(5) })
        {
            await Assert.ThrowsAnyAsync<Exception>(() => plainHttp.GetAsync($"http://127.0.0.1:{busyPort}/api/v1/health"));
        }

        // 8. Ordinary certificate renewal preserves key/SPKI -> after Stop + Restart, existing pinned client still works.
        var stoppedState = await server.StopAsync();
        Assert.Equal(LanHostState.Stopped, stoppedState.State);

        using (var renewed = certManager.RenewCertificatePreservingKey(
            hostId,
            new LanCertificateSubjectNames(Array.Empty<string>(), new[] { IPAddress.Loopback })))
        {
            Assert.Equal(initialSpki, renewed.SpkiSha256Hex);
        }

        var restartedState = await server.StartAsync();
        Assert.Equal(LanHostState.Running, restartedState.State);
        using (var existingPinClient = LanTlsInspectionClient.CreatePinnedHttpClient("127.0.0.1", busyPort, validPolicy))
        {
            var resp = await existingPinClient.GetAsync("/api/v1/health");
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        }

        // 9. Key rotation produces a new SPKI -> old pin rejected, new pin accepted.
        await server.StopAsync();
        string rotatedSpki;
        using (var rotated = certManager.RotateHostIdentity(
            hostId,
            new LanCertificateSubjectNames(Array.Empty<string>(), new[] { IPAddress.Loopback })))
        {
            rotatedSpki = rotated.SpkiSha256Hex;
            Assert.NotEqual(initialSpki, rotatedSpki);
        }

        await server.StartAsync();
        LanTlsValidationResult? postRotateOldPin = null;
        using (var oldPinClient = LanTlsInspectionClient.CreatePinnedHttpClient("127.0.0.1", busyPort, validPolicy, r => postRotateOldPin = r))
        {
            await Assert.ThrowsAsync<HttpRequestException>(() => oldPinClient.GetAsync("/api/v1/health"));
            Assert.Equal(LanTlsValidationFailureReason.SpkiPinMismatch, postRotateOldPin!.FailureReason);
        }

        var newPinPolicy = new LanTlsPinValidationPolicy(rotatedSpki, hostId, "127.0.0.1");
        using (var newPinClient = LanTlsInspectionClient.CreatePinnedHttpClient("127.0.0.1", busyPort, newPinPolicy))
        {
            var resp = await newPinClient.GetAsync("/api/v1/health");
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        }

        await server.StopAsync();

        // 7a. Expired certificate rejected during real HTTPS handshake.
        var expiredDir = CreateSubDir("expired-cert");
        var expiredCertManager = new LanCertificateManager(expiredDir, utcNow: () => DateTime.UtcNow.AddYears(-3));
        var expiredHostId = Guid.NewGuid();
        string expiredSpki;
        using (var expHandle = expiredCertManager.CreateHostCertificate(
            expiredHostId,
            new LanCertificateSubjectNames(Array.Empty<string>(), new[] { IPAddress.Loopback })))
        {
            expiredSpki = expHandle.SpkiSha256Hex;
        }

        var expiredPort = GetFreeLoopbackPort();
        await using (var expiredServer = new LanHostServer(
            hostProvider,
            new LanConfigurationStore(expiredDir),
            expiredCertManager,
            CreateLoopbackOptions(expiredHostId, expiredPort)))
        {
            var expStart = await expiredServer.StartAsync();
            Assert.Equal(LanHostState.Running, expStart.State);

            LanTlsValidationResult? expiredValidation = null;
            var expPolicy = new LanTlsPinValidationPolicy(expiredSpki, expiredHostId, "127.0.0.1");
            using var expClient = LanTlsInspectionClient.CreatePinnedHttpClient("127.0.0.1", expiredPort, expPolicy, r => expiredValidation = r);
            await Assert.ThrowsAsync<HttpRequestException>(() => expClient.GetAsync("/api/v1/health"));
            Assert.NotNull(expiredValidation);
            Assert.Equal(LanTlsValidationFailureReason.Expired, expiredValidation!.FailureReason);
        }

        // 7b. Corrupted DPAPI certificate file fails server start explicitly without overwriting host-cert.dpapi.
        var originalCorruptPayload = Encoding.UTF8.GetBytes("corrupted-dpapi-envelope");
        File.WriteAllBytes(expiredCertManager.CertificateFilePath, originalCorruptPayload);
        await using (var corruptServer = new LanHostServer(
            hostProvider,
            new LanConfigurationStore(expiredDir),
            expiredCertManager,
            CreateLoopbackOptions(expiredHostId, GetFreeLoopbackPort())))
        {
            var corruptState = await corruptServer.StartAsync();
            Assert.Equal(LanHostState.Faulted, corruptState.State);
            Assert.Equal(originalCorruptPayload, File.ReadAllBytes(expiredCertManager.CertificateFilePath));
        }
    }

    [Fact]
    public async Task LanPairing_SecretFreeInspection_SingleUseAtomicConsumption_ExpiryAndAttemptExhaustion()
    {
        var dir = CreateSubDir("pairing-flow");
        var logger = new CapturingAppLogger();
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 29, 12, 0, 0, TimeSpan.Zero));
        using var hostProvider = BuildHostProvider(dir, logger);
        var configStore = new LanConfigurationStore(dir);
        var certManager = new LanCertificateManager(dir);

        var hostId = Guid.NewGuid();
        string expectedSpki;
        using (var cert = certManager.CreateHostCertificate(
            hostId,
            new LanCertificateSubjectNames(Array.Empty<string>(), new[] { IPAddress.Loopback })))
        {
            expectedSpki = cert.SpkiSha256Hex;
        }

        var port = GetFreeLoopbackPort();
        var options = CreateLoopbackOptions(hostId, port) with { PairingRateLimitPerMinute = 30 };
        await using var server = new LanHostServer(hostProvider, configStore, certManager, options, clock);
        var started = await server.StartAsync();
        Assert.Equal(LanHostState.Running, started.State);

        // 11. Secret-free TLS inspection captures exact SPKI and HostId without consuming any pairing code or sending secrets.
        var ticket1 = server.PairingService.GeneratePairingCode();
        var inspected = await LanTlsInspectionClient.InspectServerCertificateAsync("127.0.0.1", port);
        Assert.Equal(expectedSpki, inspected.SpkiSha256Hex);
        Assert.Equal(hostId, inspected.CertificateHostId);
        Assert.True(server.PairingService.HasActiveCode);

        // 12. Pinned HTTPS connection transmits pairing code -> 200 OK once; second reuse rejected (403 pairing_disabled).
        var policy = new LanTlsPinValidationPolicy(inspected.SpkiSha256Hex, inspected.CertificateHostId!.Value, "127.0.0.1");
        using var pinnedClient = LanTlsInspectionClient.CreatePinnedHttpClient("127.0.0.1", port, policy);

        var firstVerify = await pinnedClient.PostAsJsonAsync("/api/v1/pairing/verify", new LanPairingVerifyRequest(ticket1.FormattedCode, "Caja-02"), JsonOptions);
        Assert.Equal(HttpStatusCode.OK, firstVerify.StatusCode);
        var pairBody = await firstVerify.Content.ReadFromJsonAsync<LanPairingVerifyResponse>(JsonOptions);
        Assert.NotNull(pairBody);
        Assert.True(pairBody!.Paired);
        Assert.Equal(expectedSpki, pairBody.SpkiSha256);
        Assert.Equal(hostId.ToString("D"), pairBody.HostId);
        Assert.False(server.PairingService.HasActiveCode);

        var secondVerify = await pinnedClient.PostAsJsonAsync("/api/v1/pairing/verify", new LanPairingVerifyRequest(ticket1.FormattedCode, "Caja-02"), JsonOptions);
        Assert.Equal(HttpStatusCode.Forbidden, secondVerify.StatusCode);
        var secondErr = await secondVerify.Content.ReadFromJsonAsync<LanApiErrorResponse>(JsonOptions);
        Assert.Equal("pairing_disabled", secondErr!.Code);

        // 13. Expired pairing code (after 5 min TTL via deterministic TimeProvider) is rejected with pairing_code_expired.
        var ticketExpired = server.PairingService.GeneratePairingCode();
        clock.Advance(TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(1));
        var expiredResp = await pinnedClient.PostAsJsonAsync("/api/v1/pairing/verify", new LanPairingVerifyRequest(ticketExpired.FormattedCode, "Caja-02"), JsonOptions);
        Assert.Equal(HttpStatusCode.Forbidden, expiredResp.StatusCode);
        var expiredErr = await expiredResp.Content.ReadFromJsonAsync<LanApiErrorResponse>(JsonOptions);
        Assert.Equal("pairing_code_expired", expiredErr!.Code);

        // 14. 5 wrong attempts exhaust the active pairing code so even the true code fails afterwards.
        var ticketAttempts = server.PairingService.GeneratePairingCode();
        for (var i = 1; i <= LanPairingService.MaxFailedAttempts; i++)
        {
            var wrongResp = await pinnedClient.PostAsJsonAsync("/api/v1/pairing/verify", new LanPairingVerifyRequest("ZZZZ-9999", "Caja-02"), JsonOptions);
            Assert.Equal(HttpStatusCode.Forbidden, wrongResp.StatusCode);
            var err = await wrongResp.Content.ReadFromJsonAsync<LanApiErrorResponse>(JsonOptions);
            Assert.Equal(i == LanPairingService.MaxFailedAttempts ? "pairing_attempts_exhausted" : "pairing_code_invalid", err!.Code);
        }

        var afterExhaustResp = await pinnedClient.PostAsJsonAsync("/api/v1/pairing/verify", new LanPairingVerifyRequest(ticketAttempts.FormattedCode, "Caja-02"), JsonOptions);
        Assert.Equal(HttpStatusCode.Forbidden, afterExhaustResp.StatusCode);
        var afterExhaustErr = await afterExhaustResp.Content.ReadFromJsonAsync<LanApiErrorResponse>(JsonOptions);
        Assert.Equal("pairing_disabled", afterExhaustErr!.Code);

        // 15. Concurrent verification of the same pairing code: strictly 1 succeeds, 3 fail.
        var ticketConcurrent = server.PairingService.GeneratePairingCode();
        using var barrier = new Barrier(4);
        var tasks = Enumerable.Range(0, 4).Select(idx => Task.Run(async () =>
        {
            barrier.SignalAndWait(TimeSpan.FromSeconds(5));
            using var c = LanTlsInspectionClient.CreatePinnedHttpClient("127.0.0.1", port, policy);
            var r = await c.PostAsJsonAsync("/api/v1/pairing/verify", new LanPairingVerifyRequest(ticketConcurrent.FormattedCode, $"Caja-{idx}"), JsonOptions);
            return r.StatusCode;
        })).ToArray();

        var statuses = await Task.WhenAll(tasks);
        Assert.Equal(1, statuses.Count(s => s == HttpStatusCode.OK));
        Assert.Equal(3, statuses.Count(s => s == HttpStatusCode.Forbidden));

        // Ensure pairing codes never appeared in logs.
        var allLogs = logger.GetCombinedLogText();
        Assert.DoesNotContain(ticket1.FormattedCode, allLogs, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(ticket1.FormattedCode.Replace("-", ""), allLogs, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(ticketConcurrent.FormattedCode, allLogs, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task LanAuth_Sessions_Expiry_Revocation_ConcurrentRaces_AndLocalSessionIsolation()
    {
        var dir = CreateSubDir("auth-sessions-races");
        var logger = new CapturingAppLogger();
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 29, 14, 0, 0, TimeSpan.Zero));
        SynchronizedPasswordHasher? syncHasher = null;

        var services = new ServiceCollection();
        services.AddTiendaBodegasServices(dir);
        services.AddOfflineTestExchangeRates();
        services.AddSingleton<IAppLogger>(logger);
        var originalHasherDescriptor = services.Last(d => d.ServiceType == typeof(IPasswordHasher));
        services.Remove(originalHasherDescriptor);
        services.AddSingleton<IPasswordHasher>(_ =>
        {
            syncHasher = new SynchronizedPasswordHasher(new Pbkdf2PasswordHasher());
            return syncHasher;
        });

        using var hostProvider = services.BuildServiceProvider();
        var localAuth = hostProvider.GetRequiredService<IAuthService>();
        var localUsers = hostProvider.GetRequiredService<IUserService>();
        var tracker = (SecurityRevisionTracker)hostProvider.GetRequiredService<ISessionRevocationSink>();

        var owner = localAuth.RegisterInitialAdministrator("owner", "Propietario", "OwnerPass1!");
        var empA = localUsers.CreateUser("empA", "Empleado A", "EmpPassA1!", UserRole.Seller);
        var empB = localUsers.CreateUser("empB", "Empleado B", "EmpPassB1!", UserRole.Seller);
        var empInactive = localUsers.CreateUser("empOff", "Empleado Off", "EmpPassOff1!", UserRole.Seller);
        localUsers.SetActive(empInactive.Id, false);
        var empLock = localUsers.CreateUser("empLock", "Empleado Lock", "EmpLock123!", UserRole.Seller);
        var empRace = localUsers.CreateUser("empRace", "Empleado Race", "EmpRace123!", UserRole.Seller);

        var localSessionChanges = 0;
        localAuth.CurrentUserChanged += _ => Interlocked.Increment(ref localSessionChanges);

        var configStore = new LanConfigurationStore(dir);
        var certManager = new LanCertificateManager(dir);
        var hostId = Guid.NewGuid();
        string spki;
        using (var cert = certManager.CreateHostCertificate(
            hostId,
            new LanCertificateSubjectNames(Array.Empty<string>(), new[] { IPAddress.Loopback })))
        {
            spki = cert.SpkiSha256Hex;
        }

        var port = GetFreeLoopbackPort();
        var options = CreateLoopbackOptions(hostId, port) with { LoginRateLimitPerMinute = 50 };
        await using var server = new LanHostServer(hostProvider, configStore, certManager, options, clock);
        Assert.Equal(LanHostState.Running, (await server.StartAsync()).State);

        var policy = new LanTlsPinValidationPolicy(spki, hostId, "127.0.0.1");
        using var client = LanTlsInspectionClient.CreatePinnedHttpClient("127.0.0.1", port, policy);

        // 16. Uniform invalid login responses (wrong password, nonexistent user, inactive user).
        var badPass = await client.PostAsJsonAsync("/api/v1/auth/login", new LanLoginRequest("empA", "WrongPass9!"), JsonOptions);
        var badUser = await client.PostAsJsonAsync("/api/v1/auth/login", new LanLoginRequest("ghostUser", "WrongPass9!"), JsonOptions);
        var badInactive = await client.PostAsJsonAsync("/api/v1/auth/login", new LanLoginRequest("empOff", "EmpPassOff1!"), JsonOptions);
        Assert.Equal(HttpStatusCode.Unauthorized, badPass.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, badUser.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, badInactive.StatusCode);
        var err1 = await badPass.Content.ReadFromJsonAsync<LanApiErrorResponse>(JsonOptions);
        var err2 = await badUser.Content.ReadFromJsonAsync<LanApiErrorResponse>(JsonOptions);
        var err3 = await badInactive.Content.ReadFromJsonAsync<LanApiErrorResponse>(JsonOptions);
        Assert.Equal(err1!.Message, err2!.Message);
        Assert.Equal(err1.Message, err3!.Message);

        // 17. Shared persisted lockout across remote HTTP (3 fails) + local WPF (2 fails) = locked (423).
        for (var i = 0; i < 3; i++)
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsJsonAsync("/api/v1/auth/login", new LanLoginRequest("empLock", "Wrong1!"), JsonOptions)).StatusCode);

        var authenticator = hostProvider.GetRequiredService<ICredentialAuthenticator>();
        Assert.Throws<InvalidOperationException>(() => authenticator.AuthenticateCredentials("empLock", "Wrong2!"));
        Assert.Throws<InvalidOperationException>(() => authenticator.AuthenticateCredentials("empLock", "Wrong3!"));

        var lockedResp = await client.PostAsJsonAsync("/api/v1/auth/login", new LanLoginRequest("empLock", "EmpLock123!"), JsonOptions);
        Assert.Equal(HttpStatusCode.Locked, lockedResp.StatusCode);
        var lockedErr = await lockedResp.Content.ReadFromJsonAsync<LanApiErrorResponse>(JsonOptions);
        Assert.Equal("account_locked", lockedErr!.Code);

        // 18, 19 & 20. Two employees logged in simultaneously; local owner session untouched; /auth/me reflects exact live identity & permissions.
        var loginA = await LoginAsync(client, "empA", "EmpPassA1!", "Caja-A");
        var loginB = await LoginAsync(client, "empB", "EmpPassB1!", "Caja-B");
        Assert.NotEqual(loginA.AccessToken, loginB.AccessToken);
        Assert.Equal(owner.UserGuid, localAuth.CurrentUser!.UserGuid);
        Assert.Equal(0, localSessionChanges);

        var meA = await GetMeAsync(client, loginA.AccessToken);
        var meB = await GetMeAsync(client, loginB.AccessToken);
        Assert.Equal(empA.UserGuid, meA.User.UserGuid);
        Assert.False(meA.User.IsOwner);
        Assert.False(meA.User.Permissions.CanAuthorizeCreditLines);
        Assert.Equal(empB.UserGuid, meB.User.UserGuid);
        Assert.False(meB.User.Permissions.CanManageCatalog);

        // 34. Concurrent /api/v1/auth/me requests with distinct tokens resolve isolated Scoped identities without cross-contamination.
        using (var concurrentMeBarrier = new Barrier(2))
        {
            var tMeA = Task.Run(async () =>
            {
                concurrentMeBarrier.SignalAndWait(TimeSpan.FromSeconds(5));
                return await GetMeAsync(client, loginA.AccessToken);
            });
            var tMeB = Task.Run(async () =>
            {
                concurrentMeBarrier.SignalAndWait(TimeSpan.FromSeconds(5));
                return await GetMeAsync(client, loginB.AccessToken);
            });

            var resultsMe = await Task.WhenAll(tMeA, tMeB);
            Assert.Equal(empA.UserGuid, resultsMe[0].User.UserGuid);
            Assert.Equal(empB.UserGuid, resultsMe[1].User.UserGuid);
            Assert.NotEqual(resultsMe[0].SessionId, resultsMe[1].SessionId);
            Assert.Equal(owner.UserGuid, localAuth.CurrentUser!.UserGuid);
        }

        // Owner login reflects exclusive IsOwner credit governance permissions (distinct from sellers).
        var loginOwner = await LoginAsync(client, "owner", "OwnerPass1!", "Caja-Owner");
        var meOwner = await GetMeAsync(client, loginOwner.AccessToken);
        Assert.Equal(owner.UserGuid, meOwner.User.UserGuid);
        Assert.True(meOwner.User.IsOwner);
        Assert.True(meOwner.User.Permissions.CanAuthorizeCreditLines);
        Assert.True(meOwner.User.Permissions.CanConfigureCreditFinancing);
        Assert.True(meOwner.User.Permissions.CanViewGlobalCreditFinancials);
        Assert.True(meOwner.User.Permissions.CanManageCatalog);
        await SendWithBearerAsync(client, HttpMethod.Post, "/api/v1/auth/logout", loginOwner.AccessToken);

        // Live persisted user change in SQLite is immediately reflected on /api/v1/auth/me without re-login.
        var uow = hostProvider.GetRequiredService<IUnitOfWork>();
        var userRepo = hostProvider.GetRequiredService<IUserRepository>();
        uow.ExecuteInTransaction(() =>
        {
            var persistedB = userRepo.GetById(empB.Id)!;
            var renamedB = new User(
                persistedB.Username,
                "Empleado B Actualizado",
                persistedB.PasswordHash,
                persistedB.Role,
                persistedB.IsActive,
                persistedB.CreatedAtUtc,
                persistedB.UserGuid,
                persistedB.RecoveryKeyHash,
                persistedB.RecoveryFailedAttempts,
                persistedB.RecoveryLockedUntilUtc,
                persistedB.FailedLoginAttempts,
                persistedB.LoginLockedUntilUtc,
                persistedB.IsOwner);
            renamedB.AssignId(persistedB.Id);
            userRepo.Update(renamedB);
        });
        var meBUpdated = await GetMeAsync(client, loginB.AccessToken);
        Assert.Equal("Empleado B Actualizado", meBUpdated.User.DisplayName);
        Assert.False(meBUpdated.User.IsOwner);
        Assert.False(meBUpdated.User.Permissions.CanAuthorizeCreditLines);

        // 21. Missing, malformed, and unknown Bearer tokens are rejected (401).
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/v1/auth/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", "short")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", new string('x', 43))).StatusCode);

        // 24. Individual logout revokes ONLY empA's token; empB and local owner remain active.
        var logoutA = await SendWithBearerAsync(client, HttpMethod.Post, "/api/v1/auth/logout", loginA.AccessToken);
        Assert.Equal(HttpStatusCode.OK, logoutA.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", loginA.AccessToken)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", loginB.AccessToken)).StatusCode);
        Assert.Equal(owner.UserGuid, localAuth.CurrentUser!.UserGuid);

        // 22. Idle timeout (> 4h) expires inactive session via deterministic TimeProvider.
        var loginIdle = await LoginAsync(client, "empA", "EmpPassA1!", "Caja-Idle");
        clock.Advance(LanSessionStore.IdleTimeout + TimeSpan.FromSeconds(1));
        var idleExpiredResp = await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", loginIdle.AccessToken);
        Assert.Equal(HttpStatusCode.Unauthorized, idleExpiredResp.StatusCode);
        Assert.Equal("session_expired", (await idleExpiredResp.Content.ReadFromJsonAsync<LanApiErrorResponse>(JsonOptions))!.Code);

        // 23. Absolute timeout (> 12h) expires even an actively-touched session.
        var loginAbs = await LoginAsync(client, "empA", "EmpPassA1!", "Caja-Abs");
        for (var step = 0; step < 5; step++)
        {
            clock.Advance(TimeSpan.FromHours(2));
            Assert.Equal(HttpStatusCode.OK, (await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", loginAbs.AccessToken)).StatusCode);
        }

        clock.Advance(TimeSpan.FromHours(2) + TimeSpan.FromSeconds(1));
        var absExpiredResp = await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", loginAbs.AccessToken);
        Assert.Equal(HttpStatusCode.Unauthorized, absExpiredResp.StatusCode);
        Assert.Equal("session_expired", (await absExpiredResp.Content.ReadFromJsonAsync<LanApiErrorResponse>(JsonOptions))!.Code);

        // 25 & 27. Deactivating revokes immediately; reactivating NEVER revives prior token (even if an external listener throws!).
        using var throwingSub = tracker.Subscribe(
            onUserSecurityChanged: _ => throw new InvalidOperationException("Fallo simulado de listener externo."),
            onAllSessionsRevoked: _ => { });

        var loginDeact = await LoginAsync(client, "empA", "EmpPassA1!", "Caja-Deact");
        Assert.Equal(HttpStatusCode.OK, (await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", loginDeact.AccessToken)).StatusCode);

        localUsers.SetActive(empA.Id, false);
        Assert.Equal(HttpStatusCode.Unauthorized, (await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", loginDeact.AccessToken)).StatusCode);

        localUsers.SetActive(empA.Id, true);
        Assert.Equal(HttpStatusCode.Unauthorized, (await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", loginDeact.AccessToken)).StatusCode);

        // 26. Password reset invalidates all existing sessions immediately.
        var loginReset = await LoginAsync(client, "empA", "EmpPassA1!", "Caja-Reset");
        Assert.Equal(HttpStatusCode.OK, (await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", loginReset.AccessToken)).StatusCode);

        localUsers.ResetPassword(empA.Id, "EmpPassA2!");
        Assert.Equal(HttpStatusCode.Unauthorized, (await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", loginReset.AccessToken)).StatusCode);

        // 29. Deterministic concurrent race: login completes PBKDF2, user is deactivated before issuance -> rejected with 401 and 0 sessions issued.
        var storedRaceHash = hostProvider.GetRequiredService<IUserRepository>().GetById(empRace.Id)!.PasswordHash;
        syncHasher!.ArmPauseForTargetHash(storedRaceHash);
        var sessionsBeforeRace = server.SessionStore.ActiveSessionCount;

        var loginRaceTask = client.PostAsJsonAsync("/api/v1/auth/login", new LanLoginRequest("empRace", "EmpRace123!", "Caja-Race"), JsonOptions);
        Assert.True(syncHasher.WaitUntilVerifyEntered(TimeSpan.FromSeconds(5)));

        localUsers.SetActive(empRace.Id, false);
        syncHasher.ReleaseVerify();

        var loginRaceResp = await loginRaceTask.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(HttpStatusCode.Unauthorized, loginRaceResp.StatusCode);
        Assert.Equal(sessionsBeforeRace, server.SessionStore.ActiveSessionCount);

        // 30. Rolled-back security mutation produces ZERO revocations and preserves active session.
        var loginRollback = await LoginAsync(client, "empA", "EmpPassA2!", "Caja-Rollback");
        var failingUsers = new UserManagementManager(
            new FailingUpdateUserRepository(hostProvider.GetRequiredService<IUserRepository>()),
            hostProvider.GetRequiredService<IPasswordHasher>(),
            localAuth,
            hostProvider.GetRequiredService<IUnitOfWork>(),
            hostProvider.GetRequiredService<ISessionRevocationSink>());

        Assert.Throws<IOException>(() => failingUsers.SetActive(empA.Id, false));
        Assert.Equal(HttpStatusCode.OK, (await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", loginRollback.AccessToken)).StatusCode);

        // 28. Server Stop + Restart invalidates all prior in-memory sessions.
        await server.StopAsync();
        Assert.Equal(LanHostState.Running, (await server.StartAsync()).State);
        Assert.Equal(HttpStatusCode.Unauthorized, (await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", loginRollback.AccessToken)).StatusCode);
        Assert.Equal(0, server.SessionStore.ActiveSessionCount);

        // 37 & 38. Logs contain zero raw tokens, zero passwords, and zero private key markers.
        var combinedLogs = logger.GetCombinedLogText();
        Assert.DoesNotContain(loginA.AccessToken, combinedLogs, StringComparison.Ordinal);
        Assert.DoesNotContain(loginB.AccessToken, combinedLogs, StringComparison.Ordinal);
        Assert.DoesNotContain(loginDeact.AccessToken, combinedLogs, StringComparison.Ordinal);
        Assert.DoesNotContain(loginRollback.AccessToken, combinedLogs, StringComparison.Ordinal);
        Assert.DoesNotContain("EmpPassA1!", combinedLogs, StringComparison.Ordinal);
        Assert.DoesNotContain("EmpPassA2!", combinedLogs, StringComparison.Ordinal);
        Assert.DoesNotContain("OwnerPass1!", combinedLogs, StringComparison.Ordinal);
        Assert.DoesNotContain("BEGIN PRIVATE KEY", combinedLogs, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task LanOperationalLimits_OriginFiltering_GracefulShutdown_MaintenanceRestore_AndSqliteV30()
    {
        var dir = CreateSubDir("limits-shutdown-restore");
        var logger = new CapturingAppLogger();
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 29, 16, 0, 0, TimeSpan.Zero));
        using var hostProvider = BuildHostProvider(dir, logger);

        var localAuth = hostProvider.GetRequiredService<IAuthService>();
        var localUsers = hostProvider.GetRequiredService<IUserService>();
        var backupService = hostProvider.GetRequiredService<IDatabaseBackupService>();

        var owner = localAuth.RegisterInitialAdministrator("owner", "Propietario", "OwnerPass1!");
        var emp = localUsers.CreateUser("emp1", "Empleado Uno", "EmpPass123!", UserRole.Seller);

        var configStore = new LanConfigurationStore(dir);
        var certManager = new LanCertificateManager(dir);
        var hostId = Guid.NewGuid();
        string spki;
        using (var cert = certManager.CreateHostCertificate(
            hostId,
            new LanCertificateSubjectNames(Array.Empty<string>(), new[] { IPAddress.Loopback })))
        {
            spki = cert.SpkiSha256Hex;
        }

        // Deterministic hook to hold an in-flight /api/v1/auth/me request during shutdown & maintenance tests.
        ManualResetEventSlim? hookEntered = null;
        ManualResetEventSlim? hookRelease = null;

        var port = GetFreeLoopbackPort();
        var options = CreateLoopbackOptions(hostId, port) with
        {
            LoginRateLimitPerMinute = 10,
            PairingRateLimitPerMinute = 5,
            ShutdownGracePeriod = TimeSpan.FromSeconds(2),
            TestRequestBarrierHook = async (_, ct) =>
            {
                var entered = Interlocked.Exchange(ref hookEntered, null);
                var release = hookRelease;
                if (entered != null && release != null)
                {
                    entered.Set();
                    await Task.Run(() => release.Wait(TimeSpan.FromSeconds(10)), ct);
                }
            }
        };

        await using var server = new LanHostServer(hostProvider, configStore, certManager, options, clock);
        Assert.Equal(LanHostState.Running, (await server.StartAsync()).State);

        var policy = new LanTlsPinValidationPolicy(spki, hostId, "127.0.0.1");
        using var client = LanTlsInspectionClient.CreatePinnedHttpClient("127.0.0.1", port, policy);

        // 32. Origin filtering rules: private LAN allowed, public IPs rejected; spoofed X-Forwarded-For ignored.
        Assert.True(LanNetworkGuard.IsAllowedRemoteOrigin(IPAddress.Parse("192.168.1.44"), allowLoopbackForTesting: false));
        Assert.True(LanNetworkGuard.IsAllowedRemoteOrigin(IPAddress.Parse("10.10.0.5"), allowLoopbackForTesting: false));
        Assert.True(LanNetworkGuard.IsAllowedRemoteOrigin(IPAddress.Parse("172.16.8.2"), allowLoopbackForTesting: false));
        Assert.False(LanNetworkGuard.IsAllowedRemoteOrigin(IPAddress.Parse("8.8.8.8"), allowLoopbackForTesting: false));
        Assert.False(LanNetworkGuard.IsAllowedRemoteOrigin(IPAddress.Parse("203.0.113.25"), allowLoopbackForTesting: true));
        Assert.False(LanNetworkGuard.IsAllowedRemoteOrigin(null, allowLoopbackForTesting: true));

        // 33. Oversized payload (> 64 KB) rejected with 413 payload_too_large on auth/pairing endpoints.
        var bigPayload = "{\"username\":\"emp1\",\"password\":\"" + new string('A', 70 * 1024) + "\"}";
        using (var bigReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/login")
        {
            Content = new StringContent(bigPayload, Encoding.UTF8, "application/json")
        })
        {
            var bigResp = await client.SendAsync(bigReq);
            Assert.Equal(HttpStatusCode.RequestEntityTooLarge, bigResp.StatusCode);
            var bigErr = await bigResp.Content.ReadFromJsonAsync<LanApiErrorResponse>(JsonOptions);
            Assert.Equal("payload_too_large", bigErr!.Code);
        }

        // 31a. Pairing rate limit: 5/min allowed, 6th rejected with 429 + Retry-After even if X-Forwarded-For is spoofed!
        for (var i = 0; i < 5; i++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, "/api/v1/pairing/verify")
            {
                Content = JsonContent.Create(new LanPairingVerifyRequest("AAAA-BBBB"), options: JsonOptions)
            };
            req.Headers.Add("X-Forwarded-For", $"192.168.1.{10 + i}");
            req.Headers.Add("X-Real-IP", $"10.0.0.{10 + i}");
            var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
        }

        using (var sixthPairReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/pairing/verify")
        {
            Content = JsonContent.Create(new LanPairingVerifyRequest("AAAA-BBBB"), options: JsonOptions)
        })
        {
            sixthPairReq.Headers.Add("X-Forwarded-For", "192.168.99.99");
            var sixthPairResp = await client.SendAsync(sixthPairReq);
            Assert.Equal(HttpStatusCode.TooManyRequests, sixthPairResp.StatusCode);
            Assert.True(sixthPairResp.Headers.Contains("Retry-After"));
        }

        // 31b. Login rate limit: 10/min total (attempt #1 was the 413 probe above, #2 is validLogin, #3..#10 are 8 failed logins -> 11th returns 429 even with spoofed X-Forwarded-For).
        var validLogin = await LoginAsync(client, "emp1", "EmpPass123!", "Caja-1");
        for (var i = 2; i < 10; i++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/login")
            {
                Content = JsonContent.Create(new LanLoginRequest($"no-such-user-{i}", "Pass123!"), options: JsonOptions)
            };
            req.Headers.Add("X-Forwarded-For", $"10.0.1.{i}");
            var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
        }

        using (var eleventhLogin = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/login")
        {
            Content = JsonContent.Create(new LanLoginRequest("no-such-user-11", "Pass123!"), options: JsonOptions)
        })
        {
            eleventhLogin.Headers.Add("X-Forwarded-For", "172.16.0.99");
            var eleventhResp = await client.SendAsync(eleventhLogin);
            Assert.Equal(HttpStatusCode.TooManyRequests, eleventhResp.StatusCode);
            Assert.True(eleventhResp.Headers.Contains("Retry-After"));
        }

        // Advance clock 61s to reset fixed rate-limit window for subsequent maintenance/shutdown checks.
        clock.Advance(TimeSpan.FromSeconds(61));

        // 36. Coordinated backup-restore maintenance mode: drains active request, blocks new with 503, restores real SQLite backup, revokes all sessions permanently.
        var backupFile = Path.Combine(dir, "pre-restore-backup.db");
        backupService.CreateBackup(backupFile);

        hookEntered = new ManualResetEventSlim(false);
        hookRelease = new ManualResetEventSlim(false);
        var inFlightMaintTask = SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", validLogin.AccessToken);
        Assert.True(hookEntered.Wait(TimeSpan.FromSeconds(5)));

        var enterMaintTask = server.EnterMaintenanceModeAsync(SessionRevocationReason.DatabaseRestored);

        // Wait briefly until admission gate flips to maintenance (deterministic poll up to 2s).
        HttpResponseMessage? rejectedDuringMaint = null;
        for (var attempt = 0; attempt < 40; attempt++)
        {
            var probe = await client.GetAsync("/api/v1/health");
            if (probe.StatusCode == HttpStatusCode.ServiceUnavailable)
            {
                rejectedDuringMaint = probe;
                break;
            }

            await Task.Delay(25);
        }

        Assert.NotNull(rejectedDuringMaint);
        var maintErr = await rejectedDuringMaint!.Content.ReadFromJsonAsync<LanApiErrorResponse>(JsonOptions);
        Assert.Equal("host_maintenance", maintErr!.Code);

        // Release in-flight request -> completes 200 OK -> maintenance finishes draining cleanly.
        hookRelease.Set();
        var inFlightMaintResp = await inFlightMaintTask.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(HttpStatusCode.OK, inFlightMaintResp.StatusCode);

        await using (await enterMaintTask.WaitAsync(TimeSpan.FromSeconds(5)))
        {
            Assert.True(server.CurrentState.IsInMaintenance);
            Assert.Equal(0, server.SessionStore.ActiveSessionCount);
            backupService.RestoreBackup(backupFile);
        }

        Assert.False(server.CurrentState.IsInMaintenance);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/v1/health")).StatusCode);
        // Pre-restore session stays permanently revoked even after exiting maintenance.
        Assert.Equal(HttpStatusCode.Unauthorized, (await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", validLogin.AccessToken)).StatusCode);

        // Fresh login after restore succeeds.
        var postRestoreLogin = await LoginAsync(client, "emp1", "EmpPass123!", "Caja-PostRestore");

        // 35. Coordinated graceful shutdown with active request: new requests rejected 503, active completes 200, host SQLite/local session remain intact.
        hookEntered = new ManualResetEventSlim(false);
        hookRelease = new ManualResetEventSlim(false);
        var inFlightStopTask = SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", postRestoreLogin.AccessToken);
        Assert.True(hookEntered.Wait(TimeSpan.FromSeconds(5)));

        var stopTask = server.StopAsync();

        HttpResponseMessage? rejectedDuringStop = null;
        for (var attempt = 0; attempt < 40; attempt++)
        {
            var probe = await client.GetAsync("/api/v1/health");
            if (probe.StatusCode == HttpStatusCode.ServiceUnavailable)
            {
                rejectedDuringStop = probe;
                break;
            }

            await Task.Delay(25);
        }

        Assert.NotNull(rejectedDuringStop);
        var stopErr = await rejectedDuringStop!.Content.ReadFromJsonAsync<LanApiErrorResponse>(JsonOptions);
        Assert.Equal("host_shutting_down", stopErr!.Code);

        hookRelease.Set();
        Assert.Equal(HttpStatusCode.OK, (await inFlightStopTask.WaitAsync(TimeSpan.FromSeconds(5))).StatusCode);
        var finalStopState = await stopTask.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(LanHostState.Stopped, finalStopState.State);

        // Shared host dependencies (SQLite, local AuthManager) were NOT prematurely disposed by Kestrel shutdown.
        Assert.Equal(owner.UserGuid, localAuth.CurrentUser!.UserGuid);
        Assert.NotNull(localAuth.EnsureActiveSessionUser());

        // 39. SQLite schema remains strictly v30 with zero v31 migrations.
        var dataContext = hostProvider.GetRequiredService<SqliteDataContext>();
        var appliedVersions = SqliteSchemaMigrator.GetAppliedVersions(dataContext).ToArray();
        Assert.Equal(Enumerable.Range(1, 30).ToArray(), appliedVersions);
    }

    [Fact]
    public async Task L2CF01_DelayedRevocationNotifications_AndFailedIssuanceTransaction_NeverLeaveTokenUsable()
    {
        var dir = CreateSubDir("l2-c-f01");
        var logger = new CapturingAppLogger();
        var innerTracker = new SecurityRevisionTracker();
        var blockingSink = new HoldingRevocationSink(innerTracker);

        var services = new ServiceCollection();
        services.AddTiendaBodegasServices(dir);
        services.AddOfflineTestExchangeRates();
        services.AddSingleton<IAppLogger>(logger);
        // Replace ISessionRevocationSink with a deterministic gate that holds post-commit notifications before reaching SecurityRevisionTracker.
        foreach (var existing in services.Where(d => d.ServiceType == typeof(ISessionRevocationSink)).ToList())
            services.Remove(existing);
        services.AddSingleton<ISessionRevocationSink>(blockingSink);

        using var hostProvider = services.BuildServiceProvider();
        var localAuth = hostProvider.GetRequiredService<IAuthService>();
        var localUsers = hostProvider.GetRequiredService<IUserService>();
        var userRepo = hostProvider.GetRequiredService<IUserRepository>();
        var authenticator = hostProvider.GetRequiredService<ICredentialAuthenticator>();
        var unitOfWork = hostProvider.GetRequiredService<IUnitOfWork>();

        localAuth.RegisterInitialAdministrator("owner", "Propietario", "OwnerPass1!");
        var emp = localUsers.CreateUser("empF01", "Empleado F01", "EmpPassF01!", UserRole.Seller);

        var configStore = new LanConfigurationStore(dir);
        var certManager = new LanCertificateManager(dir);
        var hostId = Guid.NewGuid();
        string spki;
        using (var cert = certManager.CreateHostCertificate(
            hostId,
            new LanCertificateSubjectNames(Array.Empty<string>(), new[] { IPAddress.Loopback })))
        {
            spki = cert.SpkiSha256Hex;
        }

        var port = GetFreeLoopbackPort();
        var options = CreateLoopbackOptions(hostId, port) with { LoginRateLimitPerMinute = 50 };
        await using var server = new LanHostServer(hostProvider, configStore, certManager, options);
        Assert.Equal(LanHostState.Running, (await server.StartAsync()).State);

        var policy = new LanTlsPinValidationPolicy(spki, hostId, "127.0.0.1");
        using var client = LanTlsInspectionClient.CreatePinnedHttpClient("127.0.0.1", port, policy);

        // 1. Authenticate employee and confirm token T1 works over real HTTPS.
        var loginT1 = await LoginAsync(client, "empF01", "EmpPassF01!", "Caja-F01");
        Assert.Equal(HttpStatusCode.OK, (await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", loginT1.AccessToken)).StatusCode);

        // 2 & 3. Commit deactivation in SQLite while holding the post-commit revocation notification deterministically.
        var deactGate = blockingSink.ArmHold();
        var deactivateTask = Task.Run(() => localUsers.SetActive(emp.Id, false));
        Assert.True(deactGate.Entered.Wait(TimeSpan.FromSeconds(5)));
        Assert.False(userRepo.GetById(emp.Id)!.IsActive);

        // 4. Commit reactivation in SQLite while the deactivation notification is STILL pending (and hold reactivation notification too).
        var reactGate = blockingSink.ArmHold();
        var reactivateTask = Task.Run(() => localUsers.SetActive(emp.Id, true));
        Assert.True(reactGate.Entered.Wait(TimeSpan.FromSeconds(5)));

        // Both SQLite commits succeeded (IsActive is back to true), yet NEITHER post-commit notification has updated SecurityRevisionTracker.
        Assert.True(userRepo.GetById(emp.Id)!.IsActive);
        Assert.Equal(0L, innerTracker.GetUserSecurityRevision(emp.UserGuid));

        // 5. Real HTTPS request with pre-deactivation token T1 MUST be rejected (401) even while notifications are still held.
        var staleResp = await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", loginT1.AccessToken);
        Assert.Equal(HttpStatusCode.Unauthorized, staleResp.StatusCode);

        // 6. Release both held post-commit notifications -> both complete cleanly without deadlocks.
        deactGate.Release.Set();
        reactGate.Release.Set();
        await Task.WhenAll(deactivateTask, reactivateTask).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(2L, innerTracker.GetUserSecurityRevision(emp.UserGuid));

        // Prior token T1 stays rejected after notifications drain.
        Assert.Equal(HttpStatusCode.Unauthorized, (await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", loginT1.AccessToken)).StatusCode);

        // 7. A brand-new legitimate login works cleanly with the new persisted security version.
        var loginT2 = await LoginAsync(client, "empF01", "EmpPassF01!", "Caja-F01-New");
        var meT2 = await GetMeAsync(client, loginT2.AccessToken);
        Assert.Equal(emp.UserGuid, meT2.User.UserGuid);

        // Part B: Session registered during AuthorizeSessionIssuance inside a failing/rolled-back transaction MUST never become usable or leak.
        var activeBeforeRollback = server.SessionStore.ActiveSessionCount;
        var authForRollback = authenticator.AuthenticateCredentials("empF01", "EmpPassF01!");
        string? rolledBackToken = null;

        Assert.Throws<InvalidOperationException>(() =>
        {
            unitOfWork.ExecuteInTransaction(() =>
            {
                var issued = server.SessionStore.IssueSession(authenticator, authForRollback, "Caja-Uncommitted");
                rolledBackToken = issued.AccessToken;

                // While the authorizing SQLite transaction has NOT yet committed, the session is NOT usable and not counted as active.
                Assert.False(server.SessionStore.TryValidateToken(rolledBackToken, out _, out _));
                Assert.Equal(activeBeforeRollback, server.SessionStore.ActiveSessionCount);

                throw new InvalidOperationException("Fallo simulado antes de commit de transacción externa.");
            });
        });

        Assert.False(string.IsNullOrWhiteSpace(rolledBackToken));
        Assert.False(server.SessionStore.TryValidateToken(rolledBackToken!, out _, out _));
        Assert.Equal(activeBeforeRollback, server.SessionStore.ActiveSessionCount);
        Assert.Equal(HttpStatusCode.Unauthorized, (await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", rolledBackToken!)).StatusCode);
    }

    [Fact]
    public async Task L2CF02_DirectRestoreBackup_CoordinatesActiveKestrelMaintenance_AndRecoversOnFailure()
    {
        var dir = CreateSubDir("l2-c-f02");
        var logger = new CapturingAppLogger();
        using var hostProvider = BuildHostProvider(dir, logger);

        var localAuth = hostProvider.GetRequiredService<IAuthService>();
        var localUsers = hostProvider.GetRequiredService<IUserService>();
        var backupService = hostProvider.GetRequiredService<IDatabaseBackupService>();
        var dataContext = hostProvider.GetRequiredService<SqliteDataContext>();
        var restoreCoordinator = hostProvider.GetRequiredService<IDatabaseRestoreCoordinator>();

        localAuth.RegisterInitialAdministrator("owner", "Propietario", "OwnerPass1!");
        localUsers.CreateUser("empF02", "Empleado F02", "EmpPassF02!", UserRole.Seller);

        var backupFile = Path.Combine(dir, "direct-restore-snapshot.db");
        backupService.CreateBackup(backupFile);

        var configStore = new LanConfigurationStore(dir);
        var certManager = new LanCertificateManager(dir);
        var hostId = Guid.NewGuid();
        string spki;
        using (var cert = certManager.CreateHostCertificate(
            hostId,
            new LanCertificateSubjectNames(Array.Empty<string>(), new[] { IPAddress.Loopback })))
        {
            spki = cert.SpkiSha256Hex;
        }

        ManualResetEventSlim? hookEntered = null;
        ManualResetEventSlim? hookRelease = null;

        var port = GetFreeLoopbackPort();
        var options = CreateLoopbackOptions(hostId, port) with
        {
            LoginRateLimitPerMinute = 50,
            ShutdownGracePeriod = TimeSpan.FromSeconds(2),
            TestRequestBarrierHook = async (_, ct) =>
            {
                var entered = Interlocked.Exchange(ref hookEntered, null);
                var release = hookRelease;
                if (entered != null && release != null)
                {
                    entered.Set();
                    await Task.Run(() => release.Wait(TimeSpan.FromSeconds(10)), ct);
                }
            }
        };

        await using var server = new LanHostServer(hostProvider, configStore, certManager, options);
        Assert.Equal(LanHostState.Running, (await server.StartAsync()).State);

        var policy = new LanTlsPinValidationPolicy(spki, hostId, "127.0.0.1");
        using var client = LanTlsInspectionClient.CreatePinnedHttpClient("127.0.0.1", port, policy);

        // Part A: Direct RestoreBackup() while Kestrel is Running with an active in-flight HTTP request MUST suspend admission,
        // wait for the active request to drain, revoke sessions BEFORE live overwrite, and recover admission afterwards.
        var loginBeforeDirect = await LoginAsync(client, "empF02", "EmpPassF02!", "Caja-Direct");
        hookEntered = new ManualResetEventSlim(false);
        hookRelease = new ManualResetEventSlim(false);

        var inFlightTask = SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", loginBeforeDirect.AccessToken);
        Assert.True(hookEntered.Wait(TimeSpan.FromSeconds(5)));

        // Direct call (without calling server.EnterMaintenanceModeAsync manually).
        var directRestoreTask = Task.Run(() => backupService.RestoreBackup(backupFile));

        // Admission must switch to 503 host_maintenance while RestoreBackup waits for the active request to drain.
        HttpResponseMessage? maintProbe = null;
        for (var attempt = 0; attempt < 80; attempt++)
        {
            var probe = await client.GetAsync("/api/v1/health");
            if (probe.StatusCode == HttpStatusCode.ServiceUnavailable)
            {
                maintProbe = probe;
                break;
            }

            await Task.Delay(25);
        }

        Assert.NotNull(maintProbe);
        var maintErr = await maintProbe!.Content.ReadFromJsonAsync<LanApiErrorResponse>(JsonOptions);
        Assert.Equal("host_maintenance", maintErr!.Code);
        // Live restore has NOT completed because the active in-flight HTTP request is still draining.
        Assert.False(directRestoreTask.IsCompleted);

        // Release in-flight request -> completes 200 OK -> direct restore finishes cleanly and re-enables admission.
        hookRelease.Set();
        Assert.Equal(HttpStatusCode.OK, (await inFlightTask.WaitAsync(TimeSpan.FromSeconds(5))).StatusCode);
        await directRestoreTask.WaitAsync(TimeSpan.FromSeconds(10));

        Assert.False(server.CurrentState.IsInMaintenance);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/v1/health")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", loginBeforeDirect.AccessToken)).StatusCode);

        // Part B: Failed direct restore during live replacement triggers automatic rollback while STILL under maintenance,
        // then recovers Kestrel cleanly to operational state without leaving host stuck in 503.
        var loginBeforeFail = await LoginAsync(client, "empF02", "EmpPassF02!", "Caja-BeforeFail");
        var observedMaintenanceDuringLiveWrite = false;
        var observedSessionsDuringLiveWrite = -1;
        var restoredEventFired = false;

        var failingBackupService = new SqliteBackupService(
            dataContext,
            logger,
            localAuth,
            liveRestoreHook: _ =>
            {
                observedMaintenanceDuringLiveWrite = server.CurrentState.IsInMaintenance;
                observedSessionsDuringLiveWrite = server.SessionStore.ActiveSessionCount;
                throw new IOException("Fallo simulado durante sustitución en vivo.");
            },
            restoreCoordinator: restoreCoordinator);
        failingBackupService.DatabaseRestored += () => restoredEventFired = true;

        Assert.Throws<IOException>(() => failingBackupService.RestoreBackup(backupFile));

        Assert.True(observedMaintenanceDuringLiveWrite);
        Assert.Equal(0, observedSessionsDuringLiveWrite);
        Assert.False(restoredEventFired);
        Assert.False(server.CurrentState.IsInMaintenance);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/v1/health")).StatusCode);
        // Pre-attempt token remains revoked; fresh login succeeds cleanly on rolled-back database.
        Assert.Equal(HttpStatusCode.Unauthorized, (await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", loginBeforeFail.AccessToken)).StatusCode);
        var loginAfterRollback = await LoginAsync(client, "empF02", "EmpPassF02!", "Caja-AfterRollback");
        Assert.Equal(HttpStatusCode.OK, (await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", loginAfterRollback.AccessToken)).StatusCode);

        // Part C: Invalid backup file fails in staging before touching live data or disrupting active Kestrel sessions.
        var corruptBackup = Path.Combine(dir, "not-a-sqlite.db");
        File.WriteAllText(corruptBackup, "invalid-content", Encoding.UTF8);
        Assert.Throws<InvalidOperationException>(() => backupService.RestoreBackup(corruptBackup));
        Assert.False(server.CurrentState.IsInMaintenance);
        Assert.Equal(HttpStatusCode.OK, (await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", loginAfterRollback.AccessToken)).StatusCode);
    }

    private static LanHostRuntimeOptions CreateLoopbackOptions(Guid hostId, int port) =>
        new()
        {
            AllowLoopbackForTesting = true,
            TestHostConfigurationOverride = new LanHostConfiguration(
                HostId: hostId.ToString("D"),
                Port: port,
                SelectedInterfaceId: LanNetworkGuard.LoopbackTestInterfaceId,
                BindAddress: "127.0.0.1")
        };

    private static async Task<LanLoginResponse> LoginAsync(HttpClient client, string username, string password, string machineName)
    {
        var resp = await client.PostAsJsonAsync("/api/v1/auth/login", new LanLoginRequest(username, password, machineName), JsonOptions);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var body = await resp.Content.ReadFromJsonAsync<LanLoginResponse>(JsonOptions);
        Assert.NotNull(body);
        Assert.Equal("Bearer", body!.TokenType);
        Assert.False(string.IsNullOrWhiteSpace(body.AccessToken));
        return body;
    }

    private static async Task<LanMeResponse> GetMeAsync(HttpClient client, string token)
    {
        var resp = await SendWithBearerAsync(client, HttpMethod.Get, "/api/v1/auth/me", token);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var body = await resp.Content.ReadFromJsonAsync<LanMeResponse>(JsonOptions);
        Assert.NotNull(body);
        return body!;
    }

    private static Task<HttpResponseMessage> SendWithBearerAsync(HttpClient client, HttpMethod method, string path, string token)
    {
        var req = new HttpRequestMessage(method, path);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client.SendAsync(req);
    }

    private static int GetFreeLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static ServiceProvider BuildHostProvider(string dataDirectory, IAppLogger? logger = null)
    {
        var services = new ServiceCollection();
        services.AddTiendaBodegasServices(dataDirectory);
        services.AddOfflineTestExchangeRates();
        if (logger != null)
            services.AddSingleton(logger);

        return services.BuildServiceProvider();
    }

    private string CreateSubDir(string name)
    {
        var path = Path.Combine(_tempRoot, name);
        Directory.CreateDirectory(path);
        return path;
    }

    private sealed class ManualTimeProvider(DateTimeOffset startUtc) : TimeProvider
    {
        private long _ticks = startUtc.UtcTicks;

        public override DateTimeOffset GetUtcNow() =>
            new(Interlocked.Read(ref _ticks), TimeSpan.Zero);

        public void Advance(TimeSpan delta) =>
            Interlocked.Add(ref _ticks, delta.Ticks);
    }

    private sealed class CapturingAppLogger : IAppLogger
    {
        private readonly ConcurrentQueue<string> _entries = new();

        public void Info(string message) => _entries.Enqueue($"INFO: {message}");
        public void Warning(string message) => _entries.Enqueue($"WARN: {message}");
        public void Error(string message, Exception? exception = null) =>
            _entries.Enqueue($"ERROR: {message} {exception?.Message}");

        public string GetCombinedLogText() => string.Join(Environment.NewLine, _entries);
    }

    private sealed class SynchronizedPasswordHasher(IPasswordHasher inner) : IPasswordHasher
    {
        private string? _targetHash;
        private ManualResetEventSlim? _entered;
        private ManualResetEventSlim? _release;

        public void ArmPauseForTargetHash(string targetHash)
        {
            _targetHash = targetHash;
            _entered = new ManualResetEventSlim(false);
            _release = new ManualResetEventSlim(false);
        }

        public bool WaitUntilVerifyEntered(TimeSpan timeout) =>
            _entered != null && _entered.Wait(timeout);

        public void ReleaseVerify() => _release?.Set();

        public string Hash(string password) => inner.Hash(password);

        public bool Verify(string password, string storedHash)
        {
            var result = inner.Verify(password, storedHash);
            if (_targetHash != null && string.Equals(storedHash, _targetHash, StringComparison.Ordinal))
            {
                _targetHash = null;
                _entered?.Set();
                _release?.Wait(TimeSpan.FromSeconds(10));
            }

            return result;
        }
    }

    private sealed class HoldingRevocationSink(SecurityRevisionTracker inner) : ISessionRevocationSink
    {
        public sealed record HoldGate(ManualResetEventSlim Entered, ManualResetEventSlim Release);

        private readonly ConcurrentQueue<HoldGate> _gates = new();

        public HoldGate ArmHold()
        {
            var gate = new HoldGate(new ManualResetEventSlim(false), new ManualResetEventSlim(false));
            _gates.Enqueue(gate);
            return gate;
        }

        public long GetUserSecurityRevision(Guid userGuid) => inner.GetUserSecurityRevision(userGuid);

        public void NotifyUserSecurityChanged(SessionRevocationNotification notification)
        {
            if (_gates.TryDequeue(out var gate))
            {
                gate.Entered.Set();
                gate.Release.Wait(TimeSpan.FromSeconds(10));
            }

            inner.NotifyUserSecurityChanged(notification);
        }

        public void NotifySessionInvalidated(string? sessionId, Guid userGuid, SessionRevocationReason reason) =>
            inner.NotifySessionInvalidated(sessionId, userGuid, reason);

        public void NotifyAllSessionsRevoked(SessionRevocationReason reason) =>
            inner.NotifyAllSessionsRevoked(reason);
    }

    private sealed class FailingUpdateUserRepository(IUserRepository inner) : IUserRepository
    {
        public IEnumerable<User> GetAll() => inner.GetAll();
        public User? GetById(int id) => inner.GetById(id);
        public User? GetByUsername(string username) => inner.GetByUsername(username);
        public User? GetByGuid(Guid userGuid) => inner.GetByGuid(userGuid);
        public void Add(User user) => inner.Add(user);
        public void Update(User user) => throw new IOException("Fallo simulado al actualizar usuario.");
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

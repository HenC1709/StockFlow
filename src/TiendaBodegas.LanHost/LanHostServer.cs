using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TiendaBodegas.Application.Interfaces;
using TiendaBodegas.Application.Services;
using TiendaBodegas.Domain.Entities;
using TiendaBodegas.Domain.Interfaces;
using TiendaBodegas.Infrastructure.Lan;
using TiendaBodegas.Infrastructure.Persistence.Sqlite;
using HttpBadRequestException = Microsoft.AspNetCore.Http.BadHttpRequestException;

namespace TiendaBodegas.LanHost;

/// <summary>
/// Embedded HTTPS-only Kestrel LAN server sharing the host's local SQLite and Application services
/// with strict per-request Scoped identity isolation, pairing, opaque sessions, rate limits,
/// and coordinated shutdown/backup-restore maintenance (E8.4 Batch 2 Phase C).
/// </summary>
public sealed class LanHostServer : ILanHostController
{
    private const string BearerPrefix = "Bearer ";
    private const string GenericLoginErrorMessage = "Usuario o contraseña incorrectos.";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private readonly IServiceProvider _hostRootProvider;
    private readonly LanConfigurationStore _configStore;
    private readonly LanCertificateManager _certificateManager;
    private readonly LanHostRuntimeOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly IAppLogger? _logger;
    private readonly ISessionRevocationSink? _revocationSink;
    private readonly IDatabaseBackupService? _backupService;
    private readonly IDisposable? _restoreGuardRegistration;
    private readonly LanRateLimiter _rateLimiter;
    private readonly LanHostMaintenanceCoordinator _maintenance = new();
    private readonly SemaphoreSlim _lifecycleGate = new(1, 1);
    private readonly SemaphoreSlim _maintenanceGate = new(1, 1);

    private WebApplication? _webApp;
    private X509Certificate2? _activeServerCert;
    private LanHostStateSnapshot _currentState = LanHostStateSnapshot.Stopped();
    private int _maintenanceDepth;
    private bool _disposed;

    public LanHostStateSnapshot CurrentState => _currentState;
    public event Action<LanHostStateSnapshot>? StateChanged;
    public LanPairingService PairingService { get; }
    public LanSessionStore SessionStore { get; }

    public LanHostServer(
        IServiceProvider hostRootProvider,
        LanConfigurationStore configStore,
        LanCertificateManager certificateManager,
        LanHostRuntimeOptions? options = null,
        TimeProvider? timeProvider = null)
    {
        _hostRootProvider = hostRootProvider ?? throw new ArgumentNullException(nameof(hostRootProvider));
        _configStore = configStore ?? throw new ArgumentNullException(nameof(configStore));
        _certificateManager = certificateManager ?? throw new ArgumentNullException(nameof(certificateManager));
        _options = options ?? new LanHostRuntimeOptions();
        _timeProvider = timeProvider ?? TimeProvider.System;
        _logger = hostRootProvider.GetService<IAppLogger>();
        _revocationSink = hostRootProvider.GetService<ISessionRevocationSink>();
        _backupService = hostRootProvider.GetService<IDatabaseBackupService>();

        PairingService = new LanPairingService(_timeProvider);
        SessionStore = new LanSessionStore(_revocationSink, _timeProvider, hostRootProvider.GetService<IUnitOfWork>());
        _rateLimiter = new LanRateLimiter(_timeProvider);

        if (_backupService != null)
            _backupService.DatabaseRestored += OnDatabaseRestored;

        var restoreCoordinator = hostRootProvider.GetService<DatabaseRestoreCoordinator>();
        if (restoreCoordinator != null)
            _restoreGuardRegistration = restoreCoordinator.RegisterGuard(AcquireRestoreMaintenanceForDirectRestore);
    }

    /// <inheritdoc />
    public async Task<LanHostStateSnapshot> StartAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _lifecycleGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_currentState.State == LanHostState.Running && _webApp != null)
                return _currentState;

            LanHostConfiguration hostConfig;
            if (_options.AllowLoopbackForTesting && _options.TestHostConfigurationOverride != null)
            {
                hostConfig = _options.TestHostConfigurationOverride;
            }
            else
            {
                var loadResult = _configStore.Load();
                if (loadResult.Status == LanConfigurationLoadStatus.CorruptedOrInvalid)
                {
                    var err = loadResult.ErrorMessage ?? "La configuración LAN está corrupta o es inválida.";
                    _logger?.Warning($"No se inició el servidor LAN: {err}");
                    return TransitionState(LanHostStateSnapshot.Faulted(err));
                }

                var config = loadResult.Configuration;
                if (config.Mode != LanOperatingMode.Host)
                {
                    // Local (or Client) mode must never open any Kestrel listener.
                    return TransitionState(LanHostStateSnapshot.Stopped());
                }

                hostConfig = config.EffectiveHost;
            }

            TransitionState(new LanHostStateSnapshot(LanHostState.Starting));
            if (!Guid.TryParse(hostConfig.HostId, out var hostId) || hostId == Guid.Empty)
                return TransitionState(LanHostStateSnapshot.Faulted("La configuración del anfitrión no contiene un HostId válido."));

            var (bindValid, bindIp, bindError) = LanNetworkGuard.ValidateHostBindEndpoint(hostConfig, _options);
            if (!bindValid || bindIp == null)
            {
                _logger?.Warning($"Configuración de interfaz LAN rechazada: {bindError}");
                return TransitionState(LanHostStateSnapshot.Faulted(bindError));
            }

            X509Certificate2? serverCert = null;
            WebApplication? app = null;
            string spkiHex;
            try
            {
                (serverCert, _, spkiHex) = LanTlsServerCertificateLoader.LoadForKestrel(_certificateManager, hostId);

                app = BuildWebApplication(bindIp, hostConfig.Port, serverCert, hostId, spkiHex);
                await app.StartAsync(cancellationToken).ConfigureAwait(false);

                _webApp = app;
                _activeServerCert = serverCert;
                _maintenance.EnableAdmission();

                var formattedHost = bindIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                    ? $"[{bindIp}]"
                    : bindIp.ToString();
                var listeningUrl = $"https://{formattedHost}:{hostConfig.Port}";

                _logger?.Info($"Servidor LAN HTTPS iniciado en {listeningUrl} (HostId={hostId:D}, SPKI={spkiHex[..16]}...).");
                return TransitionState(new LanHostStateSnapshot(
                    LanHostState.Running,
                    ListeningUrl: listeningUrl,
                    BoundAddress: bindIp.ToString(),
                    BoundPort: hostConfig.Port,
                    HostId: hostId.ToString("D"),
                    SpkiSha256Hex: spkiHex));
            }
            catch (Exception ex)
            {
                // Clean up partially initialized resources after any failed start (port in use, bad cert, NIC error).
                if (app != null)
                {
                    try
                    {
                        await app.DisposeAsync().ConfigureAwait(false);
                    }
                    catch
                    {
                    }
                }

                serverCert?.Dispose();

                var friendlyMessage = DescribeStartFailure(ex, bindIp, hostConfig.Port);
                _logger?.Error($"Error al iniciar el servidor LAN HTTPS: {friendlyMessage}", ex);
                return TransitionState(LanHostStateSnapshot.Faulted(friendlyMessage));
            }
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    /// <inheritdoc />
    public async Task<LanHostStateSnapshot> StopAsync(CancellationToken cancellationToken = default)
    {
        await _lifecycleGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_webApp == null)
                return TransitionState(LanHostStateSnapshot.Stopped());

            TransitionState(_currentState with { State = LanHostState.Stopping });

            // 1. Stop admitting new requests and drain active in-flight operations before stopping Kestrel.
            var drainedWithinGrace = await _maintenance.SuspendAndDrainAsync(
                isMaintenance: false,
                reasonCode: "host_shutting_down",
                message: "El servidor LAN se está deteniendo.",
                gracePeriod: _options.ShutdownGracePeriod,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            if (!drainedWithinGrace)
            {
                _logger?.Warning(
                    $"El apagado del servidor LAN superó el objetivo de {_options.ShutdownGracePeriod.TotalSeconds:0.#}s con {_maintenance.ActiveRequestCount} solicitud(es) activa(s); esperando finalización segura antes de liberar dependencias.");
                await _maintenance.WaitForZeroActiveRequestsAsync(cancellationToken).ConfigureAwait(false);
            }

            // 2. Cancel active pairing window and revoke all remote sessions in memory.
            PairingService.CancelActiveCode();
            SessionStore.RevokeAll();

            // 3. Stop and dispose Kestrel + server TLS certificate handle.
            var appToStop = _webApp;
            var certToDispose = _activeServerCert;
            _webApp = null;
            _activeServerCert = null;

            try
            {
                using var stopCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                stopCts.CancelAfter(_options.ShutdownGracePeriod);
                await appToStop.StopAsync(stopCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            finally
            {
                await appToStop.DisposeAsync().ConfigureAwait(false);
                certToDispose?.Dispose();
            }

            _logger?.Info("Servidor LAN HTTPS detenido correctamente.");
            return TransitionState(LanHostStateSnapshot.Stopped());
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    /// <inheritdoc />
    public async Task<IAsyncDisposable> EnterMaintenanceModeAsync(
        SessionRevocationReason reason = SessionRevocationReason.DatabaseRestored,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        // Serialize maintenance entry/exit via _maintenanceGate so re-entrant calls (e.g. outer EnterMaintenanceModeAsync
        // wrapping RestoreBackup -> AcquireRestoreMaintenance) never exit prematurely and concurrent callers wait until
        // active requests reach zero (L2-C-F02, L2-D04).
        await _maintenanceGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_maintenanceDepth == 0)
            {
                var drainedWithinGrace = await _maintenance.SuspendAndDrainAsync(
                    isMaintenance: true,
                    reasonCode: "host_maintenance",
                    message: "El anfitrión está en mantenimiento o restaurando una copia de seguridad. Intente nuevamente en unos momentos.",
                    gracePeriod: _options.ShutdownGracePeriod,
                    cancellationToken: cancellationToken).ConfigureAwait(false);

                if (!drainedWithinGrace)
                {
                    _logger?.Warning("El mantenimiento LAN esperó más allá del período de gracia a que finalicen solicitudes activas.");
                    await _maintenance.WaitForZeroActiveRequestsAsync(cancellationToken).ConfigureAwait(false);
                }

                // Revoke all remote sessions and advance global security revision so pre-restore tokens can never revive.
                PairingService.CancelActiveCode();
                SessionStore.RevokeAll();
                _revocationSink?.NotifyAllSessionsRevoked(reason);

                if (_currentState.State == LanHostState.Running)
                    TransitionState(_currentState with { IsInMaintenance = true });
            }

            _maintenanceDepth++;
            return new MaintenanceScope(this);
        }
        finally
        {
            _maintenanceGate.Release();
        }
    }

    private IDisposable AcquireRestoreMaintenanceForDirectRestore()
    {
        if (_disposed || _webApp == null || _currentState.State != LanHostState.Running)
            return NoOpRestoreMaintenanceScope.Instance;

        var asyncScope = EnterMaintenanceModeAsync(SessionRevocationReason.DatabaseRestored)
            .GetAwaiter()
            .GetResult();
        return new SyncMaintenanceScopeAdapter(asyncScope);
    }

    private void ExitMaintenanceMode()
    {
        if (_disposed)
            return;

        _maintenanceGate.Wait();
        try
        {
            if (_maintenanceDepth > 0)
                _maintenanceDepth--;

            if (_maintenanceDepth == 0 && _webApp != null && _currentState.State == LanHostState.Running)
            {
                _maintenance.EnableAdmission();
                TransitionState(_currentState with { IsInMaintenance = false });
            }
        }
        finally
        {
            _maintenanceGate.Release();
        }
    }

    private void OnDatabaseRestored()
    {
        PairingService.CancelActiveCode();
        SessionStore.RevokeAll();
        _revocationSink?.NotifyAllSessionsRevoked(SessionRevocationReason.DatabaseRestored);
    }

    private WebApplication BuildWebApplication(
        IPAddress bindIp,
        int port,
        X509Certificate2 serverCert,
        Guid hostId,
        string spkiHex)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();

        // Validate DI scopes strictly on build and per request so no Scoped service leaks into root/singletons.
        builder.WebHost.UseDefaultServiceProvider(spOptions =>
        {
            spOptions.ValidateScopes = true;
            spOptions.ValidateOnBuild = true;
        });

        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            kestrel.Limits.MaxConcurrentConnections = _options.MaxConcurrentConnections;
            kestrel.Limits.MaxConcurrentUpgradedConnections = _options.MaxConcurrentConnections;
            kestrel.Limits.MaxRequestBodySize = _options.MaxGeneralRequestBodyBytes;
            kestrel.Limits.KeepAliveTimeout = _options.KeepAliveTimeout;
            kestrel.Limits.RequestHeadersTimeout = _options.RequestHeadersTimeout;

            kestrel.Listen(bindIp, port, listenOptions =>
            {
                listenOptions.Protocols = HttpProtocols.Http1AndHttp2;
                listenOptions.UseHttps(httpsOptions =>
                {
                    httpsOptions.ServerCertificate = serverCert;
                    httpsOptions.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
                });
            });
        });

        // Mount the exact isolated Scoped remote service graph approved in Lote 2-B (shared host singletons by instance).
        builder.Services.AddTiendaBodegasRemoteRequestServices(_hostRootProvider);

        var app = builder.Build();

        // 1. Safe exception boundary (never expose stack traces, paths, SQLite internals, or secrets).
        app.Use(async (context, next) =>
        {
            try
            {
                await next().ConfigureAwait(false);
            }
            catch (HttpBadRequestException ex) when (ex.StatusCode == StatusCodes.Status413PayloadTooLarge)
            {
                await WriteErrorAsync(context, StatusCodes.Status413PayloadTooLarge, "payload_too_large", "La solicitud excede el tamaño máximo permitido.").ConfigureAwait(false);
            }
            catch (HttpBadRequestException)
            {
                await WriteErrorAsync(context, StatusCodes.Status400BadRequest, "invalid_request", "La solicitud HTTP no tiene un formato válido.").ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
            {
                // Client disconnected before response completed.
            }
            catch (Exception ex)
            {
                _logger?.Error($"Error inesperado procesando solicitud LAN {context.Request.Method} {context.Request.Path}.", ex);
                await WriteErrorAsync(context, StatusCodes.Status500InternalServerError, "internal_error", "Ocurrió un error interno en el anfitrión.").ConfigureAwait(false);
            }
        });

        // 2. Maintenance / graceful-shutdown admission gate + active in-flight counter (L2-D04).
        app.Use(async (context, next) =>
        {
            if (!_maintenance.TryEnterRequest(out var rejectionCode, out var rejectionMessage))
            {
                await WriteErrorAsync(context, StatusCodes.Status503ServiceUnavailable, rejectionCode, rejectionMessage).ConfigureAwait(false);
                return;
            }

            try
            {
                await next().ConfigureAwait(false);
            }
            finally
            {
                _maintenance.ExitRequest();
            }
        });

        // 3. Strict TCP socket LAN origin filter (ignores X-Forwarded-For and X-Real-IP completely, L2-D03).
        app.Use(async (context, next) =>
        {
            if (!context.Request.IsHttps)
            {
                await WriteErrorAsync(context, StatusCodes.Status403Forbidden, "https_required", "Todas las comunicaciones LAN requieren HTTPS.").ConfigureAwait(false);
                return;
            }

            var remoteIp = context.Connection.RemoteIpAddress;
            if (!LanNetworkGuard.IsAllowedRemoteOrigin(remoteIp, _options.AllowLoopbackForTesting))
            {
                _logger?.Warning($"Conexión LAN rechazada por origen fuera de red privada: {remoteIp}.");
                await WriteErrorAsync(context, StatusCodes.Status403Forbidden, "origin_not_allowed", "El origen de red no está autorizado para acceder a este anfitrión LAN.").ConfigureAwait(false);
                return;
            }

            await next().ConfigureAwait(false);
        });

        // --- Strictly the 5 authorized C7 endpoints ---

        app.MapGet("/api/v1/health", (HttpContext context) => HandleHealthAsync(context, hostId));
        app.MapPost("/api/v1/pairing/verify", (HttpContext context) => HandlePairingVerifyAsync(context, hostId, spkiHex));
        app.MapPost("/api/v1/auth/login", HandleLoginAsync);
        app.MapGet("/api/v1/auth/me", HandleMeAsync);
        app.MapPost("/api/v1/auth/logout", HandleLogoutAsync);

        return app;
    }

    private async Task HandleHealthAsync(HttpContext context, Guid hostId)
    {
        var settings = context.RequestServices.GetRequiredService<ISettingsRepository>().Get();
        var response = new LanHealthResponse(
            Status: "ok",
            ProtocolVersion: LanHostRuntimeOptions.ProtocolVersion,
            MinClientProtocolVersion: LanHostRuntimeOptions.MinClientProtocolVersion,
            AppVersion: _options.AppVersion,
            SchemaVersion: LanHostRuntimeOptions.CurrentSqliteSchemaVersion,
            HostId: hostId.ToString("D"),
            HostDisplayName: settings.BusinessName,
            ServerTimeUtc: _timeProvider.GetUtcNow().UtcDateTime);

        await WriteJsonAsync(context, StatusCodes.Status200OK, response).ConfigureAwait(false);
    }

    private async Task HandlePairingVerifyAsync(HttpContext context, Guid hostId, string spkiHex)
    {
        ApplyBodySizeLimit(context, _options.MaxAuthRequestBodyBytes);

        if (!_rateLimiter.TryAcquire("pairing", context.Connection.RemoteIpAddress, _options.PairingRateLimitPerMinute, out var retryAfter))
        {
            context.Response.Headers.RetryAfter = retryAfter.ToString(System.Globalization.CultureInfo.InvariantCulture);
            await WriteErrorAsync(context, StatusCodes.Status429TooManyRequests, "pairing_rate_limited", "Demasiados intentos de emparejamiento. Espere un momento antes de reintentar.").ConfigureAwait(false);
            return;
        }

        var (parsed, request, parseErrorCode, parseErrorMessage) = await TryReadJsonBodyAsync<LanPairingVerifyRequest>(context).ConfigureAwait(false);
        if (!parsed || request == null)
        {
            await WriteErrorAsync(context, parseErrorCode, parseErrorCode == StatusCodes.Status413PayloadTooLarge ? "payload_too_large" : "invalid_request", parseErrorMessage).ConfigureAwait(false);
            return;
        }

        if (request.ClientProtocolVersion < LanHostRuntimeOptions.MinClientProtocolVersion
            || request.ClientProtocolVersion > LanHostRuntimeOptions.ProtocolVersion)
        {
            await WriteErrorAsync(context, StatusCodes.Status409Conflict, "protocol_incompatible", "La versión del cliente no es compatible con este anfitrión.").ConfigureAwait(false);
            return;
        }

        var verification = PairingService.VerifyAndConsume(request.PairingCode);
        if (!verification.IsSuccess)
        {
            var errorCode = verification.Status switch
            {
                LanPairingVerificationStatus.NoActiveCode => "pairing_disabled",
                LanPairingVerificationStatus.Expired => "pairing_code_expired",
                LanPairingVerificationStatus.AttemptsExhausted => "pairing_attempts_exhausted",
                _ => "pairing_code_invalid"
            };

            _logger?.Warning($"Verificación de emparejamiento rechazada ({errorCode}) desde {context.Connection.RemoteIpAddress}.");
            await WriteErrorAsync(context, StatusCodes.Status403Forbidden, errorCode, verification.Message).ConfigureAwait(false);
            return;
        }

        var settings = context.RequestServices.GetRequiredService<ISettingsRepository>().Get();
        _logger?.Info($"Emparejamiento completado desde {context.Connection.RemoteIpAddress}.");

        var response = new LanPairingVerifyResponse(
            Paired: true,
            HostId: hostId.ToString("D"),
            HostDisplayName: settings.BusinessName,
            SpkiSha256: spkiHex,
            ProtocolVersion: LanHostRuntimeOptions.ProtocolVersion);

        await WriteJsonAsync(context, StatusCodes.Status200OK, response).ConfigureAwait(false);
    }

    private async Task HandleLoginAsync(HttpContext context)
    {
        ApplyBodySizeLimit(context, _options.MaxAuthRequestBodyBytes);

        if (!_rateLimiter.TryAcquire("login", context.Connection.RemoteIpAddress, _options.LoginRateLimitPerMinute, out var retryAfter))
        {
            context.Response.Headers.RetryAfter = retryAfter.ToString(System.Globalization.CultureInfo.InvariantCulture);
            await WriteErrorAsync(context, StatusCodes.Status429TooManyRequests, "login_rate_limited", "Demasiados intentos de inicio de sesión. Espere un momento antes de reintentar.").ConfigureAwait(false);
            return;
        }

        var (parsed, request, parseErrorCode, parseErrorMessage) = await TryReadJsonBodyAsync<LanLoginRequest>(context).ConfigureAwait(false);
        if (!parsed || request == null || string.IsNullOrWhiteSpace(request.Username) || string.IsNullOrWhiteSpace(request.Password))
        {
            var code = parseErrorCode == StatusCodes.Status413PayloadTooLarge ? "payload_too_large" : "invalid_request";
            var msg = parseErrorCode == StatusCodes.Status413PayloadTooLarge ? parseErrorMessage : "Debe proporcionar usuario y contraseña.";
            await WriteErrorAsync(context, parseErrorCode == StatusCodes.Status413PayloadTooLarge ? StatusCodes.Status413PayloadTooLarge : StatusCodes.Status400BadRequest, code, msg).ConfigureAwait(false);
            return;
        }

        var authenticator = context.RequestServices.GetRequiredService<ICredentialAuthenticator>();

        CredentialAuthenticationResult authResult;
        try
        {
            authResult = authenticator.AuthenticateCredentials(request.Username, request.Password);
        }
        catch (InvalidOperationException ex)
        {
            if (ex.Message.Contains("bloqueada", StringComparison.OrdinalIgnoreCase))
            {
                await WriteErrorAsync(context, StatusCodes.Status423Locked, "account_locked", ex.Message).ConfigureAwait(false);
                return;
            }

            // Uniform error message so nonexistent, inactive, and wrong-password responses do not enumerate accounts (C7).
            await WriteErrorAsync(context, StatusCodes.Status401Unauthorized, "invalid_credentials", GenericLoginErrorMessage).ConfigureAwait(false);
            return;
        }

        LanIssuedSession issued;
        try
        {
            issued = SessionStore.IssueSession(authenticator, authResult, request.ClientMachineName);
        }
        catch (InvalidOperationException ex)
        {
            if (ex.Message.Contains("bloqueada", StringComparison.OrdinalIgnoreCase))
            {
                await WriteErrorAsync(context, StatusCodes.Status423Locked, "account_locked", ex.Message).ConfigureAwait(false);
                return;
            }

            await WriteErrorAsync(context, StatusCodes.Status401Unauthorized, "invalid_credentials", GenericLoginErrorMessage).ConfigureAwait(false);
            return;
        }

        _logger?.Info($"Sesión LAN iniciada: SessionId={issued.Session.SessionId}, Actor={issued.AuthenticatedUser.ShortGuid}, Origen={context.Connection.RemoteIpAddress}.");

        var response = new LanLoginResponse(
            AccessToken: issued.AccessToken,
            TokenType: "Bearer",
            ExpiresAtUtc: issued.Session.AbsoluteExpiresAtUtc,
            IdleTimeoutMinutes: (int)LanSessionStore.IdleTimeout.TotalMinutes,
            User: MapUserIdentity(issued.AuthenticatedUser));

        await WriteJsonAsync(context, StatusCodes.Status200OK, response).ConfigureAwait(false);
    }

    private async Task HandleMeAsync(HttpContext context)
    {
        var auth = await AuthenticateScopedRequestAsync(context).ConfigureAwait(false);
        if (!auth.IsAuthenticated || auth.Session == null || auth.ActiveUser == null)
            return;

        if (_options.TestRequestBarrierHook != null)
            await _options.TestRequestBarrierHook("/api/v1/auth/me", context.RequestAborted).ConfigureAwait(false);

        var response = new LanMeResponse(
            SessionId: auth.Session.SessionId,
            ExpiresAtUtc: auth.Session.AbsoluteExpiresAtUtc,
            User: MapUserIdentity(auth.ActiveUser));

        await WriteJsonAsync(context, StatusCodes.Status200OK, response).ConfigureAwait(false);
    }

    private async Task HandleLogoutAsync(HttpContext context)
    {
        if (!TryExtractBearerToken(context.Request, out var rawToken))
        {
            await WriteErrorAsync(context, StatusCodes.Status401Unauthorized, "missing_token", "Se requiere un token Bearer de autorización.").ConfigureAwait(false);
            return;
        }

        if (!SessionStore.TryValidateToken(rawToken, out var session, out var failure, touchActivity: false) || session == null)
        {
            var (code, msg) = MapSessionFailure(failure);
            await WriteErrorAsync(context, StatusCodes.Status401Unauthorized, code, msg).ConfigureAwait(false);
            return;
        }

        SessionStore.RevokeByToken(rawToken);
        _logger?.Info($"Sesión LAN cerrada: SessionId={session.SessionId}, Origen={context.Connection.RemoteIpAddress}.");

        await WriteJsonAsync(context, StatusCodes.Status200OK, new LanLogoutResponse(LoggedOut: true)).ConfigureAwait(false);
    }

    private async Task<(bool IsAuthenticated, LanSessionSnapshot? Session, User? ActiveUser)> AuthenticateScopedRequestAsync(HttpContext context)
    {
        if (!TryExtractBearerToken(context.Request, out var rawToken))
        {
            await WriteErrorAsync(context, StatusCodes.Status401Unauthorized, "missing_token", "Se requiere un token Bearer de autorización.").ConfigureAwait(false);
            return (false, null, null);
        }

        if (!SessionStore.TryValidateToken(rawToken, out var session, out var failure) || session == null)
        {
            var (code, msg) = MapSessionFailure(failure);
            await WriteErrorAsync(context, StatusCodes.Status401Unauthorized, code, msg).ConfigureAwait(false);
            return (false, null, null);
        }

        // Initialize the request's Scoped RemoteRequestAuthService strictly from the server-trusted session
        // and revalidate persisted user existence, IsActive, credentials, and live Role/IsOwner inside IUnitOfWork.
        var remoteAuth = context.RequestServices.GetRequiredService<RemoteRequestAuthService>();
        var unitOfWork = context.RequestServices.GetRequiredService<IUnitOfWork>();

        try
        {
            var activeUser = unitOfWork.ExecuteInTransaction(() =>
            {
                remoteAuth.InitializeFromValidatedSession(new ServerValidatedSessionActor(
                    session.UserGuid,
                    session.PasswordHashFingerprint,
                    session.SessionId,
                    session.PersistedSecurityVersion));

                return remoteAuth.EnsureActiveSessionUser()
                    ?? throw new InvalidOperationException("La sesión remota no tiene un usuario activo.");
            });

            return (true, session, activeUser);
        }
        catch (InvalidOperationException ex)
        {
            SessionStore.RevokeBySessionId(session.SessionId);
            var code = ex.Message.Contains("credenciales", StringComparison.OrdinalIgnoreCase)
                ? "credentials_changed"
                : ex.Message.Contains("activa", StringComparison.OrdinalIgnoreCase)
                    ? "account_inactive"
                    : "session_invalid";

            await WriteErrorAsync(context, StatusCodes.Status401Unauthorized, code, ex.Message).ConfigureAwait(false);
            return (false, null, null);
        }
    }

    private static bool TryExtractBearerToken(HttpRequest request, out string token)
    {
        token = string.Empty;
        if (!request.Headers.TryGetValue("Authorization", out var values))
            return false;

        var header = values.ToString();
        if (string.IsNullOrWhiteSpace(header) || !header.StartsWith(BearerPrefix, StringComparison.OrdinalIgnoreCase))
            return false;

        var candidate = header[BearerPrefix.Length..].Trim();
        if (string.IsNullOrWhiteSpace(candidate))
            return false;

        token = candidate;
        return true;
    }

    private static (string Code, string Message) MapSessionFailure(LanSessionValidationFailure failure) =>
        failure switch
        {
            LanSessionValidationFailure.MissingOrMalformed => ("missing_token", "El token Bearer es inválido o está ausente."),
            LanSessionValidationFailure.IdleExpired => ("session_expired", "La sesión expiró por inactividad. Inicie sesión nuevamente."),
            LanSessionValidationFailure.AbsoluteExpired => ("session_expired", "La sesión alcanzó su tiempo máximo de vigencia. Inicie sesión nuevamente."),
            _ => ("session_invalid", "La sesión ya no es válida o fue revocada. Inicie sesión nuevamente.")
        };

    private static LanUserIdentityDto MapUserIdentity(User user) =>
        new(
            UserGuid: user.UserGuid,
            ShortGuid: user.ShortGuid,
            Username: user.Username,
            DisplayName: user.DisplayName,
            Role: user.Role.ToString(),
            IsOwner: user.IsOwner,
            IsActive: user.IsActive,
            Permissions: new LanUserPermissionsDto(
                CanManageCatalog: RolePermissions.CanManageCatalog(user.Role),
                CanApproveDispatches: RolePermissions.CanApproveDispatches(user.Role),
                CanCancelStoreCredit: RolePermissions.CanCancelStoreCredit(user.Role),
                CanManageSettings: RolePermissions.CanManageSettings(user.Role),
                CanManageBackups: RolePermissions.CanManageBackups(user.Role),
                CanViewEmployeeAudits: RolePermissions.CanViewEmployeeAudits(user.Role),
                CanAuthorizeCreditLines: RolePermissions.CanAuthorizeCreditLines(user),
                CanConfigureCreditFinancing: RolePermissions.CanConfigureCreditFinancing(user),
                CanViewGlobalCreditFinancials: RolePermissions.CanViewGlobalCreditFinancials(user)));

    private static void ApplyBodySizeLimit(HttpContext context, long maxBytes)
    {
        var feature = context.Features.Get<IHttpMaxRequestBodySizeFeature>();
        if (feature != null && !feature.IsReadOnly)
            feature.MaxRequestBodySize = maxBytes;
    }

    private static async Task<(bool Ok, T? Value, int ErrorStatusCode, string ErrorMessage)> TryReadJsonBodyAsync<T>(HttpContext context)
    {
        if (context.Request.ContentLength.HasValue
            && context.Features.Get<IHttpMaxRequestBodySizeFeature>()?.MaxRequestBodySize is long limit
            && context.Request.ContentLength.Value > limit)
        {
            return (false, default, StatusCodes.Status413PayloadTooLarge, "La solicitud excede el tamaño máximo permitido.");
        }

        try
        {
            var value = await JsonSerializer.DeserializeAsync<T>(context.Request.Body, JsonOptions, context.RequestAborted).ConfigureAwait(false);
            if (value == null)
                return (false, default, StatusCodes.Status400BadRequest, "El cuerpo de la solicitud JSON está vacío.");

            return (true, value, StatusCodes.Status200OK, string.Empty);
        }
        catch (HttpBadRequestException ex) when (ex.StatusCode == StatusCodes.Status413PayloadTooLarge)
        {
            return (false, default, StatusCodes.Status413PayloadTooLarge, "La solicitud excede el tamaño máximo permitido.");
        }
        catch (JsonException)
        {
            return (false, default, StatusCodes.Status400BadRequest, "El cuerpo JSON de la solicitud no es válido.");
        }
    }

    private static async Task WriteJsonAsync<T>(HttpContext context, int statusCode, T payload)
    {
        if (context.Response.HasStarted)
            return;

        context.Response.StatusCode = statusCode;
        context.Response.ContentType = "application/json; charset=utf-8";
        context.Response.Headers.CacheControl = "no-store";
        await JsonSerializer.SerializeAsync(context.Response.Body, payload, JsonOptions, context.RequestAborted).ConfigureAwait(false);
        await context.Response.CompleteAsync().ConfigureAwait(false);
    }

    private static Task WriteErrorAsync(HttpContext context, int statusCode, string code, string message) =>
        WriteJsonAsync(context, statusCode, new LanApiErrorResponse(code, message));

    private static string DescribeStartFailure(Exception ex, IPAddress bindIp, int port)
    {
        if (ex is LanCertificateException certEx)
            return certEx.Message;

        for (var current = ex; current != null; current = current.InnerException)
        {
            if (current is Microsoft.AspNetCore.Connections.AddressInUseException
                || (current is System.Net.Sockets.SocketException sock && sock.SocketErrorCode == System.Net.Sockets.SocketError.AddressAlreadyInUse))
            {
                return $"El puerto {port} en {bindIp} ya está ocupado por otra aplicación. Seleccione otro puerto LAN disponible.";
            }

            if (current is System.Net.Sockets.SocketException sockAddr && sockAddr.SocketErrorCode == System.Net.Sockets.SocketError.AddressNotAvailable)
            {
                return $"La dirección IP {bindIp} no está disponible en este equipo. Verifique la interfaz de red seleccionada.";
            }
        }

        return $"No se pudo iniciar el servidor LAN HTTPS en {bindIp}:{port}.";
    }

    private LanHostStateSnapshot TransitionState(LanHostStateSnapshot next)
    {
        _currentState = next;
        StateChanged?.Invoke(next);
        return next;
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
            return;

        _disposed = true;
        _restoreGuardRegistration?.Dispose();
        if (_backupService != null)
            _backupService.DatabaseRestored -= OnDatabaseRestored;

        try
        {
            await StopAsync().ConfigureAwait(false);
        }
        catch
        {
        }

        SessionStore.Dispose();
        _lifecycleGate.Dispose();
        _maintenanceGate.Dispose();
    }

    private sealed class SyncMaintenanceScopeAdapter(IAsyncDisposable inner) : IDisposable
    {
        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
                inner.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
    }

    private sealed class NoOpRestoreMaintenanceScope : IDisposable
    {
        public static readonly NoOpRestoreMaintenanceScope Instance = new();
        public void Dispose() { }
    }

    private sealed class MaintenanceScope(LanHostServer owner) : IAsyncDisposable
    {
        private int _disposed;

        public ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
                owner.ExitMaintenanceMode();

            return ValueTask.CompletedTask;
        }
    }
}

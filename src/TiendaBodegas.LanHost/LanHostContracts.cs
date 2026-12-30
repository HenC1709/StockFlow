using System.Net;
using TiendaBodegas.Application.Interfaces;
using TiendaBodegas.Infrastructure.Lan;

namespace TiendaBodegas.LanHost;

/// <summary>
/// Explicit operational lifecycle states for the embedded Kestrel LAN host.
/// </summary>
public enum LanHostState
{
    Stopped = 0,
    Starting = 1,
    Running = 2,
    Stopping = 3,
    Faulted = 4
}

/// <summary>
/// Immutable snapshot describing the current state of <see cref="ILanHostController"/>.
/// </summary>
public sealed record LanHostStateSnapshot(
    LanHostState State,
    string? ListeningUrl = null,
    string? BoundAddress = null,
    int? BoundPort = null,
    string? HostId = null,
    string? SpkiSha256Hex = null,
    string? LastErrorMessage = null,
    bool IsInMaintenance = false)
{
    public static LanHostStateSnapshot Stopped(string? lastError = null) =>
        new(LanHostState.Stopped, LastErrorMessage: lastError);

    public static LanHostStateSnapshot Faulted(string errorMessage) =>
        new(LanHostState.Faulted, LastErrorMessage: errorMessage);
}

/// <summary>
/// Operational limits and runtime options for <see cref="LanHostServer"/>, tuned for 2 to 5 employees.
/// Production defaults strictly forbid loopback binding and wildcard addresses (L2-D03).
/// </summary>
public sealed record LanHostRuntimeOptions
{
    public const int ProtocolVersion = 1;
    public const int MinClientProtocolVersion = 1;
    public const string DefaultAppVersion = "1.1.0";
    public const int CurrentSqliteSchemaVersion = 30;

    /// <summary>
    /// Test-only explicit opt-in permitting loopback binding (127.0.0.1 / ::1) during automated loopback HTTPS tests.
    /// Must remain <c>false</c> in production.
    /// </summary>
    public bool AllowLoopbackForTesting { get; init; }

    /// <summary>Optional test-only override for validating local interface binding.</summary>
    internal Func<string, IPAddress, (bool IsValid, string ErrorMessage)>? InterfaceValidatorOverride { get; init; }

    /// <summary>
    /// Optional test-only host bind configuration used exclusively with <see cref="AllowLoopbackForTesting"/>
    /// so loopback HTTPS integration tests never weaken production <c>LanConfigurationValidator</c> rules.
    /// </summary>
    internal LanHostConfiguration? TestHostConfigurationOverride { get; init; }

    /// <summary>Optional test-only hook invoked inside an active authenticated request to test drain/shutdown coordination deterministically.</summary>
    internal Func<string, CancellationToken, Task>? TestRequestBarrierHook { get; init; }

    public string AppVersion { get; init; } = DefaultAppVersion;
    public TimeSpan ShutdownGracePeriod { get; init; } = TimeSpan.FromSeconds(5);
    public long MaxConcurrentConnections { get; init; } = 32;
    public long MaxGeneralRequestBodyBytes { get; init; } = 1024 * 1024;
    public long MaxAuthRequestBodyBytes { get; init; } = 64 * 1024;
    public TimeSpan KeepAliveTimeout { get; init; } = TimeSpan.FromSeconds(60);
    public TimeSpan RequestHeadersTimeout { get; init; } = TimeSpan.FromSeconds(15);
    public int LoginRateLimitPerMinute { get; init; } = 10;
    public int PairingRateLimitPerMinute { get; init; } = 5;
}

/// <summary>
/// Controls the embedded HTTPS Kestrel host lifecycle, pairing window, active sessions, and coordinated maintenance/restore.
/// </summary>
public interface ILanHostController : IAsyncDisposable
{
    LanHostStateSnapshot CurrentState { get; }
    event Action<LanHostStateSnapshot>? StateChanged;
    LanPairingService PairingService { get; }
    LanSessionStore SessionStore { get; }

    Task<LanHostStateSnapshot> StartAsync(CancellationToken cancellationToken = default);
    Task<LanHostStateSnapshot> StopAsync(CancellationToken cancellationToken = default);
    Task<IAsyncDisposable> EnterMaintenanceModeAsync(
        SessionRevocationReason reason = SessionRevocationReason.DatabaseRestored,
        CancellationToken cancellationToken = default);
}

public sealed record LanApiErrorResponse(string Code, string Message);

public sealed record LanHealthResponse(
    string Status,
    int ProtocolVersion,
    int MinClientProtocolVersion,
    string AppVersion,
    int SchemaVersion,
    string HostId,
    string HostDisplayName,
    DateTime ServerTimeUtc);

public sealed record LanPairingVerifyRequest(
    string PairingCode,
    string? ClientMachineName = null,
    int ClientProtocolVersion = LanHostRuntimeOptions.ProtocolVersion);

public sealed record LanPairingVerifyResponse(
    bool Paired,
    string HostId,
    string HostDisplayName,
    string SpkiSha256,
    int ProtocolVersion);

public sealed record LanLoginRequest(
    string Username,
    string Password,
    string? ClientMachineName = null);

public sealed record LanUserPermissionsDto(
    bool CanManageCatalog,
    bool CanApproveDispatches,
    bool CanCancelStoreCredit,
    bool CanManageSettings,
    bool CanManageBackups,
    bool CanViewEmployeeAudits,
    bool CanAuthorizeCreditLines,
    bool CanConfigureCreditFinancing,
    bool CanViewGlobalCreditFinancials);

public sealed record LanUserIdentityDto(
    Guid UserGuid,
    string ShortGuid,
    string Username,
    string DisplayName,
    string Role,
    bool IsOwner,
    bool IsActive,
    LanUserPermissionsDto Permissions);

public sealed record LanLoginResponse(
    string AccessToken,
    string TokenType,
    DateTime ExpiresAtUtc,
    int IdleTimeoutMinutes,
    LanUserIdentityDto User);

public sealed record LanMeResponse(
    string SessionId,
    DateTime ExpiresAtUtc,
    LanUserIdentityDto User);

public sealed record LanLogoutResponse(bool LoggedOut);

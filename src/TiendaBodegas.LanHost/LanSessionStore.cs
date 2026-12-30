using System.Security.Cryptography;
using System.Text;
using TiendaBodegas.Application.Interfaces;
using TiendaBodegas.Application.Services;
using TiendaBodegas.Domain.Entities;

namespace TiendaBodegas.LanHost;

public enum LanSessionValidationFailure
{
    None = 0,
    MissingOrMalformed = 1,
    NotFoundOrRevoked = 2,
    IdleExpired = 3,
    AbsoluteExpired = 4
}

public sealed record LanSessionSnapshot(
    string SessionId,
    Guid UserGuid,
    string PasswordHashFingerprint,
    DateTime IssuedAtUtc,
    DateTime LastActivityUtc,
    DateTime AbsoluteExpiresAtUtc,
    long IssuedAtSecurityRevision,
    string ClientMachineName,
    long PersistedSecurityVersion = 0);

public sealed record LanIssuedSession(
    string AccessToken,
    LanSessionSnapshot Session,
    User AuthenticatedUser);

/// <summary>
/// In-memory opaque Bearer session store (256-bit CSPRNG tokens, SHA-256 hashed at rest in RAM,
/// 4h idle timeout, 12h absolute lifetime, bounded capacity).
/// Strictly honors lock ordering: Lock 1 (SQLite) -> Lock 2 (SecurityRevisionTracker) -> Lock 3 (LanSessionStore._sync).
/// </summary>
public sealed class LanSessionStore : IDisposable
{
    public const int TokenByteLength = 32;
    public const int MaxActiveSessions = 64;
    public static readonly TimeSpan IdleTimeout = TimeSpan.FromHours(4);
    public static readonly TimeSpan AbsoluteLifetime = TimeSpan.FromHours(12);

    private sealed class SessionEntry
    {
        public required string SessionId { get; init; }
        public required string TokenHashHex { get; init; }
        public required byte[] TokenHashBytes { get; init; }
        public required Guid UserGuid { get; init; }
        public required string PasswordHashFingerprint { get; init; }
        public required DateTime IssuedAtUtc { get; init; }
        public DateTime LastActivityUtc { get; set; }
        public required DateTime AbsoluteExpiresAtUtc { get; init; }
        public required long IssuedAtSecurityRevision { get; init; }
        public required long PersistedSecurityVersion { get; init; }
        public required string ClientMachineName { get; init; }
        public bool IsCommitted { get; set; }

        public LanSessionSnapshot ToSnapshot() =>
            new(
                SessionId,
                UserGuid,
                PasswordHashFingerprint,
                IssuedAtUtc,
                LastActivityUtc,
                AbsoluteExpiresAtUtc,
                IssuedAtSecurityRevision,
                ClientMachineName,
                PersistedSecurityVersion);
    }

    private readonly ISessionRevocationSink? _revocationSink;
    private readonly TimeProvider _timeProvider;
    private readonly IUnitOfWork? _unitOfWork;
    private readonly object _sync = new();
    private readonly Dictionary<string, SessionEntry> _sessionsByTokenHash = new(StringComparer.Ordinal);
    private readonly IDisposable? _trackerSubscription;
    private bool _disposed;

    public LanSessionStore(
        ISessionRevocationSink? revocationSink = null,
        TimeProvider? timeProvider = null,
        IUnitOfWork? unitOfWork = null)
    {
        _revocationSink = revocationSink;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _unitOfWork = unitOfWork;

        if (revocationSink is SecurityRevisionTracker tracker)
        {
            _trackerSubscription = tracker.Subscribe(
                onUserSecurityChanged: notification =>
                {
                    if (!string.IsNullOrWhiteSpace(notification.SessionId))
                        RevokeBySessionId(notification.SessionId);
                    else if (notification.UserGuid != Guid.Empty)
                        RevokeByUser(notification.UserGuid);
                },
                onAllSessionsRevoked: _ => RevokeAll());
        }
    }

    /// <summary>Gets the current count of committed, non-expired active sessions.</summary>
    public int ActiveSessionCount
    {
        get
        {
            lock (_sync)
            {
                PurgeExpiredLocked(_timeProvider.GetUtcNow().UtcDateTime);
                return _sessionsByTokenHash.Values.Count(e => e.IsCommitted);
            }
        }
    }

    /// <summary>
    /// Issues a new opaque session strictly through <see cref="ICredentialAuthenticator.AuthorizeSessionIssuance"/>
    /// (preserving Lock 1: SQLite -> Lock 2: SecurityRevisionTracker -> Lock 3: LanSessionStore._sync).
    /// </summary>
    public LanIssuedSession IssueSession(
        ICredentialAuthenticator authenticator,
        CredentialAuthenticationResult authenticationResult,
        string? clientMachineName = null)
    {
        ArgumentNullException.ThrowIfNull(authenticator);
        ArgumentNullException.ThrowIfNull(authenticationResult);

        // Generate CSPRNG token and hash outside all locks.
        var tokenBytes = RandomNumberGenerator.GetBytes(TokenByteLength);
        string rawToken;
        byte[] tokenHashBytes;
        string tokenHashHex;
        try
        {
            rawToken = ToBase64Url(tokenBytes);
            tokenHashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(rawToken));
            tokenHashHex = Convert.ToHexString(tokenHashBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tokenBytes);
        }

        var sessionId = Guid.NewGuid().ToString("N");
        var sanitizedMachine = SanitizeClientMachineName(clientMachineName);
        LanSessionSnapshot? createdSnapshot = null;

        User authoritativeUser;
        try
        {
            authoritativeUser = authenticator.AuthorizeSessionIssuance(
                authenticationResult,
                commitSessionRegistration: validatedUser =>
                {
                    var nowUtc = _timeProvider.GetUtcNow().UtcDateTime;
                    var entry = new SessionEntry
                    {
                        SessionId = sessionId,
                        TokenHashHex = tokenHashHex,
                        TokenHashBytes = tokenHashBytes,
                        UserGuid = validatedUser.UserGuid,
                        PasswordHashFingerprint = authenticationResult.PasswordHashFingerprint,
                        IssuedAtUtc = nowUtc,
                        LastActivityUtc = nowUtc,
                        AbsoluteExpiresAtUtc = nowUtc.Add(AbsoluteLifetime),
                        IssuedAtSecurityRevision = authenticationResult.SecurityRevision,
                        PersistedSecurityVersion = authenticationResult.PersistedSecurityVersion,
                        ClientMachineName = sanitizedMachine,
                        // Session stays unusable until the authorizing SQLite transaction commits (L2-C-F01).
                        IsCommitted = _unitOfWork == null
                    };

                    // Lock 3 acquired strictly inside Lock 1 -> Lock 2.
                    lock (_sync)
                    {
                        PurgeExpiredLocked(nowUtc);
                        EnforceSessionCapacityLocked();
                        _sessionsByTokenHash[tokenHashHex] = entry;
                        createdSnapshot = entry.ToSnapshot();
                    }

                    // Activate only on outermost commit; purge automatically if the authorizing transaction rolls back.
                    _unitOfWork?.RegisterPostCommitAction(() => MarkSessionCommitted(tokenHashHex));
                    _unitOfWork?.RegisterRollbackAction(() => RevokeByTokenHash(tokenHashHex));
                });
        }
        catch
        {
            RevokeByTokenHash(tokenHashHex);
            throw;
        }

        if (createdSnapshot == null)
            throw new InvalidOperationException("No se pudo registrar la sesión remota autorizada.");

        return new LanIssuedSession(rawToken, createdSnapshot, authoritativeUser);
    }

    /// <summary>
    /// Validates <paramref name="rawToken"/> against stored hashed tokens, idle/absolute timeouts,
    /// and the user's current security revision (without holding Lock 3 while querying Lock 2).
    /// </summary>
    public bool TryValidateToken(
        string? rawToken,
        out LanSessionSnapshot? session,
        out LanSessionValidationFailure failure,
        bool touchActivity = true)
    {
        session = null;
        failure = LanSessionValidationFailure.None;

        if (string.IsNullOrWhiteSpace(rawToken))
        {
            failure = LanSessionValidationFailure.MissingOrMalformed;
            return false;
        }

        var trimmed = rawToken.Trim();
        if (trimmed.Length < 32 || trimmed.Length > 256)
        {
            failure = LanSessionValidationFailure.MissingOrMalformed;
            return false;
        }

        var candidateHashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(trimmed));
        var candidateHashHex = Convert.ToHexString(candidateHashBytes);
        var nowUtc = _timeProvider.GetUtcNow().UtcDateTime;

        LanSessionSnapshot? candidateSnapshot;
        lock (_sync)
        {
            if (!_sessionsByTokenHash.TryGetValue(candidateHashHex, out var entry)
                || !entry.IsCommitted
                || !CryptographicOperations.FixedTimeEquals(entry.TokenHashBytes, candidateHashBytes))
            {
                failure = LanSessionValidationFailure.NotFoundOrRevoked;
                return false;
            }

            if (nowUtc > entry.AbsoluteExpiresAtUtc)
            {
                _sessionsByTokenHash.Remove(candidateHashHex);
                failure = LanSessionValidationFailure.AbsoluteExpired;
                return false;
            }

            if (nowUtc - entry.LastActivityUtc > IdleTimeout)
            {
                _sessionsByTokenHash.Remove(candidateHashHex);
                failure = LanSessionValidationFailure.IdleExpired;
                return false;
            }

            if (touchActivity)
                entry.LastActivityUtc = nowUtc;

            candidateSnapshot = entry.ToSnapshot();
        }

        // Check security revision OUTSIDE Lock 3 so we never invert Lock 2 -> Lock 3.
        if (_revocationSink != null)
        {
            var currentRevision = _revocationSink.GetUserSecurityRevision(candidateSnapshot.UserGuid);
            if (currentRevision != candidateSnapshot.IssuedAtSecurityRevision)
            {
                RevokeByTokenHash(candidateHashHex);
                failure = LanSessionValidationFailure.NotFoundOrRevoked;
                return false;
            }
        }

        session = candidateSnapshot;
        return true;
    }

    /// <summary>Revokes only the session associated with <paramref name="rawToken"/>.</summary>
    public bool RevokeByToken(string? rawToken)
    {
        if (string.IsNullOrWhiteSpace(rawToken))
            return false;

        var hashHex = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(rawToken.Trim())));
        return RevokeByTokenHash(hashHex);
    }

    /// <summary>Revokes a specific session by its non-secret <paramref name="sessionId"/>.</summary>
    public bool RevokeBySessionId(string? sessionId)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
            return false;

        lock (_sync)
        {
            string? keyToRemove = null;
            foreach (var (key, entry) in _sessionsByTokenHash)
            {
                if (string.Equals(entry.SessionId, sessionId, StringComparison.Ordinal))
                {
                    keyToRemove = key;
                    break;
                }
            }

            return keyToRemove != null && _sessionsByTokenHash.Remove(keyToRemove);
        }
    }

    /// <summary>Revokes every active session belonging to <paramref name="userGuid"/>.</summary>
    public int RevokeByUser(Guid userGuid)
    {
        if (userGuid == Guid.Empty)
            return 0;

        lock (_sync)
        {
            var keysToRemove = _sessionsByTokenHash
                .Where(kv => kv.Value.UserGuid == userGuid)
                .Select(kv => kv.Key)
                .ToList();

            foreach (var key in keysToRemove)
                _sessionsByTokenHash.Remove(key);

            return keysToRemove.Count;
        }
    }

    /// <summary>Revokes all active remote sessions immediately.</summary>
    public int RevokeAll()
    {
        lock (_sync)
        {
            var count = _sessionsByTokenHash.Count;
            _sessionsByTokenHash.Clear();
            return count;
        }
    }

    /// <summary>Purges expired sessions from memory.</summary>
    public int PurgeExpired()
    {
        lock (_sync)
            return PurgeExpiredLocked(_timeProvider.GetUtcNow().UtcDateTime);
    }

    private bool RevokeByTokenHash(string hashHex)
    {
        lock (_sync)
            return _sessionsByTokenHash.Remove(hashHex);
    }

    private void MarkSessionCommitted(string hashHex)
    {
        lock (_sync)
        {
            if (_sessionsByTokenHash.TryGetValue(hashHex, out var entry))
                entry.IsCommitted = true;
        }
    }

    private int PurgeExpiredLocked(DateTime nowUtc)
    {
        var expiredKeys = _sessionsByTokenHash
            .Where(kv => nowUtc > kv.Value.AbsoluteExpiresAtUtc || nowUtc - kv.Value.LastActivityUtc > IdleTimeout)
            .Select(kv => kv.Key)
            .ToList();

        foreach (var key in expiredKeys)
            _sessionsByTokenHash.Remove(key);

        return expiredKeys.Count;
    }

    private void EnforceSessionCapacityLocked()
    {
        while (_sessionsByTokenHash.Count >= MaxActiveSessions)
        {
            // Evict least-recently-active session to keep memory strictly bounded.
            string? oldestKey = null;
            var oldestActivity = DateTime.MaxValue;
            foreach (var (key, entry) in _sessionsByTokenHash)
            {
                if (entry.LastActivityUtc < oldestActivity)
                {
                    oldestActivity = entry.LastActivityUtc;
                    oldestKey = key;
                }
            }

            if (oldestKey == null)
                break;

            _sessionsByTokenHash.Remove(oldestKey);
        }
    }

    private static string ToBase64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

    private static string SanitizeClientMachineName(string? machineName)
    {
        if (string.IsNullOrWhiteSpace(machineName))
            return "Equipo LAN";

        var trimmed = machineName.Trim();
        return trimmed.Length <= 64 ? trimmed : trimmed[..64];
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        _trackerSubscription?.Dispose();
        RevokeAll();
    }
}

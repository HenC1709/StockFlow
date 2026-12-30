using System.Security.Cryptography;
using System.Text;

namespace TiendaBodegas.LanHost;

/// <summary>
/// Outcome of verifying and atomically consuming a temporary pairing code.
/// </summary>
public enum LanPairingVerificationStatus
{
    Succeeded = 0,
    NoActiveCode = 1,
    Expired = 2,
    InvalidCode = 3,
    AttemptsExhausted = 4
}

public sealed record LanPairingCodeTicket(
    string FormattedCode,
    DateTime ExpiresAtUtc,
    int MaxAttempts);

public sealed record LanPairingVerificationResult(
    LanPairingVerificationStatus Status,
    string Message)
{
    public bool IsSuccess => Status == LanPairingVerificationStatus.Succeeded;
}

/// <summary>
/// Manages single-use, in-memory temporary pairing codes (8 unambiguous Base32 characters, 5-minute TTL,
/// max 5 failed attempts, atomic consumption). Codes are never persisted or logged (C3, L2-D01, L2-D02).
/// </summary>
public sealed class LanPairingService
{
    public const int CodeLength = 8;
    public const int MaxFailedAttempts = 5;
    public static readonly TimeSpan DefaultCodeLifetime = TimeSpan.FromMinutes(5);

    private const string Base32Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    private sealed class ActivePairingEntry
    {
        public required byte[] NormalizedCodeHash { get; init; }
        public required DateTime ExpiresAtUtc { get; init; }
        public int FailedAttempts { get; set; }
    }

    private readonly TimeProvider _timeProvider;
    private readonly object _sync = new();
    private ActivePairingEntry? _activeEntry;

    public LanPairingService(TimeProvider? timeProvider = null)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Returns whether a non-expired pairing code is currently active in memory.</summary>
    public bool HasActiveCode
    {
        get
        {
            lock (_sync)
            {
                PurgeIfExpiredLocked();
                return _activeEntry != null;
            }
        }
    }

    /// <summary>
    /// Generates a new CSPRNG 8-character Base32 pairing code valid for 5 minutes, replacing any prior active code.
    /// </summary>
    public LanPairingCodeTicket GeneratePairingCode()
    {
        Span<char> chars = stackalloc char[CodeLength];
        for (var i = 0; i < CodeLength; i++)
            chars[i] = Base32Alphabet[RandomNumberGenerator.GetInt32(Base32Alphabet.Length)];

        var normalized = new string(chars);
        var formatted = $"{normalized[..4]}-{normalized[4..]}";
        var codeHash = SHA256.HashData(Encoding.UTF8.GetBytes(normalized));
        var expiresAtUtc = _timeProvider.GetUtcNow().UtcDateTime.Add(DefaultCodeLifetime);

        lock (_sync)
        {
            _activeEntry = new ActivePairingEntry
            {
                NormalizedCodeHash = codeHash,
                ExpiresAtUtc = expiresAtUtc,
                FailedAttempts = 0
            };
        }

        return new LanPairingCodeTicket(formatted, expiresAtUtc, MaxFailedAttempts);
    }

    /// <summary>Cancels any active pairing window immediately.</summary>
    public void CancelActiveCode()
    {
        lock (_sync)
            _activeEntry = null;
    }

    /// <summary>
    /// Verifies <paramref name="rawCode"/> in constant time and atomically consumes the active code on match.
    /// Under concurrent attempts, at most one caller can succeed.
    /// </summary>
    public LanPairingVerificationResult VerifyAndConsume(string? rawCode)
    {
        var normalized = NormalizeCode(rawCode);
        var candidateHash = SHA256.HashData(Encoding.UTF8.GetBytes(normalized));

        lock (_sync)
        {
            if (_activeEntry == null)
            {
                return new LanPairingVerificationResult(
                    LanPairingVerificationStatus.NoActiveCode,
                    "El emparejamiento no está habilitado en este momento. Genere un código temporal en el equipo anfitrión.");
            }

            var nowUtc = _timeProvider.GetUtcNow().UtcDateTime;
            if (nowUtc > _activeEntry.ExpiresAtUtc)
            {
                _activeEntry = null;
                return new LanPairingVerificationResult(
                    LanPairingVerificationStatus.Expired,
                    "El código de emparejamiento expiró. Genere uno nuevo en el equipo anfitrión.");
            }

            var matches = normalized.Length == CodeLength
                && CryptographicOperations.FixedTimeEquals(candidateHash, _activeEntry.NormalizedCodeHash);

            if (matches)
            {
                // Atomic single-use consumption inside lock.
                _activeEntry = null;
                return new LanPairingVerificationResult(
                    LanPairingVerificationStatus.Succeeded,
                    "Código de emparejamiento verificado correctamente.");
            }

            _activeEntry.FailedAttempts++;
            if (_activeEntry.FailedAttempts >= MaxFailedAttempts)
            {
                _activeEntry = null;
                return new LanPairingVerificationResult(
                    LanPairingVerificationStatus.AttemptsExhausted,
                    "Se agotaron los intentos permitidos para este código de emparejamiento. Genere uno nuevo en el equipo anfitrión.");
            }

            return new LanPairingVerificationResult(
                LanPairingVerificationStatus.InvalidCode,
                "Código de emparejamiento inválido.");
        }
    }

    private void PurgeIfExpiredLocked()
    {
        if (_activeEntry != null && _timeProvider.GetUtcNow().UtcDateTime > _activeEntry.ExpiresAtUtc)
            _activeEntry = null;
    }

    private static string NormalizeCode(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return string.Empty;

        var builder = new StringBuilder(raw.Length);
        foreach (var ch in raw)
        {
            if (char.IsWhiteSpace(ch) || ch == '-')
                continue;

            builder.Append(char.ToUpperInvariant(ch));
        }

        return builder.ToString();
    }
}

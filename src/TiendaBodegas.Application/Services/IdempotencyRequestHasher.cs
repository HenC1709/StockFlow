using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace TiendaBodegas.Application.Services;

/// <summary>
/// Builds culture-invariant SHA-256 fingerprints over canonical operation payloads
/// without depending on mutable store settings or rounding distinct amounts together.
/// </summary>
public static class IdempotencyRequestHasher
{
    private static readonly JsonSerializerOptions CanonicalJsonOptions = new()
    {
        WriteIndented = false
    };

    /// <summary>
    /// Computes an uppercase 64-character SHA-256 hex digest for <paramref name="canonicalPayload"/>.
    /// </summary>
    public static string ComputeHash(object canonicalPayload)
    {
        ArgumentNullException.ThrowIfNull(canonicalPayload);

        var json = JsonSerializer.Serialize(canonicalPayload, CanonicalJsonOptions);
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(json));
        return Convert.ToHexString(bytes);
    }

    /// <summary>
    /// Normalizes a decimal to exact invariant string form (stripping only algebraically insignificant trailing zeros).
    /// Never rounds distinct values together or depends on active currency settings.
    /// </summary>
    public static string ExactDecimal(decimal value)
    {
        var normalized = value == 0m ? 0m : value / 1.000000000000000000000000000000m;
        return normalized.ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// Normalizes an optional decimal while keeping null distinct from zero.
    /// </summary>
    public static string? ExactDecimal(decimal? value) =>
        value.HasValue ? ExactDecimal(value.Value) : null;

    /// <summary>
    /// Formats a DateTime using ISO 8601 round-trip format in invariant culture.
    /// </summary>
    public static string ExactDateTime(DateTime value) =>
        value.ToString("O", CultureInfo.InvariantCulture);

    /// <summary>
    /// Formats an optional DateTime while preserving null.
    /// </summary>
    public static string? ExactDateTime(DateTime? value) =>
        value.HasValue ? value.Value.ToString("O", CultureInfo.InvariantCulture) : null;

    /// <summary>
    /// Formats an optional GUID canonically while preserving null.
    /// </summary>
    public static string? ExactGuid(Guid? value) =>
        value.HasValue ? value.Value.ToString("D") : null;

    /// <summary>
    /// Trims a non-null string while keeping null distinct from empty string.
    /// </summary>
    public static string? PreservedTrim(string? value) =>
        value is null ? null : value.Trim();

    /// <summary>
    /// Trims and uppercases an optional currency code while preserving null.
    /// </summary>
    public static string? PreservedUpperTrim(string? value) =>
        value is null ? null : value.Trim().ToUpperInvariant();
}

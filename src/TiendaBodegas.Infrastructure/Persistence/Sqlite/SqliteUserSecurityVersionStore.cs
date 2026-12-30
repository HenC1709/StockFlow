using System.Globalization;
using TiendaBodegas.Application.Interfaces;

namespace TiendaBodegas.Infrastructure.Persistence.Sqlite;

/// <summary>
/// SQLite-backed implementation of <see cref="IUserSecurityVersionStore"/> storing per-user monotonic security versions
/// inside the existing v30 <c>AppMetadata</c> table so every bump participates atomically in the active
/// <c>BEGIN IMMEDIATE</c> transaction and rolls back automatically on failure (L2-C-F01).
/// </summary>
public sealed class SqliteUserSecurityVersionStore : IUserSecurityVersionStore
{
    private const string KeyPrefix = "auth.user_sec_ver.";
    private readonly SqliteDataContext _context;

    public SqliteUserSecurityVersionStore(SqliteDataContext context)
    {
        _context = context ?? throw new ArgumentNullException(nameof(context));
    }

    /// <inheritdoc />
    public long GetSecurityVersion(Guid userGuid)
    {
        if (userGuid == Guid.Empty)
            return 0;

        var raw = _context.GetMetadata(BuildKey(userGuid));
        return long.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) && parsed >= 0
            ? parsed
            : 0;
    }

    /// <inheritdoc />
    public long IncrementSecurityVersion(Guid userGuid)
    {
        if (userGuid == Guid.Empty)
            throw new ArgumentException("UserGuid es obligatorio.", nameof(userGuid));

        var next = GetSecurityVersion(userGuid) + 1;
        _context.SetMetadata(BuildKey(userGuid), next.ToString(CultureInfo.InvariantCulture));
        return next;
    }

    private static string BuildKey(Guid userGuid) => $"{KeyPrefix}{userGuid:N}";
}

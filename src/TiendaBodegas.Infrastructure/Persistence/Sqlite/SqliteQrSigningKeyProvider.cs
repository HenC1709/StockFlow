using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using TiendaBodegas.Application.Interfaces;
using TiendaBodegas.Infrastructure.Security;

namespace TiendaBodegas.Infrastructure.Persistence.Sqlite;

/// <summary>
/// SQLite-backed <see cref="IQrSigningKeyProvider"/> that lazily generates and persists a 256-bit
/// HMAC-SHA256 signing key inside <c>SecurityKeys</c>, protected at rest with Windows DPAPI.
/// </summary>
public sealed class SqliteQrSigningKeyProvider : IQrSigningKeyProvider
{
    /// <summary>Primary key identifying the QR HMAC-SHA256 secret inside <c>SecurityKeys</c>.</summary>
    public const string QrHmacKeyName = "QrHmacSha256";

    private const int KeyLengthBytes = 32;
    private const string DpapiPrefix = "DPAPI:";
    private static readonly byte[] DpapiEntropy = Encoding.UTF8.GetBytes("StockFlow.QrHmacSha256.v1");

    private readonly SqliteDataContext _context;
    private readonly object _sync = new();
    private byte[]? _cachedKey;

    /// <summary>
    /// Initializes a new instance of <see cref="SqliteQrSigningKeyProvider"/> and invalidates its cache on database restore.
    /// </summary>
    public SqliteQrSigningKeyProvider(SqliteDataContext context, IDatabaseBackupService? backupService = null)
    {
        _context = context ?? throw new ArgumentNullException(nameof(context));
        if (backupService != null)
            backupService.DatabaseRestored += InvalidateCache;
    }

    /// <inheritdoc />
    public byte[] GetQrHmacKey()
    {
        lock (_sync)
        {
            if (_cachedKey != null)
                return (byte[])_cachedKey.Clone();

            _cachedKey = LoadOrCreateKey();
            return (byte[])_cachedKey.Clone();
        }
    }

    /// <summary>
    /// Clears the in-memory cached key so the next call reloads it from the active SQLite database.
    /// </summary>
    public void InvalidateCache()
    {
        lock (_sync)
        {
            if (_cachedKey != null)
            {
                CryptographicOperations.ZeroMemory(_cachedKey);
                _cachedKey = null;
            }
        }
    }

    private byte[] LoadOrCreateKey()
    {
        _context.InitializeSchema();

        using var connection = _context.CreateOpenConnection();
        var existingStored = ReadStoredSecret(connection);
        if (!string.IsNullOrWhiteSpace(existingStored))
            return ResolveAndUpgradeIfLegacy(connection, existingStored);

        var newKey = RandomNumberGenerator.GetBytes(KeyLengthBytes);
        var protectedPayload = ProtectSecretForStorage(newKey);

        using (var insertCommand = connection.CreateCommand())
        {
            insertCommand.CommandText = """
                INSERT OR IGNORE INTO SecurityKeys (Name, SecretHex, CreatedAtUtc)
                VALUES (@Name, @SecretHex, @CreatedAtUtc);
                """;
            insertCommand.Parameters.AddWithValue("@Name", QrHmacKeyName);
            insertCommand.Parameters.AddWithValue("@SecretHex", protectedPayload);
            insertCommand.Parameters.AddWithValue("@CreatedAtUtc", DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture));
            insertCommand.ExecuteNonQuery();
        }

        // Re-read after INSERT OR IGNORE so concurrent initializations converge on the persisted key.
        var persistedStored = ReadStoredSecret(connection);
        if (string.IsNullOrWhiteSpace(persistedStored))
            return newKey;

        CryptographicOperations.ZeroMemory(newKey);
        return ResolveAndUpgradeIfLegacy(connection, persistedStored);
    }

    private static byte[] ResolveAndUpgradeIfLegacy(Microsoft.Data.Sqlite.SqliteConnection connection, string storedValue)
    {
        var key = UnprotectStoredSecret(storedValue, out var needsDpapiUpgrade);
        if (needsDpapiUpgrade)
            UpdateStoredSecret(connection, ProtectSecretForStorage(key));

        return key;
    }

    private static string ProtectSecretForStorage(byte[] rawKey)
    {
        if (!OperatingSystem.IsWindows())
            return Convert.ToHexString(rawKey);

        var protectedBytes = WindowsDpapiProtector.Protect(rawKey, DpapiEntropy);
        return DpapiPrefix + Convert.ToBase64String(protectedBytes);
    }

    private static byte[] UnprotectStoredSecret(string storedValue, out bool needsDpapiUpgrade)
    {
        if (storedValue.StartsWith(DpapiPrefix, StringComparison.Ordinal))
        {
            needsDpapiUpgrade = false;
            if (!OperatingSystem.IsWindows())
                throw new PlatformNotSupportedException("La clave QR protegida con DPAPI solo puede descifrarse en Windows.");

            var protectedBytes = Convert.FromBase64String(storedValue[DpapiPrefix.Length..]);
            var key = WindowsDpapiProtector.Unprotect(protectedBytes, DpapiEntropy);
            if (key.Length != KeyLengthBytes)
            {
                CryptographicOperations.ZeroMemory(key);
                throw new CryptographicException("La clave HMAC-SHA256 descifrada tiene una longitud inválida.");
            }

            return key;
        }

        // Legacy plaintext hex rows are upgraded in place to DPAPI on Windows.
        var legacyKey = Convert.FromHexString(storedValue);
        needsDpapiUpgrade = OperatingSystem.IsWindows();
        return legacyKey;
    }

    private static string? ReadStoredSecret(Microsoft.Data.Sqlite.SqliteConnection connection)
    {
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT SecretHex
            FROM SecurityKeys
            WHERE Name = @Name;
            """;
        command.Parameters.AddWithValue("@Name", QrHmacKeyName);

        var value = command.ExecuteScalar() as string;
        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }

    private static void UpdateStoredSecret(Microsoft.Data.Sqlite.SqliteConnection connection, string protectedSecret)
    {
        using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE SecurityKeys
            SET SecretHex = @SecretHex
            WHERE Name = @Name;
            """;
        command.Parameters.AddWithValue("@Name", QrHmacKeyName);
        command.Parameters.AddWithValue("@SecretHex", protectedSecret);
        command.ExecuteNonQuery();
    }
}

using System.Globalization;
using System.Text;
using System.Text.Json;
using TiendaBodegas.Infrastructure.Persistence;

namespace TiendaBodegas.Infrastructure.Lan;

/// <summary>
/// Outcome of reading <c>lan-config.json</c> from the local data directory.
/// </summary>
public enum LanConfigurationLoadStatus
{
    /// <summary>No configuration file exists yet; safe Local default returned without creating files.</summary>
    NotFoundDefaultLocal = 0,

    /// <summary>Existing configuration file parsed and passed all validation rules.</summary>
    Loaded = 1,

    /// <summary>Existing configuration file is corrupted, unreadable, or violates validation rules.</summary>
    CorruptedOrInvalid = 2
}

/// <summary>
/// Explicit result returned when loading per-machine LAN configuration.
/// On corruption or invalid state, <see cref="Configuration"/> always falls back to <see cref="LanOperatingMode.Local"/>
/// so Host mode is never activated unsafely.
/// </summary>
public sealed record LanConfigurationLoadResult(
    LanConfigurationLoadStatus Status,
    LanConfiguration Configuration,
    bool HasExistingFile,
    string? ErrorMessage = null);

/// <summary>
/// Atomic, corruption-resilient store for <c>&lt;DataDirectory&gt;\lan\lan-config.json</c>.
/// Preserves existing corrupted files and pinned TLS trust unless an explicit controlled recovery or trust replacement is requested.
/// </summary>
public sealed class LanConfigurationStore
{
    public const string LanSubdirectoryName = "lan";
    public const string ConfigFileName = "lan-config.json";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        AllowTrailingCommas = false
    };

    private readonly Func<DateTime> _utcNow;

    /// <summary>Gets the canonical local operational data directory associated with this store.</summary>
    public string DataDirectory { get; }

    /// <summary>Gets the <c>lan</c> subdirectory path under <see cref="DataDirectory"/>.</summary>
    public string LanDirectory { get; }

    /// <summary>Gets the full path to <c>lan-config.json</c>.</summary>
    public string ConfigFilePath { get; }

    public LanConfigurationStore(string dataDirectory, Func<DateTime>? utcNow = null)
    {
        DataDirectory = AppDataPaths.EnsureLocalOperationalDirectory(dataDirectory);
        LanDirectory = Path.Combine(DataDirectory, LanSubdirectoryName);
        ConfigFilePath = Path.Combine(LanDirectory, ConfigFileName);
        _utcNow = utcNow ?? (() => DateTime.UtcNow);
    }

    /// <summary>
    /// Reads and validates <c>lan-config.json</c> without creating files or mutating existing corrupted state.
    /// </summary>
    public LanConfigurationLoadResult Load()
    {
        if (!File.Exists(ConfigFilePath))
        {
            return new LanConfigurationLoadResult(
                LanConfigurationLoadStatus.NotFoundDefaultLocal,
                LanConfiguration.CreateDefaultLocal(),
                HasExistingFile: false);
        }

        string rawJson;
        try
        {
            rawJson = File.ReadAllText(ConfigFilePath, Encoding.UTF8);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new LanConfigurationLoadResult(
                LanConfigurationLoadStatus.CorruptedOrInvalid,
                LanConfiguration.CreateDefaultLocal(),
                HasExistingFile: true,
                ErrorMessage: $"No se pudo leer la configuración LAN local: {ex.Message}");
        }

        if (string.IsNullOrWhiteSpace(rawJson))
        {
            return new LanConfigurationLoadResult(
                LanConfigurationLoadStatus.CorruptedOrInvalid,
                LanConfiguration.CreateDefaultLocal(),
                HasExistingFile: true,
                ErrorMessage: "El archivo de configuración LAN está vacío o truncado.");
        }

        LanConfiguration? parsed;
        try
        {
            parsed = JsonSerializer.Deserialize<LanConfiguration>(rawJson, JsonOptions);
        }
        catch (JsonException ex)
        {
            return new LanConfigurationLoadResult(
                LanConfigurationLoadStatus.CorruptedOrInvalid,
                LanConfiguration.CreateDefaultLocal(),
                HasExistingFile: true,
                ErrorMessage: $"El archivo de configuración LAN contiene JSON inválido: {ex.Message}");
        }

        var validation = LanConfigurationValidator.Validate(parsed);
        if (!validation.IsValid || parsed == null)
        {
            return new LanConfigurationLoadResult(
                LanConfigurationLoadStatus.CorruptedOrInvalid,
                LanConfiguration.CreateDefaultLocal(),
                HasExistingFile: true,
                ErrorMessage: $"La configuración LAN es inválida: {validation.CombinedErrorMessage}");
        }

        return new LanConfigurationLoadResult(
            LanConfigurationLoadStatus.Loaded,
            Normalize(parsed),
            HasExistingFile: true);
    }

    /// <summary>
    /// Validates and atomically persists <paramref name="configuration"/> to <c>lan-config.json</c>.
    /// Refuses to silently overwrite corrupted files or silently substitute an already pinned SPKI trust unless explicitly authorized.
    /// </summary>
    public LanConfiguration Save(
        LanConfiguration configuration,
        bool allowOverwriteCorrupted = false,
        bool allowReplacePinnedTrust = false)
    {
        var validation = LanConfigurationValidator.Validate(configuration);
        if (!validation.IsValid)
            throw new InvalidOperationException($"Configuración LAN inválida: {validation.CombinedErrorMessage}");

        var normalized = Normalize(configuration);
        var current = Load();

        if (current.Status == LanConfigurationLoadStatus.CorruptedOrInvalid && !allowOverwriteCorrupted)
        {
            throw new InvalidOperationException(
                "Existe un archivo de configuración LAN corrupto o inválido. Ejecute una recuperación controlada antes de sobrescribirlo.");
        }

        if (current.Status == LanConfigurationLoadStatus.Loaded && !allowReplacePinnedTrust)
        {
            var existingPin = current.Configuration.EffectiveClient.PinnedSpkiSha256;
            var newPin = normalized.EffectiveClient.PinnedSpkiSha256;

            if (!string.IsNullOrWhiteSpace(existingPin)
                && !string.IsNullOrWhiteSpace(newPin)
                && !string.Equals(existingPin, newPin, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    "No se permite sustituir silenciosamente una huella TLS SPKI previamente fijada. Confirme explícitamente el reemplazo de confianza.");
            }
        }

        WriteAtomically(normalized);
        return normalized;
    }

    /// <summary>
    /// Controlled recovery for a corrupted or invalid <c>lan-config.json</c>: archives the damaged file for diagnosis
    /// and writes a clean standalone Local configuration.
    /// </summary>
    public string RecoverCorruptedToSafeLocal()
    {
        Directory.CreateDirectory(LanDirectory);

        var archivedPath = string.Empty;
        if (File.Exists(ConfigFilePath))
        {
            var stamp = _utcNow().ToString("yyyyMMddHHmmssfff", CultureInfo.InvariantCulture);
            archivedPath = Path.Combine(LanDirectory, $"lan-config.corrupt-{stamp}.json");
            File.Move(ConfigFilePath, archivedPath, overwrite: false);
        }

        WriteAtomically(LanConfiguration.CreateDefaultLocal());
        return archivedPath;
    }

    private void WriteAtomically(LanConfiguration configuration)
    {
        Directory.CreateDirectory(LanDirectory);

        var json = JsonSerializer.Serialize(configuration, JsonOptions);
        var tempPath = Path.Combine(LanDirectory, $"{ConfigFileName}.{Guid.NewGuid():N}.tmp");

        try
        {
            using (var stream = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var writer = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)))
            {
                writer.Write(json);
                writer.Flush();
                stream.Flush(flushToDisk: true);
            }

            if (File.Exists(ConfigFilePath))
            {
                File.Replace(tempPath, ConfigFilePath, destinationBackupFileName: null, ignoreMetadataErrors: true);
            }
            else
            {
                File.Move(tempPath, ConfigFilePath, overwrite: false);
            }
        }
        catch
        {
            TryDeleteFile(tempPath);
            throw;
        }
    }

    private static LanConfiguration Normalize(LanConfiguration config)
    {
        var host = config.EffectiveHost;
        var client = config.EffectiveClient;

        var normalizedHostId = LanConfigurationValidator.IsValidNonEmptyGuid(host.HostId)
            ? Guid.Parse(host.HostId.Trim()).ToString("D")
            : string.Empty;

        var normalizedExpectedHostId = LanConfigurationValidator.IsValidNonEmptyGuid(client.ExpectedHostId)
            ? Guid.Parse(client.ExpectedHostId.Trim()).ToString("D")
            : string.Empty;

        var normalizedPin = LanTlsPinValidator.TryParseSpkiSha256Hex(client.PinnedSpkiSha256, out var pinBytes)
            ? Convert.ToHexString(pinBytes)
            : string.Empty;

        return new LanConfiguration(
            SchemaVersion: config.SchemaVersion,
            Mode: config.Mode,
            Host: new LanHostConfiguration(
                HostId: normalizedHostId,
                Port: host.Port,
                SelectedInterfaceId: host.SelectedInterfaceId?.Trim() ?? string.Empty,
                BindAddress: host.BindAddress?.Trim() ?? string.Empty),
            Client: new LanClientConfiguration(
                HostAddress: client.HostAddress?.Trim() ?? string.Empty,
                Port: client.Port,
                PinnedSpkiSha256: normalizedPin,
                ExpectedHostId: normalizedExpectedHostId,
                ExpectedHostDisplayName: client.ExpectedHostDisplayName?.Trim() ?? string.Empty,
                PairedAtUtc: client.PairedAtUtc?.ToUniversalTime()));
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}

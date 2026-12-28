using System.Net;
using System.Net.Sockets;
using System.Text.Json.Serialization;

namespace TiendaBodegas.Infrastructure.Lan;

/// <summary>
/// Per-machine LAN operating mode for StockFlow.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum LanOperatingMode
{
    /// <summary>Standalone desktop mode without Kestrel or remote connections.</summary>
    Local = 0,

    /// <summary>Host PC operating on local SQLite and serving authenticated LAN clients over HTTPS.</summary>
    Host = 1,

    /// <summary>Secondary client PC connecting exclusively to a pinned LAN host over HTTPS.</summary>
    Client = 2
}

/// <summary>
/// Host-side network configuration. Requires an explicit private LAN interface and bind address (never 0.0.0.0 by default).
/// </summary>
public sealed record LanHostConfiguration(
    string HostId = "",
    int Port = LanConfiguration.DefaultPort,
    string SelectedInterfaceId = "",
    string BindAddress = "");

/// <summary>
/// Client-side pinned host trust and endpoint configuration. Contains zero secrets or credentials.
/// </summary>
public sealed record LanClientConfiguration(
    string HostAddress = "",
    int Port = LanConfiguration.DefaultPort,
    string PinnedSpkiSha256 = "",
    string ExpectedHostId = "",
    string ExpectedHostDisplayName = "",
    DateTime? PairedAtUtc = null);

/// <summary>
/// Versioned per-machine LAN configuration stored in <c>&lt;DataDirectory&gt;\lan\lan-config.json</c>.
/// </summary>
public sealed record LanConfiguration(
    int SchemaVersion = LanConfiguration.CurrentSchemaVersion,
    LanOperatingMode Mode = LanOperatingMode.Local,
    LanHostConfiguration? Host = null,
    LanClientConfiguration? Client = null)
{
    public const int CurrentSchemaVersion = 1;
    public const int DefaultPort = 51843;
    public const int MinPort = 1024;
    public const int MaxPort = 65535;

    public LanHostConfiguration EffectiveHost => Host ?? new LanHostConfiguration();
    public LanClientConfiguration EffectiveClient => Client ?? new LanClientConfiguration();

    /// <summary>Creates a safe default standalone Local configuration with no active listener or pinned client.</summary>
    public static LanConfiguration CreateDefaultLocal() =>
        new(
            SchemaVersion: CurrentSchemaVersion,
            Mode: LanOperatingMode.Local,
            Host: new LanHostConfiguration(),
            Client: new LanClientConfiguration());
}

/// <summary>
/// Result of validating a <see cref="LanConfiguration"/> instance.
/// </summary>
public sealed record LanConfigurationValidationResult(
    bool IsValid,
    IReadOnlyList<string> Errors)
{
    public static LanConfigurationValidationResult Success() =>
        new(true, Array.Empty<string>());

    public static LanConfigurationValidationResult Failure(params string[] errors) =>
        new(false, errors);

    public string CombinedErrorMessage => string.Join(" ", Errors);
}

/// <summary>
/// Network address classification helpers enforcing private LAN boundaries (L2-D03).
/// </summary>
public static class LanNetworkAddressPolicy
{
    /// <summary>
    /// Returns whether <paramref name="address"/> is a valid private LAN unicast IP address
    /// (RFC 1918 IPv4 or IPv6 Unique Local), explicitly rejecting wildcard (0.0.0.0 / ::),
    /// loopback, link-local APIPA (169.254.x.x), multicast, broadcast, and public Internet addresses.
    /// </summary>
    public static bool IsPrivateLanAddress(IPAddress? address)
    {
        if (address == null)
            return false;

        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();

        if (IPAddress.Any.Equals(address)
            || IPAddress.IPv6Any.Equals(address)
            || IPAddress.Loopback.Equals(address)
            || IPAddress.IPv6Loopback.Equals(address)
            || IPAddress.Broadcast.Equals(address)
            || IPAddress.None.Equals(address)
            || IPAddress.IPv6None.Equals(address))
        {
            return false;
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var bytes = address.GetAddressBytes();
            if (bytes.Length != 4)
                return false;

            // Reject 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16 (APIPA), multicast/reserved (>=224).
            if (bytes[0] == 0 || bytes[0] == 127 || bytes[0] >= 224)
                return false;
            if (bytes[0] == 169 && bytes[1] == 254)
                return false;

            // RFC 1918 private ranges: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16.
            return bytes[0] == 10
                || (bytes[0] == 172 && bytes[1] is >= 16 and <= 31)
                || (bytes[0] == 192 && bytes[1] == 168);
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.IsIPv6Multicast || address.IsIPv6LinkLocal || address.IsIPv6SiteLocal)
                return false;

            var bytes = address.GetAddressBytes();
            // RFC 4193 Unique Local IPv6 (fc00::/7).
            return bytes.Length == 16 && (bytes[0] & 0xFE) == 0xFC;
        }

        return false;
    }

    /// <summary>
    /// Validates a target host name or IP address for client connections or SAN entries (no scheme, path, or wildcard).
    /// </summary>
    public static bool IsValidHostNameOrIp(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return false;

        var trimmed = value.Trim();
        if (trimmed.Contains("://", StringComparison.Ordinal)
            || trimmed.Contains('/', StringComparison.Ordinal)
            || trimmed.Contains('\\', StringComparison.Ordinal)
            || trimmed.Contains('*', StringComparison.Ordinal)
            || trimmed.Contains('?', StringComparison.Ordinal)
            || trimmed.Contains('#', StringComparison.Ordinal)
            || trimmed.Contains('@', StringComparison.Ordinal)
            || trimmed.Any(char.IsWhiteSpace))
        {
            return false;
        }

        if (IPAddress.TryParse(trimmed, out var ip))
            return !IPAddress.Any.Equals(ip) && !IPAddress.IPv6Any.Equals(ip) && !IPAddress.Broadcast.Equals(ip);

        return Uri.CheckHostName(trimmed) == UriHostNameType.Dns;
    }
}

/// <summary>
/// Validates <see cref="LanConfiguration"/> invariants for Local, Host, and Client modes.
/// </summary>
public static class LanConfigurationValidator
{
    public static LanConfigurationValidationResult Validate(LanConfiguration? config)
    {
        if (config == null)
            return LanConfigurationValidationResult.Failure("La configuración LAN no puede ser nula.");

        var errors = new List<string>();

        if (config.SchemaVersion != LanConfiguration.CurrentSchemaVersion)
            errors.Add($"La versión de esquema LAN '{config.SchemaVersion}' no es compatible (se esperaba {LanConfiguration.CurrentSchemaVersion}).");

        if (!Enum.IsDefined(config.Mode))
            errors.Add("El modo de operación LAN especificado no es válido.");

        var host = config.EffectiveHost;
        var client = config.EffectiveClient;

        if (host.Port < LanConfiguration.MinPort || host.Port > LanConfiguration.MaxPort)
            errors.Add($"El puerto del anfitrión ({host.Port}) debe estar entre {LanConfiguration.MinPort} y {LanConfiguration.MaxPort}.");

        if (client.Port < LanConfiguration.MinPort || client.Port > LanConfiguration.MaxPort)
            errors.Add($"El puerto del cliente ({client.Port}) debe estar entre {LanConfiguration.MinPort} y {LanConfiguration.MaxPort}.");

        if (!string.IsNullOrWhiteSpace(host.HostId) && !IsValidNonEmptyGuid(host.HostId))
            errors.Add("El identificador HostId del anfitrión no es un GUID válido.");

        if (!string.IsNullOrWhiteSpace(client.PinnedSpkiSha256)
            && !LanTlsPinValidator.TryParseSpkiSha256Hex(client.PinnedSpkiSha256, out _))
        {
            errors.Add("La huella SPKI fijada tiene un formato inválido (se requieren 64 caracteres hexadecimales).");
        }

        if (!string.IsNullOrWhiteSpace(client.ExpectedHostId) && !IsValidNonEmptyGuid(client.ExpectedHostId))
            errors.Add("El identificador ExpectedHostId del cliente no es un GUID válido.");

        if (config.Mode == LanOperatingMode.Host)
        {
            if (!IsValidNonEmptyGuid(host.HostId))
                errors.Add("El modo Anfitrión exige un HostId GUID estable y no vacío.");

            if (string.IsNullOrWhiteSpace(host.SelectedInterfaceId))
                errors.Add("El modo Anfitrión exige seleccionar explícitamente una interfaz de red privada.");

            if (string.IsNullOrWhiteSpace(host.BindAddress))
            {
                errors.Add("El modo Anfitrión exige una dirección IP privada explícita (no se admite 0.0.0.0).");
            }
            else if (!IPAddress.TryParse(host.BindAddress.Trim(), out var bindIp))
            {
                errors.Add($"La dirección de escucha '{host.BindAddress}' no es una dirección IP válida.");
            }
            else if (!LanNetworkAddressPolicy.IsPrivateLanAddress(bindIp))
            {
                errors.Add($"La dirección de escucha '{host.BindAddress}' debe ser una dirección IP privada LAN válida (no se admite 0.0.0.0, loopback ni IP pública).");
            }
        }
        else if (config.Mode == LanOperatingMode.Client)
        {
            if (string.IsNullOrWhiteSpace(client.HostAddress))
            {
                errors.Add("El modo Cliente exige una dirección o nombre de equipo del anfitrión.");
            }
            else if (client.HostAddress.Trim().StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            {
                errors.Add("No se permite configurar conexiones HTTP sin cifrado TLS.");
            }
            else if (!LanNetworkAddressPolicy.IsValidHostNameOrIp(client.HostAddress))
            {
                errors.Add($"La dirección del anfitrión '{client.HostAddress}' no es un nombre de equipo o IP válido.");
            }

            if (string.IsNullOrWhiteSpace(client.PinnedSpkiSha256))
                errors.Add("El modo Cliente exige una huella SPKI SHA-256 fijada mediante emparejamiento verificado.");

            if (!IsValidNonEmptyGuid(client.ExpectedHostId))
                errors.Add("El modo Cliente exige el identificador ExpectedHostId del anfitrión.");

            if (!client.PairedAtUtc.HasValue)
                errors.Add("El modo Cliente exige una fecha de emparejamiento verificada (PairedAtUtc).");
        }

        return errors.Count == 0
            ? LanConfigurationValidationResult.Success()
            : new LanConfigurationValidationResult(false, errors);
    }

    internal static bool IsValidNonEmptyGuid(string? value) =>
        !string.IsNullOrWhiteSpace(value)
        && Guid.TryParse(value.Trim(), out var parsed)
        && parsed != Guid.Empty;
}

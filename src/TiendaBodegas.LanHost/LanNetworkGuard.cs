using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using TiendaBodegas.Infrastructure.Lan;

namespace TiendaBodegas.LanHost;

/// <summary>
/// Enforces L2-D03 network boundaries: validates that the configured private LAN interface exists and owns
/// the configured bind address on this host, and filters incoming socket origins strictly by TCP RemoteIpAddress
/// (never trusting X-Forwarded-For or X-Real-IP headers).
/// </summary>
public static class LanNetworkGuard
{
    public const string LoopbackTestInterfaceId = "loopback-test";

    /// <summary>
    /// Validates the host bind configuration and verifies that the selected local network interface is active
    /// and currently owns <paramref name="bindIp"/> on this machine.
    /// </summary>
    public static (bool IsValid, IPAddress? BindIp, string ErrorMessage) ValidateHostBindEndpoint(
        LanHostConfiguration hostConfig,
        LanHostRuntimeOptions options)
    {
        ArgumentNullException.ThrowIfNull(hostConfig);
        ArgumentNullException.ThrowIfNull(options);

        if (hostConfig.Port < LanConfiguration.MinPort || hostConfig.Port > LanConfiguration.MaxPort)
            return (false, null, $"El puerto configurado ({hostConfig.Port}) está fuera del rango permitido ({LanConfiguration.MinPort}-{LanConfiguration.MaxPort}).");

        if (string.IsNullOrWhiteSpace(hostConfig.BindAddress)
            || !IPAddress.TryParse(hostConfig.BindAddress.Trim(), out var parsedIp))
        {
            return (false, null, "La dirección de escucha LAN no es una dirección IP válida.");
        }

        if (parsedIp.IsIPv4MappedToIPv6)
            parsedIp = parsedIp.MapToIPv4();

        if (IPAddress.Any.Equals(parsedIp) || IPAddress.IPv6Any.Equals(parsedIp))
            return (false, null, "No se permite escuchar en direcciones comodín (0.0.0.0 o ::). Seleccione una interfaz privada específica.");

        var isLoopback = IPAddress.Loopback.Equals(parsedIp) || IPAddress.IPv6Loopback.Equals(parsedIp);
        if (isLoopback)
        {
            if (!options.AllowLoopbackForTesting)
                return (false, null, "El modo anfitrión exige una dirección IP privada LAN real; loopback solo está permitido en pruebas controladas.");

            return (true, parsedIp, string.Empty);
        }

        if (!LanNetworkAddressPolicy.IsPrivateLanAddress(parsedIp))
            return (false, null, $"La dirección '{parsedIp}' no pertenece a una red privada LAN autorizada.");

        if (string.IsNullOrWhiteSpace(hostConfig.SelectedInterfaceId))
            return (false, null, "Debe seleccionar explícitamente una interfaz de red privada activa.");

        if (options.InterfaceValidatorOverride != null)
        {
            var (ok, err) = options.InterfaceValidatorOverride(hostConfig.SelectedInterfaceId.Trim(), parsedIp);
            return ok ? (true, parsedIp, string.Empty) : (false, null, err);
        }

        return VerifyLocalNetworkInterfaceOwnsAddress(hostConfig.SelectedInterfaceId.Trim(), parsedIp);
    }

    /// <summary>
    /// Verifies that the incoming TCP socket origin <paramref name="remoteIp"/> belongs to an authorized LAN origin.
    /// Never inspects X-Forwarded-For, X-Real-IP, or other client-supplied headers.
    /// </summary>
    public static bool IsAllowedRemoteOrigin(IPAddress? remoteIp, bool allowLoopbackForTesting)
    {
        if (remoteIp == null)
            return false;

        var normalized = remoteIp.IsIPv4MappedToIPv6 ? remoteIp.MapToIPv4() : remoteIp;
        if (LanNetworkAddressPolicy.IsPrivateLanAddress(normalized))
            return true;

        if (allowLoopbackForTesting
            && (IPAddress.Loopback.Equals(normalized) || IPAddress.IPv6Loopback.Equals(normalized)))
        {
            return true;
        }

        return false;
    }

    private static (bool IsValid, IPAddress? BindIp, string ErrorMessage) VerifyLocalNetworkInterfaceOwnsAddress(
        string selectedInterfaceId,
        IPAddress bindIp)
    {
        try
        {
            var interfaces = NetworkInterface.GetAllNetworkInterfaces();
            var matchedNic = interfaces.FirstOrDefault(nic =>
                string.Equals(nic.Id, selectedInterfaceId, StringComparison.OrdinalIgnoreCase)
                || string.Equals(nic.Name, selectedInterfaceId, StringComparison.OrdinalIgnoreCase));

            if (matchedNic == null)
                return (false, null, $"La interfaz de red seleccionada ('{selectedInterfaceId}') no existe o fue desconectada en este equipo.");

            if (matchedNic.OperationalStatus != OperationalStatus.Up)
                return (false, null, $"La interfaz de red seleccionada ('{matchedNic.Name}') no está activa actualmente.");

            var ownsAddress = matchedNic.GetIPProperties().UnicastAddresses
                .Select(u => u.Address.IsIPv4MappedToIPv6 ? u.Address.MapToIPv4() : u.Address)
                .Any(addr => addr.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6 && addr.Equals(bindIp));

            if (!ownsAddress)
                return (false, null, $"La dirección IP '{bindIp}' ya no pertenece a la interfaz seleccionada ('{matchedNic.Name}'). Actualice la configuración LAN.");

            return (true, bindIp, string.Empty);
        }
        catch (NetworkInformationException ex)
        {
            return (false, null, $"No se pudo verificar el estado de la interfaz de red local: {ex.Message}");
        }
    }
}

using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TiendaBodegas.Infrastructure.Lan;

/// <summary>
/// Structured failure reasons produced by <see cref="LanTlsPinValidator"/>.
/// </summary>
public enum LanTlsValidationFailureReason
{
    None = 0,
    MissingCertificate = 1,
    MalformedPinOrPolicy = 2,
    DisallowedSslPolicyError = 3,
    IncompatibleAlgorithm = 4,
    IncompatibleUsage = 5,
    NotYetValid = 6,
    Expired = 7,
    HostIdMismatch = 8,
    HostNameOrIpMismatch = 9,
    SpkiPinMismatch = 10,
    InvalidSignature = 11,
    InvalidChainStatus = 12
}

/// <summary>
/// Explicit TLS certificate validation policy combining SPKI SHA-256 pinning, exact HostId identity,
/// strict SAN DNS/IP matching, certificate usage checks, and temporal validity.
/// </summary>
public sealed record LanTlsPinValidationPolicy(
    string ExpectedSpkiSha256Hex,
    Guid ExpectedHostId,
    string ExpectedTargetHost,
    DateTime? UtcNow = null);

/// <summary>
/// Result of validating a server TLS certificate against a <see cref="LanTlsPinValidationPolicy"/>.
/// </summary>
public sealed record LanTlsValidationResult(
    bool IsValid,
    LanTlsValidationFailureReason FailureReason,
    string Message,
    string? ObservedSpkiSha256Hex = null)
{
    public static LanTlsValidationResult Success(string observedSpkiSha256Hex) =>
        new(true, LanTlsValidationFailureReason.None, "Certificado TLS verificado correctamente.", observedSpkiSha256Hex);

    public static LanTlsValidationResult Failure(
        LanTlsValidationFailureReason reason,
        string message,
        string? observedSpkiSha256Hex = null) =>
        new(false, reason, message, observedSpkiSha256Hex);
}

/// <summary>
/// Reusable TLS certificate validator implementing SHA-256 SubjectPublicKeyInfo (SPKI) pinning
/// with strict SAN DNS/IP verification, exact HostId RDN matching, and zero silent fallbacks.
/// </summary>
public static class LanTlsPinValidator
{
    public const int SpkiSha256ByteLength = 32;
    public const int SpkiSha256HexLength = 64;
    public const string ServerAuthenticationOid = "1.3.6.1.5.5.7.3.1";
    public const string OrganizationalUnitOid = "2.5.4.11";
    public const string SubjectAlternativeNameOid = "2.5.29.17";

    /// <summary>
    /// Computes the 32-byte SHA-256 digest over the DER-encoded SubjectPublicKeyInfo of <paramref name="certificate"/>.
    /// </summary>
    public static byte[] ComputeSpkiSha256Bytes(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        var spkiDer = certificate.PublicKey.ExportSubjectPublicKeyInfo();
        return SHA256.HashData(spkiDer);
    }

    /// <summary>
    /// Computes the canonical 64-character uppercase hexadecimal SPKI SHA-256 fingerprint.
    /// </summary>
    public static string ComputeSpkiSha256Hex(X509Certificate2 certificate) =>
        Convert.ToHexString(ComputeSpkiSha256Bytes(certificate));

    /// <summary>
    /// Formats a 64-character SPKI hex fingerprint into readable 4-character blocks for out-of-band human comparison.
    /// </summary>
    public static string FormatFingerprintForDisplay(string spkiSha256Hex)
    {
        if (!TryParseSpkiSha256Hex(spkiSha256Hex, out var bytes))
            throw new ArgumentException("La huella SPKI SHA-256 no tiene un formato válido.", nameof(spkiSha256Hex));

        var canonical = Convert.ToHexString(bytes);
        var groups = new string[canonical.Length / 4];
        for (var i = 0; i < groups.Length; i++)
            groups[i] = canonical.Substring(i * 4, 4);

        return string.Join("-", groups);
    }

    /// <summary>
    /// Strictly parses a 64-character hexadecimal SHA-256 fingerprint (32 bytes, non-zero).
    /// </summary>
    public static bool TryParseSpkiSha256Hex(string? hex, out byte[] bytes)
    {
        bytes = Array.Empty<byte>();
        if (string.IsNullOrWhiteSpace(hex))
            return false;

        var trimmed = hex.Trim();
        if (trimmed.Length != SpkiSha256HexLength)
            return false;

        try
        {
            var decoded = Convert.FromHexString(trimmed);
            if (decoded.Length != SpkiSha256ByteLength)
                return false;

            var allZero = true;
            for (var i = 0; i < decoded.Length; i++)
            {
                if (decoded[i] != 0)
                {
                    allZero = false;
                    break;
                }
            }

            if (allZero)
                return false;

            bytes = decoded;
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    /// <summary>
    /// Builds a strict HTTPS endpoint URI, rejecting HTTP or malformed host/port inputs.
    /// </summary>
    public static Uri BuildStrictHttpsEndpointUri(string hostAddress, int port)
    {
        if (string.IsNullOrWhiteSpace(hostAddress))
            throw new ArgumentException("La dirección del anfitrión es obligatoria.", nameof(hostAddress));

        var trimmed = hostAddress.Trim();
        if (trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("No se permiten conexiones HTTP sin cifrado TLS.");

        if (!LanNetworkAddressPolicy.IsValidHostNameOrIp(trimmed))
            throw new ArgumentException($"La dirección '{hostAddress}' no es un nombre de equipo o IP válido.", nameof(hostAddress));

        if (port < LanConfiguration.MinPort || port > LanConfiguration.MaxPort)
            throw new ArgumentOutOfRangeException(nameof(port), $"El puerto debe estar entre {LanConfiguration.MinPort} y {LanConfiguration.MaxPort}.");

        var formattedHost = IPAddress.TryParse(trimmed, out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
            ? $"[{ip}]"
            : trimmed;

        return new Uri($"https://{formattedHost}:{port}/", UriKind.Absolute);
    }

    /// <summary>
    /// Creates a strict <see cref="RemoteCertificateValidationCallback"/> bound to <paramref name="policy"/>.
    /// Never returns <c>true</c> unconditionally.
    /// </summary>
    public static RemoteCertificateValidationCallback CreateStrictValidationCallback(
        LanTlsPinValidationPolicy policy,
        Action<LanTlsValidationResult>? onValidated = null)
    {
        ArgumentNullException.ThrowIfNull(policy);

        return (_, certificate, chain, sslPolicyErrors) =>
        {
            X509Certificate2? cert2 = certificate as X509Certificate2;
            var ownsCert2 = false;
            try
            {
                if (cert2 == null && certificate != null)
                {
                    cert2 = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
                    ownsCert2 = true;
                }

                var result = Validate(cert2, chain, sslPolicyErrors, policy);
                onValidated?.Invoke(result);
                return result.IsValid;
            }
            catch (CryptographicException)
            {
                var failure = LanTlsValidationResult.Failure(
                    LanTlsValidationFailureReason.IncompatibleAlgorithm,
                    "No se pudo interpretar el certificado TLS presentado por el servidor.");
                onValidated?.Invoke(failure);
                return false;
            }
            finally
            {
                if (ownsCert2)
                    cert2?.Dispose();
            }
        };
    }

    /// <summary>
    /// Validates <paramref name="certificate"/> against <paramref name="policy"/> and <paramref name="sslPolicyErrors"/>
    /// using an authoritative offline <see cref="X509Chain"/> (<see cref="X509ChainTrustMode.CustomRootTrust"/>).
    /// </summary>
    public static LanTlsValidationResult Validate(
        X509Certificate2? certificate,
        SslPolicyErrors sslPolicyErrors,
        LanTlsPinValidationPolicy? policy) =>
        Validate(certificate, chain: null, sslPolicyErrors, policy);

    /// <summary>
    /// Validates <paramref name="certificate"/> and its optional <paramref name="chain"/> against <paramref name="policy"/>
    /// and <paramref name="sslPolicyErrors"/>. Inspects every <see cref="X509ChainStatus"/> individually and verifies the
    /// certificate's cryptographic self-signature offline via <see cref="X509ChainTrustMode.CustomRootTrust"/>.
    /// Never returns <c>true</c> unconditionally and never accepts <see cref="SslPolicyErrors.RemoteCertificateNameMismatch"/>.
    /// </summary>
    public static LanTlsValidationResult Validate(
        X509Certificate2? certificate,
        X509Chain? chain,
        SslPolicyErrors sslPolicyErrors,
        LanTlsPinValidationPolicy? policy)
    {
        if (policy == null
            || !TryParseSpkiSha256Hex(policy.ExpectedSpkiSha256Hex, out var expectedSpkiBytes)
            || policy.ExpectedHostId == Guid.Empty
            || !LanNetworkAddressPolicy.IsValidHostNameOrIp(policy.ExpectedTargetHost))
        {
            return LanTlsValidationResult.Failure(
                LanTlsValidationFailureReason.MalformedPinOrPolicy,
                "La política de verificación TLS o la huella SPKI esperada está mal formada.");
        }

        if (certificate == null || sslPolicyErrors.HasFlag(SslPolicyErrors.RemoteCertificateNotAvailable))
        {
            return LanTlsValidationResult.Failure(
                LanTlsValidationFailureReason.MissingCertificate,
                "El servidor no presentó un certificado TLS válido.");
        }

        byte[] observedSpkiBytes;
        string observedSpkiHex;
        try
        {
            observedSpkiBytes = ComputeSpkiSha256Bytes(certificate);
            observedSpkiHex = Convert.ToHexString(observedSpkiBytes);
        }
        catch (CryptographicException)
        {
            return LanTlsValidationResult.Failure(
                LanTlsValidationFailureReason.IncompatibleAlgorithm,
                "No se pudo extraer la clave pública SPKI del certificado.");
        }

        if (sslPolicyErrors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch))
        {
            return LanTlsValidationResult.Failure(
                LanTlsValidationFailureReason.HostNameOrIpMismatch,
                "La identidad DNS o IP del certificado no coincide con la dirección solicitada.",
                observedSpkiHex);
        }

        var unexpectedErrors = sslPolicyErrors & ~SslPolicyErrors.RemoteCertificateChainErrors;
        if (unexpectedErrors != SslPolicyErrors.None)
        {
            return LanTlsValidationResult.Failure(
                LanTlsValidationFailureReason.DisallowedSslPolicyError,
                $"Se detectó un error de política TLS no permitido ({unexpectedErrors}).",
                observedSpkiHex);
        }

        if (chain != null)
        {
            var incomingChainCheck = ValidateIncomingChainStatuses(certificate, chain, observedSpkiHex);
            if (incomingChainCheck != null)
                return incomingChainCheck;
        }

        if (!IsSelfIssued(certificate))
        {
            return LanTlsValidationResult.Failure(
                LanTlsValidationFailureReason.InvalidChainStatus,
                "Solo se admite el certificado autofirmado directo del anfitrión fijado (emisor distinto al sujeto).",
                observedSpkiHex);
        }

        if (!IsCompatibleEcdsaKey(certificate))
        {
            return LanTlsValidationResult.Failure(
                LanTlsValidationFailureReason.IncompatibleAlgorithm,
                "El certificado no utiliza una clave pública ECDSA P-256 (o superior) compatible con la política de StockFlow.",
                observedSpkiHex);
        }

        if (!HasValidServerAuthenticationUsages(certificate, out var usageError))
        {
            return LanTlsValidationResult.Failure(
                LanTlsValidationFailureReason.IncompatibleUsage,
                usageError,
                observedSpkiHex);
        }

        var nowUtc = (policy.UtcNow ?? DateTime.UtcNow).ToUniversalTime();
        if (nowUtc < certificate.NotBefore.ToUniversalTime())
        {
            return LanTlsValidationResult.Failure(
                LanTlsValidationFailureReason.NotYetValid,
                "El certificado del anfitrión todavía no es válido según su fecha de inicio.",
                observedSpkiHex);
        }

        if (nowUtc > certificate.NotAfter.ToUniversalTime())
        {
            return LanTlsValidationResult.Failure(
                LanTlsValidationFailureReason.Expired,
                "El certificado del anfitrión ha expirado.",
                observedSpkiHex);
        }

        var offlineChainCheck = ValidateOfflineCustomRootTrustChain(certificate, nowUtc, observedSpkiHex);
        if (offlineChainCheck != null)
            return offlineChainCheck;

        if (!TryExtractExactHostId(certificate, out var certificateHostId)
            || certificateHostId != policy.ExpectedHostId)
        {
            return LanTlsValidationResult.Failure(
                LanTlsValidationFailureReason.HostIdMismatch,
                "La identidad HostId del certificado no coincide exactamente con el anfitrión esperado.",
                observedSpkiHex);
        }

        if (!MatchesExactSanIdentity(certificate, policy.ExpectedTargetHost))
        {
            return LanTlsValidationResult.Failure(
                LanTlsValidationFailureReason.HostNameOrIpMismatch,
                $"El certificado no autoriza la dirección o nombre '{policy.ExpectedTargetHost}' en sus Subject Alternative Names (SAN).",
                observedSpkiHex);
        }

        if (!CryptographicOperations.FixedTimeEquals(observedSpkiBytes, expectedSpkiBytes))
        {
            return LanTlsValidationResult.Failure(
                LanTlsValidationFailureReason.SpkiPinMismatch,
                "La huella criptográfica SPKI del certificado no coincide con la identidad fijada del anfitrión.",
                observedSpkiHex);
        }

        return LanTlsValidationResult.Success(observedSpkiHex);
    }

    /// <summary>
    /// Extracts the exact HostId GUID embedded in the <c>OU</c> RDN (OID 2.5.4.11) of the certificate subject.
    /// Rejects ambiguous or multiple OU attributes rather than performing partial substring searches.
    /// </summary>
    public static bool TryExtractExactHostId(X509Certificate2 certificate, out Guid hostId)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        hostId = Guid.Empty;

        Guid? found = null;
        foreach (var rdn in certificate.SubjectName.EnumerateRelativeDistinguishedNames())
        {
            if (rdn.HasMultipleElements)
                continue;

            var oid = rdn.GetSingleElementType();
            if (!string.Equals(oid.Value, OrganizationalUnitOid, StringComparison.Ordinal))
                continue;

            var rawValue = rdn.GetSingleElementValue();
            if (string.IsNullOrWhiteSpace(rawValue)
                || !Guid.TryParseExact(rawValue.Trim(), "D", out var parsed)
                || parsed == Guid.Empty)
            {
                return false;
            }

            if (found.HasValue)
                return false;

            found = parsed;
        }

        if (!found.HasValue)
            return false;

        hostId = found.Value;
        return true;
    }

    /// <summary>
    /// Returns whether <paramref name="certificate"/> authorizes <paramref name="targetHost"/>
    /// via an exact DNS name or IP address entry in its Subject Alternative Name (SAN) extension.
    /// </summary>
    public static bool MatchesExactSanIdentity(X509Certificate2 certificate, string targetHost)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (string.IsNullOrWhiteSpace(targetHost))
            return false;

        var sanExtension = certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault();
        if (sanExtension == null)
        {
            var rawSan = certificate.Extensions[SubjectAlternativeNameOid];
            if (rawSan == null)
                return false;

            sanExtension = new X509SubjectAlternativeNameExtension(rawSan.RawData, rawSan.Critical);
        }

        var trimmedTarget = targetHost.Trim();
        if (IPAddress.TryParse(trimmedTarget, out var targetIp))
        {
            var normalizedTarget = targetIp.IsIPv4MappedToIPv6 ? targetIp.MapToIPv4() : targetIp;
            foreach (var sanIp in sanExtension.EnumerateIPAddresses())
            {
                var normalizedSan = sanIp.IsIPv4MappedToIPv6 ? sanIp.MapToIPv4() : sanIp;
                if (normalizedSan.Equals(normalizedTarget))
                    return true;
            }

            return false;
        }

        foreach (var sanDns in sanExtension.EnumerateDnsNames())
        {
            if (sanDns.Contains('*', StringComparison.Ordinal))
                continue;

            if (string.Equals(sanDns.Trim(), trimmedTarget, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static bool IsSelfIssued(X509Certificate2 certificate) =>
        certificate.SubjectName.RawData.SequenceEqual(certificate.IssuerName.RawData);

    private static LanTlsValidationResult? ValidateIncomingChainStatuses(
        X509Certificate2 certificate,
        X509Chain chain,
        string observedSpkiHex)
    {
        if (chain.ChainElements.Count > 1)
        {
            return LanTlsValidationResult.Failure(
                LanTlsValidationFailureReason.InvalidChainStatus,
                $"Se esperaba una cadena de un único certificado autofirmado, pero se recibieron {chain.ChainElements.Count} elementos.",
                observedSpkiHex);
        }

        if (chain.ChainElements.Count == 1
            && !chain.ChainElements[0].Certificate.RawData.SequenceEqual(certificate.RawData))
        {
            return LanTlsValidationResult.Failure(
                LanTlsValidationFailureReason.InvalidChainStatus,
                "El certificado principal de la cadena TLS no coincide con el certificado presentado.",
                observedSpkiHex);
        }

        var aggregateCheck = InspectStatusList(chain.ChainStatus, allowUntrustedRoot: true, observedSpkiHex);
        if (aggregateCheck != null)
            return aggregateCheck;

        if (chain.ChainElements.Count == 1)
        {
            var elementCheck = InspectStatusList(chain.ChainElements[0].ChainElementStatus, allowUntrustedRoot: true, observedSpkiHex);
            if (elementCheck != null)
                return elementCheck;
        }

        return null;
    }

    private static LanTlsValidationResult? ValidateOfflineCustomRootTrustChain(
        X509Certificate2 certificate,
        DateTime nowUtc,
        string observedSpkiHex)
    {
        using var customChain = new X509Chain();
        customChain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        customChain.ChainPolicy.CustomTrustStore.Add(certificate);
        customChain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        customChain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        customChain.ChainPolicy.VerificationTime = nowUtc;
        customChain.ChainPolicy.VerificationTimeIgnored = false;
        customChain.ChainPolicy.DisableCertificateDownloads = true;
        customChain.ChainPolicy.ApplicationPolicy.Add(new Oid(ServerAuthenticationOid, "Server Authentication"));

        var built = customChain.Build(certificate);

        var aggregateCheck = InspectStatusList(customChain.ChainStatus, allowUntrustedRoot: false, observedSpkiHex);
        if (aggregateCheck != null)
            return aggregateCheck;

        if (customChain.ChainElements.Count != 1)
        {
            return LanTlsValidationResult.Failure(
                LanTlsValidationFailureReason.InvalidChainStatus,
                "La validación offline del certificado autofirmado no produjo una cadena directa válida.",
                observedSpkiHex);
        }

        var elementCheck = InspectStatusList(customChain.ChainElements[0].ChainElementStatus, allowUntrustedRoot: false, observedSpkiHex);
        if (elementCheck != null)
            return elementCheck;

        if (!built)
        {
            return LanTlsValidationResult.Failure(
                LanTlsValidationFailureReason.InvalidChainStatus,
                "La validación de cadena offline con CustomRootTrust rechazó el certificado.",
                observedSpkiHex);
        }

        return null;
    }

    private static LanTlsValidationResult? InspectStatusList(
        X509ChainStatus[] statuses,
        bool allowUntrustedRoot,
        string observedSpkiHex)
    {
        foreach (var status in statuses)
        {
            var flag = status.Status;
            if (flag == X509ChainStatusFlags.NoError)
                continue;

            if (allowUntrustedRoot && flag == X509ChainStatusFlags.UntrustedRoot)
                continue;

            if (flag.HasFlag(X509ChainStatusFlags.NotSignatureValid))
            {
                return LanTlsValidationResult.Failure(
                    LanTlsValidationFailureReason.InvalidSignature,
                    "La firma criptográfica del certificado autofirmado es inválida o no corresponde a su clave pública.",
                    observedSpkiHex);
            }

            if (flag.HasFlag(X509ChainStatusFlags.NotTimeValid))
            {
                return LanTlsValidationResult.Failure(
                    LanTlsValidationFailureReason.Expired,
                    "La cadena TLS reportó que el certificado está fuera de su período de vigencia.",
                    observedSpkiHex);
            }

            if (flag.HasFlag(X509ChainStatusFlags.NotValidForUsage)
                || flag.HasFlag(X509ChainStatusFlags.InvalidBasicConstraints)
                || flag.HasFlag(X509ChainStatusFlags.InvalidExtension))
            {
                return LanTlsValidationResult.Failure(
                    LanTlsValidationFailureReason.IncompatibleUsage,
                    $"La cadena TLS rechazó los usos o restricciones del certificado ({flag}).",
                    observedSpkiHex);
            }

            return LanTlsValidationResult.Failure(
                LanTlsValidationFailureReason.InvalidChainStatus,
                $"La cadena TLS presentó un estado no admitido por la política de StockFlow ({flag}).",
                observedSpkiHex);
        }

        return null;
    }

    private static bool IsCompatibleEcdsaKey(X509Certificate2 certificate)
    {
        using var ecdsa = certificate.GetECDsaPublicKey();
        return ecdsa != null && ecdsa.KeySize >= 256;
    }

    private static bool HasValidServerAuthenticationUsages(X509Certificate2 certificate, out string error)
    {
        error = string.Empty;

        var basicConstraints = certificate.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();
        if (basicConstraints == null || basicConstraints.CertificateAuthority)
        {
            error = "El certificado debe declarar Basic Constraints CA=false.";
            return false;
        }

        var keyUsage = certificate.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
        if (keyUsage == null
            || !keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature)
            || keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign)
            || keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.CrlSign))
        {
            error = "El certificado no tiene Key Usage compatible con autenticación TLS de servidor.";
            return false;
        }

        var eku = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
        if (eku == null)
        {
            error = "El certificado carece de Extended Key Usage (Server Authentication).";
            return false;
        }

        var hasServerAuth = false;
        foreach (var oid in eku.EnhancedKeyUsages)
        {
            if (string.Equals(oid.Value, ServerAuthenticationOid, StringComparison.Ordinal))
            {
                hasServerAuth = true;
                break;
            }
        }

        if (!hasServerAuth)
        {
            error = "El certificado no incluye el uso extendido Server Authentication (1.3.6.1.5.5.7.3.1).";
            return false;
        }

        return true;
    }
}

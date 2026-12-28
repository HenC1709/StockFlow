using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using TiendaBodegas.Infrastructure.Persistence;
using TiendaBodegas.Infrastructure.Security;

namespace TiendaBodegas.Infrastructure.Lan;

/// <summary>
/// Categorizes explicit failure modes when loading, creating, renewing, or rotating host TLS identity material.
/// </summary>
public enum LanCertificateFailureReason
{
    NotFound = 0,
    CorruptedOrUnreadable = 1,
    DpapiDecryptionFailed = 2,
    HostIdMismatch = 3,
    AlreadyExists = 4,
    InvalidSubjectNames = 5,
    PersistenceFailed = 6
}

/// <summary>
/// Explicit exception raised for LAN TLS certificate storage, validation, or integrity failures.
/// Never carries raw key material or unprotected secrets in its message.
/// </summary>
public sealed class LanCertificateException : InvalidOperationException
{
    public LanCertificateFailureReason Reason { get; }

    public LanCertificateException(
        LanCertificateFailureReason reason,
        string message,
        Exception? innerException = null)
        : base(message, innerException)
    {
        Reason = reason;
    }
}

/// <summary>
/// Authorized DNS names and IP addresses embedded as Subject Alternative Names (SAN) in the host TLS certificate.
/// </summary>
public sealed record LanCertificateSubjectNames(
    IReadOnlyList<string> DnsNames,
    IReadOnlyList<IPAddress> IpAddresses);

/// <summary>
/// Loaded host TLS certificate handle owning the disposable <see cref="X509Certificate2"/> and its private key.
/// </summary>
public sealed class LanHostCertificateHandle : IDisposable
{
    private bool _disposed;

    public X509Certificate2 Certificate { get; }
    public Guid HostId { get; }
    public string SpkiSha256Hex { get; }
    public string FormattedSpkiFingerprint => LanTlsPinValidator.FormatFingerprintForDisplay(SpkiSha256Hex);
    public DateTime NotBeforeUtc => Certificate.NotBefore.ToUniversalTime();
    public DateTime NotAfterUtc => Certificate.NotAfter.ToUniversalTime();

    internal LanHostCertificateHandle(X509Certificate2 certificate, Guid hostId, string spkiSha256Hex)
    {
        Certificate = certificate ?? throw new ArgumentNullException(nameof(certificate));
        HostId = hostId;
        SpkiSha256Hex = spkiSha256Hex;
    }

    /// <summary>Returns whether the certificate is expired or within the renewal warning window (default 60 days).</summary>
    public bool IsExpiringSoon(DateTime? utcNow = null, int warningDays = LanCertificateManager.ExpiryWarningDays)
    {
        var now = (utcNow ?? DateTime.UtcNow).ToUniversalTime();
        return NotAfterUtc - now <= TimeSpan.FromDays(warningDays);
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        Certificate.Dispose();
    }
}

/// <summary>
/// Manages the host ECDSA P-256 TLS identity stored outside SQLite at <c>&lt;DataDirectory&gt;\lan\host-cert.dpapi</c>,
/// encrypted at rest with Windows DPAPI (CurrentUser scope, purpose-specific entropy) and exclusive user file ACLs.
/// </summary>
/// <remarks>
/// Compatibility note (A3): loaded certificates use PKCS#8 + <see cref="ECDsaCertificateExtensions.CopyWithPrivateKey"/>
/// so private key material stays in memory without leaving plaintext PFX files or orphaned CNG containers on disk.
/// During Phase C (Kestrel/Schannel real HTTPS handshake), if Windows Schannel requires a persisted UserKeySet handle
/// instead of an ephemeral CNG key, re-import via in-memory PKCS#12 with a random ephemeral password will be isolated
/// at the Kestrel binding layer without changing the on-disk DPAPI envelope.
/// </remarks>
public sealed class LanCertificateManager
{
    public const string CertificateFileName = "host-cert.dpapi";
    public const int DefaultValidityDays = 730;
    public const int NotBeforeToleranceMinutes = 5;
    public const int ExpiryWarningDays = 60;

    private const byte EnvelopeFormatVersion = 1;
    private static readonly byte[] EnvelopeMagic = "SFLANCRT"u8.ToArray();
    private static readonly byte[] DpapiEntropy = Encoding.UTF8.GetBytes("StockFlow.LanTlsHostCert.v1");

    private readonly Func<DateTime> _utcNow;
    private readonly Action<string, string>? _atomicSwapHook;

    public string DataDirectory { get; }
    public string LanDirectory { get; }
    public string CertificateFilePath { get; }

    public LanCertificateManager(string dataDirectory, Func<DateTime>? utcNow = null)
        : this(dataDirectory, utcNow, atomicSwapHook: null)
    {
    }

    internal LanCertificateManager(
        string dataDirectory,
        Func<DateTime>? utcNow,
        Action<string, string>? atomicSwapHook)
    {
        DataDirectory = AppDataPaths.EnsureLocalOperationalDirectory(dataDirectory);
        LanDirectory = Path.Combine(DataDirectory, LanConfigurationStore.LanSubdirectoryName);
        CertificateFilePath = Path.Combine(LanDirectory, CertificateFileName);
        _utcNow = utcNow ?? (() => DateTime.UtcNow);
        _atomicSwapHook = atomicSwapHook;
    }

    /// <summary>Returns whether a protected host TLS certificate file already exists on disk.</summary>
    public bool CertificateExists() => File.Exists(CertificateFilePath);

    /// <summary>
    /// Creates and persists a brand-new ECDSA P-256 host certificate for <paramref name="hostId"/>.
    /// Fails explicitly if a certificate file already exists (never overwrites silently).
    /// </summary>
    public LanHostCertificateHandle CreateHostCertificate(Guid hostId, LanCertificateSubjectNames subjectNames)
    {
        ValidateHostId(hostId);
        var normalizedSans = ValidateAndNormalizeSubjectNames(subjectNames);

        if (File.Exists(CertificateFilePath))
        {
            throw new LanCertificateException(
                LanCertificateFailureReason.AlreadyExists,
                "Ya existe una identidad TLS persistida para este anfitrión. Use renovación o rotación deliberada.");
        }

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var cert = IssueSelfSignedCertificate(hostId, ecdsa, normalizedSans, _utcNow());
        try
        {
            PersistProtectedIdentity(hostId, cert, ecdsa);
            return BuildHandle(cert, hostId);
        }
        catch
        {
            cert.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Loads and decrypts the persisted host TLS certificate from <c>host-cert.dpapi</c>.
    /// Never overwrites or rotates a corrupted or unreadable file.
    /// </summary>
    public LanHostCertificateHandle LoadHostCertificate(Guid? expectedHostId = null)
    {
        if (!File.Exists(CertificateFilePath))
        {
            throw new LanCertificateException(
                LanCertificateFailureReason.NotFound,
                "No existe un certificado TLS del anfitrión en el directorio de datos.");
        }

        byte[] protectedBytes;
        try
        {
            protectedBytes = File.ReadAllBytes(CertificateFilePath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new LanCertificateException(
                LanCertificateFailureReason.CorruptedOrUnreadable,
                "No se pudo leer el archivo del certificado TLS del anfitrión.",
                ex);
        }

        if (protectedBytes.Length == 0)
        {
            throw new LanCertificateException(
                LanCertificateFailureReason.CorruptedOrUnreadable,
                "El archivo del certificado TLS del anfitrión está vacío o dañado.");
        }

        byte[]? envelope = null;
        byte[]? privateKeyPkcs8 = null;
        try
        {
            try
            {
                envelope = WindowsDpapiProtector.Unprotect(protectedBytes, DpapiEntropy);
            }
            catch (CryptographicException ex)
            {
                throw new LanCertificateException(
                    LanCertificateFailureReason.DpapiDecryptionFailed,
                    "No se pudo descifrar la clave privada TLS del anfitrión con Windows DPAPI. Si cambió de equipo o usuario, ejecute una rotación explícita de identidad.",
                    ex);
            }

            if (!TryParseEnvelope(envelope, out var storedHostId, out var certDer, out privateKeyPkcs8))
            {
                throw new LanCertificateException(
                    LanCertificateFailureReason.CorruptedOrUnreadable,
                    "El archivo del certificado TLS del anfitrión tiene un formato corrupto o incompatible.");
            }

            if (expectedHostId.HasValue && expectedHostId.Value != Guid.Empty && storedHostId != expectedHostId.Value)
            {
                throw new LanCertificateException(
                    LanCertificateFailureReason.HostIdMismatch,
                    "El HostId almacenado en el certificado TLS no coincide con la configuración del anfitrión.");
            }

            X509Certificate2? publicCert = null;
            ECDsa? ecdsa = null;
            X509Certificate2? certWithKey = null;
            try
            {
                publicCert = X509CertificateLoader.LoadCertificate(certDer);
                if (!LanTlsPinValidator.TryExtractExactHostId(publicCert, out var certHostId)
                    || certHostId != storedHostId)
                {
                    throw new LanCertificateException(
                        LanCertificateFailureReason.HostIdMismatch,
                        "El HostId incrustado en el certificado TLS no coincide con el sobre protegido.");
                }

                ecdsa = ECDsa.Create();
                ecdsa.ImportPkcs8PrivateKey(privateKeyPkcs8, out _);
                certWithKey = publicCert.CopyWithPrivateKey(ecdsa);

                // Verify public/private key pair matches the certificate before returning.
                using var loadedPublicKey = certWithKey.GetECDsaPublicKey();
                if (loadedPublicKey == null
                    || !loadedPublicKey.ExportSubjectPublicKeyInfo().SequenceEqual(ecdsa.ExportSubjectPublicKeyInfo()))
                {
                    throw new LanCertificateException(
                        LanCertificateFailureReason.CorruptedOrUnreadable,
                        "La clave privada recuperada no corresponde a la clave pública del certificado.");
                }

                return BuildHandle(certWithKey, storedHostId);
            }
            catch (LanCertificateException)
            {
                certWithKey?.Dispose();
                throw;
            }
            catch (CryptographicException ex)
            {
                certWithKey?.Dispose();
                throw new LanCertificateException(
                    LanCertificateFailureReason.CorruptedOrUnreadable,
                    "El material criptográfico del certificado TLS está dañado o es inválido.",
                    ex);
            }
            finally
            {
                ecdsa?.Dispose();
                publicCert?.Dispose();
            }
        }
        finally
        {
            if (privateKeyPkcs8 != null)
                CryptographicOperations.ZeroMemory(privateKeyPkcs8);
            if (envelope != null)
                CryptographicOperations.ZeroMemory(envelope);
        }
    }

    /// <summary>
    /// Ordinary certificate renewal: preserves the existing <paramref name="expectedHostId"/> and ECDSA P-256 key pair
    /// (keeping the exact SPKI SHA-256 fingerprint intact) while refreshing validity dates and SANs.
    /// If persistence fails, the previous identity file remains untouched.
    /// </summary>
    public LanHostCertificateHandle RenewCertificatePreservingKey(
        Guid expectedHostId,
        LanCertificateSubjectNames updatedSubjectNames)
    {
        ValidateHostId(expectedHostId);
        var normalizedSans = ValidateAndNormalizeSubjectNames(updatedSubjectNames);

        using var existing = LoadHostCertificate(expectedHostId);
        using var existingKey = existing.Certificate.GetECDsaPrivateKey()
            ?? throw new LanCertificateException(
                LanCertificateFailureReason.CorruptedOrUnreadable,
                "El certificado actual no expone su clave privada ECDSA para renovación.");

        var renewedCert = IssueSelfSignedCertificate(expectedHostId, existingKey, normalizedSans, _utcNow());
        try
        {
            var renewedSpki = LanTlsPinValidator.ComputeSpkiSha256Hex(renewedCert);
            if (!string.Equals(renewedSpki, existing.SpkiSha256Hex, StringComparison.Ordinal))
            {
                throw new LanCertificateException(
                    LanCertificateFailureReason.CorruptedOrUnreadable,
                    "La renovación no preservó la huella SPKI de la clave original.");
            }

            PersistProtectedIdentity(expectedHostId, renewedCert, existingKey);
            return BuildHandle(renewedCert, expectedHostId);
        }
        catch
        {
            renewedCert.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Deliberate cryptographic identity rotation: generates a brand-new ECDSA P-256 key pair producing a new SPKI
    /// fingerprint (invalidating previously pinned clients) and atomically replaces <c>host-cert.dpapi</c>.
    /// If persistence fails, any previous identity file remains untouched.
    /// </summary>
    public LanHostCertificateHandle RotateHostIdentity(
        Guid hostId,
        LanCertificateSubjectNames subjectNames)
    {
        ValidateHostId(hostId);
        var normalizedSans = ValidateAndNormalizeSubjectNames(subjectNames);

        using var newKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rotatedCert = IssueSelfSignedCertificate(hostId, newKey, normalizedSans, _utcNow());
        try
        {
            PersistProtectedIdentity(hostId, rotatedCert, newKey);
            return BuildHandle(rotatedCert, hostId);
        }
        catch
        {
            rotatedCert.Dispose();
            throw;
        }
    }

    private X509Certificate2 IssueSelfSignedCertificate(
        Guid hostId,
        ECDsa ecdsa,
        LanCertificateSubjectNames subjectNames,
        DateTime utcNow)
    {
        var subjectBuilder = new X500DistinguishedNameBuilder();
        subjectBuilder.AddCommonName("StockFlow-Host");
        subjectBuilder.AddOrganizationName("StockFlow");
        subjectBuilder.AddOrganizationalUnitName(hostId.ToString("D"));

        var request = new CertificateRequest(
            subjectBuilder.Build(),
            ecdsa,
            HashAlgorithmName.SHA256);

        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(
                certificateAuthority: false,
                hasPathLengthConstraint: false,
                pathLengthConstraint: 0,
                critical: true));

        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature,
                critical: true));

        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(
                new OidCollection { new Oid(LanTlsPinValidator.ServerAuthenticationOid, "Server Authentication") },
                critical: true));

        request.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));

        var sanBuilder = new SubjectAlternativeNameBuilder();
        foreach (var dns in subjectNames.DnsNames)
            sanBuilder.AddDnsName(dns);
        foreach (var ip in subjectNames.IpAddresses)
            sanBuilder.AddIpAddress(ip);

        request.CertificateExtensions.Add(sanBuilder.Build(critical: false));

        var notBefore = new DateTimeOffset(utcNow.ToUniversalTime().AddMinutes(-NotBeforeToleranceMinutes), TimeSpan.Zero);
        var notAfter = new DateTimeOffset(utcNow.ToUniversalTime().AddDays(DefaultValidityDays), TimeSpan.Zero);

        using var ephemeralCert = request.CreateSelfSigned(notBefore, notAfter);
        // Detach into an independent certificate + key handle so callers own disposal cleanly.
        var publicCopy = X509CertificateLoader.LoadCertificate(ephemeralCert.RawData);
        try
        {
            return publicCopy.CopyWithPrivateKey(ecdsa);
        }
        finally
        {
            publicCopy.Dispose();
        }
    }

    private void PersistProtectedIdentity(Guid hostId, X509Certificate2 certificate, ECDsa ecdsa)
    {
        Directory.CreateDirectory(LanDirectory);
        if (OperatingSystem.IsWindows())
            WindowsDpapiProtector.ApplyCurrentUserExclusiveAcl(LanDirectory);

        byte[]? privateKeyPkcs8 = null;
        byte[]? envelope = null;
        var tempPath = Path.Combine(LanDirectory, $"{CertificateFileName}.{Guid.NewGuid():N}.tmp");

        try
        {
            var certDer = certificate.RawData;
            privateKeyPkcs8 = ecdsa.ExportPkcs8PrivateKey();
            envelope = BuildEnvelope(hostId, certDer, privateKeyPkcs8);

            var protectedBytes = WindowsDpapiProtector.Protect(envelope, DpapiEntropy);

            using (var stream = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(protectedBytes, 0, protectedBytes.Length);
                stream.Flush(flushToDisk: true);
            }

            if (OperatingSystem.IsWindows())
                WindowsDpapiProtector.ApplyCurrentUserExclusiveAcl(tempPath);

            if (_atomicSwapHook != null)
            {
                _atomicSwapHook(tempPath, CertificateFilePath);
            }
            else if (File.Exists(CertificateFilePath))
            {
                File.Replace(tempPath, CertificateFilePath, destinationBackupFileName: null, ignoreMetadataErrors: true);
            }
            else
            {
                File.Move(tempPath, CertificateFilePath, overwrite: false);
            }
        }
        catch (LanCertificateException)
        {
            TryDeleteFile(tempPath);
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
        {
            TryDeleteFile(tempPath);
            throw new LanCertificateException(
                LanCertificateFailureReason.PersistenceFailed,
                "No se pudo guardar de forma segura el certificado TLS del anfitrión. Se conservó cualquier identidad previa.",
                ex);
        }
        finally
        {
            if (privateKeyPkcs8 != null)
                CryptographicOperations.ZeroMemory(privateKeyPkcs8);
            if (envelope != null)
                CryptographicOperations.ZeroMemory(envelope);
        }
    }

    private static byte[] BuildEnvelope(Guid hostId, byte[] certDer, byte[] privateKeyPkcs8)
    {
        var hostIdBytes = hostId.ToByteArray(); // 16 bytes
        var totalLength = EnvelopeMagic.Length + 1 + 16 + 4 + certDer.Length + 4 + privateKeyPkcs8.Length;
        var buffer = new byte[totalLength];
        var offset = 0;

        EnvelopeMagic.CopyTo(buffer, offset);
        offset += EnvelopeMagic.Length;

        buffer[offset++] = EnvelopeFormatVersion;

        hostIdBytes.CopyTo(buffer, offset);
        offset += 16;

        BinaryPrimitives.WriteInt32BigEndian(buffer.AsSpan(offset, 4), certDer.Length);
        offset += 4;
        certDer.CopyTo(buffer, offset);
        offset += certDer.Length;

        BinaryPrimitives.WriteInt32BigEndian(buffer.AsSpan(offset, 4), privateKeyPkcs8.Length);
        offset += 4;
        privateKeyPkcs8.CopyTo(buffer, offset);

        return buffer;
    }

    private static bool TryParseEnvelope(
        byte[] envelope,
        out Guid hostId,
        out byte[] certDer,
        out byte[] privateKeyPkcs8)
    {
        hostId = Guid.Empty;
        certDer = Array.Empty<byte>();
        privateKeyPkcs8 = Array.Empty<byte>();

        var minHeader = EnvelopeMagic.Length + 1 + 16 + 4 + 4;
        if (envelope.Length < minHeader)
            return false;

        if (!envelope.AsSpan(0, EnvelopeMagic.Length).SequenceEqual(EnvelopeMagic))
            return false;

        var offset = EnvelopeMagic.Length;
        if (envelope[offset++] != EnvelopeFormatVersion)
            return false;

        hostId = new Guid(envelope.AsSpan(offset, 16));
        offset += 16;
        if (hostId == Guid.Empty)
            return false;

        var certLen = BinaryPrimitives.ReadInt32BigEndian(envelope.AsSpan(offset, 4));
        offset += 4;
        if (certLen <= 0 || offset + certLen + 4 > envelope.Length)
            return false;

        certDer = envelope.AsSpan(offset, certLen).ToArray();
        offset += certLen;

        var keyLen = BinaryPrimitives.ReadInt32BigEndian(envelope.AsSpan(offset, 4));
        offset += 4;
        if (keyLen <= 0 || offset + keyLen != envelope.Length)
            return false;

        privateKeyPkcs8 = envelope.AsSpan(offset, keyLen).ToArray();
        return true;
    }

    private static LanHostCertificateHandle BuildHandle(X509Certificate2 cert, Guid hostId)
    {
        var spki = LanTlsPinValidator.ComputeSpkiSha256Hex(cert);
        return new LanHostCertificateHandle(cert, hostId, spki);
    }

    private static void ValidateHostId(Guid hostId)
    {
        if (hostId == Guid.Empty)
            throw new ArgumentException("El identificador HostId debe ser un GUID no vacío.", nameof(hostId));
    }

    private static LanCertificateSubjectNames ValidateAndNormalizeSubjectNames(LanCertificateSubjectNames subjectNames)
    {
        ArgumentNullException.ThrowIfNull(subjectNames);

        var normalizedDns = new List<string>();
        var seenDns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (subjectNames.DnsNames != null)
        {
            foreach (var dns in subjectNames.DnsNames)
            {
                if (string.IsNullOrWhiteSpace(dns))
                    continue;

                var trimmed = dns.Trim();
                if (!LanNetworkAddressPolicy.IsValidHostNameOrIp(trimmed) || IPAddress.TryParse(trimmed, out _))
                {
                    throw new LanCertificateException(
                        LanCertificateFailureReason.InvalidSubjectNames,
                        $"El nombre DNS SAN '{dns}' no es válido.");
                }

                if (seenDns.Add(trimmed))
                    normalizedDns.Add(trimmed);
            }
        }

        var normalizedIps = new List<IPAddress>();
        var seenIps = new HashSet<IPAddress>();
        if (subjectNames.IpAddresses != null)
        {
            foreach (var ip in subjectNames.IpAddresses)
            {
                if (ip == null)
                    continue;

                var canonical = ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
                var allowedIp = LanNetworkAddressPolicy.IsPrivateLanAddress(canonical)
                    || IPAddress.Loopback.Equals(canonical)
                    || IPAddress.IPv6Loopback.Equals(canonical);

                if (!allowedIp)
                {
                    throw new LanCertificateException(
                        LanCertificateFailureReason.InvalidSubjectNames,
                        $"La dirección IP SAN '{canonical}' no está autorizada para un certificado LAN local.");
                }

                if (seenIps.Add(canonical))
                    normalizedIps.Add(canonical);
            }
        }

        if (normalizedDns.Count == 0 && normalizedIps.Count == 0)
        {
            throw new LanCertificateException(
                LanCertificateFailureReason.InvalidSubjectNames,
                "El certificado del anfitrión requiere al menos un nombre DNS o dirección IP autorizada en SAN.");
        }

        return new LanCertificateSubjectNames(normalizedDns, normalizedIps);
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

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TiendaBodegas.Infrastructure.Lan;

namespace TiendaBodegas.LanHost;

/// <summary>
/// Loads the DPAPI-protected host TLS identity via <see cref="LanCertificateManager"/> and prepares an
/// <see cref="X509Certificate2"/> compatible with Kestrel/Schannel on Windows without ever writing plaintext PFX
/// files to disk or installing certificates in Windows trust stores (C2).
/// </summary>
internal static class LanTlsServerCertificateLoader
{
    public static (X509Certificate2 ServerCertificate, Guid HostId, string SpkiSha256Hex) LoadForKestrel(
        LanCertificateManager certificateManager,
        Guid expectedHostId)
    {
        ArgumentNullException.ThrowIfNull(certificateManager);

        using var handle = certificateManager.LoadHostCertificate(expectedHostId);
        var hostId = handle.HostId;
        var spkiHex = handle.SpkiSha256Hex;

        // Re-import in memory with UserKeySet (without PersistKeySet) so Windows Schannel can access the ECDSA
        // private key during TLS 1.2/1.3 handshakes and automatically releases the key handle on Dispose().
        var passwordBytes = RandomNumberGenerator.GetBytes(32);
        var ephemeralPassword = Convert.ToBase64String(passwordBytes);
        byte[]? pfxBytes = null;
        try
        {
            pfxBytes = handle.Certificate.Export(X509ContentType.Pkcs12, ephemeralPassword);
            var keyStorageFlags = OperatingSystem.IsWindows()
                ? X509KeyStorageFlags.UserKeySet
                : X509KeyStorageFlags.EphemeralKeySet;

            var kestrelCert = X509CertificateLoader.LoadPkcs12(pfxBytes, ephemeralPassword, keyStorageFlags);
            return (kestrelCert, hostId, spkiHex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            if (pfxBytes != null)
                CryptographicOperations.ZeroMemory(pfxBytes);
        }
    }
}

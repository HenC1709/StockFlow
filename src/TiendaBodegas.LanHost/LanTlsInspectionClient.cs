using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using TiendaBodegas.Infrastructure.Lan;

namespace TiendaBodegas.LanHost;

/// <summary>
/// Result of the initial secret-free TLS certificate inspection step (L2-D01 steps 1-2).
/// </summary>
public sealed record LanTlsInspectionResult(
    string SpkiSha256Hex,
    string FormattedSpkiFingerprint,
    Guid? CertificateHostId,
    DateTime NotBeforeUtc,
    DateTime NotAfterUtc,
    string SubjectName);

/// <summary>
/// Client-side HTTPS helper enforcing L2-D01:
/// Step 1 inspects the server TLS certificate over a raw TLS handshake without sending any HTTP request or secret;
/// Step 2 builds a strict pinned <see cref="HttpClient"/> that validates every connection via <see cref="LanTlsPinValidator"/>.
/// </summary>
public static class LanTlsInspectionClient
{
    /// <summary>
    /// Performs a TLS handshake solely to capture the server certificate and compute its SPKI SHA-256 locally.
    /// Transmits zero HTTP bytes, pairing codes, credentials, or tokens (L2-D01).
    /// </summary>
    public static async Task<LanTlsInspectionResult> InspectServerCertificateAsync(
        string hostAddress,
        int port,
        CancellationToken cancellationToken = default)
    {
        var uri = LanTlsPinValidator.BuildStrictHttpsEndpointUri(hostAddress, port);

        X509Certificate2? capturedCert = null;
        using var tcpClient = new TcpClient();
        await tcpClient.ConnectAsync(uri.Host, uri.Port, cancellationToken).ConfigureAwait(false);

        await using var sslStream = new SslStream(
            tcpClient.GetStream(),
            leaveInnerStreamOpen: false,
            userCertificateValidationCallback: (_, cert, _, _) =>
            {
                if (cert == null)
                    return false;

                capturedCert = X509CertificateLoader.LoadCertificate(cert.GetRawCertData());
                // Accept strictly to finish capturing the public certificate on this inspection-only socket;
                // zero application bytes or secrets are ever written to this SslStream.
                return true;
            });

        try
        {
            await sslStream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = uri.Host,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            }, cancellationToken).ConfigureAwait(false);

            if (capturedCert == null)
                throw new InvalidOperationException("El anfitrión no presentó ningún certificado TLS durante la inspección.");

            var spkiHex = LanTlsPinValidator.ComputeSpkiSha256Hex(capturedCert);
            var hostId = LanTlsPinValidator.TryExtractExactHostId(capturedCert, out var parsedHostId)
                ? parsedHostId
                : (Guid?)null;

            return new LanTlsInspectionResult(
                SpkiSha256Hex: spkiHex,
                FormattedSpkiFingerprint: LanTlsPinValidator.FormatFingerprintForDisplay(spkiHex),
                CertificateHostId: hostId,
                NotBeforeUtc: capturedCert.NotBefore.ToUniversalTime(),
                NotAfterUtc: capturedCert.NotAfter.ToUniversalTime(),
                SubjectName: capturedCert.Subject);
        }
        finally
        {
            capturedCert?.Dispose();
        }
    }

    /// <summary>
    /// Creates an <see cref="HttpClient"/> configured exclusively for HTTPS with strict SPKI pinning
    /// via <see cref="LanTlsPinValidator.CreateStrictValidationCallback"/> (TLS 1.2/1.3, zero HTTP fallback).
    /// </summary>
    public static HttpClient CreatePinnedHttpClient(
        string hostAddress,
        int port,
        LanTlsPinValidationPolicy policy,
        Action<LanTlsValidationResult>? onValidated = null,
        TimeSpan? timeout = null)
    {
        ArgumentNullException.ThrowIfNull(policy);
        var baseAddress = LanTlsPinValidator.BuildStrictHttpsEndpointUri(hostAddress, port);

        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                RemoteCertificateValidationCallback = LanTlsPinValidator.CreateStrictValidationCallback(policy, onValidated)
            }
        };

        return new HttpClient(handler, disposeHandler: true)
        {
            BaseAddress = baseAddress,
            Timeout = timeout ?? TimeSpan.FromSeconds(15),
            DefaultRequestVersion = HttpVersion.Version20,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrLower
        };
    }
}

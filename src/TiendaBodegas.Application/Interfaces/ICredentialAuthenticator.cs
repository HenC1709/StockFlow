using TiendaBodegas.Domain.Entities;

namespace TiendaBodegas.Application.Interfaces;

/// <summary>
/// Authoritative result of validating user credentials without mutating local desktop session state.
/// </summary>
public sealed record CredentialAuthenticationResult(
    User User,
    string PasswordHashFingerprint,
    long SecurityRevision,
    long PersistedSecurityVersion = 0);

/// <summary>
/// Verifies user credentials against persisted accounts (PBKDF2, constant-work dummy hash, lockout,
/// and post-verification transactional re-check) without touching local WPF session state.
/// </summary>
public interface ICredentialAuthenticator
{
    /// <summary>
    /// Validates <paramref name="username"/> and <paramref name="password"/> without modifying <see cref="IAuthService.CurrentUser"/>,
    /// firing <see cref="IAuthService.CurrentUserChanged"/>, or altering remembered local preferences.
    /// </summary>
    CredentialAuthenticationResult AuthenticateCredentials(string username, string password);

    /// <summary>
    /// Authorizes session issuance for a prior <see cref="CredentialAuthenticationResult"/> by revalidating the persisted
    /// user state and credential fingerprint inside a SQLite transaction and checking the in-memory security revision
    /// in strict lock order (SQLite transaction -> SecurityRevisionTracker) to close the commit-to-revocation window (L2-B-F01).
    /// </summary>
    User AuthorizeSessionIssuance(
        CredentialAuthenticationResult authenticationResult,
        Action<User>? commitSessionRegistration = null);
}

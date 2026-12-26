using System.IO;

namespace TiendaBodegas.Infrastructure.Persistence;

/// <summary>
/// Resolves per-user application storage directories under <c>%LOCALAPPDATA%\StockFlow</c>
/// and safely promotes legacy local data when initializing an empty user store.
/// </summary>
public static class AppDataPaths
{
    /// <summary>
    /// Name of the application data folder under the user's LocalApplicationData directory.
    /// </summary>
    public const string AppFolderName = "StockFlow";

    private const string PromotingSuffix = ".promoting";

    private static readonly string[] KnownDataFiles =
    [
        "tiendabodegas.db",
        "proveedores.json",
        "productos.json",
        "tickets.json",
        "settings.json"
    ];

    private static readonly string[] DatabaseSidecarFiles =
    [
        "tiendabodegas.db-wal",
        "tiendabodegas.db-shm"
    ];

    /// <summary>
    /// Returns the default per-user storage directory (<c>%LOCALAPPDATA%\StockFlow</c>),
    /// falling back to <c>AppBase/data</c> if LocalApplicationData is unavailable.
    /// </summary>
    public static string GetDefaultDataDirectory()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return string.IsNullOrWhiteSpace(localAppData)
            ? Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "data")
            : Path.Combine(localAppData, AppFolderName);
    }

    /// <summary>
    /// Returns whether <paramref name="path"/> represents a UNC share, Windows device namespace, or remote URI.
    /// </summary>
    public static bool IsUncOrRemotePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return false;

        var trimmed = path.Trim();
        if (trimmed.StartsWith(@"\\", StringComparison.Ordinal)
            || trimmed.StartsWith("//", StringComparison.Ordinal))
        {
            return true;
        }

        if (Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            if (uri.IsUnc)
                return true;

            if (!uri.IsFile)
                return true;

            if (!string.IsNullOrWhiteSpace(uri.Host)
                && !string.Equals(uri.Host, "localhost", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Validates that <paramref name="directoryPath"/> points to local operational storage (rejecting UNC paths,
    /// mapped network drives, and directory symlinks/junctions that resolve to remote storage).
    /// </summary>
    public static bool TryValidateLocalOperationalDirectory(
        string? directoryPath,
        out string resolvedLocalPath,
        out string errorMessage,
        Func<string, DriveType>? driveTypeResolver = null,
        Func<string, string?>? linkTargetResolver = null)
    {
        resolvedLocalPath = string.Empty;
        errorMessage = string.Empty;

        var trimmed = directoryPath?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(trimmed))
        {
            errorMessage = "La ruta del directorio de datos no puede estar vacía.";
            return false;
        }

        if (IsUncOrRemotePath(trimmed))
        {
            errorMessage = "No se permite alojar la base operativa SQLite en una ruta de red (UNC) ni en almacenamiento remoto. Use un directorio local o el modo Anfitrión/Cliente LAN.";
            return false;
        }

        if (!Path.IsPathFullyQualified(trimmed))
        {
            errorMessage = "La ruta del directorio de datos debe ser una ruta local absoluta completa.";
            return false;
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(trimmed).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            errorMessage = "La ruta del directorio de datos no tiene un formato válido.";
            return false;
        }

        if (IsUncOrRemotePath(fullPath))
        {
            errorMessage = "No se permite alojar la base operativa SQLite en una ruta de red (UNC) ni en almacenamiento remoto.";
            return false;
        }

        var resolveDriveType = driveTypeResolver ?? ResolveDriveTypeSafe;
        var resolveLinkTarget = linkTargetResolver ?? ResolveDirectoryLinkTargetSafe;

        if (IsNetworkDriveRoot(fullPath, resolveDriveType))
        {
            errorMessage = "No se permite alojar la base operativa SQLite en una unidad de red mapeada. Use un disco local para proteger la integridad de SQLite WAL.";
            return false;
        }

        if (!TryValidateResolvedLinkChain(fullPath, resolveDriveType, resolveLinkTarget, out var canonicalPath, out errorMessage))
            return false;

        resolvedLocalPath = canonicalPath;
        return true;
    }

    /// <summary>
    /// Ensures <paramref name="directoryPath"/> resolves to local non-network storage before SQLite opens or creates files.
    /// </summary>
    public static string EnsureLocalOperationalDirectory(
        string directoryPath,
        Func<string, DriveType>? driveTypeResolver = null,
        Func<string, string?>? linkTargetResolver = null)
    {
        if (!TryValidateLocalOperationalDirectory(
                directoryPath,
                out var resolvedLocalPath,
                out var errorMessage,
                driveTypeResolver,
                linkTargetResolver))
        {
            throw new InvalidOperationException(errorMessage);
        }

        return resolvedLocalPath;
    }

    /// <summary>
    /// Resolves the active data directory. Explicit test/custom directories are validated as local storage
    /// and created without touching <c>%LOCALAPPDATA%</c>; otherwise the per-user folder is resolved and legacy files are promoted if empty.
    /// </summary>
    public static string ResolveDataDirectory(string? customDataDirectory = null, string? legacyBaseDirectory = null)
    {
        if (!string.IsNullOrWhiteSpace(customDataDirectory))
        {
            var localCustomDirectory = EnsureLocalOperationalDirectory(customDataDirectory);
            Directory.CreateDirectory(localCustomDirectory);
            return localCustomDirectory;
        }

        var targetDirectory = EnsureLocalOperationalDirectory(GetDefaultDataDirectory());
        Directory.CreateDirectory(targetDirectory);

        var candidates = new List<string>
        {
            legacyBaseDirectory ?? Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "data")
        };

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localAppData))
            candidates.Add(Path.Combine(localAppData, "TiendaBodegas"));

        PromoteLegacyDataIfTargetEmpty(targetDirectory, candidates.ToArray());
        return targetDirectory;
    }

    /// <summary>
    /// Copies existing database or JSON files from the first non-empty legacy candidate directory into
    /// <paramref name="targetDirectory"/> when the target directory contains no database or JSON files yet.
    /// Original files are preserved intact as backups.
    /// </summary>
    public static bool PromoteLegacyDataIfTargetEmpty(string targetDirectory, params string[] candidateLegacyDirectories)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(targetDirectory);
        Directory.CreateDirectory(targetDirectory);

        if (ContainsAnyKnownDataFile(targetDirectory))
            return false;

        var normalizedTarget = Path.GetFullPath(targetDirectory)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        foreach (var candidate in candidateLegacyDirectories)
        {
            if (string.IsNullOrWhiteSpace(candidate) || !Directory.Exists(candidate))
                continue;

            var normalizedCandidate = Path.GetFullPath(candidate)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

            if (string.Equals(normalizedCandidate, normalizedTarget, StringComparison.OrdinalIgnoreCase))
                continue;

            if (!ContainsAnyKnownDataFile(candidate))
                continue;

            var pendingFiles = new List<(string SourcePath, string StagingPath, string TargetPath)>();
            foreach (var fileName in KnownDataFiles)
            {
                var sourcePath = Path.Combine(candidate, fileName);
                var targetPath = Path.Combine(targetDirectory, fileName);
                if (File.Exists(sourcePath) && !File.Exists(targetPath))
                    pendingFiles.Add((sourcePath, targetPath + PromotingSuffix, targetPath));
            }

            // Include SQLite WAL/SHM sidecars whenever tiendabodegas.db is promoted so uncommitted WAL frames are preserved.
            if (File.Exists(Path.Combine(candidate, "tiendabodegas.db")))
            {
                foreach (var sidecar in DatabaseSidecarFiles)
                {
                    var sourcePath = Path.Combine(candidate, sidecar);
                    var targetPath = Path.Combine(targetDirectory, sidecar);
                    if (File.Exists(sourcePath) && !File.Exists(targetPath))
                        pendingFiles.Add((sourcePath, targetPath + PromotingSuffix, targetPath));
                }
            }

            if (pendingFiles.Count == 0)
                continue;

            CleanupStagingFiles(targetDirectory);
            var stagedPaths = new List<string>(pendingFiles.Count);
            try
            {
                // Stage every file under a .promoting suffix first so a partial I/O error never marks the target populated.
                foreach (var (sourcePath, stagingPath, _) in pendingFiles)
                {
                    File.Copy(sourcePath, stagingPath, overwrite: true);
                    stagedPaths.Add(stagingPath);
                }

                foreach (var (_, stagingPath, targetPath) in pendingFiles)
                {
                    File.Move(stagingPath, targetPath, overwrite: false);
                }

                return true;
            }
            catch
            {
                foreach (var stagingPath in stagedPaths)
                    TryDeleteFile(stagingPath);
                throw;
            }
        }

        return false;
    }

    /// <summary>
    /// Returns the diagnostic logs subdirectory under the active data folder.
    /// </summary>
    public static string GetLogsDirectory(string? dataDirectory = null)
    {
        return Path.Combine(dataDirectory ?? GetDefaultDataDirectory(), "logs");
    }

    private static bool TryValidateResolvedLinkChain(
        string fullPath,
        Func<string, DriveType> resolveDriveType,
        Func<string, string?> resolveLinkTarget,
        out string canonicalPath,
        out string errorMessage)
    {
        canonicalPath = fullPath;
        errorMessage = string.Empty;

        var current = fullPath;
        var suffixSegments = new Stack<string>();
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        while (!string.IsNullOrEmpty(current) && visited.Add(current))
        {
            var rawTarget = resolveLinkTarget(current);
            if (!string.IsNullOrWhiteSpace(rawTarget))
            {
                var trimmedTarget = rawTarget.Trim();
                if (IsUncOrRemotePath(trimmedTarget))
                {
                    errorMessage = "El directorio de datos apunta mediante un vínculo o punto de montaje a almacenamiento remoto (UNC/red), lo cual no está permitido para SQLite.";
                    return false;
                }

                string normalizedTarget;
                try
                {
                    var baseForRelative = Path.GetDirectoryName(current) ?? current;
                    normalizedTarget = Path.IsPathFullyQualified(trimmedTarget)
                        ? Path.GetFullPath(trimmedTarget)
                        : Path.GetFullPath(Path.Combine(baseForRelative, trimmedTarget));
                    normalizedTarget = normalizedTarget.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                }
                catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
                {
                    errorMessage = "No se pudo resolver de forma segura el destino del directorio de datos.";
                    return false;
                }

                if (IsUncOrRemotePath(normalizedTarget) || IsNetworkDriveRoot(normalizedTarget, resolveDriveType))
                {
                    errorMessage = "El directorio de datos resuelve hacia almacenamiento de red, lo cual no está permitido para la base operativa SQLite.";
                    return false;
                }

                var recombined = normalizedTarget;
                foreach (var segment in suffixSegments)
                    recombined = Path.Combine(recombined, segment);

                canonicalPath = recombined;
                return true;
            }

            var parent = Path.GetDirectoryName(current);
            if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
                break;

            var name = Path.GetFileName(current);
            if (!string.IsNullOrEmpty(name))
                suffixSegments.Push(name);

            current = parent.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }

        return true;
    }

    private static bool IsNetworkDriveRoot(string fullPath, Func<string, DriveType> resolveDriveType)
    {
        var root = Path.GetPathRoot(fullPath);
        if (string.IsNullOrWhiteSpace(root))
            return false;

        return resolveDriveType(root) == DriveType.Network;
    }

    private static DriveType ResolveDriveTypeSafe(string root)
    {
        try
        {
            return new DriveInfo(root).DriveType;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            return DriveType.Unknown;
        }
    }

    private static string? ResolveDirectoryLinkTargetSafe(string directoryPath)
    {
        try
        {
            if (!Directory.Exists(directoryPath))
                return null;

            var info = new DirectoryInfo(directoryPath);
            var resolved = info.ResolveLinkTarget(returnFinalTarget: true);
            if (resolved != null && !string.IsNullOrWhiteSpace(resolved.FullName))
                return resolved.FullName;

            return string.IsNullOrWhiteSpace(info.LinkTarget) ? null : info.LinkTarget;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    private static bool ContainsAnyKnownDataFile(string directory)
    {
        return KnownDataFiles.Any(fileName => File.Exists(Path.Combine(directory, fileName)));
    }

    private static void CleanupStagingFiles(string targetDirectory)
    {
        foreach (var fileName in KnownDataFiles)
            TryDeleteFile(Path.Combine(targetDirectory, fileName + PromotingSuffix));

        foreach (var sidecar in DatabaseSidecarFiles)
            TryDeleteFile(Path.Combine(targetDirectory, sidecar + PromotingSuffix));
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

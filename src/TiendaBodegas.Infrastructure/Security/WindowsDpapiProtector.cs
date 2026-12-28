using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace TiendaBodegas.Infrastructure.Security;

/// <summary>
/// Native Windows DPAPI (CurrentUser scope, UI-forbidden) and exclusive current-user file ACL helper.
/// Shared across SQLite security keys and LAN TLS host key protection to avoid duplicating crypto P/Invoke.
/// </summary>
internal static class WindowsDpapiProtector
{
    private const int CryptProtectUiForbidden = 0x01;
    private const uint TokenQuery = 0x0008;
    private const int TokenUserInfoClass = 1;
    private const uint SddlRevision1 = 1;
    private const uint SeFileObject = 1;
    private const uint DaclSecurityInformation = 0x00000004;
    private const uint ProtectedDaclSecurityInformation = 0x80000000;

    /// <summary>
    /// Encrypts <paramref name="plaintext"/> for the current Windows user with purpose-specific <paramref name="entropy"/>.
    /// </summary>
    public static byte[] Protect(byte[] plaintext, byte[] entropy)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        ArgumentNullException.ThrowIfNull(entropy);

        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("La protección con Windows DPAPI requiere Windows.");

        var inputBlob = CreateBlob(plaintext);
        var entropyBlob = CreateBlob(entropy);
        DataBlob outputBlob = default;
        try
        {
            if (!CryptProtectData(ref inputBlob, null, ref entropyBlob, nint.Zero, nint.Zero, CryptProtectUiForbidden, out outputBlob))
                throw new CryptographicException(Marshal.GetLastWin32Error());

            var result = new byte[outputBlob.cbData];
            Marshal.Copy(outputBlob.pbData, result, 0, outputBlob.cbData);
            return result;
        }
        finally
        {
            FreeManagedBlob(ref inputBlob, zeroMemory: true);
            FreeManagedBlob(ref entropyBlob, zeroMemory: false);
            FreeLocalBlob(ref outputBlob, zeroMemory: false);
        }
    }

    /// <summary>
    /// Decrypts <paramref name="ciphertext"/> previously protected for the current Windows user with the same <paramref name="entropy"/>.
    /// </summary>
    public static byte[] Unprotect(byte[] ciphertext, byte[] entropy)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);
        ArgumentNullException.ThrowIfNull(entropy);

        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("El descifrado con Windows DPAPI requiere Windows.");

        var inputBlob = CreateBlob(ciphertext);
        var entropyBlob = CreateBlob(entropy);
        DataBlob outputBlob = default;
        try
        {
            if (!CryptUnprotectData(ref inputBlob, nint.Zero, ref entropyBlob, nint.Zero, nint.Zero, CryptProtectUiForbidden, out outputBlob))
                throw new CryptographicException(Marshal.GetLastWin32Error());

            var result = new byte[outputBlob.cbData];
            Marshal.Copy(outputBlob.pbData, result, 0, outputBlob.cbData);
            return result;
        }
        finally
        {
            FreeManagedBlob(ref inputBlob, zeroMemory: false);
            FreeManagedBlob(ref entropyBlob, zeroMemory: false);
            FreeLocalBlob(ref outputBlob, zeroMemory: true);
        }
    }

    /// <summary>
    /// Restricts <paramref name="path"/> on Windows so only the current user has full control (protected DACL, no inherited users).
    /// </summary>
    public static void ApplyCurrentUserExclusiveAcl(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        if (!OperatingSystem.IsWindows())
            return;

        var userSid = GetCurrentUserSidString();
        var sddl = $"D:P(A;;FA;;;{userSid})";
        nint securityDescriptor = nint.Zero;
        try
        {
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SddlRevision1, out securityDescriptor, out _))
                throw new CryptographicException(Marshal.GetLastWin32Error());

            if (!GetSecurityDescriptorDacl(securityDescriptor, out var daclPresent, out var dacl, out _) || !daclPresent)
                throw new CryptographicException(Marshal.GetLastWin32Error());

            var status = SetNamedSecurityInfoW(
                path,
                SeFileObject,
                DaclSecurityInformation | ProtectedDaclSecurityInformation,
                nint.Zero,
                nint.Zero,
                dacl,
                nint.Zero);

            if (status != 0)
                throw new IOException($"No se pudieron aplicar permisos exclusivos de usuario a '{path}' (Win32 {status}).");
        }
        finally
        {
            if (securityDescriptor != nint.Zero)
                LocalFree(securityDescriptor);
        }
    }

    private static string GetCurrentUserSidString()
    {
        if (!OpenProcessToken(GetCurrentProcess(), TokenQuery, out var tokenHandle))
            throw new CryptographicException(Marshal.GetLastWin32Error());

        nint tokenInfoPtr = nint.Zero;
        nint sidStringPtr = nint.Zero;
        try
        {
            _ = GetTokenInformation(tokenHandle, TokenUserInfoClass, nint.Zero, 0, out var requiredLength);
            if (requiredLength <= 0)
                throw new CryptographicException(Marshal.GetLastWin32Error());

            tokenInfoPtr = Marshal.AllocHGlobal(requiredLength);
            if (!GetTokenInformation(tokenHandle, TokenUserInfoClass, tokenInfoPtr, requiredLength, out _))
                throw new CryptographicException(Marshal.GetLastWin32Error());

            var sidPtr = Marshal.ReadIntPtr(tokenInfoPtr);
            if (!ConvertSidToStringSidW(sidPtr, out sidStringPtr))
                throw new CryptographicException(Marshal.GetLastWin32Error());

            var sid = Marshal.PtrToStringUni(sidStringPtr);
            if (string.IsNullOrWhiteSpace(sid))
                throw new CryptographicException("No se pudo obtener el SID del usuario actual de Windows.");

            return sid;
        }
        finally
        {
            if (sidStringPtr != nint.Zero)
                LocalFree(sidStringPtr);
            if (tokenInfoPtr != nint.Zero)
                Marshal.FreeHGlobal(tokenInfoPtr);
            CloseHandle(tokenHandle);
        }
    }

    private static DataBlob CreateBlob(byte[] data)
    {
        var ptr = Marshal.AllocHGlobal(data.Length);
        Marshal.Copy(data, 0, ptr, data.Length);
        return new DataBlob { cbData = data.Length, pbData = ptr };
    }

    private static void FreeManagedBlob(ref DataBlob blob, bool zeroMemory)
    {
        if (blob.pbData == nint.Zero)
            return;

        if (zeroMemory && blob.cbData > 0)
            ZeroUnmanagedMemory(blob.pbData, blob.cbData);

        Marshal.FreeHGlobal(blob.pbData);
        blob = default;
    }

    private static void FreeLocalBlob(ref DataBlob blob, bool zeroMemory)
    {
        if (blob.pbData == nint.Zero)
            return;

        if (zeroMemory && blob.cbData > 0)
            ZeroUnmanagedMemory(blob.pbData, blob.cbData);

        LocalFree(blob.pbData);
        blob = default;
    }

    private static void ZeroUnmanagedMemory(nint ptr, int length)
    {
        for (var i = 0; i < length; i++)
            Marshal.WriteByte(ptr, i, 0);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int cbData;
        public nint pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(
        ref DataBlob pDataIn,
        string? szDataDescr,
        ref DataBlob pOptionalEntropy,
        nint pvReserved,
        nint pPromptStruct,
        int dwFlags,
        out DataBlob pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(
        ref DataBlob pDataIn,
        nint ppszDataDescr,
        ref DataBlob pOptionalEntropy,
        nint pvReserved,
        nint pPromptStruct,
        int dwFlags,
        out DataBlob pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint LocalFree(nint hMem);

    [DllImport("kernel32.dll")]
    private static extern nint GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(nint hObject);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(nint processHandle, uint desiredAccess, out nint tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(
        nint tokenHandle,
        int tokenInformationClass,
        nint tokenInformation,
        int tokenInformationLength,
        out int returnLength);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertSidToStringSidW(nint sid, out nint stringSid);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string stringSecurityDescriptor,
        uint stringSDRevision,
        out nint securityDescriptor,
        out uint securityDescriptorSize);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetSecurityDescriptorDacl(
        nint pSecurityDescriptor,
        [MarshalAs(UnmanagedType.Bool)] out bool lpbDaclPresent,
        out nint pDacl,
        [MarshalAs(UnmanagedType.Bool)] out bool lpbDaclDefaulted);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint SetNamedSecurityInfoW(
        string pObjectName,
        uint objectType,
        uint securityInfo,
        nint psidOwner,
        nint psidGroup,
        nint pDacl,
        nint pSacl);
}

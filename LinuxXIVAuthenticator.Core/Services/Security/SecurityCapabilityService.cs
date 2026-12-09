using System.Runtime.InteropServices;

namespace LinuxXIVAuthenticator.Core.Services.Security;

public sealed record SecurityCapabilities(
    bool IsLinux,
    bool TpmDetected,
    bool TpmAccessible,
    bool TpmLibraryAvailable,
    bool SessionBusConfigured)
{
    public bool TpmCandidate =>
        IsLinux &&
        TpmDetected &&
        TpmAccessible &&
        TpmLibraryAvailable;

    public bool SecretServiceCandidate =>
        IsLinux &&
        SessionBusConfigured;

    public bool PasswordSupported => IsLinux;
}

public static class SecurityCapabilityService
{
    private const string TpmDevice = "/dev/tpmrm0";

    public static SecurityCapabilities Detect()
    {
        var isLinux = OperatingSystem.IsLinux();

        if (!isLinux)
            return new(false, false, false, false, false);

        return new SecurityCapabilities(
            IsLinux: true,
            TpmDetected: File.Exists(TpmDevice),
            TpmAccessible: CanAccessTpm(),
            TpmLibraryAvailable: HasTpmLibrary(),
            SessionBusConfigured: HasSessionBus());
    }

    private static bool CanAccessTpm()
    {
        try
        {
            using var device = File.OpenHandle(
                TpmDevice,
                FileMode.Open,
                FileAccess.ReadWrite,
                FileShare.ReadWrite);

            return !device.IsInvalid;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    private static bool HasTpmLibrary()
    {
        string[] libraries =
        [
            "libtss2-fapi.so.1",
            "libtss2-fapi.so"
        ];

        foreach (var library in libraries)
        {
            if (!NativeLibrary.TryLoad(
                    library,
                    out var handle))
            {
                continue;
            }

            NativeLibrary.Free(handle);
            return true;
        }

        return false;
    }

    private static bool HasSessionBus()
    {
        return !string.IsNullOrWhiteSpace(
            Environment.GetEnvironmentVariable(
                "DBUS_SESSION_BUS_ADDRESS"));
    }
}

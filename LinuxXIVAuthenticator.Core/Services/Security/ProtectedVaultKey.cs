namespace LinuxXIVAuthenticator.Core.Services.Security;

public sealed class ProtectedVaultKey
{
    public int Version { get; init; } = 3;

    public VaultProtectionMode Mode { get; init; }

    public string ProviderData { get; init; } = "";
}

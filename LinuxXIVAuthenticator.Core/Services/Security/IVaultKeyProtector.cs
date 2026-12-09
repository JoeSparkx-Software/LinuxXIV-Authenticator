namespace LinuxXIVAuthenticator.Core.Services.Security;

public interface IVaultKeyProtector
{
    VaultProtectionMode Mode { get; }

    Task<bool> IsAvailableAsync(
        CancellationToken cancellationToken = default);

    Task<ProtectedVaultKey> ProtectAsync(
        byte[] vaultKey,
        CancellationToken cancellationToken = default);

    Task<byte[]> UnprotectAsync(
        ProtectedVaultKey protectedKey,
        CancellationToken cancellationToken = default);

    Task DeleteAsync(
        ProtectedVaultKey protectedKey,
        CancellationToken cancellationToken = default);
}

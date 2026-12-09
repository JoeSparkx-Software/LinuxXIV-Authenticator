namespace LinuxXIVAuthenticator.Core.Services.Security;

public enum VaultProtectionMode
{
    Unknown = 0,
    Tpm = 1,
    SecretService = 2,
    Password = 3
}

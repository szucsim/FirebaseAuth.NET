using FirebaseAuth.NET.Services;

namespace FirebaseAuth.NET.Tests;

public class InterfaceCompatibilityTests
{
    /// <summary>Implements only the 1.10.0 members. If this stops compiling, consumers' own implementations break too.</summary>
    private sealed class Version110Service : IFirebaseAuthService
    {
        public Task<FirebaseUser?> LoginAsync(string email, string password, CancellationToken ct = default) => Task.FromResult<FirebaseUser?>(null);
        public Task<FirebaseUser?> RegisterAsync(string email, string password, CancellationToken ct = default) => Task.FromResult<FirebaseUser?>(null);
        public Task<FirebaseUser?> GetCurrentUserAsync(CancellationToken ct = default) => Task.FromResult<FirebaseUser?>(null);
        public Task<bool> SendPasswordResetEmailAsync(string email, CancellationToken ct = default) => Task.FromResult(false);
        public Task<bool> ResendEmailVerificationAsync(CancellationToken ct = default) => Task.FromResult(false);
        public Task<bool> UnregisterAsync(CancellationToken ct = default) => Task.FromResult(false);
        public Task<bool> ChangePasswordAsync(string newPassword, CancellationToken ct = default) => Task.FromResult(false);
        public Task<bool> StartEmailChangeAsync(string newEmail, string? continueUrl = null, bool canHandleCodeInApp = false, CancellationToken ct = default) => Task.FromResult(false);
        public Task<FirebaseUser?> RefreshUserInfoAsync(CancellationToken ct = default) => Task.FromResult<FirebaseUser?>(null);
        public void Logout() { }
    }

    [Fact]
    public async Task Older_implementations_compile_and_report_provider_login_as_unsupported()
    {
        IFirebaseAuthService service = new Version110Service();

        await Assert.ThrowsAsync<NotSupportedException>(() =>
            service.LoginWithProviderAsync(ProviderCredential.FromIdToken("google.com", "token")));
        await Assert.ThrowsAsync<NotSupportedException>(() =>
            service.LoginWithProviderAsync("google.com", new Uri("https://demo.web.app/auth"), (_, _) => Task.FromResult<Uri?>(null)));
    }
}

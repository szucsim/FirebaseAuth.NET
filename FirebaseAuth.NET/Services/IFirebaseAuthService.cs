namespace FirebaseAuth.NET.Services
{
    /// <summary>
    /// High-level Firebase Authentication service for login, registration, password reset,
    /// account deletion, password change, and token persistence.
    /// </summary>
    public interface IFirebaseAuthService
    {
        /// <summary>
        /// Signs in a user with email and password.
        /// </summary>
        /// <param name="email">The user's email address.</param>
        /// <param name="password">The user's password.</param>
        /// <param name="ct">Cancellation token.</param>
        /// <returns>The authenticated <see cref="FirebaseUser"/> or null on failure.</returns>
        /// <remarks>When options ThrowOnError is enabled, throws <see cref="FirebaseAuthException"/> on error.</remarks>
        Task<FirebaseUser?> LoginAsync(string email, string password, CancellationToken ct = default);

        /// <summary>
        /// Signs in with a token the app already received from an identity provider (Google, Apple, Facebook, ...).
        /// Firebase creates the account on the first login.
        /// </summary>
        /// <param name="credential">The provider's token, see <see cref="ProviderCredential"/>.</param>
        /// <param name="ct">Cancellation token.</param>
        /// <returns>The authenticated <see cref="FirebaseUser"/> or null on failure.</returns>
        /// <remarks>
        /// When ThrowOnError is enabled, throws <see cref="FirebaseAuthException"/> on error.
        /// <see cref="FirebaseAuthOptions.AllowRegistration"/> does not apply to provider logins.
        /// </remarks>
        Task<FirebaseUser?> LoginWithProviderAsync(ProviderCredential credential, CancellationToken ct = default) =>
            throw new NotSupportedException("This IFirebaseAuthService implementation does not support provider logins.");

        /// <summary>
        /// Signs in through the provider's web page. The app supplies the browser, e.g. MAUI's WebAuthenticator.
        /// Firebase creates the account on the first login.
        /// </summary>
        /// <param name="providerId">The Firebase provider ID, e.g. "google.com", "facebook.com", "github.com" or "microsoft.com".</param>
        /// <param name="redirectUri">
        /// The address the provider returns to. It must be registered with the provider, and have no query or fragment.
        /// For a mobile app this is an https page that forwards to the app.
        /// </param>
        /// <param name="openBrowser">
        /// Opens the given address in a browser and returns the full callback address the app received,
        /// or null when the user cancelled. Throwing <see cref="OperationCanceledException"/> also counts as cancelled.
        /// </param>
        /// <param name="ct">Cancellation token.</param>
        /// <returns>The authenticated <see cref="FirebaseUser"/>, or null on failure or when the user cancelled.</returns>
        /// <remarks>
        /// When ThrowOnError is enabled, throws <see cref="FirebaseAuthException"/> on error; cancelling still returns null.
        /// <see cref="FirebaseAuthOptions.AllowRegistration"/> does not apply to provider logins.
        /// </remarks>
        Task<FirebaseUser?> LoginWithProviderAsync(string providerId, Uri redirectUri, Func<Uri, CancellationToken, Task<Uri?>> openBrowser, CancellationToken ct = default) =>
            throw new NotSupportedException("This IFirebaseAuthService implementation does not support provider logins.");

        /// <summary>
        /// Registers a new user with email and password.
        /// </summary>
        /// <param name="email">The email to register.</param>
        /// <param name="password">The password to set for the new user.</param>
        /// <param name="ct">Cancellation token.</param>
        /// <returns>The created <see cref="FirebaseUser"/> or null on failure.</returns>
        /// <remarks>
        /// Returns null immediately when registration is disabled via options.
        /// When ThrowOnError is enabled, throws <see cref="FirebaseAuthException"/> on error.
        /// </remarks>
        Task<FirebaseUser?> RegisterAsync(string email, string password, CancellationToken ct = default);

        /// <summary>
        /// Gets the currently authenticated user from secure storage.
        /// </summary>
        /// <param name="ct">Cancellation token.</param>
        /// <returns>The current <see cref="FirebaseUser"/> or null if not signed in.</returns>
        /// <remarks>
        /// Automatically refreshes the token if expired. When ThrowOnError is enabled, throws on failures.
        /// </remarks>
        Task<FirebaseUser?> GetCurrentUserAsync(CancellationToken ct = default);

        /// <summary>
        /// Sends a password reset email to the specified address.
        /// </summary>
        /// <param name="email">The user's email address.</param>
        /// <param name="ct">Cancellation token.</param>
        /// <returns>True on success; false otherwise.</returns>
        /// <remarks>When ThrowOnError is enabled, throws <see cref="FirebaseAuthException"/> on error.</remarks>
        Task<bool> SendPasswordResetEmailAsync(string email, CancellationToken ct = default);

        /// <summary>
        /// Resends email verification to the currently authenticated user when the email is not verified yet.
        /// If the email is already verified, no email is sent and the method returns true.
        /// </summary>
        /// <param name="ct">Cancellation token.</param>
        /// <returns>True when already verified or when resend succeeded; otherwise false.</returns>
        /// <remarks>Requires an authenticated user. When ThrowOnError is enabled, throws <see cref="FirebaseAuthException"/> on error.</remarks>
        Task<bool> ResendEmailVerificationAsync(CancellationToken ct = default);

        /// <summary>
        /// Deletes the currently authenticated account.
        /// </summary>
        /// <param name="ct">Cancellation token.</param>
        /// <returns>True on success; false otherwise.</returns>
        /// <remarks>
        /// Requires a valid current session. On success, clears local user state. Throws when ThrowOnError is enabled.
        /// </remarks>
        Task<bool> UnregisterAsync(CancellationToken ct = default);

        /// <summary>
        /// Changes the password of the currently authenticated user.
        /// </summary>
        /// <param name="newPassword">The new password to set.</param>
        /// <param name="ct">Cancellation token.</param>
        /// <returns>True on success; false otherwise.</returns>
        /// <remarks>
        /// Requires a valid and recent login depending on Firebase policy. Throws when ThrowOnError is enabled.
        /// </remarks>
        Task<bool> ChangePasswordAsync(string newPassword, CancellationToken ct = default);

        /// <summary>
        /// Starts a client-side email change flow by sending a verification email (OOB code) to the new address.
        /// After the user confirms, call <see cref="RefreshUserInfoAsync"/> to observe the updated email.
        /// </summary>
        /// <param name="newEmail">Target email address.</param>
        /// <param name="continueUrl">Optional redirect URL after confirmation.</param>
        /// <param name="canHandleCodeInApp">If true, indicates the app can intercept the action code (deep link).</param>
        /// <param name="ct">Cancellation token.</param>
        Task<bool> StartEmailChangeAsync(string newEmail, string? continueUrl = null, bool canHandleCodeInApp = false, CancellationToken ct = default);

        /// <summary>
        /// Refreshes current user profile via accounts:lookup and persists it locally (e.g., updated email).
        /// </summary>
        /// <param name="ct">Cancellation token.</param>
        Task<FirebaseUser?> RefreshUserInfoAsync(CancellationToken ct = default);

        /// <summary>
        /// Clears persisted user state and tokens from secure storage.
        /// </summary>
        void Logout();
    }
}

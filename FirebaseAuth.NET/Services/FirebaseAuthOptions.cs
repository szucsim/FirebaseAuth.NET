namespace FirebaseAuth.NET.Services
{
    /// <summary>
    /// Configuration options for <see cref="FirebaseAuthService"/>.
    /// </summary>
    public sealed class FirebaseAuthOptions
    {
        /// <summary>
        /// When false, <see cref="IFirebaseAuthService.RegisterAsync(string, string, System.Threading.CancellationToken)"/> will be disabled and return null.
        /// Default is true.
        /// </summary>
        public bool AllowRegistration { get; init; } = true;

        /// <summary>
        /// When true, the service throws <see cref="FirebaseAuthException"/> with <see cref="AuthErrorReason"/>
        /// on failures instead of returning null/false. Default is false.
        /// </summary>
        public bool ThrowOnError { get; init; } = false;

        /// <summary>
        /// How long before the ID token's actual expiry the service treats it as expired and refreshes it.
        /// This avoids handing out a token that expires while a request is in flight or because of clock skew.
        /// Default is 1 minute. Use <see cref="TimeSpan.Zero"/> to refresh only after the token has expired.
        /// Negative values are treated as zero.
        /// </summary>
        public TimeSpan TokenRefreshSkew { get; init; } = TimeSpan.FromMinutes(1);
    }
}

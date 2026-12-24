namespace FirebaseAuth.NET.Services
{
    /// <summary>
    /// A token issued by an identity provider, used to sign in to Firebase.
    /// </summary>
    public sealed class ProviderCredential
    {
        private ProviderCredential(string providerId, string tokenName, string token, string? nonce)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(providerId);
            ArgumentException.ThrowIfNullOrWhiteSpace(token);

            ProviderId = providerId;
            PostBody = $"{tokenName}={Uri.EscapeDataString(token)}&providerId={Uri.EscapeDataString(providerId)}";
            if (!string.IsNullOrEmpty(nonce)) PostBody += $"&nonce={Uri.EscapeDataString(nonce)}";
        }

        /// <summary>
        /// The Firebase provider ID, e.g. "google.com" or "apple.com".
        /// </summary>
        public string ProviderId { get; }

        /// <summary>The form-encoded credential Firebase expects. Contains the token, so never log it.</summary>
        internal string PostBody { get; }

        /// <summary>
        /// Creates a credential from an OpenID Connect ID token (Google, Apple, Facebook Limited Login).
        /// </summary>
        /// <param name="providerId">The Firebase provider ID, e.g. "google.com" or "apple.com".</param>
        /// <param name="idToken">The ID token issued by the provider.</param>
        /// <param name="nonce">The original (unhashed) nonce, if one was used to request the token.</param>
        public static ProviderCredential FromIdToken(string providerId, string idToken, string? nonce = null) =>
            new(providerId, "id_token", idToken, nonce);

        /// <summary>
        /// Creates a credential from an OAuth 2.0 access token (Facebook, GitHub, Google).
        /// </summary>
        /// <param name="providerId">The Firebase provider ID, e.g. "facebook.com" or "github.com".</param>
        /// <param name="accessToken">The access token issued by the provider.</param>
        public static ProviderCredential FromAccessToken(string providerId, string accessToken) =>
            new(providerId, "access_token", accessToken, null);
    }
}

namespace FirebaseAuth.NET.Services
{
    public enum AuthErrorReason
    {
        Unknown = 0,
        EmailExists,
        InvalidEmailAddress,
        WeakPassword,
        EmailNotFound,
        InvalidPassword,
        InvalidLoginCredentials,
        UserDisabled,
        TooManyAttempts,
        InvalidIdToken,
        TokenExpired,
        MissingPassword,
        OperationNotAllowed,
        RequiresRecentLogin,
        NetworkError,
        MissingRefreshToken,
        InvalidRefreshToken,
        /// <summary>The identity provider's token or login result was rejected.</summary>
        InvalidProviderCredential,
        /// <summary>The email already belongs to an account that uses another sign-in method.</summary>
        AccountExistsWithDifferentCredential
    }
}

using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Polly;
using Polly.Retry;
using FirebaseAuth.NET.Storage;
using System.Net;

namespace FirebaseAuth.NET.Services;

/// <summary>
/// Default implementation of <see cref="IFirebaseAuthService"/> using Firebase Identity Toolkit REST APIs.
/// Handles login, registration, password reset, account deletion, password change, token refresh and persistence.
/// </summary>
public sealed class FirebaseAuthService : IFirebaseAuthService
{
    private readonly HttpClient _http;
    private readonly ILogger<FirebaseAuthService> _logger;
    private readonly ISecureStorage _storage;
    private readonly string _apiKey;
    private readonly FirebaseAuthOptions _options;

    private const string BaseUrl = "https://identitytoolkit.googleapis.com/v1";
    private const string RefreshUrl = "https://securetoken.googleapis.com/v1/token";
    private const string StoredUserKey = "firebase_user";

    private static readonly JsonSerializerOptions ResponseJsonOptions = new(JsonSerializerDefaults.Web);

    private readonly AsyncRetryPolicy<HttpResponseMessage> _retryPolicy;

    // Ensures only one token refresh runs at a time; concurrent callers wait and reuse its result.
    private readonly SemaphoreSlim _refreshLock = new(1, 1);
    private readonly TimeSpan _refreshSkew;

    /// <summary>
    /// Creates a new service instance (registration allowed by default).
    /// </summary>
    public FirebaseAuthService(HttpClient http, ILogger<FirebaseAuthService> logger, ISecureStorage storage, string apiKey)
        : this(http, logger, storage, apiKey, new FirebaseAuthOptions())
    { }

    /// <summary>
    /// Creates a new service instance with configurable options.
    /// </summary>
    public FirebaseAuthService(HttpClient http, ILogger<FirebaseAuthService> logger, ISecureStorage storage, string apiKey, FirebaseAuthOptions options)
    {
        _http = http;
        _logger = logger;
        _storage = storage;
        _apiKey = apiKey;
        _options = options ?? new FirebaseAuthOptions();
        _refreshSkew = _options.TokenRefreshSkew > TimeSpan.Zero ? _options.TokenRefreshSkew : TimeSpan.Zero;

        _retryPolicy = Policy<HttpResponseMessage>
            .Handle<HttpRequestException>()
            .OrResult(r => IsTransientStatus(r.StatusCode))
            .WaitAndRetryAsync(
                3,
                attempt => TimeSpan.FromSeconds(Math.Pow(2, attempt - 1)), // 1s, 2s, 4s
                (outcome, delay, attempt, _) =>
                {
                    var status = outcome.Exception != null ? "EX" : outcome.Result?.StatusCode.ToString();
                    _logger.LogDebug("Retrying transient HTTP request (attempt {Attempt}) after {DelaySeconds}s. Status: {Status}", attempt, delay.TotalSeconds, status);
                }
            );
    }

    private static bool IsTransientStatus(HttpStatusCode code)
    {
        var i = (int)code;
        if (code == HttpStatusCode.RequestTimeout) return true; // 408
        if (code == (HttpStatusCode)429) return true; // Too Many Requests
        return i >= 500 && i <= 599; // 5xx
    }

    /// <inheritdoc />
    public async Task<FirebaseUser?> LoginAsync(string email, string password, CancellationToken ct = default)
    {
        try
        {
            var payload = new { email, password, returnSecureToken = true };
            var response = await _retryPolicy.ExecuteAsync(() =>
                _http.PostAsJsonAsync($"{BaseUrl}/accounts:signInWithPassword?key={_apiKey}", payload, ct));

            if (!response.IsSuccessStatusCode)
            {
                await ThrowIfConfiguredAsync(response, "Firebase login failed");
                _logger.LogWarning("Firebase login failed for {Email}. Status: {StatusCode}", email, response.StatusCode);
                return null;
            }

            var user = await response.Content.ReadFromJsonAsync<FirebaseUser>(cancellationToken: ct);
            if (user == null) return null;
            if (string.IsNullOrEmpty(user.IdToken))
            {
                // Firebase answers 200 without tokens when the account still needs a second factor.
                throw new FirebaseAuthException(AuthErrorReason.Unknown,
                    "Firebase login failed: no tokens were returned. The account may require a second factor, which is not supported.",
                    null, (int)response.StatusCode);
            }

            user.ExpiryUtc = DateTime.UtcNow.AddSeconds(int.Parse(user.ExpiresIn ?? "3600"));
            await SaveUserAsync(user);

            return user;
        }
        catch (FirebaseAuthException ex)
        {
            if (_options.ThrowOnError) throw;
            _logger.LogError(ex, "Firebase login failed for {Email}", email);
            return null;
        }
        catch (Exception ex)
        {
            RethrowIfConfigured(ex, "Error logging in user");
            _logger.LogError(ex, "Error logging in user {Email}", email);
            return null;
        }
    }

    /// <inheritdoc />
    public Task<FirebaseUser?> LoginWithProviderAsync(ProviderCredential credential, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(credential);

        // Firebase requires a requestUri even when no redirect took place; it documents http://localhost for this case.
        var payload = new { postBody = credential.PostBody, requestUri = "http://localhost", returnSecureToken = true };
        return SignInWithIdpAsync(credential.ProviderId, payload, ct);
    }

    /// <inheritdoc />
    public Task<FirebaseUser?> LoginWithProviderAsync(string providerId, Uri redirectUri, Func<Uri, CancellationToken, Task<Uri?>> openBrowser, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(providerId);
        ArgumentNullException.ThrowIfNull(redirectUri);
        ArgumentNullException.ThrowIfNull(openBrowser);
        if (!redirectUri.IsAbsoluteUri || redirectUri.Query.Length > 0 || redirectUri.Fragment.Length > 0)
        {
            throw new ArgumentException("The redirect URI must be absolute, without a query or fragment.", nameof(redirectUri));
        }

        return LoginInBrowserAsync(providerId, redirectUri, openBrowser, ct);
    }

    private async Task<FirebaseUser?> LoginInBrowserAsync(string providerId, Uri redirectUri, Func<Uri, CancellationToken, Task<Uri?>> openBrowser, CancellationToken ct)
    {
        try
        {
            var payload = new Dictionary<string, object?>
            {
                ["providerId"] = providerId,
                ["continueUri"] = redirectUri.AbsoluteUri
            };
            if (providerId == "google.com")
            {
                // Google's default flow returns tokens in the URL; ask for a single-use code instead.
                payload["authFlowType"] = "CODE_FLOW";
                // Needed for the user's name and photo.
                payload["oauthScope"] = "profile";
            }

            using var response = await _retryPolicy.ExecuteAsync(() =>
                _http.PostAsJsonAsync($"{BaseUrl}/accounts:createAuthUri?key={_apiKey}", payload, ct));

            if (!response.IsSuccessStatusCode)
            {
                await ThrowIfConfiguredAsync(response, "Starting provider login failed");
                _logger.LogWarning("Starting {Provider} login failed. Status: {StatusCode}", providerId, response.StatusCode);
                return null;
            }

            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            var authUri = new Uri(doc.RootElement.GetProperty("authUri").GetString()!);
            var sessionId = doc.RootElement.GetProperty("sessionId").GetString();

            Uri? callback;
            try
            {
                callback = await openBrowser(authUri, ct);
            }
            catch (OperationCanceledException)
            {
                callback = null;
            }

            if (callback == null || IsAccessDenied(callback))
            {
                _logger.LogInformation("{Provider} login was cancelled.", providerId);
                return null;
            }

            // Firebase checks the address the provider redirected to, so put the result back on redirectUri
            // in place of the app's own callback address (e.g. myapp://auth).
            var requestUri = redirectUri.AbsoluteUri + callback.Query + callback.Fragment;

            return await SignInWithIdpAsync(providerId, new { requestUri, sessionId, returnSecureToken = true }, ct);
        }
        catch (FirebaseAuthException ex)
        {
            if (_options.ThrowOnError) throw;
            _logger.LogError(ex, "{Provider} login failed", providerId);
            return null;
        }
        catch (Exception ex)
        {
            RethrowIfConfigured(ex, "Error logging in with provider");
            _logger.LogError(ex, "Error logging in with {Provider}", providerId);
            return null;
        }
    }

    // OAuth 2.0 reports "the user said no" as error=access_denied.
    private static bool IsAccessDenied(Uri callback) =>
        $"{callback.Query}&{callback.Fragment}".Split('?', '#', '&').Contains("error=access_denied");

    private async Task<FirebaseUser?> SignInWithIdpAsync(string providerId, object payload, CancellationToken ct)
    {
        try
        {
            // Sent exactly once, like sign-up: this can create the account and use up a single-use credential,
            // so a retry after a lost reply could fail or report an existing user.
            using var response = await _http.PostAsJsonAsync($"{BaseUrl}/accounts:signInWithIdp?key={_apiKey}", payload, ct);

            if (!response.IsSuccessStatusCode)
            {
                await ThrowIfConfiguredAsync(response, "Provider login failed", codeOnly: true);
                _logger.LogWarning("{Provider} login failed. Status: {StatusCode}", providerId, response.StatusCode);
                return null;
            }

            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            var user = doc.RootElement.Deserialize<FirebaseUser>(ResponseJsonOptions);
            if (user == null || string.IsNullOrEmpty(user.IdToken))
            {
                // Firebase also answers 200 without tokens, e.g. when the email belongs to another account
                // and the provider has not verified it.
                var needConfirmation = doc.RootElement.TryGetProperty("needConfirmation", out var confirmEl) && confirmEl.ValueKind == JsonValueKind.True;
                throw needConfirmation
                    ? new FirebaseAuthException(AuthErrorReason.AccountExistsWithDifferentCredential, "Provider login failed: the email is already used with another sign-in method.", "NEED_CONFIRMATION", (int)response.StatusCode)
                    : new FirebaseAuthException(AuthErrorReason.Unknown, "Provider login failed: Firebase returned no tokens.", null, (int)response.StatusCode);
            }

            user.ExpiryUtc = DateTime.UtcNow.AddSeconds(int.Parse(user.ExpiresIn ?? "3600"));

            // "email" is the address at the provider; "originalEmail" is the Firebase account's own, sent when they differ.
            if (doc.RootElement.TryGetProperty("originalEmail", out var accountEmailEl) && accountEmailEl.GetString() is { Length: > 0 } accountEmail)
            {
                user.Email = accountEmail;
            }

            // IsNewUser describes this login only, so it is returned but not persisted.
            var isNewUser = user.IsNewUser;
            user.IsNewUser = false;
            await SaveUserAsync(user);
            user.IsNewUser = isNewUser;

            return user;
        }
        catch (FirebaseAuthException ex)
        {
            if (_options.ThrowOnError) throw;
            _logger.LogError(ex, "{Provider} login failed", providerId);
            return null;
        }
        catch (Exception ex)
        {
            RethrowIfConfigured(ex, "Error logging in with provider");
            _logger.LogError(ex, "Error logging in with {Provider}", providerId);
            return null;
        }
    }

    /// <inheritdoc />
    public async Task<FirebaseUser?> RegisterAsync(string email, string password, CancellationToken ct = default)
    {
        try
        {
            if (!_options.AllowRegistration)
            {
                _logger.LogInformation("Registration is disabled. Skipping RegisterAsync for {Email}", email);
                return null;
            }

            var payload = new { email, password, returnSecureToken = true };
            // Sign-up is not idempotent: if a 5xx/timeout happens after Firebase already created the account,
            // a retry would fail with EMAIL_EXISTS and hide the real outcome. So it is sent exactly once.
            var response = await _http.PostAsJsonAsync($"{BaseUrl}/accounts:signUp?key={_apiKey}", payload, ct);

            if (!response.IsSuccessStatusCode)
            {
                await ThrowIfConfiguredAsync(response, "Firebase registration failed");
                _logger.LogWarning("Firebase registration failed for {Email}", email);
                return null;
            }

            var user = await response.Content.ReadFromJsonAsync<FirebaseUser>(cancellationToken: ct);
            if (user == null) return null;

            user.ExpiryUtc = DateTime.UtcNow.AddSeconds(int.Parse(user.ExpiresIn ?? "3600"));
            await SaveUserAsync(user);

            if (!string.IsNullOrWhiteSpace(user.IdToken))
            {
                var verificationSent = await SendEmailVerificationAsync(user.IdToken, ct);
                if (!verificationSent)
                {
                    _logger.LogWarning("Registration succeeded for {Email}, but sending verification email failed.", email);
                }
            }

            return user;
        }
        catch (FirebaseAuthException ex)
        {
            if (_options.ThrowOnError) throw;
            _logger.LogError(ex, "Firebase registration failed for {Email}", email);
            return null;
        }
        catch (Exception ex)
        {
            RethrowIfConfigured(ex, "Error registering user");
            _logger.LogError(ex, "Error registering user {Email}", email);
            return null;
        }
    }

    /// <inheritdoc />
    public async Task<FirebaseUser?> GetCurrentUserAsync(CancellationToken ct = default)
    {
        try
        {
            var user = await LoadUserAsync();
            if (user == null) return null;

            if (!NeedsRefresh(user)) return user;

            await _refreshLock.WaitAsync(ct);
            try
            {
                // Another caller may have refreshed (or logged out) while we waited for the lock.
                var latest = await LoadUserAsync();
                if (latest == null) return null;
                if (!NeedsRefresh(latest)) return latest;

                var refreshed = await RefreshTokenAsync(latest.RefreshToken, ct);
                if (refreshed == null)
                {
                    // Early refresh (inside the skew window) failed: the stored token still works, so keep using it.
                    if (!latest.IsExpired) return latest;

                    // Refresh failed: the stored token is expired and unusable, so report no user.
                    _logger.LogWarning("Token refresh failed; returning no current user.");
                    return null;
                }

                // The user may have logged out or signed in as someone else while the refresh was in flight.
                // Their choice wins; saving now would bring the old session back.
                var stored = await LoadUserAsync();
                if (stored?.RefreshToken != latest.RefreshToken) return stored;

                // The securetoken endpoint does not return the email; keep the one we already know.
                refreshed.Email ??= latest.Email;
                KeepProfile(refreshed, latest);
                await SaveUserAsync(refreshed);
                return refreshed;
            }
            finally
            {
                _refreshLock.Release();
            }
        }
        catch (FirebaseAuthException ex)
        {
            if (_options.ThrowOnError) throw;
            _logger.LogError(ex, "Error fetching current user (auth)");
            return null;
        }
        catch (Exception ex)
        {
            RethrowIfConfigured(ex, "Error fetching current user");
            _logger.LogError(ex, "Error fetching current user");
            return null;
        }
    }

    /// <inheritdoc />
    public async Task<bool> SendPasswordResetEmailAsync(string email, CancellationToken ct = default)
    {
        try
        {
            var payload = new { requestType = "PASSWORD_RESET", email };
            var response = await _retryPolicy.ExecuteAsync(() =>
                _http.PostAsJsonAsync($"{BaseUrl}/accounts:sendOobCode?key={_apiKey}", payload, ct));

            if (!response.IsSuccessStatusCode)
            {
                await ThrowIfConfiguredAsync(response, "Password reset failed");
                _logger.LogWarning("Password reset failed for {Email}", email);
                return false;
            }

            return true;
        }
        catch (FirebaseAuthException ex)
        {
            if (_options.ThrowOnError) throw;
            _logger.LogError(ex, "Password reset failed for {Email}", email);
            return false;
        }
        catch (Exception ex)
        {
            RethrowIfConfigured(ex, "Error sending password reset email");
            _logger.LogError(ex, "Error sending password reset email for {Email}", email);
            return false;
        }
    }

    /// <inheritdoc />
    public async Task<bool> ResendEmailVerificationAsync(CancellationToken ct = default)
    {
        try
        {
            var current = await GetSameUserAsync(ct);
            if (current == null || string.IsNullOrWhiteSpace(current.IdToken))
            {
                _logger.LogWarning("ResendEmailVerification failed: no authenticated user.");
                return false;
            }

            var (exists, emailVerified) = await GetEmailVerificationStatusAsync(current.IdToken, ct);
            if (!exists)
            {
                _logger.LogWarning("ResendEmailVerification failed: unable to read user status from Firebase.");
                return false;
            }

            if (emailVerified)
            {
                _logger.LogInformation("ResendEmailVerification skipped: email is already verified.");
                return true;
            }

            return await SendEmailVerificationAsync(current.IdToken, ct);
        }
        catch (FirebaseAuthException ex)
        {
            if (_options.ThrowOnError) throw;
            _logger.LogError(ex, "ResendEmailVerification failed (auth)");
            return false;
        }
        catch (Exception ex)
        {
            RethrowIfConfigured(ex, "Error resending verification email");
            _logger.LogError(ex, "Error resending verification email");
            return false;
        }
    }

    private async Task<bool> SendEmailVerificationAsync(string idToken, CancellationToken ct)
    {
        try
        {
            var payload = new { requestType = "VERIFY_EMAIL", idToken };
            var response = await _retryPolicy.ExecuteAsync(() =>
                _http.PostAsJsonAsync($"{BaseUrl}/accounts:sendOobCode?key={_apiKey}", payload, ct));

            if (!response.IsSuccessStatusCode)
            {
                await ThrowIfConfiguredAsync(response, "Send email verification failed");
                _logger.LogWarning("SendEmailVerification failed. Status: {StatusCode}", response.StatusCode);
                return false;
            }

            return true;
        }
        catch (FirebaseAuthException)
        {
            throw;
        }
        catch (Exception ex)
        {
            RethrowIfConfigured(ex, "Error sending verification email");
            _logger.LogError(ex, "Error sending verification email");
            return false;
        }
    }

    private async Task<(bool Exists, bool EmailVerified)> GetEmailVerificationStatusAsync(string idToken, CancellationToken ct)
    {
        var payload = new { idToken };
        var response = await _retryPolicy.ExecuteAsync(() =>
            _http.PostAsJsonAsync($"{BaseUrl}/accounts:lookup?key={_apiKey}", payload, ct));

        if (!response.IsSuccessStatusCode)
        {
            await ThrowIfConfiguredAsync(response, "Read email verification status failed");
            _logger.LogWarning("Read email verification status failed. Status: {StatusCode}", response.StatusCode);
            return (false, false);
        }

        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        var root = doc.RootElement;
        if (!root.TryGetProperty("users", out var usersEl) || usersEl.ValueKind != JsonValueKind.Array || usersEl.GetArrayLength() == 0)
        {
            return (false, false);
        }

        var userEl = usersEl[0];
        var verified = userEl.TryGetProperty("emailVerified", out var verifiedEl) && verifiedEl.ValueKind == JsonValueKind.True;
        return (true, verified);
    }

    /// <inheritdoc />
    public async Task<bool> UnregisterAsync(CancellationToken ct = default)
    {
        try
        {
            var current = await GetSameUserAsync(ct);
            if (current == null || string.IsNullOrWhiteSpace(current.IdToken))
            {
                _logger.LogWarning("Unregister failed: no authenticated user.");
                return false;
            }

            var payload = new { idToken = current.IdToken };
            var response = await _retryPolicy.ExecuteAsync(() =>
                _http.PostAsJsonAsync($"{BaseUrl}/accounts:delete?key={_apiKey}", payload, ct));

            if (!response.IsSuccessStatusCode)
            {
                await ThrowIfConfiguredAsync(response, "Unregister failed");
                _logger.LogWarning("Unregister failed. Status: {StatusCode}", response.StatusCode);
                return false;
            }

            // Clear local state after successful deletion, unless someone else signed in meanwhile
            if (await IsStillSignedInAsync(current)) Logout();
            return true;
        }
        catch (FirebaseAuthException ex)
        {
            if (_options.ThrowOnError) throw;
            _logger.LogError(ex, "Unregister failed (auth)");
            return false;
        }
        catch (Exception ex)
        {
            RethrowIfConfigured(ex, "Error unregistering current user");
            _logger.LogError(ex, "Error unregistering current user");
            return false;
        }
    }

    /// <inheritdoc />
    public async Task<bool> ChangePasswordAsync(string newPassword, CancellationToken ct = default)
    {
        try
        {
            var current = await GetSameUserAsync(ct);
            if (current == null || string.IsNullOrWhiteSpace(current.IdToken))
            {
                _logger.LogWarning("ChangePassword failed: no authenticated user.");
                return false;
            }

            var payload = new { idToken = current.IdToken, password = newPassword, returnSecureToken = true };
            var response = await _retryPolicy.ExecuteAsync(() =>
                _http.PostAsJsonAsync($"{BaseUrl}/accounts:update?key={_apiKey}", payload, ct));

            if (!response.IsSuccessStatusCode)
            {
                await ThrowIfConfiguredAsync(response, "ChangePassword failed");
                var body = await response.Content.ReadAsStringAsync(ct);
                _logger.LogWarning("ChangePassword failed. Status: {StatusCode}. Body: {Body}", response.StatusCode, body);
                return false;
            }

            // Update local user with new tokens from response
            var updated = await response.Content.ReadFromJsonAsync<FirebaseUser>(cancellationToken: ct);
            if (updated == null)
            {
                _logger.LogWarning("ChangePassword failed: invalid response.");
                return false;
            }

            updated.ExpiryUtc = DateTime.UtcNow.AddSeconds(int.Parse(updated.ExpiresIn ?? "3600"));
            KeepProfile(updated, current);
            // The password is changed either way, but a logout or new login made meanwhile must stay.
            if (await IsStillSignedInAsync(current)) await SaveUserAsync(updated);
            return true;
        }
        catch (FirebaseAuthException ex)
        {
            if (_options.ThrowOnError) throw;
            _logger.LogError(ex, "ChangePassword failed (auth)");
            return false;
        }
        catch (Exception ex)
        {
            RethrowIfConfigured(ex, "Error changing password");
            _logger.LogError(ex, "Error changing password");
            return false;
        }
    }

    private async Task<FirebaseUser?> RefreshTokenAsync(string refreshToken, CancellationToken ct)
    {
        try
        {
            var form = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "refresh_token",
                ["refresh_token"] = refreshToken
            });

            var response = await _retryPolicy.ExecuteAsync(() =>
                _http.PostAsync($"{RefreshUrl}?key={_apiKey}", form, ct));

            if (!response.IsSuccessStatusCode)
            {
                await ThrowIfConfiguredAsync(response, "Token refresh failed");
                _logger.LogWarning("Token refresh failed. Status: {StatusCode}", response.StatusCode);
                return null;
            }

            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            var root = doc.RootElement;

            var expiresIn = root.GetProperty("expires_in").GetString() ?? "3600";
            return new FirebaseUser
            {
                IdToken = root.GetProperty("id_token").GetString() ?? "",
                RefreshToken = root.GetProperty("refresh_token").GetString() ?? "",
                LocalId = root.GetProperty("user_id").GetString() ?? "",
                ExpiresIn = expiresIn,
                ExpiryUtc = DateTime.UtcNow.AddSeconds(int.Parse(expiresIn))
            };
        }
        catch (FirebaseAuthException ex)
        {
            if (_options.ThrowOnError) throw;
            _logger.LogError(ex, "Token refresh failed (auth)");
            return null;
        }
        catch (Exception ex)
        {
            RethrowIfConfigured(ex, "Error refreshing token");
            _logger.LogError(ex, "Error refreshing token");
            return null;
        }
    }

    /// <summary>
    /// Clears persisted user state and tokens from secure storage.
    /// </summary>
    public void Logout()
    {
        try
        {
            _storage.Remove(StoredUserKey);
        }
        catch (Exception ex)
        {
            // Preserve original FirebaseAuthException if thrown from storage implementation
            if (ex is FirebaseAuthException fae && _options.ThrowOnError) throw;
            if (ex is not FirebaseAuthException)
            {
                RethrowIfConfigured(ex, "Error clearing stored user data");
            }
            _logger.LogError(ex, "Error clearing stored user data");
        }
    }

    // Token endpoints do not return the provider profile, so carry over what we already know.
    private static void KeepProfile(FirebaseUser target, FirebaseUser source)
    {
        target.ProviderId ??= source.ProviderId;
        if (string.IsNullOrEmpty(target.DisplayName)) target.DisplayName = source.DisplayName;
        if (string.IsNullOrEmpty(target.PhotoUrl)) target.PhotoUrl = source.PhotoUrl;
    }

    private bool NeedsRefresh(FirebaseUser user) => DateTime.UtcNow >= user.ExpiryUtc - _refreshSkew;

    // For calls that change the account: if someone else signed in while the token was being refreshed,
    // return null instead of letting the change hit the other account.
    private async Task<FirebaseUser?> GetSameUserAsync(CancellationToken ct)
    {
        var before = await LoadUserAsync();
        var current = await GetCurrentUserAsync(ct);
        return current?.LocalId == before?.LocalId ? current : null;
    }

    private async Task<bool> IsStillSignedInAsync(FirebaseUser user)
    {
        try
        {
            return await LoadUserAsync() is { } stored && stored.LocalId == user.LocalId;
        }
        catch (Exception ex)
        {
            // Firebase already made the change, so a failed read must not report it as failed.
            _logger.LogWarning(ex, "Could not read the stored user; assuming the session is unchanged.");
            return true;
        }
    }

    private async Task<FirebaseUser?> LoadUserAsync()
    {
        var json = await _storage.GetAsync(StoredUserKey);
        return string.IsNullOrEmpty(json) ? null : JsonSerializer.Deserialize<FirebaseUser>(json);
    }

    private async Task SaveUserAsync(FirebaseUser user)
    {
        // Firebase sends "" for a missing name or photo; use null so callers can write DisplayName ?? Email.
        if (user.DisplayName == "") user.DisplayName = null;
        if (user.PhotoUrl == "") user.PhotoUrl = null;

        var json = JsonSerializer.Serialize(user);
        await _storage.SetAsync(StoredUserKey, json);
    }

    private async Task ThrowIfConfiguredAsync(HttpResponseMessage response, string context, bool codeOnly = false)
    {
        if (!_options.ThrowOnError) return;

        string? message = null;
        string? code = null;
        try
        {
            var body = await response.Content.ReadAsStringAsync();
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("error", out var errorEl))
            {
                if (errorEl.TryGetProperty("errors", out var errorsEl) && errorsEl.ValueKind == JsonValueKind.Array && errorsEl.GetArrayLength() > 0)
                {
                    var first = errorsEl[0];
                    if (first.ValueKind == JsonValueKind.Object && first.TryGetProperty("message", out var nestedMsg))
                    {
                        code = nestedMsg.GetString();
                    }
                }

                if (errorEl.TryGetProperty("message", out var msgEl))
                {
                    message = msgEl.GetString();
                    code ??= message;
                }
                if (errorEl.TryGetProperty("status", out var statusEl) && string.IsNullOrEmpty(message))
                {
                    message = statusEl.GetString();
                    code ??= message;
                }
            }
        }
        catch
        {
            // ignore parse errors
        }

        if (codeOnly)
        {
            // Firebase can echo the provider's tokens after the error code; keep them out of the exception.
            // Codes can be nested ("INVALID_ARGUMENT: INVALID_IDP_RESPONSE : details"), so keep every leading one.
            code = code == null ? null : string.Join(": ", code.Split(':', StringSplitOptions.TrimEntries).TakeWhile(IsErrorCode));
            message = code;
        }

        var reason = MapErrorCode(code);
        var status = (int)response.StatusCode;
        var fullMessage = string.IsNullOrWhiteSpace(message) ? context : $"{context}: {message}";
        throw new FirebaseAuthException(reason, fullMessage, code, status);
    }

    private static bool IsErrorCode(string text) =>
        text.Length > 0 && text.All(c => char.IsAsciiLetterUpper(c) || c == '_');

    private static AuthErrorReason MapErrorCode(string? code)
    {
        if (string.IsNullOrWhiteSpace(code)) return AuthErrorReason.Unknown;
        code = code.Trim();
        if (code.Contains(':'))
        {
            var parts = code.Split(':', 2);
            var secondaryFirst = parts.Length > 1 ? parts[1].Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)[0] : parts[0].Trim();
            if (!string.IsNullOrWhiteSpace(secondaryFirst))
            {
                // If secondary token looks like a Firebase error, prefer it
                if (secondaryFirst.StartsWith("INVALID_") || secondaryFirst.EndsWith("_PASSWORD") || secondaryFirst.EndsWith("_EMAIL") || secondaryFirst.Contains("CREDENTIAL"))
                {
                    code = secondaryFirst;
                }
                else
                {
                    code = parts[0].Trim();
                }
            }
        }
        if (code.Contains(' ')) code = code.Split(' ')[0].Trim();

        return code switch
        {
            "EMAIL_EXISTS" => AuthErrorReason.EmailExists,
            "INVALID_EMAIL" => AuthErrorReason.InvalidEmailAddress,
            "WEAK_PASSWORD" => AuthErrorReason.WeakPassword,
            "EMAIL_NOT_FOUND" => AuthErrorReason.EmailNotFound,
            "INVALID_PASSWORD" => AuthErrorReason.InvalidPassword,
            "INVALID_LOGIN_CREDENTIALS" => AuthErrorReason.InvalidLoginCredentials,
            "USER_DISABLED" => AuthErrorReason.UserDisabled,
            "TOO_MANY_ATTEMPTS_TRY_LATER" => AuthErrorReason.TooManyAttempts,
            "INVALID_ID_TOKEN" => AuthErrorReason.InvalidIdToken,
            "TOKEN_EXPIRED" => AuthErrorReason.TokenExpired,
            "MISSING_PASSWORD" => AuthErrorReason.MissingPassword,
            "OPERATION_NOT_ALLOWED" => AuthErrorReason.OperationNotAllowed,
            "CREDENTIAL_TOO_OLD_LOGIN_AGAIN" => AuthErrorReason.RequiresRecentLogin,
            "MISSING_REFRESH_TOKEN" => AuthErrorReason.MissingRefreshToken,
            "INVALID_REFRESH_TOKEN" => AuthErrorReason.InvalidRefreshToken,
            "INVALID_IDP_RESPONSE" => AuthErrorReason.InvalidProviderCredential,
            "INVALID_CREDENTIAL_OR_PROVIDER_ID" => AuthErrorReason.InvalidProviderCredential,
            "MISSING_OR_INVALID_NONCE" => AuthErrorReason.InvalidProviderCredential,
            _ => AuthErrorReason.Unknown
        };
    }

    private void RethrowIfConfigured(Exception ex, string context)
    {
        if (!_options.ThrowOnError) return;
        if (ex is FirebaseAuthException) throw ex;
        var reason = ex is HttpRequestException ? AuthErrorReason.NetworkError : AuthErrorReason.Unknown;
        throw new FirebaseAuthException(reason, $"{context}: {ex.Message}", null, null, ex);
    }

    /// <inheritdoc />
    public async Task<bool> StartEmailChangeAsync(string newEmail, string? continueUrl = null, bool canHandleCodeInApp = false, CancellationToken ct = default)
    {
        try
        {
            var current = await GetSameUserAsync(ct);
            if (current == null || string.IsNullOrWhiteSpace(current.IdToken))
            {
                _logger.LogWarning("StartEmailChange failed: no authenticated user.");
                return false;
            }

            if (!string.IsNullOrWhiteSpace(current.Email) && string.Equals(current.Email, newEmail, StringComparison.OrdinalIgnoreCase))
            {
                _logger.LogInformation("StartEmailChange skipped: new email equals current email.");
                return true;
            }

            var payload = new Dictionary<string, object?>
            {
                ["requestType"] = "VERIFY_AND_CHANGE_EMAIL",
                ["idToken"] = current.IdToken,
                ["newEmail"] = newEmail
            };

            if (!string.IsNullOrWhiteSpace(continueUrl)) payload["continueUrl"] = continueUrl;
            if (canHandleCodeInApp) payload["canHandleCodeInApp"] = true;

            var response = await _retryPolicy.ExecuteAsync(() =>
                _http.PostAsJsonAsync($"{BaseUrl}/accounts:sendOobCode?key={_apiKey}", payload, ct));

            if (!response.IsSuccessStatusCode)
            {
                await ThrowIfConfiguredAsync(response, "StartEmailChange failed");
                _logger.LogWarning("StartEmailChange failed. Status: {StatusCode}", response.StatusCode);
                return false;
            }

            return true;
        }
        catch (FirebaseAuthException ex)
        {
            if (_options.ThrowOnError) throw;
            _logger.LogError(ex, "StartEmailChange failed (auth)");
            return false;
        }
        catch (Exception ex)
        {
            RethrowIfConfigured(ex, "Error starting email change");
            _logger.LogError(ex, "Error starting email change");
            return false;
        }
    }

    /// <inheritdoc />
    public async Task<FirebaseUser?> RefreshUserInfoAsync(CancellationToken ct = default)
    {
        try
        {
            var current = await GetCurrentUserAsync(ct);
            if (current == null || string.IsNullOrWhiteSpace(current.IdToken))
            {
                _logger.LogWarning("RefreshUserInfo failed: no authenticated user.");
                return null;
            }

            var payload = new { idToken = current.IdToken };
            var response = await _retryPolicy.ExecuteAsync(() =>
                _http.PostAsJsonAsync($"{BaseUrl}/accounts:lookup?key={_apiKey}", payload, ct));

            if (!response.IsSuccessStatusCode)
            {
                await ThrowIfConfiguredAsync(response, "RefreshUserInfo failed");
                _logger.LogWarning("RefreshUserInfo failed. Status: {StatusCode}", response.StatusCode);
                return null;
            }

            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            var root = doc.RootElement;
            if (root.TryGetProperty("users", out var usersEl) && usersEl.ValueKind == JsonValueKind.Array && usersEl.GetArrayLength() > 0)
            {
                // The user may have logged out or switched accounts while the request was in flight. Otherwise
                // update what is stored now, so tokens refreshed meanwhile are kept.
                var stored = await LoadUserAsync();
                if (stored == null || stored.LocalId != current.LocalId)
                {
                    _logger.LogInformation("RefreshUserInfo result dropped: the signed-in user changed.");
                    return null;
                }
                current = stored;

                var u = usersEl[0];
                if (u.TryGetProperty("email", out var emailEl))
                {
                    current.Email = emailEl.GetString();
                }
                if (u.TryGetProperty("localId", out var idEl))
                {
                    current.LocalId = idEl.GetString() ?? current.LocalId;
                }
                // A missing value can still exist on the linked provider, so keep what the provider login gave us.
                if (u.TryGetProperty("displayName", out var nameEl)) current.DisplayName = nameEl.GetString();
                if (u.TryGetProperty("photoUrl", out var photoEl)) current.PhotoUrl = photoEl.GetString();
                await SaveUserAsync(current);
                return current;
            }

            _logger.LogWarning("RefreshUserInfo failed: missing 'users' in response.");
            return null;
        }
        catch (FirebaseAuthException ex)
        {
            if (_options.ThrowOnError) throw;
            _logger.LogError(ex, "RefreshUserInfo failed (auth)");
            return null;
        }
        catch (Exception ex)
        {
            RethrowIfConfigured(ex, "Error refreshing user info");
            _logger.LogError(ex, "Error refreshing user info");
            return null;
        }
    }
}

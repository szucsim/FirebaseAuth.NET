using System.Net;
using System.Text.Json;
using FirebaseAuth.NET.Services;
using FirebaseAuth.NET.Tests.TestDoubles;

namespace FirebaseAuth.NET.Tests;

public class ProviderLoginTests
{
    private const string ProviderResponse =
        """
        {
          "idToken": "id-token", "refreshToken": "refresh-token", "localId": "uid-1", "email": "user@example.com",
          "expiresIn": "3600", "providerId": "google.com", "displayName": "Ann Example",
          "photoUrl": "https://example.com/ann.png", "isNewUser": true
        }
        """;

    private const string StartResponse =
        """{ "authUri": "https://accounts.google.com/o/oauth2/auth?client_id=x", "sessionId": "session-1" }""";

    private static readonly Uri RedirectUri = new("https://demo.web.app/auth");

    private static readonly ProviderCredential GoogleToken = ProviderCredential.FromIdToken("google.com", "google-token");

    private static Task<FirebaseUser?> LoginInBrowser(AuthTestContext ctx, string? callback, string providerId = "google.com") =>
        ctx.Service.LoginWithProviderAsync(providerId, RedirectUri,
            (_, _) => Task.FromResult(callback is null ? null : new Uri(callback)));

    private static JsonElement Body(RecordedRequest request) => JsonDocument.Parse(request.Body).RootElement;

    [Fact]
    public async Task Token_login_sends_the_credential_and_stores_the_user()
    {
        var ctx = new AuthTestContext();
        ctx.Handler.RespondJson(HttpStatusCode.OK, ProviderResponse);

        var user = await ctx.Service.LoginWithProviderAsync(ProviderCredential.FromIdToken("apple.com", "a+b&c", "n/1"));

        Assert.Equal("uid-1", user!.LocalId);
        Assert.Equal("Ann Example", user.DisplayName);
        Assert.Equal("https://example.com/ann.png", user.PhotoUrl);
        Assert.False(user.IsExpired);

        var request = Assert.Single(ctx.Handler.Requests);
        Assert.Equal("/v1/accounts:signInWithIdp", request.Path);
        Assert.Equal("id_token=a%2Bb%26c&providerId=apple.com&nonce=n%2F1", Body(request).GetProperty("postBody").GetString());
        Assert.Equal("http://localhost", Body(request).GetProperty("requestUri").GetString());
        Assert.True(Body(request).GetProperty("returnSecureToken").GetBoolean());

        Assert.Equal("id-token", ctx.StoredUser!.IdToken);
        Assert.Equal("google.com", ctx.StoredUser.ProviderId);
    }

    [Fact]
    public async Task Access_token_is_sent_as_access_token()
    {
        var ctx = new AuthTestContext();
        ctx.Handler.RespondJson(HttpStatusCode.OK, ProviderResponse);

        await ctx.Service.LoginWithProviderAsync(ProviderCredential.FromAccessToken("github.com", "gh-token"));

        Assert.Equal("access_token=gh-token&providerId=github.com", Body(ctx.Handler.Requests[0]).GetProperty("postBody").GetString());
    }

    [Fact]
    public async Task IsNewUser_is_returned_but_not_persisted()
    {
        var ctx = new AuthTestContext();
        ctx.Handler.RespondJson(HttpStatusCode.OK, ProviderResponse);

        var user = await ctx.Service.LoginWithProviderAsync(GoogleToken);

        Assert.True(user!.IsNewUser);
        Assert.False(ctx.StoredUser!.IsNewUser);
    }

    [Fact]
    public async Task Provider_profile_survives_a_token_refresh()
    {
        var ctx = new AuthTestContext();
        ctx.StoreUser(new FirebaseUser
        {
            IdToken = "old", RefreshToken = "r", LocalId = "uid-1", Email = "user@example.com",
            ProviderId = "google.com", DisplayName = "Ann Example", PhotoUrl = "https://example.com/ann.png",
            ExpiryUtc = DateTime.UtcNow.AddMinutes(-5)
        });
        ctx.Handler.RespondJson(HttpStatusCode.OK,
            """{ "id_token": "new", "refresh_token": "r2", "user_id": "uid-1", "expires_in": "3600" }""");

        var user = await ctx.Service.GetCurrentUserAsync();

        Assert.Equal("new", user!.IdToken);
        Assert.Equal("google.com", user.ProviderId);
        Assert.Equal("Ann Example", ctx.StoredUser!.DisplayName);
        Assert.Equal("https://example.com/ann.png", ctx.StoredUser.PhotoUrl);
    }

    [Fact]
    public async Task Provider_profile_survives_a_password_change()
    {
        var ctx = new AuthTestContext();
        ctx.Handler
            .RespondJson(HttpStatusCode.OK, ProviderResponse)
            .RespondJson(HttpStatusCode.OK,
                """{ "idToken": "after-change", "refreshToken": "r2", "localId": "uid-1", "expiresIn": "3600", "displayName": "", "photoUrl": "" }""");
        await ctx.Service.LoginWithProviderAsync(GoogleToken);

        Assert.True(await ctx.Service.ChangePasswordAsync("secret123"));

        Assert.Equal("after-change", ctx.StoredUser!.IdToken);
        Assert.Equal("google.com", ctx.StoredUser.ProviderId);
        Assert.Equal("Ann Example", ctx.StoredUser.DisplayName);
    }

    [Theory]
    [InlineData("INVALID_IDP_RESPONSE : bad token secret-token", AuthErrorReason.InvalidProviderCredential)]
    [InlineData("INVALID_CREDENTIAL_OR_PROVIDER_ID : Invalid IdP response/credential: http://localhost?id_token=secret-token", AuthErrorReason.InvalidProviderCredential)]
    [InlineData("MISSING_OR_INVALID_NONCE : Nonce is missing", AuthErrorReason.InvalidProviderCredential)]
    [InlineData("OPERATION_NOT_ALLOWED : The identity provider is not enabled.", AuthErrorReason.OperationNotAllowed)]
    [InlineData("INVALID_ARGUMENT: INVALID_IDP_RESPONSE : secret-token", AuthErrorReason.InvalidProviderCredential)]
    [InlineData("USER_DISABLED", AuthErrorReason.UserDisabled)]
    public async Task Firebase_error_is_mapped_without_echoed_tokens(string firebaseMessage, AuthErrorReason expected)
    {
        var throwing = AuthTestContext.Throwing();
        throwing.Handler.RespondFirebaseError(firebaseMessage);
        var ex = await Assert.ThrowsAsync<FirebaseAuthException>(() => throwing.Service.LoginWithProviderAsync(GoogleToken));
        Assert.Equal(expected, ex.Reason);
        Assert.DoesNotContain("secret-token", ex.ToString());
        Assert.DoesNotContain("secret-token", ex.ErrorCode);

        var quiet = new AuthTestContext();
        quiet.Handler.RespondFirebaseError(firebaseMessage);
        Assert.Null(await quiet.Service.LoginWithProviderAsync(GoogleToken));
        Assert.Null(quiet.StoredUser);
    }

    [Theory]
    [InlineData("""{ "needConfirmation": true, "email": "user@example.com" }""", AuthErrorReason.AccountExistsWithDifferentCredential)]
    [InlineData("""{ "mfaPendingCredential": "pending", "localId": "uid-1" }""", AuthErrorReason.Unknown)]
    public async Task Success_status_without_tokens_is_an_error(string response, AuthErrorReason expected)
    {
        var throwing = AuthTestContext.Throwing();
        throwing.Handler.RespondJson(HttpStatusCode.OK, response);
        var ex = await Assert.ThrowsAsync<FirebaseAuthException>(() => throwing.Service.LoginWithProviderAsync(GoogleToken));
        Assert.Equal(expected, ex.Reason);
        Assert.Null(throwing.StoredUser);

        var quiet = new AuthTestContext();
        quiet.Handler.RespondJson(HttpStatusCode.OK, response);
        Assert.Null(await quiet.Service.LoginWithProviderAsync(GoogleToken));
        Assert.Null(quiet.StoredUser);
    }

    [Fact]
    public async Task Browser_login_opens_the_provider_page_and_sends_the_result_to_firebase()
    {
        var ctx = new AuthTestContext();
        ctx.Handler.RespondJson(HttpStatusCode.OK, StartResponse).RespondJson(HttpStatusCode.OK, ProviderResponse);
        Uri? opened = null;

        var user = await ctx.Service.LoginWithProviderAsync("google.com", RedirectUri, (uri, _) =>
        {
            opened = uri;
            return Task.FromResult<Uri?>(new Uri("myapp://auth?state=s%2B1&code=4%2Fabc"));
        });

        Assert.Equal("uid-1", user!.LocalId);
        Assert.Equal("id-token", ctx.StoredUser!.IdToken);
        Assert.Equal("https://accounts.google.com/o/oauth2/auth?client_id=x", opened!.AbsoluteUri);

        var start = ctx.Handler.Requests[0];
        Assert.Equal("/v1/accounts:createAuthUri", start.Path);
        Assert.Equal("google.com", Body(start).GetProperty("providerId").GetString());
        Assert.Equal("https://demo.web.app/auth", Body(start).GetProperty("continueUri").GetString());
        Assert.Equal("CODE_FLOW", Body(start).GetProperty("authFlowType").GetString());
        Assert.Equal("profile", Body(start).GetProperty("oauthScope").GetString());

        var finish = ctx.Handler.Requests[1];
        Assert.Equal("/v1/accounts:signInWithIdp", finish.Path);
        Assert.Equal("https://demo.web.app/auth?state=s%2B1&code=4%2Fabc", Body(finish).GetProperty("requestUri").GetString());
        Assert.Equal("session-1", Body(finish).GetProperty("sessionId").GetString());
    }

    [Fact]
    public async Task Browser_login_keeps_a_result_returned_in_the_fragment()
    {
        var ctx = new AuthTestContext();
        ctx.Handler.RespondJson(HttpStatusCode.OK, StartResponse).RespondJson(HttpStatusCode.OK, ProviderResponse);

        await LoginInBrowser(ctx, "myapp://auth#state=s&access_token=t", "facebook.com");

        Assert.False(Body(ctx.Handler.Requests[0]).TryGetProperty("authFlowType", out _));
        Assert.Equal("https://demo.web.app/auth#state=s&access_token=t", Body(ctx.Handler.Requests[1]).GetProperty("requestUri").GetString());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("myapp://auth?error=access_denied&state=s")]
    [InlineData("myapp://auth#state=s&error=access_denied")]
    public async Task Cancelled_browser_login_returns_null_even_with_ThrowOnError(string? callback)
    {
        var ctx = AuthTestContext.Throwing();
        ctx.Handler.RespondJson(HttpStatusCode.OK, StartResponse);

        Assert.Null(await LoginInBrowser(ctx, callback));
        Assert.Single(ctx.Handler.Requests);
        Assert.Null(ctx.StoredUser);
    }

    [Fact]
    public async Task Browser_that_throws_cancellation_returns_null_even_with_ThrowOnError()
    {
        var ctx = AuthTestContext.Throwing();
        ctx.Handler.RespondJson(HttpStatusCode.OK, StartResponse);

        Assert.Null(await ctx.Service.LoginWithProviderAsync("google.com", RedirectUri, (_, _) => throw new TaskCanceledException()));
    }

    [Fact]
    public async Task Http_timeout_is_an_error_and_not_a_cancelled_login()
    {
        var ctx = AuthTestContext.Throwing();
        ctx.Handler.RespondJson(HttpStatusCode.OK, StartResponse).Throw(new TaskCanceledException("timeout"));

        await Assert.ThrowsAsync<FirebaseAuthException>(() => LoginInBrowser(ctx, "myapp://auth?code=c"));
    }

    [Fact]
    public async Task Browser_failure_follows_ThrowOnError()
    {
        static Task<Uri?> Fail(Uri uri, CancellationToken ct) => throw new InvalidOperationException("no browser");

        var throwing = AuthTestContext.Throwing();
        throwing.Handler.RespondJson(HttpStatusCode.OK, StartResponse);
        var ex = await Assert.ThrowsAsync<FirebaseAuthException>(() => throwing.Service.LoginWithProviderAsync("google.com", RedirectUri, Fail));
        Assert.IsType<InvalidOperationException>(ex.InnerException);

        var quiet = new AuthTestContext();
        quiet.Handler.RespondJson(HttpStatusCode.OK, StartResponse);
        Assert.Null(await quiet.Service.LoginWithProviderAsync("google.com", RedirectUri, Fail));
    }

    [Fact]
    public async Task Provider_not_enabled_fails_before_opening_the_browser()
    {
        var ctx = AuthTestContext.Throwing();
        ctx.Handler.RespondFirebaseError("OPERATION_NOT_ALLOWED : The identity provider configuration is not found.");

        var ex = await Assert.ThrowsAsync<FirebaseAuthException>(() =>
            ctx.Service.LoginWithProviderAsync("google.com", RedirectUri, (_, _) => throw new InvalidOperationException("must not open")));

        Assert.Equal(AuthErrorReason.OperationNotAllowed, ex.Reason);
    }

    [Fact]
    public async Task Token_login_is_not_retried()
    {
        var ctx = AuthTestContext.Throwing();
        ctx.Handler.RespondFirebaseError("INTERNAL_ERROR", HttpStatusCode.ServiceUnavailable);

        await Assert.ThrowsAsync<FirebaseAuthException>(() => ctx.Service.LoginWithProviderAsync(GoogleToken));

        Assert.Single(ctx.Handler.Requests);
    }

    [Fact]
    public async Task Single_use_browser_result_is_not_retried()
    {
        var ctx = AuthTestContext.Throwing();
        ctx.Handler.RespondJson(HttpStatusCode.OK, StartResponse).RespondFirebaseError("INTERNAL_ERROR", HttpStatusCode.InternalServerError);

        await Assert.ThrowsAsync<FirebaseAuthException>(() => LoginInBrowser(ctx, "myapp://auth?code=c"));

        Assert.Equal(2, ctx.Handler.Requests.Count);
    }

    [Theory]
    [InlineData("/auth")]
    [InlineData("https://demo.web.app/auth?x=1")]
    [InlineData("https://demo.web.app/auth#x")]
    public async Task Invalid_redirect_uri_is_rejected(string redirectUri)
    {
        var ctx = new AuthTestContext();

        await Assert.ThrowsAsync<ArgumentException>(() =>
            ctx.Service.LoginWithProviderAsync("google.com", new Uri(redirectUri, UriKind.RelativeOrAbsolute), (_, _) => Task.FromResult<Uri?>(null)));

        Assert.Empty(ctx.Handler.Requests);
    }

    [Fact]
    public async Task Empty_profile_values_from_a_password_login_become_null()
    {
        var ctx = new AuthTestContext();
        ctx.Handler.RespondJson(HttpStatusCode.OK,
            """{ "idToken": "i", "refreshToken": "r", "localId": "uid-1", "expiresIn": "3600", "displayName": "", "photoUrl": "" }""");

        var user = await ctx.Service.LoginAsync("user@example.com", "secret123");

        Assert.Null(user!.DisplayName);
        Assert.Null(user.PhotoUrl);
        Assert.Null(ctx.StoredUser!.DisplayName);
    }

    [Fact]
    public async Task RefreshUserInfo_updates_the_profile_and_keeps_missing_values()
    {
        var ctx = new AuthTestContext();
        ctx.Handler
            .RespondJson(HttpStatusCode.OK, ProviderResponse)
            .RespondJson(HttpStatusCode.OK, """{ "users": [ { "localId": "uid-1", "email": "user@example.com", "displayName": "New Name" } ] }""");
        await ctx.Service.LoginWithProviderAsync(GoogleToken);

        var user = await ctx.Service.RefreshUserInfoAsync();

        Assert.Equal("New Name", user!.DisplayName);
        Assert.Equal("https://example.com/ann.png", user.PhotoUrl); // not in the reply, so kept
        Assert.Equal("google.com", user.ProviderId);
        Assert.Equal("New Name", ctx.StoredUser!.DisplayName);
    }

    [Fact]
    public async Task Email_is_the_firebase_account_address_when_the_provider_address_differs()
    {
        var ctx = new AuthTestContext();
        ctx.Handler.RespondJson(HttpStatusCode.OK,
            """{ "idToken": "i", "refreshToken": "r", "localId": "uid-1", "expiresIn": "3600", "email": "old@example.com", "originalEmail": "new@example.com" }""");

        var user = await ctx.Service.LoginWithProviderAsync(GoogleToken);

        Assert.Equal("new@example.com", user!.Email);
        Assert.Equal("new@example.com", ctx.StoredUser!.Email);
    }
}

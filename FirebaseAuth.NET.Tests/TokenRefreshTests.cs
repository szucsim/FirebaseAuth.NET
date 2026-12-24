using System.Net;
using FirebaseAuth.NET.Services;
using FirebaseAuth.NET.Tests.TestDoubles;

namespace FirebaseAuth.NET.Tests;

public class TokenRefreshTests
{
    private static FirebaseUser ExpiredUser() => new()
    {
        IdToken = "old-id-token",
        RefreshToken = "old-refresh-token",
        LocalId = "uid-1",
        Email = "user@example.com",
        ExpiryUtc = DateTime.UtcNow.AddMinutes(-5)
    };

    private const string RefreshResponse = """
        {
          "access_token": "new-id-token",
          "expires_in": "3600",
          "token_type": "Bearer",
          "refresh_token": "new-refresh-token",
          "id_token": "new-id-token",
          "user_id": "uid-1",
          "project_id": "123"
        }
        """;

    [Fact]
    public async Task No_stored_user_returns_null_without_http_calls()
    {
        var ctx = new AuthTestContext();

        Assert.Null(await ctx.Service.GetCurrentUserAsync());
        Assert.Empty(ctx.Handler.Requests);
    }

    [Fact]
    public async Task Valid_token_is_returned_without_refresh()
    {
        var ctx = new AuthTestContext();
        ctx.StoreUser(new FirebaseUser { IdToken = "id", RefreshToken = "rt", LocalId = "uid-1", ExpiryUtc = DateTime.UtcNow.AddMinutes(30) });

        var user = await ctx.Service.GetCurrentUserAsync();

        Assert.Equal("id", user!.IdToken);
        Assert.Empty(ctx.Handler.Requests);
    }

    [Fact]
    public async Task Expired_token_is_refreshed_via_securetoken_endpoint()
    {
        var ctx = new AuthTestContext();
        ctx.StoreUser(ExpiredUser());
        ctx.Handler.RespondJson(HttpStatusCode.OK, RefreshResponse);

        var user = await ctx.Service.GetCurrentUserAsync();

        var request = Assert.Single(ctx.Handler.Requests);
        Assert.Equal(HttpMethod.Post, request.Method);
        Assert.Equal("securetoken.googleapis.com", request.Uri.Host);
        Assert.Equal("/v1/token", request.Path);
        Assert.Equal($"?key={AuthTestContext.ApiKey}", request.Uri.Query);
        Assert.Equal("application/x-www-form-urlencoded", request.ContentType);
        Assert.Contains("grant_type=refresh_token", request.Body);
        Assert.Contains("refresh_token=old-refresh-token", request.Body);

        Assert.NotNull(user);
        Assert.Equal("new-id-token", user!.IdToken);
        Assert.Equal("new-refresh-token", user.RefreshToken);
        Assert.Equal("uid-1", user.LocalId);
        Assert.False(user.IsExpired);
        Assert.InRange(user.ExpiryUtc, DateTime.UtcNow.AddMinutes(59), DateTime.UtcNow.AddMinutes(61));
    }

    [Fact]
    public async Task Refreshed_tokens_are_persisted()
    {
        var ctx = new AuthTestContext();
        ctx.StoreUser(ExpiredUser());
        ctx.Handler.RespondJson(HttpStatusCode.OK, RefreshResponse);

        await ctx.Service.GetCurrentUserAsync();

        var stored = ctx.StoredUser!;
        Assert.Equal("new-id-token", stored.IdToken);
        Assert.Equal("new-refresh-token", stored.RefreshToken);
        Assert.False(stored.IsExpired);
    }

    [Theory]
    [InlineData("INVALID_REFRESH_TOKEN", AuthErrorReason.InvalidRefreshToken)]
    [InlineData("MISSING_REFRESH_TOKEN", AuthErrorReason.MissingRefreshToken)]
    [InlineData("TOKEN_EXPIRED", AuthErrorReason.TokenExpired)]
    [InlineData("USER_DISABLED", AuthErrorReason.UserDisabled)]
    public async Task Refresh_failure_throws_mapped_reason_when_ThrowOnError(string firebaseMessage, AuthErrorReason expected)
    {
        var ctx = AuthTestContext.Throwing();
        ctx.StoreUser(ExpiredUser());
        ctx.Handler.RespondFirebaseError(firebaseMessage);

        var ex = await Assert.ThrowsAsync<FirebaseAuthException>(() => ctx.Service.GetCurrentUserAsync());

        Assert.Equal(expected, ex.Reason);
        Assert.StartsWith("Token refresh failed", ex.Message);
    }

    [Fact]
    public async Task Authenticated_calls_use_refreshed_id_token()
    {
        var ctx = new AuthTestContext();
        ctx.StoreUser(ExpiredUser());
        ctx.Handler
            .RespondJson(HttpStatusCode.OK, RefreshResponse)
            .RespondJson(HttpStatusCode.OK, "{}"); // accounts:delete

        var ok = await ctx.Service.UnregisterAsync();

        Assert.True(ok);
        Assert.Equal(2, ctx.Handler.Requests.Count);
        Assert.Equal("/v1/accounts:delete", ctx.Handler.Requests[1].Path);
        Assert.Contains("\"idToken\":\"new-id-token\"", ctx.Handler.Requests[1].Body);
        Assert.Null(ctx.StoredUser);
    }

    [Fact]
    public async Task Concurrent_callers_share_a_single_refresh()
    {
        var ctx = new AuthTestContext();
        ctx.StoreUser(ExpiredUser());
        var gate = new TaskCompletionSource();
        ctx.Handler.RespondWith(async _ =>
        {
            await gate.Task; // hold the refresh in flight so the other callers queue behind it
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(RefreshResponse) };
        });

        var calls = Enumerable.Range(0, 10).Select(_ => ctx.Service.GetCurrentUserAsync()).ToArray();
        await Task.Delay(100);
        gate.SetResult();
        var users = await Task.WhenAll(calls);

        Assert.Single(ctx.Handler.Requests);
        Assert.All(users, u => Assert.Equal("new-id-token", u!.IdToken));
    }

    [Fact]
    public async Task Refreshed_user_keeps_stored_email()
    {
        var ctx = new AuthTestContext();
        ctx.StoreUser(ExpiredUser());
        ctx.Handler.RespondJson(HttpStatusCode.OK, RefreshResponse);

        var user = await ctx.Service.GetCurrentUserAsync();

        Assert.Equal("user@example.com", user!.Email);
        Assert.Equal("user@example.com", ctx.StoredUser!.Email);
    }

    [Fact]
    public async Task Token_inside_skew_window_is_refreshed_early()
    {
        var ctx = new AuthTestContext(); // default skew: 1 minute
        ctx.StoreUser(new FirebaseUser { IdToken = "id", RefreshToken = "rt", LocalId = "uid-1", ExpiryUtc = DateTime.UtcNow.AddSeconds(30) });
        ctx.Handler.RespondJson(HttpStatusCode.OK, RefreshResponse);

        var user = await ctx.Service.GetCurrentUserAsync();

        Assert.Single(ctx.Handler.Requests);
        Assert.Equal("new-id-token", user!.IdToken);
    }

    [Fact]
    public async Task Zero_skew_refreshes_only_after_expiry()
    {
        var ctx = new AuthTestContext(new FirebaseAuthOptions { TokenRefreshSkew = TimeSpan.Zero });
        ctx.StoreUser(new FirebaseUser { IdToken = "id", RefreshToken = "rt", LocalId = "uid-1", ExpiryUtc = DateTime.UtcNow.AddSeconds(30) });

        var user = await ctx.Service.GetCurrentUserAsync();

        Assert.Empty(ctx.Handler.Requests);
        Assert.Equal("id", user!.IdToken);
    }

    [Fact]
    public async Task Failed_refresh_of_expired_token_returns_null()
    {
        var ctx = new AuthTestContext();
        ctx.StoreUser(ExpiredUser());
        ctx.Handler.RespondFirebaseError("INVALID_REFRESH_TOKEN");

        Assert.Null(await ctx.Service.GetCurrentUserAsync());
    }

    [Fact]
    public async Task Failed_early_refresh_keeps_still_valid_token()
    {
        var ctx = new AuthTestContext();
        ctx.StoreUser(new FirebaseUser { IdToken = "id", RefreshToken = "rt", LocalId = "uid-1", ExpiryUtc = DateTime.UtcNow.AddSeconds(30) });
        ctx.Handler.RespondFirebaseError("INVALID_REFRESH_TOKEN");

        var user = await ctx.Service.GetCurrentUserAsync();

        Assert.Single(ctx.Handler.Requests);
        Assert.Equal("id", user!.IdToken);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Refresh_in_flight_does_not_overwrite_a_logout_or_a_new_login(bool logout)
    {
        var ctx = new AuthTestContext();
        ctx.StoreUser(new FirebaseUser { IdToken = "a", RefreshToken = "refresh-a", LocalId = "uid-a", ExpiryUtc = DateTime.UtcNow.AddMinutes(-5) });
        ctx.Handler.RespondWith(_ =>
        {
            // Happens while the refresh request for user A is on its way.
            if (logout) ctx.Service.Logout();
            else ctx.StoreUser(new FirebaseUser { IdToken = "b", RefreshToken = "refresh-b", LocalId = "uid-b" });

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{ "id_token": "a2", "refresh_token": "refresh-a", "user_id": "uid-a", "expires_in": "3600" }""")
            });
        });

        var user = await ctx.Service.GetCurrentUserAsync();

        Assert.Equal(logout ? null : "uid-b", user?.LocalId);
        Assert.Equal(logout ? null : "uid-b", ctx.StoredUser?.LocalId);
    }

    [Fact]
    public async Task Account_change_is_aborted_when_another_user_signs_in_during_the_refresh()
    {
        var ctx = new AuthTestContext();
        ctx.StoreUser(new FirebaseUser { IdToken = "a", RefreshToken = "refresh-a", LocalId = "uid-a", ExpiryUtc = DateTime.UtcNow.AddMinutes(-5) });
        ctx.Handler.RespondWith(_ =>
        {
            ctx.StoreUser(new FirebaseUser { IdToken = "b", RefreshToken = "refresh-b", LocalId = "uid-b" });
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{ "id_token": "a2", "refresh_token": "refresh-a", "user_id": "uid-a", "expires_in": "3600" }""")
            });
        });

        Assert.False(await ctx.Service.UnregisterAsync());

        Assert.Single(ctx.Handler.Requests); // only the refresh, no delete
        Assert.Equal("uid-b", ctx.StoredUser!.LocalId);
    }
}

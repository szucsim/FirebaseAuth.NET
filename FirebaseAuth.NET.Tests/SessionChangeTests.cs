using System.Net;
using System.Text;
using FirebaseAuth.NET.Services;
using FirebaseAuth.NET.Tests.TestDoubles;

namespace FirebaseAuth.NET.Tests;

/// <summary>A logout or new login made while another request is in flight must not be undone.</summary>
public class SessionChangeTests
{
    private static readonly FirebaseUser UserA = new() { IdToken = "a", RefreshToken = "refresh-a", LocalId = "uid-a" };
    private static readonly FirebaseUser UserB = new() { IdToken = "b", RefreshToken = "refresh-b", LocalId = "uid-b" };

    /// <summary>User A is signed in; the next request gets <paramref name="json"/>, after a logout or a login as user B.</summary>
    private static AuthTestContext ChangeSessionDuringRequest(bool logout, string json)
    {
        var ctx = AuthTestContext.Throwing();
        ctx.StoreUser(UserA);
        ctx.Handler.RespondWith(_ =>
        {
            if (logout) ctx.Service.Logout();
            else ctx.StoreUser(UserB);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") });
        });
        return ctx;
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RefreshUserInfo_does_not_restore_the_old_user(bool logout)
    {
        var ctx = ChangeSessionDuringRequest(logout, """{ "users": [ { "localId": "uid-a", "email": "a@example.com" } ] }""");

        Assert.Null(await ctx.Service.RefreshUserInfoAsync());

        Assert.Equal(logout ? null : "uid-b", ctx.StoredUser?.LocalId);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ChangePassword_does_not_restore_the_old_user(bool logout)
    {
        var ctx = ChangeSessionDuringRequest(logout, AuthTestContext.AuthResponseJson(idToken: "a2", localId: "uid-a"));

        Assert.True(await ctx.Service.ChangePasswordAsync("secret123"));

        Assert.Equal(logout ? null : "uid-b", ctx.StoredUser?.LocalId);
    }

    [Fact]
    public async Task Unregister_does_not_sign_out_a_new_user()
    {
        var ctx = ChangeSessionDuringRequest(logout: false, "{}");

        Assert.True(await ctx.Service.UnregisterAsync());

        Assert.Equal("uid-b", ctx.StoredUser?.LocalId);
    }

    [Fact]
    public async Task Unregister_still_signs_out_the_deleted_user()
    {
        var ctx = AuthTestContext.Throwing();
        ctx.StoreUser(UserA);
        ctx.Handler.RespondJson(HttpStatusCode.OK, "{}");

        Assert.True(await ctx.Service.UnregisterAsync());

        Assert.Null(ctx.StoredUser);
    }

    [Fact]
    public async Task Unregister_succeeds_when_storage_cannot_be_read_after_the_delete()
    {
        var handler = new FakeHttpMessageHandler();
        var storage = new UnreadableStorage();
        await storage.SetAsync(AuthTestContext.StoredUserKey, System.Text.Json.JsonSerializer.Serialize(UserA));
        handler.RespondWith(_ =>
        {
            storage.FailReads = true;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}") });
        });
        var service = new FirebaseAuthService(new HttpClient(handler), Microsoft.Extensions.Logging.Abstractions.NullLogger<FirebaseAuthService>.Instance,
            storage, AuthTestContext.ApiKey, new FirebaseAuthOptions { ThrowOnError = true });

        Assert.True(await service.UnregisterAsync());

        storage.FailReads = false;
        Assert.Null(await storage.GetAsync(AuthTestContext.StoredUserKey));
    }

    private sealed class UnreadableStorage : FirebaseAuth.NET.Storage.ISecureStorage
    {
        private readonly InMemorySecureStorage _inner = new();
        public bool FailReads { get; set; }
        public Task SetAsync(string k, string v) => _inner.SetAsync(k, v);
        public Task<string?> GetAsync(string k) => FailReads ? throw new InvalidOperationException("keystore locked") : _inner.GetAsync(k);
        public void Remove(string k) => _inner.Remove(k);
    }

    [Fact]
    public async Task RefreshUserInfo_keeps_tokens_refreshed_meanwhile()
    {
        var ctx = AuthTestContext.Throwing();
        ctx.StoreUser(UserA);
        ctx.Handler.RespondWith(_ =>
        {
            ctx.StoreUser(new FirebaseUser { IdToken = "a-newer", RefreshToken = "refresh-a", LocalId = "uid-a" });
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{ "users": [ { "localId": "uid-a", "email": "new@example.com" } ] }""")
            });
        });

        var user = await ctx.Service.RefreshUserInfoAsync();

        Assert.Equal("a-newer", user!.IdToken);
        Assert.Equal("new@example.com", ctx.StoredUser!.Email);
        Assert.Equal("a-newer", ctx.StoredUser.IdToken);
    }

    [Fact]
    public async Task Password_login_that_needs_a_second_factor_is_not_a_success()
    {
        const string pending = """{ "localId": "uid-1", "email": "user@example.com", "mfaPendingCredential": "pending", "mfaInfo": [ {} ] }""";

        var throwing = AuthTestContext.Throwing();
        throwing.Handler.RespondJson(HttpStatusCode.OK, pending);
        await Assert.ThrowsAsync<FirebaseAuthException>(() => throwing.Service.LoginAsync("user@example.com", "secret123"));
        Assert.Null(throwing.StoredUser);

        var quiet = new AuthTestContext();
        quiet.Handler.RespondJson(HttpStatusCode.OK, pending);
        Assert.Null(await quiet.Service.LoginAsync("user@example.com", "secret123"));
        Assert.Null(quiet.StoredUser);
    }
}

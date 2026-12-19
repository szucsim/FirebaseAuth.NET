using System.Net;
using System.Text.Json;
using FirebaseAuth.NET.Services;
using FirebaseAuth.NET.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace FirebaseAuth.NET.Tests;

public class FirebaseAuthServiceTests
{
    private const string StoredUserKey = "firebase_user";

    private const string RefreshResponse =
        """{"id_token":"new-id","refresh_token":"new-refresh","user_id":"uid-1","expires_in":"3600"}""";

    private static FirebaseAuthService CreateService(FakeHandler handler, ISecureStorage storage, FirebaseAuthOptions? options = null) =>
        new(new HttpClient(handler), NullLogger<FirebaseAuthService>.Instance, storage, "test-key", options ?? new FirebaseAuthOptions());

    private static async Task StoreUserAsync(ISecureStorage storage, DateTime expiryUtc)
    {
        var user = new FirebaseUser
        {
            IdToken = "old-id",
            RefreshToken = "old-refresh",
            LocalId = "uid-1",
            Email = "user@example.com",
            ExpiryUtc = expiryUtc
        };
        await storage.SetAsync(StoredUserKey, JsonSerializer.Serialize(user));
    }

    [Fact]
    public async Task Concurrent_callers_share_a_single_refresh()
    {
        var storage = new InMemoryStorage();
        await StoreUserAsync(storage, DateTime.UtcNow.AddMinutes(-5));

        var gate = new TaskCompletionSource();
        var handler = new FakeHandler(async _ =>
        {
            await gate.Task; // hold the first refresh so the other callers pile up behind it
            return FakeHandler.Json(HttpStatusCode.OK, RefreshResponse);
        });
        var service = CreateService(handler, storage);

        var calls = Enumerable.Range(0, 10).Select(_ => service.GetCurrentUserAsync()).ToArray();
        await Task.Delay(100);
        gate.SetResult();
        var users = await Task.WhenAll(calls);

        Assert.Equal(1, handler.Count);
        Assert.All(users, u => Assert.Equal("new-id", u!.IdToken));
    }

    [Fact]
    public async Task Refreshed_user_keeps_email()
    {
        var storage = new InMemoryStorage();
        await StoreUserAsync(storage, DateTime.UtcNow.AddMinutes(-5));
        var service = CreateService(new FakeHandler(_ => Task.FromResult(FakeHandler.Json(HttpStatusCode.OK, RefreshResponse))), storage);

        var user = await service.GetCurrentUserAsync();
        var reloaded = await service.GetCurrentUserAsync();

        Assert.Equal("user@example.com", user!.Email);
        Assert.Equal("user@example.com", reloaded!.Email);
    }

    [Fact]
    public async Task Token_inside_skew_window_is_refreshed_early()
    {
        var storage = new InMemoryStorage();
        await StoreUserAsync(storage, DateTime.UtcNow.AddSeconds(30)); // valid, but within the default 1 min skew
        var handler = new FakeHandler(_ => Task.FromResult(FakeHandler.Json(HttpStatusCode.OK, RefreshResponse)));
        var service = CreateService(handler, storage);

        var user = await service.GetCurrentUserAsync();

        Assert.Equal(1, handler.Count);
        Assert.Equal("new-id", user!.IdToken);
    }

    [Fact]
    public async Task Token_outside_skew_window_is_not_refreshed()
    {
        var storage = new InMemoryStorage();
        await StoreUserAsync(storage, DateTime.UtcNow.AddMinutes(10));
        var handler = new FakeHandler(_ => Task.FromResult(FakeHandler.Json(HttpStatusCode.OK, RefreshResponse)));
        var service = CreateService(handler, storage);

        var user = await service.GetCurrentUserAsync();

        Assert.Equal(0, handler.Count);
        Assert.Equal("old-id", user!.IdToken);
    }

    [Fact]
    public async Task Zero_skew_only_refreshes_after_expiry()
    {
        var storage = new InMemoryStorage();
        await StoreUserAsync(storage, DateTime.UtcNow.AddSeconds(30));
        var handler = new FakeHandler(_ => Task.FromResult(FakeHandler.Json(HttpStatusCode.OK, RefreshResponse)));
        var service = CreateService(handler, storage, new FirebaseAuthOptions { TokenRefreshSkew = TimeSpan.Zero });

        var user = await service.GetCurrentUserAsync();

        Assert.Equal(0, handler.Count);
        Assert.Equal("old-id", user!.IdToken);
    }

    [Fact]
    public async Task Register_is_not_retried_on_server_error()
    {
        var handler = new FakeHandler(_ => Task.FromResult(FakeHandler.Json(HttpStatusCode.ServiceUnavailable, """{"error":{"message":"UNAVAILABLE"}}""")));
        var service = CreateService(handler, new InMemoryStorage());

        var user = await service.RegisterAsync("new@example.com", "secret123");

        Assert.Null(user);
        Assert.Equal(1, handler.Count);
        Assert.Single(handler.Paths, p => p.EndsWith("accounts:signUp"));
    }

    [Fact]
    public void AddFirebaseAuth_registers_a_singleton()
    {
        var services = new ServiceCollection();
        services.AddFirebaseAuth<InMemoryStorage>("test-key", new FirebaseAuthOptions { ThrowOnError = true });
        using var provider = services.BuildServiceProvider();

        var first = provider.GetRequiredService<IFirebaseAuthService>();
        var second = provider.GetRequiredService<IFirebaseAuthService>();

        Assert.IsType<FirebaseAuthService>(first);
        Assert.Same(first, second);
        Assert.Same(first, provider.GetRequiredService<FirebaseAuthService>());
        Assert.IsType<InMemoryStorage>(provider.GetRequiredService<ISecureStorage>());
    }

    [Fact]
    public void AddFirebaseAuth_without_storage_fails_with_clear_message()
    {
        var services = new ServiceCollection();
        services.AddFirebaseAuth("test-key");
        using var provider = services.BuildServiceProvider();

        var ex = Assert.Throws<InvalidOperationException>(() => provider.GetRequiredService<IFirebaseAuthService>());
        Assert.Contains(nameof(ISecureStorage), ex.Message);
    }

    [Fact]
    public void AddFirebaseAuth_rejects_empty_api_key()
    {
        Assert.ThrowsAny<ArgumentException>(() => new ServiceCollection().AddFirebaseAuth(" "));
    }
}

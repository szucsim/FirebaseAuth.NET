using FirebaseAuth.NET.Services;
using FirebaseAuth.NET.Storage;
using FirebaseAuth.NET.Tests.TestDoubles;
using Microsoft.Extensions.DependencyInjection;

namespace FirebaseAuth.NET.Tests;

public class DependencyInjectionTests
{
    [Fact]
    public void AddFirebaseAuth_with_storage_registers_a_singleton()
    {
        var services = new ServiceCollection();
        services.AddFirebaseAuth<InMemorySecureStorage>(AuthTestContext.ApiKey, new FirebaseAuthOptions { ThrowOnError = true });
        using var provider = services.BuildServiceProvider();

        var first = provider.GetRequiredService<IFirebaseAuthService>();

        Assert.IsType<FirebaseAuthService>(first);
        Assert.Same(first, provider.GetRequiredService<IFirebaseAuthService>());
        Assert.Same(first, provider.GetRequiredService<FirebaseAuthService>());
        Assert.IsType<InMemorySecureStorage>(provider.GetRequiredService<ISecureStorage>());
    }

    [Fact]
    public void AddFirebaseAuth_keeps_an_already_registered_storage()
    {
        var storage = new InMemorySecureStorage();
        var services = new ServiceCollection();
        services.AddSingleton<ISecureStorage>(storage);
        services.AddFirebaseAuth<InMemorySecureStorage>(AuthTestContext.ApiKey);
        using var provider = services.BuildServiceProvider();

        Assert.Same(storage, provider.GetRequiredService<ISecureStorage>());
        Assert.NotNull(provider.GetRequiredService<IFirebaseAuthService>());
    }

    [Fact]
    public void AddFirebaseAuth_without_storage_fails_with_clear_message()
    {
        var services = new ServiceCollection();
        services.AddFirebaseAuth(AuthTestContext.ApiKey);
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

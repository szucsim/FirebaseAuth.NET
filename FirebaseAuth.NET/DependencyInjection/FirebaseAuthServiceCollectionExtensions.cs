using FirebaseAuth.NET.Services;
using FirebaseAuth.NET.Storage;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>
/// Dependency injection helpers for registering <see cref="IFirebaseAuthService"/>.
/// </summary>
public static class FirebaseAuthServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="IFirebaseAuthService"/> (and <see cref="FirebaseAuthService"/>) as a singleton.
    /// An <see cref="ISecureStorage"/> implementation must be registered separately,
    /// or use <see cref="AddFirebaseAuth{TStorage}(IServiceCollection, string, FirebaseAuthOptions?)"/>.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="apiKey">The Firebase Web API key (Firebase Console, Project settings).</param>
    /// <param name="options">Optional service options. Defaults to <c>new FirebaseAuthOptions()</c>.</param>
    /// <returns>The same service collection, for chaining.</returns>
    /// <remarks>
    /// The service is a singleton so that token refreshes are serialized across the whole app.
    /// It owns an <see cref="HttpClient"/> whose pooled connections are recycled every few minutes,
    /// so DNS changes are picked up without needing IHttpClientFactory.
    /// If no logging is registered, a no-op logger is used.
    /// </remarks>
    public static IServiceCollection AddFirebaseAuth(this IServiceCollection services, string apiKey, FirebaseAuthOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentException.ThrowIfNullOrWhiteSpace(apiKey);

        var resolvedOptions = options ?? new FirebaseAuthOptions();

        services.TryAddSingleton(sp =>
        {
            var logger = sp.GetService<ILogger<FirebaseAuthService>>() ?? NullLogger<FirebaseAuthService>.Instance;
            var storage = sp.GetService<ISecureStorage>()
                ?? throw new InvalidOperationException(
                    $"No {nameof(ISecureStorage)} is registered. Register one before resolving {nameof(IFirebaseAuthService)}, " +
                    $"or call AddFirebaseAuth<TStorage>(apiKey).");
            var http = new HttpClient(new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(5) });
            return new FirebaseAuthService(http, logger, storage, apiKey, resolvedOptions);
        });
        services.TryAddSingleton<IFirebaseAuthService>(sp => sp.GetRequiredService<FirebaseAuthService>());

        return services;
    }

    /// <summary>
    /// Registers <typeparamref name="TStorage"/> as the singleton <see cref="ISecureStorage"/>
    /// (unless one is already registered) and <see cref="IFirebaseAuthService"/> as a singleton.
    /// </summary>
    /// <typeparam name="TStorage">The secure storage implementation, e.g. a MAUI SecureStorage adapter.</typeparam>
    /// <param name="services">The service collection.</param>
    /// <param name="apiKey">The Firebase Web API key (Firebase Console, Project settings).</param>
    /// <param name="options">Optional service options. Defaults to <c>new FirebaseAuthOptions()</c>.</param>
    /// <returns>The same service collection, for chaining.</returns>
    public static IServiceCollection AddFirebaseAuth<TStorage>(this IServiceCollection services, string apiKey, FirebaseAuthOptions? options = null)
        where TStorage : class, ISecureStorage
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton<ISecureStorage, TStorage>();
        return services.AddFirebaseAuth(apiKey, options);
    }
}

using System.Text.Json;
using FirebaseAuth.NET.Services;
using Microsoft.Extensions.Logging.Abstractions;

namespace FirebaseAuth.NET.Tests.TestDoubles;

public sealed class AuthTestContext
{
    public const string ApiKey = "test-api-key";
    public const string StoredUserKey = "firebase_user";

    public FakeHttpMessageHandler Handler { get; } = new();
    public InMemorySecureStorage Storage { get; } = new();
    public FirebaseAuthService Service { get; }

    public AuthTestContext(FirebaseAuthOptions? options = null)
    {
        Service = new FirebaseAuthService(
            new HttpClient(Handler),
            NullLogger<FirebaseAuthService>.Instance,
            Storage,
            ApiKey,
            options ?? new FirebaseAuthOptions());
    }

    public static AuthTestContext Throwing() => new(new FirebaseAuthOptions { ThrowOnError = true });

    public void StoreUser(FirebaseUser user) =>
        Storage.Values[StoredUserKey] = JsonSerializer.Serialize(user);

    public FirebaseUser? StoredUser =>
        Storage.Values.TryGetValue(StoredUserKey, out var json) ? JsonSerializer.Deserialize<FirebaseUser>(json) : null;

    public static string AuthResponseJson(string idToken = "id-token", string refreshToken = "refresh-token",
        string localId = "uid-1", string email = "user@example.com", string expiresIn = "3600") =>
        $$"""
        {
          "kind": "identitytoolkit#SignupNewUserResponse",
          "idToken": "{{idToken}}",
          "refreshToken": "{{refreshToken}}",
          "localId": "{{localId}}",
          "email": "{{email}}",
          "expiresIn": "{{expiresIn}}"
        }
        """;
}

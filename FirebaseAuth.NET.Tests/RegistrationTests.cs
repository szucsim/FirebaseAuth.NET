using System.Net;
using System.Text.Json;
using FirebaseAuth.NET.Services;
using FirebaseAuth.NET.Tests.TestDoubles;

namespace FirebaseAuth.NET.Tests;

public class RegistrationTests
{
    [Fact]
    public async Task Disabled_registration_returns_null_without_http_calls()
    {
        var ctx = new AuthTestContext(new FirebaseAuthOptions { AllowRegistration = false, ThrowOnError = true });

        var user = await ctx.Service.RegisterAsync("new@example.com", "secret123");

        Assert.Null(user);
        Assert.Empty(ctx.Handler.Requests);
        Assert.Null(ctx.StoredUser);
    }

    [Fact]
    public async Task Successful_registration_signs_up_stores_user_and_sends_verification_email()
    {
        var ctx = new AuthTestContext();
        ctx.Handler
            .RespondJson(HttpStatusCode.OK, AuthTestContext.AuthResponseJson(idToken: "new-id", email: "new@example.com"))
            .RespondJson(HttpStatusCode.OK, """{ "email": "new@example.com" }""");

        var user = await ctx.Service.RegisterAsync("new@example.com", "secret123");

        Assert.NotNull(user);
        Assert.Equal("new-id", user!.IdToken);
        Assert.Equal("new@example.com", user.Email);
        Assert.False(user.IsExpired);

        Assert.Equal(2, ctx.Handler.Requests.Count);

        var signUp = ctx.Handler.Requests[0];
        Assert.Equal("/v1/accounts:signUp", signUp.Path);
        Assert.Equal($"?key={AuthTestContext.ApiKey}", signUp.Uri.Query);
        using (var body = JsonDocument.Parse(signUp.Body))
        {
            Assert.Equal("new@example.com", body.RootElement.GetProperty("email").GetString());
            Assert.Equal("secret123", body.RootElement.GetProperty("password").GetString());
            Assert.True(body.RootElement.GetProperty("returnSecureToken").GetBoolean());
        }

        var verify = ctx.Handler.Requests[1];
        Assert.Equal("/v1/accounts:sendOobCode", verify.Path);
        using (var body = JsonDocument.Parse(verify.Body))
        {
            Assert.Equal("VERIFY_EMAIL", body.RootElement.GetProperty("requestType").GetString());
            Assert.Equal("new-id", body.RootElement.GetProperty("idToken").GetString());
        }

        Assert.Equal("new-id", ctx.StoredUser!.IdToken);
    }

    [Fact]
    public async Task Verification_email_failure_still_returns_registered_user_without_ThrowOnError()
    {
        var ctx = new AuthTestContext();
        ctx.Handler
            .RespondJson(HttpStatusCode.OK, AuthTestContext.AuthResponseJson())
            .RespondFirebaseError("TOO_MANY_ATTEMPTS_TRY_LATER");

        var user = await ctx.Service.RegisterAsync("user@example.com", "secret123");

        Assert.NotNull(user);
        Assert.NotNull(ctx.StoredUser);
    }

    [Theory]
    [InlineData("EMAIL_EXISTS", AuthErrorReason.EmailExists)]
    [InlineData("WEAK_PASSWORD : Password should be at least 6 characters", AuthErrorReason.WeakPassword)]
    [InlineData("INVALID_EMAIL", AuthErrorReason.InvalidEmailAddress)]
    [InlineData("OPERATION_NOT_ALLOWED", AuthErrorReason.OperationNotAllowed)]
    public async Task SignUp_error_throws_mapped_reason_and_sends_no_verification(string firebaseMessage, AuthErrorReason expected)
    {
        var ctx = AuthTestContext.Throwing();
        ctx.Handler.RespondFirebaseError(firebaseMessage);

        var ex = await Assert.ThrowsAsync<FirebaseAuthException>(() => ctx.Service.RegisterAsync("user@example.com", "pw"));

        Assert.Equal(expected, ex.Reason);
        Assert.StartsWith("Firebase registration failed", ex.Message);
        Assert.Single(ctx.Handler.Requests);
        Assert.Null(ctx.StoredUser);
    }

    [Fact]
    public async Task SignUp_error_returns_null_without_ThrowOnError()
    {
        var ctx = new AuthTestContext();
        ctx.Handler.RespondFirebaseError("EMAIL_EXISTS");

        Assert.Null(await ctx.Service.RegisterAsync("user@example.com", "pw"));
        Assert.Single(ctx.Handler.Requests);
    }

    [Fact]
    public async Task SignUp_is_not_retried_on_server_error()
    {
        var ctx = new AuthTestContext();
        ctx.Handler.RespondFirebaseError("UNAVAILABLE", HttpStatusCode.ServiceUnavailable);

        Assert.Null(await ctx.Service.RegisterAsync("user@example.com", "secret123"));
        var request = Assert.Single(ctx.Handler.Requests);
        Assert.Equal("/v1/accounts:signUp", request.Path);
    }
}

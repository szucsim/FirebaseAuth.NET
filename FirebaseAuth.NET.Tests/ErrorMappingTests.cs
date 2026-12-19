using System.Net;
using FirebaseAuth.NET.Services;
using FirebaseAuth.NET.Tests.TestDoubles;

namespace FirebaseAuth.NET.Tests;

public class ErrorMappingTests
{
    [Theory]
    [InlineData("EMAIL_EXISTS", AuthErrorReason.EmailExists)]
    [InlineData("INVALID_EMAIL", AuthErrorReason.InvalidEmailAddress)]
    [InlineData("WEAK_PASSWORD : Password should be at least 6 characters", AuthErrorReason.WeakPassword)]
    [InlineData("EMAIL_NOT_FOUND", AuthErrorReason.EmailNotFound)]
    [InlineData("INVALID_PASSWORD", AuthErrorReason.InvalidPassword)]
    [InlineData("INVALID_LOGIN_CREDENTIALS", AuthErrorReason.InvalidLoginCredentials)]
    [InlineData("INVALID_ARGUMENT: INVALID_LOGIN_CREDENTIALS", AuthErrorReason.InvalidLoginCredentials)]
    [InlineData("USER_DISABLED", AuthErrorReason.UserDisabled)]
    [InlineData("TOO_MANY_ATTEMPTS_TRY_LATER : Access to this account has been temporarily disabled", AuthErrorReason.TooManyAttempts)]
    [InlineData("INVALID_ID_TOKEN", AuthErrorReason.InvalidIdToken)]
    [InlineData("TOKEN_EXPIRED", AuthErrorReason.TokenExpired)]
    [InlineData("MISSING_PASSWORD", AuthErrorReason.MissingPassword)]
    [InlineData("OPERATION_NOT_ALLOWED", AuthErrorReason.OperationNotAllowed)]
    [InlineData("CREDENTIAL_TOO_OLD_LOGIN_AGAIN", AuthErrorReason.RequiresRecentLogin)]
    [InlineData("MISSING_REFRESH_TOKEN", AuthErrorReason.MissingRefreshToken)]
    [InlineData("INVALID_REFRESH_TOKEN", AuthErrorReason.InvalidRefreshToken)]
    [InlineData("SOMETHING_NEW_FROM_FIREBASE", AuthErrorReason.Unknown)]
    public async Task Login_maps_firebase_error_message_to_reason(string firebaseMessage, AuthErrorReason expected)
    {
        var ctx = AuthTestContext.Throwing();
        ctx.Handler.RespondFirebaseError(firebaseMessage);

        var ex = await Assert.ThrowsAsync<FirebaseAuthException>(() => ctx.Service.LoginAsync("user@example.com", "pw"));

        Assert.Equal(expected, ex.Reason);
        Assert.Equal(400, ex.StatusCode);
        Assert.Equal(firebaseMessage, ex.ErrorCode);
        Assert.Contains(firebaseMessage, ex.Message);
    }

    [Fact]
    public async Task Nested_errors_array_message_is_preferred_as_error_code()
    {
        var ctx = AuthTestContext.Throwing();
        ctx.Handler.RespondFirebaseError("INVALID_ARGUMENT", nestedMessage: "INVALID_LOGIN_CREDENTIALS");

        var ex = await Assert.ThrowsAsync<FirebaseAuthException>(() => ctx.Service.LoginAsync("user@example.com", "pw"));

        Assert.Equal(AuthErrorReason.InvalidLoginCredentials, ex.Reason);
        Assert.Equal("INVALID_LOGIN_CREDENTIALS", ex.ErrorCode);
    }

    [Fact]
    public async Task Status_field_is_used_when_message_is_missing()
    {
        var ctx = AuthTestContext.Throwing();
        ctx.Handler.RespondJson(HttpStatusCode.Forbidden, """{ "error": { "code": 403, "status": "PERMISSION_DENIED" } }""");

        var ex = await Assert.ThrowsAsync<FirebaseAuthException>(() => ctx.Service.LoginAsync("user@example.com", "pw"));

        Assert.Equal(AuthErrorReason.Unknown, ex.Reason);
        Assert.Equal("PERMISSION_DENIED", ex.ErrorCode);
        Assert.Equal(403, ex.StatusCode);
    }

    [Fact]
    public async Task Non_json_error_body_maps_to_unknown_with_status_code()
    {
        var ctx = AuthTestContext.Throwing();
        ctx.Handler.RespondRaw(HttpStatusCode.BadRequest, "<html>bad gateway-ish</html>");

        var ex = await Assert.ThrowsAsync<FirebaseAuthException>(() => ctx.Service.LoginAsync("user@example.com", "pw"));

        Assert.Equal(AuthErrorReason.Unknown, ex.Reason);
        Assert.Null(ex.ErrorCode);
        Assert.Equal(400, ex.StatusCode);
        Assert.Equal("Firebase login failed", ex.Message);
    }

    [Fact]
    public async Task Without_ThrowOnError_failures_return_null_and_do_not_store_user()
    {
        var ctx = new AuthTestContext();
        ctx.Handler.RespondFirebaseError("INVALID_LOGIN_CREDENTIALS");

        var user = await ctx.Service.LoginAsync("user@example.com", "pw");

        Assert.Null(user);
        Assert.Null(ctx.StoredUser);
    }

    [Fact]
    public async Task Client_errors_are_not_retried()
    {
        var ctx = AuthTestContext.Throwing();
        ctx.Handler.RespondFirebaseError("EMAIL_NOT_FOUND");

        await Assert.ThrowsAsync<FirebaseAuthException>(() => ctx.Service.LoginAsync("user@example.com", "pw"));

        Assert.Single(ctx.Handler.Requests);
    }

    [Fact]
    public async Task Network_failure_maps_to_NetworkError_after_retries()
    {
        // Polly retries HttpRequestException 3 times (1s + 2s + 4s backoff), so this test takes ~7s.
        var ctx = AuthTestContext.Throwing();
        for (var i = 0; i < 4; i++) ctx.Handler.Throw(new HttpRequestException("connection refused"));

        var ex = await Assert.ThrowsAsync<FirebaseAuthException>(() => ctx.Service.LoginAsync("user@example.com", "pw"));

        Assert.Equal(AuthErrorReason.NetworkError, ex.Reason);
        Assert.IsType<HttpRequestException>(ex.InnerException);
        Assert.Equal(4, ctx.Handler.Requests.Count);
    }
}

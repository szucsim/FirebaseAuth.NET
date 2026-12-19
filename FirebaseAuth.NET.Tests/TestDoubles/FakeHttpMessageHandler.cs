using System.Net;
using System.Text;

namespace FirebaseAuth.NET.Tests.TestDoubles;

/// <summary>
/// A request captured by <see cref="FakeHttpMessageHandler"/>, with its body read eagerly.
/// </summary>
public sealed record RecordedRequest(HttpMethod Method, Uri Uri, string Body, string? ContentType)
{
    /// <summary>Path of the request plus the Firebase action, e.g. "/v1/accounts:signUp".</summary>
    public string Path => Uri.AbsolutePath;
}

/// <summary>
/// HttpMessageHandler that answers requests from a FIFO queue of canned responses
/// and records every request it receives.
/// </summary>
public sealed class FakeHttpMessageHandler : HttpMessageHandler
{
    private readonly Queue<Func<HttpRequestMessage, HttpResponseMessage>> _responses = new();

    public List<RecordedRequest> Requests { get; } = new();

    public FakeHttpMessageHandler RespondJson(HttpStatusCode status, string json)
    {
        _responses.Enqueue(_ => new HttpResponseMessage(status)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        });
        return this;
    }

    public FakeHttpMessageHandler RespondRaw(HttpStatusCode status, string body)
    {
        _responses.Enqueue(_ => new HttpResponseMessage(status)
        {
            Content = new StringContent(body, Encoding.UTF8, "text/plain")
        });
        return this;
    }

    /// <summary>Queues a Firebase-style error payload: { "error": { "code", "message", "errors": [ { "message" } ] } }.</summary>
    public FakeHttpMessageHandler RespondFirebaseError(string message, HttpStatusCode status = HttpStatusCode.BadRequest, string? nestedMessage = null)
    {
        var nested = nestedMessage is null
            ? ""
            : $", \"errors\": [ {{ \"message\": \"{nestedMessage}\", \"domain\": \"global\", \"reason\": \"invalid\" }} ]";
        return RespondJson(status, $"{{ \"error\": {{ \"code\": {(int)status}, \"message\": \"{message}\"{nested} }} }}");
    }

    public FakeHttpMessageHandler Throw(Exception ex)
    {
        _responses.Enqueue(_ => throw ex);
        return this;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);
        Requests.Add(new RecordedRequest(request.Method, request.RequestUri!, body, request.Content?.Headers.ContentType?.MediaType));

        if (_responses.Count == 0)
        {
            throw new InvalidOperationException($"No canned response left for {request.Method} {request.RequestUri}");
        }

        return _responses.Dequeue()(request);
    }
}

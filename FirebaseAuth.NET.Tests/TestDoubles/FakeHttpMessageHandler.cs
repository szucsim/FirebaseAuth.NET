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
    private readonly Queue<Func<HttpRequestMessage, Task<HttpResponseMessage>>> _responses = new();
    private readonly object _sync = new();

    public List<RecordedRequest> Requests { get; } = new();

    public FakeHttpMessageHandler RespondJson(HttpStatusCode status, string json)
    {
        return RespondWith(_ => Task.FromResult(new HttpResponseMessage(status)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        }));
    }

    public FakeHttpMessageHandler RespondRaw(HttpStatusCode status, string body)
    {
        return RespondWith(_ => Task.FromResult(new HttpResponseMessage(status)
        {
            Content = new StringContent(body, Encoding.UTF8, "text/plain")
        }));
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
        return RespondWith(_ => throw ex);
    }

    /// <summary>Queues an asynchronous responder, e.g. one that waits on a gate to hold a request in flight.</summary>
    public FakeHttpMessageHandler RespondWith(Func<HttpRequestMessage, Task<HttpResponseMessage>> responder)
    {
        lock (_sync) _responses.Enqueue(responder);
        return this;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);
        Func<HttpRequestMessage, Task<HttpResponseMessage>> responder;
        lock (_sync)
        {
            Requests.Add(new RecordedRequest(request.Method, request.RequestUri!, body, request.Content?.Headers.ContentType?.MediaType));

            if (_responses.Count == 0)
            {
                throw new InvalidOperationException($"No canned response left for {request.Method} {request.RequestUri}");
            }

            responder = _responses.Dequeue();
        }

        return await responder(request);
    }
}

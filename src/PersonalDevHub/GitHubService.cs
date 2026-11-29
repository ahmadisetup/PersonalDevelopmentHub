using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;

namespace PersonalDevHub;

public sealed class GitHubService(HttpClient http, PdhDb db, SecretService secrets)
{
    private const int MaxApiResponseBytes = 1_500_000;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public async Task<bool> ValidateTokenForProjectsAsync(string token, IReadOnlyCollection<Project> projects, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(token) || token.Length > 500 || projects.Count == 0) return false;
        foreach (var project in projects)
        {
            if (!ProjectValidation.IsValidSlug(project.Owner) || !ProjectValidation.IsValidSlug(project.Repo)) return false;
            using var request = CreateRequest(HttpMethod.Get, RepositoryPath(project.Owner, project.Repo), token);
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            if (!response.IsSuccessStatusCode) return false;
            using var document = await ReadJsonAsync(response, cancellationToken);
            var root = document.RootElement;
            if (!root.TryGetProperty("full_name", out var name)
                || !string.Equals(name.GetString(), $"{project.Owner}/{project.Repo}", StringComparison.OrdinalIgnoreCase)) return false;
        }
        return true;
    }

    public async Task<object> ListFilesAsync(Grant grant, string path, string reference, CancellationToken cancellationToken = default)
    {
        var safePath = SafePath(path);
        var branch = SafeReference(reference, grant.DefaultBranch);
        var contents = ContentsPath(grant, safePath) + "?ref=" + Uri.EscapeDataString(branch);
        using var request = await BuildRequest(HttpMethod.Get, contents, cancellationToken);
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        EnsureSuccess(response);
        using var json = await ReadJsonAsync(response, cancellationToken);
        if (json.RootElement.ValueKind == JsonValueKind.Array)
            return json.RootElement.EnumerateArray().Select(x => new
            {
                name = x.GetProperty("name").GetString(),
                path = x.GetProperty("path").GetString(),
                type = x.GetProperty("type").GetString(),
                size = x.TryGetProperty("size", out var size) && size.TryGetInt32(out var parsedSize) ? parsedSize : 0
            }).ToArray();
        return new
        {
            name = json.RootElement.GetProperty("name").GetString(),
            path = json.RootElement.GetProperty("path").GetString(),
            type = json.RootElement.GetProperty("type").GetString()
        };
    }

    public async Task<object> ReadFileAsync(Grant grant, string path, string reference, CancellationToken cancellationToken = default)
    {
        var safePath = SafePath(path);
        if (safePath.Length == 0) throw new InvalidOperationException("A file path is required.");
        var branch = SafeReference(reference, grant.DefaultBranch);
        var contents = ContentsPath(grant, safePath) + "?ref=" + Uri.EscapeDataString(branch);
        using var request = await BuildRequest(HttpMethod.Get, contents, cancellationToken);
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        EnsureSuccess(response);
        using var json = await ReadJsonAsync(response, cancellationToken);
        var root = json.RootElement;
        if (!root.TryGetProperty("type", out var type) || type.GetString() != "file")
            throw new InvalidOperationException("Path is not a file.");
        if (!root.TryGetProperty("size", out var size) || !size.TryGetInt32(out var fileSize) || fileSize < 0 || fileSize > 1_000_000)
            throw new InvalidOperationException("File exceeds the 1 MB text-file limit.");
        if (!root.TryGetProperty("encoding", out var encoding) || encoding.GetString() != "base64"
            || !root.TryGetProperty("content", out var content))
            throw new InvalidOperationException("GitHub did not return an inline text file.");

        byte[] bytes;
        try { bytes = Convert.FromBase64String((content.GetString() ?? "").Replace("\n", "", StringComparison.Ordinal)); }
        catch (FormatException) { throw new InvalidOperationException("GitHub returned invalid file content."); }
        if (bytes.Length > 1_000_000) throw new InvalidOperationException("File exceeds the 1 MB text-file limit.");
        string text;
        try { text = StrictUtf8.GetString(bytes); }
        catch (DecoderFallbackException) { throw new InvalidOperationException("Binary files are not supported."); }
        return new { path = root.GetProperty("path").GetString(), content = text };
    }

    public static string SafePath(string? path)
    {
        path = (path ?? "").Trim('/');
        if (path.Length > 500 || path.Contains('\\') || path.Any(char.IsControl))
            throw new InvalidOperationException("Invalid repository path.");
        var segments = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Any(segment => segment is "." or ".."))
            throw new InvalidOperationException("Invalid repository path.");
        return string.Join("/", segments.Select(Uri.EscapeDataString));
    }

    private async Task<HttpRequestMessage> BuildRequest(HttpMethod method, string path, CancellationToken cancellationToken)
    {
        var record = await db.Secrets.AsNoTracking().FirstOrDefaultAsync(x => x.Name == "github_pat", cancellationToken);
        if (record == null) throw new InvalidOperationException("GitHub credential is not configured.");
        return CreateRequest(method, path, secrets.Decrypt(record.ValueEncrypted));
    }

    private static HttpRequestMessage CreateRequest(HttpMethod method, string path, string token)
    {
        var request = new HttpRequestMessage(method, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Accept.ParseAdd("application/vnd.github+json");
        request.Headers.Add("X-GitHub-Api-Version", "2022-11-28");
        return request;
    }

    private static string RepositoryPath(string owner, string repo)
        => $"repos/{Uri.EscapeDataString(owner)}/{Uri.EscapeDataString(repo)}";

    private static string ContentsPath(Grant grant, string path)
        => RepositoryPath(grant.Owner, grant.Repo) + "/contents" + (path.Length == 0 ? "" : "/" + path);

    private static string SafeReference(string reference, string defaultBranch)
    {
        var value = string.IsNullOrWhiteSpace(reference) ? defaultBranch : reference;
        if (!ProjectValidation.IsValidBranch(value)) throw new InvalidOperationException("Invalid Git reference.");
        return value;
    }

    private static void EnsureSuccess(HttpResponseMessage response)
    {
        if (!response.IsSuccessStatusCode)
            throw new InvalidOperationException($"GitHub API request failed with HTTP {(int)response.StatusCode}.");
    }

    private static async Task<JsonDocument> ReadJsonAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if (response.Content.Headers.ContentLength is > MaxApiResponseBytes)
            throw new InvalidOperationException("GitHub API response exceeded the size limit.");
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        using var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        while (true)
        {
            var read = await stream.ReadAsync(chunk, cancellationToken);
            if (read == 0) break;
            if (buffer.Length + read > MaxApiResponseBytes)
                throw new InvalidOperationException("GitHub API response exceeded the size limit.");
            buffer.Write(chunk, 0, read);
        }
        return JsonDocument.Parse(buffer.ToArray());
    }
}

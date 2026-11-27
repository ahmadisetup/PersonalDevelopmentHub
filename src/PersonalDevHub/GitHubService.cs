using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;

namespace PersonalDevHub;

public sealed class GitHubService(HttpClient http, PdhDb db, SecretService secrets)
{
    private async Task<HttpRequestMessage> BuildRequest(HttpMethod method, string path)
    {
        var record = await db.Secrets.FirstOrDefaultAsync(x => x.Name == "github_pat");
        if (record == null) throw new InvalidOperationException("GitHub token is not configured.");
        var req = new HttpRequestMessage(method, path);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", secrets.Decrypt(record.ValueEncrypted));
        req.Headers.Accept.ParseAdd("application/vnd.github+json");
        req.Headers.Add("X-GitHub-Api-Version", "2022-11-28");
        return req;
    }
    public async Task<object> ListFilesAsync(Grant g, string path, string reference)
    {
        path = SafePath(path);
        var branch = Uri.EscapeDataString(string.IsNullOrWhiteSpace(reference) ? g.DefaultBranch : reference);
        using var req = await BuildRequest(HttpMethod.Get, $"repos/{Uri.EscapeDataString(g.Owner)}/{Uri.EscapeDataString(g.Repo)}/contents/{path}?ref={branch}");
        using var response = await http.SendAsync(req);
        var body = await response.Content.ReadAsStringAsync();
        if (!response.IsSuccessStatusCode) throw new InvalidOperationException($"GitHub API returned {(int)response.StatusCode}: {body}");
        using var json = JsonDocument.Parse(body);
        if (json.RootElement.ValueKind == JsonValueKind.Array)
            return json.RootElement.EnumerateArray().Select(x => new {
                name = x.GetProperty("name").GetString(), path = x.GetProperty("path").GetString(),
                type = x.GetProperty("type").GetString(), size = x.TryGetProperty("size", out var z) ? z.GetInt32() : 0
            }).ToArray();
        return new { name = json.RootElement.GetProperty("name").GetString(), path = json.RootElement.GetProperty("path").GetString(), type = json.RootElement.GetProperty("type").GetString() };
    }
    public async Task<object> ReadFileAsync(Grant g, string path, string reference)
    {
        path = SafePath(path);
        var branch = Uri.EscapeDataString(string.IsNullOrWhiteSpace(reference) ? g.DefaultBranch : reference);
        using var req = await BuildRequest(HttpMethod.Get, $"repos/{Uri.EscapeDataString(g.Owner)}/{Uri.EscapeDataString(g.Repo)}/contents/{path}?ref={branch}");
        using var response = await http.SendAsync(req);
        var body = await response.Content.ReadAsStringAsync();
        if (!response.IsSuccessStatusCode) throw new InvalidOperationException($"GitHub API returned {(int)response.StatusCode}: {body}");
        using var json = JsonDocument.Parse(body);
        var root = json.RootElement;
        if (root.GetProperty("type").GetString() != "file") throw new InvalidOperationException("Path is not a file.");
        if (root.GetProperty("size").GetInt32() > 1_000_000) throw new InvalidOperationException("File exceeds 1 MB limit.");
        var bytes = Convert.FromBase64String((root.GetProperty("content").GetString() ?? "").Replace("\n", ""));
        return new { path = root.GetProperty("path").GetString(), content = System.Text.Encoding.UTF8.GetString(bytes) };
    }
    private static string SafePath(string path)
    {
        path = (path ?? "").Trim().Trim('/');
        if (path.Contains("..") || path.Contains('\\') || path.Length > 500) throw new InvalidOperationException("Invalid repository path.");
        return string.Join("/", path.Split('/', StringSplitOptions.RemoveEmptyEntries).Select(Uri.EscapeDataString));
    }
}

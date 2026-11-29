using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace PersonalDevHub.Tests;

public sealed class AdminIntegrationTests
{
    [Fact]
    public async Task Admin_forms_require_csrf_secure_cookies_and_encode_untrusted_content()
    {
        await using var app = await RunningApp.StartAsync();
        using var loginPage = await app.GetAsync("/");
        Assert.True(loginPage.StatusCode == HttpStatusCode.OK, await app.LogsAsync());
        Assert.Contains("ALPHA", await loginPage.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Equal("DENY", loginPage.Headers.GetValues("X-Frame-Options").Single());
        Assert.Contains("default-src 'none'", loginPage.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        using var deniedHost = await app.GetAsync("/health", "attacker.example");
        Assert.Equal(HttpStatusCode.BadRequest, deniedHost.StatusCode);
        using var deniedPlainHttpOrigin = await app.PostMcpAsync("{}", "arbitrary", "http://127.0.0.1");
        Assert.Equal(HttpStatusCode.Forbidden, deniedPlainHttpOrigin.StatusCode);

        var token = ExtractCsrf(await loginPage.Content.ReadAsStringAsync());
        using var csrfRejected = await app.PostFormAsync("/login", new Dictionary<string, string> { ["password"] = app.Password }, null);
        Assert.Equal(HttpStatusCode.BadRequest, csrfRejected.StatusCode);

        using var signedIn = await app.PostFormAsync("/login", new Dictionary<string, string> { ["password"] = app.Password }, token);
        Assert.Equal(HttpStatusCode.Redirect, signedIn.StatusCode);
        var adminCookie = signedIn.Headers.GetValues("Set-Cookie").Single(value => value.StartsWith("pdh_admin=", StringComparison.Ordinal));
        Assert.Contains("HttpOnly", adminCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Secure", adminCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("SameSite=Strict", adminCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Path=/", adminCookie, StringComparison.OrdinalIgnoreCase);

        using var dashboardResponse = await app.GetAsync("/admin");
        Assert.True(dashboardResponse.StatusCode == HttpStatusCode.OK, await app.LogsAsync());
        var dashboard = await dashboardResponse.Content.ReadAsStringAsync();
        Assert.True(Regex.Matches(dashboard, "name='__RequestVerificationToken'").Count >= 6);
        var dashboardToken = ExtractCsrf(dashboard);
        var project = new Dictionary<string, string>
        {
            ["name"] = "<script>alert(1)</script>",
            ["owner"] = "octocat",
            ["repo"] = "Hello-World",
            ["branch"] = "main"
        };
        using var protectedWrite = await app.PostFormAsync("/admin/projects", project, null);
        Assert.Equal(HttpStatusCode.BadRequest, protectedWrite.StatusCode);

        using var added = await app.PostFormAsync("/admin/projects", project, dashboardToken);
        Assert.Equal(HttpStatusCode.Redirect, added.StatusCode);
        using var refreshedResponse = await app.GetAsync("/admin");
        var refreshed = await refreshedResponse.Content.ReadAsStringAsync();
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", refreshed, StringComparison.Ordinal);
        Assert.DoesNotContain("<script>alert(1)</script>", refreshed, StringComparison.Ordinal);

        var createToken = ExtractCsrf(refreshed);
        using var createdToken = await app.PostFormAsync("/admin/sessions", new Dictionary<string, string>
        {
            ["projectId"] = "1", ["minutes"] = "60", ["label"] = "integration test"
        }, createToken);
        Assert.Equal(HttpStatusCode.OK, createdToken.StatusCode);
        var tokenPage = await createdToken.Content.ReadAsStringAsync();
        var accessToken = ExtractValue(tokenPage, "class=\"token\">\\s*([^<\\s]+)");

        using var missingBearer = await app.PostMcpAsync("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}", null);
        Assert.Equal(HttpStatusCode.Unauthorized, missingBearer.StatusCode);
        Assert.Equal("Bearer", missingBearer.Headers.WwwAuthenticate.Single().Scheme);
        using var tools = await app.PostMcpAsync("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}", accessToken);
        Assert.Equal(HttpStatusCode.OK, tools.StatusCode);
        var toolsJson = await tools.Content.ReadAsStringAsync();
        Assert.Contains("list_projects", toolsJson, StringComparison.Ordinal);
        Assert.Contains("readOnlyHint", toolsJson, StringComparison.Ordinal);
        using var deniedOrigin = await app.PostMcpAsync("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}", accessToken, "https://attacker.example");
        Assert.Equal(HttpStatusCode.Forbidden, deniedOrigin.StatusCode);
        using var projectResult = await app.PostMcpAsync("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"list_projects\",\"arguments\":{}}}", accessToken);
        Assert.Contains("Hello-World", await projectResult.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        using var revoked = await app.PostFormAsync("/admin/revoke-all", new Dictionary<string, string>(), createToken);
        Assert.Equal(HttpStatusCode.Redirect, revoked.StatusCode);
        using var invalidated = await app.PostMcpAsync("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\"}", accessToken);
        Assert.Equal(HttpStatusCode.Unauthorized, invalidated.StatusCode);

        using var loggedOut = await app.PostFormAsync("/logout", new Dictionary<string, string>(), ExtractCsrf(refreshed));
        Assert.Equal(HttpStatusCode.Redirect, loggedOut.StatusCode);
        using var denied = await app.GetAsync("/admin");
        Assert.Equal(HttpStatusCode.Redirect, denied.StatusCode);
    }

    [Fact]
    public async Task Login_lockout_is_applied_after_five_failures_and_survives_restart()
    {
        await using var app = await RunningApp.StartAsync();
        using var page = await app.GetAsync("/");
        var token = ExtractCsrf(await page.Content.ReadAsStringAsync());

        for (var attempt = 1; attempt <= 5; attempt++)
        {
            using var response = await app.PostFormAsync("/login", new Dictionary<string, string> { ["password"] = "wrong password" }, token);
            Assert.Equal(attempt < 5 ? HttpStatusCode.Unauthorized : HttpStatusCode.TooManyRequests, response.StatusCode);
        }

        await app.RestartAsync();
        using var newPage = await app.GetAsync("/");
        Assert.True(newPage.StatusCode == HttpStatusCode.OK, await app.LogsAsync());
        token = ExtractCsrf(await newPage.Content.ReadAsStringAsync());
        using var locked = await app.PostFormAsync("/login", new Dictionary<string, string> { ["password"] = app.Password }, token);
        Assert.Equal(HttpStatusCode.TooManyRequests, locked.StatusCode);
        Assert.True(int.Parse(locked.Headers.GetValues("Retry-After").Single()) > 0);
    }

    private static string ExtractCsrf(string html)
    {
        var value = ExtractValue(html, "name='__RequestVerificationToken' value='([^']+)'");
        return WebUtility.HtmlDecode(value);
    }

    private static string ExtractValue(string html, string pattern)
    {
        var match = Regex.Match(html, pattern, RegexOptions.CultureInvariant);
        Assert.True(match.Success, $"Expected test value matching '{pattern}'.");
        return match.Groups[1].Value;
    }

    private sealed class RunningApp : IAsyncDisposable
    {
        private readonly bool _ownsDataDirectory;
        private readonly Dictionary<string, string> _cookies = new(StringComparer.Ordinal);
        private readonly StringBuilder _logs = new();
        private Process? _process;
        private HttpClient? _client;
        private readonly string _root;

        private RunningApp(string root, string dataDirectory, string password, bool ownsDataDirectory)
        {
            _root = root;
            DataDirectory = dataDirectory;
            Password = password;
            _ownsDataDirectory = ownsDataDirectory;
        }

        public string DataDirectory { get; }
        public string Password { get; }
        public HttpClient Client => _client ?? throw new InvalidOperationException("Test app is not running.");
        public Task<string> LogsAsync() { lock (_logs) return Task.FromResult(_logs.ToString()); }

        public static async Task<RunningApp> StartAsync()
        {
            var root = FindRepositoryRoot();
            var dataDirectory = Path.Combine(Path.GetTempPath(), "pdh-tests-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dataDirectory);
            var app = new RunningApp(root, dataDirectory, "integration-test-password-long-enough", true);
            try { await app.StartProcessAsync(); return app; }
            catch { await app.DisposeAsync(); throw; }
        }

        public async Task<HttpResponseMessage> GetAsync(string path, string? host = null)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, path);
            if (host != null) request.Headers.Host = host;
            AddCookieHeader(request);
            request.Headers.TryAddWithoutValidation("X-Forwarded-Proto", "https");
            try
            {
                var response = await Client.SendAsync(request);
                CaptureCookies(response);
                return response;
            }
            catch (Exception exception)
            {
                lock (_logs) throw new HttpRequestException($"GET {path} failed; process exited={_process?.HasExited}; logs: {_logs}", exception);
            }
        }

        public async Task<HttpResponseMessage> PostFormAsync(string path, IDictionary<string, string> values, string? csrfToken)
        {
            var form = new Dictionary<string, string>(values, StringComparer.Ordinal);
            if (csrfToken != null) form["__RequestVerificationToken"] = csrfToken;
            using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = new FormUrlEncodedContent(form) };
            AddCookieHeader(request);
            request.Headers.TryAddWithoutValidation("X-Forwarded-Proto", "https");
            var response = await Client.SendAsync(request);
            CaptureCookies(response);
            return response;
        }

        public async Task<HttpResponseMessage> PostMcpAsync(string body, string? token, string? origin = null)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "/mcp")
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            };
            request.Headers.TryAddWithoutValidation("X-Forwarded-Proto", "https");
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            if (token != null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            if (origin != null) request.Headers.TryAddWithoutValidation("Origin", origin);
            return await Client.SendAsync(request);
        }

        public async Task RestartAsync()
        {
            await StopProcessAsync();
            await StartProcessAsync();
        }

        private async Task StartProcessAsync()
        {
            var assembly = new[] { "Debug", "Release" }
                .Select(configuration => Path.Combine(_root, "src", "PersonalDevHub", "bin", configuration, "net10.0", "PersonalDevHub.dll"))
                .FirstOrDefault(File.Exists);
            Assert.NotNull(assembly);

            var port = GetFreePort();
            var start = new ProcessStartInfo("dotnet")
            {
                WorkingDirectory = _root,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            start.ArgumentList.Add(assembly!);
            start.Environment["PDH_DATA_DIR"] = DataDirectory;
            start.Environment["PDH_ADMIN_PASSWORD"] = Password;
            start.Environment["ASPNETCORE_ENVIRONMENT"] = "Production";
            start.Environment["PDH_TRUSTED_PROXIES"] = "127.0.0.1";
            start.Environment["ASPNETCORE_URLS"] = $"http://127.0.0.1:{port}";
            start.Environment["Logging__LogLevel__Default"] = "Warning";
            _process = Process.Start(start) ?? throw new InvalidOperationException("Unable to start test server.");
            _process.OutputDataReceived += (_, eventArgs) => { if (eventArgs.Data != null) lock (_logs) _logs.AppendLine(eventArgs.Data); };
            _process.ErrorDataReceived += (_, eventArgs) => { if (eventArgs.Data != null) lock (_logs) _logs.AppendLine(eventArgs.Data); };
            _process.BeginOutputReadLine();
            _process.BeginErrorReadLine();
            _client?.Dispose();
            _client = new HttpClient(new HttpClientHandler
            {
                AllowAutoRedirect = false,
                UseCookies = false
            })
            {
                BaseAddress = new Uri($"http://127.0.0.1:{port}"),
                Timeout = TimeSpan.FromSeconds(5)
            };

            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            while (!timeout.IsCancellationRequested)
            {
                if (_process.HasExited)
                {
                    lock (_logs) throw new InvalidOperationException("Test server exited before readiness: " + _logs);
                }
                try
                {
                    using var request = new HttpRequestMessage(HttpMethod.Get, "/health");
                    request.Headers.TryAddWithoutValidation("X-Forwarded-Proto", "https");
                    using var response = await _client.SendAsync(request, timeout.Token);
                    if (response.StatusCode == HttpStatusCode.OK) return;
                }
                catch (HttpRequestException) { }
                catch (TaskCanceledException) { if (timeout.IsCancellationRequested) break; }
                await Task.Delay(100);
            }
            lock (_logs) throw new TimeoutException("Test server failed to start: " + _logs);
        }

        private void AddCookieHeader(HttpRequestMessage request)
        {
            if (_cookies.Count > 0) request.Headers.TryAddWithoutValidation("Cookie", string.Join("; ", _cookies.Select(cookie => $"{cookie.Key}={cookie.Value}")));
        }

        private void CaptureCookies(HttpResponseMessage response)
        {
            if (!response.Headers.TryGetValues("Set-Cookie", out var values)) return;
            foreach (var value in values)
            {
                var pair = value.Split(';', 2)[0].Split('=', 2);
                if (pair.Length != 2) continue;
                if (pair[1].Length == 0) _cookies.Remove(pair[0]);
                else _cookies[pair[0]] = pair[1];
            }
        }

        private static int GetFreePort()
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            return ((IPEndPoint)listener.LocalEndpoint).Port;
        }

        private static string FindRepositoryRoot()
        {
            for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory != null; directory = directory.Parent)
                if (File.Exists(Path.Combine(directory.FullName, "src", "PersonalDevHub", "PersonalDevHub.csproj"))) return directory.FullName;
            throw new DirectoryNotFoundException("Could not find the PersonalDevHub repository root.");
        }

        private async Task StopProcessAsync()
        {
            if (_process is { HasExited: false })
            {
                _process.Kill(entireProcessTree: true);
                await _process.WaitForExitAsync();
            }
            _process?.Dispose();
            _process = null;
        }

        public async ValueTask DisposeAsync()
        {
            await StopProcessAsync();
            _client?.Dispose();
            if (_ownsDataDirectory && Directory.Exists(DataDirectory))
            {
                try { Directory.Delete(DataDirectory, recursive: true); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }
}

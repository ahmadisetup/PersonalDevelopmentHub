using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.EntityFrameworkCore;
using PersonalDevHub;

var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.Logging.AddConsole();
var dataDir = Environment.GetEnvironmentVariable("PDH_DATA_DIR") ?? Path.Combine(builder.Environment.ContentRootPath, "data");
var keysDir = Path.Combine(dataDir, "keys");
var allowedHosts = (Environment.GetEnvironmentVariable("PDH_ALLOWED_HOSTS") ?? builder.Configuration["AllowedHosts"] ?? "localhost;127.0.0.1;[::1]")
    .Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
    .Select(host => host.Trim('[', ']').TrimEnd('.'))
    .Where(host => host.Length > 0)
    .ToHashSet(StringComparer.OrdinalIgnoreCase);
if (allowedHosts.Count == 0 || allowedHosts.Contains("*") || allowedHosts.Any(host => Uri.CheckHostName(host) == UriHostNameType.Unknown))
    throw new InvalidOperationException("Configure PDH_ALLOWED_HOSTS with exact host names; wildcard hosts are not allowed.");
Directory.CreateDirectory(dataDir);
Directory.CreateDirectory(keysDir);

builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = 1_048_576);
builder.Services.Configure<Microsoft.AspNetCore.Http.Features.FormOptions>(options =>
{
    options.ValueLengthLimit = 64 * 1024;
    options.ValueCountLimit = 64;
    options.MultipartBodyLengthLimit = 1_048_576;
});
builder.Services.AddDbContext<PdhDb>(options => options.UseSqlite($"Data Source={Path.Combine(dataDir, "pdh.db")};Cache=Shared"));
builder.Services.AddDataProtection().PersistKeysToFileSystem(new DirectoryInfo(keysDir));
var trustedProxyAddresses = (Environment.GetEnvironmentVariable("PDH_TRUSTED_PROXIES") ?? "")
    .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
    .Select(value => IPAddress.TryParse(value, out var address) ? address : throw new InvalidOperationException("PDH_TRUSTED_PROXIES must contain comma-separated IP addresses."))
    .Distinct()
    .ToArray();
builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    options.ForwardLimit = 1;
    options.KnownIPNetworks.Clear();
    options.KnownProxies.Clear();
    foreach (var address in trustedProxyAddresses) options.KnownProxies.Add(address);
});
builder.Services.AddAntiforgery(options =>
{
    options.FormFieldName = "__RequestVerificationToken";
    options.Cookie.Name = "pdh_csrf";
    options.Cookie.Path = "/";
    options.Cookie.HttpOnly = true;
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.Cookie.SecurePolicy = builder.Environment.IsDevelopment() ? CookieSecurePolicy.SameAsRequest : CookieSecurePolicy.Always;
});
builder.Services.AddSingleton<SecretService>();
builder.Services.AddScoped<AccessService>();
builder.Services.AddScoped<LoginProtectionService>();
builder.Services.AddHttpClient<GitHubService>(client =>
{
    client.BaseAddress = new Uri("https://api.github.com/");
    client.DefaultRequestHeaders.UserAgent.ParseAdd("PersonalDevelopmentHub/0.2");
    client.Timeout = TimeSpan.FromSeconds(15);
});

var app = builder.Build();
var cookieSecure = app.Environment.IsDevelopment() ? CookieSecurePolicy.SameAsRequest : CookieSecurePolicy.Always;

app.UseForwardedHeaders();
app.Use(async (context, next) =>
{
    var host = context.Request.Host.Host.Trim('[', ']').TrimEnd('.');
    if (!allowedHosts.Contains(host))
    {
        context.Response.StatusCode = StatusCodes.Status400BadRequest;
        await context.Response.WriteAsync("Host is not allowed.");
        return;
    }
    if (!app.Environment.IsDevelopment() && !context.Request.IsHttps)
    {
        context.Response.StatusCode = StatusCodes.Status400BadRequest;
        await context.Response.WriteAsync("HTTPS is required.");
        return;
    }
    await next();
});
if (!app.Environment.IsDevelopment()) app.UseHsts();
app.Use(async (context, next) =>
{
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["X-Frame-Options"] = "DENY";
    context.Response.Headers["Referrer-Policy"] = "no-referrer";
    context.Response.Headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
    context.Response.Headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
    context.Response.Headers["Cache-Control"] = "no-store";
    await next();
});

app.Use(async (context, next) =>
{
    var path = context.Request.Path;
    var protectedForm = path == "/login" || path == "/logout" || path.StartsWithSegments("/admin");
    var unsafeMethod = !HttpMethods.IsGet(context.Request.Method)
        && !HttpMethods.IsHead(context.Request.Method)
        && !HttpMethods.IsOptions(context.Request.Method)
        && !HttpMethods.IsTrace(context.Request.Method);
    if (protectedForm && unsafeMethod)
    {
        try { await context.RequestServices.GetRequiredService<IAntiforgery>().ValidateRequestAsync(context); }
        catch (AntiforgeryValidationException)
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            await context.Response.WriteAsync("Invalid or missing anti-forgery token.");
            return;
        }
    }
    await next();
});

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<PdhDb>();
    await db.Database.EnsureCreatedAsync();
    await db.Database.ExecuteSqlRawAsync("""
        CREATE TABLE IF NOT EXISTS LoginAttempts (
            ClientKey TEXT NOT NULL PRIMARY KEY,
            FailureCount INTEGER NOT NULL,
            WindowStartedUnix INTEGER NOT NULL,
            LockedUntilUnix INTEGER NULL
        );
        """);
    await Bootstrap.EnsureAdminAsync(db);
}

app.MapGet("/health", () => Results.Json(new { status = "ok", service = "Personal Development Hub" }));
app.MapGet("/", (HttpContext context, IAntiforgery antiforgery) =>
{
    var token = antiforgery.GetAndStoreTokens(context).RequestToken!;
    return Results.Content(Ui.Login(token), "text/html; charset=utf-8");
});

app.MapPost("/login", async (HttpContext context, PdhDb db, SecretService secret, LoginProtectionService protection, IAntiforgery antiforgery) =>
{
    var token = antiforgery.GetAndStoreTokens(context).RequestToken!;
    var address = context.Connection.RemoteIpAddress;
    if (await protection.GetLockoutAsync(address) is { } until)
    {
        context.Response.Headers["Retry-After"] = Math.Max(1, (int)(until - DateTimeOffset.UtcNow).TotalSeconds).ToString();
        return Results.Content(Ui.Login(token, "Too many failed attempts. Try again after the lockout period."), "text/html; charset=utf-8", statusCode: StatusCodes.Status429TooManyRequests);
    }

    var form = await context.Request.ReadFormAsync();
    var suppliedPassword = form["password"].ToString();
    var admin = await db.Admins.AsNoTracking().FirstOrDefaultAsync();
    if (admin == null || !SecretService.VerifyPassword(suppliedPassword, admin.PasswordHash))
    {
        await protection.RecordFailureAsync(address);
        var locked = await protection.GetLockoutAsync(address) != null;
        var status = locked ? StatusCodes.Status429TooManyRequests : StatusCodes.Status401Unauthorized;
        if (locked) context.Response.Headers["Retry-After"] = "900";
        return Results.Content(Ui.Login(token, locked ? "Too many failed attempts. Try again after the lockout period." : "Invalid credentials."), "text/html; charset=utf-8", statusCode: status);
    }

    await protection.ClearAsync(address);
    var raw = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    db.AdminSessions.Add(new AdminSession { TokenHash = secret.Hash(raw), ExpiresAt = DateTimeOffset.UtcNow.AddHours(8) });
    await db.SaveChangesAsync();
    context.Response.Cookies.Append("pdh_admin", raw, new CookieOptions
    {
        HttpOnly = true,
        Secure = cookieSecure == CookieSecurePolicy.Always || context.Request.IsHttps,
        SameSite = SameSiteMode.Strict,
        Path = "/",
        MaxAge = TimeSpan.FromHours(8)
    });
    return Results.Redirect("/admin");
});

app.MapPost("/logout", async (HttpContext context, PdhDb db, SecretService secret) =>
{
    var raw = context.Request.Cookies["pdh_admin"];
    if (!string.IsNullOrWhiteSpace(raw))
    {
        var hash = secret.Hash(raw);
        var session = await db.AdminSessions.FirstOrDefaultAsync(x => x.TokenHash == hash);
        if (session != null) { session.RevokedAt = DateTimeOffset.UtcNow; await db.SaveChangesAsync(); }
    }
    context.Response.Cookies.Delete("pdh_admin", new CookieOptions
    {
        HttpOnly = true,
        Secure = cookieSecure == CookieSecurePolicy.Always || context.Request.IsHttps,
        SameSite = SameSiteMode.Strict,
        Path = "/"
    });
    return Results.Redirect("/");
});

app.MapGet("/admin", async (HttpContext context, PdhDb db, SecretService secret, IAntiforgery antiforgery) =>
{
    if (!await AdminAuth.Valid(context, db, secret)) return Results.Redirect("/");
    var token = antiforgery.GetAndStoreTokens(context).RequestToken!;
    return Results.Content(Ui.Dashboard(
        await db.Projects.OrderBy(x => x.Name).ToListAsync(),
        await db.AiSessions.FromSqlRaw("SELECT * FROM AiSessions ORDER BY CreatedAt DESC LIMIT 100").AsNoTracking().ToListAsync(),
        await db.Handoffs.FromSqlRaw("SELECT * FROM Handoffs ORDER BY CreatedAt DESC LIMIT 20").AsNoTracking().ToListAsync(), token), "text/html; charset=utf-8");
});

app.MapPost("/admin/projects", async (HttpContext context, PdhDb db, SecretService secret) =>
{
    if (!await AdminAuth.Valid(context, db, secret)) return Results.Unauthorized();
    var form = await context.Request.ReadFormAsync();
    var name = form["name"].ToString().Trim();
    var owner = form["owner"].ToString().Trim();
    var repo = form["repo"].ToString().Trim();
    var branch = string.IsNullOrWhiteSpace(form["branch"]) ? "main" : form["branch"].ToString().Trim();
    if (name.Length is < 1 or > 80 || !ProjectValidation.IsValidSlug(owner) || !ProjectValidation.IsValidSlug(repo)
        || !ProjectValidation.IsValidBranch(branch)) return Results.BadRequest("Invalid project fields.");
    db.Projects.Add(new Project { Name = name, Owner = owner, Repo = repo, DefaultBranch = branch });
    await db.SaveChangesAsync();
    return Results.Redirect("/admin");
});

app.MapPost("/admin/github-token", async (HttpContext context, PdhDb db, SecretService secret, GitHubService github) =>
{
    if (!await AdminAuth.Valid(context, db, secret)) return Results.Unauthorized();
    var form = await context.Request.ReadFormAsync();
    var token = form["token"].ToString().Trim();
    if (token.Length is < 20 or > 500) return Results.BadRequest("GitHub token length is invalid.");
    var projects = await db.Projects.AsNoTracking().ToListAsync();
    if (projects.Count == 0) return Results.BadRequest("Add at least one project before saving a GitHub token.");
    if (!await github.ValidateTokenForProjectsAsync(token, projects, context.RequestAborted))
        return Results.BadRequest("GitHub could not read every configured repository. Check the token and its read-only repository permissions.");

    var row = await db.Secrets.FirstOrDefaultAsync(x => x.Name == "github_pat");
    if (row == null) { row = new SecretRecord { Name = "github_pat" }; db.Secrets.Add(row); }
    row.ValueEncrypted = secret.Encrypt(token);
    await db.SaveChangesAsync();
    return Results.Redirect("/admin");
});

app.MapPost("/admin/sessions", async (HttpContext context, PdhDb db, SecretService secret) =>
{
    if (!await AdminAuth.Valid(context, db, secret)) return Results.Unauthorized();
    var form = await context.Request.ReadFormAsync();
    if (!int.TryParse(form["projectId"], out var projectId)) return Results.BadRequest("Invalid project.");
    var project = await db.Projects.FindAsync(projectId);
    if (project == null) return Results.NotFound();
    var minutes = int.TryParse(form["minutes"], out var parsed) ? Math.Clamp(parsed, 5, 1440) : 60;
    var label = form["label"].ToString().Trim();
    if (label.Length > 80) return Results.BadRequest("Session label is too long.");
    var raw = "pdh_" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(36)).Replace("+", "-").Replace("/", "_").TrimEnd('=');
    db.AiSessions.Add(new AiSession
    {
        Name = string.IsNullOrWhiteSpace(label) ? "AI session" : label,
        ProjectId = projectId,
        TokenHash = secret.Hash(raw),
        CreatedAt = DateTimeOffset.UtcNow,
        ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(minutes),
        CanRead = true
    });
    db.AuditEvents.Add(new AuditEvent { Event = "session.created", Detail = $"Project={project.Name}; minutes={minutes}" });
    await db.SaveChangesAsync();
    return Results.Content(Ui.TokenCreated(raw), "text/html; charset=utf-8");
});

app.MapPost("/admin/sessions/{id:int}/revoke", async (int id, HttpContext context, PdhDb db, SecretService secret) =>
{
    if (!await AdminAuth.Valid(context, db, secret)) return Results.Unauthorized();
    var session = await db.AiSessions.FindAsync(id);
    if (session != null)
    {
        session.RevokedAt = DateTimeOffset.UtcNow;
        db.AuditEvents.Add(new AuditEvent { Event = "session.revoked", Detail = $"SessionId={id}" });
        await db.SaveChangesAsync();
    }
    return Results.Redirect("/admin");
});

app.MapPost("/admin/revoke-all", async (HttpContext context, PdhDb db, SecretService secret) =>
{
    if (!await AdminAuth.Valid(context, db, secret)) return Results.Unauthorized();
    var active = await db.AiSessions.Where(x => x.RevokedAt == null).ToListAsync();
    foreach (var session in active) session.RevokedAt = DateTimeOffset.UtcNow;
    db.AuditEvents.Add(new AuditEvent { Event = "sessions.revoke_all", Detail = $"Count={active.Count}" });
    await db.SaveChangesAsync();
    return Results.Redirect("/admin");
});

app.MapPost("/admin/handoffs", async (HttpContext context, PdhDb db, SecretService secret) =>
{
    if (!await AdminAuth.Valid(context, db, secret)) return Results.Unauthorized();
    var form = await context.Request.ReadFormAsync();
    if (!int.TryParse(form["projectId"], out var projectId)) return Results.BadRequest("Invalid project.");
    if (await db.Projects.FindAsync(projectId) == null) return Results.NotFound();
    var title = form["title"].ToString().Trim();
    var body = form["body"].ToString();
    if (title.Length is < 1 or > 120 || body.Length is < 1 or > 20_000) return Results.BadRequest("Invalid handoff fields.");
    db.Handoffs.Add(new Handoff { ProjectId = projectId, Title = title, Body = body, CreatedAt = DateTimeOffset.UtcNow });
    await db.SaveChangesAsync();
    return Results.Redirect("/admin");
});

// This endpoint uses the MVP's expiring opaque bearer token. OAuth is not implemented.
app.MapPost("/mcp", async (HttpContext context, AccessService access, GitHubService github, PdhDb db) =>
{
    if (!OriginIsAllowed(context.Request)) return Results.StatusCode(StatusCodes.Status403Forbidden);
    if (!context.Request.HasJsonContentType()) return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);
    var authorization = context.Request.Headers.Authorization.ToString();
    if (!authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        return UnauthorizedMcp(context, "Authorization required.");
    var token = authorization[7..].Trim();
    if (token.Length is < 1 or > 300) return UnauthorizedMcp(context, "Invalid bearer token.");
    var grant = await access.ValidateAsync(token);
    if (grant == null) return UnauthorizedMcp(context, "Invalid or expired bearer token.");

    JsonDocument document;
    try { document = await JsonDocument.ParseAsync(context.Request.Body, cancellationToken: context.RequestAborted); }
    catch (JsonException) { return Results.BadRequest(new { error = "Malformed JSON." }); }
    using (document)
    {
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("jsonrpc", out var version)
            || version.ValueKind != JsonValueKind.String || version.GetString() != "2.0"
            || !root.TryGetProperty("method", out var methodValue)
            || methodValue.ValueKind != JsonValueKind.String)
            return Results.BadRequest(new { jsonrpc = "2.0", id = (object?)null, error = new { code = -32600, message = "Invalid JSON-RPC request." } });

        var method = methodValue.GetString()!;
        var hasId = root.TryGetProperty("id", out var idElement);
        if (hasId && idElement.ValueKind is not (JsonValueKind.String or JsonValueKind.Number))
            return Results.BadRequest(new { jsonrpc = "2.0", id = (object?)null, error = new { code = -32600, message = "Invalid request ID." } });
        var id = hasId ? idElement.Clone() : (JsonElement?)null;
        if (!hasId)
        {
            // The initialization notification is accepted for compatibility with the advertised 2025-03-26 transport.
            if (method == "notifications/initialized") return Results.StatusCode(StatusCodes.Status202Accepted);
            return Results.StatusCode(StatusCodes.Status202Accepted);
        }

        object? result = method switch
        {
            "initialize" => new { protocolVersion = "2025-03-26", capabilities = new { tools = new { listChanged = false } }, serverInfo = new { name = "personal-development-hub", version = "0.2.0" } },
            "ping" => new { },
            "tools/list" => new { tools = McpTools.Definitions },
            _ => null
        };

        if (method == "tools/call")
        {
            if (!root.TryGetProperty("params", out var parameters) || parameters.ValueKind != JsonValueKind.Object
                || !parameters.TryGetProperty("name", out var nameValue) || nameValue.ValueKind != JsonValueKind.String)
                return Results.Json(new { jsonrpc = "2.0", id, error = new { code = -32602, message = "Invalid tool arguments." } });
            var name = nameValue.GetString();
            var arguments = parameters.TryGetProperty("arguments", out var args) && args.ValueKind == JsonValueKind.Object ? args : default;
            try
            {
                object payload = name switch
                {
                    "list_projects" => new { project = grant.ProjectName, owner = grant.Owner, repository = grant.Repo },
                    "get_project_status" => await McpTools.StatusAsync(db, grant),
                    "list_files" => await github.ListFilesAsync(grant, GetArg(arguments, "path"), GetArg(arguments, "ref"), context.RequestAborted),
                    "read_file" => await github.ReadFileAsync(grant, GetArg(arguments, "path"), GetArg(arguments, "ref"), context.RequestAborted),
                    _ => throw new ArgumentOutOfRangeException(nameof(name))
                };
                db.AuditEvents.Add(new AuditEvent { Event = "mcp.tool", Detail = $"{name}; project={grant.ProjectName}" });
                await db.SaveChangesAsync(context.RequestAborted);
                return Results.Json(new { jsonrpc = "2.0", id, result = new { content = new[] { new { type = "text", text = JsonSerializer.Serialize(payload) } }, isError = false } });
            }
            catch (ArgumentOutOfRangeException)
            {
                return Results.Json(new { jsonrpc = "2.0", id, error = new { code = -32602, message = "Unknown tool." } });
            }
            catch (Exception exception) when (exception is InvalidOperationException or JsonException or DecoderFallbackException)
            {
                return Results.Json(new { jsonrpc = "2.0", id, result = new { content = new[] { new { type = "text", text = exception.Message } }, isError = true } });
            }
            catch (Exception exception)
            {
                app.Logger.LogError(exception, "Unexpected MCP tool failure.");
                return Results.Json(new { jsonrpc = "2.0", id, result = new { content = new[] { new { type = "text", text = "Tool execution failed." } }, isError = true } });
            }
        }
        if (result == null)
            return Results.Json(new { jsonrpc = "2.0", id, error = new { code = -32601, message = "Method not found." } }, statusCode: StatusCodes.Status404NotFound);
        return Results.Json(new { jsonrpc = "2.0", id, result });
    }
});

app.Run();

static string GetArg(JsonElement args, string name)
{
    if (args.ValueKind == JsonValueKind.Undefined || !args.TryGetProperty(name, out var value)) return "";
    if (value.ValueKind != JsonValueKind.String) throw new InvalidOperationException($"Argument '{name}' must be a string.");
    var result = value.GetString() ?? "";
    if (result.Length > (name == "path" ? 500 : 255)) throw new InvalidOperationException($"Argument '{name}' is too long.");
    return result;
}

static IResult UnauthorizedMcp(HttpContext context, string message)
{
    context.Response.Headers["WWW-Authenticate"] = "Bearer";
    return Results.Json(new { error = message }, statusCode: StatusCodes.Status401Unauthorized);
}

static bool OriginIsAllowed(HttpRequest request)
{
    if (!request.Headers.TryGetValue("Origin", out var origins)) return true;
    if (origins.Count != 1 || !Uri.TryCreate(origins[0], UriKind.Absolute, out var origin)) return false;
    return origin.Scheme is "http" or "https"
        && string.Equals(origin.Scheme, request.Scheme, StringComparison.OrdinalIgnoreCase)
        && string.Equals(origin.Authority, request.Host.Value, StringComparison.OrdinalIgnoreCase)
        && origin.AbsolutePath == "/" && string.IsNullOrEmpty(origin.Query) && string.IsNullOrEmpty(origin.Fragment);
}

public partial class Program { }

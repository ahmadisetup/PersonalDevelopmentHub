using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
var dataDir = Environment.GetEnvironmentVariable("PDH_DATA_DIR") ?? Path.Combine(builder.Environment.ContentRootPath, "data");
Directory.CreateDirectory(dataDir);

builder.Services.AddDbContext<PdhDb>(o => o.UseSqlite($"Data Source={Path.Combine(dataDir, "pdh.db")}"));
builder.Services.AddDataProtection().PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(dataDir, "keys")));
builder.Services.AddSingleton<SecretService>();
builder.Services.AddHttpClient<GitHubService>(c => { c.BaseAddress = new Uri("https://api.github.com/"); c.DefaultRequestHeaders.UserAgent.ParseAdd("PersonalDevelopmentHub/0.1"); c.Timeout = TimeSpan.FromSeconds(30); });
builder.Services.AddScoped<AccessService>();
var app = builder.Build();

app.Use(async (ctx, next) =>
{
    ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
    ctx.Response.Headers["X-Frame-Options"] = "DENY";
    ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
    ctx.Response.Headers["Cache-Control"] = "no-store";
    await next();
});

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<PdhDb>();
    await db.Database.EnsureCreatedAsync();
    await Bootstrap.EnsureAdminAsync(db);
}

app.MapGet("/health", () => Results.Json(new { status = "ok", service = "Personal Development Hub" }));
app.MapGet("/", () => Results.Content(Ui.Login, "text/html; charset=utf-8"));

app.MapPost("/login", async (HttpContext ctx, PdhDb db, SecretService sec) =>
{
    var f = await ctx.Request.ReadFormAsync();
    var admin = await db.Admins.FirstOrDefaultAsync();
    if (admin == null || !SecretService.VerifyPassword(f["password"].ToString(), admin.PasswordHash))
        return Results.Content(Ui.Login.Replace("{{ERROR}}", "Invalid password"), "text/html; charset=utf-8", statusCode: 401);
    var raw = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    db.AdminSessions.Add(new AdminSession { TokenHash = sec.Hash(raw), ExpiresAt = DateTimeOffset.UtcNow.AddHours(8) });
    await db.SaveChangesAsync();
    ctx.Response.Headers.Append("Set-Cookie", $"pdh_admin={raw}; HttpOnly; {(ctx.Request.IsHttps ? "Secure; " : "")}SameSite=Strict; Path=/; Max-Age=28800");
    return Results.Redirect("/admin");
});

app.MapPost("/logout", async (HttpContext ctx, PdhDb db, SecretService sec) =>
{
    var raw = ctx.Request.Cookies["pdh_admin"];
    if (!string.IsNullOrWhiteSpace(raw))
    {
        var hash = sec.Hash(raw);
        var s = await db.AdminSessions.FirstOrDefaultAsync(x => x.TokenHash == hash);
        if (s != null) { s.RevokedAt = DateTimeOffset.UtcNow; await db.SaveChangesAsync(); }
    }
    ctx.Response.Headers.Append("Set-Cookie", "pdh_admin=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0");
    return Results.Redirect("/");
});

app.MapGet("/admin", async (HttpContext ctx, PdhDb db, SecretService sec) =>
{
    if (!await AdminAuth.Valid(ctx, db, sec)) return Results.Redirect("/");
    return Results.Content(Ui.Dashboard(
        await db.Projects.OrderBy(x => x.Name).ToListAsync(),
        await db.AiSessions.OrderByDescending(x => x.CreatedAt).Take(100).ToListAsync(),
        await db.Handoffs.OrderByDescending(x => x.CreatedAt).Take(20).ToListAsync()), "text/html; charset=utf-8");
});

app.MapPost("/admin/projects", async (HttpContext ctx, PdhDb db, SecretService sec) =>
{
    if (!await AdminAuth.Valid(ctx, db, sec)) return Results.Unauthorized();
    var f = await ctx.Request.ReadFormAsync();
    var name = f["name"].ToString().Trim(); var owner = f["owner"].ToString().Trim(); var repo = f["repo"].ToString().Trim();
    if (name.Length is < 1 or > 80 || owner.Length is < 1 or > 100 || repo.Length is < 1 or > 100) return Results.BadRequest("Invalid project fields.");
    db.Projects.Add(new Project { Name = name, Owner = owner, Repo = repo, DefaultBranch = string.IsNullOrWhiteSpace(f["branch"]) ? "main" : f["branch"].ToString().Trim() });
    await db.SaveChangesAsync(); return Results.Redirect("/admin");
});

app.MapPost("/admin/github-token", async (HttpContext ctx, PdhDb db, SecretService sec) =>
{
    if (!await AdminAuth.Valid(ctx, db, sec)) return Results.Unauthorized();
    var f = await ctx.Request.ReadFormAsync(); var token = f["token"].ToString().Trim();
    if (token.Length < 20) return Results.BadRequest("Token looks too short.");
    var row = await db.Secrets.FirstOrDefaultAsync(x => x.Name == "github_pat");
    if (row == null) { row = new SecretRecord { Name = "github_pat" }; db.Secrets.Add(row); }
    row.ValueEncrypted = sec.Encrypt(token); await db.SaveChangesAsync(); return Results.Redirect("/admin");
});

app.MapPost("/admin/sessions", async (HttpContext ctx, PdhDb db, SecretService sec) =>
{
    if (!await AdminAuth.Valid(ctx, db, sec)) return Results.Unauthorized();
    var f = await ctx.Request.ReadFormAsync();
    if (!int.TryParse(f["projectId"], out var projectId)) return Results.BadRequest();
    var p = await db.Projects.FindAsync(projectId); if (p == null) return Results.NotFound();
    var minutes = int.TryParse(f["minutes"], out var m) ? Math.Clamp(m, 5, 1440) : 60;
    var raw = "pdh_" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(36)).Replace("+", "-").Replace("/", "_").TrimEnd('=');
    db.AiSessions.Add(new AiSession { Name = string.IsNullOrWhiteSpace(f["label"]) ? "AI session" : f["label"].ToString()[..Math.Min(80, f["label"].ToString().Length)],
        ProjectId = projectId, TokenHash = sec.Hash(raw), CreatedAt = DateTimeOffset.UtcNow, ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(minutes), CanRead = true });
    db.AuditEvents.Add(new AuditEvent { Event = "session.created", Detail = $"Project={p.Name}; minutes={minutes}" });
    await db.SaveChangesAsync(); return Results.Content(Ui.TokenCreated(raw), "text/html; charset=utf-8");
});

app.MapPost("/admin/sessions/{id:int}/revoke", async (int id, HttpContext ctx, PdhDb db, SecretService sec) =>
{
    if (!await AdminAuth.Valid(ctx, db, sec)) return Results.Unauthorized();
    var s = await db.AiSessions.FindAsync(id);
    if (s != null) { s.RevokedAt = DateTimeOffset.UtcNow; db.AuditEvents.Add(new AuditEvent { Event = "session.revoked", Detail = $"SessionId={id}" }); await db.SaveChangesAsync(); }
    return Results.Redirect("/admin");
});
app.MapPost("/admin/revoke-all", async (HttpContext ctx, PdhDb db, SecretService sec) =>
{
    if (!await AdminAuth.Valid(ctx, db, sec)) return Results.Unauthorized();
    var active = await db.AiSessions.Where(x => x.RevokedAt == null).ToListAsync();
    foreach (var s in active) s.RevokedAt = DateTimeOffset.UtcNow;
    db.AuditEvents.Add(new AuditEvent { Event = "sessions.revoke_all", Detail = $"Count={active.Count}" });
    await db.SaveChangesAsync(); return Results.Redirect("/admin");
});
app.MapPost("/admin/handoffs", async (HttpContext ctx, PdhDb db, SecretService sec) =>
{
    if (!await AdminAuth.Valid(ctx, db, sec)) return Results.Unauthorized();
    var f = await ctx.Request.ReadFormAsync();
    if (!int.TryParse(f["projectId"], out var projectId)) return Results.BadRequest();
    if (await db.Projects.FindAsync(projectId) == null) return Results.NotFound();
    db.Handoffs.Add(new Handoff { ProjectId = projectId, Title = f["title"].ToString(), Body = f["body"].ToString(), CreatedAt = DateTimeOffset.UtcNow });
    await db.SaveChangesAsync(); return Results.Redirect("/admin");
});

// Minimal MCP JSON-RPC endpoint. Re-authorizes every request.
app.MapPost("/mcp", async (HttpContext ctx, AccessService access, GitHubService github, PdhDb db) =>
{
    var auth = ctx.Request.Headers.Authorization.ToString();
    if (!auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) return Results.Unauthorized();
    var grant = await access.ValidateAsync(auth[7..]);
    if (grant == null) return Results.Unauthorized();

    using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
    var root = doc.RootElement;
    var method = root.TryGetProperty("method", out var m) ? m.GetString() : null;
    var id = root.TryGetProperty("id", out var i) ? i.Clone() : (JsonElement?)null;

    if (method == "notifications/initialized" || method == "notifications/cancelled") return Results.Accepted();
    object? result = method switch
    {
        "initialize" => new { protocolVersion = "2025-03-26", capabilities = new { tools = new { listChanged = false } }, serverInfo = new { name = "personal-development-hub", version = "0.1.0" } },
        "ping" => new { },
        "tools/list" => new { tools = McpTools.Definitions },
        _ => null
    };
    if (method == "tools/call")
    {
        var p = root.GetProperty("params"); var name = p.GetProperty("name").GetString();
        using var argsDoc = p.TryGetProperty("arguments", out var a) ? JsonDocument.Parse(a.GetRawText()) : JsonDocument.Parse("{}");
        var args = argsDoc.RootElement;
        try
        {
            object payload = name switch
            {
                "list_projects" => new { project = grant.ProjectName, owner = grant.Owner, repository = grant.Repo },
                "get_project_status" => await McpTools.StatusAsync(db, grant),
                "list_files" => await github.ListFilesAsync(grant, GetArg(args, "path"), GetArg(args, "ref")),
                "read_file" => await github.ReadFileAsync(grant, GetArg(args, "path"), GetArg(args, "ref")),
                _ => throw new InvalidOperationException("Unknown tool.")
            };
            db.AuditEvents.Add(new AuditEvent { Event = "mcp.tool", Detail = $"{name}; project={grant.ProjectName}" });
            await db.SaveChangesAsync();
            return Results.Json(new { jsonrpc = "2.0", id, result = new { content = new[] { new { type = "text", text = JsonSerializer.Serialize(payload) } }, isError = false } });
        }
        catch (Exception ex)
        {
            return Results.Json(new { jsonrpc = "2.0", id, result = new { content = new[] { new { type = "text", text = ex.Message } }, isError = true } });
        }
    }
    if (result == null) return Results.Json(new { jsonrpc = "2.0", id, error = new { code = -32601, message = "Method not found" } });
    return Results.Json(new { jsonrpc = "2.0", id, result });
});

app.Run();

static string GetArg(JsonElement args, string name)
    => args.ValueKind == JsonValueKind.Object && args.TryGetProperty(name, out var v) ? (v.GetString() ?? "") : "";

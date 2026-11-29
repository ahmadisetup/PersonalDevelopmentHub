using System.Net;

namespace PersonalDevHub;

public static class Ui
{
    private const string Css = """
    <style>
    body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#f4f6fa;color:#172033;margin:0;padding:24px}
    main{max-width:1050px;margin:auto}.card{background:white;border:1px solid #e4e8ef;border-radius:14px;padding:18px;margin:14px 0}
    h1,h2{margin-top:0}input,select,textarea{box-sizing:border-box;width:100%;padding:10px;border:1px solid #cbd2df;border-radius:8px;margin:6px 0 12px}
    button{padding:10px 14px;border:0;border-radius:8px;background:#1d4ed8;color:white;cursor:pointer}button.danger{background:#b91c1c}
    .muted{color:#667085;font-size:13px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:12px}
    table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:9px;border-bottom:1px solid #edf0f4;font-size:13px}
    code,.token{overflow-wrap:anywhere;background:#f1f3f7;padding:4px 6px;border-radius:5px}.token{font-family:monospace;background:#fff8db;padding:12px}
    </style>
    """;

    public static string Login(string token, string error = "") => $$"""
    <!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">{{Css}}
    </head><body><main><div class="card"><h1>Personal Development Hub</h1><p><strong>ALPHA — not security reviewed for production</strong></p><p class="muted">Private admin access</p><form method="post" action="/login">{{Csrf(token)}}
    <label>Admin password</label><input name="password" type="password" maxlength="1024" required autofocus><button>Sign in</button></form><p style="color:#b91c1c">{{E(error)}}
    </p></div></main></body></html>
    """;

    public static string Dashboard(List<Project> projects, List<AiSession> sessions, List<Handoff> handoffs, string token)
    {
        var csrf = Csrf(token);
        var opts = string.Join("", projects.Select(project => $"<option value='{project.Id}'>{E(project.Name)} — {E(project.Owner)}/{E(project.Repo)}</option>"));
        var projectRows = string.Join("", projects.Select(project => $"<tr><td>{E(project.Name)}</td><td><code>{E(project.Owner)}/{E(project.Repo)}</code></td><td>{E(project.DefaultBranch)}</td></tr>"));
        var sessionRows = string.Join("", sessions.Select(session => $"<tr><td>{E(session.Name)}</td><td>{session.ProjectId}</td><td>{session.ExpiresAt:u}</td><td>{(session.RevokedAt != null ? "Revoked" : session.ExpiresAt <= DateTimeOffset.UtcNow ? "Expired" : "Active")}</td><td>{(session.RevokedAt == null && session.ExpiresAt > DateTimeOffset.UtcNow ? $"<form method='post' action='/admin/sessions/{session.Id}/revoke'>{csrf}<button class='danger'>Revoke</button></form>" : "")}</td></tr>"));
        var handoffRows = string.Join("", handoffs.Select(handoff => $"<tr><td>{E(handoff.Title)}</td><td>{handoff.ProjectId}</td><td>{handoff.CreatedAt:u}</td></tr>"));

        return $$"""
        <!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>PDH</title>{{Css}}
        </head><body><main><h1>Personal Development Hub</h1><p class="muted">Server-side GitHub credential · time-limited AI access · persistent handoffs</p>
        <p><strong>ALPHA — do not expose publicly before security review.</strong></p>
        <div class="card"><form method="post" action="/logout">{{csrf}}<button>Sign out</button></form><form method="post" action="/admin/revoke-all">{{csrf}}<button class="danger">Revoke all AI sessions</button></form></div>
        <div class="grid">
        <div class="card"><h2>Add project</h2><form method="post" action="/admin/projects">{{csrf}}<label>Display name</label><input name="name" maxlength="80" required><label>GitHub owner</label><input name="owner" maxlength="100" required><label>Repository</label><input name="repo" maxlength="100" required><label>Default branch</label><input name="branch" value="main" maxlength="255"><button>Add project</button></form></div>
        <div class="card"><h2>GitHub credential</h2><p class="muted">Fine-grained PAT, only selected repos, Contents: Read-only. The token is checked against every configured project before it is saved.</p><form method="post" action="/admin/github-token">{{csrf}}<input name="token" type="password" maxlength="500" placeholder="github_pat_..." required><button>Save encrypted token</button></form></div>
        <div class="card"><h2>Create AI session</h2><form method="post" action="/admin/sessions">{{csrf}}<label>Project</label><select name="projectId">{{opts}}
        </select><label>Session label</label><input name="label" maxlength="80" placeholder="ChatGPT - temporary account"><label>Expiry in minutes (5–1440)</label><input name="minutes" type="number" value="60" min="5" max="1440"><button>Create read-only token</button></form></div></div>
        <div class="card"><h2>Projects</h2><table><tr><th>Name</th><th>Repository</th><th>Branch</th></tr>{{projectRows}}
        </table></div><div class="card"><h2>AI sessions</h2><table><tr><th>Label</th><th>Project ID</th><th>Expires</th><th>Status</th><th></th></tr>{{sessionRows}}
        </table></div><div class="card"><h2>Save development handoff</h2><form method="post" action="/admin/handoffs">{{csrf}}<label>Project</label><select name="projectId">{{opts}}
        </select><label>Title</label><input name="title" maxlength="120" required><label>Details (Markdown)</label><textarea name="body" maxlength="20000" rows="9" required></textarea><button>Save handoff</button></form></div>
        <div class="card"><h2>Recent handoffs</h2><table><tr><th>Title</th><th>Project ID</th><th>Created</th></tr>{{handoffRows}}
        </table></div><p class="muted">MCP endpoint: <code>/mcp</code> · Health: <code>/health</code></p></main></body></html>
        """;
    }

    public static string TokenCreated(string token) => $$"""
    <!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">{{Css}}
    </head><body><main><div class="card"><h1>AI token created</h1><p class="muted">Copy this now. It is stored as a hash and cannot be displayed again.</p><div class="token">{{E(token)}}
    </div><p>Use as <code>Authorization: Bearer YOUR_TOKEN</code> in a supported MCP client configuration.</p><p><a href="/admin">Return to dashboard</a></p></div></main></body></html>
    """;

    private static string Csrf(string token) => $"<input type='hidden' name='__RequestVerificationToken' value='{E(token)}'>";
    private static string E(string? value) => WebUtility.HtmlEncode(value ?? "");
}

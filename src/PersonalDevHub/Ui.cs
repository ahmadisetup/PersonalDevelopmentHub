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
    public const string Login = """
    <!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">""" + Css + """
    </head><body><main><div class="card"><h1>Personal Development Hub</h1><p class="muted">Private admin access</p><form method="post" action="/login"><label>Admin password</label><input name="password" type="password" required autofocus><button>Sign in</button></form><p style="color:#b91c1c">{{ERROR}}</p></div></main></body></html>
    """;

    public static string Dashboard(List<Project> projects, List<AiSession> sessions, List<Handoff> handoffs)
    {
        string E(string? s) => WebUtility.HtmlEncode(s ?? "");
        var opts = string.Join("", projects.Select(p => $"<option value='{p.Id}'>{E(p.Name)} — {E(p.Owner)}/{E(p.Repo)}</option>"));
        var projectRows = string.Join("", projects.Select(p => $"<tr><td>{E(p.Name)}</td><td><code>{E(p.Owner)}/{E(p.Repo)}</code></td><td>{E(p.DefaultBranch)}</td></tr>"));
        var sessionRows = string.Join("", sessions.Select(s => $"<tr><td>{E(s.Name)}</td><td>{s.ProjectId}</td><td>{s.ExpiresAt:u}</td><td>{(s.RevokedAt != null ? "Revoked" : s.ExpiresAt <= DateTimeOffset.UtcNow ? "Expired" : "Active")}</td><td>{(s.RevokedAt == null && s.ExpiresAt > DateTimeOffset.UtcNow ? $"<form method='post' action='/admin/sessions/{s.Id}/revoke'><button class='danger'>Revoke</button></form>" : "")}</td></tr>"));
        var handoffRows = string.Join("", handoffs.Select(h => $"<tr><td>{E(h.Title)}</td><td>{h.ProjectId}</td><td>{h.CreatedAt:u}</td></tr>"));
        return """
        <!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>PDH</title>
        """ + Css + """
        </head><body><main><h1>Personal Development Hub</h1><p class="muted">Server-side GitHub credential · time-limited AI access · persistent handoffs</p>
        <div class="card"><form method="post" action="/logout"><button>Sign out</button></form><form method="post" action="/admin/revoke-all" onsubmit="return confirm('Revoke every AI session?')"><button class="danger">Revoke all AI sessions</button></form></div>
        <div class="grid">
        <div class="card"><h2>Add project</h2><form method="post" action="/admin/projects"><label>Display name</label><input name="name" required><label>GitHub owner</label><input name="owner" required><label>Repository</label><input name="repo" required><label>Default branch</label><input name="branch" value="main"><button>Add project</button></form></div>
        <div class="card"><h2>GitHub credential</h2><p class="muted">Fine-grained PAT, only selected repos, Contents: Read-only.</p><form method="post" action="/admin/github-token"><input name="token" type="password" placeholder="github_pat_..." required><button>Save encrypted token</button></form></div>
        <div class="card"><h2>Create AI session</h2><form method="post" action="/admin/sessions"><label>Project</label><select name="projectId">""" + opts + """
        </select><label>Session label</label><input name="label" placeholder="ChatGPT - temporary account"><label>Expiry in minutes (5–1440)</label><input name="minutes" type="number" value="60" min="5" max="1440"><button>Create read-only token</button></form></div></div>
        <div class="card"><h2>Projects</h2><table><tr><th>Name</th><th>Repository</th><th>Branch</th></tr>""" + projectRows + """
        </table></div><div class="card"><h2>AI sessions</h2><table><tr><th>Label</th><th>Project ID</th><th>Expires</th><th>Status</th><th></th></tr>""" + sessionRows + """
        </table></div><div class="card"><h2>Save development handoff</h2><form method="post" action="/admin/handoffs"><label>Project</label><select name="projectId">""" + opts + """
        </select><label>Title</label><input name="title" required><label>Details (Markdown)</label><textarea name="body" rows="9" required></textarea><button>Save handoff</button></form></div>
        <div class="card"><h2>Recent handoffs</h2><table><tr><th>Title</th><th>Project ID</th><th>Created</th></tr>""" + handoffRows + """
        </table></div><p class="muted">MCP endpoint: <code>/mcp</code> · Health: <code>/health</code></p></main></body></html>
        """;
    }
    public static string TokenCreated(string token) => """
    <!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">""" + Css + """
    </head><body><main><div class="card"><h1>AI token created</h1><p class="muted">Copy this now. It is stored as a hash and cannot be displayed again.</p><div class="token">""" + E(token) + """
    </div><p>Use as <code>Authorization: Bearer YOUR_TOKEN</code> in a supported MCP client configuration.</p><p><a href="/admin">Return to dashboard</a></p></div></main></body></html>
    """;
    private static string E(string s) => WebUtility.HtmlEncode(s);
}

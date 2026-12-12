//! Slack- and GitHub-compatible webhook payloads, turned into ordinary
//! webhook messages (`/webhooks/{id}/{token}/slack` and `/github`).

use serde_json::{json, Value};

const GITHUB_AVATAR: &str = "https://github.githubassets.com/images/modules/logos_page/GitHub-Mark.png";

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Slack's `<url|label>` and `<url>` link syntax, as Markdown.
fn slack_links(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('<') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('>') {
            Some(end) => {
                let inner = &after[..end];
                match inner.split_once('|') {
                    Some((url, label)) if url.starts_with("http") => out.push_str(&format!("[{label}]({url})")),
                    _ if inner.starts_with("http") => out.push_str(inner),
                    _ => out.push_str(&format!("<{inner}>")),
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push('<');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

fn slack_color(c: &str) -> Option<u32> {
    match c {
        "good" => Some(0x2EB886),
        "warning" => Some(0xDAA038),
        "danger" => Some(0xA30200),
        _ => u32::from_str_radix(c.trim_start_matches('#'), 16).ok().filter(|v| *v <= 0xFFFFFF),
    }
}

/// A Slack incoming-webhook body as an execute-webhook body.
pub fn from_slack(b: &Value) -> Value {
    let mut out = json!({});
    if let Some(t) = b["text"].as_str() {
        out["content"] = json!(clip(&slack_links(t), 2000));
    }
    if let Some(u) = b["username"].as_str() {
        out["username"] = json!(u);
    }
    if let Some(u) = b["icon_url"].as_str() {
        out["avatar_url"] = json!(u);
    }
    let mut embeds = Vec::new();
    for a in b["attachments"].as_array().into_iter().flatten().take(10) {
        let mut e = json!({});
        let mut desc = String::new();
        if let Some(p) = a["pretext"].as_str() {
            desc.push_str(&slack_links(p));
            desc.push('\n');
        }
        if let Some(t) = a["text"].as_str() {
            desc.push_str(&slack_links(t));
        }
        if desc.trim().is_empty() {
            if let Some(f) = a["fallback"].as_str() {
                desc = slack_links(f);
            }
        }
        if !desc.trim().is_empty() {
            e["description"] = json!(clip(desc.trim(), 4096));
        }
        if let Some(t) = a["title"].as_str() {
            e["title"] = json!(clip(t, 256));
        }
        if let Some(u) = a["title_link"].as_str() {
            e["url"] = json!(u);
        }
        if let Some(c) = a["color"].as_str().and_then(slack_color) {
            e["color"] = json!(c);
        }
        if let Some(n) = a["author_name"].as_str() {
            e["author"] = json!({"name": clip(n, 256), "url": a["author_link"], "icon_url": a["author_icon"]});
        }
        let fields: Vec<Value> = a["fields"]
            .as_array()
            .into_iter()
            .flatten()
            .take(25)
            .map(|f| json!({"name": clip(s(&f["title"]), 256), "value": clip(&slack_links(s(&f["value"])), 1024), "inline": f["short"].as_bool().unwrap_or(false)}))
            .collect();
        if !fields.is_empty() {
            e["fields"] = json!(fields);
        }
        if let Some(u) = a["image_url"].as_str() {
            e["image"] = json!({"url": u});
        }
        if let Some(u) = a["thumb_url"].as_str() {
            e["thumbnail"] = json!({"url": u});
        }
        if let Some(f) = a["footer"].as_str() {
            e["footer"] = json!({"text": clip(f, 2048), "icon_url": a["footer_icon"]});
        }
        if let Some(ts) = a["ts"].as_f64().or_else(|| a["ts"].as_str().and_then(|t| t.parse().ok())) {
            if let Some(t) = chrono::DateTime::from_timestamp(ts as i64, 0) {
                e["timestamp"] = json!(t.to_rfc3339());
            }
        }
        embeds.push(e);
    }
    if !embeds.is_empty() {
        out["embeds"] = json!(embeds);
    }
    out
}

fn short_ref(r: &str) -> &str {
    r.trim_start_matches("refs/heads/").trim_start_matches("refs/tags/")
}

fn first_line(t: &str) -> &str {
    t.lines().next().unwrap_or("")
}

/// A GitHub webhook delivery as an execute-webhook body, or None for events that post nothing.
pub fn from_github(event: &str, b: &Value) -> Option<Value> {
    let repo = s(&b["repository"]["full_name"]);
    let sender = &b["sender"];
    let author = json!({"name": s(&sender["login"]), "url": sender["html_url"], "icon_url": sender["avatar_url"]});
    let (title, url, desc, color): (String, String, Option<String>, u32) = match event {
        "ping" => (format!("[{repo}] Webhook connected"), s(&b["repository"]["html_url"]).into(), b["zen"].as_str().map(String::from), 0x24292E),
        "push" => {
            let commits = b["commits"].as_array().cloned().unwrap_or_default();
            if commits.is_empty() {
                return None;
            }
            let branch = short_ref(s(&b["ref"]));
            let n = commits.len();
            let lines: Vec<String> = commits
                .iter()
                .take(5)
                .map(|c| {
                    let id = s(&c["id"]);
                    format!("[`{}`]({}) {} - {}", id.chars().take(7).collect::<String>(), s(&c["url"]), clip(first_line(s(&c["message"])), 50), s(&c["author"]["username"]).to_string().chars().take(40).collect::<String>())
                })
                .collect();
            let plural = if n == 1 { "" } else { "s" };
            let title = if b["forced"].as_bool() == Some(true) {
                format!("[{repo}] Branch {branch} was force-pushed to `{}`", &s(&b["after"])[..s(&b["after"]).len().min(7)])
            } else {
                format!("[{repo}:{branch}] {n} new commit{plural}")
            };
            (title, s(&b["compare"]).into(), Some(lines.join("\n")), 0x7289DA)
        }
        "pull_request" => {
            let pr = &b["pull_request"];
            let action = s(&b["action"]);
            let (verb, color) = match action {
                "opened" | "reopened" => (action.to_string(), 0x009800),
                "closed" if pr["merged"].as_bool() == Some(true) => ("merged".into(), 0x6F42C1),
                "closed" => ("closed".into(), 0x000000),
                "ready_for_review" => ("ready for review".into(), 0x009800),
                _ => return None,
            };
            let desc = if action == "opened" { pr["body"].as_str().map(|t| clip(t, 500)) } else { None };
            (format!("[{repo}] Pull request {verb}: #{} {}", pr["number"], s(&pr["title"])), s(&pr["html_url"]).into(), desc, color)
        }
        "issues" => {
            let is = &b["issue"];
            let action = s(&b["action"]);
            let color = match action {
                "opened" | "reopened" => 0xEB6420,
                "closed" => 0x000000,
                _ => return None,
            };
            let desc = if action == "opened" { is["body"].as_str().map(|t| clip(t, 500)) } else { None };
            (format!("[{repo}] Issue {action}: #{} {}", is["number"], s(&is["title"])), s(&is["html_url"]).into(), desc, color)
        }
        "issue_comment" | "commit_comment" | "pull_request_review_comment" | "discussion_comment" => {
            if s(&b["action"]) != "created" && event != "commit_comment" {
                return None;
            }
            let c = &b["comment"];
            let title = match event {
                "issue_comment" => {
                    let kind = if b["issue"]["pull_request"].is_object() { "pull request" } else { "issue" };
                    format!("[{repo}] New comment on {kind} #{}: {}", b["issue"]["number"], s(&b["issue"]["title"]))
                }
                "commit_comment" => format!("[{repo}] New comment on commit `{}`", &s(&c["commit_id"])[..s(&c["commit_id"]).len().min(7)]),
                "pull_request_review_comment" => format!("[{repo}] New review comment on pull request #{}: {}", b["pull_request"]["number"], s(&b["pull_request"]["title"])),
                _ => format!("[{repo}] New comment on discussion #{}: {}", b["discussion"]["number"], s(&b["discussion"]["title"])),
            };
            (title, s(&c["html_url"]).into(), c["body"].as_str().map(|t| clip(t, 500)), 0xE68D60)
        }
        "pull_request_review" => {
            if s(&b["action"]) != "submitted" {
                return None;
            }
            let r = &b["review"];
            let state = s(&r["state"]).replace('_', " ");
            (format!("[{repo}] Pull request review {state}: #{} {}", b["pull_request"]["number"], s(&b["pull_request"]["title"])), s(&r["html_url"]).into(), r["body"].as_str().filter(|t| !t.is_empty()).map(|t| clip(t, 500)), 0x000000)
        }
        "create" | "delete" => {
            let verb = if event == "create" { "created" } else { "deleted" };
            (format!("[{repo}] New {} {verb}: {}", s(&b["ref_type"]), s(&b["ref"])), s(&b["repository"]["html_url"]).into(), None, 0x000000)
        }
        "fork" => (format!("[{repo}] Fork created: {}", s(&b["forkee"]["full_name"])), s(&b["forkee"]["html_url"]).into(), None, 0x000000),
        "watch" => (format!("[{repo}] New star added"), s(&b["repository"]["html_url"]).into(), None, 0x000000),
        "public" => (format!("[{repo}] Now open sourced!"), s(&b["repository"]["html_url"]).into(), None, 0x000000),
        "member" => {
            if s(&b["action"]) != "added" {
                return None;
            }
            (format!("[{repo}] New collaborator added: {}", s(&b["member"]["login"])), s(&b["member"]["html_url"]).into(), None, 0x000000)
        }
        "release" => {
            if s(&b["action"]) != "published" {
                return None;
            }
            let r = &b["release"];
            let name = r["name"].as_str().filter(|n| !n.is_empty()).unwrap_or(s(&r["tag_name"]));
            (format!("[{repo}] New release published: {name}"), s(&r["html_url"]).into(), r["body"].as_str().filter(|t| !t.is_empty()).map(|t| clip(t, 500)), 0x000000)
        }
        "check_run" | "check_suite" => {
            let c = if event == "check_run" { &b["check_run"] } else { &b["check_suite"] };
            if s(&b["action"]) != "completed" {
                return None;
            }
            let conclusion = s(&c["conclusion"]);
            let color = if conclusion == "success" { 0x009800 } else { 0xFC2929 };
            let name = if event == "check_run" { s(&c["name"]).to_string() } else { s(&c["app"]["name"]).to_string() };
            let branch = s(&c["head_branch"]);
            let url = c["html_url"].as_str().unwrap_or(s(&b["repository"]["html_url"])).to_string();
            (format!("[{repo}] {name} {conclusion} on {branch}"), url, None, color)
        }
        "discussion" => {
            let d = &b["discussion"];
            if s(&b["action"]) != "created" {
                return None;
            }
            (format!("[{repo}] New discussion #{}: {}", d["number"], s(&d["title"])), s(&d["html_url"]).into(), d["body"].as_str().map(|t| clip(t, 500)), 0xEB6420)
        }
        _ => return None,
    };
    let mut embed = json!({"title": clip(&title, 256), "url": url, "color": color, "author": author});
    if let Some(d) = desc.filter(|d| !d.is_empty()) {
        embed["description"] = json!(clip(&d, 4096));
    }
    Some(json!({"username": "GitHub", "avatar_url": GITHUB_AVATAR, "embeds": [embed]}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slack_text_and_attachments() {
        let v = from_slack(&json!({"text": "see <https://x.dev|the docs> now", "attachments": [
            {"title": "T", "color": "good", "fields": [{"title": "a", "value": "b", "short": true}], "ts": 1700000000}]}));
        assert_eq!(v["content"], "see [the docs](https://x.dev) now");
        assert_eq!(v["embeds"][0]["color"], 0x2EB886);
        assert_eq!(v["embeds"][0]["fields"][0], json!({"name": "a", "value": "b", "inline": true}));
        assert!(v["embeds"][0]["timestamp"].as_str().unwrap().starts_with("2023-11-14"));
    }

    #[test]
    fn github_push_and_ignored() {
        let push = json!({"ref": "refs/heads/main", "compare": "https://c", "repository": {"full_name": "o/r"},
            "sender": {"login": "me"}, "commits": [{"id": "abcdef1234", "url": "https://u", "message": "Fix it\n\nmore", "author": {"username": "me"}}]});
        let v = from_github("push", &push).unwrap();
        assert_eq!(v["embeds"][0]["title"], "[o/r:main] 1 new commit");
        assert_eq!(v["embeds"][0]["description"], "[`abcdef1`](https://u) Fix it - me");
        assert!(from_github("issues", &json!({"action": "labeled"})).is_none());
        assert!(from_github("gollum", &json!({})).is_none());
    }
}

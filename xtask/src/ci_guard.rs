//! `cargo xtask ci-guard`: proves which events may reach the self-hosted runners (design 13, D37, AC44).
//!
//! Every job in `ci.yml` must carry the fork guard and its runner variable; every job in `ci-github-hosted.yml` must
//! run only when `RACKHAND_GITHUB_HOSTED` is `true`. The `if:` expressions are evaluated against the recorded event
//! payloads in `ci/fixtures/` with a small evaluator for exactly this expression grammar.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result, bail};
use yaml_rust2::{Yaml, YamlLoader};

use crate::workspace_root;

/// The fork guard every self-hosted job carries (design 13).
pub const GUARD: &str = "github.repository == 'StrangeMatterStudio/Rackhand' && (github.event_name == 'push' || \
github.event_name == 'workflow_dispatch' || github.event_name == 'schedule' || (github.event_name == 'pull_request' \
&& github.event.pull_request.head.repo.full_name == github.repository))";
/// The condition every job in the GitHub-hosted copy carries (D37).
pub const HOSTED: &str = "vars.RACKHAND_GITHUB_HOSTED == 'true'";
/// The nightly-only clause of the performance job.
pub const NIGHTLY: &str = "(github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')";
/// The clause of the long integration tests' job (`it-long`): a release tag, or a manual run that asks for them at
/// the end of a set of feature changes (D224).
pub const LONG_RUN: &str = "((github.event_name == 'push' && github.ref_type == 'tag') || \
    (github.event_name == 'workflow_dispatch' && github.event.inputs.long == 'true'))";
/// Runner label set to the repository variable that says such a runner exists (T04).
const LABEL_VARS: &[(&str, &str)] = &[
    ("sm-linux", "RACKHAND_CI_LINUX"),
    ("sm-linux-docker", "RACKHAND_CI_DOCKER"),
    ("sm-linux-docker-large", "RACKHAND_CI_DOCKER"),
    ("sm-linux-kvm", "RACKHAND_CI_KVM"),
];

#[derive(Debug, Clone)]
pub struct Job {
    pub name: String,
    pub labels: Vec<String>,
    /// The `if:` expression without `${{ }}`; empty when the job has none.
    pub condition: String,
}

/// Repository variables (`vars.*`).
#[derive(Debug, Default, Clone)]
pub struct Vars(BTreeMap<String, String>);

impl Vars {
    pub fn new() -> Self {
        Self::default()
    }
}

impl<const N: usize> From<[(&str, &str); N]> for Vars {
    fn from(items: [(&str, &str); N]) -> Self {
        Vars(items.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect())
    }
}

/// The `github` context of one recorded event.
#[derive(Debug, Clone)]
pub struct Context(serde_json::Value);

impl Context {
    pub fn from_fixture(fixture: &serde_json::Value) -> Self {
        Context(fixture["github"].clone())
    }
}

pub fn load_fixture(name: &str) -> Result<serde_json::Value> {
    let path = workspace_root().join("ci/fixtures").join(format!("{name}.json"));
    let text = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

pub fn parse_workflow(text: &str) -> Result<Vec<Job>> {
    let docs = YamlLoader::load_from_str(text).context("parsing workflow YAML")?;
    let doc = docs.first().context("empty workflow")?;
    let Yaml::Hash(jobs) = &doc["jobs"] else { bail!("workflow has no jobs") };
    let mut out = Vec::new();
    for (name, job) in jobs {
        let name = name.as_str().context("job name")?.to_string();
        let labels = match &job["runs-on"] {
            Yaml::String(s) => vec![s.clone()],
            Yaml::Array(items) => items.iter().filter_map(|i| i.as_str().map(str::to_string)).collect(),
            _ => Vec::new(),
        };
        let raw = match &job["if"] {
            Yaml::String(s) => s.trim().to_string(),
            Yaml::Boolean(b) => b.to_string(),
            _ => String::new(),
        };
        let condition =
            raw.strip_prefix("${{").and_then(|s| s.strip_suffix("}}")).map(|s| s.trim().to_string()).unwrap_or(raw);
        out.push(Job { name, labels, condition });
    }
    Ok(out)
}

/// The condition the self-hosted job `job` with `label` must have: the nightly clause for the performance job, the
/// long-run clause for the long integration tests.
pub fn expected_condition(label: &str, job: &str) -> Option<String> {
    let var = LABEL_VARS.iter().find(|(l, _)| *l == label)?.1;
    let mut expected = format!("({GUARD}) && vars.{var} == 'true'");
    match job {
        "perf" => expected.push_str(&format!(" && {NIGHTLY}")),
        "it-long" => expected.push_str(&format!(" && {LONG_RUN}")),
        _ => {}
    }
    Some(expected)
}

/// Reports every self-hosted job whose condition isn't exactly the guard plus its runner variable.
pub fn check_self_hosted_jobs(jobs: &[Job]) -> Vec<String> {
    let mut problems = Vec::new();
    for job in jobs {
        if !job.labels.iter().any(|l| l == "self-hosted") {
            problems.push(format!("job `{}` in ci.yml doesn't run on self-hosted runners", job.name));
            continue;
        }
        let label = job.labels.iter().find(|l| l.starts_with("sm-")).map(String::as_str).unwrap_or("");
        match expected_condition(label, &job.name) {
            Some(expected) if normalize(&job.condition) == normalize(&expected) => {}
            Some(_) => problems.push(format!("job `{}` lacks the fork guard and its runner variable", job.name)),
            None => problems.push(format!("job `{}` uses unknown runner labels {:?}", job.name, job.labels)),
        }
    }
    problems
}

pub fn check_hosted_jobs(jobs: &[Job]) -> Vec<String> {
    jobs.iter()
        .filter(|j| normalize(&j.condition) != normalize(HOSTED) || j.labels.iter().any(|l| l == "self-hosted"))
        .map(|j| format!("job `{}` in ci-github-hosted.yml must run only when {HOSTED}", j.name))
        .collect()
}

/// The concurrency rule of `ci.yml` (D218): a newer push to a pull request cancels the older run; runs on `main` finish.
pub const CANCEL_PULL_REQUESTS: &str = "github.event_name == 'pull_request'";

/// Reports the ways `ci.yml` would run its jobs more than once per push (D218): `push` must be limited to `main`
/// (a branch with a pull request gets its run from `pull_request`), and only pull request runs cancel older ones.
pub fn check_triggers(text: &str) -> Vec<String> {
    let Ok(docs) = YamlLoader::load_from_str(text) else { return vec!["ci.yml doesn't parse".into()] };
    let Some(doc) = docs.first() else { return vec!["ci.yml is empty".into()] };
    let on = &doc["on"];
    let mut problems = Vec::new();
    let branches: Vec<&str> =
        on["push"]["branches"].as_vec().map(|b| b.iter().filter_map(Yaml::as_str).collect()).unwrap_or_default();
    if branches != ["main"] {
        problems.push("ci.yml: `on.push` must be limited to `branches: [main]` (D218)".to_string());
    }
    if on["pull_request"].is_badvalue() {
        problems.push("ci.yml: `on.pull_request` is missing".to_string());
    }
    let cancel = match &doc["concurrency"]["cancel-in-progress"] {
        Yaml::String(s) => {
            s.trim().strip_prefix("${{").and_then(|s| s.strip_suffix("}}")).unwrap_or(s).trim().to_string()
        }
        other => format!("{other:?}"),
    };
    if normalize(&cancel) != CANCEL_PULL_REQUESTS {
        problems.push(format!("ci.yml: `concurrency.cancel-in-progress` must be `${{{{ {CANCEL_PULL_REQUESTS} }}}}`"));
    }
    problems
}

/// The CI parts (design 0003) that together run `ci fast`, `ci win` and `ci it`: each must be run by a job of ci.yml.
pub const PARTS: &[&str] = &["ci lint", "ci clippy", "ci unit", "ci builds", "ci it-build"];

/// That ci.yml runs every part, and that each integration matrix covers its tier: `--partition
/// count:${{ matrix.shard }}/N` with `matrix.shard` exactly 1 to N, and `fail-fast` on, for both the timed tests and
/// the rest.
pub fn check_shards(text: &str) -> Vec<String> {
    let Ok(docs) = YamlLoader::load_from_str(text) else { return vec!["ci.yml doesn't parse".into()] };
    let Some(jobs) = docs.first().and_then(|d| d["jobs"].as_hash()) else { return vec!["ci.yml has no jobs".into()] };
    let mut problems = Vec::new();
    let mut runs_all = String::new();
    let (mut timed, mut long, mut rest) = (false, false, false);
    for (name, job) in jobs {
        let name = name.as_str().unwrap_or("?");
        let runs: Vec<&str> = job["steps"]
            .as_vec()
            .map(|steps| steps.iter().filter_map(|s| s["run"].as_str()).collect())
            .unwrap_or_default();
        for run in runs {
            runs_all.push_str(run);
            runs_all.push('\n');
            let Some(at) = run.find("ci it ") else { continue };
            let args = normalize(&run[at..]);
            let Some(partition) = args.split("--partition ").nth(1) else {
                problems.push(format!("ci.yml: job `{name}` runs `ci it` without `--partition`"));
                continue;
            };
            let shards = partition
                .strip_prefix("count:${{ matrix.shard }}/")
                .and_then(|n| n.split_whitespace().next())
                .and_then(|n| n.parse::<i64>().ok());
            let Some(total) = shards else {
                problems.push(format!(
                    "ci.yml: job `{name}`: the partition must be `count:${{{{ matrix.shard }}}}/N`, not `{partition}`"
                ));
                continue;
            };
            let matrix: Vec<i64> = job["strategy"]["matrix"]["shard"]
                .as_vec()
                .map(|v| v.iter().filter_map(Yaml::as_i64).collect())
                .unwrap_or_default();
            if matrix != (1..=total).collect::<Vec<_>>() {
                problems.push(format!("ci.yml: job `{name}`: `matrix.shard` must be 1 to {total}, not {matrix:?}"));
            }
            if job["strategy"]["fail-fast"].as_bool() != Some(true) {
                problems.push(format!("ci.yml: job `{name}`: `strategy.fail-fast` must be true"));
            }
            if args.contains("--timed") {
                timed = true
            } else if args.contains("--long") {
                long = true
            } else {
                rest = true
            }
        }
    }
    for part in PARTS {
        if !runs_all.lines().any(|l| normalize(l).contains(&format!("{part} ")) || normalize(l).ends_with(part)) {
            problems.push(format!("ci.yml: no job runs `cargo xtask {part}`"));
        }
    }
    if !timed {
        problems.push("ci.yml: no job runs the timed integration tests (`ci it --timed`)".into());
    }
    if !long {
        problems.push("ci.yml: no job runs the long integration tests (`ci it --long`)".into());
    }
    if !rest {
        problems.push("ci.yml: no job runs the integration tests outside the timed group (`ci it`)".into());
    }
    problems
}

/// That `TIMED`, which `ci it --timed` runs and `ci it` leaves out, is exactly the `timed` group of the `it` profile
/// in `.config/nextest.toml`.
/// Fail fast across the run (D226): the `fail-fast` job on the smallest runner watches the run and cancels it once a job
/// has finished as failed, so that job keeps its failed mark. It is the only job that may cancel the run: no other job
/// has `actions` permissions or runs a cancel of its own, which would mark itself cancelled too.
pub fn check_fail_fast(text: &str) -> Vec<String> {
    let Ok(docs) = YamlLoader::load_from_str(text) else { return vec!["ci.yml doesn't parse".into()] };
    let Some(jobs) = docs.first().and_then(|d| d["jobs"].as_hash()) else { return vec!["ci.yml has no jobs".into()] };
    let mut problems = Vec::new();
    let mut watcher = false;
    for (name, job) in jobs {
        let name = name.as_str().unwrap_or("?");
        let runs: Vec<&str> = job["steps"]
            .as_vec()
            .map(|steps| steps.iter().filter_map(|s| s["run"].as_str()).collect())
            .unwrap_or_default();
        let actions = &job["permissions"]["actions"];
        if name == "fail-fast" {
            watcher = true;
            let labels: Vec<&str> =
                job["runs-on"].as_vec().map(|l| l.iter().filter_map(Yaml::as_str).collect()).unwrap_or_default();
            if labels != ["self-hosted", "sm-linux"] {
                problems.push(format!("ci.yml: job `fail-fast` must run on [self-hosted, sm-linux], not {labels:?}"));
            }
            if actions.as_str() != Some("write") {
                problems.push("ci.yml: job `fail-fast` needs `permissions.actions: write`".into());
            }
            if !runs.iter().any(|r| r.trim() == "ci/fail-fast.sh") {
                problems.push("ci.yml: job `fail-fast` must run ci/fail-fast.sh".into());
            }
            continue;
        }
        if !actions.is_badvalue() {
            problems.push(format!("ci.yml: job `{name}` sets `actions` permissions: only `fail-fast` cancels the run"));
        }
        if runs.iter().any(|r| r.contains("/cancel") || r.contains("cancel-run") || r.contains("fail-fast.sh")) {
            problems.push(format!("ci.yml: job `{name}` cancels the run itself, which marks it cancelled, not failed"));
        }
    }
    if !watcher {
        problems.push("ci.yml has no `fail-fast` job: a failure wouldn't stop the run".into());
    }
    problems
}

/// The release build tests run cargo themselves, so they alone get 5 minutes in the `ci` profile (D225); every other
/// test keeps the profile's 2. The override's filter must be the one `ci builds` runs.
pub fn check_build_test_limit(nextest_toml: &str) -> Vec<String> {
    let Ok(config) = nextest_toml.parse::<toml::Table>() else {
        return vec![".config/nextest.toml doesn't parse".into()];
    };
    let overrides = config
        .get("profile")
        .and_then(|p| p.get("ci"))
        .and_then(|p| p.get("overrides"))
        .and_then(|o| o.as_array())
        .cloned()
        .unwrap_or_default();
    let limit = |o: &toml::Value| {
        let t = o.get("slow-timeout")?;
        let period = t.get("period")?.as_str()?.strip_suffix('s')?.parse::<i64>().ok()?;
        Some(period * t.get("terminate-after")?.as_integer()?)
    };
    let mut problems = Vec::new();
    match overrides.as_slice() {
        [o] if o.get("filter").and_then(|f| f.as_str()) == Some(crate::tiers::RELEASE_BUILDS) => {
            if limit(o) != Some(300) {
                problems.push("the `ci` profile's release build tests must get 5 minutes".into());
            }
        }
        _ => problems.push(format!(
            "the `ci` profile must have one override, for `{}` (the release build tests) alone",
            crate::tiers::RELEASE_BUILDS
        )),
    }
    problems
}

pub fn check_timed_group(nextest_toml: &str) -> Vec<String> {
    use std::collections::BTreeSet;
    let terms = |filter: &str| -> BTreeSet<String> { filter.split('|').map(|t| t.trim().to_string()).collect() };
    let Ok(config) = nextest_toml.parse::<toml::Table>() else {
        return vec![".config/nextest.toml doesn't parse".into()];
    };
    let overrides = config
        .get("profile")
        .and_then(|p| p.get("it"))
        .and_then(|p| p.get("overrides"))
        .and_then(|o| o.as_array())
        .cloned()
        .unwrap_or_default();
    let group: BTreeSet<String> = overrides
        .iter()
        .filter(|o| o.get("test-group").and_then(|g| g.as_str()) == Some("timed"))
        .filter_map(|o| o.get("filter").and_then(|f| f.as_str()))
        .flat_map(terms)
        .collect();
    let timed = terms(crate::tiers::TIMED);
    if group == timed {
        Vec::new()
    } else {
        vec![format!(
            "tiers::TIMED is {timed:?} but the `timed` group of the `it` profile is {group:?}: keep them the same"
        )]
    }
}

fn normalize(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[derive(Debug, Clone, PartialEq)]
enum Value {
    Null,
    Bool(bool),
    Str(String),
}

impl Value {
    fn truthy(&self) -> bool {
        match self {
            Value::Null => false,
            Value::Bool(b) => *b,
            Value::Str(s) => !s.is_empty(),
        }
    }

    fn loose_eq(&self, other: &Value) -> bool {
        match (self, other) {
            (Value::Null, Value::Str(s)) | (Value::Str(s), Value::Null) => s.is_empty(),
            (a, b) => a == b,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Open,
    Close,
    And,
    Or,
    Eq,
    Ne,
    Str(String),
    Path(String),
}

fn tokenize(expr: &str) -> Result<Vec<Token>> {
    let chars: Vec<char> = expr.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        match c {
            ' ' | '\n' | '\t' => i += 1,
            '(' => {
                tokens.push(Token::Open);
                i += 1;
            }
            ')' => {
                tokens.push(Token::Close);
                i += 1;
            }
            '&' if next == Some('&') => {
                tokens.push(Token::And);
                i += 2;
            }
            '|' if next == Some('|') => {
                tokens.push(Token::Or);
                i += 2;
            }
            '=' if next == Some('=') => {
                tokens.push(Token::Eq);
                i += 2;
            }
            '!' if next == Some('=') => {
                tokens.push(Token::Ne);
                i += 2;
            }
            '\'' => {
                let start = i + 1;
                let end = chars[start..].iter().position(|&ch| ch == '\'').context("unterminated string")? + start;
                tokens.push(Token::Str(chars[start..end].iter().collect()));
                i = end + 1;
            }
            c if c.is_alphanumeric() || c == '_' => {
                let start = i;
                while i < chars.len() && (chars[i].is_alphanumeric() || matches!(chars[i], '_' | '.' | '-')) {
                    i += 1;
                }
                tokens.push(Token::Path(chars[start..i].iter().collect()));
            }
            other => bail!("unsupported character `{other}` in expression"),
        }
    }
    Ok(tokens)
}

struct Parser<'a> {
    tokens: Vec<Token>,
    pos: usize,
    ctx: &'a Context,
    vars: &'a Vars,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn or(&mut self) -> Result<Value> {
        let mut left = self.and()?;
        while self.peek() == Some(&Token::Or) {
            self.pos += 1;
            let right = self.and()?;
            left = Value::Bool(left.truthy() || right.truthy());
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Value> {
        let mut left = self.cmp()?;
        while self.peek() == Some(&Token::And) {
            self.pos += 1;
            let right = self.cmp()?;
            left = Value::Bool(left.truthy() && right.truthy());
        }
        Ok(left)
    }

    fn cmp(&mut self) -> Result<Value> {
        let left = self.primary()?;
        match self.peek() {
            Some(Token::Eq) => {
                self.pos += 1;
                let right = self.primary()?;
                Ok(Value::Bool(left.loose_eq(&right)))
            }
            Some(Token::Ne) => {
                self.pos += 1;
                let right = self.primary()?;
                Ok(Value::Bool(!left.loose_eq(&right)))
            }
            _ => Ok(left),
        }
    }

    fn primary(&mut self) -> Result<Value> {
        let token = self.tokens.get(self.pos).cloned().context("unexpected end of expression")?;
        self.pos += 1;
        match token {
            Token::Open => {
                let value = self.or()?;
                if self.tokens.get(self.pos) != Some(&Token::Close) {
                    bail!("missing `)`");
                }
                self.pos += 1;
                Ok(value)
            }
            Token::Str(s) => Ok(Value::Str(s)),
            Token::Path(p) => Ok(self.lookup(&p)),
            other => bail!("unexpected {other:?}"),
        }
    }

    fn lookup(&self, path: &str) -> Value {
        match path {
            "true" => return Value::Bool(true),
            "false" => return Value::Bool(false),
            _ => {}
        }
        if let Some(name) = path.strip_prefix("vars.") {
            return self.vars.0.get(name).map(|v| Value::Str(v.clone())).unwrap_or(Value::Null);
        }
        let Some(rest) = path.strip_prefix("github.") else {
            return Value::Null;
        };
        let mut node = &self.ctx.0;
        for part in rest.split('.') {
            node = &node[part];
        }
        match node {
            serde_json::Value::String(s) => Value::Str(s.clone()),
            serde_json::Value::Bool(b) => Value::Bool(*b),
            serde_json::Value::Null => Value::Null,
            other => Value::Str(other.to_string()),
        }
    }
}

pub fn evaluate(expr: &str, ctx: &Context, vars: &Vars) -> Result<bool> {
    if expr.trim().is_empty() {
        return Ok(true);
    }
    let mut parser = Parser { tokens: tokenize(expr)?, pos: 0, ctx, vars };
    let value = parser.or()?;
    if parser.pos != parser.tokens.len() {
        bail!("trailing tokens in `{expr}`");
    }
    Ok(value.truthy())
}

/// `cargo xtask ci-guard`.
pub fn run() -> Result<()> {
    let root = workspace_root();
    let ci = parse_workflow(&std::fs::read_to_string(root.join(".github/workflows/ci.yml"))?)?;
    let hosted = parse_workflow(&std::fs::read_to_string(root.join(".github/workflows/ci-github-hosted.yml"))?)?;
    let mut problems = check_self_hosted_jobs(&ci);
    let ci_text = std::fs::read_to_string(root.join(".github/workflows/ci.yml"))?;
    problems.extend(check_triggers(&ci_text));
    problems.extend(check_shards(&ci_text));
    let nextest = std::fs::read_to_string(root.join(".config/nextest.toml"))?;
    problems.extend(check_timed_group(&nextest));
    problems.extend(check_build_test_limit(&nextest));
    problems.extend(check_fail_fast(&ci_text));
    problems.extend(check_hosted_jobs(&hosted));
    problems.extend(check_release_workflow(&std::fs::read_to_string(root.join(".github/workflows/release.yml"))?));

    let all = Vars::from([("RACKHAND_CI_LINUX", "true"), ("RACKHAND_CI_DOCKER", "true"), ("RACKHAND_CI_KVM", "true")]);
    let mut names: Vec<String> = std::fs::read_dir(root.join("ci/fixtures"))?
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.strip_suffix(".json")).map(str::to_string))
        .collect();
    names.sort();
    for name in &names {
        let fixture = load_fixture(name)?;
        let ctx = Context::from_fixture(&fixture);
        let expect = &fixture["expect"];
        for job in &ci {
            let key = match job.name.as_str() {
                "perf" => "perf",
                "it-long" => "long",
                _ => "self_hosted",
            };
            let want = expect[key].as_bool().with_context(|| format!("{name}: expect.{key}"))?;
            let got = evaluate(&job.condition, &ctx, &all)?;
            if got != want {
                problems.push(format!("{name}: ci.yml job `{}` gives {got}, expected {want}", job.name));
            }
        }
        for job in &hosted {
            let on = evaluate(&job.condition, &ctx, &Vars::from([("RACKHAND_GITHUB_HOSTED", "true")]))?;
            let off = evaluate(&job.condition, &ctx, &Vars::new())?;
            if !on || off {
                problems
                    .push(format!("{name}: ci-github-hosted.yml job `{}` ignores RACKHAND_GITHUB_HOSTED", job.name));
            }
        }
        println!("{name}: as expected");
    }
    if problems.is_empty() {
        println!("{} fixtures, {} self-hosted and {} hosted jobs checked", names.len(), ci.len(), hosted.len());
        Ok(())
    } else {
        for p in &problems {
            println!("{p}");
        }
        bail!("{} workflow guard problem(s)", problems.len())
    }
}

/// What the release workflow may be (13, D90): built by a tag or by hand, on this repository's runners behind the same guards
/// as CI, reading the source and nothing more, and holding no secret. The artifacts leave unsigned and the maintainer signs
/// them offline; no job or step can hold a signing key if none can name a secret.
pub fn check_release_workflow(text: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let lower = text.to_ascii_lowercase();
    for needle in ["secrets.", "secrets[", "secrets:", "github_token", "signing_key", "minisign"] {
        if lower.contains(needle) {
            problems
                .push(format!("release.yml mentions `{needle}`: no job or step may hold a secret or a signing key"));
        }
    }
    let Ok(docs) = YamlLoader::load_from_str(text) else {
        problems.push("release.yml isn't YAML".into());
        return problems;
    };
    let Some(doc) = docs.first() else {
        problems.push("release.yml is empty".into());
        return problems;
    };
    match &doc["on"] {
        Yaml::Hash(triggers) => {
            for key in triggers.keys() {
                if !matches!(key.as_str(), Some("push" | "workflow_dispatch")) {
                    problems.push(format!(
                        "release.yml is triggered by `{}`: only a tag push or a manual run may build a release",
                        key.as_str().unwrap_or("?")
                    ));
                }
            }
            let pushes = triggers.contains_key(&Yaml::String("push".into()));
            if pushes && !matches!(&doc["on"]["push"]["tags"], Yaml::Array(t) if !t.is_empty()) {
                problems.push("release.yml's push trigger must name tags".into());
            }
        }
        _ => problems.push("release.yml has no triggers".into()),
    }
    let read_only = matches!(&doc["permissions"], Yaml::Hash(h)
        if h.len() == 1 && h.get(&Yaml::String("contents".into())).and_then(Yaml::as_str) == Some("read"));
    if !read_only {
        problems.push("release.yml's permissions must be exactly `contents: read`".into());
    }
    match parse_workflow(text) {
        Ok(jobs) if !jobs.is_empty() => {
            problems
                .extend(check_self_hosted_jobs(&jobs).into_iter().map(|p| p.replace("in ci.yml", "in release.yml")));
        }
        Ok(_) => problems.push("release.yml has no jobs".into()),
        Err(e) => problems.push(format!("release.yml: {e}")),
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release_workflow() -> String {
        std::fs::read_to_string(crate::workspace_root().join(".github/workflows/release.yml")).unwrap()
    }

    /// D90: no CI job or run step ever holds a signing key, so the release workflow names no secret and has nothing
    /// beyond read access to the source; it can only run for a tag or by hand, on the guarded runners.
    #[test]
    fn release_workflow_uses_no_secrets() {
        let text = release_workflow();
        assert_eq!(check_release_workflow(&text), Vec::<String>::new());
        assert!(!text.contains("secrets"), "not even in a comment");
        // each way of breaking it is found
        let with = |from: &str, to: &str| {
            let changed = text.replace(from, to);
            assert_ne!(changed, text, "{from:?} isn't in the workflow");
            check_release_workflow(&changed)
        };
        assert!(
            with(
                "      - uses: actions/checkout",
                "      - env: { KEY: ${{ secrets.SIGNING_KEY }} }\n        uses: actions/checkout"
            )
            .iter()
            .any(|p| p.contains("secrets."))
        );
        assert!(
            with("  workflow_dispatch:", "  workflow_dispatch:\n  pull_request:")
                .iter()
                .any(|p| p.contains("pull_request"))
        );
        assert!(with("  contents: read", "  contents: write").iter().any(|p| p.contains("permissions")));
        assert!(
            with("    if: ${{ (github.repository", "    if: ${{ (true || github.repository")
                .iter()
                .any(|p| p.contains("fork guard"))
        );
        assert!(with("    tags:", "    branches:").iter().any(|p| p.contains("tags")));
        assert!(
            with("run: cargo xtask release build", "run: minisign -S -m dist/*").iter().any(|p| p.contains("minisign"))
        );
        // a workflow that isn't one of these at all
        assert!(!check_release_workflow("on: [push]\njobs: {}\n").is_empty());
    }

    /// D234: the second build is compared with the files that are uploaded, not with a build of its own.
    #[test]
    fn release_workflow_compares_the_files_it_uploads() {
        let text = release_workflow();
        let docs = YamlLoader::load_from_str(&text).unwrap();
        let steps = docs[0]["jobs"]["artifacts"]["steps"].as_vec().unwrap();
        let at = |needle: &str| {
            steps.iter().position(|s| s["run"].as_str().is_some_and(|r| r.starts_with(needle))).unwrap_or_else(|| {
                panic!("no step runs `{needle}`");
            })
        };
        let build = at("cargo xtask release build --out dist ");
        let repro = at("cargo xtask release repro --against dist");
        let upload = steps.iter().position(|s| s["with"]["path"].as_str() == Some("dist/")).unwrap();
        assert!(build < repro && repro < upload, "built, compared, and only then uploaded");
    }

    fn upstream_push() -> Context {
        Context::from_fixture(&load_fixture("push-upstream").unwrap())
    }

    fn all_vars() -> Vars {
        Vars::from([("RACKHAND_CI_LINUX", "true"), ("RACKHAND_CI_DOCKER", "true"), ("RACKHAND_CI_KVM", "true")])
    }

    fn ci_jobs() -> Vec<Job> {
        let root = crate::workspace_root();
        parse_workflow(&std::fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap()).unwrap()
    }

    #[test]
    fn fork_pull_request_does_not_run_self_hosted() {
        let ctx = Context::from_fixture(&load_fixture("pr-from-fork").unwrap());
        for job in ci_jobs() {
            assert!(!evaluate(&job.condition, &ctx, &all_vars()).unwrap(), "job {} would run", job.name);
        }
    }

    #[test]
    fn upstream_push_and_same_repo_pr_run_self_hosted() {
        for fixture in ["push-upstream", "pr-same-repo"] {
            let ctx = Context::from_fixture(&load_fixture(fixture).unwrap());
            for job in ci_jobs().into_iter().filter(|j| j.name != "perf" && j.name != "it-long") {
                assert!(evaluate(&job.condition, &ctx, &all_vars()).unwrap(), "{fixture}: job {} skipped", job.name);
            }
        }
    }

    #[test]
    fn push_in_a_fork_does_not_run_self_hosted() {
        let ctx = Context::from_fixture(&load_fixture("push-fork").unwrap());
        for job in ci_jobs() {
            assert!(!evaluate(&job.condition, &ctx, &all_vars()).unwrap(), "job {} would run", job.name);
        }
    }

    #[test]
    fn hosted_copy_runs_only_with_variable_true() {
        let root = crate::workspace_root();
        let hosted =
            parse_workflow(&std::fs::read_to_string(root.join(".github/workflows/ci-github-hosted.yml")).unwrap())
                .unwrap();
        assert!(!hosted.is_empty());
        let ctx = upstream_push();
        for job in &hosted {
            assert!(!evaluate(&job.condition, &ctx, &Vars::new()).unwrap());
            assert!(!evaluate(&job.condition, &ctx, &Vars::from([("RACKHAND_GITHUB_HOSTED", "false")])).unwrap());
            assert!(evaluate(&job.condition, &ctx, &Vars::from([("RACKHAND_GITHUB_HOSTED", "true")])).unwrap());
        }
    }

    /// D218: one run per push, and only pull request runs cancel older ones.
    #[test]
    fn ci_runs_once_per_push() {
        let root = crate::workspace_root();
        let text = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
        assert_eq!(check_triggers(&text), Vec::<String>::new());
    }

    #[test]
    fn ci_runs_every_part_and_its_shards_cover_the_tiers() {
        let text = std::fs::read_to_string(crate::workspace_root().join(".github/workflows/ci.yml")).unwrap();
        assert_eq!(check_shards(&text), Vec::<String>::new());
    }

    #[test]
    fn push_to_every_branch_or_cancelling_main_is_reported() {
        let jobs = "jobs: {}\n";
        let good = "on:\n  push:\n    branches: [main]\n  pull_request:\nconcurrency:\n  group: x\n  \
                    cancel-in-progress: ${{ github.event_name == 'pull_request' }}\n";
        assert!(check_triggers(&format!("{good}{jobs}")).is_empty());
        let every_branch = good.replace("    branches: [main]\n", "");
        assert_eq!(check_triggers(&format!("{every_branch}{jobs}")).len(), 1);
        let cancels_main = good.replace("${{ github.event_name == 'pull_request' }}", "true");
        assert_eq!(check_triggers(&format!("{cancels_main}{jobs}")).len(), 1);
        let no_pr = good.replace("  pull_request:\n", "");
        assert_eq!(check_triggers(&format!("{no_pr}{jobs}")).len(), 1);
    }

    /// The long tests run before every release (a `v*` tag) and at the end of a set of feature changes (a manual run
    /// that asks for them), and on nothing else.
    #[test]
    fn long_tests_run_at_a_release_or_when_asked() {
        let jobs = ci_jobs();
        let long = jobs.iter().find(|j| j.name == "it-long").expect("ci.yml has an it-long job");
        for fixture in ["push-upstream", "pr-same-repo", "schedule", "workflow-dispatch"] {
            let ctx = Context::from_fixture(&load_fixture(fixture).unwrap());
            assert!(!evaluate(&long.condition, &ctx, &all_vars()).unwrap(), "{fixture} runs the long tests");
        }
        for fixture in ["workflow-dispatch-long", "push-release-tag"] {
            let ctx = Context::from_fixture(&load_fixture(fixture).unwrap());
            for job in jobs.iter().filter(|j| j.name != "perf") {
                assert!(evaluate(&job.condition, &ctx, &all_vars()).unwrap(), "{fixture} skips {}", job.name);
            }
        }
        let plain = "on: push\njobs:\n  it-long:\n    runs-on: [self-hosted, sm-linux-docker]\n    if: ${{ (GUARD) && vars.RACKHAND_CI_DOCKER == 'true' }}\n    steps:\n      - run: echo\n"
            .replace("GUARD", GUARD);
        assert_eq!(check_self_hosted_jobs(&parse_workflow(&plain).unwrap()).len(), 1, "an it-long job on every run");
    }

    #[test]
    fn job_without_guard_is_reported() {
        let workflow =
            "on: push\njobs:\n  sneaky:\n    runs-on: [self-hosted, sm-linux]\n    steps:\n      - run: echo hi\n";
        let jobs = parse_workflow(workflow).unwrap();
        let problems = check_self_hosted_jobs(&jobs);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("sneaky"));
    }

    fn ci_text() -> String {
        std::fs::read_to_string(crate::workspace_root().join(".github/workflows/ci.yml")).unwrap()
    }

    /// D226: the watcher alone cancels the run, from the smallest runner; a test job that cancels the run itself, or a
    /// missing watcher, is reported.
    #[test]
    fn only_the_watcher_cancels_the_run() {
        let text = ci_text();
        assert_eq!(check_fail_fast(&text), Vec::<String>::new());
        let with = |from: &str, to: &str| {
            let changed = text.replacen(from, to, 1);
            assert_ne!(changed, text, "{from:?} isn't in ci.yml");
            check_fail_fast(&changed)
        };
        // a test job that cancels the run in a step of its own, with the permission to
        let cancels = with(
            "      - name: cargo xtask ci builds\n",
            "      - name: Fail fast\n        if: failure()\n        run: curl -X POST .../cancel\n      - name: cargo xtask ci builds\n",
        );
        assert!(cancels.iter().any(|p| p.contains("job `builds` cancels")), "{cancels:?}");
        let allowed = with(
            "    env:\n      RACKHAND_RELEASE_BUILD_DIR",
            "    permissions:\n      actions: write\n    env:\n      RACKHAND_RELEASE_BUILD_DIR",
        );
        assert!(allowed.iter().any(|p| p.contains("job `builds` sets `actions`")), "{allowed:?}");
        // the watcher on a large runner, without its permission, or gone
        assert_eq!(
            with(
                "  fail-fast:\n    runs-on: [self-hosted, sm-linux]\n",
                "  fail-fast:\n    runs-on: [self-hosted, sm-linux-docker-large]\n"
            )
            .len(),
            1
        );
        assert_eq!(with("      actions: write # lists", "      actions: read # lists").len(), 1);
        assert!(with("  fail-fast:\n", "  watch:\n").iter().any(|p| p.contains("no `fail-fast` job")));
    }

    /// D225: the release build tests get 5 minutes in the `ci` profile, and nothing else does.
    #[test]
    fn only_the_release_build_tests_get_five_minutes() {
        let toml = std::fs::read_to_string(crate::workspace_root().join(".config/nextest.toml")).unwrap();
        assert_eq!(check_build_test_limit(&toml), Vec::<String>::new());
        let with = |from: &str, to: &str| {
            let changed = toml.replacen(from, to, 1);
            assert_ne!(changed, toml, "{from:?} isn't in nextest.toml");
            check_build_test_limit(&changed)
        };
        assert_eq!(with("terminate-after = 5 }\n\n[profile.it]", "terminate-after = 2 }\n\n[profile.it]").len(), 1);
        assert_eq!(with("filter = 'package(rackhand-release) & binary(release_build)'", "filter = 'all()'").len(), 1);
    }

    #[test]
    fn jobs_skip_when_runner_variable_unset() {
        let ctx = upstream_push();
        let vars = Vars::from([("RACKHAND_CI_LINUX", "true"), ("RACKHAND_CI_DOCKER", "true")]);
        for job in ci_jobs() {
            let runs = evaluate(&job.condition, &ctx, &vars).unwrap();
            let kvm = job.labels.iter().any(|l| l == "sm-linux-kvm");
            assert_eq!(runs, !kvm && job.name != "perf" && job.name != "it-long", "job {}", job.name);
        }
    }

    /// A job that runs a script of this repository needs the repository: a runner starts with an empty workspace.
    #[test]
    fn jobs_that_run_repository_scripts_check_out_first() {
        let root = crate::workspace_root();
        for file in ["ci.yml", "ci-github-hosted.yml", "release.yml"] {
            let text = std::fs::read_to_string(root.join(".github/workflows").join(file)).unwrap();
            let docs = YamlLoader::load_from_str(&text).unwrap();
            let Yaml::Hash(jobs) = &docs[0]["jobs"] else { panic!("{file} has no jobs") };
            for (name, job) in jobs {
                let steps = job["steps"].as_vec().unwrap();
                let checkout =
                    steps.iter().position(|s| s["uses"].as_str().is_some_and(|u| u.starts_with("actions/checkout@")));
                let script = steps
                    .iter()
                    .position(|s| s["run"].as_str().is_some_and(|r| r.contains("ci/") || r.contains("cargo xtask")));
                if let Some(script) = script {
                    assert!(
                        checkout.is_some_and(|c| c < script),
                        "{file}: job {name:?} runs a script with no checkout"
                    );
                }
            }
        }
    }

    /// D219: cargo-nextest and cargo-deny come from pinned release archives, checked by SHA-256 before anything is
    /// installed. A download that doesn't match the pin (here a stand-in archive) stops the job and installs nothing.
    #[cfg(unix)]
    #[test]
    fn prebuilt_tool_whose_checksum_differs_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("rackhand-toolchain-sum-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (cargo_home, rustup_home) = (dir.join("cargo"), dir.join("rustup"));
        std::fs::create_dir_all(cargo_home.join("bin")).unwrap();
        std::fs::create_dir_all(&rustup_home).unwrap();
        let rustup = cargo_home.join("bin/rustup");
        std::fs::write(&rustup, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&rustup, std::fs::Permissions::from_mode(0o755)).unwrap();
        // an archive with the right layout and a binary that would print the pinned version, but other bytes
        let stage = dir.join("stage");
        std::fs::create_dir_all(&stage).unwrap();
        let fake = stage.join("cargo-nextest");
        std::fs::write(&fake, "#!/bin/sh\necho 'cargo-nextest 0.9.154'\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let archive = dir.join("cargo-nextest.tar.gz");
        let tar = std::process::Command::new("tar")
            .arg("-czf")
            .arg(&archive)
            .arg("-C")
            .arg(&stage)
            .arg("cargo-nextest")
            .status()
            .unwrap();
        assert!(tar.success());
        let out = std::process::Command::new("bash")
            .arg(crate::workspace_root().join("ci/setup-toolchain.sh"))
            .arg("nextest")
            .env("CARGO_HOME", &cargo_home)
            .env("RUSTUP_HOME", &rustup_home)
            .env("HOME", dir.join("home"))
            .env("RACKHAND_NEXTEST_URL", format!("file://{}", archive.display()))
            .env_remove("GITHUB_PATH")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "a mismatched archive was accepted: {stderr}");
        assert!(stderr.contains("FAILED"), "no checksum failure reported: {stderr}");
        assert!(!cargo_home.join("bin/cargo-nextest").exists(), "something was installed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Concurrent jobs of one repository share a runner's cache, and rustup breaks an install that another one runs
    /// into (D216).
    #[cfg(unix)]
    #[test]
    fn toolchain_installs_sharing_a_cache_wait_for_each_other() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("rackhand-toolchain-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (cargo_home, rustup_home) = (dir.join("cargo"), dir.join("rustup"));
        std::fs::create_dir_all(cargo_home.join("bin")).unwrap();
        std::fs::create_dir_all(&rustup_home).unwrap();
        // a stand-in rustup that fails when another one is at work in the same RUSTUP_HOME
        let rustup = cargo_home.join("bin/rustup");
        std::fs::write(
            &rustup,
            "#!/bin/sh\nset -e\nmkdir \"$RUSTUP_HOME/busy\"\nsleep 1\nrmdir \"$RUSTUP_HOME/busy\"\necho ran >> \"$RUSTUP_HOME/runs\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&rustup, std::fs::Permissions::from_mode(0o755)).unwrap();
        let jobs: Vec<_> = (0..3)
            .map(|n| {
                std::process::Command::new("bash")
                    .arg(crate::workspace_root().join("ci/setup-toolchain.sh"))
                    .env("CARGO_HOME", &cargo_home)
                    .env("RUSTUP_HOME", &rustup_home)
                    .env("HOME", dir.join(format!("home{n}")))
                    .env_remove("GITHUB_PATH")
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .unwrap()
            })
            .collect();
        for job in jobs {
            let out = job.wait_with_output().unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        }
        assert_eq!(std::fs::read_to_string(rustup_home.join("runs")).unwrap().lines().count(), 3);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    const SHARDED: &str = r#"
jobs:
  lint: { runs-on: x, steps: [ { run: "cargo xtask ci lint" } ] }
  clippy: { runs-on: x, steps: [ { run: "cargo xtask ci clippy" } ] }
  unit: { runs-on: x, steps: [ { run: "cargo xtask ci unit" } ] }
  builds: { runs-on: x, steps: [ { run: "cargo xtask ci builds" } ] }
  it-build: { runs-on: x, steps: [ { run: "cargo xtask ci it-build /cache/it" } ] }
  it:
    runs-on: x
    strategy: { fail-fast: true, matrix: { shard: [1, 2, 3] } }
    steps: [ { run: "./it/xtask ci it --archive it/it.tar.zst --bins it/bins --partition count:${{ matrix.shard }}/3" } ]
  it-timed:
    runs-on: x
    strategy: { fail-fast: true, matrix: { shard: [1, 2] } }
    steps: [ { run: "./it/xtask ci it --archive it/it.tar.zst --bins it/bins --timed --partition count:${{ matrix.shard }}/2" } ]
  it-long:
    runs-on: x
    strategy: { fail-fast: true, matrix: { shard: [1, 2] } }
    steps: [ { run: "./it/xtask ci it --archive it/it.tar.zst --bins it/bins --long --partition count:${{ matrix.shard }}/2" } ]
"#;

    #[test]
    fn shards_that_miss_tests_or_a_part_are_reported() {
        assert_eq!(check_shards(SHARDED), Vec::<String>::new());
        let cases = [
            ("no unit job", SHARDED.replace("cargo xtask ci unit", "echo")),
            ("a shard missing", SHARDED.replace("shard: [1, 2, 3]", "shard: [1, 3]")),
            ("a fixed partition", SHARDED.replace("count:${{ matrix.shard }}/2", "count:1/2")),
            ("no timed job", SHARDED.replace(" --timed", "")),
            ("no long job", SHARDED.replace(" --long", "")),
            (
                "fail-fast off",
                SHARDED.replace(
                    "{ fail-fast: true, matrix: { shard: [1, 2, 3] } }",
                    "{ fail-fast: false, matrix: { shard: [1, 2, 3] } }",
                ),
            ),
        ];
        for (what, text) in cases {
            assert!(!check_shards(&text).is_empty(), "{what} was not reported");
        }
    }

    #[test]
    fn the_timed_filter_is_the_nextest_timed_group() {
        let real = std::fs::read_to_string(workspace_root().join(".config/nextest.toml")).unwrap();
        assert_eq!(check_timed_group(&real), Vec::<String>::new());
        let more = real.replace("filter = 'test(offline::)'", "filter = 'test(offline::) | test(soak::)'");
        assert!(!check_timed_group(&more).is_empty(), "a test added to the timed group was not reported");
        let fewer =
            real.replace("test(probe_hub::) | test(callouts::) | test(checks::)", "test(probe_hub::) | test(checks::)");
        assert!(!check_timed_group(&fewer).is_empty(), "a test taken out of the timed group was not reported");
    }
}

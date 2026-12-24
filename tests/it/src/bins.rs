//! The builds of workspace binaries the integration tests use, as `tests/it/bins.txt` lists them (D220). Standard
//! library only: `cargo xtask it-bins` includes this file too, so both read the list the same way.

/// One build of a workspace binary the tests use: a line of `tests/it/bins.txt` (D220).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Build {
    pub package: String,
    /// A binary's name, or `example:<name>`.
    pub target: String,
    pub musl: bool,
    pub features: Option<String>,
    /// A variable set in the build's environment, and its value: a lab build told it is a newer release.
    pub env: Option<(String, String)>,
}

impl Build {
    pub fn new(package: &str, target: &str, musl: bool, features: Option<&str>, env: Option<(&str, &str)>) -> Build {
        Build {
            package: package.into(),
            target: target.into(),
            musl,
            features: features.map(Into::into),
            env: env.map(|(k, v)| (k.into(), v.into())),
        }
    }

    /// The build a line of `bins.txt` describes; `None` for a comment, a blank line or a malformed one.
    pub fn parse(line: &str) -> Option<Build> {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [package, target, platform, features, env] = fields[..] else { return None };
        if package.starts_with('#') {
            return None;
        }
        let musl = match platform {
            "host" => false,
            "musl" => true,
            _ => return None,
        };
        let features = (features != "-").then_some(features);
        let env = match env {
            "-" => None,
            e => Some(e.split_once('=')?),
        };
        Some(Build::new(package, target, musl, features, env))
    }

    /// Its line in `bins.txt`.
    pub fn line(&self) -> String {
        let platform = if self.musl { "musl" } else { "host" };
        let features = self.features.as_deref().unwrap_or("-");
        let env = self.env.as_ref().map(|(k, v)| format!("{k}={v}")).unwrap_or_else(|| "-".into());
        format!("{} {} {platform} {features} {env}", self.package, self.target)
    }

    /// The file it is kept under in a `RACKHAND_IT_BINS` directory.
    pub fn file_name(&self) -> String {
        self.line().replace(' ', "~").replace(':', "-").replace(',', "+")
    }

    /// The arguments to `cargo build` that make it.
    pub fn cargo_args(&self) -> Vec<String> {
        let mut args = vec!["-p".to_string(), self.package.clone()];
        match self.target.strip_prefix("example:") {
            Some(example) => args.extend(["--example".into(), example.into()]),
            None => args.extend(["--bin".into(), self.target.clone()]),
        }
        if self.musl {
            args.extend(["--target".into(), "x86_64-unknown-linux-musl".into()]);
        }
        if let Some(f) = &self.features {
            args.extend(["--features".into(), f.clone()]);
        }
        if let Some((k, v)) = &self.env {
            args.extend(["--config".into(), format!("env.{k}=\"{v}\"")]);
        }
        args
    }
}

/// The builds `bins.txt` lists.
pub fn listed() -> Vec<Build> {
    include_str!("../bins.txt").lines().filter_map(Build::parse).collect()
}

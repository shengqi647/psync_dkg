use std::fs::File;
use std::io::Read;
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use fnv::FnvHashMap as HashMap;
use serde::{Deserialize, Serialize};
use types::Replica;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LatencyConfig {
    #[serde(default)]
    pub default_latency_ms: u64,
    #[serde(default)]
    pub node_regions: HashMap<Replica, String>,
    #[serde(default)]
    pub region_latencies_ms: HashMap<String, HashMap<String, u64>>,
    #[serde(default)]
    pub link_latencies_ms: HashMap<Replica, HashMap<Replica, u64>>,
}

impl LatencyConfig {
    pub fn from_path<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path_ref = path.as_ref();
        let extension = path_ref
            .extension()
            .and_then(|ext| ext.to_str())
            .map(|ext| ext.to_ascii_lowercase())
            .ok_or_else(|| anyhow!("latency config must have a file extension"))?;

        match extension.as_str() {
            "json" => Self::from_json(path_ref),
            "toml" => Self::from_toml(path_ref),
            "yaml" | "yml" => Self::from_yaml(path_ref),
            x => bail!("unsupported latency config extension: {}", x),
        }
    }

    pub fn peer_latencies(&self, from: Replica, num_nodes: usize) -> Result<HashMap<Replica, u64>> {
        let mut latencies = HashMap::default();
        for to in 0..num_nodes {
            let to = to as Replica;
            latencies.insert(to, self.resolve_latency_ms(from, to)?);
        }
        Ok(latencies)
    }

    pub fn resolve_latency_ms(&self, from: Replica, to: Replica) -> Result<u64> {
        if let Some(ms) = self
            .link_latencies_ms
            .get(&from)
            .and_then(|row| row.get(&to))
            .copied()
        {
            return Ok(ms);
        }

        match (self.node_regions.get(&from), self.node_regions.get(&to)) {
            (Some(from_region), Some(to_region)) => {
                if let Some(ms) = self
                    .region_latencies_ms
                    .get(from_region)
                    .and_then(|row| row.get(to_region))
                    .copied()
                {
                    return Ok(ms);
                }

                bail!(
                    "missing region latency from '{}' to '{}'",
                    from_region,
                    to_region
                );
            }
            (None, None) => Ok(self.default_latency_ms),
            (None, Some(_)) => bail!("node {} is missing a region assignment", from),
            (Some(_), None) => bail!("node {} is missing a region assignment", to),
        }
    }

    fn from_json(path: &Path) -> Result<Self> {
        let file = File::open(path)
            .with_context(|| format!("failed to open latency config {:?}", path))?;
        serde_json::from_reader(file)
            .with_context(|| format!("failed to parse JSON latency config {:?}", path))
    }

    fn from_yaml(path: &Path) -> Result<Self> {
        let file = File::open(path)
            .with_context(|| format!("failed to open latency config {:?}", path))?;
        serde_yaml::from_reader(file)
            .with_context(|| format!("failed to parse YAML latency config {:?}", path))
    }

    fn from_toml(path: &Path) -> Result<Self> {
        let mut file = File::open(path)
            .with_context(|| format!("failed to open latency config {:?}", path))?;
        let mut buf = String::new();
        file.read_to_string(&mut buf)
            .with_context(|| format!("failed to read latency config {:?}", path))?;
        toml::from_str(&buf)
            .with_context(|| format!("failed to parse TOML latency config {:?}", path))
    }
}

#[cfg(test)]
mod tests {
    use super::LatencyConfig;

    #[test]
    fn resolves_link_override_before_region_default() {
        let cfg: LatencyConfig = serde_yaml::from_str(
            r#"
default_latency_ms: 5
node_regions:
  0: singapore
  1: singapore
  2: oregon
region_latencies_ms:
  singapore:
    singapore: 0
    oregon: 100
  oregon:
    singapore: 120
    oregon: 0
link_latencies_ms:
  0:
    2: 33
"#,
        )
        .unwrap();

        assert_eq!(cfg.resolve_latency_ms(0, 2).unwrap(), 33);
        assert_eq!(cfg.resolve_latency_ms(0, 1).unwrap(), 0);
        assert_eq!(cfg.resolve_latency_ms(2, 0).unwrap(), 120);
    }

    #[test]
    fn falls_back_to_default_without_regions() {
        let cfg: LatencyConfig = serde_yaml::from_str(
            r#"
default_latency_ms: 7
"#,
        )
        .unwrap();

        assert_eq!(cfg.resolve_latency_ms(0, 1).unwrap(), 7);
    }
}

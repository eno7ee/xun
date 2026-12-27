//! Geo asset loading and caching behind `geoip:`/`geosite:` patterns.

use super::domain::GeoSiteIndex;
use super::ip::{IpNet, ipnet_from_geo_cidr_ref};
use crate::config::RoutingConfig;
use crate::error::{ProxyError, ProxyResult};
use crate::geodata;

use std::collections::{HashMap, hash_map::Entry};
use std::path::PathBuf;
use std::sync::Arc;

/// Geo asset location for `geoip:`/`geosite:` patterns:
/// `routing.geoAssetDir`, then `XUN_LOCATION_ASSET`, then `XRAY_LOCATION_ASSET`.
pub(crate) fn resolve_geo_asset_dir(config: &RoutingConfig) -> Option<PathBuf> {
    if let Some(dir) = config.geo_asset_dir.as_deref().filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    std::env::var_os("XUN_LOCATION_ASSET")
        .or_else(|| std::env::var_os("XRAY_LOCATION_ASSET"))
        .map(PathBuf::from)
}

/// Loaded-and-cached geo databases behind `geoip:<cc>` / `geosite:<tag>`.
/// Each section is decoded and converted once on first reference, then
/// shared by every rule that references it.
#[derive(Default)]
pub(crate) struct GeoAssets {
    /// Asset directory (see [`resolve_geo_asset_dir`]).
    dir: Option<PathBuf>,
    /// Raw payloads and section indexes shared during matcher compilation.
    files: HashMap<&'static str, geodata::GeoFile>,
    sites: HashMap<String, Arc<GeoSiteIndex>>,
    nets: HashMap<String, Arc<Vec<IpNet>>>,
}

impl GeoAssets {
    /// Assets resolved against `dir` (see [`resolve_geo_asset_dir`]);
    /// `None` only makes sense when no rule can reference geo patterns.
    pub(crate) fn with_dir(dir: Option<PathBuf>) -> Self {
        Self {
            dir,
            ..Self::default()
        }
    }
    /// Load (or fetch from cache) the `geosite:<tag>` section.
    pub(crate) fn site(&mut self, tag: &str) -> ProxyResult<Arc<GeoSiteIndex>> {
        let key = tag.to_uppercase();
        if let Some(cached) = self.sites.get(&key) {
            return Ok(Arc::clone(cached));
        }
        let file = self.read_asset("geosite.dat", &format!("geosite:{tag}"))?;
        let Some(domains) = file.domains(&key)? else {
            return Err(ProxyError::Config(format!(
                "geo database: geosite.dat has no section for {key:?}"
            )));
        };
        let shared = Arc::new(GeoSiteIndex::build(domains)?);
        self.sites.insert(key, Arc::clone(&shared));
        Ok(shared)
    }

    /// Load (or fetch from cache) the `geoip:<cc>` section.
    pub(crate) fn country(&mut self, cc: &str) -> ProxyResult<Arc<Vec<IpNet>>> {
        let key = cc.to_uppercase();
        if let Some(cached) = self.nets.get(&key) {
            return Ok(Arc::clone(cached));
        }
        let file = self.read_asset("geoip.dat", &format!("geoip:{cc}"))?;
        let Some(cidrs) = file.cidrs(&key)? else {
            return Err(ProxyError::Config(format!(
                "geo database: geoip.dat has no section for {key:?}"
            )));
        };
        let mut nets = Vec::with_capacity(cidrs.len());
        for cidr in &cidrs {
            nets.push(ipnet_from_geo_cidr_ref(cidr)?);
        }
        let shared = Arc::new(nets);
        self.nets.insert(key, Arc::clone(&shared));
        Ok(shared)
    }

    fn read_asset(
        &mut self,
        file: &'static str,
        pattern: &str,
    ) -> ProxyResult<&mut geodata::GeoFile> {
        let slot = match self.files.entry(file) {
            Entry::Occupied(entry) => return Ok(entry.into_mut()),
            Entry::Vacant(entry) => entry,
        };
        let dir = self.dir.as_ref().ok_or_else(|| {
            ProxyError::Config(format!(
                "{pattern} needs geo assets but no directory is configured; \
                 set routing.geoAssetDir or XUN_LOCATION_ASSET"
            ))
        })?;
        let path = dir.join(file);
        let bytes = std::fs::read(&path).map_err(|e| {
            ProxyError::Config(format!("{pattern}: failed to read {}: {e}", path.display()))
        })?;
        Ok(slot.insert(geodata::GeoFile::new(bytes)))
    }
}

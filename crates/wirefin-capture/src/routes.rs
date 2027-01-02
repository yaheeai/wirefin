//! Numeric route lookups consult the local routing table without sending probes.
//!
//! [`Routes::probe`] spawns short-lived system tools and blocks until they exit, so
//! UI callers must run it on a background thread. `Routes::default()` is free and
//! falls back to the platform default-interface ranking.
use crate::InterfaceInfo;
use crate::platform::{
    DefaultRouteHint, detect_default_route_hint, pick_default_interface_with_hint,
};
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Routes {
    hint: DefaultRouteHint,
    v4: Option<String>,
    v6: Option<String>,
    default: Option<String>,
    clash: bool,
    proxy: Option<bool>,
}

fn output(program: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(program)
        .args(args)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}
fn route(addr: &str) -> Option<String> {
    if cfg!(target_os = "macos") {
        let mut args = vec!["-n", "get"];
        if addr.contains(':') {
            args.push("-inet6");
        }
        args.push(addr);
        output("/sbin/route", &args)?.lines().find_map(|l| {
            l.trim()
                .strip_prefix("interface: ")
                .map(|s| s.trim().to_owned())
        })
    } else if cfg!(target_os = "linux") {
        let args = [
            "-o",
            "route",
            if addr == "default" { "show" } else { "get" },
            addr,
        ];
        let s = output("/usr/sbin/ip", &args).or_else(|| output("/usr/bin/ip", &args))?;
        s.split_whitespace()
            .skip_while(|x| *x != "dev")
            .nth(1)
            .map(str::to_owned)
    } else {
        None
    }
}
fn tunnel(s: &str) -> bool {
    ["utun", "tun", "wg", "ppp", "clash", "mihomo"]
        .iter()
        .any(|prefix| s.to_ascii_lowercase().starts_with(prefix))
}
impl Routes {
    pub fn probe() -> Self {
        let hint = detect_default_route_hint();
        if !cfg!(any(target_os = "macos", target_os = "linux")) {
            return Self {
                hint,
                ..Self::default()
            };
        }
        let proxy = if cfg!(target_os = "macos") {
            output("/usr/sbin/scutil", &["--proxy"]).map(|s| {
                s.lines().any(|l| {
                    l.split_once(':').is_some_and(|(k, v)| {
                        matches!(
                            k.trim(),
                            "HTTPEnable"
                                | "HTTPSEnable"
                                | "SOCKSEnable"
                                | "ProxyAutoConfigEnable"
                                | "ProxyAutoDiscoveryEnable"
                        ) && v.trim() == "1"
                    })
                })
            })
        } else {
            None
        };
        Self {
            hint,
            v4: route("1.1.1.1"),
            v6: route("2606:4700:4700::1111"),
            default: route("default"),
            proxy,
            clash: output(
                "/usr/bin/pgrep",
                &["-ix", "verge-mihomo|mihomo|clash|clash-meta|clash-verge"],
            )
            .is_some(),
        }
    }
    fn active<'a>(&'a self, list: &'a [InterfaceInfo]) -> impl Iterator<Item = &'a String> {
        [&self.v4, &self.v6, &self.default]
            .into_iter()
            .flatten()
            .filter(|s| {
                list.iter()
                    .any(|i| i.name == **s && i.is_up && i.is_running && !i.is_loopback)
            })
    }
    /// A routed, running tunnel wins because it carries the traffic the user sees.
    /// Everything else keeps the platform ranking (default route, physical NIC first),
    /// which also covers Windows where device names carry no tunnel prefix.
    pub fn recommend(&self, list: &[InterfaceInfo]) -> String {
        self.active(list)
            .find(|s| tunnel(s))
            .cloned()
            .unwrap_or_else(|| pick_default_interface_with_hint(list, &self.hint))
    }
    pub fn pair(&self, list: &[InterfaceInfo]) -> Option<(String, String)> {
        let tun = self.active(list).find(|s| tunnel(s))?;
        let wan = self.active(list).find(|s| !tunnel(s))?;
        Some((tun.clone(), wan.clone()))
    }
    pub fn label(&self, i: &InterfaceInfo) -> String {
        if tunnel(&i.name)
            && i.is_up
            && i.is_running
            && [&self.v4, &self.v6, &self.default]
                .into_iter()
                .flatten()
                .any(|s| s == &i.name)
        {
            format!("TUN / VPN · {}", i.label)
        } else {
            i.label.clone()
        }
    }
    pub fn summary(&self, clash_running: &str) -> String {
        let mut s = format!(
            "IPv4 {} · IPv6 {}",
            self.v4.as_deref().unwrap_or("—"),
            self.v6.as_deref().unwrap_or("—")
        );
        if self.clash {
            s.push_str(" · ");
            s.push_str(clash_running);
        }
        if let Some(on) = self.proxy {
            s.push_str(if on {
                " · HTTP/SOCKS/PAC ON"
            } else {
                " · HTTP/SOCKS/PAC OFF"
            })
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_routed_tunnels_win() {
        let mut list = ["en1", "utun2", "utun3"].map(|s| InterfaceInfo {
            name: s.into(),
            label: s.into(),
            is_up: true,
            is_running: true,
            is_loopback: false,
            has_address: true,
            addresses: vec![],
        });
        let r = Routes {
            v4: Some("utun3".into()),
            default: Some("en1".into()),
            ..Default::default()
        };
        assert_eq!(r.recommend(&list), "utun3");
        assert_eq!(r.pair(&list), Some(("utun3".into(), "en1".into())));
        list[2].is_up = false;
        assert_eq!(r.recommend(&list), "en1");
        assert!(r.pair(&list).is_none());
    }

    #[test]
    fn unprobed_routes_keep_the_platform_ranking() {
        let list = ["utun4", "en0"].map(|s| InterfaceInfo {
            name: s.into(),
            label: s.into(),
            is_up: true,
            is_running: true,
            is_loopback: false,
            has_address: true,
            addresses: vec!["192.0.2.10".into()],
        });
        let hint = DefaultRouteHint::default();
        assert_eq!(
            Routes::default().recommend(&list),
            pick_default_interface_with_hint(&list, &hint)
        );
    }
}

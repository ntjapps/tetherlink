//! Windows Firewall rule that lets DHCP requests reach tetherlink.
//!
//! Client DHCP requests arrive on UDP port 67 as broadcasts; with the default
//! inbound policy Windows drops them unless a rule allows this program. The
//! rule is added while tetherlink runs and removed again when it stops.

/// Name of the rule; also how a stale one from a crashed run is found.
#[cfg_attr(not(windows), allow(dead_code))]
const RULE_NAME: &str = "tetherlink DHCP (UDP 67)";

#[cfg(windows)]
pub use win::allow_dhcp;

#[cfg(not(windows))]
pub use other::allow_dhcp;

#[cfg(windows)]
mod win {
    use anyhow::{Context, Result};
    use tracing::{debug, info, warn};
    use windows::{
        core::BSTR,
        Win32::{
            Foundation::VARIANT_TRUE,
            NetworkManagement::WindowsFirewall::{
                INetFwPolicy2, INetFwRule, NetFwPolicy2, NetFwRule, NET_FW_ACTION_ALLOW,
                NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_IN,
            },
            System::Com::{
                CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
            },
        },
    };

    use super::RULE_NAME;

    /// UDP protocol number in firewall rules.
    const PROTOCOL_UDP: i32 = 17;
    /// More than this many same-named rules is not a leftover, it is a bug.
    const MAX_STALE_RULES: usize = 16;

    /// The installed rule; removed again on drop.
    pub struct FirewallRule {
        policy: INetFwPolicy2,
    }

    /// Allow inbound UDP port 67 for this program on every profile. A rule of
    /// the same name left over from an earlier run is replaced.
    pub fn allow_dhcp() -> Result<FirewallRule> {
        // An error just means COM was already initialised, possibly in
        // another mode, which is fine.
        // SAFETY: plain COM initialisation call with a valid flag.
        let _ = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };

        let exe = std::env::current_exe().context("locating the tetherlink executable")?;
        // SAFETY: CoCreateInstance with a known CLSID; the result is a
        // reference-counted interface owned by the returned value.
        let policy: INetFwPolicy2 =
            unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }
                .context("opening the Windows Firewall policy")?;
        if remove_rule(&policy) > 0 {
            debug!("replaced a firewall rule left over from an earlier run");
        }
        // SAFETY: as above; the setters take BSTRs that outlive each call.
        let rule: INetFwRule = unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER) }
            .context("creating a Windows Firewall rule")?;
        unsafe {
            rule.SetName(&BSTR::from(RULE_NAME))?;
            rule.SetDescription(&BSTR::from(
                "Lets hotspot devices obtain an address from tetherlink",
            ))?;
            rule.SetApplicationName(&BSTR::from(exe.to_string_lossy().as_ref()))?;
            rule.SetProtocol(PROTOCOL_UDP)?;
            rule.SetLocalPorts(&BSTR::from("67"))?;
            rule.SetRemoteAddresses(&BSTR::from("*"))?;
            rule.SetDirection(NET_FW_RULE_DIR_IN)?;
            rule.SetAction(NET_FW_ACTION_ALLOW)?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
            rule.SetEnabled(VARIANT_TRUE)?;
            policy
                .Rules()?
                .Add(&rule)
                .context("adding the Windows Firewall rule")?;
        }
        info!(rule = RULE_NAME, "firewall rule added for UDP port 67");
        Ok(FirewallRule { policy })
    }

    /// Delete every rule with our name (normally zero or one); returns how
    /// many were removed.
    fn remove_rule(policy: &INetFwPolicy2) -> usize {
        // SAFETY: plain COM calls on a live interface.
        unsafe {
            let Ok(rules) = policy.Rules() else {
                return 0;
            };
            let name = BSTR::from(RULE_NAME);
            let mut removed = 0;
            while removed < MAX_STALE_RULES && rules.Item(&name).is_ok() {
                if let Err(e) = rules.Remove(&name) {
                    warn!("could not remove the firewall rule: {e}");
                    break;
                }
                removed += 1;
            }
            removed
        }
    }

    impl Drop for FirewallRule {
        fn drop(&mut self) {
            if remove_rule(&self.policy) > 0 {
                info!(rule = RULE_NAME, "firewall rule removed");
            }
        }
    }
}

#[cfg(not(windows))]
mod other {
    use anyhow::{bail, Result};

    /// Uninhabited: rules only exist on Windows.
    pub enum FirewallRule {}

    pub fn allow_dhcp() -> Result<FirewallRule> {
        bail!("tetherlink runs on Windows only")
    }
}

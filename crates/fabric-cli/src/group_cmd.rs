//! `fabric group`: microVMs that serve as one, behind one name and address.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use clap::Subcommand;
use fabric_node::daemon::{DaemonControlReq, DaemonControlResp, send_daemon_request};
use fabric_node::workload_groups::{GroupMember, GroupStatus};
use fabric_schema::identity::EndpointState;

#[derive(Subcommand)]
pub enum GroupSubCmd {
    /// Give a group these microVMs as its members and no others, on every host.
    Put {
        name: String,
        /// The name of a microVM, whether or not it runs.
        #[arg(long = "member", value_name = "VM", required = true)]
        members: Vec<String>,
    },
    /// Remove a group. Its microVMs go on.
    Remove { name: String },
    /// Show every group with its address, and where its members are.
    List,
}

/// Run `cmd` and return what it prints.
pub async fn run_group_cmd(cmd: GroupSubCmd, socket: &Path) -> Result<String, String> {
    match cmd {
        GroupSubCmd::Put { name, members } => {
            put(socket, name, members.into_iter().collect()).await?;
            Ok("stored".into())
        }
        GroupSubCmd::Remove { name } => {
            if list(socket).await?.iter().all(|group| group.name != name) {
                return Err(format!("no workload group is called '{name}'"));
            }
            put(socket, name, BTreeSet::new()).await?;
            Ok("removed".into())
        }
        GroupSubCmd::List => Ok(list(socket).await?.iter().map(shown).collect::<Vec<_>>().join("\n")),
    }
}

async fn ask(socket: &Path, request: DaemonControlReq) -> Result<DaemonControlResp, String> {
    match send_daemon_request(socket, &request).await.map_err(|e| e.to_string())? {
        DaemonControlResp::Error { message } => Err(message),
        answer => Ok(answer),
    }
}

async fn put(socket: &Path, name: String, members: BTreeSet<String>) -> Result<(), String> {
    match ask(socket, DaemonControlReq::PutWorkloadGroups(BTreeMap::from([(name, members)]))).await? {
        DaemonControlResp::Ack => Ok(()),
        other => Err(format!("unexpected answer: {other:?}")),
    }
}

async fn list(socket: &Path) -> Result<Vec<GroupStatus>, String> {
    match ask(socket, DaemonControlReq::WorkloadGroups).await? {
        DaemonControlResp::WorkloadGroups(groups) => Ok(groups),
        other => Err(format!("unexpected answer: {other:?}")),
    }
}

fn shown(group: &GroupStatus) -> String {
    let members = group.members.iter().map(|GroupMember { vm, host, state }| match host {
        None => format!("  {vm} on no known host"),
        Some(host) => {
            let state = match state {
                EndpointState::Active => "active",
                EndpointState::Draining => "draining",
                EndpointState::Dormant => "dormant",
            };
            format!("  {vm} {state} on {}", crate::hex(&host.0))
        }
    });
    std::iter::once(format!("{} {}", group.name, group.wg_vip)).chain(members).collect::<Vec<_>>().join("\n")
}

#[cfg(test)]
mod tests {
    use fabric_schema::identity::HostId;

    use super::*;

    #[test]
    fn a_group_is_shown_with_what_each_member_does() {
        let member = |vm: &str, host, state| GroupMember { vm: vm.into(), host, state };
        let group = GroupStatus {
            name: "web".into(),
            wg_vip: "fd00::1".into(),
            members: vec![
                member("web-0", Some(HostId([0xab; 32])), EndpointState::Draining),
                member("web-1", None, EndpointState::Active),
            ],
        };
        let host = "ab".repeat(32);
        assert_eq!(shown(&group), format!("web fd00::1\n  web-0 draining on {host}\n  web-1 on no known host"));
    }
}

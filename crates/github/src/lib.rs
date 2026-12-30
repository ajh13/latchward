#![forbid(unsafe_code)]
//! Closed, in-memory GitHub App transport. No HTTP client or credential surface.
use latchward_core::*;
use serde::Deserialize;
use std::{collections::BTreeMap, sync::Mutex};
#[derive(Default)]
pub struct Fixture {
    calls: Mutex<Vec<Digest>>,
    pulls: Mutex<BTreeMap<Digest, u32>>,
}
#[derive(Deserialize)]
struct Issue {
    number: u32,
    pull_request: Option<serde_json::Value>,
}
impl Fixture {
    pub fn calls(&self) -> Option<usize> {
        Some(self.calls.lock().ok()?.len())
    }
    pub fn send(&self, i: &Intent) -> Option<Vec<u32>> {
        let id = i.digest().ok()?;
        let (method, route, body) = match i.operation() {
            Operation::Issues { repository } if repository.provider_id == "r1" => {
                ("GET", "/repos/fixture/repo/issues?per_page=20", None)
            }
            Operation::Pull {
                source,
                head,
                base,
                title,
            } if source.repository.provider_id == "r1"
                && source.commit == "a".repeat(40)
                && source.pr_head == "b".repeat(40) =>
            {
                (
                    "POST",
                    "/repos/fixture/repo/pulls",
                    Some(serde_json::json!({"head":head,"base":base,"title":title})),
                )
            }
            _ => return None,
        };
        let response = self.exchange(id, method, route, body)?;
        if method == "POST" {
            return Some(vec![response["number"].as_u64()?.try_into().ok()?]);
        }
        let rows: Vec<Issue> = serde_json::from_value(response).ok()?;
        Some(
            rows.into_iter()
                .filter(|v| v.pull_request.is_none())
                .take(20)
                .map(|v| v.number)
                .collect(),
        )
    }
    // A fixed App installation with one synthetic repository. No caller-selected URL.
    fn exchange(
        &self,
        id: Digest,
        method: &str,
        route: &str,
        body: Option<serde_json::Value>,
    ) -> Option<serde_json::Value> {
        self.calls.lock().ok()?.push(id);
        match (method, route, body) {
            ("GET", "/repos/fixture/repo/issues?per_page=20", None) => {
                serde_json::from_str(include_str!("issues.json")).ok()
            }
            ("POST", "/repos/fixture/repo/pulls", Some(data))
                if data["head"] == "fix"
                    && data["base"] == "main"
                    && !data["title"].as_str()?.is_empty() =>
            {
                let mut pulls = self.pulls.lock().ok()?;
                let number = u32::try_from(pulls.len()).ok()?.checked_add(100)?;
                pulls.insert(id, number);
                Some(serde_json::json!({"number":number,"state":"open"}))
            }
            _ => None,
        }
    }
    pub fn reconcile(&self, id: Digest) -> Option<u32> {
        self.pulls.lock().ok()?.get(&id).copied()
    }
}

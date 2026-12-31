mod containment;
use super::{Decision, Error, Result};
use cedar_policy::{
    Authorizer, Context, Entities, EntityUid, PolicySet, Request, Schema, ValidationMode, Validator,
};
pub use containment::{GrantScope, Right, TaskScope};
use latchward_core::Intent;
use serde_json::json;

pub struct Policy {
    schema: Schema,
    rules: PolicySet,
    pub(crate) revision: u32,
    pub(crate) fingerprint: String,
}
impl Policy {
    pub fn load(revision: u32, text: &str) -> Result<Self> {
        Self::compile(revision, text, include_str!("policy.cedarschema"))
    }
    fn compile(revision: u32, text: &str, source: &str) -> Result<Self> {
        let schema: Schema = source.parse().map_err(|_| Error::Policy)?;
        let rules: PolicySet = text.parse().map_err(|_| Error::Policy)?;
        if !Validator::new(schema.clone())
            .validate(&rules, ValidationMode::Strict)
            .validation_passed()
        {
            return Err(Error::Policy);
        }
        Ok(Self {
            rules,
            schema,
            revision,
            fingerprint: latchward_core::hash(&(revision, text, source))?.hex(),
        })
    }
    pub(crate) fn evaluate(&self, i: &Intent, standing: bool) -> Decision {
        let t = i.task();
        let context = json!({"task":t.principal.task,"verb":format!("{:?}",t.verb),"generation":t.target.generation,
            "lane":format!("{:?}",i.lane()),"effects":i.effects(),"standing":standing});
        self.decide(
            &t.principal.workload,
            &t.target.provider_id,
            context,
            standing,
        )
    }
    fn decide(
        &self,
        workload: &str,
        target: &str,
        context: serde_json::Value,
        standing: bool,
    ) -> Decision {
        let uid = |ty: &str, s: &str| -> Option<EntityUid> {
            Some(EntityUid::from_type_name_and_id(
                ty.parse().ok()?,
                s.parse().ok()?,
            ))
        };
        let build = || {
            let action = uid("Action", "request")?;
            let ctx = Context::from_json_value(context, Some((&self.schema, &action))).ok()?;
            Request::new(
                uid("Workload", workload)?,
                action,
                uid("Resource", target)?,
                ctx,
                Some(&self.schema),
            )
            .ok()
        };
        let Some(req) = build() else {
            return Decision::PolicyError;
        };
        let result = Authorizer::new().is_authorized(&req, &self.rules, &Entities::empty());
        if result.diagnostics().errors().next().is_some() {
            return Decision::PolicyError;
        }
        if result.decision() == cedar_policy::Decision::Deny {
            return if result.diagnostics().reason().next().is_some() {
                Decision::Denied
            } else {
                Decision::NotGranted
            };
        }
        if standing {
            Decision::Allow
        } else {
            Decision::Pending
        }
    }
}

use super::Broker;
use latchward_core::{
    Digest,
    closure::{Action, DataFlow, Flow, Graph, scoped::ScopedIntent},
    hash,
};

#[derive(Clone, Copy, serde::Serialize)]
enum Unsupported {
    SelfDeploy,
    AdditionalOperation,
    Trigger,
    SecondaryDataFlow,
}

fn unsupported(graph: &Graph) -> Option<Unsupported> {
    if graph.requires_self_deploy() {
        return Some(Unsupported::SelfDeploy);
    }
    // Each fixture adapter owns exactly one typed operation. Mapping
    // visits and reads are dependencies, not additional effect handlers.
    if graph
        .operations()
        .filter(|n| matches!(n.key.action, Action::Operation(_)))
        .count()
        != 1
    {
        return Some(Unsupported::AdditionalOperation);
    }
    for link in graph
        .nodes()
        .iter()
        .flat_map(|n| n.rules.outbound.iter().flatten())
    {
        match link.flow {
            Flow::Control(_) => return Some(Unsupported::Trigger),
            Flow::Data(DataFlow::Read) | Flow::Alias | Flow::Dependency | Flow::Member => {}
            Flow::Data(_) => return Some(Unsupported::SecondaryDataFlow),
        }
    }
    None
}

/// Distinct bundle and schema. Legacy Policy cannot authorize a scoped request.
pub struct ScopedPolicy {
    policy: Policy,
    digest: Digest,
}
impl ScopedPolicy {
    pub fn load(revision: u32, text: &str) -> Result<Self> {
        let policy = Policy::compile(revision, text, include_str!("scoped.cedarschema"))?;
        let digest = Digest::parse(&policy.fingerprint)?;
        Ok(Self { policy, digest })
    }
    pub fn digest(&self) -> Digest {
        self.digest
    }

    fn evaluate(
        &self,
        i: &ScopedIntent,
        standing: bool,
    ) -> Result<(Decision, usize, Option<Unsupported>)> {
        let t = i.task();
        let capability = unsupported(i.envelope().graph());
        if t.policy_version != self.policy.revision {
            return Ok((Decision::Stale, 0, capability));
        }
        let standing = standing && i.lane() == latchward_core::Lane::Green;
        let mut checked = 0;
        let mut result = if standing {
            Decision::Allow
        } else {
            Decision::Pending
        };
        for permit in i.permits()? {
            let r = permit.resource();
            let target = hash(r)?.hex();
            let verb = match permit.action() {
                Action::Operation(v) => format!("{v:?}"),
                Action::Dependency => "Dependency".into(),
            };
            for arg in permit.arguments() {
                let context = json!({
                    "task":t.principal.task,"verb":verb,"provider":r.provider,"destination":r.id,
                    "kind":r.kind,"generation":r.generation,"input":arg.input,
                    "lane":i.lane(),"floor":arg.floor,"effects":arg.effects,
                    "catalog_version":i.envelope().catalog_version(),
                    "unmodeled":i.envelope().unmodeled().is_some(),"standing":standing,
                });
                let d = self
                    .policy
                    .decide(&t.principal.workload, &target, context, standing);
                checked += 1;
                // Evaluate all arguments. A missing permit cannot mask a
                // later forbid, and no decision masks a diagnostic error.
                result = match (result, d) {
                    (Decision::PolicyError, _) | (_, Decision::PolicyError) => {
                        Decision::PolicyError
                    }
                    (Decision::Denied, _) | (_, Decision::Denied) => Decision::Denied,
                    (Decision::NotGranted, _) | (_, Decision::NotGranted) => Decision::NotGranted,
                    (a, b) if a == b => a,
                    _ => Decision::PolicyError,
                };
            }
        }
        if checked == 0 {
            result = Decision::PolicyError
        }
        if capability.is_some() && matches!(result, Decision::Allow | Decision::Pending) {
            result = Decision::Disabled;
        }
        Ok((result, checked, capability))
    }

    /// Local diagnostic, not admission. Never request standing execution.
    pub async fn inspect(&self, broker: &Broker, i: &ScopedIntent) -> Result<Decision> {
        self.diagnostic(broker, i, None).await
    }
    /// Compare one proposed task restriction against exactly one parent.
    /// Neither scope is live authority. A match still requires review.
    pub async fn inspect_scope(
        &self,
        broker: &Broker,
        i: &ScopedIntent,
        grant: &GrantScope,
        task: &TaskScope,
    ) -> Result<Decision> {
        self.diagnostic(broker, i, Some((grant, task))).await
    }
    async fn diagnostic(
        &self,
        broker: &Broker,
        i: &ScopedIntent,
        scope: Option<(&GrantScope, &TaskScope)>,
    ) -> Result<Decision> {
        let (mut decision, checked, capability) = self.evaluate(i, false)?;
        let mut tx = broker.begin().await?;
        let epoch: u32 = sqlx::query_scalar("SELECT epoch FROM control")
            .fetch_one(&mut *tx)
            .await?;
        let mut event = json!({
            "kind":"scoped_policy_check","at":broker.now(),"result":format!("{decision:?}"),
            "epoch":epoch,"intent":i.digest()?,"version":i.task().grant_version,
            "policy":self.policy.revision,"bundle":self.digest,"checked":checked,
            "catalog_version":i.envelope().catalog_version(),"catalog":i.envelope().catalog_digest(),
            "graph":hash(i.envelope().graph())?,"schema":2,"lane":i.lane(),
            "unmodeled":i.envelope().unmodeled(),"unsupported":capability,
        });
        if let Some((parent, task)) = scope {
            let comparison = task.compare(parent, i, self.digest, broker.now())?;
            if comparison != Decision::Pending
                && matches!(decision, Decision::Disabled | Decision::Pending)
            {
                decision = comparison;
            }
            event["kind"] = json!("scoped_authority_check");
            event["result"] = json!(format!("{decision:?}"));
            event["grant_scope"] = json!(parent.digest()?);
            event["task_scope"] = json!(task.digest()?);
        }
        broker.append(&mut tx, event).await?;
        tx.commit().await?;
        Ok(decision)
    }
}

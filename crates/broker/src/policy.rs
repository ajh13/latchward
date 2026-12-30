use super::{Decision, Error, Result};
use cedar_policy::{
    Authorizer, Context, Entities, EntityUid, PolicySet, Request, Schema, ValidationMode, Validator,
};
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
        let schema: Schema = include_str!("policy.cedarschema")
            .parse()
            .map_err(|_| Error::Policy)?;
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
            fingerprint: latchward_core::hash(&(
                revision,
                text,
                include_str!("policy.cedarschema"),
            ))?
            .hex(),
        })
    }
    pub(crate) fn evaluate(&self, i: &Intent, standing: bool) -> Decision {
        let t = i.task();
        let context = json!({"task":t.principal.task,"verb":format!("{:?}",t.verb),"generation":t.target.generation,
            "lane":format!("{:?}",i.lane()),"effects":i.effects(),"standing":standing});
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
                uid("Workload", &t.principal.workload)?,
                action,
                uid("Resource", &t.target.provider_id)?,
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

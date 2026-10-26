use std::collections::BTreeSet;

use kc_model::GroupsClaim;
use kc_model::vocabulary::separator;
use serde_json::Value;

use crate::claims::mapped::MappedToken;
use crate::claims::mapper::ClaimMapper;
use crate::claims::subject::{SubjectData, TokenSubject};

impl ClaimMapper for GroupsClaim {
    fn map(&self, token: MappedToken, subject: &TokenSubject) -> MappedToken {
        let groups: Vec<Value> = subject
            .groups
            .iter()
            .map(|path| {
                if self.full_path {
                    path.clone()
                } else {
                    path.rsplit(separator::GROUP_PATH)
                        .next()
                        .unwrap_or(path)
                        .to_owned()
                }
            })
            .map(Value::String)
            .collect();
        if groups.is_empty() {
            token
        } else {
            token.with_claim(&self.claim, Value::Array(groups), true)
        }
    }

    fn needs(&self) -> BTreeSet<SubjectData> {
        BTreeSet::from([SubjectData::Groups])
    }
}

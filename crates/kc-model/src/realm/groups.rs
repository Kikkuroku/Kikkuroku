use serde::{Deserialize, Serialize};

use crate::Group;

/// What a new subgroup's attributes start from.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubgroupAttributes {
    /// Only those it is created with.
    #[default]
    Own,
    /// Its parent's at the time, with those it is created with taking precedence per name.
    Inherited,
}

impl SubgroupAttributes {
    /// `group`, about to be created below `parent`, with the attributes it starts with.
    #[must_use]
    pub fn of_new(self, group: Group, parent: &Group) -> Group {
        match self {
            Self::Own => group,
            Self::Inherited => {
                let attributes = parent
                    .attributes
                    .clone()
                    .into_iter()
                    .chain(group.attributes)
                    .collect();
                Group {
                    attributes,
                    ..group
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{Attributes, GroupId, RealmId, TenantContext, TenantId};

    use super::*;

    const STAFF: &str = "staff";
    const LEADS: &str = "leads";
    const SITE: &str = "site";
    const COST_CENTER: &str = "cost-center";
    const KRAKOW: &str = "krakow";
    const WARSAW: &str = "warsaw";
    const SALES: &str = "sales";

    fn attributes(pairs: &[(&str, &str)]) -> Attributes {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), vec![(*value).to_owned()]))
            .collect()
    }

    #[test]
    fn inherited_attributes_yield_to_the_new_groups_own() {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let parent = Group {
            attributes: attributes(&[(SITE, KRAKOW), (COST_CENTER, SALES)]),
            ..Group::new(GroupId::generate(), realm, STAFF.parse().unwrap())
        };
        let child = Group {
            attributes: attributes(&[(SITE, WARSAW)]),
            ..Group::child_of(&parent, GroupId::generate(), LEADS.parse().unwrap())
        };
        assert_eq!(
            SubgroupAttributes::Inherited
                .of_new(child.clone(), &parent)
                .attributes,
            attributes(&[(SITE, WARSAW), (COST_CENTER, SALES)])
        );
        assert_eq!(
            SubgroupAttributes::Own.of_new(child.clone(), &parent),
            child
        );
    }
}

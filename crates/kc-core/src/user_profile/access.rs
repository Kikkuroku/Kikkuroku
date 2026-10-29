use std::collections::BTreeSet;

use kc_model::ScopeName;
use kc_model::realm::{
    AttributeDefinition, AttributePermissions, EmailUsage, LoginSettings, ProfileRole,
    UnmanagedAttributes,
};
use kc_model::vocabulary::attribute;

use super::context::{ProfileContext, ProfileTarget};

/// What a context may do with an attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Access {
    /// Not shown; submitted values must equal the current ones.
    Hidden,
    /// Shown, not editable; submitted values must equal the current ones.
    ReadOnly,
    /// Shown and editable; may be left empty.
    Optional,
    /// Shown and editable; must have a value.
    Required,
}

impl Access {
    const fn of(visible: bool, editable: bool, required: bool) -> Self {
        match (visible, editable, required) {
            (false, _, _) => Self::Hidden,
            (true, false, _) => Self::ReadOnly,
            (true, true, false) => Self::Optional,
            (true, true, true) => Self::Required,
        }
    }

    pub const fn is_visible(self) -> bool {
        !matches!(self, Self::Hidden)
    }

    pub const fn is_editable(self) -> bool {
        matches!(self, Self::Optional | Self::Required)
    }
}

/// Everything besides the configuration that decides access to attributes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Situation<'a> {
    pub(crate) context: ProfileContext,
    pub(crate) login: &'a LoginSettings,
    pub(crate) scopes: &'a BTreeSet<ScopeName>,
    pub(crate) target: ProfileTarget<'a>,
    /// Attributes nobody edits here, e.g. those a user federation provider owns.
    pub(crate) locked: &'a BTreeSet<String>,
}

#[derive(Debug, Clone, Copy)]
struct Rights {
    view: bool,
    edit: bool,
}

impl Situation<'_> {
    pub(crate) const fn email_is_username(&self) -> bool {
        matches!(self.login.email, EmailUsage::AsUsername)
    }

    /// `None` when the attribute is not part of the profile in this situation.
    pub(crate) fn access(&self, definition: &AttributeDefinition) -> Option<Access> {
        self.is_selected(definition).then(|| {
            let name = definition.name.as_str();
            if self.context == ProfileContext::UpdateEmail && name != attribute::EMAIL {
                return Access::Hidden;
            }
            let identity = self.is_identity_of_new_user(name);
            let configured = configured_rights(name, &definition.permissions, self.context.role());
            let built_in = self.built_in_rights(name);
            let editable =
                built_in.edit && (configured.edit || identity) && !self.locked.contains(name);
            let visible = editable || (built_in.view && (configured.view || identity));
            Access::of(visible, editable, editable && self.is_required(definition))
        })
    }

    /// What the context may do with the unmanaged attribute `name` under `policy`.
    pub(crate) fn unmanaged(&self, policy: UnmanagedAttributes, name: &str) -> Option<Access> {
        unmanaged_access(policy, self.context).map(|access| {
            if access.is_editable() && self.locked.contains(name) {
                Access::ReadOnly
            } else {
                access
            }
        })
    }

    fn is_selected(&self, definition: &AttributeDefinition) -> bool {
        definition.selector.as_ref().is_none_or(|scopes| {
            self.context.is_admin()
                || is_identity(definition.name.as_str())
                || !scopes.is_disjoint(self.scopes)
        })
    }

    /// The attributes a new user is identified by stay editable whatever the permissions say.
    fn is_identity_of_new_user(&self, name: &str) -> bool {
        self.target.is_new()
            && match name {
                attribute::USERNAME => !self.email_is_username(),
                attribute::EMAIL => self.email_is_username(),
                _ => false,
            }
    }

    fn built_in_rights(&self, name: &str) -> Rights {
        match name {
            attribute::USERNAME => self.username_rights(),
            attribute::EMAIL => self.email_rights(),
            _ => Rights {
                view: true,
                edit: true,
            },
        }
    }

    fn username_rights(&self) -> Rights {
        if self.email_is_username() {
            Rights {
                view: matches!(
                    self.context,
                    ProfileContext::Account | ProfileContext::Admin
                ),
                edit: false,
            }
        } else {
            let edit = self.target.is_new() || self.login.edit_username;
            Rights {
                view: edit || !matches!(self.context, ProfileContext::UpdateProfile),
                edit,
            }
        }
    }

    fn email_rights(&self) -> Rights {
        let always = matches!(
            self.context,
            ProfileContext::Registration | ProfileContext::Admin | ProfileContext::UpdateEmail
        );
        let fixed_username = self.email_is_username() && !self.login.edit_username;
        Rights {
            view: always
                || !(fixed_username && matches!(self.context, ProfileContext::UpdateProfile)),
            edit: always || self.target.is_new() || !fixed_username,
        }
    }

    fn is_required(&self, definition: &AttributeDefinition) -> bool {
        match definition.name.as_str() {
            attribute::USERNAME => !self.email_is_username(),
            attribute::EMAIL => {
                !self.target.is_service_account()
                    && (self.email_is_username()
                        || self.context == ProfileContext::UpdateEmail
                        || self.is_configured_required(definition))
            }
            _ => !self.target.is_service_account() && self.is_configured_required(definition),
        }
    }

    /// With scopes, an attribute is only required in a login or self-service context that
    /// requested one of them.
    fn is_configured_required(&self, definition: &AttributeDefinition) -> bool {
        definition.required.as_ref().is_some_and(|requirement| {
            if requirement.scopes.is_empty() {
                requirement.roles.is_empty() || requirement.roles.contains(&self.context.role())
            } else {
                !self.context.is_admin() && !requirement.scopes.is_disjoint(self.scopes)
            }
        })
    }
}

/// Username and e-mail without any permissions are open to everybody.
fn configured_rights(name: &str, permissions: &AttributePermissions, role: ProfileRole) -> Rights {
    let open = is_identity(name) && permissions.view.is_empty() && permissions.edit.is_empty();
    let edit = open || permissions.edit.contains(&role);
    Rights {
        view: edit || permissions.view.contains(&role),
        edit,
    }
}

pub(crate) fn is_identity(name: &str) -> bool {
    matches!(name, attribute::USERNAME | attribute::EMAIL)
}

/// `None` when unmanaged attributes are not part of the profile in this context.
pub(crate) const fn unmanaged_access(
    policy: UnmanagedAttributes,
    context: ProfileContext,
) -> Option<Access> {
    match (policy, context.is_admin()) {
        (UnmanagedAttributes::Enabled, _) | (UnmanagedAttributes::AdminEdit, true) => {
            Some(Access::Optional)
        }
        (UnmanagedAttributes::AdminView, true) => Some(Access::ReadOnly),
        _ => None,
    }
}

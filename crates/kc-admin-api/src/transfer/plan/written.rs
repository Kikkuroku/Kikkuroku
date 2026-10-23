/// What an import does with a document entity it writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Outcome {
    Created,
    Updated,
    Unchanged,
}

/// A document entity built against the realm: a new entity, or the replacement of the realm's
/// entity with the same key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Written<T> {
    /// What creating the entity stores while other entities of the import may still be
    /// missing: without its links to them (composites, scope mappings).
    pub(super) bare: T,
    /// The entity as the document describes it.
    pub(super) complete: T,
    /// The realm's entity it replaces.
    pub(super) current: Option<T>,
}

impl<T: Clone + PartialEq> Written<T> {
    /// An entity without links to other entities of the import.
    pub(super) fn whole(entity: T, current: Option<T>) -> Self {
        Self {
            bare: entity.clone(),
            complete: entity,
            current,
        }
    }

    pub(super) fn outcome(&self) -> Outcome {
        match &self.current {
            None => Outcome::Created,
            Some(current) if *current == self.complete => Outcome::Unchanged,
            Some(_) => Outcome::Updated,
        }
    }

    /// The entity to create, unless the realm holds it.
    pub(super) fn creation(&self) -> Option<T> {
        self.current.is_none().then(|| self.bare.clone())
    }

    /// The entity to store once every entity exists, unless it is stored like that already:
    /// a new entity's links, or the changed replacement of the realm's entity.
    pub(super) fn update(&self) -> Option<T> {
        let stored = self.current.as_ref().unwrap_or(&self.bare);
        (*stored != self.complete).then(|| self.complete.clone())
    }
}

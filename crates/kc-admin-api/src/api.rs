//! Routes registered together with what the OpenAPI document says about them, so the two
//! cannot drift apart.

use axum::Router;
use axum::handler::Handler;
use axum::http::{Method, StatusCode};
use axum::routing::{self, MethodRouter};
use schemars::{JsonSchema, Schema, SchemaGenerator};

use crate::auth::AdminAction;
use crate::request::{Addressing, Guard};
use crate::state::AdminState;
use crate::vocabulary::media_type;

/// The arguments of a handler whose first extractor authorizes the request (axum's handler
/// arguments: a marker, then the extractors), so no route can run unauthorized.
pub(crate) trait GuardedArgs {
    const ACTIONS: &'static [AdminAction];
    const ADDRESSING: Addressing;
}

macro_rules! guarded_args {
    ($($rest:ident),*) => {
        impl<M, G: Guard, $($rest),*> GuardedArgs for (M, G, $($rest,)*) {
            const ACTIONS: &'static [AdminAction] = G::ACTIONS;
            const ADDRESSING: Addressing = G::ADDRESSING;
        }
    };
}

guarded_args!();
guarded_args!(A);
guarded_args!(A, B);
guarded_args!(A, B, C);
guarded_args!(A, B, C, D);
guarded_args!(A, B, C, D, E);

/// What an operation requires of its caller.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Requirement {
    pub(crate) actions: &'static [AdminAction],
    pub(crate) addressing: Addressing,
}

impl Requirement {
    const fn of<T: GuardedArgs>() -> Self {
        Self {
            actions: T::ACTIONS,
            addressing: T::ADDRESSING,
        }
    }
}

/// Writes the schema of a type into a generator and refers to it.
pub(crate) type SchemaOf = fn(&mut SchemaGenerator) -> Schema;

fn schema_of<T: JsonSchema>(generator: &mut SchemaGenerator) -> Schema {
    generator.subschema_for::<T>()
}

/// The media types a body comes in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Media {
    Json,
    /// Realm and tenant documents: JSON or YAML.
    Documents,
}

impl Media {
    pub(crate) const fn types(self) -> &'static [&'static str] {
        match self {
            Self::Json => &[media_type::JSON],
            Self::Documents => &[media_type::JSON, media_type::YAML],
        }
    }
}

/// A body's schema and media types.
pub(crate) type Content = (SchemaOf, Media);

/// What the OpenAPI document says about one operation.
#[derive(Debug, Clone)]
pub(crate) struct Doc {
    pub(crate) summary: &'static str,
    /// Types whose members are the query parameters.
    pub(crate) query: Vec<SchemaOf>,
    pub(crate) body: Option<Content>,
    pub(crate) responses: Vec<(StatusCode, Option<Content>)>,
    /// Answers the representation's version as `ETag`; a change takes `If-Match`.
    pub(crate) versioned: bool,
}

impl Doc {
    pub(crate) fn new(summary: &'static str) -> Self {
        Self {
            summary,
            query: Vec::new(),
            body: None,
            responses: Vec::new(),
            versioned: false,
        }
    }

    /// The operation answers a versioned representation (and a change applies `If-Match`).
    #[must_use]
    pub(crate) fn versioned(self) -> Self {
        Self {
            versioned: true,
            ..self
        }
    }

    #[must_use]
    pub(crate) fn query<T: JsonSchema>(self) -> Self {
        Self {
            query: self
                .query
                .into_iter()
                .chain([schema_of::<T> as SchemaOf])
                .collect(),
            ..self
        }
    }

    #[must_use]
    pub(crate) fn body<T: JsonSchema>(self) -> Self {
        Self {
            body: Some((schema_of::<T>, Media::Json)),
            ..self
        }
    }

    /// A document body, in JSON or YAML.
    #[must_use]
    pub(crate) fn document_body<T: JsonSchema>(self) -> Self {
        Self {
            body: Some((schema_of::<T>, Media::Documents)),
            ..self
        }
    }

    #[must_use]
    pub(crate) fn ok<T: JsonSchema>(self) -> Self {
        self.answers(StatusCode::OK, Some((schema_of::<T>, Media::Json)))
    }

    /// Answers a document, in JSON or, when `Accept` prefers it, YAML.
    #[must_use]
    pub(crate) fn document_ok<T: JsonSchema>(self) -> Self {
        self.answers(StatusCode::OK, Some((schema_of::<T>, Media::Documents)))
    }

    #[must_use]
    pub(crate) fn created<T: JsonSchema>(self) -> Self {
        self.answers(StatusCode::CREATED, Some((schema_of::<T>, Media::Json)))
    }

    #[must_use]
    pub(crate) fn no_content(self) -> Self {
        self.answers(StatusCode::NO_CONTENT, None)
    }

    fn answers(self, status: StatusCode, schema: Option<Content>) -> Self {
        Self {
            responses: self
                .responses
                .into_iter()
                .chain([(status, schema)])
                .collect(),
            ..self
        }
    }
}

/// An operation of the API: its path, method, tag, requirement and documentation.
#[derive(Debug, Clone)]
pub(crate) struct Operation {
    pub(crate) path: String,
    pub(crate) method: Method,
    pub(crate) tag: &'static str,
    pub(crate) requirement: Requirement,
    pub(crate) doc: Doc,
}

/// The handlers at one path, each with its requirement and documentation.
pub(crate) struct Endpoint {
    methods: MethodRouter<AdminState>,
    docs: Vec<(Method, Requirement, Doc)>,
}

macro_rules! methods {
    (opening: [$($open:ident => $open_method:ident;)*] chained: [$($name:ident => $method:ident;)*]) => {
        $(
            pub(crate) fn $open<H, T>(handler: H, doc: Doc) -> Endpoint
            where
                H: Handler<T, AdminState>,
                T: GuardedArgs + 'static,
            {
                Endpoint {
                    methods: routing::$open(handler),
                    docs: vec![(Method::$open_method, Requirement::of::<T>(), doc)],
                }
            }
        )*

        impl Endpoint {
            $(
                #[must_use]
                pub(crate) fn $name<H, T>(self, handler: H, doc: Doc) -> Self
                where
                    H: Handler<T, AdminState>,
                    T: GuardedArgs + 'static,
                {
                    let requirement = Requirement::of::<T>();
                    Self {
                        methods: self.methods.$name(handler),
                        docs: self
                            .docs
                            .into_iter()
                            .chain([(Method::$method, requirement, doc)])
                            .collect(),
                    }
                }
            )*
        }
    };
}

methods! {
    opening: [
        get => GET;
        post => POST;
        put => PUT;
        delete => DELETE;
    ]
    chained: [
        post => POST;
        put => PUT;
        delete => DELETE;
    ]
}

/// Routes and their operations, all tagged alike.
pub(crate) struct Api {
    tag: &'static str,
    router: Router<AdminState>,
    operations: Vec<Operation>,
}

impl Api {
    pub(crate) fn new(tag: &'static str) -> Self {
        Self {
            tag,
            router: Router::new(),
            operations: Vec::new(),
        }
    }

    #[must_use]
    pub(crate) fn route(self, path: &str, endpoint: Endpoint) -> Self {
        let Endpoint { methods, docs } = endpoint;
        let tag = self.tag;
        let operations = docs
            .into_iter()
            .map(|(method, requirement, doc)| Operation {
                path: path.to_owned(),
                method,
                tag,
                requirement,
                doc,
            });
        Self {
            router: self.router.route(path, methods),
            operations: self.operations.into_iter().chain(operations).collect(),
            ..self
        }
    }

    /// Both APIs; each operation keeps its tag.
    #[must_use]
    pub(crate) fn merge(self, other: Self) -> Self {
        Self {
            router: self.router.merge(other.router),
            operations: self
                .operations
                .into_iter()
                .chain(other.operations)
                .collect(),
            ..self
        }
    }

    pub(crate) fn into_parts(self) -> (Router<AdminState>, Vec<Operation>) {
        (self.router, self.operations)
    }
}

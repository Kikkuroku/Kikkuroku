use std::fmt;

use axum::Router;
use axum::handler::Handler;
use axum::http::{Method, StatusCode};
use axum::routing::{self, MethodRouter};
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde_json::{Map, Value};

use crate::vocabulary::media_type;

/// What an operation requires of its caller, as the document states it.
pub trait Requirement: Copy + fmt::Debug + Send + Sync + 'static {
    /// The operation's `x-…` members.
    fn extensions(&self) -> Map<String, Value>;
}

/// An extractor that authorizes its request before the handler runs.
pub trait Guard {
    type Requirement: Requirement;
    const REQUIREMENT: Self::Requirement;
}

/// The arguments of a handler whose first extractor is a [`Guard`] (axum's handler arguments:
/// a marker, then the extractors), so no route can run unguarded.
pub trait GuardedArgs {
    type Requirement: Requirement;
    const REQUIREMENT: Self::Requirement;
}

macro_rules! guarded_args {
    ($($rest:ident),*) => {
        impl<M, G: Guard, $($rest),*> GuardedArgs for (M, G, $($rest,)*) {
            type Requirement = G::Requirement;
            const REQUIREMENT: G::Requirement = G::REQUIREMENT;
        }
    };
}

guarded_args!();
guarded_args!(A);
guarded_args!(A, B);
guarded_args!(A, B, C);
guarded_args!(A, B, C, D);
guarded_args!(A, B, C, D, E);

/// Writes the schema of a type into a generator and refers to it.
pub type SchemaOf = fn(&mut SchemaGenerator) -> Schema;

fn schema_of<T: JsonSchema>(generator: &mut SchemaGenerator) -> Schema {
    generator.subschema_for::<T>()
}

/// The media types a body comes in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Media(pub &'static [&'static str]);

impl Media {
    pub const JSON: Self = Self(&[media_type::JSON]);
}

/// A body's schema and media types.
pub type Content = (SchemaOf, Media);

/// What the document says about one operation.
#[derive(Debug, Clone)]
pub struct Doc {
    pub summary: &'static str,
    /// Types whose members are the query parameters.
    pub query: Vec<SchemaOf>,
    pub body: Option<Content>,
    pub responses: Vec<(StatusCode, Option<Content>)>,
    /// Answers the representation's version as `ETag`; a change takes `If-Match`.
    pub versioned: bool,
}

impl Doc {
    pub fn new(summary: &'static str) -> Self {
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
    pub fn versioned(self) -> Self {
        Self {
            versioned: true,
            ..self
        }
    }

    #[must_use]
    pub fn query<T: JsonSchema>(self) -> Self {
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
    pub fn body<T: JsonSchema>(self) -> Self {
        self.body_in::<T>(Media::JSON)
    }

    /// A body in one of `media`.
    #[must_use]
    pub fn body_in<T: JsonSchema>(self, media: Media) -> Self {
        Self {
            body: Some((schema_of::<T>, media)),
            ..self
        }
    }

    #[must_use]
    pub fn ok<T: JsonSchema>(self) -> Self {
        self.ok_in::<T>(Media::JSON)
    }

    /// Answers in one of `media`, as `Accept` prefers.
    #[must_use]
    pub fn ok_in<T: JsonSchema>(self, media: Media) -> Self {
        self.answers(StatusCode::OK, Some((schema_of::<T>, media)))
    }

    #[must_use]
    pub fn created<T: JsonSchema>(self) -> Self {
        self.answers(StatusCode::CREATED, Some((schema_of::<T>, Media::JSON)))
    }

    #[must_use]
    pub fn no_content(self) -> Self {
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

/// An operation of an API: its path, method, tag, requirement and documentation.
#[derive(Debug, Clone)]
pub struct Operation<R> {
    pub path: String,
    pub method: Method,
    pub tag: &'static str,
    pub requirement: R,
    pub doc: Doc,
}

/// The handlers at one path, each with its requirement and documentation.
pub struct Endpoint<S, R> {
    methods: MethodRouter<S>,
    docs: Vec<(Method, R, Doc)>,
}

macro_rules! methods {
    (opening: [$($open:ident => $open_method:ident;)*] chained: [$($name:ident => $method:ident;)*]) => {
        $(
            pub fn $open<H, T, S>(handler: H, doc: Doc) -> Endpoint<S, T::Requirement>
            where
                H: Handler<T, S>,
                T: GuardedArgs + 'static,
                S: Clone + Send + Sync + 'static,
            {
                Endpoint {
                    methods: routing::$open(handler),
                    docs: vec![(Method::$open_method, T::REQUIREMENT, doc)],
                }
            }
        )*

        impl<S: Clone + Send + Sync + 'static, R: Requirement> Endpoint<S, R> {
            $(
                #[must_use]
                pub fn $name<H, T>(self, handler: H, doc: Doc) -> Self
                where
                    H: Handler<T, S>,
                    T: GuardedArgs<Requirement = R> + 'static,
                {
                    Self {
                        methods: self.methods.$name(handler),
                        docs: self
                            .docs
                            .into_iter()
                            .chain([(Method::$method, T::REQUIREMENT, doc)])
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

impl<S, R: fmt::Debug> fmt::Debug for Endpoint<S, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint")
            .field("docs", &self.docs)
            .finish_non_exhaustive()
    }
}

/// Routes and their operations, all tagged alike.
pub struct Api<S, R> {
    tag: &'static str,
    router: Router<S>,
    operations: Vec<Operation<R>>,
}

impl<S: Clone + Send + Sync + 'static, R: Requirement> Api<S, R> {
    pub fn new(tag: &'static str) -> Self {
        Self {
            tag,
            router: Router::new(),
            operations: Vec::new(),
        }
    }

    #[must_use]
    pub fn route(self, path: &str, endpoint: Endpoint<S, R>) -> Self {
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
    pub fn merge(self, other: Self) -> Self {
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

    pub fn into_parts(self) -> (Router<S>, Vec<Operation<R>>) {
        (self.router, self.operations)
    }
}

impl<S, R: fmt::Debug> fmt::Debug for Api<S, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Api")
            .field("tag", &self.tag)
            .field("operations", &self.operations)
            .finish_non_exhaustive()
    }
}

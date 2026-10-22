//! Routes registered together with what the OpenAPI document says about them, so the two
//! cannot drift apart.

use axum::Router;
use axum::handler::Handler;
use axum::http::{Method, StatusCode};
use axum::routing::{self, MethodRouter};
use schemars::{JsonSchema, Schema, SchemaGenerator};

use crate::state::AdminState;

/// Writes the schema of a type into a generator and refers to it.
pub(crate) type SchemaOf = fn(&mut SchemaGenerator) -> Schema;

fn schema_of<T: JsonSchema>(generator: &mut SchemaGenerator) -> Schema {
    generator.subschema_for::<T>()
}

/// What the OpenAPI document says about one operation.
#[derive(Debug, Clone)]
pub(crate) struct Doc {
    pub(crate) summary: &'static str,
    /// Types whose members are the query parameters.
    pub(crate) query: Vec<SchemaOf>,
    pub(crate) body: Option<SchemaOf>,
    pub(crate) responses: Vec<(StatusCode, Option<SchemaOf>)>,
}

impl Doc {
    pub(crate) fn new(summary: &'static str) -> Self {
        Self {
            summary,
            query: Vec::new(),
            body: None,
            responses: Vec::new(),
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
            body: Some(schema_of::<T>),
            ..self
        }
    }

    #[must_use]
    pub(crate) fn ok<T: JsonSchema>(self) -> Self {
        self.answers(StatusCode::OK, Some(schema_of::<T>))
    }

    #[must_use]
    pub(crate) fn created<T: JsonSchema>(self) -> Self {
        self.answers(StatusCode::CREATED, Some(schema_of::<T>))
    }

    #[must_use]
    pub(crate) fn no_content(self) -> Self {
        self.answers(StatusCode::NO_CONTENT, None)
    }

    fn answers(self, status: StatusCode, schema: Option<SchemaOf>) -> Self {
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

/// An operation of the API: its path, method, tag and documentation.
#[derive(Debug, Clone)]
pub(crate) struct Operation {
    pub(crate) path: String,
    pub(crate) method: Method,
    pub(crate) tag: &'static str,
    pub(crate) doc: Doc,
}

/// The handlers at one path, each with its documentation.
pub(crate) struct Endpoint {
    methods: MethodRouter<AdminState>,
    docs: Vec<(Method, Doc)>,
}

macro_rules! methods {
    (opening: [$($open:ident => $open_method:ident;)*] chained: [$($name:ident => $method:ident;)*]) => {
        $(
            pub(crate) fn $open<H, T>(handler: H, doc: Doc) -> Endpoint
            where
                H: Handler<T, AdminState>,
                T: 'static,
            {
                Endpoint {
                    methods: routing::$open(handler),
                    docs: vec![(Method::$open_method, doc)],
                }
            }
        )*

        impl Endpoint {
            $(
                #[must_use]
                pub(crate) fn $name<H, T>(self, handler: H, doc: Doc) -> Self
                where
                    H: Handler<T, AdminState>,
                    T: 'static,
                {
                    Self {
                        methods: self.methods.$name(handler),
                        docs: self.docs.into_iter().chain([(Method::$method, doc)]).collect(),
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
        let operations = docs.into_iter().map(|(method, doc)| Operation {
            path: path.to_owned(),
            method,
            tag,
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

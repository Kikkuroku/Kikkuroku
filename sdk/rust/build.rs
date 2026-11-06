//! Writes the `bindings!` macro: one rule for every set of extension points, in the order of the
//! WIT package, each generating the bindings of a world that includes their worlds. The WIT
//! package is embedded from `wit/extension.wit`, so components need no copy of it.

use std::path::Path;
use std::{env, fs, io};

const WIT: &str = "../../wit/extension.wit";
const PACKAGE_NAME: &str = "kikkuroku:extension";
const VERSION: &str = "0.1.0";
/// The module the bindings are generated in, at the crate's root.
const MODULE: &str = "__kikkuroku_bindings";
/// An extension point as the macro offers it.
struct Point {
    /// The rule's name, and the module of the point's interface.
    rule: &'static str,
    world: &'static str,
    /// The world imports `http`.
    http: bool,
    /// The world uses the interface `pages`.
    pages: bool,
}

const fn point(rule: &'static str, world: &'static str, http: bool, pages: bool) -> Point {
    Point {
        rule,
        world,
        http,
        pages,
    }
}

/// Points, in the order of the WIT package.
const POINTS: [Point; 7] = [
    point("protocol_mapper", "protocol-mapper-component", false, false),
    point("idp_mapper", "idp-mapper-component", false, false),
    point(
        "profile_validator",
        "profile-validator-component",
        false,
        false,
    ),
    point("event_sink", "event-sink-component", true, false),
    point("route", "route-component", true, false),
    point("authenticator", "authenticator-component", true, true),
    point("required_action", "required-action-component", true, true),
];
/// The types-only interface of pages, re-exported beside the points using it.
const PAGES: &str = "pages";

fn main() -> io::Result<()> {
    println!("cargo::rerun-if-changed={WIT}");
    let wit = fs::read_to_string(WIT)?;
    let header = format!("package {PACKAGE_NAME}@{VERSION};");
    let body = wit
        .split_once(&header)
        .map_or(wit.as_str(), |(_, body)| body);
    let rules = (1..1_u32 << POINTS.len())
        .map(|set| rule(body, set))
        .collect::<Vec<_>>()
        .concat();
    let source = format!(
        "/// Generates the bindings of a component implementing the extension points named, in\n\
         /// the order `protocol_mapper, idp_mapper, profile_validator, event_sink, route,\n\
         /// authenticator, required_action`: the modules `plugin` and one per point, with the\n\
         /// traits to implement, `pages` for points showing pages, and `export!`.\n\
         /// Invoke it at the crate's root.\n\
         #[macro_export]\nmacro_rules! bindings {{\n{rules}}}\n"
    );
    let out = env::var_os("OUT_DIR").ok_or_else(|| io::Error::other("OUT_DIR is not set"))?;
    fs::write(Path::new(&out).join("bindings.rs"), source)
}

/// The rule for the points whose bits `set` holds.
fn rule(body: &str, set: u32) -> String {
    let chosen: Vec<&Point> = POINTS
        .iter()
        .enumerate()
        .filter(|(index, _)| set & (1 << index) != 0)
        .map(|(_, point)| point)
        .collect();
    let pattern = chosen
        .iter()
        .map(|point| point.rule)
        .collect::<Vec<_>>()
        .join(", ");
    let includes = chosen
        .iter()
        .map(|point| format!("include {PACKAGE_NAME}/{}@{VERSION};\n", point.world))
        .collect::<Vec<_>>()
        .concat();
    let http = if chosen.iter().any(|point| point.http) {
        format!("\"{PACKAGE_NAME}/http@{VERSION}\": ::kikkuroku_extension::http,")
    } else {
        String::new()
    };
    let exported = ["plugin"]
        .into_iter()
        .chain(chosen.iter().map(|point| point.rule))
        .map(|name| {
            format!(
                "#[allow(unused_imports)]\n\
                 pub use self::{MODULE}::exports::kikkuroku::extension::{name};\n"
            )
        });
    let shows_pages = chosen.iter().any(|point| point.pages);
    let pages = shows_pages.then(|| {
        format!(
            "#[allow(unused_imports)]\n\
             pub use self::{MODULE}::kikkuroku::extension::{PAGES};\n"
        )
    });
    let modules = exported.chain(pages).collect::<Vec<_>>().concat();
    let generated_pages = if shows_pages {
        format!("\"{PACKAGE_NAME}/{PAGES}@{VERSION}\": generate,")
    } else {
        String::new()
    };
    format!(
        "    ({pattern}) => {{\n\
         #[allow(\n\
         missing_debug_implementations,\n\
         unreachable_pub,\n\
         clippy::all,\n\
         clippy::pedantic,\n\
         reason = \"generated from the WIT package\"\n\
         )]\n\
         #[doc(hidden)]\n\
         mod {MODULE} {{\n\
         ::kikkuroku_extension::__private::wit_bindgen::generate!({{\n\
         inline: r####\"\npackage kikkuroku:component;\n\
         package {PACKAGE_NAME}@{VERSION} {{\n{body}\n}}\n\
         world component {{\n{includes}}}\n\"####,\n\
         world: \"kikkuroku:component/component\",\n\
         with: {{\n\
         \"{PACKAGE_NAME}/types@{VERSION}\": ::kikkuroku_extension::types,\n\
         \"{PACKAGE_NAME}/log@{VERSION}\": ::kikkuroku_extension::log,\n\
         {http}\n\
         {generated_pages}\n\
         }},\n\
         runtime_path: \"::kikkuroku_extension::__private::wit_bindgen::rt\",\n\
         default_bindings_module: \"crate::{MODULE}\",\n\
         }});\n\
         }}\n\
         {modules}\
         #[allow(unused_imports)]\n\
         pub(crate) use self::{MODULE}::export;\n\
         }};\n"
    )
}

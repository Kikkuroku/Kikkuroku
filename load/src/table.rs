//! A run's measurements as CSV, one row per request, for spreadsheets and charts drawn
//! outside the goose report.

use crate::summary::{Measured, Summary};

const HEADER: [&str; 11] = [
    "tenants",
    "users_per_tenant",
    "request",
    "requests",
    "failures",
    "per_second",
    "p50_ms",
    "p95_ms",
    "p99_ms",
    "max_ms",
    "seconds",
];
const SEPARATOR: &str = ",";
const LINE_END: &str = "\n";
const QUOTE: char = '"';
const NEEDS_QUOTES: [char; 4] = [',', '"', '\n', '\r'];

/// `summary` as CSV with a header line; every row names the tenant mix, so rows of several runs
/// concatenate into one table.
pub fn csv(summary: &Summary) -> String {
    let header = HEADER.map(str::to_owned).to_vec();
    let rows = summary
        .requests
        .iter()
        .map(|(name, measured)| row(summary, name, measured));
    std::iter::once(header)
        .chain(rows)
        .map(|fields| {
            fields
                .iter()
                .map(|field| quoted(field))
                .collect::<Vec<_>>()
                .join(SEPARATOR)
                + LINE_END
        })
        .collect()
}

fn row(summary: &Summary, name: &str, measured: &Measured) -> Vec<String> {
    vec![
        summary.tenants.to_string(),
        summary.users_per_tenant.to_string(),
        name.to_owned(),
        measured.requests.to_string(),
        measured.failures.to_string(),
        format!("{:.2}", measured.per_second),
        format!("{:.3}", measured.p50),
        format!("{:.3}", measured.p95),
        format!("{:.3}", measured.p99),
        format!("{:.3}", measured.max),
        summary.seconds.to_string(),
    ]
}

/// `field` as RFC 4180 writes it: quoted, with doubled quotes, when it holds a separator, a
/// quote or a line break.
fn quoted(field: &str) -> String {
    if field.contains(NEEDS_QUOTES) {
        let doubled = field.replace(QUOTE, "\"\"");
        format!("{QUOTE}{doubled}{QUOTE}")
    } else {
        field.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn measured() -> Measured {
        Measured {
            requests: 120,
            failures: 1,
            per_second: 2.0,
            p50: 4.5,
            p95: 9.25,
            p99: 12.0,
            max: 30.125,
        }
    }

    #[test]
    fn rows_name_the_mix_and_quote_what_needs_it() {
        let summary = Summary {
            seconds: 60,
            users: 10,
            tenants: 4,
            users_per_tenant: 250,
            requests: BTreeMap::from([
                ("token".to_owned(), measured()),
                ("login, \"headless\"".to_owned(), measured()),
            ]),
        };
        assert_eq!(
            csv(&summary),
            "tenants,users_per_tenant,request,requests,failures,per_second,p50_ms,p95_ms,\
             p99_ms,max_ms,seconds\n\
             4,250,\"login, \"\"headless\"\"\",120,1,2.00,4.500,9.250,12.000,30.125,60\n\
             4,250,token,120,1,2.00,4.500,9.250,12.000,30.125,60\n"
        );
    }
}
